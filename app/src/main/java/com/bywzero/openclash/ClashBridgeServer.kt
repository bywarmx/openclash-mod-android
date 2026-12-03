package com.bywzero.openclash

import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Lightweight Clash/Mihomo External Controller HTTP + WebSocket server on 127.0.0.1:9090
 * backing Yacd, Metacubexd and Zashboard panels inside Android.
 */
class ClashBridgeServer(private val engine: CoreEngine) {
    private val clientPool = Executors.newCachedThreadPool()
    private val workerPool = Executors.newCachedThreadPool()
    private val running = AtomicBoolean(false)
    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var activePort: Int = 9090

    companion object {
        private const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        private val CONN_RE = Regex(
            """^\[\d{4}-\d{2}-\d{2}\s+(\d{2}:\d{2}:\d{2})]\s+ROUTER:\s+.*?from\s+(tcp|udp):([^:\s]+):(\d+)\s+accepted\s+(tcp|udp):([^\s\[]+)(?:\s+\[([^\]]*)])?""",
            RegexOption.IGNORE_CASE
        )
    }

    @Synchronized
    fun ensureRunning() {
        val router = engine.store.loadRouterConfig()
        val host = router.optString("listen_host", "127.0.0.1").ifBlank { "127.0.0.1" }
        val port = router.optInt("cn_port", 9090).coerceIn(1024, 65535)
        if (running.get() && activePort == port && serverSocket?.isClosed == false) {
            return
        }
        stop()
        running.set(true)
        activePort = port
        val t = Thread({
            try {
                val bindAddr = if (host == "0.0.0.0") InetAddress.getByName("0.0.0.0") else InetAddress.getByName("127.0.0.1")
                val ss = ServerSocket(port, 64, bindAddr)
                ss.reuseAddress = true
                serverSocket = ss
                while (running.get() && !ss.isClosed) {
                    val sock = ss.accept()
                    clientPool.submit { handleClient(sock) }
                }
            } catch (_: Exception) {
            }
        }, "openclash-clash-bridge")
        t.isDaemon = true
        t.start()
    }

    @Synchronized
    fun stop() {
        running.set(false)
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    private fun handleClient(sock: Socket) {
        sock.use { s ->
            runCatching {
                s.soTimeout = 30_000
                val inp = BufferedInputStream(s.getInputStream())
                val out = s.getOutputStream()

                val reqLine = readLine(inp) ?: return
                val parts = reqLine.split(" ")
                if (parts.size < 2) return
                val method = parts[0].uppercase()
                val rawTarget = parts[1]

                val headers = mutableMapOf<String, String>()
                while (true) {
                    val hl = readLine(inp) ?: break
                    if (hl.isEmpty()) break
                    val col = hl.indexOf(':')
                    if (col > 0) {
                        headers[hl.substring(0, col).trim().lowercase()] = hl.substring(col + 1).trim()
                    }
                }

                val pathOnly = rawTarget.substringBefore("?")
                val queryStr = if (rawTarget.contains("?")) rawTarget.substringAfter("?") else ""
                val qs = parseQuery(queryStr)

                if (headers["upgrade"]?.lowercase() == "websocket") {
                    val wsKey = headers["sec-websocket-key"] ?: ""
                    if (wsKey.isNotEmpty()) {
                        s.soTimeout = 0
                        handleWebSocket(s, inp, out, pathOnly, wsKey)
                    }
                    return
                }

                val contentLength = headers["content-length"]?.toIntOrNull() ?: 0
                val bodyStr = if (contentLength > 0 && contentLength < 4 * 1024 * 1024) {
                    val buf = ByteArray(contentLength)
                    var off = 0
                    while (off < contentLength) {
                        val n = inp.read(buf, off, contentLength - off)
                        if (n <= 0) break
                        off += n
                    }
                    String(buf, 0, off, StandardCharsets.UTF_8)
                } else ""

                if (method == "OPTIONS") {
                    sendHttp(out, 204, ByteArray(0))
                    return
                }

                val secret = engine.store.loadRouterConfig().optString("dashboard_secret", "").trim()
                if (secret.isNotEmpty() && pathOnly != "/") {
                    val authHdr = headers["authorization"] ?: ""
                    val qToken = qs["token"] ?: ""
                    if (authHdr != "Bearer $secret" && qToken != secret) {
                        sendJson(out, 401, JSONObject().put("message", "Unauthorized"))
                        return
                    }
                }

                handleHttp(method, pathOnly, qs, bodyStr, out)
            }
        }
    }

    private fun handleHttp(
        method: String,
        path: String,
        qs: Map<String, String>,
        bodyStr: String,
        out: OutputStream
    ) {
        val store = engine.store
        val router = store.loadRouterConfig()

        when {
            path == "/" -> sendJson(out, 200, JSONObject().put("hello", "clash"))
            path == "/version" -> sendJson(
                out, 200,
                JSONObject().put("meta", true).put("premium", true).put("version", "OpenClash-Android 0.47.110 (Xray)")
            )
            path == "/configs" -> {
                if (method == "GET") {
                    val socksP = router.optInt("socks_port", 1070)
                    val httpP = router.optInt("http_port", 0)
                    sendJson(out, 200, JSONObject()
                        .put("port", httpP)
                        .put("socks-port", socksP)
                        .put("redir-port", 0)
                        .put("tproxy-port", 0)
                        .put("mixed-port", if (httpP > 0) httpP else socksP)
                        .put("allow-lan", router.optString("listen_host") == "0.0.0.0")
                        .put("bind-address", router.optString("listen_host", "127.0.0.1"))
                        .put("mode", router.optString("proxy_mode", "rule"))
                        .put("log-level", router.optString("log_level", "warning"))
                        .put("ipv6", router.optBoolean("ipv6_enable", false))
                        .put("tun", JSONObject().put("enable", engine.vpnRunning.get())))
                } else if (method == "PATCH" || method == "PUT") {
                    val data = if (bodyStr.isNotBlank()) runCatching { JSONObject(bodyStr) }.getOrElse { JSONObject() } else JSONObject()
                    val patch = JSONObject()
                    if (data.has("mode")) patch.put("proxy_mode", data.optString("mode").lowercase())
                    if (data.has("log-level")) patch.put("log_level", data.optString("log-level").lowercase())
                    if (patch.length() > 0) {
                        store.saveRouterSettings(patch)
                        workerPool.submit { runCatching { engine.reloadRouterIfRunning() } }
                    }
                    sendHttp(out, 204, ByteArray(0))
                } else {
                    sendJson(out, 400, JSONObject().put("error", "Unsupported"))
                }
            }
            path == "/proxies" || path == "/group" -> sendJson(out, 200, buildProxiesPayload())
            path.startsWith("/proxies/") && path.endsWith("/delay") -> {
                val pname = urlDecode(path.removePrefix("/proxies/").removeSuffix("/delay"))
                val tunnels = store.loadTunnels()
                val testUrl = qs["url"]?.takeIf { it.isNotBlank() } ?: "http://www.gstatic.com/generate_204"
                val timeoutMs = (qs["timeout"]?.toIntOrNull() ?: 5000).coerceIn(1000, 10_000)
                val resolvedTarget = resolveEffectiveTarget(pname, router, tunnels)
                when {
                    resolvedTarget == "direct" -> sendJson(out, 200, JSONObject().put("delay", 1))
                    resolvedTarget == "block" -> sendJson(out, 504, JSONObject().put("message", "Rejected"))
                    else -> {
                        val tun = tunnels.firstOrNull { it.optString("id") == resolvedTarget || it.optString("name") == resolvedTarget }
                        if (tun == null) {
                            sendJson(out, 504, JSONObject().put("message", "No proxy target"))
                        } else {
                            try {
                                val r = engine.testTunnel(tun.optString("id"), testUrl, timeoutMs)
                                if (r.optBoolean("ok")) {
                                    sendJson(out, 200, JSONObject().put("delay", maxOf(1, r.optInt("latency_ms", 1))))
                                } else {
                                    sendJson(out, 504, JSONObject().put("message", r.optString("error", "Timeout")))
                                }
                            } catch (e: Exception) {
                                sendJson(out, 504, JSONObject().put("message", e.message ?: "Error"))
                            }
                        }
                    }
                }
            }
            path.startsWith("/group/") && path.endsWith("/delay") -> {
                val pings = store.pingAllTunnelsLatency()
                val tunnels = store.loadTunnels()
                val tById = tunnels.associateBy { it.optString("id") }
                val delays = JSONObject()
                for (t in tunnels) {
                    val p = pings.optJSONObject(t.optString("id")) ?: continue
                    if (p.optBoolean("ok") && p.optInt("latency_ms", 0) > 0) {
                        val nm = t.optString("name").ifBlank { t.optString("id") }
                        delays.put(nm, p.optInt("latency_ms"))
                    }
                }
                val groups = router.optJSONArray("groups") ?: JSONArray()
                for (i in 0 until groups.length()) {
                    val g = groups.optJSONObject(i) ?: continue
                    val gname = g.optString("name").ifBlank { g.optString("id") }
                    val mem = g.optJSONArray("members") ?: JSONArray()
                    val firstLatency = (0 until mem.length())
                        .mapNotNull { pings.optJSONObject(mem.optString(it)) }
                        .filter { it.optBoolean("ok") && it.optInt("latency_ms", 0) > 0 }
                        .minOfOrNull { it.optInt("latency_ms") }
                    if (firstLatency != null) delays.put(gname, firstLatency)
                }
                delays.put("DIRECT", 1)
                val gt = router.optString("global_target", "direct")
                val gLat = resolveDelayForTarget(gt, pings, router, tById)
                if (gLat != null) delays.put("🌐 Global", gLat)
                sendJson(out, 200, delays)
            }
            path.startsWith("/proxies/") && method == "PUT" -> {
                val pname = urlDecode(path.removePrefix("/proxies/"))
                val data = if (bodyStr.isNotBlank()) runCatching { JSONObject(bodyStr) }.getOrElse { JSONObject() } else JSONObject()
                val sel = data.optString("name", "")
                if (sel.isNotEmpty()) {
                    val tunnels = store.loadTunnels()
                    val groups = router.optJSONArray("groups") ?: JSONArray()
                    val rules = router.optJSONArray("rules") ?: JSONArray()
                    var tid: String? = when (sel) {
                        "DIRECT" -> "direct"
                        "REJECT" -> "block"
                        else -> null
                    }
                    if (tid == null) {
                        for (i in 0 until groups.length()) {
                            val g = groups.optJSONObject(i) ?: continue
                            if (g.optString("name") == sel || g.optString("id") == sel) {
                                tid = g.optString("id")
                                break
                            }
                        }
                    }
                    if (tid == null) {
                        for (t in tunnels) {
                            if (t.optString("name") == sel || t.optString("id") == sel) {
                                tid = t.optString("id")
                                break
                            }
                        }
                    }
                    if (tid != null) {
                        if (pname == "GLOBAL" || pname == "🌐 Global") {
                            store.saveRouterSettings(JSONObject().put("global_target", tid))
                            workerPool.submit { runCatching { engine.reloadRouterIfRunning() } }
                        } else {
                            var ruleMatched: JSONObject? = null
                            for (i in 0 until rules.length()) {
                                val r = rules.optJSONObject(i) ?: continue
                                val rname = r.optString("name").ifBlank { r.optString("id") }
                                if (r.optBoolean("enabled", true) && rname == pname) {
                                    ruleMatched = r
                                    break
                                }
                            }
                            if (ruleMatched != null) {
                                store.setRouterRuleTarget(ruleMatched.optString("id"), tid)
                                workerPool.submit { runCatching { engine.reloadRouterIfRunning() } }
                            } else {
                                for (i in 0 until groups.length()) {
                                    val g = groups.optJSONObject(i) ?: continue
                                    val gname = g.optString("name").ifBlank { g.optString("id") }
                                    if (gname == pname) {
                                        val mem = g.optJSONArray("members") ?: JSONArray()
                                        val memList = (0 until mem.length()).map { mem.optString(it) }
                                        if (tid in memList) {
                                            val newMem = JSONArray().put(tid)
                                            memList.filter { it != tid }.forEach { newMem.put(it) }
                                            val gPatch = JSONObject(g.toString()).put("members", newMem)
                                            store.saveRouterGroup(gPatch)
                                            workerPool.submit { runCatching { engine.reloadRouterIfRunning() } }
                                        }
                                        break
                                    }
                                }
                            }
                        }
                    }
                }
                sendHttp(out, 204, ByteArray(0))
            }
            path == "/rules" -> sendJson(out, 200, buildRulesPayload())
            path == "/connections" -> {
                if (method == "DELETE") {
                    workerPool.submit { runCatching { engine.closeRouterConnections() } }
                    sendHttp(out, 204, ByteArray(0))
                } else {
                    sendJson(out, 200, buildConnectionsPayload())
                }
            }
            path.startsWith("/connections/") && method == "DELETE" -> sendHttp(out, 204, ByteArray(0))
            path == "/providers/proxies" || path == "/providers/rules" -> sendJson(out, 200, JSONObject().put("providers", JSONObject()))
            path == "/cache/fakeip/flush" && method == "POST" -> {
                workerPool.submit { runCatching { engine.reloadRouterIfRunning() } }
                sendHttp(out, 204, ByteArray(0))
            }
            path == "/restart" && method == "POST" -> {
                workerPool.submit { runCatching { engine.reloadRouterIfRunning() } }
                sendJson(out, 200, JSONObject().put("status", "ok"))
            }
            else -> sendJson(out, 404, JSONObject().put("message", "Not found"))
        }
    }

    private fun targetLabel(
        target: String,
        tunnelsById: Map<String, JSONObject>,
        groupsById: Map<String, JSONObject>
    ): String = when {
        target == "direct" -> "DIRECT"
        target == "block" -> "REJECT"
        groupsById.containsKey(target) -> groupsById[target]?.optString("name")?.ifBlank { target } ?: "DIRECT"
        tunnelsById.containsKey(target) -> tunnelsById[target]?.optString("name")?.ifBlank { target } ?: "DIRECT"
        else -> "DIRECT"
    }

    private fun resolveEffectiveTarget(
        name: String,
        router: JSONObject,
        tunnels: List<JSONObject>,
        depth: Int = 0
    ): String {
        if (depth > 4) return "direct"
        if (name == "DIRECT" || name == "direct") return "direct"
        if (name == "REJECT" || name == "block") return "block"
        if (name == "GLOBAL" || name == "🌐 Global") {
            val gt = router.optString("global_target", "direct")
            return resolveEffectiveTarget(gt, router, tunnels, depth + 1)
        }
        tunnels.firstOrNull { it.optString("id") == name || it.optString("name") == name }?.let {
            return it.optString("id")
        }
        val groups = router.optJSONArray("groups") ?: JSONArray()
        for (i in 0 until groups.length()) {
            val g = groups.optJSONObject(i) ?: continue
            if (g.optString("id") == name || g.optString("name") == name) {
                val firstMem = g.optJSONArray("members")?.optString(0, "") ?: ""
                return if (firstMem.isNotEmpty()) firstMem else "direct"
            }
        }
        val rules = router.optJSONArray("rules") ?: JSONArray()
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            val rname = r.optString("name").ifBlank { r.optString("id") }
            if (rname == name || r.optString("id") == name) {
                return resolveEffectiveTarget(r.optString("target", "direct"), router, tunnels, depth + 1)
            }
        }
        return "direct"
    }

    private fun resolveDelayForTarget(
        target: String,
        pings: JSONObject,
        router: JSONObject,
        tById: Map<String, JSONObject>
    ): Int? {
        if (target == "direct") return 1
        if (target == "block") return null
        if (tById.containsKey(target)) {
            val p = pings.optJSONObject(target) ?: return null
            return if (p.optBoolean("ok") && p.optInt("latency_ms", 0) > 0) p.optInt("latency_ms") else null
        }
        val groups = router.optJSONArray("groups") ?: JSONArray()
        for (i in 0 until groups.length()) {
            val g = groups.optJSONObject(i) ?: continue
            if (g.optString("id") == target) {
                val mem = g.optJSONArray("members") ?: return null
                return (0 until mem.length())
                    .mapNotNull { pings.optJSONObject(mem.optString(it)) }
                    .filter { it.optBoolean("ok") && it.optInt("latency_ms", 0) > 0 }
                    .minOfOrNull { it.optInt("latency_ms") }
            }
        }
        return null
    }

    private fun groupRank(name: String): Pair<Int, String> {
        val lo = name.lowercase()
        return when {
            "failover" in lo -> Pair(0, lo)
            "dual" in lo || "balance" in lo -> Pair(1, lo)
            else -> Pair(2, lo)
        }
    }

    private fun buildProxiesPayload(): JSONObject {
        val store = engine.store
        val router = store.loadRouterConfig()
        val tunnels = store.loadTunnels()
        val pings = store.loadPingCache()

        val tById = tunnels.associateBy { it.optString("id") }
        val groups = router.optJSONArray("groups") ?: JSONArray()
        val gById = (0 until groups.length())
            .mapNotNull { groups.optJSONObject(it) }
            .filter { it.optString("id").isNotEmpty() }
            .associateBy { it.optString("id") }

        val nowIso = OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME)

        fun mkHistory(tid: String): JSONArray {
            val p = pings.optJSONObject(tid) ?: return JSONArray()
            return if (p.optBoolean("ok") && p.optInt("latency_ms", 0) > 0) {
                JSONArray().put(JSONObject().put("time", nowIso).put("delay", p.optInt("latency_ms")))
            } else JSONArray()
        }

        val allNodeNames = mutableListOf<String>()
        val nodeEntries = linkedMapOf<String, JSONObject>()
        for (t in tunnels) {
            val tid = t.optString("id")
            val name = t.optString("name").ifBlank { tid }
            allNodeNames.add(name)
            val isXray = t.optString("type", "ssh") == "xray"
            val ptype = if (isXray) {
                t.optString("proto", "vless").replaceFirstChar { it.uppercase() }
            } else "Socks5"
            nodeEntries[name] = JSONObject()
                .put("name", name)
                .put("type", ptype)
                .put("udp", true)
                .put("alive", true)
                .put("history", mkHistory(tid))
                .put("xudp", isXray)
        }

        val groupNames = mutableListOf<String>()
        val groupEntries = linkedMapOf<String, JSONObject>()
        for (i in 0 until groups.length()) {
            val g = groups.optJSONObject(i) ?: continue
            val gname = g.optString("name").ifBlank { g.optString("id") }
            groupNames.add(gname)
            val gtype = if (g.optString("type") == "load_balance") "LoadBalance" else "URLTest"
            val memArr = g.optJSONArray("members") ?: JSONArray()
            val memNames = (0 until memArr.length())
                .mapNotNull { tById[memArr.optString(it)] }
                .map { it.optString("name").ifBlank { it.optString("id") } }
                .ifEmpty { listOf("DIRECT") }
            groupEntries[gname] = JSONObject()
                .put("name", gname)
                .put("type", gtype)
                .put("udp", true)
                .put("now", memNames.first())
                .put("all", JSONArray(memNames))
                .put("history", JSONArray())
        }
        groupNames.sortWith(compareBy({ groupRank(it).first }, { groupRank(it).second }))

        val selectable = mutableListOf("DIRECT", "REJECT")
        selectable.addAll(groupNames)
        selectable.addAll(allNodeNames)

        val gt = router.optString("global_target", "direct")
        var globalNow = targetLabel(gt, tById, gById)
        if (globalNow !in selectable) globalNow = "DIRECT"

        val globalDisplayName = "🌐 Global"

        val ruleGroupNames = mutableListOf<String>()
        val ruleEntries = linkedMapOf<String, JSONObject>()
        val rules = router.optJSONArray("rules") ?: JSONArray()
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            if (!r.optBoolean("enabled", true)) continue
            val rname = r.optString("name").ifBlank { r.optString("id") }
            if (rname in groupEntries || rname == globalDisplayName || rname == "GLOBAL") continue
            ruleGroupNames.add(rname)
            var rNow = targetLabel(r.optString("target", "direct"), tById, gById)
            if (rNow !in selectable) rNow = "DIRECT"
            ruleEntries[rname] = JSONObject()
                .put("name", rname)
                .put("type", "Selector")
                .put("udp", true)
                .put("now", rNow)
                .put("all", JSONArray(selectable))
                .put("history", JSONArray())
        }

        val proxies = JSONObject()
        // Order: 🌐 Global -> Failover -> DualNet -> rule category selectors -> nodes -> hidden GLOBAL
        // Global Selector must contain ONLY actual proxies/groups (not rule selectors)
        proxies.put(globalDisplayName, JSONObject()
            .put("name", globalDisplayName)
            .put("type", "Selector")
            .put("udp", true)
            .put("now", globalNow)
            .put("all", JSONArray(selectable))
            .put("history", JSONArray()))

        for (gname in groupNames) {
            proxies.put(gname, groupEntries[gname])
        }
        for (rname in ruleGroupNames) {
            proxies.put(rname, ruleEntries[rname])
        }

        proxies.put("DIRECT", JSONObject().put("name", "DIRECT").put("type", "Direct").put("udp", true).put("alive", true).put("history", JSONArray()))
        proxies.put("REJECT", JSONObject().put("name", "REJECT").put("type", "Reject").put("udp", true).put("alive", true).put("history", JSONArray()))

        for ((k, v) in nodeEntries) {
            proxies.put(k, v)
        }

        val hiddenGlobalAll = listOf(globalDisplayName) + groupNames + ruleGroupNames + listOf("DIRECT", "REJECT") + allNodeNames
        proxies.put("GLOBAL", JSONObject()
            .put("name", "GLOBAL")
            .put("type", "Selector")
            .put("hidden", true)
            .put("udp", true)
            .put("now", globalNow)
            .put("all", JSONArray(hiddenGlobalAll))
            .put("history", JSONArray()))

        return JSONObject().put("proxies", proxies)
    }

    private fun buildRulesPayload(): JSONObject {
        val store = engine.store
        val router = store.loadRouterConfig()
        val tunnels = store.loadTunnels()
        val tById = tunnels.associateBy { it.optString("id") }
        val groups = router.optJSONArray("groups") ?: JSONArray()
        val gById = (0 until groups.length())
            .mapNotNull { groups.optJSONObject(it) }
            .filter { it.optString("id").isNotEmpty() }
            .associateBy { it.optString("id") }

        val rulesArr = JSONArray()
        val rawRules = router.optJSONArray("rules") ?: JSONArray()
        for (i in 0 until rawRules.length()) {
            val r = rawRules.optJSONObject(i) ?: continue
            if (!r.optBoolean("enabled", true)) continue
            val proxyLbl = targetLabel(r.optString("target", "direct"), tById, gById)
            val mtype = r.optString("match_type", "domain")
            val patternsList = mutableListOf<String>()
            val rawPat = r.opt("patterns")
            if (rawPat is JSONArray) {
                for (j in 0 until rawPat.length()) {
                    val s = rawPat.optString(j).trim()
                    if (s.isNotEmpty()) patternsList.add(s)
                }
            } else {
                r.optString("patterns", "").split(Regex("[\r\n,;]+")).map { it.trim() }.filter { it.isNotEmpty() }.forEach {
                    patternsList.add(it)
                }
            }
            for (pat in patternsList.take(30)) {
                rulesArr.put(JSONObject()
                    .put("type", when (mtype) {
                        "ip" -> "IPCIDR"
                        "clash" -> pat.substringBefore(",", "Match")
                        else -> "DomainSuffix"
                    })
                    .put("payload", if (mtype == "clash" && pat.contains(",")) pat.substringAfter(",") else pat)
                    .put("proxy", proxyLbl))
            }
        }
        val gtLabel = targetLabel(router.optString("global_target", "direct"), tById, gById)
        rulesArr.put(JSONObject().put("type", "Match").put("payload", "").put("proxy", gtLabel))
        return JSONObject().put("rules", rulesArr)
    }

    private fun md5Hex(s: String): String {
        val bytes = MessageDigest.getInstance("MD5").digest(s.toByteArray(StandardCharsets.UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }.take(16)
    }

    private fun buildConnectionsPayload(): JSONObject {
        val store = engine.store
        val router = store.loadRouterConfig()
        val rt = engine.getRouterRuntime(router)
        val tunnels = store.loadTunnels()
        val tById = tunnels.associateBy { it.optString("id") }
        val upTotal = rt.optLong("up_total", 0L)
        val downTotal = rt.optLong("down_total", 0L)

        val logs = store.readTunnelLogs(RouterConfigEngine.ROUTER_ID, 250)
        val conns = mutableListOf<JSONObject>()
        val today = OffsetDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd"))
        val offset = OffsetDateTime.now().offset.toString()

        for ((idx, line) in logs.withIndex()) {
            val m = CONN_RE.find(line) ?: continue
            val tsTime = m.groupValues[1]
            val srcProto = m.groupValues[2].lowercase()
            val srcIp = m.groupValues[3]
            val srcPort = m.groupValues[4]
            val dstProto = m.groupValues[5].lowercase()
            val dst = m.groupValues[6]
            val routeTagRaw = m.groupValues[7]
            val routeTag = if ("->" in routeTagRaw) routeTagRaw.substringAfterLast("->").trim() else routeTagRaw.trim()

            var host = dst
            var port = "443"
            if (dst.startsWith("[") && "]:" in dst) {
                host = dst.substringAfter("[").substringBefore("]:")
                port = dst.substringAfter("]:")
            } else if (":" in dst) {
                host = dst.substringBeforeLast(":")
                port = dst.substringAfterLast(":")
            }

            val chain = when {
                routeTag == "direct" || routeTag.isEmpty() -> listOf("DIRECT")
                routeTag == "block" -> listOf("REJECT")
                routeTag.startsWith("tun_") -> {
                    val tid = routeTag.removePrefix("tun_")
                    listOf(tById[tid]?.optString("name")?.ifBlank { tid } ?: routeTag)
                }
                else -> listOf(routeTag)
            }
            val startIso = "${today}T$tsTime$offset"
            val cid = md5Hex("$idx|$tsTime|$srcIp:$srcPort|$host:$port|$routeTag")
            val isIpHost = RouterConfigEngine.isIpLiteral(host)

            conns.add(JSONObject()
                .put("id", cid)
                .put("metadata", JSONObject()
                    .put("network", dstProto.ifEmpty { srcProto })
                    .put("type", "Socks5")
                    .put("sourceIP", srcIp)
                    .put("destinationIP", if (isIpHost) host else "")
                    .put("sourcePort", srcPort)
                    .put("destinationPort", port)
                    .put("host", if (isIpHost) "" else host)
                    .put("dnsMode", "normal")
                    .put("processPath", "")
                    .put("specialProxy", "")
                    .put("remoteDestination", "$host:$port"))
                .put("upload", 0)
                .put("download", 0)
                .put("start", startIso)
                .put("chains", JSONArray(chain))
                .put("rule", "Match")
                .put("rulePayload", chain.firstOrNull() ?: "DIRECT"))
        }

        val recent = conns.asReversed().take(80)
        return JSONObject()
            .put("downloadTotal", downTotal)
            .put("uploadTotal", upTotal)
            .put("connections", JSONArray(recent))
            .put("memory", rt.optDouble("ram_mb", 0.0).toLong() * 1024L * 1024L)
    }

    private fun handleWebSocket(
        sock: Socket,
        inp: InputStream,
        out: OutputStream,
        path: String,
        wsKey: String
    ) {
        val digest = MessageDigest.getInstance("SHA-1")
            .digest((wsKey + WS_GUID).toByteArray(StandardCharsets.UTF_8))
        val accept = Base64.getEncoder().encodeToString(digest)
        val resp = "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Accept: $accept\r\n\r\n"
        out.write(resp.toByteArray(StandardCharsets.UTF_8))
        out.flush()

        val wsOpen = AtomicBoolean(true)
        // Reader thread handles client close / ping frames cleanly
        val reader = Thread({
            runCatching {
                while (running.get() && wsOpen.get() && !sock.isClosed) {
                    val b1 = inp.read()
                    val b2 = inp.read()
                    if (b1 < 0 || b2 < 0) break
                    val opcode = b1 and 0x0F
                    val masked = (b2 and 0x80) != 0
                    var len = (b2 and 0x7F).toLong()
                    if (len == 126L) {
                        val h = inp.read()
                        val l = inp.read()
                        if (h < 0 || l < 0) break
                        len = ((h shl 8) or l).toLong()
                    } else if (len == 127L) {
                        var ext = 0L
                        for (i in 0 until 8) {
                            val xb = inp.read()
                            if (xb < 0) { ext = -1L; break }
                            ext = (ext shl 8) or (xb.toLong() and 0xFF)
                        }
                        if (ext < 0) break
                        len = ext
                    }
                    val maskKey = if (masked) ByteArray(4) { inp.read().toByte() } else null
                    val payload = ByteArray(len.coerceAtMost(65536).toInt())
                    var readOff = 0
                    while (readOff < payload.size) {
                        val n = inp.read(payload, readOff, payload.size - readOff)
                        if (n <= 0) break
                        if (maskKey != null) {
                            for (i in readOff until readOff + n) {
                                payload[i] = (payload[i].toInt() xor maskKey[i % 4].toInt()).toByte()
                            }
                        }
                        readOff += n
                    }
                    if (opcode == 0x08) { // Close
                        wsOpen.set(false)
                        break
                    } else if (opcode == 0x09) { // Ping -> Pong
                        synchronized(out) { sendWsFrame(out, 0x0A, payload) }
                    }
                }
            }
            wsOpen.set(false)
        }, "openclash-ws-rx")
        reader.isDaemon = true
        reader.start()

        var sentLogCount = -1
        while (running.get() && wsOpen.get() && !sock.isClosed) {
            try {
                when (path) {
                    "/traffic" -> {
                        val rt = engine.getRouterRuntime()
                        val msg = JSONObject()
                            .put("up", rt.optLong("up_bps", 0L))
                            .put("down", rt.optLong("down_bps", 0L))
                            .toString()
                        synchronized(out) { sendWsFrame(out, 0x01, msg.toByteArray(StandardCharsets.UTF_8)) }
                    }
                    "/memory" -> {
                        val rt = engine.getRouterRuntime()
                        val bytes = (rt.optDouble("ram_mb", 0.0) * 1024.0 * 1024.0).toLong()
                        val msg = JSONObject().put("inuse", bytes).put("oslimit", 0).toString()
                        synchronized(out) { sendWsFrame(out, 0x01, msg.toByteArray(StandardCharsets.UTF_8)) }
                    }
                    "/connections" -> {
                        val msg = buildConnectionsPayload().toString()
                        synchronized(out) { sendWsFrame(out, 0x01, msg.toByteArray(StandardCharsets.UTF_8)) }
                    }
                    "/logs" -> {
                        val lines = engine.store.readTunnelLogs(RouterConfigEngine.ROUTER_ID, 250)
                        val startIdx = if (sentLogCount < 0) maxOf(0, lines.size - 25) else minOf(sentLogCount, lines.size)
                        for (i in startIdx until lines.size) {
                            val ln = lines[i]
                            val typ = when {
                                "error" in ln.lowercase() -> "error"
                                "warning" in ln.lowercase() -> "warning"
                                else -> "info"
                            }
                            val msg = JSONObject().put("type", typ).put("payload", ln).toString()
                            synchronized(out) { sendWsFrame(out, 0x01, msg.toByteArray(StandardCharsets.UTF_8)) }
                        }
                        sentLogCount = lines.size
                    }
                    else -> {
                        wsOpen.set(false)
                        break
                    }
                }
                Thread.sleep(1000)
            } catch (_: Exception) {
                break
            }
        }
        wsOpen.set(false)
    }

    private fun sendWsFrame(out: OutputStream, opcode: Int, payload: ByteArray) {
        val len = payload.size
        out.write(0x80 or (opcode and 0x0F))
        when {
            len < 126 -> out.write(len)
            len < 65536 -> {
                out.write(126)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
            else -> {
                out.write(127)
                for (shift in 56 downTo 0 step 8) {
                    out.write(((len.toLong() ushr shift) and 0xFFL).toInt())
                }
            }
        }
        out.write(payload)
        out.flush()
    }

    private fun sendJson(out: OutputStream, code: Int, json: JSONObject) {
        sendHttp(out, code, json.toString().toByteArray(StandardCharsets.UTF_8), "application/json; charset=utf-8")
    }

    private fun sendHttp(
        out: OutputStream,
        code: Int,
        body: ByteArray,
        contentType: String = "application/json; charset=utf-8"
    ) {
        val statusText = when (code) {
            200 -> "OK"
            204 -> "No Content"
            400 -> "Bad Request"
            401 -> "Unauthorized"
            404 -> "Not Found"
            504 -> "Gateway Timeout"
            else -> "Error"
        }
        val sb = StringBuilder()
        sb.append("HTTP/1.1 $code $statusText\r\n")
        sb.append("Access-Control-Allow-Origin: *\r\n")
        sb.append("Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\n")
        sb.append("Access-Control-Allow-Headers: Content-Type, Authorization\r\n")
        if (code != 204) {
            sb.append("Content-Type: $contentType\r\n")
            sb.append("Content-Length: ${body.size}\r\n")
        }
        sb.append("Cache-Control: no-store\r\n")
        sb.append("Connection: close\r\n\r\n")
        out.write(sb.toString().toByteArray(StandardCharsets.UTF_8))
        if (code != 204 && body.isNotEmpty()) out.write(body)
        out.flush()
    }

    private fun readLine(inp: InputStream): String? {
        val baos = ByteArrayOutputStream()
        var prev = -1
        while (true) {
            val b = inp.read()
            if (b == -1) return if (baos.size() == 0) null else String(baos.toByteArray(), StandardCharsets.UTF_8)
            if (b == '\n'.code) {
                val arr = baos.toByteArray()
                val len = if (prev == '\r'.code && arr.isNotEmpty()) arr.size - 1 else arr.size
                return String(arr, 0, len, StandardCharsets.UTF_8)
            }
            baos.write(b)
            prev = b
        }
    }

    private fun urlDecode(s: String): String = try {
        URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8.name())
    } catch (_: Exception) {
        s
    }

    private fun parseQuery(q: String): Map<String, String> {
        val map = mutableMapOf<String, String>()
        if (q.isEmpty()) return map
        for (pair in q.split("&")) {
            val idx = pair.indexOf('=')
            if (idx > 0) {
                map[urlDecode(pair.substring(0, idx))] = urlDecode(pair.substring(idx + 1))
            } else if (pair.isNotEmpty()) {
                map[urlDecode(pair)] = ""
            }
        }
        return map
    }
}
