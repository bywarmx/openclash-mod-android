package com.bywzero.openclash

import android.content.Context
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
import java.util.concurrent.Executors

class LocalWebServer(
    private val context: Context,
    private val engine: CoreEngine,
    val port: Int = 18080
) {
    private val pool = Executors.newCachedThreadPool()
    @Volatile private var serverSocket: ServerSocket? = null
    @Volatile private var running = false

    fun start() {
        if (running) return
        running = true
        val t = Thread({
            try {
                val ss = ServerSocket(port, 64, InetAddress.getByName("127.0.0.1"))
                serverSocket = ss
                while (running && !ss.isClosed) {
                    val s = ss.accept()
                    pool.submit { handleClient(s) }
                }
            } catch (_: Exception) {
            }
        }, "openclash-httpd")
        t.isDaemon = true
        t.start()
    }

    fun stop() {
        running = false
        runCatching { serverSocket?.close() }
    }

    private fun handleClient(sock: Socket) {
        sock.use { s ->
            runCatching {
                s.soTimeout = 15_000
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

                val contentLength = headers["content-length"]?.toIntOrNull() ?: 0
                val bodyStr = if (contentLength > 0 && contentLength < 10 * 1024 * 1024) {
                    val buf = ByteArray(contentLength)
                    var off = 0
                    while (off < contentLength) {
                        val n = inp.read(buf, off, contentLength - off)
                        if (n <= 0) break
                        off += n
                    }
                    String(buf, 0, off, StandardCharsets.UTF_8)
                } else ""

                val pathOnly = rawTarget.substringBefore("?")
                val queryStr = if (rawTarget.contains("?")) rawTarget.substringAfter("?") else ""
                val query = parseQuery(queryStr)

                val api = query["api"]
                if (api != null) {
                    handleApi(method, api, query, bodyStr, out)
                    return
                }

                val relAsset = when {
                    pathOnly == "/" || pathOnly.isEmpty() || pathOnly == "/index.html" -> "web/index.html"
                    else -> "web/" + pathOnly.trimStart('/')
                }
                serveAsset(relAsset, out)
            }
        }
    }

    private fun handleApi(
        method: String,
        api: String,
        query: Map<String, String>,
        bodyStr: String,
        out: OutputStream
    ) {
        val store = engine.store
        try {
            val input = if (bodyStr.isNotBlank() && bodyStr.trimStart().startsWith("{")) {
                runCatching { JSONObject(bodyStr) }.getOrElse { JSONObject() }
            } else JSONObject()

            when (api) {
                "list" -> {
                    val tunnels = store.loadTunnels()
                    val outArr = JSONArray()
                    for (t in tunnels) {
                        val copy = JSONObject(t.toString())
                        if (!copy.has("type")) copy.put("type", "ssh")
                        copy.put("runtime", engine.getTunnelRuntime(copy))
                        outArr.put(copy)
                    }
                    val router = store.loadRouterConfig()
                    router.put("runtime", engine.getRouterRuntime(router))
                    router.put("profiles", store.listRouterProfiles())

                    val res = JSONObject()
                        .put("ok", true)
                        .put("tunnels", outArr)
                        .put("router", router)
                        .put("ping_cache", store.loadPingCache())
                        .put("rule_providers", store.loadRuleProvidersMeta())
                        .put("geo_status", store.getGeoStatus())
                    sendJson(out, 200, res)
                }

                "router_website_check" -> {
                    sendJson(out, 200, JSONObject().put("ok", true).put("data", store.websiteCheck()))
                }

                "router_flush_dns" -> {
                    requirePost(method)
                    val reloaded = engine.reloadRouterIfRunning()
                    store.appendTunnelLog(RouterConfigEngine.ROUTER_ID, "Caché DNS y sesión de resolución reiniciada.")
                    sendJson(out, 200, JSONObject().put("ok", true).put("reloaded", reloaded))
                }

                "router_geo_update" -> {
                    requirePost(method)
                    val geo = store.updateGeoAssets()
                    val reloaded = engine.reloadRouterIfRunning()
                    sendJson(out, 200, JSONObject().put("ok", true).put("geo_status", geo).put("reloaded", reloaded))
                }

                "router_sub_save" -> {
                    requirePost(method)
                    val cfg = store.saveSubscription(input)
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg))
                }

                "router_sub_delete" -> {
                    requirePost(method)
                    val cfg = store.deleteSubscription(input.optString("id"))
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg))
                }

                "router_sub_update" -> {
                    requirePost(method)
                    val subId = input.optString("id")
                    val (subName, yamlText) = store.fetchSubscriptionYaml(subId)
                    val profName = subName.trim().lowercase().replace(Regex("""[^a-z0-9._-]"""), "").ifEmpty { subId }
                    store.saveRouterProfile(profName)
                    val (newTunnels, newRouter, counts) = YamlCodec.importOpenClashYaml(
                        yamlText,
                        "full",
                        store.loadTunnels(),
                        store.loadRouterConfig(),
                        store.loadRuleProvidersAll()
                    )
                    if (newTunnels.isNotEmpty()) store.writeTunnels(newTunnels)
                    store.writeRouterConfig(newRouter)
                    store.saveRouterProfile(profName)
                    val reloaded = engine.reloadRouterIfRunning()
                    sendJson(out, 200, JSONObject()
                        .put("ok", true)
                        .put("router", newRouter)
                        .put("reloaded", reloaded)
                        .put("servers_saved", counts.first)
                        .put("rules_saved", counts.second)
                        .put("profile", profName))
                }

                "save" -> {
                    requirePost(method)
                    val id = if (!input.has("id") || input.isNull("id")) null
                    else input.optString("id", "").trim().takeIf { it.isNotEmpty() && !it.equals("null", ignoreCase = true) }
                    val prev = id?.let { store.findTunnel(it) }
                    val wasRunning = prev != null && engine.getTunnelRuntime(prev).optString("status") != "stopped"
                    val saved = store.sanitizeTunnelInput(input, id)
                    var needsRestart = false
                    if (wasRunning && prev != null) {
                        val prevType = prev.optString("type", "ssh")
                        val newType = saved.optString("type", "ssh")
                        needsRestart = prevType != newType ||
                            prev.optString("listen_host") != saved.optString("listen_host") ||
                            prev.optInt("listen_port") != saved.optInt("listen_port")
                        if (!needsRestart && newType == "ssh") {
                            needsRestart = prev.optString("ssh_host") != saved.optString("ssh_host") ||
                                prev.optInt("ssh_port", 22) != saved.optInt("ssh_port", 22) ||
                                prev.optString("ssh_user") != saved.optString("ssh_user") ||
                                prev.optString("ssh_pass") != saved.optString("ssh_pass")
                        } else if (!needsRestart && newType == "xray") {
                            needsRestart = prev.optString("uri") != saved.optString("uri")
                        }
                        if (needsRestart) engine.startTunnel(saved.optString("id"))
                        if (prev.optString("listen_host") != saved.optString("listen_host") ||
                            prev.optInt("listen_port") != saved.optInt("listen_port")
                        ) {
                            engine.reloadRouterIfRunning()
                        }
                    }
                    sendJson(out, 200, JSONObject().put("ok", true).put("tunnel", saved).put("restarted", needsRestart))
                }

                "action" -> {
                    requirePost(method)
                    val id = input.optString("id", "")
                    val act = input.optString("action", "")
                    if (id.isEmpty()) throw IllegalArgumentException("ID requerido")
                    when (act) {
                        "start" -> engine.startTunnel(id)
                        "stop" -> engine.stopTunnel(id)
                        "restart" -> {
                            engine.stopTunnel(id)
                            engine.startTunnel(id)
                        }
                        "delete" -> {
                            engine.stopTunnel(id)
                            store.deleteTunnel(id)
                        }
                        else -> throw IllegalArgumentException("Acción no válida")
                    }
                    sendJson(out, 200, JSONObject().put("ok", true))
                }

                "test" -> {
                    requirePost(method)
                    val id = input.optString("id", "")
                    val url = input.optString("url", "https://api.ipify.org?format=json").trim()
                    val r = engine.testTunnel(id, url)
                    sendJson(out, 200, JSONObject().put("ok", true).put("result", r))
                }

                "logs" -> {
                    val id = query["id"] ?: ""
                    if (id.isEmpty() || (id != RouterConfigEngine.ROUTER_ID && store.findTunnel(id) == null)) {
                        throw RuntimeException("Túnel no encontrado")
                    }
                    val lines = JSONArray(store.readTunnelLogs(id))
                    sendJson(out, 200, JSONObject().put("ok", true).put("lines", lines))
                }

                "router_action" -> {
                    requirePost(method)
                    when (input.optString("action")) {
                        "start" -> engine.startRouter()
                        "stop" -> {
                            if (engine.vpnRunning.get()) engine.requestVpnToggle(false)
                            engine.stopRouter()
                        }
                        "restart" -> {
                            engine.stopRouter()
                            engine.startRouter()
                        }
                        else -> throw IllegalArgumentException("Acción no válida")
                    }
                    sendJson(out, 200, JSONObject().put("ok", true))
                }

                "vpn_action" -> {
                    requirePost(method)
                    val act = input.optString("action", "")
                    when (act) {
                        "start" -> {
                            store.saveRouterSettings(JSONObject().put("auto_vpn", true))
                            engine.requestVpnToggle(true)
                        }
                        "stop" -> {
                            store.saveRouterSettings(JSONObject().put("auto_vpn", false))
                            engine.requestVpnToggle(false)
                        }
                        else -> throw IllegalArgumentException("Acción VPN no válida")
                    }
                    sendJson(out, 200, JSONObject().put("ok", true))
                }

                "router_save" -> {
                    requirePost(method)
                    val prev = store.loadRouterConfig()
                    val cfg = store.saveRouterSettings(input)
                    val watchKeys = listOf(
                        "listen_host", "socks_port", "http_port", "api_port", "cn_port", "global_target",
                        "proxy_mode", "sniffer", "disable_quic", "udp_proxy", "bypass_lan",
                        "common_ports_only", "common_ports", "dns_server", "custom_dns_bypass",
                        "overwrite_rules", "log_level", "proxy_auth_user", "proxy_auth_pass",
                        "wan_ac_black_ips", "wan_ac_black_ports", "custom_hosts",
                        "urltest_interval", "urltest_url"
                    )
                    val changed = watchKeys.any { prev.optString(it) != cfg.optString(it) }
                    if (prev.optInt("cn_port", 9090) != cfg.optInt("cn_port", 9090) ||
                        prev.optString("listen_host") != cfg.optString("listen_host")
                    ) {
                        engine.clashBridge.ensureRunning()
                    }
                    val reloaded = if (changed) engine.reloadRouterIfRunning() else false
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg).put("reloaded", reloaded))
                }

                "router_debug" -> {
                    val router = store.loadRouterConfig()
                    val rt = engine.getRouterRuntime(router)
                    val dbg = store.buildDebugSnapshot(engine.xray.cachedCoreVersion, rt)
                    sendJson(out, 200, JSONObject().put("ok", true).put("debug", dbg))
                }

                "router_backup_export" -> {
                    val bundle = store.exportFullBackup().toString(2).toByteArray(StandardCharsets.UTF_8)
                    sendRaw(out, 200, "application/json; charset=utf-8", bundle, "attachment; filename=\"openclash-android-backup.json\"")
                }

                "router_backup_restore" -> {
                    requirePost(method)
                    val raw = input.optString("backup_json", "")
                    if (raw.isBlank()) throw IllegalArgumentException("Falta el contenido JSON del backup")
                    store.restoreFullBackup(raw)
                    engine.clashBridge.ensureRunning()
                    val reloaded = engine.reloadRouterIfRunning()
                    sendJson(out, 200, JSONObject().put("ok", true).put("reloaded", reloaded))
                }

                "router_rule_save" -> {
                    requirePost(method)
                    val cfg = store.saveRouterRule(input)
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg).put("reloaded", engine.reloadRouterIfRunning()))
                }

                "router_rule_toggle" -> {
                    requirePost(method)
                    val cfg = store.toggleRouterRule(input.optString("id"), input.optBoolean("enabled", true))
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg).put("reloaded", engine.reloadRouterIfRunning()))
                }

                "router_rule_target" -> {
                    requirePost(method)
                    val cfg = store.setRouterRuleTarget(input.optString("id"), input.optString("target", "direct"))
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg).put("reloaded", engine.reloadRouterIfRunning()))
                }

                "router_rule_move" -> {
                    requirePost(method)
                    val cfg = store.moveRouterRule(input.optString("id"), input.optString("dir", "up"))
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg).put("reloaded", engine.reloadRouterIfRunning()))
                }

                "router_rule_delete" -> {
                    requirePost(method)
                    val cfg = store.deleteRouterRule(input.optString("id"))
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg).put("reloaded", engine.reloadRouterIfRunning()))
                }

                "router_test" -> {
                    requirePost(method)
                    val url = input.optString("url", "https://api.ipify.org?format=json").trim()
                    val r = engine.testRouter(url)
                    sendJson(out, 200, JSONObject().put("ok", true).put("result", r))
                }

                "router_group_save" -> {
                    requirePost(method)
                    val cfg = store.saveRouterGroup(input)
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg).put("reloaded", engine.reloadRouterIfRunning()))
                }

                "router_group_delete" -> {
                    requirePost(method)
                    val id = input.optString("id").ifEmpty { query["id"] ?: "" }
                    if (id.isEmpty()) throw IllegalArgumentException("Falta id del grupo")
                    val cfg = store.deleteRouterGroup(id)
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg).put("reloaded", engine.reloadRouterIfRunning()))
                }

                "router_network" -> {
                    val limit = (query["limit"]?.toIntOrNull() ?: 150).coerceIn(20, 150)
                    val ev = store.getRouterNetworkEvents(limit)
                    ev.put("ok", true)
                    sendJson(out, 200, ev)
                }

                "router_network_clear" -> {
                    requirePost(method)
                    store.clearRouterLogs()
                    sendJson(out, 200, JSONObject().put("ok", true))
                }

                "router_ping" -> {
                    requirePost(method)
                    val pings = store.pingAllTunnelsLatency()
                    sendJson(out, 200, JSONObject().put("ok", true).put("ping_cache", pings))
                }

                "router_myip" -> {
                    val info = store.getGatewayPublicIpInfo()
                    info.put("ok", true)
                    sendJson(out, 200, info)
                }

                "router_pac" -> {
                    val pac = store.buildGatewayPacScript(store.loadRouterConfig())
                    if (query["download"] == "1") {
                        sendRaw(out, 200, "application/x-ns-proxy-autoconfig; charset=utf-8", pac.toByteArray(StandardCharsets.UTF_8), "attachment; filename=\"openclash-android.pac\"")
                    } else {
                        sendJson(out, 200, JSONObject().put("ok", true).put("pac", pac))
                    }
                }

                "router_close_connections" -> {
                    requirePost(method)
                    val reloaded = engine.closeRouterConnections()
                    sendJson(out, 200, JSONObject().put("ok", true).put("reloaded", reloaded))
                }

                "router_rule_import_provider" -> {
                    requirePost(method)
                    val pid = input.optString("provider_id")
                    val target = input.optString("target")
                    val cfg = store.importRuleProviderRule(pid, target)
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg).put("reloaded", engine.reloadRouterIfRunning()))
                }

                "router_profile_apply_reyre" -> {
                    requirePost(method)
                    val cfg = store.applyReyreProfile(input.optString("template", "reyre-k"))
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg).put("reloaded", engine.reloadRouterIfRunning()))
                }

                "router_profile_save" -> {
                    requirePost(method)
                    val cfg = store.saveRouterProfile(input.optString("name"))
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg))
                }

                "router_profile_switch" -> {
                    requirePost(method)
                    val cfg = store.switchRouterProfile(input.optString("name"))
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg).put("reloaded", engine.reloadRouterIfRunning()))
                }

                "router_profile_delete" -> {
                    requirePost(method)
                    val cfg = store.deleteRouterProfile(input.optString("name"))
                    sendJson(out, 200, JSONObject().put("ok", true).put("router", cfg))
                }

                "router_config_raw" -> {
                    val router = store.loadRouterConfig()
                    val tunnels = store.loadTunnels()
                    sendJson(out, 200, JSONObject()
                        .put("ok", true)
                        .put("xray_config", RouterConfigEngine.buildRouterXrayConfig(router, tunnels))
                        .put("router_cfg", router))
                }

                "router_yaml_export" -> {
                    val rawScope = (query["scope"] ?: "full").lowercase()
                    val scope = if (rawScope in setOf("full", "servers", "rules")) rawScope else "full"
                    val yaml = YamlCodec.exportOpenClashYaml(
                        store.loadRouterConfig(),
                        store.loadTunnels(),
                        store.loadRuleProvidersAll(),
                        scope
                    )
                    if (query["download"] == "1") {
                        sendRaw(out, 200, "text/yaml; charset=utf-8", yaml.toByteArray(StandardCharsets.UTF_8), "attachment; filename=\"openclash-$scope.yaml\"")
                    } else {
                        sendJson(out, 200, JSONObject().put("ok", true).put("scope", scope).put("yaml", yaml))
                    }
                }

                "router_yaml_save" -> {
                    requirePost(method)
                    val rawScope = input.optString("scope", "full").lowercase()
                    val scope = if (rawScope in setOf("full", "servers", "rules")) rawScope else "full"
                    val yaml = input.optString("yaml", "")
                    val (newTunnels, newRouter, counts) = YamlCodec.importOpenClashYaml(
                        yaml,
                        scope,
                        store.loadTunnels(),
                        store.loadRouterConfig(),
                        store.loadRuleProvidersAll()
                    )
                    if (scope == "servers" || (scope == "full" && newTunnels.isNotEmpty())) {
                        store.writeTunnels(newTunnels)
                    }
                    store.writeRouterConfig(newRouter)
                    val reloaded = engine.reloadRouterIfRunning()
                    sendJson(out, 200, JSONObject()
                        .put("ok", true)
                        .put("router", newRouter)
                        .put("reloaded", reloaded)
                        .put("servers_saved", counts.first)
                        .put("rules_saved", counts.second))
                }

                else -> sendJson(out, 400, JSONObject().put("ok", false).put("error", "Endpoint no válido: $api"))
            }
        } catch (e: Exception) {
            sendJson(out, 400, JSONObject().put("ok", false).put("error", e.message ?: "Error interno"))
        }
    }

    private fun requirePost(method: String) {
        if (method != "POST") throw IllegalArgumentException("Método POST requerido")
    }

    private fun serveAsset(assetPath: String, out: OutputStream) {
        var clean = assetPath.replace("..", "").trimStart('/')
        if (clean.endsWith("/") || (!clean.substringAfterLast('/').contains('.') && clean.startsWith("web/ui/"))) {
            clean = clean.trimEnd('/') + "/index.html"
        }
        try {
            val bytes = context.assets.open(clean).use { it.readBytes() }
            val mime = when {
                clean.endsWith(".html") -> "text/html; charset=utf-8"
                clean.endsWith(".css") -> "text/css; charset=utf-8"
                clean.endsWith(".js") || clean.endsWith(".mjs") -> "application/javascript; charset=utf-8"
                clean.endsWith(".json") -> "application/json; charset=utf-8"
                clean.endsWith(".svg") -> "image/svg+xml"
                clean.endsWith(".png") -> "image/png"
                clean.endsWith(".ico") -> "image/x-icon"
                clean.endsWith(".webp") -> "image/webp"
                clean.endsWith(".woff2") -> "font/woff2"
                clean.endsWith(".woff") -> "font/woff"
                clean.endsWith(".ttf") -> "font/ttf"
                clean.endsWith(".wasm") -> "application/wasm"
                else -> "application/octet-stream"
            }
            sendRaw(out, 200, mime, bytes)
        } catch (_: Exception) {
            sendRaw(out, 404, "text/plain; charset=utf-8", "Not found".toByteArray(StandardCharsets.UTF_8))
        }
    }

    private fun sendJson(out: OutputStream, code: Int, json: JSONObject) {
        sendRaw(out, code, "application/json; charset=utf-8", json.toString().toByteArray(StandardCharsets.UTF_8))
    }

    private fun sendRaw(out: OutputStream, code: Int, contentType: String, body: ByteArray, contentDisp: String? = null) {
        val statusText = when (code) {
            200 -> "OK"
            400 -> "Bad Request"
            404 -> "Not Found"
            else -> "Error"
        }
        val sb = StringBuilder()
        sb.append("HTTP/1.1 $code $statusText\r\n")
        sb.append("Content-Type: $contentType\r\n")
        sb.append("Content-Length: ${body.size}\r\n")
        sb.append("Cache-Control: no-store\r\n")
        sb.append("Access-Control-Allow-Origin: *\r\n")
        if (contentDisp != null) sb.append("Content-Disposition: $contentDisp\r\n")
        sb.append("Connection: close\r\n\r\n")
        out.write(sb.toString().toByteArray(StandardCharsets.UTF_8))
        out.write(body)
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

    private fun parseQuery(q: String): Map<String, String> {
        val map = mutableMapOf<String, String>()
        if (q.isEmpty()) return map
        for (pair in q.split("&")) {
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val k = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8.name())
                val v = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8.name())
                map[k] = v
            } else if (pair.isNotEmpty()) {
                map[URLDecoder.decode(pair, StandardCharsets.UTF_8.name())] = ""
            }
        }
        return map
    }
}
