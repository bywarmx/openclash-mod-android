package com.bywzero.openclash

import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter

object YamlCodec {
    private val safeScalarRegex = Regex("""^[a-zA-Z0-9._/:@-]+$""")
    private val reservedWords = setOf("true", "false", "null", "yes", "no")
    private val idRegex = Regex("""^[a-zA-Z0-9_-]+$""")
    private val rng = SecureRandom()

    fun randomHexId(prefix: String): String {
        val bytes = ByteArray(4)
        rng.nextBytes(bytes)
        return prefix + bytes.joinToString("") { "%02x".format(it) }
    }

    fun yamlScalarStr(valAny: Any?): String {
        if (valAny is Boolean) return if (valAny) "true" else "false"
        if (valAny is Int || valAny is Long || valAny is Double || valAny is Float) return valAny.toString()
        val s = valAny?.toString() ?: ""
        if (s.isEmpty()) return "\"\""
        if (safeScalarRegex.matches(s) && s.lowercase() !in reservedWords) return s
        val escaped = s
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
        return "\"$escaped\""
    }

    private fun stripYamlInlineComment(line: String): String {
        var inSingle = false
        var inDouble = false
        var escaped = false
        for (i in line.indices) {
            val ch = line[i]
            if (escaped) {
                escaped = false
                continue
            }
            if (inDouble && ch == '\\') {
                escaped = true
                continue
            }
            if (!inSingle && ch == '"') {
                inDouble = !inDouble
            } else if (!inDouble && ch == '\'') {
                inSingle = !inSingle
            } else if (!inSingle && !inDouble && ch == '#') {
                if (i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t') {
                    return line.substring(0, i).trimEnd()
                }
            }
        }
        return line.trimEnd()
    }

    private fun parseYamlScalar(raw0: String): Any {
        val raw = raw0.trim()
        if (raw.isEmpty() || raw == "~" || raw.equals("null", ignoreCase = true)) return ""
        if (raw.equals("true", ignoreCase = true)) return true
        if (raw.equals("false", ignoreCase = true)) return false
        if (raw == "[]") return emptyList<Any>()
        if (Regex("""^-?\d+$""").matches(raw)) return raw.toIntOrNull() ?: raw
        if (raw.length >= 2 && raw.startsWith("\"") && raw.endsWith("\"")) {
            return raw.substring(1, raw.length - 1)
                .replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
        }
        if (raw.length >= 2 && raw.startsWith("'") && raw.endsWith("'")) {
            return raw.substring(1, raw.length - 1).replace("''", "'")
        }
        return raw
    }

    private fun splitYamlKeyVal(line: String): Pair<String, String>? {
        var inSingle = false
        var inDouble = false
        var escaped = false
        for (i in line.indices) {
            val ch = line[i]
            if (escaped) {
                escaped = false
                continue
            }
            if (inDouble && ch == '\\') {
                escaped = true
                continue
            }
            if (!inSingle && ch == '"') {
                inDouble = !inDouble
            } else if (!inDouble && ch == '\'') {
                inSingle = !inSingle
            } else if (!inSingle && !inDouble && ch == ':') {
                if (i + 1 == line.length || line[i + 1] == ' ' || line[i + 1] == '\t') {
                    val key = parseYamlScalar(line.substring(0, i)).toString().trim()
                    val rest = line.substring(i + 1).trimStart()
                    return Pair(key, rest)
                }
            }
        }
        return null
    }

    private data class YLine(val idx: Int, val indent: Int, val trim: String)

    private fun nextNonEmptyYamlLine(lines: List<String>, startIdx: Int): YLine? {
        var idx = startIdx
        while (idx < lines.size) {
            val clean = stripYamlInlineComment(lines[idx])
            val trimmed = clean.trimStart(' ')
            if (trimmed.isNotEmpty()) {
                val indent = clean.length - trimmed.length
                return YLine(idx, indent, trimmed)
            }
            idx++
        }
        return null
    }

    private class IntRef(var v: Int)

    private fun parseYamlBlock(lines: List<String>, idxRef: IntRef, expectedIndent: Int): Any {
        val peek = nextNonEmptyYamlLine(lines, idxRef.v) ?: return emptyMap<String, Any>()
        idxRef.v = peek.idx
        if (peek.indent < expectedIndent) return emptyMap<String, Any>()

        val firstIndent = peek.indent
        val isList = peek.trim == "-" || peek.trim.startsWith("- ")
        if (isList) {
            val list = mutableListOf<Any>()
            while (true) {
                val cur = nextNonEmptyYamlLine(lines, idxRef.v) ?: break
                if (cur.indent < firstIndent || (cur.indent == firstIndent && cur.trim != "-" && !cur.trim.startsWith("- "))) {
                    break
                }
                if (cur.indent > firstIndent) {
                    throw IllegalArgumentException("Indentación YAML inválida en la línea ${cur.idx + 1}")
                }
                idxRef.v = cur.idx + 1
                val rest = if (cur.trim == "-") "" else cur.trim.substring(1).trimStart()
                val kv = if (rest.isNotEmpty()) splitYamlKeyVal(rest) else null
                if (kv != null) {
                    val item = linkedMapOf<String, Any>()
                    val itemIndent = cur.indent + 2
                    val (k, vRaw) = kv
                    if (vRaw.isEmpty()) {
                        val nxt = nextNonEmptyYamlLine(lines, idxRef.v)
                        if (nxt != null && (nxt.indent > itemIndent || (nxt.indent == itemIndent && (nxt.trim == "-" || nxt.trim.startsWith("- "))))) {
                            item[k] = parseYamlBlock(lines, idxRef, nxt.indent)
                        } else {
                            item[k] = emptyList<Any>()
                        }
                    } else {
                        item[k] = parseYamlScalar(vRaw)
                    }
                    while (true) {
                        val nxt = nextNonEmptyYamlLine(lines, idxRef.v) ?: break
                        if (nxt.indent < itemIndent || (nxt.indent == firstIndent && (nxt.trim == "-" || nxt.trim.startsWith("- ")))) {
                            break
                        }
                        val nKv = splitYamlKeyVal(nxt.trim)
                            ?: throw IllegalArgumentException("Se esperaba clave YAML válida en la línea ${nxt.idx + 1}")
                        idxRef.v = nxt.idx + 1
                        val (nk, nvRaw) = nKv
                        if (nvRaw.isEmpty()) {
                            val sub = nextNonEmptyYamlLine(lines, idxRef.v)
                            if (sub != null && (sub.indent > nxt.indent || (sub.indent == nxt.indent && (sub.trim == "-" || sub.trim.startsWith("- "))))) {
                                item[nk] = parseYamlBlock(lines, idxRef, sub.indent)
                            } else {
                                item[nk] = emptyList<Any>()
                            }
                        } else {
                            item[nk] = parseYamlScalar(nvRaw)
                        }
                    }
                    list.add(item)
                } else if (rest.isEmpty()) {
                    val sub = nextNonEmptyYamlLine(lines, idxRef.v)
                    if (sub != null && sub.indent > cur.indent) {
                        list.add(parseYamlBlock(lines, idxRef, sub.indent))
                    } else {
                        list.add("")
                    }
                } else {
                    list.add(parseYamlScalar(rest))
                }
            }
            return list
        }

        val map = linkedMapOf<String, Any>()
        while (true) {
            val cur = nextNonEmptyYamlLine(lines, idxRef.v) ?: break
            if (cur.indent < firstIndent || cur.trim == "-" || cur.trim.startsWith("- ")) break
            if (cur.indent > firstIndent) {
                throw IllegalArgumentException("Indentación YAML inesperada en la línea ${cur.idx + 1}")
            }
            val kv = splitYamlKeyVal(cur.trim)
                ?: throw IllegalArgumentException("Sintaxis YAML inválida en la línea ${cur.idx + 1}: ${cur.trim}")
            idxRef.v = cur.idx + 1
            val (k, vRaw) = kv
            if (vRaw.isEmpty()) {
                val nxt = nextNonEmptyYamlLine(lines, idxRef.v)
                if (nxt != null && (nxt.indent > cur.indent || (nxt.indent == cur.indent && (nxt.trim == "-" || nxt.trim.startsWith("- "))))) {
                    map[k] = parseYamlBlock(lines, idxRef, nxt.indent)
                } else {
                    map[k] = emptyList<Any>()
                }
            } else {
                map[k] = parseYamlScalar(vRaw)
            }
        }
        return map
    }

    @Suppress("UNCHECKED_CAST")
    fun parseSimpleYaml(yamlText: String): Map<String, Any> {
        val norm = yamlText.replace("\r\n", "\n").replace("\r", "\n")
        val lines = norm.split("\n")
        val res = parseYamlBlock(lines, IntRef(0), 0)
        return (res as? Map<String, Any>) ?: emptyMap()
    }

    fun exportOpenClashYaml(
        router: JSONObject,
        tunnels: List<JSONObject>,
        providers: Map<String, JSONObject>,
        scope: String = "full"
    ): String {
        val tById = tunnels.associateBy { it.optString("id") }
        val gById = mutableMapOf<String, JSONObject>()
        val groupsArr = router.optJSONArray("groups") ?: JSONArray()
        for (i in 0 until groupsArr.length()) {
            groupsArr.optJSONObject(i)?.let { gById[it.optString("id")] = it }
        }

        val lines = mutableListOf(
            "# OpenClash Mod YAML (${router.optString("active_profile", "default")}) — Editable para Servidores y Reglas"
        )

        if (scope == "full" || scope == "rules") {
            lines.add("proxy-mode: " + yamlScalarStr(router.optString("proxy_mode", "rule")))
            lines.add("sniffer: " + yamlScalarStr(router.optBoolean("sniffer", true)))
            lines.add("disable-quic: " + yamlScalarStr(router.optBoolean("disable_quic", false)))
            val gt = router.optString("global_target", "direct")
            val gtLabel = gById[gt]?.optString("name") ?: tById[gt]?.optString("name") ?: gt
            lines.add("global-target: " + yamlScalarStr(gtLabel))
        }

        if (scope == "full" || scope == "servers") {
            lines.add("")
            lines.add("proxies:")
            if (tunnels.isEmpty()) {
                lines.add("  []")
            } else {
                for (t in tunnels) {
                    val type = t.optString("type", "ssh")
                    lines.add("  - id: " + yamlScalarStr(t.optString("id")))
                    lines.add("    name: " + yamlScalarStr(t.optString("name")))
                    lines.add("    type: " + yamlScalarStr(if (type == "xray") t.optString("proto", "xray") else "ssh"))
                    lines.add("    listen-host: " + yamlScalarStr(t.optString("listen_host", "127.0.0.1")))
                    lines.add("    listen-port: " + t.optInt("listen_port", 1080))
                    lines.add("    auto-reconnect: " + yamlScalarStr(t.optBoolean("auto_reconnect", true)))
                    if (type == "ssh") {
                        lines.add("    server: " + yamlScalarStr(t.optString("ssh_host")))
                        lines.add("    port: " + t.optInt("ssh_port", 22))
                        lines.add("    username: " + yamlScalarStr(t.optString("ssh_user")))
                        lines.add("    password: " + yamlScalarStr(t.optString("ssh_pass")))
                    } else {
                        lines.add("    uri: " + yamlScalarStr(t.optString("uri")))
                    }
                    val notes = t.optString("notes", "")
                    if (notes.isNotEmpty()) lines.add("    notes: " + yamlScalarStr(notes))
                }
            }
        }

        if (scope == "full" || scope == "rules") {
            lines.add("")
            lines.add("proxy-groups:")
            if (groupsArr.length() == 0) {
                lines.add("  []")
            } else {
                for (i in 0 until groupsArr.length()) {
                    val g = groupsArr.optJSONObject(i) ?: continue
                    lines.add("  - id: " + yamlScalarStr(g.optString("id")))
                    lines.add("    name: " + yamlScalarStr(g.optString("name")))
                    val gType = if (g.optString("type", "failover") == "load_balance") "load-balance" else "failover"
                    lines.add("    type: " + yamlScalarStr(gType))
                    lines.add("    fallback: " + yamlScalarStr(g.optString("fallback", "direct")))
                    lines.add("    members:")
                    val mem = g.optJSONArray("members") ?: JSONArray()
                    for (j in 0 until mem.length()) {
                        val mid = mem.optString(j)
                        val mName = tById[mid]?.optString("name") ?: mid
                        lines.add("      - " + yamlScalarStr(mName))
                    }
                }
            }

            lines.add("")
            lines.add("rules:")
            val rulesArr = router.optJSONArray("rules") ?: JSONArray()
            if (rulesArr.length() == 0) {
                lines.add("  []")
            } else {
                for (i in 0 until rulesArr.length()) {
                    val r = rulesArr.optJSONObject(i) ?: continue
                    lines.add("  - id: " + yamlScalarStr(r.optString("id")))
                    lines.add("    name: " + yamlScalarStr(r.optString("name")))
                    lines.add("    enabled: " + yamlScalarStr(r.optBoolean("enabled", true)))
                    lines.add("    match-type: " + yamlScalarStr(r.optString("match_type", "domain")))
                    val rtgt = r.optString("target", "direct")
                    val rLabel = gById[rtgt]?.optString("name") ?: tById[rtgt]?.optString("name") ?: rtgt
                    lines.add("    target: " + yamlScalarStr(rLabel))
                    val pid = r.optString("provider_id", "")
                    val pats = r.optJSONArray("patterns") ?: JSONArray()
                    val provPats = providers[pid]?.optJSONArray("patterns")
                    if (pid.isNotEmpty() && provPats != null && pats.length() == provPats.length()) {
                        lines.add("    provider: " + yamlScalarStr(pid) + " # ${pats.length()} patrones")
                    } else {
                        lines.add("    patterns:")
                        for (j in 0 until pats.length()) {
                            lines.add("      - " + yamlScalarStr(pats.optString(j)))
                        }
                    }
                }
            }
        }
        return lines.joinToString("\n") + "\n"
    }

    private fun truthy(v: Any?, default: Boolean = false): Boolean = when (v) {
        null -> default
        is Boolean -> v
        is Number -> v.toInt() != 0
        is String -> v.isNotBlank() && v != "0" && !v.equals("false", ignoreCase = true)
        is Collection<*> -> v.isNotEmpty()
        else -> true
    }

    @Suppress("UNCHECKED_CAST")
    fun importOpenClashYaml(
        yamlText: String,
        scope: String,
        existingTunnels: List<JSONObject>,
        existingRouter: JSONObject,
        providers: Map<String, JSONObject>
    ): Triple<List<JSONObject>, JSONObject, Pair<Int, Int>> {
        val doc = parseSimpleYaml(yamlText)
        val applyServers = (scope == "servers") || (scope == "full" && doc.containsKey("proxies"))
        val applyRules = (scope == "rules") || (scope == "full" && (
            doc.containsKey("rules") ||
                doc.containsKey("proxy-groups") ||
                doc.containsKey("proxy-mode") ||
                doc.containsKey("global-target")
            ))
        if (!applyServers && !applyRules) {
            throw IllegalArgumentException("No se encontraron secciones proxies, proxy-groups ni rules en el YAML")
        }

        val now = OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME)
        val oldById = existingTunnels.associateBy { it.optString("id") }
        val router = JSONObject(existingRouter.toString())
        var tunnels = existingTunnels

        if (applyServers) {
            val rawProxies = doc["proxies"] as? List<*>
                ?: throw IllegalArgumentException("Falta la lista proxies: en el YAML")
            val newTunnels = mutableListOf<JSONObject>()
            val usedPorts = mutableSetOf<String>()
            for ((idx, rawItem) in rawProxies.withIndex()) {
                val item = rawItem as? Map<String, Any>
                    ?: throw IllegalArgumentException("Entrada de servidor inválida en proxies[$idx]")
                var id = item["id"]?.toString()?.trim() ?: ""
                val rawType = (item["type"]?.toString() ?: "ssh").trim().lowercase()
                val type = if (rawType == "ssh") "ssh" else "xray"
                var name = item["name"]?.toString()?.trim() ?: ""
                val listenHost = (item["listen-host"] ?: item["listen_host"] ?: "127.0.0.1").toString().trim()
                val listenPort = ((item["listen-port"] ?: item["listen_port"] ?: (1080 + idx)).toString().toIntOrNull()) ?: (1080 + idx)
                val autoReconn = if (item.containsKey("auto-reconnect")) truthy(item["auto-reconnect"], true)
                else if (item.containsKey("auto_reconnect")) truthy(item["auto_reconnect"], true)
                else true
                val notes = item["notes"]?.toString()?.trim() ?: ""

                if (!RouterConfigEngine.isValidIp(listenHost)) {
                    throw IllegalArgumentException("IP de escucha inválida en proxy #${idx + 1}")
                }
                if (listenPort !in 1024..65535) {
                    throw IllegalArgumentException("Puerto local inválido ($listenPort) en proxy #${idx + 1}")
                }
                if (router.optString("listen_host") == listenHost &&
                    (router.optInt("socks_port") == listenPort || (router.optInt("http_port") > 0 && router.optInt("http_port") == listenPort))
                ) {
                    throw IllegalArgumentException("El puerto $listenHost:$listenPort está reservado por OpenClash Gateway")
                }
                val portKey = "$listenHost:$listenPort"
                if (!usedPorts.add(portKey)) {
                    throw IllegalArgumentException("Puerto local duplicado en YAML: $portKey")
                }

                if (id.isEmpty() || !idRegex.matches(id)) id = randomHexId("tun-")
                val prev = oldById[id]
                val entry = JSONObject()
                    .put("id", id)
                    .put("type", type)
                    .put("name", name)
                    .put("listen_host", listenHost)
                    .put("listen_port", listenPort)
                    .put("auto_reconnect", autoReconn)
                    .put("desired_state", prev?.optString("desired_state", "stopped") ?: "stopped")
                    .put("notes", notes)
                    .put("created_at", prev?.optString("created_at", now) ?: now)
                    .put("updated_at", now)

                if (type == "ssh") {
                    val sshHost = (item["server"] ?: item["ssh_host"] ?: "").toString().trim()
                    val sshPort = ((item["port"] ?: item["ssh_port"] ?: 22).toString().toIntOrNull()) ?: 22
                    val sshUser = (item["username"] ?: item["ssh_user"] ?: "").toString().trim()
                    val sshPass = (item["password"] ?: item["ssh_pass"] ?: "").toString()
                    if (sshHost.isEmpty() || sshUser.isEmpty() || sshPass.isEmpty()) {
                        throw IllegalArgumentException("Falta server/username/password en SSH proxy '${name.ifEmpty { id }}'")
                    }
                    if (name.isEmpty()) name = sshHost
                    entry.put("name", name)
                        .put("ssh_host", sshHost)
                        .put("ssh_port", sshPort)
                        .put("ssh_user", sshUser)
                        .put("ssh_pass", sshPass)
                } else {
                    var uri = (item["uri"] ?: "").toString().trim()
                    if (uri.isEmpty() && item.containsKey("server")) {
                        val clashJson = JSONObject()
                        clashJson.put("protocol", rawType)
                        clashJson.put("address", item["server"]?.toString() ?: "")
                        clashJson.put("port", (item["port"]?.toString()?.toIntOrNull()) ?: 443)
                        val uuidOrPass = (item["uuid"] ?: item["password"] ?: item["id"] ?: "").toString()
                        clashJson.put("id", uuidOrPass)
                        item["flow"]?.toString()?.takeIf { it.isNotEmpty() }?.let { clashJson.put("flow", it) }
                        val net = (item["network"] ?: "tcp").toString().lowercase()
                        clashJson.put("network", net)
                        val hasReality = item["reality-opts"] is Map<*, *>
                        val tlsOn = truthy(item["tls"], rawType == "trojan")
                        val sec = when {
                            hasReality -> "reality"
                            tlsOn -> "tls"
                            else -> "none"
                        }
                        clashJson.put("security", sec)
                        val sni = (item["servername"] ?: item["sni"] ?: "").toString()
                        if (sni.isNotEmpty()) clashJson.put("sni", sni)
                        item["client-fingerprint"]?.toString()?.let { clashJson.put("fp", it) }
                        if (truthy(item["skip-cert-verify"], false)) clashJson.put("allowInsecure", true)
                        (item["ws-opts"] as? Map<*, *>)?.let { ws ->
                            ws["path"]?.toString()?.let { clashJson.put("path", it) }
                            (ws["headers"] as? Map<*, *>)?.get("Host")?.toString()?.let { clashJson.put("host", it) }
                        }
                        (item["grpc-opts"] as? Map<*, *>)?.let { gr ->
                            gr["grpc-service-name"]?.toString()?.let { clashJson.put("serviceName", it) }
                        }
                        (item["reality-opts"] as? Map<*, *>)?.let { rl ->
                            rl["public-key"]?.toString()?.let { clashJson.put("pbk", it) }
                            rl["short-id"]?.toString()?.let { clashJson.put("sid", it) }
                        }
                        uri = clashJson.toString()
                    }
                    val p = XrayParser.parseXrayUri(uri)
                    if (name.isEmpty()) name = p.name.ifEmpty { p.host }
                    entry.put("name", name)
                        .put("uri", uri)
                        .put("proto", p.proto)
                        .put("remote_label", p.label)
                }
                newTunnels.add(entry)
            }
            tunnels = newTunnels
        }

        val tunnelValidIds = tunnels.map { it.optString("id") }.toSet()
        val tunnelIdByName = tunnels.associate { it.optString("name").trim().lowercase() to it.optString("id") }

        fun resolveServerId(ref0: String): String {
            val ref = ref0.trim()
            if (ref in tunnelValidIds) return ref
            tunnelIdByName[ref.lowercase()]?.let { return it }
            throw IllegalArgumentException("Servidor no encontrado en YAML: '$ref'")
        }

        if (applyRules) {
            if (doc.containsKey("proxy-mode")) {
                val pm = doc["proxy-mode"].toString().trim().lowercase()
                if (pm !in setOf("rule", "global", "direct")) {
                    throw IllegalArgumentException("proxy-mode inválido: $pm")
                }
                router.put("proxy_mode", pm)
            }
            if (doc.containsKey("sniffer")) router.put("sniffer", truthy(doc["sniffer"], true))
            if (doc.containsKey("disable-quic")) router.put("disable_quic", truthy(doc["disable-quic"], false))

            if (doc.containsKey("proxy-groups")) {
                val rawGroups = doc["proxy-groups"] as? List<*>
                    ?: throw IllegalArgumentException("proxy-groups debe ser una lista YAML")
                val groupsArr = JSONArray()
                for ((gi, rawG) in rawGroups.withIndex()) {
                    val gItem = rawG as? Map<String, Any>
                        ?: throw IllegalArgumentException("Grupo inválido en proxy-groups[$gi]")
                    var gid = gItem["id"]?.toString()?.trim() ?: ""
                    if (gid.isEmpty() || !idRegex.matches(gid)) gid = randomHexId("grp-")
                    val gName = (gItem["name"]?.toString()?.trim() ?: "").ifEmpty { gid }
                    val rawGType = (gItem["type"]?.toString() ?: "failover").trim().lowercase()
                    val gType = if (rawGType in setOf("load-balance", "load_balance")) "load_balance" else "failover"
                    val fbRaw = (gItem["fallback"]?.toString() ?: "direct").trim().lowercase()
                    val fb = if (fbRaw in setOf("direct", "block")) fbRaw else "direct"
                    val rawMembers = (gItem["members"] ?: gItem["proxies"]) as? List<*> ?: emptyList<Any>()
                    val members = linkedSetOf<String>()
                    for (mRef in rawMembers) {
                        members.add(resolveServerId(mRef?.toString() ?: ""))
                    }
                    if (members.isEmpty()) {
                        throw IllegalArgumentException("El grupo '$gName' debe tener al menos un miembro en members:")
                    }
                    groupsArr.put(
                        JSONObject()
                            .put("id", gid)
                            .put("name", gName)
                            .put("type", gType)
                            .put("members", JSONArray(members.toList()))
                            .put("fallback", fb)
                    )
                }
                router.put("groups", groupsArr)
            }

            val groupValidIds = mutableSetOf<String>()
            val groupIdByName = mutableMapOf<String, String>()
            val curGroups = router.optJSONArray("groups") ?: JSONArray()
            for (i in 0 until curGroups.length()) {
                val g = curGroups.optJSONObject(i) ?: continue
                val gid = g.optString("id")
                groupValidIds.add(gid)
                groupIdByName[g.optString("name").trim().lowercase()] = gid
            }

            fun resolveAnyTarget(ref0: String): String {
                val ref = ref0.trim()
                val lk = ref.lowercase()
                if (lk.isEmpty() || lk == "direct" || lk == "directo") return "direct"
                if (lk == "block" || lk == "reject" || lk == "bloquear") return "block"
                if (ref in groupValidIds || ref in tunnelValidIds) return ref
                groupIdByName[lk]?.let { return it }
                tunnelIdByName[lk]?.let { return it }
                throw IllegalArgumentException("Destino no encontrado en YAML: '$ref'")
            }

            if (doc.containsKey("global-target")) {
                router.put("global_target", resolveAnyTarget(doc["global-target"].toString()))
            } else {
                val gt = router.optString("global_target", "direct")
                if (gt !in groupValidIds && gt !in tunnelValidIds && gt !in setOf("direct", "block")) {
                    router.put("global_target", "direct")
                }
            }

            if (doc.containsKey("rules")) {
                val rawRules = doc["rules"] as? List<*>
                    ?: throw IllegalArgumentException("rules: debe ser una lista YAML")
                val rulesArr = JSONArray()
                for ((ri, rawR) in rawRules.withIndex()) {
                    if (rawR is String) {
                        val parts = rawR.split(",").map { it.trim() }
                        if (parts.size >= 3) {
                            val clashEntry = RouterConfigEngine.parseClashPatternEntry("${parts[0]},${parts[1]}")
                            if (clashEntry != null) {
                                rulesArr.put(
                                    JSONObject()
                                        .put("id", randomHexId("rule-"))
                                        .put("name", parts[1])
                                        .put("match_type", "clash")
                                        .put("patterns", JSONArray().put(clashEntry))
                                        .put("target", resolveAnyTarget(parts[2]))
                                        .put("enabled", true)
                                )
                            }
                        }
                        continue
                    }
                    val rItem = rawR as? Map<String, Any>
                        ?: throw IllegalArgumentException("Regla inválida en rules[$ri]")
                    var rid = rItem["id"]?.toString()?.trim() ?: ""
                    if (rid.isEmpty() || !idRegex.matches(rid)) rid = randomHexId("rule-")
                    var rName = rItem["name"]?.toString()?.trim() ?: ""
                    val rEn = truthy(rItem["enabled"], true)
                    var rMt = (rItem["match-type"] ?: rItem["match_type"] ?: "domain").toString().trim().lowercase()
                    val rTgt = resolveAnyTarget((rItem["target"] ?: "direct").toString())
                    var pid = rItem["provider"]?.toString()?.trim() ?: ""

                    val patternsList: List<String>
                    if (pid.isNotEmpty() && providers.containsKey(pid)) {
                        rMt = "clash"
                        val prov = providers[pid]!!
                        val arr = prov.optJSONArray("patterns") ?: JSONArray()
                        patternsList = (0 until arr.length()).map { arr.optString(it) }
                        if (rName.isEmpty()) {
                            rName = (prov.optString("emoji") + " " + prov.optString("short_name", pid)).trim()
                        }
                    } else {
                        if (rMt !in setOf("domain", "full", "keyword", "ip", "clash")) {
                            throw IllegalArgumentException("match-type inválido '$rMt' en regla '${rName.ifEmpty { rid }}'")
                        }
                        val rawPats = rItem["patterns"]
                        val rawStr = when (rawPats) {
                            is List<*> -> rawPats.joinToString("\n") { it?.toString() ?: "" }
                            null -> ""
                            else -> rawPats.toString()
                        }
                        patternsList = RouterConfigEngine.parseRulePatterns(rawStr, rMt)
                        pid = ""
                        if (rName.isEmpty()) rName = patternsList.first()
                    }
                    val entryRule = JSONObject()
                        .put("id", rid)
                        .put("name", rName)
                        .put("match_type", rMt)
                        .put("patterns", JSONArray(patternsList))
                        .put("target", rTgt)
                        .put("enabled", rEn)
                    if (pid.isNotEmpty()) entryRule.put("provider_id", pid)
                    rulesArr.put(entryRule)
                }
                router.put("rules", RouterConfigEngine.sortRouterRules(rulesArr))
            }
            router.put("updated_at", now)
        }

        val rulesCount = (router.optJSONArray("rules")?.length()) ?: 0
        return Triple(tunnels, router, Pair(tunnels.size, rulesCount))
    }
}
