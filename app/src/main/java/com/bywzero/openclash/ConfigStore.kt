package com.bywzero.openclash

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class ConfigStore(private val context: Context) {
    private val lock = Any()
    private val dataDir = File(context.filesDir, "data").apply { mkdirs() }
    private val logsDir = File(dataDir, "logs").apply { mkdirs() }
    private val configsDir = File(dataDir, "configs").apply { mkdirs() }

    private val tunnelsFile = File(dataDir, "tunnels.json")
    private val routerFile = File(dataDir, "router.json")
    private val profilesFile = File(dataDir, "profiles.json")
    private val pingCacheFile = File(dataDir, "ping_cache.json")
    private val providersFile = File(dataDir, "rule_providers.json")

    private val logTsFmt = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")

    init {
        ensureRuleProviders()
        ensureDefaults()
    }

    private fun ensureRuleProviders() {
        if (!providersFile.exists() || providersFile.length() < 100) {
            runCatching {
                context.assets.open("web/rule_providers.json").use { inp ->
                    providersFile.writeBytes(inp.readBytes())
                }
            }
        }
    }

    private fun ensureDefaults() {
        synchronized(lock) {
            if (!tunnelsFile.exists()) {
                tunnelsFile.writeText("[]", StandardCharsets.UTF_8)
            }
            if (!routerFile.exists()) {
                routerFile.writeText(RouterConfigEngine.defaultRouterConfig().toString(2), StandardCharsets.UTF_8)
            }
        }
    }

    fun configsDir(): File = configsDir
    fun dataDir(): File = dataDir

    fun logFile(id: String): File {
        val safe = id.replace(Regex("""[^a-zA-Z0-9_-]"""), "")
        return File(logsDir, "tunnel_$safe.log")
    }

    fun appendTunnelLog(id: String, msg: String) {
        val f = logFile(id)
        val ts = LocalDateTime.now().format(logTsFmt)
        val line = "[$ts] $msg\n"
        synchronized(logsDir) {
            f.appendText(line, StandardCharsets.UTF_8)
            if (f.length() > 384 * 1024) {
                val lines = f.readLines(StandardCharsets.UTF_8)
                val tail = if (lines.size > 1200) lines.takeLast(1200) else lines
                f.writeText(tail.joinToString("\n") + "\n", StandardCharsets.UTF_8)
            }
        }
    }

    fun readTunnelLogs(id: String, tailLines: Int = 250): List<String> {
        val f = logFile(id)
        if (!f.exists()) return emptyList()
        synchronized(logsDir) {
            val lines = f.readLines(StandardCharsets.UTF_8)
            return if (lines.size > tailLines) lines.takeLast(tailLines) else lines
        }
    }

    fun clearRouterLogs() {
        synchronized(logsDir) {
            logFile(RouterConfigEngine.ROUTER_ID).writeText("", StandardCharsets.UTF_8)
        }
    }

    fun loadTunnels(): List<JSONObject> = synchronized(lock) {
        val raw = runCatching { tunnelsFile.readText(StandardCharsets.UTF_8) }.getOrDefault("[]")
        val arr = runCatching { JSONArray(raw) }.getOrElse { JSONArray() }
        (0 until arr.length()).mapNotNull { arr.optJSONObject(it) }
    }

    fun writeTunnels(tunnels: List<JSONObject>) = synchronized(lock) {
        val arr = JSONArray()
        tunnels.forEach { arr.put(it) }
        tunnelsFile.writeText(arr.toString(2), StandardCharsets.UTF_8)
    }

    fun findTunnel(id: String): JSONObject? = loadTunnels().firstOrNull { it.optString("id") == id }

    fun setTunnelDesiredState(id: String, state: String) = synchronized(lock) {
        val list = loadTunnels().map { JSONObject(it.toString()) }
        list.forEach {
            if (it.optString("id") == id) it.put("desired_state", state)
        }
        writeTunnels(list)
    }

    fun loadRouterConfig(): JSONObject = synchronized(lock) {
        val def = RouterConfigEngine.defaultRouterConfig()
        if (!routerFile.exists()) {
            writeRouterConfig(def)
            return@synchronized runCatching { applyReyreProfile("reyre-s") }.getOrElse { def }
        }
        val raw = runCatching { routerFile.readText(StandardCharsets.UTF_8) }.getOrDefault("")
        val parsed = runCatching { JSONObject(raw) }.getOrNull() ?: return@synchronized def
        for (k in def.keys()) {
            if (!parsed.has(k)) parsed.put(k, def.get(k))
        }
        parsed.put("rules", RouterConfigEngine.sortRouterRules(parsed.optJSONArray("rules") ?: JSONArray()))
        parsed
    }

    fun writeRouterConfig(cfg: JSONObject) = synchronized(lock) {
        val copy = JSONObject(cfg.toString())
        copy.put("rules", RouterConfigEngine.sortRouterRules(copy.optJSONArray("rules") ?: JSONArray()))
        routerFile.writeText(copy.toString(2), StandardCharsets.UTF_8)
    }

    fun setRouterDesiredState(state: String) = synchronized(lock) {
        val cfg = loadRouterConfig()
        cfg.put("desired_state", state)
        writeRouterConfig(cfg)
    }

    fun loadRuleProvidersAll(): Map<String, JSONObject> {
        ensureRuleProviders()
        val raw = runCatching { providersFile.readText(StandardCharsets.UTF_8) }.getOrDefault("{}")
        val obj = runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
        val out = linkedMapOf<String, JSONObject>()
        for (k in obj.keys()) {
            obj.optJSONObject(k)?.let { out[k] = it }
        }
        return out
    }

    fun loadRuleProvidersMeta(): JSONArray {
        val all = loadRuleProvidersAll()
        val out = JSONArray()
        for ((k, p) in all) {
            out.put(
                JSONObject()
                    .put("id", k)
                    .put("name", p.optString("name", k))
                    .put("short_name", p.optString("short_name", k))
                    .put("emoji", p.optString("emoji", ""))
                    .put("default_target", p.optString("default_target", "failover"))
                    .put("count", p.optJSONArray("patterns")?.length() ?: 0)
            )
        }
        return out
    }

    fun sanitizeTunnelInput(input: JSONObject, rawExistingId: String?): JSONObject = synchronized(lock) {
        val existingId = rawExistingId?.trim()?.takeIf { it.isNotEmpty() && !it.equals("null", ignoreCase = true) }
        val type = input.optString("type", "ssh").trim().lowercase()
        if (type !in setOf("ssh", "xray")) throw IllegalArgumentException("Tipo de túnel inválido")

        var name = input.optString("name", "").trim()
        val listenHost = input.optString("listen_host", "127.0.0.1").trim()
        val listenPort = input.optInt("listen_port", 1080)
        val autoReconn = input.optBoolean("auto_reconnect", false)
        val notes = input.optString("notes", "").trim()

        if (!RouterConfigEngine.isValidIp(listenHost)) {
            throw IllegalArgumentException("IP de escucha local inválida (ej. 127.0.0.1)")
        }
        if (listenPort !in 1024..65535) {
            throw IllegalArgumentException("Puerto local SOCKS5 inválido (1024-65535)")
        }

        val router = loadRouterConfig()
        if (router.optString("listen_host") == listenHost &&
            (router.optInt("socks_port") == listenPort || (router.optInt("http_port") > 0 && router.optInt("http_port") == listenPort))
        ) {
            throw IllegalArgumentException("El puerto local $listenHost:$listenPort está reservado por el Router OpenClash")
        }

        val tunnels = loadTunnels().map { JSONObject(it.toString()) }.toMutableList()
        for (t in tunnels) {
            if (t.optString("id") != existingId &&
                t.optString("listen_host") == listenHost &&
                t.optInt("listen_port") == listenPort
            ) {
                throw IllegalArgumentException("El puerto local $listenHost:$listenPort ya está asignado al túnel '${t.optString("name")}'")
            }
        }

        val now = OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME)

        if (!existingId.isNullOrEmpty()) {
            val idx = tunnels.indexOfFirst { it.optString("id") == existingId }
            if (idx < 0) throw RuntimeException("Túnel no encontrado")
            val t = tunnels[idx]
            t.put("type", type)
            t.put("listen_host", listenHost)
            t.put("listen_port", listenPort)
            t.put("auto_reconnect", autoReconn)
            t.put("notes", notes)
            t.put("updated_at", now)

            if (type == "ssh") {
                val sshHost = input.optString("ssh_host", "").trim()
                val sshPort = input.optInt("ssh_port", 22)
                val sshUser = input.optString("ssh_user", "").trim()
                val sshPass = input.optString("ssh_pass", "")
                if (name.isEmpty()) name = sshHost
                if (!Regex("""^[a-zA-Z0-9._:-]+$""").matches(sshHost)) throw IllegalArgumentException("Host SSH inválido")
                if (sshPort !in 1..65535) throw IllegalArgumentException("Puerto SSH inválido (1-65535)")
                if (sshUser.isEmpty() || sshUser.any { it.isWhitespace() }) throw IllegalArgumentException("Usuario SSH inválido")
                t.put("name", name.ifEmpty { t.optString("name", "Tunnel") })
                t.put("ssh_host", sshHost)
                t.put("ssh_port", sshPort)
                t.put("ssh_user", sshUser)
                if (sshPass.isNotEmpty()) {
                    t.put("ssh_pass", sshPass)
                } else if (t.optString("ssh_pass", "").isEmpty()) {
                    throw IllegalArgumentException("La contraseña SSH es obligatoria")
                }
                t.remove("uri"); t.remove("proto"); t.remove("remote_label")
            } else {
                val uri = input.optString("uri", "").trim()
                if (uri.isNotEmpty()) {
                    val p = XrayParser.parseXrayUri(uri)
                    if (name.isEmpty()) name = p.name.ifEmpty { p.host }
                    t.put("uri", uri)
                    t.put("proto", p.proto)
                    t.put("remote_label", p.label)
                } else if (t.optString("uri", "").isEmpty()) {
                    throw IllegalArgumentException("La URI o JSON Xray es obligatorio")
                }
                t.put("name", name.ifEmpty { t.optString("name", "Tunnel") })
                t.remove("ssh_host"); t.remove("ssh_port"); t.remove("ssh_user"); t.remove("ssh_pass")
            }
            writeTunnels(tunnels)
            return@synchronized t
        }

        val id = YamlCodec.randomHexId("tun-")
        val saved = JSONObject()
            .put("id", id)
            .put("type", type)
            .put("listen_host", listenHost)
            .put("listen_port", listenPort)
            .put("auto_reconnect", autoReconn)
            .put("desired_state", "stopped")
            .put("notes", notes)
            .put("created_at", now)
            .put("updated_at", now)

        if (type == "ssh") {
            val sshHost = input.optString("ssh_host", "").trim()
            val sshPort = input.optInt("ssh_port", 22)
            val sshUser = input.optString("ssh_user", "").trim()
            val sshPass = input.optString("ssh_pass", "")
            if (name.isEmpty()) name = sshHost
            if (!Regex("""^[a-zA-Z0-9._:-]+$""").matches(sshHost)) throw IllegalArgumentException("Host SSH inválido")
            if (sshPort !in 1..65535) throw IllegalArgumentException("Puerto SSH inválido (1-65535)")
            if (sshUser.isEmpty() || sshUser.any { it.isWhitespace() }) throw IllegalArgumentException("Usuario SSH inválido")
            if (sshPass.isEmpty()) throw IllegalArgumentException("La contraseña SSH es obligatoria")
            saved.put("name", name)
                .put("ssh_host", sshHost)
                .put("ssh_port", sshPort)
                .put("ssh_user", sshUser)
                .put("ssh_pass", sshPass)
        } else {
            val uri = input.optString("uri", "").trim()
            val p = XrayParser.parseXrayUri(uri)
            if (name.isEmpty()) name = p.name.ifEmpty { p.host }
            saved.put("name", name)
                .put("uri", uri)
                .put("proto", p.proto)
                .put("remote_label", p.label)
        }
        tunnels.add(saved)
        writeTunnels(tunnels)
        if (tunnels.size == 1) {
            val curRouter = loadRouterConfig()
            val prof = curRouter.optString("active_profile", "reyre-s")
            val grpLen = curRouter.optJSONArray("groups")?.length() ?: 0
            if (prof in setOf("reyre-s", "reyre-k") && grpLen == 0) {
                runCatching { applyReyreProfile(prof) }
            }
        }
        saved
    }

    fun deleteTunnel(id: String) = synchronized(lock) {
        val list = loadTunnels().filter { it.optString("id") != id }
        writeTunnels(list)
        val router = loadRouterConfig()
        var dirty = false
        if (router.optString("global_target") == id) {
            router.put("global_target", "direct")
            dirty = true
        }
        val groups = router.optJSONArray("groups") ?: JSONArray()
        val keptGroups = JSONArray()
        for (i in 0 until groups.length()) {
            val g = groups.optJSONObject(i) ?: continue
            val mem = g.optJSONArray("members") ?: JSONArray()
            val filteredMem = JSONArray()
            for (j in 0 until mem.length()) {
                val mid = mem.optString(j)
                if (mid != id) filteredMem.put(mid)
            }
            if (filteredMem.length() != mem.length()) dirty = true
            if (filteredMem.length() > 0) {
                g.put("members", filteredMem)
                keptGroups.put(g)
            }
        }
        router.put("groups", keptGroups)
        val rules = router.optJSONArray("rules") ?: JSONArray()
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            if (r.optString("target") == id) {
                r.put("target", "direct")
                r.put("enabled", false)
                dirty = true
            }
        }
        if (dirty) writeRouterConfig(router)
        logFile(id).delete()
    }

    private fun validateTarget(target0: String, tunnels: List<JSONObject>, groups: JSONArray): String {
        val t = target0.trim()
        if (t in setOf("direct", "block")) return t
        for (i in 0 until groups.length()) {
            if (groups.optJSONObject(i)?.optString("id") == t) return t
        }
        if (tunnels.any { it.optString("id") == t }) return t
        throw IllegalArgumentException("El servidor o grupo destino seleccionado ya no existe")
    }

    fun saveRouterSettings(input: JSONObject): JSONObject = synchronized(lock) {
        val cfg = loadRouterConfig()
        val listenHost = input.optString("listen_host", cfg.optString("listen_host", "127.0.0.1")).trim()
        val socksPort = input.optInt("socks_port", cfg.optInt("socks_port", 1070))
        val httpPort = input.optInt("http_port", cfg.optInt("http_port", 7890))
        val apiPort = input.optInt("api_port", cfg.optInt("api_port", RouterConfigEngine.DEFAULT_API_PORT))
        val cnPort = input.optInt("cn_port", cfg.optInt("cn_port", 9090))
        val globalTarget = input.optString("global_target", cfg.optString("global_target", "direct")).trim()
        val proxyMode = input.optString("proxy_mode", cfg.optString("proxy_mode", "rule")).trim().lowercase()
        val sniffer = input.optBoolean("sniffer", cfg.optBoolean("sniffer", true))
        val disableQuic = input.optBoolean("disable_quic", cfg.optBoolean("disable_quic", false))
        val udpProxy = input.optBoolean("udp_proxy", cfg.optBoolean("udp_proxy", true))
        val respectRules = input.optBoolean("respect_rules", cfg.optBoolean("respect_rules", true))
        val bypassLan = input.optBoolean("bypass_lan", cfg.optBoolean("bypass_lan", true))
        val commonPortsOnly = input.optBoolean("common_ports_only", cfg.optBoolean("common_ports_only", false))
        val commonPorts = input.optString("common_ports", cfg.optString("common_ports", "21,22,23,53,80,123,143,443,465,587,853,993,995,8080,8443")).trim()
        val ipv6Enable = input.optBoolean("ipv6_enable", cfg.optBoolean("ipv6_enable", false))
        val mtu = input.optInt("mtu", cfg.optInt("mtu", 8500)).coerceIn(1280, 9000)
        val logLevel = input.optString("log_level", cfg.optString("log_level", "warning")).trim().lowercase()
            .let { if (it in setOf("debug", "info", "warning", "error", "none")) it else "warning" }
        val mapdnsEnabled = input.optBoolean("mapdns_enabled", cfg.optBoolean("mapdns_enabled", true))
        val dnsServer = input.optString("dns_server", cfg.optString("dns_server", "1.1.1.1")).trim().ifEmpty { "1.1.1.1" }
        val fakeipRange = input.optString("fakeip_range", cfg.optString("fakeip_range", "100.64.0.0/10")).trim().ifEmpty { "100.64.0.0/10" }
        val customDnsBypass = input.optString("custom_dns_bypass", cfg.optString("custom_dns_bypass", ""))
        val overwriteRules = input.optString("overwrite_rules", cfg.optString("overwrite_rules", ""))
        val dashboardSecret = input.optString("dashboard_secret", cfg.optString("dashboard_secret", "")).trim()
        val proxyAuthUser = input.optString("proxy_auth_user", cfg.optString("proxy_auth_user", "")).trim()
        val proxyAuthPass = input.optString("proxy_auth_pass", cfg.optString("proxy_auth_pass", ""))

        if (!RouterConfigEngine.isValidIp(listenHost)) throw IllegalArgumentException("IP de escucha OpenClash inválida")
        if (socksPort !in 1024..65535) throw IllegalArgumentException("Puerto SOCKS5 OpenClash inválido (1024-65535)")
        if (httpPort != 0 && httpPort !in 1024..65535) throw IllegalArgumentException("Puerto HTTP OpenClash inválido (0 o 1024-65535)")
        if (apiPort !in 1024..65535) throw IllegalArgumentException("Puerto API Xray inválido (1024-65535)")
        if (cnPort !in 1024..65535) throw IllegalArgumentException("Puerto Control Panel (Clash API) inválido (1024-65535)")
        if (httpPort == socksPort) throw IllegalArgumentException("El puerto HTTP no puede ser igual al SOCKS5")
        if (proxyMode !in setOf("rule", "global", "direct")) throw IllegalArgumentException("Modo de proxy inválido")

        val tunnels = loadTunnels()
        for (t in tunnels) {
            val th = t.optString("listen_host")
            val tp = t.optInt("listen_port")
            if (th == listenHost && (tp == socksPort || (httpPort > 0 && tp == httpPort) || tp == apiPort)) {
                throw IllegalArgumentException("El puerto $listenHost:$tp ya está usado por el túnel '${t.optString("name")}'")
            }
        }
        val validTarget = validateTarget(globalTarget, tunnels, cfg.optJSONArray("groups") ?: JSONArray())

        cfg.put("listen_host", listenHost)
            .put("socks_port", socksPort)
            .put("http_port", httpPort)
            .put("api_port", apiPort)
            .put("cn_port", cnPort)
            .put("global_target", validTarget)
            .put("proxy_mode", proxyMode)
            .put("sniffer", sniffer)
            .put("disable_quic", disableQuic)
            .put("udp_proxy", udpProxy)
            .put("respect_rules", respectRules)
            .put("bypass_lan", bypassLan)
            .put("common_ports_only", commonPortsOnly)
            .put("common_ports", commonPorts)
            .put("ipv6_enable", ipv6Enable)
            .put("mtu", mtu)
            .put("log_level", logLevel)
            .put("mapdns_enabled", mapdnsEnabled)
            .put("dns_server", dnsServer)
            .put("fakeip_range", fakeipRange)
            .put("custom_dns_bypass", customDnsBypass)
            .put("overwrite_rules", overwriteRules)
            .put("dashboard_secret", dashboardSecret)
            .put("proxy_auth_user", proxyAuthUser)
            .put("proxy_auth_pass", proxyAuthPass)
            .put("wan_ac_black_ips", input.optString("wan_ac_black_ips", cfg.optString("wan_ac_black_ips", "")))
            .put("wan_ac_black_ports", input.optString("wan_ac_black_ports", cfg.optString("wan_ac_black_ports", "")))
            .put("custom_hosts", input.optString("custom_hosts", cfg.optString("custom_hosts", "")))
            .put("urltest_interval", input.optInt("urltest_interval", cfg.optInt("urltest_interval", 30)).coerceIn(5, 3600))
            .put("urltest_url", input.optString("urltest_url", cfg.optString("urltest_url", "https://www.gstatic.com/generate_204")).trim().ifEmpty { "https://www.gstatic.com/generate_204" })
            .put("enable_meta_core", input.optBoolean("enable_meta_core", cfg.optBoolean("enable_meta_core", true)))
            .put("stream_auto_select", input.optBoolean("stream_auto_select", cfg.optBoolean("stream_auto_select", false)))
            .put("find_process_mode", input.optString("find_process_mode", cfg.optString("find_process_mode", "strict")))
            .put("global_client_fingerprint", input.optString("global_client_fingerprint", cfg.optString("global_client_fingerprint", "chrome")))
            .put("keep_alive_interval", input.optInt("keep_alive_interval", cfg.optInt("keep_alive_interval", 15)))
            .put("tcp_concurrent", input.optBoolean("tcp_concurrent", cfg.optBoolean("tcp_concurrent", true)))
            .put("unified_delay", input.optBoolean("unified_delay", cfg.optBoolean("unified_delay", true)))
            .put("geodata_loader", input.optString("geodata_loader", cfg.optString("geodata_loader", "memconservative")))
            .put("geo_auto_update", input.optBoolean("geo_auto_update", cfg.optBoolean("geo_auto_update", false)))
            .put("geo_update_week_time", input.optString("geo_update_week_time", cfg.optString("geo_update_week_time", "1")))
            .put("geosite_auto_update", input.optBoolean("geosite_auto_update", cfg.optBoolean("geosite_auto_update", false)))
            .put("geo_custom_url", input.optString("geo_custom_url", cfg.optString("geo_custom_url", "")))
            .put("geosite_custom_url", input.optString("geosite_custom_url", cfg.optString("geosite_custom_url", "")))
            .put("enable_custom_clash_config", input.optBoolean("enable_custom_clash_config", cfg.optBoolean("enable_custom_clash_config", false)))
            .put("append_wan_rules", input.optBoolean("append_wan_rules", cfg.optBoolean("append_wan_rules", false)))
            .put("enable_custom_domain_dns_server", input.optBoolean("enable_custom_domain_dns_server", cfg.optBoolean("enable_custom_domain_dns_server", false)))
            .put("fakeip_filter", input.optString("fakeip_filter", cfg.optString("fakeip_filter", "")))
            .put("overwrite_dns", input.optBoolean("overwrite_dns", cfg.optBoolean("overwrite_dns", true)))
            .put("overwrite_hosts", input.optBoolean("overwrite_hosts", cfg.optBoolean("overwrite_hosts", true)))
            .put("overwrite_sniffer", input.optBoolean("overwrite_sniffer", cfg.optBoolean("overwrite_sniffer", true)))
            .put("router_self_proxy", input.optBoolean("router_self_proxy", cfg.optBoolean("router_self_proxy", true)))
            .put("skip_proxy_address", input.optBoolean("skip_proxy_address", cfg.optBoolean("skip_proxy_address", true)))
            .put("small_flash_memory", input.optBoolean("small_flash_memory", cfg.optBoolean("small_flash_memory", false)))
            .put("auto_update", input.optBoolean("auto_update", cfg.optBoolean("auto_update", false)))
            .put("auto_vpn", input.optBoolean("auto_vpn", cfg.optBoolean("auto_vpn", true)))
            .put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))

        writeRouterConfig(cfg)
        saveProfileSilent(cfg.optString("active_profile", "default"), cfg)
        cfg
    }

    fun saveRouterGroup(input: JSONObject): JSONObject = synchronized(lock) {
        val cfg = loadRouterConfig()
        val tunnels = loadTunnels()
        val validIds = tunnels.map { it.optString("id") }.toSet()

        val id = input.optString("id", "").trim()
        val name = input.optString("name", "").trim().ifEmpty { "Grupo Auto" }
        val type = if (input.optString("type", "failover") == "load_balance") "load_balance" else "failover"
        val fallback = if (input.optString("fallback", "direct") == "block") "block" else "direct"
        val rawMembers = input.optJSONArray("members") ?: JSONArray()
        val members = linkedSetOf<String>()
        for (i in 0 until rawMembers.length()) {
            val mid = rawMembers.optString(i)
            if (mid in validIds) members.add(mid)
        }
        if (members.isEmpty()) throw IllegalArgumentException("Selecciona al menos un servidor para el grupo")

        val groups = cfg.optJSONArray("groups") ?: JSONArray()
        val groupObj = JSONObject()
            .put("id", id.ifEmpty { YamlCodec.randomHexId("grp-") })
            .put("name", name)
            .put("type", type)
            .put("members", JSONArray(members.toList()))
            .put("fallback", fallback)

        val newGroups = JSONArray()
        var replaced = false
        for (i in 0 until groups.length()) {
            val g = groups.optJSONObject(i) ?: continue
            if (id.isNotEmpty() && g.optString("id") == id) {
                newGroups.put(groupObj)
                replaced = true
            } else {
                newGroups.put(g)
            }
        }
        if (!replaced) newGroups.put(groupObj)

        cfg.put("groups", newGroups)
            .put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
        writeRouterConfig(cfg)
        saveProfileSilent(cfg.optString("active_profile", "default"), cfg)
        cfg
    }

    fun deleteRouterGroup(groupId: String): JSONObject = synchronized(lock) {
        val cfg = loadRouterConfig()
        val groups = cfg.optJSONArray("groups") ?: JSONArray()
        val kept = JSONArray()
        for (i in 0 until groups.length()) {
            val g = groups.optJSONObject(i) ?: continue
            if (g.optString("id") != groupId) kept.put(g)
        }
        cfg.put("groups", kept)
        if (cfg.optString("global_target") == groupId) cfg.put("global_target", "direct")
        val rules = cfg.optJSONArray("rules") ?: JSONArray()
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            if (r.optString("target") == groupId) {
                r.put("target", "direct")
                r.put("enabled", false)
            }
        }
        cfg.put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
        writeRouterConfig(cfg)
        saveProfileSilent(cfg.optString("active_profile", "default"), cfg)
        cfg
    }

    fun saveRouterRule(input: JSONObject): JSONObject = synchronized(lock) {
        val cfg = loadRouterConfig()
        val tunnels = loadTunnels()
        val groups = cfg.optJSONArray("groups") ?: JSONArray()
        val id = input.optString("id", "").trim()
        val matchType = input.optString("match_type", "domain").trim().lowercase()
        if (matchType !in setOf("domain", "full", "keyword", "ip", "clash")) {
            throw IllegalArgumentException("Tipo de regla inválido")
        }
        val patterns = RouterConfigEngine.parseRulePatterns(input.optString("patterns", ""), matchType)
        val target = validateTarget(input.optString("target", "direct"), tunnels, groups)
        val name = input.optString("name", "").trim().ifEmpty { patterns.first() }
        val enabled = input.optBoolean("enabled", true)

        val rules = cfg.optJSONArray("rules") ?: JSONArray()
        val ruleObj = JSONObject()
            .put("id", id.ifEmpty { YamlCodec.randomHexId("rule-") })
            .put("name", name)
            .put("match_type", matchType)
            .put("patterns", JSONArray(patterns))
            .put("target", target)
            .put("enabled", enabled)

        val newRules = JSONArray()
        var replaced = false
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            if (id.isNotEmpty() && r.optString("id") == id) {
                newRules.put(ruleObj)
                replaced = true
            } else {
                newRules.put(r)
            }
        }
        if (!replaced) newRules.put(ruleObj)

        cfg.put("rules", RouterConfigEngine.sortRouterRules(newRules))
            .put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
        writeRouterConfig(cfg)
        saveProfileSilent(cfg.optString("active_profile", "default"), cfg)
        cfg
    }

    fun toggleRouterRule(ruleId: String, enabled: Boolean): JSONObject = synchronized(lock) {
        val cfg = loadRouterConfig()
        val rules = cfg.optJSONArray("rules") ?: JSONArray()
        var found = false
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            if (r.optString("id") == ruleId) {
                r.put("enabled", enabled)
                found = true
            }
        }
        if (!found) throw RuntimeException("Regla no encontrada")
        cfg.put("rules", RouterConfigEngine.sortRouterRules(rules))
            .put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
        writeRouterConfig(cfg)
        saveProfileSilent(cfg.optString("active_profile", "default"), cfg)
        cfg
    }

    fun setRouterRuleTarget(ruleId: String, targetRaw: String): JSONObject = synchronized(lock) {
        val cfg = loadRouterConfig()
        val tunnels = loadTunnels()
        val groups = cfg.optJSONArray("groups") ?: JSONArray()
        val target = validateTarget(targetRaw, tunnels, groups)
        val rules = cfg.optJSONArray("rules") ?: JSONArray()
        var found = false
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            if (r.optString("id") == ruleId) {
                r.put("target", target)
                found = true
            }
        }
        if (!found) throw RuntimeException("Regla no encontrada")
        cfg.put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
        writeRouterConfig(cfg)
        saveProfileSilent(cfg.optString("active_profile", "default"), cfg)
        cfg
    }

    fun moveRouterRule(ruleId: String, dir: String): JSONObject = synchronized(lock) {
        val cfg = loadRouterConfig()
        val rules = cfg.optJSONArray("rules") ?: JSONArray()
        val list = (0 until rules.length()).mapNotNull { rules.optJSONObject(it) }.toMutableList()
        val idx = list.indexOfFirst { it.optString("id") == ruleId }
        if (idx >= 0) {
            val isEn = list[idx].optBoolean("enabled", true)
            val swapIdx = if (dir == "up") idx - 1 else idx + 1
            if (swapIdx in list.indices && list[swapIdx].optBoolean("enabled", true) == isEn) {
                val tmp = list[idx]
                list[idx] = list[swapIdx]
                list[swapIdx] = tmp
            }
        }
        cfg.put("rules", RouterConfigEngine.sortRouterRules(JSONArray(list)))
            .put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
        writeRouterConfig(cfg)
        saveProfileSilent(cfg.optString("active_profile", "default"), cfg)
        cfg
    }

    fun deleteRouterRule(ruleId: String): JSONObject = synchronized(lock) {
        val cfg = loadRouterConfig()
        val rules = cfg.optJSONArray("rules") ?: JSONArray()
        val kept = JSONArray()
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            if (r.optString("id") != ruleId) kept.put(r)
        }
        cfg.put("rules", kept)
            .put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
        writeRouterConfig(cfg)
        saveProfileSilent(cfg.optString("active_profile", "default"), cfg)
        cfg
    }

    fun importRuleProviderRule(providerId: String, targetRaw: String = ""): JSONObject = synchronized(lock) {
        val providers = loadRuleProvidersAll()
        val prov = providers[providerId] ?: throw IllegalArgumentException("Rule provider inválido: $providerId")
        val cfg = loadRouterConfig()
        val tunnels = loadTunnels()
        val groups = cfg.optJSONArray("groups") ?: JSONArray()
        val fallbackTarget = when {
            prov.optString("default_target") == "block" -> "block"
            groups.length() > 0 -> groups.optJSONObject(0)!!.optString("id")
            tunnels.isNotEmpty() -> tunnels[0].optString("id")
            else -> "direct"
        }
        val target = validateTarget(targetRaw.ifEmpty { fallbackTarget }, tunnels, groups)
        val labelName = (prov.optString("emoji") + " " + prov.optString("short_name", prov.optString("name", providerId))).trim()
        val newRule = JSONObject()
            .put("id", "rule-$providerId")
            .put("name", labelName)
            .put("match_type", "clash")
            .put("patterns", prov.optJSONArray("patterns") ?: JSONArray())
            .put("target", target)
            .put("enabled", true)
            .put("provider_id", providerId)

        val rules = cfg.optJSONArray("rules") ?: JSONArray()
        val outRules = JSONArray()
        var replaced = false
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            if (r.optString("id") == "rule-$providerId") {
                outRules.put(newRule)
                replaced = true
            } else {
                outRules.put(r)
            }
        }
        if (!replaced) outRules.put(newRule)
        cfg.put("rules", RouterConfigEngine.sortRouterRules(outRules))
            .put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
        writeRouterConfig(cfg)
        saveProfileSilent(cfg.optString("active_profile", "default"), cfg)
        cfg
    }

    private fun readProfilesMap(): JSONObject {
        val raw = runCatching { profilesFile.readText(StandardCharsets.UTF_8) }.getOrDefault("{}")
        return runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
    }

    private fun writeProfilesMap(map: JSONObject) {
        profilesFile.writeText(map.toString(2), StandardCharsets.UTF_8)
    }

    private fun saveProfileSilent(nameRaw: String, cfg: JSONObject) {
        val clean = nameRaw.trim().lowercase().replace(Regex("""[^a-z0-9._-]"""), "").ifEmpty { "default" }
        val map = readProfilesMap()
        val snap = JSONObject()
            .put("proxy_mode", cfg.optString("proxy_mode", "rule"))
            .put("sniffer", cfg.optBoolean("sniffer", true))
            .put("disable_quic", cfg.optBoolean("disable_quic", false))
            .put("global_target", cfg.optString("global_target", "direct"))
            .put("groups", cfg.optJSONArray("groups") ?: JSONArray())
            .put("rules", cfg.optJSONArray("rules") ?: JSONArray())
            .put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
        map.put(clean, snap)
        writeProfilesMap(map)
    }

    fun listRouterProfiles(): JSONArray = synchronized(lock) {
        val cur = loadRouterConfig()
        val active = cur.optString("active_profile", "default")
        val map = readProfilesMap()
        val names = linkedSetOf(active)
        for (k in map.keys()) names.add(k)

        val arr = JSONArray()
        for (n in names) {
            val snap = map.optJSONObject(n)
            val isAct = (n == active)
            val rulesCount = if (isAct) (cur.optJSONArray("rules")?.length() ?: 0) else (snap?.optJSONArray("rules")?.length() ?: 0)
            val groupsCount = if (isAct) (cur.optJSONArray("groups")?.length() ?: 0) else (snap?.optJSONArray("groups")?.length() ?: 0)
            arr.put(
                JSONObject()
                    .put("name", n)
                    .put("active", isAct)
                    .put("rules_count", rulesCount)
                    .put("groups_count", groupsCount)
                    .put("updated_at", if (isAct) cur.optString("updated_at") else snap?.optString("updated_at", ""))
            )
        }
        arr
    }

    fun saveRouterProfile(name: String): JSONObject = synchronized(lock) {
        val clean = name.trim().lowercase().replace(Regex("""[^a-z0-9._-]"""), "").ifEmpty {
            throw IllegalArgumentException("Nombre de perfil inválido")
        }
        val cfg = loadRouterConfig()
        cfg.put("active_profile", clean)
            .put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
        writeRouterConfig(cfg)
        saveProfileSilent(clean, cfg)
        cfg
    }

    fun switchRouterProfile(name: String): JSONObject = synchronized(lock) {
        val clean = name.trim().lowercase().replace(Regex("""[^a-z0-9._-]"""), "")
        val map = readProfilesMap()
        val snap = map.optJSONObject(clean) ?: throw RuntimeException("Perfil '$clean' no encontrado")
        val cfg = loadRouterConfig()
        cfg.put("active_profile", clean)
            .put("proxy_mode", snap.optString("proxy_mode", cfg.optString("proxy_mode", "rule")))
            .put("sniffer", snap.optBoolean("sniffer", cfg.optBoolean("sniffer", true)))
            .put("disable_quic", snap.optBoolean("disable_quic", cfg.optBoolean("disable_quic", false)))
            .put("global_target", snap.optString("global_target", "direct"))
            .put("groups", snap.optJSONArray("groups") ?: JSONArray())
            .put("rules", RouterConfigEngine.sortRouterRules(snap.optJSONArray("rules") ?: JSONArray()))
            .put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
        writeRouterConfig(cfg)
        cfg
    }

    fun deleteRouterProfile(name: String): JSONObject = synchronized(lock) {
        val clean = name.trim().lowercase().replace(Regex("""[^a-z0-9._-]"""), "")
        val cfg = loadRouterConfig()
        if (clean == cfg.optString("active_profile", "default")) {
            throw IllegalArgumentException("No puedes eliminar el perfil activo")
        }
        val map = readProfilesMap()
        map.remove(clean)
        writeProfilesMap(map)
        cfg
    }

    fun applyReyreProfile(templateId: String): JSONObject = synchronized(lock) {
        if (templateId !in setOf("reyre-k", "reyre-s")) {
            throw IllegalArgumentException("Plantilla inválida (usa reyre-k o reyre-s)")
        }
        val providers = loadRuleProvidersAll()
        if (providers.isEmpty()) throw RuntimeException("Archivo rule_providers.json no encontrado")

        val keys = if (templateId == "reyre-k") {
            listOf("reject", "sosmed", "ewallet", "streaming", "games", "facebook", "instagram", "netflix", "spotify", "telegram", "tiktok", "vidio", "whatsapp", "youtube")
        } else {
            listOf("reject", "s-sosmed", "ewallet", "s-streaming", "games")
        }

        val tunnels = loadTunnels()
        val cfg = loadRouterConfig()
        val allIds = tunnels.map { it.optString("id") }
        val groups = JSONArray()
        var failoverId = allIds.firstOrNull() ?: "direct"

        if (allIds.isNotEmpty()) {
            failoverId = "grp-reyre-failover"
            groups.put(
                JSONObject()
                    .put("id", failoverId)
                    .put("name", "🔄 Failover")
                    .put("type", "failover")
                    .put("members", JSONArray(allIds))
                    .put("fallback", "direct")
            )
            groups.put(
                JSONObject()
                    .put("id", "grp-reyre-dualnet")
                    .put("name", "🔀 DualNet")
                    .put("type", "load_balance")
                    .put("members", JSONArray(allIds))
                    .put("fallback", "direct")
            )
        }

        val rules = JSONArray()
        for (k in keys) {
            val prov = providers[k] ?: continue
            val target = if (prov.optString("default_target") == "block") "block" else failoverId
            val labelName = (prov.optString("emoji") + " " + prov.optString("short_name", prov.optString("name", k))).trim()
            rules.put(
                JSONObject()
                    .put("id", "rule-$k")
                    .put("name", labelName)
                    .put("match_type", "clash")
                    .put("patterns", prov.optJSONArray("patterns") ?: JSONArray())
                    .put("target", target)
                    .put("enabled", true)
                    .put("provider_id", k)
            )
        }

        cfg.put("active_profile", templateId)
            .put("proxy_mode", "rule")
            .put("sniffer", true)
            .put("disable_quic", true)
            .put("global_target", failoverId)
            .put("groups", groups)
            .put("rules", RouterConfigEngine.sortRouterRules(rules))
            .put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))

        writeRouterConfig(cfg)
        saveProfileSilent(templateId, cfg)
        cfg
    }

    fun loadPingCache(): JSONObject = synchronized(lock) {
        val raw = runCatching { pingCacheFile.readText(StandardCharsets.UTF_8) }.getOrDefault("{}")
        runCatching { JSONObject(raw) }.getOrElse { JSONObject() }
    }

    fun writePingCache(cache: JSONObject) = synchronized(lock) {
        pingCacheFile.writeText(cache.toString(2), StandardCharsets.UTF_8)
    }

    data class HttpTestResult(val ok: Boolean, val httpCode: Int, val latencyMs: Long, val body: String, val error: String?)

    fun socks5HttpGet(proxyHost: String, proxyPort: Int, targetUrl: String, timeoutMs: Int = 6000): HttpTestResult {
        val t0 = System.nanoTime()
        return try {
            val uri = java.net.URI(targetUrl)
            val scheme = (uri.scheme ?: "http").lowercase()
            val host = uri.host ?: throw IllegalArgumentException("URL sin host")
            val port = if (uri.port > 0) uri.port else if (scheme == "https") 443 else 80
            val path = buildString {
                append(uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/")
                if (!uri.rawQuery.isNullOrEmpty()) append("?${uri.rawQuery}")
            }

            val sock = Socket()
            sock.tcpNoDelay = true
            sock.soTimeout = timeoutMs
            sock.connect(InetSocketAddress(proxyHost, proxyPort), minOf(timeoutMs, 4000))

            val out = sock.getOutputStream()
            val inp = sock.getInputStream()

            // SOCKS5 auth greeting: VER=5, NMETHODS=1, NO_AUTH=0
            out.write(byteArrayOf(0x05, 0x01, 0x00))
            out.flush()
            val authResp = ByteArray(2)
            readExact(inp, authResp)
            if (authResp[0].toInt() != 5 || authResp[1].toInt() != 0) {
                throw RuntimeException("Handshake SOCKS5 rechazado")
            }

            // CONNECT request with ATYP=0x03 (DOMAINNAME)
            val hostBytes = host.toByteArray(StandardCharsets.UTF_8)
            val req = ByteArray(7 + hostBytes.size)
            req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03
            req[4] = hostBytes.size.toByte()
            System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
            req[5 + hostBytes.size] = ((port shr 8) and 0xFF).toByte()
            req[6 + hostBytes.size] = (port and 0xFF).toByte()
            out.write(req)
            out.flush()

            val repHead = ByteArray(4)
            readExact(inp, repHead)
            if (repHead[1].toInt() != 0) {
                throw RuntimeException("SOCKS5 error código ${repHead[1].toInt() and 0xFF}")
            }
            when (repHead[3].toInt() and 0xFF) {
                1 -> readExact(inp, ByteArray(6))
                3 -> {
                    val lenB = ByteArray(1)
                    readExact(inp, lenB)
                    readExact(inp, ByteArray((lenB[0].toInt() and 0xFF) + 2))
                }
                4 -> readExact(inp, ByteArray(18))
            }

            val connSock: Socket = if (scheme == "https") {
                val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val ssl = sslFactory.createSocket(sock, host, port, true) as SSLSocket
                val params = ssl.sslParameters
                if (host.any { it.isLetter() }) params.serverNames = listOf(SNIHostName(host))
                ssl.sslParameters = params
                ssl.soTimeout = timeoutMs
                ssl.startHandshake()
                ssl
            } else {
                sock
            }

            connSock.use { s ->
                val w = s.getOutputStream()
                val reqHttp = "GET $path HTTP/1.1\r\nHost: $host\r\nUser-Agent: OpenClash-Android/1.5\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                w.write(reqHttp.toByteArray(StandardCharsets.UTF_8))
                w.flush()

                val rawIn = s.getInputStream()
                val headBuf = java.io.ByteArrayOutputStream()
                var matchState = 0
                while (headBuf.size() < 32768) {
                    val b = rawIn.read()
                    if (b < 0) break
                    headBuf.write(b)
                    matchState = when (matchState) {
                        0 -> if (b == '\r'.code) 1 else 0
                        1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                        2 -> if (b == '\r'.code) 3 else 0
                        3 -> if (b == '\n'.code) 4 else if (b == '\r'.code) 1 else 0
                        else -> 0
                    }
                    if (matchState == 4) break
                }

                val headPart = String(headBuf.toByteArray(), StandardCharsets.UTF_8).trimEnd()
                val statusLine = headPart.lineSequence().firstOrNull() ?: ""
                val code = statusLine.split(" ").getOrNull(1)?.toIntOrNull() ?: 0
                var contentLength: Int? = null
                var isChunked = false
                for (hl in headPart.lineSequence().drop(1)) {
                    val colon = hl.indexOf(':')
                    if (colon <= 0) continue
                    val hk = hl.substring(0, colon).trim().lowercase()
                    val hv = hl.substring(colon + 1).trim()
                    if (hk == "content-length") contentLength = hv.toIntOrNull()
                    if (hk == "transfer-encoding" && hv.lowercase().contains("chunked")) isChunked = true
                }

                val bodyPart = when {
                    code == 204 || code == 304 || contentLength == 0 -> ""
                    contentLength != null && contentLength > 0 -> {
                        val toRead = minOf(contentLength, 65536)
                        val bodyArr = ByteArray(toRead)
                        var off = 0
                        while (off < toRead) {
                            val n = rawIn.read(bodyArr, off, toRead - off)
                            if (n <= 0) break
                            off += n
                        }
                        String(bodyArr, 0, off, StandardCharsets.UTF_8)
                    }
                    isChunked -> readChunkedBody(rawIn, 65536)
                    else -> {
                        val baos = java.io.ByteArrayOutputStream()
                        val tmp = ByteArray(4096)
                        while (baos.size() < 65536) {
                            val n = rawIn.read(tmp, 0, minOf(tmp.size, 65536 - baos.size()))
                            if (n <= 0) break
                            baos.write(tmp, 0, n)
                        }
                        String(baos.toByteArray(), StandardCharsets.UTF_8)
                    }
                }
                val elapsedMs = Math.max(1L, (System.nanoTime() - t0) / 1_000_000L)
                val ok = code in 200..399
                HttpTestResult(ok, code, elapsedMs, bodyPart.trim(), if (ok) null else "HTTP $code")
            }
        } catch (e: Exception) {
            val elapsedMs = Math.max(1L, (System.nanoTime() - t0) / 1_000_000L)
            HttpTestResult(false, 0, elapsedMs, "", e.message ?: "Error de conexión")
        }
    }

    private fun readChunkedBody(inp: java.io.InputStream, maxBytes: Int): String {
        val out = java.io.ByteArrayOutputStream()
        val lineBuf = java.io.ByteArrayOutputStream()
        fun readHeaderLine(): String? {
            lineBuf.reset()
            var prev = -1
            while (lineBuf.size() < 1024) {
                val b = inp.read()
                if (b < 0) return if (lineBuf.size() == 0) null else String(lineBuf.toByteArray(), StandardCharsets.UTF_8)
                if (b == '\n'.code) {
                    val arr = lineBuf.toByteArray()
                    val len = if (prev == '\r'.code && arr.isNotEmpty()) arr.size - 1 else arr.size
                    return String(arr, 0, len, StandardCharsets.UTF_8)
                }
                lineBuf.write(b)
                prev = b
            }
            return String(lineBuf.toByteArray(), StandardCharsets.UTF_8)
        }
        while (out.size() < maxBytes) {
            val sizeLine = readHeaderLine() ?: break
            val chunkSize = sizeLine.substringBefore(";").trim().toIntOrNull(16) ?: break
            if (chunkSize == 0) break
            var left = chunkSize
            val buf = ByteArray(minOf(4096, left))
            while (left > 0) {
                val n = inp.read(buf, 0, minOf(buf.size, left))
                if (n <= 0) { left = -1; break }
                val keep = minOf(n, maxBytes - out.size())
                if (keep > 0) out.write(buf, 0, keep)
                left -= n
            }
            if (left < 0) break
            readHeaderLine() // consume CRLF after chunk
        }
        return String(out.toByteArray(), StandardCharsets.UTF_8)
    }

    private fun readExact(inp: java.io.InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = inp.read(buf, off, buf.size - off)
            if (n < 0) throw RuntimeException("EOF inesperado SOCKS5")
            off += n
        }
    }

    fun isPortListening(host: String, port: Int): Boolean {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), 250)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    fun pingAllTunnelsLatency(): JSONObject {
        val tunnels = loadTunnels()
        val nowIso = OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME)
        val results = JSONObject()
        if (tunnels.isEmpty()) {
            writePingCache(results)
            return results
        }
        val pool = Executors.newFixedThreadPool(minOf(6, tunnels.size))
        val futures = tunnels.map { t ->
            val id = t.optString("id")
            val host = t.optString("listen_host", "127.0.0.1")
            val port = t.optInt("listen_port", 1080)
            id to pool.submit(Callable {
                if (!isPortListening(host, port)) {
                    JSONObject()
                        .put("ok", false)
                        .put("latency_ms", JSONObject.NULL)
                        .put("http_code", 0)
                        .put("checked_at", nowIso)
                } else {
                    val res = socks5HttpGet(host, port, "http://www.gstatic.com/generate_204", 5000)
                    JSONObject()
                        .put("ok", res.ok)
                        .put("latency_ms", if (res.ok) res.latencyMs else JSONObject.NULL)
                        .put("http_code", res.httpCode)
                        .put("checked_at", nowIso)
                }
            })
        }
        pool.shutdown()
        pool.awaitTermination(12, TimeUnit.SECONDS)
        for ((id, fut) in futures) {
            val obj = runCatching { fut.get(100, TimeUnit.MILLISECONDS) }.getOrNull()
                ?: JSONObject().put("ok", false).put("latency_ms", JSONObject.NULL).put("http_code", 0).put("checked_at", nowIso)
            results.put(id, obj)
        }
        writePingCache(results)
        return results
    }

    fun getGatewayPublicIpInfo(): JSONObject {
        val router = loadRouterConfig()
        val host = router.optString("listen_host", "127.0.0.1")
        val port = router.optInt("socks_port", 1070)
        if (!isPortListening(host, port)) {
            throw RuntimeException("Inicia primero el Gateway OpenClash para consultar la IP de salida")
        }
        val res = socks5HttpGet(host, port, "http://ip-api.com/json/?fields=status,query,country,regionName,city,isp", 7000)
        if (!res.ok) throw RuntimeException(res.error ?: "No se pudo consultar ip-api.com")
        val j = runCatching { JSONObject(res.body) }.getOrElse { JSONObject() }
        if (j.optString("query").isEmpty()) {
            val alt = socks5HttpGet(host, port, "https://api.ipify.org?format=json", 7000)
            val aj = runCatching { JSONObject(alt.body) }.getOrElse { JSONObject() }
            return JSONObject()
                .put("ip", aj.optString("ip", ""))
                .put("country", "")
                .put("region", "")
                .put("city", "")
                .put("isp", "")
                .put("latency_ms", alt.latencyMs)
        }
        return JSONObject()
            .put("ip", j.optString("query", ""))
            .put("country", j.optString("country", ""))
            .put("region", j.optString("regionName", ""))
            .put("city", j.optString("city", ""))
            .put("isp", j.optString("isp", ""))
            .put("latency_ms", res.latencyMs)
    }

    fun buildGatewayPacScript(router: JSONObject): String {
        val host = router.optString("listen_host", "127.0.0.1")
        val httpPort = router.optInt("http_port", 7890)
        val socksPort = router.optInt("socks_port", 1070)
        val proxyLine = if (httpPort > 0) "PROXY $host:$httpPort; SOCKS5 $host:$socksPort; DIRECT" else "SOCKS5 $host:$socksPort; DIRECT"
        return """
// OpenClash Android Mod PAC (${router.optString("active_profile", "default")})
function FindProxyForURL(url, host) {
  if (isPlainHostName(host) ||
      shExpMatch(host, "127.*") ||
      shExpMatch(host, "10.*") ||
      shExpMatch(host, "192.168.*") ||
      host === "localhost") {
    return "DIRECT";
  }
  return "$proxyLine";
}
""".trimStart()
    }

    fun getRouterNetworkEvents(limit: Int = 150): JSONObject {
        val lines = readTunnelLogs(RouterConfigEngine.ROUTER_ID, 600)
        val router = loadRouterConfig()
        val tunnelsById = loadTunnels().associateBy { it.optString("id") }
        val groupsArr = router.optJSONArray("groups") ?: JSONArray()
        val groupsById = (0 until groupsArr.length()).mapNotNull { groupsArr.optJSONObject(it) }
            .associateBy { it.optString("id") }

        fun targetContains(ruleTarget: String, actualTarget: String): Boolean {
            if (ruleTarget == actualTarget) return true
            val g = groupsById[ruleTarget] ?: return false
            val mem = g.optJSONArray("members") ?: return false
            return (0 until mem.length()).any { mem.optString(it) == actualTarget }
        }

        val regex = Regex("""^\[[^\]]+\]\s+ROUTER:\s+(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+from\s+(?:(tcp|udp):)?([^\s]+)\s+accepted\s+(?:(tcp|udp):|//)?([^\s]+):(\d+)\s+\[([^\]]+)\]""", RegexOption.IGNORE_CASE)
        val events = JSONArray()
        val byServer = linkedMapOf<String, JSONObject>()
        val byRule = linkedMapOf<String, Int>()
        val globalTarget = router.optString("global_target", "direct")

        for (line in lines.asReversed()) {
            val m = regex.find(line) ?: continue
            val tsStr = m.groupValues[1].replace('/', '-')
            val client = m.groupValues[3]
            val proto = m.groupValues[4].ifEmpty { "HTTP" }.uppercase()
            val host = m.groupValues[5].trim('[', ']')
            val port = m.groupValues[6].toIntOrNull() ?: 0
            val tag = m.groupValues[7]

            val (target, serverName) = when {
                tag == "direct" -> "direct" to "Directo (sin proxy)"
                tag == "block" -> "block" to "Bloqueado"
                tag.startsWith("tun_") -> {
                    val tid = tag.substring(4)
                    tid to (tunnelsById[tid]?.optString("name", tid) ?: tid)
                }
                else -> tag to tag
            }

            val match = RouterConfigEngine.matchRouterRule(router, "http://$host:$port")
            val matchTarget = match.optString("target", "")
            var ruleName: String
            val ruleType: String
            if (target == "block" && port == 443 && proto == "UDP" && router.optBoolean("disable_quic", false)) {
                ruleName = "Disable QUIC (UDP:443)"
                ruleType = "quic"
            } else if (targetContains(matchTarget, target)) {
                ruleName = match.optString("rule_name", "Regla")
                groupsById[matchTarget]?.let { ruleName += " (${it.optString("name")})" }
                ruleType = match.optString("match_type", "domain")
            } else if (targetContains(globalTarget, target)) {
                ruleName = "Regla Global"
                groupsById[globalTarget]?.let { ruleName += " (${it.optString("name")})" }
                ruleType = "global"
            } else {
                ruleName = "Regla previa"
                ruleType = "prev"
            }

            val srvRec = byServer.getOrPut(target) {
                JSONObject().put("target", target).put("name", serverName).put("count", 0)
            }
            srvRec.put("count", srvRec.optInt("count") + 1)
            byRule[ruleName] = (byRule[ruleName] ?: 0) + 1

            events.put(
                JSONObject()
                    .put("time", if (tsStr.length >= 19) tsStr.substring(11) else tsStr)
                    .put("datetime", tsStr)
                    .put("proto", proto)
                    .put("client", client)
                    .put("host", host)
                    .put("port", port)
                    .put("target", target)
                    .put("server_name", serverName)
                    .put("rule_name", ruleName)
                    .put("rule_type", ruleType)
            )
            if (events.length() >= limit) break
        }

        val sortedServers = byServer.values.sortedByDescending { it.optInt("count") }
        val sortedRulesObj = JSONObject()
        byRule.entries.sortedByDescending { it.value }.forEach { (k, v) -> sortedRulesObj.put(k, v) }

        return JSONObject()
            .put("events", events)
            .put("total", events.length())
            .put("by_server", JSONArray(sortedServers))
            .put("by_rule", sortedRulesObj)
    }

    fun formatUptime(startedAtMillis: Long): String {
        val sec = maxOf(0L, (System.currentTimeMillis() - startedAtMillis) / 1000L)
        val d = sec / 86400
        val h = (sec % 86400) / 3600
        val m = (sec % 3600) / 60
        val s = sec % 60
        return when {
            d > 0 -> "${d}d ${h}h"
            h > 0 -> "${h}h ${m}m"
            m > 0 -> "${m}m ${s}s"
            else -> "${s}s"
        }
    }

    fun websiteCheck(): JSONObject {
        val router = loadRouterConfig()
        val host = router.optString("listen_host", "127.0.0.1")
        val port = router.optInt("socks_port", 1070)
        val useProxy = isPortListening(host, port)
        val targets = listOf(
            "google" to "http://www.gstatic.com/generate_204",
            "youtube" to "https://www.youtube.com/generate_204",
            "github" to "https://github.com/robots.txt",
            "cloudflare" to "https://cp.cloudflare.com/"
        )
        val out = JSONObject()
        val pool = Executors.newFixedThreadPool(4)
        val futures = targets.map { (key, url) ->
            key to pool.submit(Callable {
                if (useProxy) {
                    val res = socks5HttpGet(host, port, url, 5000)
                    JSONObject().put("ok", res.ok).put("latency_ms", res.latencyMs).put("code", res.httpCode).put("via", "gateway")
                } else {
                    val t0 = System.nanoTime()
                    try {
                        val conn = java.net.URL(url).openConnection() as java.net.HttpURLConnection
                        conn.connectTimeout = 4000
                        conn.readTimeout = 4000
                        conn.requestMethod = "GET"
                        val code = conn.responseCode
                        conn.disconnect()
                        val ms = maxOf(1L, (System.nanoTime() - t0) / 1_000_000L)
                        JSONObject().put("ok", code in 200..399).put("latency_ms", ms).put("code", code).put("via", "direct")
                    } catch (e: Exception) {
                        JSONObject().put("ok", false).put("latency_ms", JSONObject.NULL).put("code", 0).put("via", "direct")
                    }
                }
            })
        }
        pool.shutdown()
        pool.awaitTermination(8, TimeUnit.SECONDS)
        for ((k, fut) in futures) {
            out.put(k, runCatching { fut.get(100, TimeUnit.MILLISECONDS) }.getOrElse { JSONObject().put("ok", false).put("code", 0) })
        }
        return JSONObject().put("results", out).put("via_gateway", useProxy)
    }

    fun getGeoStatus(): JSONObject {
        val xrayAssets = File(dataDir, "xray_assets").apply { mkdirs() }
        fun fileInfo(name: String): JSONObject {
            val f = File(xrayAssets, name)
            return JSONObject()
                .put("exists", f.exists())
                .put("size_kb", if (f.exists()) f.length() / 1024L else 0L)
                .put("updated_at", if (f.exists()) Instant.ofEpochMilli(f.lastModified()).toString() else "")
        }
        return JSONObject()
            .put("geoip", fileInfo("geoip.dat"))
            .put("geosite", fileInfo("geosite.dat"))
    }

    fun updateGeoAssets(): JSONObject {
        val xrayAssets = File(dataDir, "xray_assets").apply { mkdirs() }
        val urls = mapOf(
            "geoip.dat" to "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
            "geosite.dat" to "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
        )
        for ((name, urlStr) in urls) {
            val conn = (java.net.URL(urlStr).openConnection() as java.net.HttpURLConnection).apply {
                instanceFollowRedirects = true
                connectTimeout = 10_000
                readTimeout = 25_000
                setRequestProperty("User-Agent", "OpenClash-Android/1.4")
            }
            if (conn.responseCode !in 200..299) {
                throw RuntimeException("Error HTTP ${conn.responseCode} descargando $name")
            }
            val tmp = File(xrayAssets, "$name.tmp")
            conn.inputStream.use { inp -> tmp.outputStream().use { out -> inp.copyTo(out) } }
            conn.disconnect()
            if (tmp.length() < 10_000) throw RuntimeException("Archivo $name descargado incompleto")
            tmp.renameTo(File(xrayAssets, name))
        }
        return getGeoStatus()
    }

    fun saveSubscription(input: JSONObject): JSONObject = synchronized(lock) {
        val cfg = loadRouterConfig()
        val id = input.optString("id", "").trim()
        val name = input.optString("name", "").trim().ifEmpty { "Suscripción Clash" }
        val url = input.optString("url", "").trim()
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            throw IllegalArgumentException("La URL debe empezar con http:// o https://")
        }
        val subs = cfg.optJSONArray("subscriptions") ?: JSONArray()
        val newSub = JSONObject()
            .put("id", id.ifEmpty { YamlCodec.randomHexId("sub-") })
            .put("name", name)
            .put("url", url)
            .put("updated_at", "")
        val next = JSONArray()
        var replaced = false
        for (i in 0 until subs.length()) {
            val s = subs.optJSONObject(i) ?: continue
            if (id.isNotEmpty() && s.optString("id") == id) {
                next.put(newSub)
                replaced = true
            } else {
                next.put(s)
            }
        }
        if (!replaced) next.put(newSub)
        cfg.put("subscriptions", next)
        writeRouterConfig(cfg)
        cfg
    }

    fun deleteSubscription(subId: String): JSONObject = synchronized(lock) {
        val cfg = loadRouterConfig()
        val subs = cfg.optJSONArray("subscriptions") ?: JSONArray()
        val next = JSONArray()
        for (i in 0 until subs.length()) {
            val s = subs.optJSONObject(i) ?: continue
            if (s.optString("id") != subId) next.put(s)
        }
        cfg.put("subscriptions", next)
        writeRouterConfig(cfg)
        cfg
    }

    fun fetchSubscriptionYaml(subId: String): Pair<String, String> {
        val cfg = loadRouterConfig()
        val subs = cfg.optJSONArray("subscriptions") ?: JSONArray()
        val sub = (0 until subs.length()).mapNotNull { subs.optJSONObject(it) }.firstOrNull { it.optString("id") == subId }
            ?: throw RuntimeException("Suscripción no encontrada")
        val urlStr = sub.optString("url")
        val conn = (java.net.URL(urlStr).openConnection() as java.net.HttpURLConnection).apply {
            instanceFollowRedirects = true
            connectTimeout = 10_000
            readTimeout = 20_000
            setRequestProperty("User-Agent", "ClashMetaForAndroid/2.10 OpenClash/0.47.110")
        }
        if (conn.responseCode !in 200..299) {
            throw RuntimeException("Error HTTP ${conn.responseCode} descargando suscripción")
        }
        val yaml = conn.inputStream.bufferedReader(StandardCharsets.UTF_8).readText()
        conn.disconnect()
        synchronized(lock) {
            val fresh = loadRouterConfig()
            val list = fresh.optJSONArray("subscriptions") ?: JSONArray()
            for (i in 0 until list.length()) {
                val item = list.optJSONObject(i) ?: continue
                if (item.optString("id") == subId) {
                    item.put("updated_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
                }
            }
            writeRouterConfig(fresh)
        }
        return sub.optString("name") to yaml
    }

    fun buildDebugSnapshot(coreVersion: String, routerRuntime: JSONObject): String {
        val router = loadRouterConfig()
        val tunnels = loadTunnels()
        val sb = StringBuilder()
        sb.append("=== OpenClash Mod Android Debug Snapshot ===\n")
        sb.append("Generated: ").append(OffsetDateTime.now()).append("\n")
        sb.append("OC Mod: ").append(RouterConfigEngine.OC_MOD_VERSION).append(" | Core: ").append(coreVersion).append("\n")
        sb.append("Status: ").append(routerRuntime.optString("status")).append(" | SOCKS: ")
            .append(router.optString("listen_host")).append(":").append(router.optInt("socks_port"))
            .append(" | HTTP: ").append(router.optInt("http_port"))
            .append(" | Clash API: ").append(router.optInt("cn_port", 9090)).append("\n")
        sb.append("Mode: ").append(router.optString("proxy_mode")).append(" | Active Profile: ")
            .append(router.optString("active_profile")).append("\n")
        sb.append("Tunnels: ").append(tunnels.size).append(" | Groups: ")
            .append(router.optJSONArray("groups")?.length() ?: 0).append(" | Rules: ")
            .append(router.optJSONArray("rules")?.length() ?: 0).append("\n")
        sb.append("Last Logs:\n")
        readTunnelLogs(RouterConfigEngine.ROUTER_ID, 40).forEach { sb.append("  ").append(it).append("\n") }
        return sb.toString()
    }

    fun exportFullBackup(): JSONObject = synchronized(lock) {
        val tunnelsArr = JSONArray()
        loadTunnels().forEach { tunnelsArr.put(it) }
        val profilesFile = File(dataDir, "profiles.json")
        val profiles = if (profilesFile.exists()) runCatching { JSONObject(profilesFile.readText(StandardCharsets.UTF_8)) }.getOrElse { JSONObject() } else JSONObject()
        JSONObject()
            .put("version", RouterConfigEngine.OC_MOD_VERSION)
            .put("exported_at", OffsetDateTime.now().format(DateTimeFormatter.ISO_OFFSET_DATE_TIME))
            .put("tunnels", tunnelsArr)
            .put("router", loadRouterConfig())
            .put("profiles", profiles)
    }

    fun restoreFullBackup(rawJson: String): Unit = synchronized(lock) {
        val bundle = JSONObject(rawJson)
        val tunnelsArr = bundle.optJSONArray("tunnels") ?: throw IllegalArgumentException("Backup inválido (falta tunnels)")
        val routerObj = bundle.optJSONObject("router") ?: throw IllegalArgumentException("Backup inválido (falta router)")
        val list = (0 until tunnelsArr.length()).mapNotNull { tunnelsArr.optJSONObject(it) }
        writeTunnels(list)
        val mergedRouter = RouterConfigEngine.defaultRouterConfig()
        val keys = routerObj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            mergedRouter.put(k, routerObj.get(k))
        }
        writeRouterConfig(mergedRouter)
        val profs = bundle.optJSONObject("profiles")
        if (profs != null) {
            File(dataDir, "profiles.json").writeText(profs.toString(2), StandardCharsets.UTF_8)
        }
    }
}
