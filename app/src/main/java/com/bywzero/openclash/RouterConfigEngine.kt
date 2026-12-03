package com.bywzero.openclash

import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.net.URI

object RouterConfigEngine {
    const val ROUTER_ID = "__router__"
    const val DEFAULT_API_PORT = 10085
    const val OC_MOD_VERSION = "0.47.110-Android"

    private val ipv4Regex = Regex("""^(\d{1,3}\.){3}\d{1,3}$""")

    fun isIpLiteral(s: String): Boolean {
        if (s.isBlank()) return false
        if (ipv4Regex.matches(s)) {
            return s.split(".").all { it.toIntOrNull()?.let { n -> n in 0..255 } == true }
        }
        return s.contains(":")
    }

    fun isValidIp(s: String): Boolean = isIpLiteral(s) && try {
        InetAddress.getByName(s)
        true
    } catch (_: Exception) {
        false
    }

    fun defaultRouterConfig(): JSONObject = JSONObject()
        .put("enabled", true)
        .put("listen_host", "127.0.0.1")
        .put("socks_port", 1070)
        .put("http_port", 7890)
        .put("api_port", DEFAULT_API_PORT)
        .put("cn_port", 9090)
        .put("dashboard_secret", "")
        .put("proxy_auth_user", "")
        .put("proxy_auth_pass", "")
        .put("proxy_mode", "rule")
        .put("sniffer", true)
        .put("disable_quic", true)
        .put("udp_proxy", true)
        .put("respect_rules", true)
        .put("bypass_lan", true)
        .put("common_ports_only", false)
        .put("common_ports", "21,22,23,53,80,123,143,443,465,587,853,993,995,8080,8443")
        .put("ipv6_enable", false)
        .put("mtu", 8500)
        .put("log_level", "warning")
        .put("log_size_kb", 384)
        .put("mapdns_enabled", true)
        .put("dns_server", "1.1.1.1")
        .put("fakeip_range", "100.64.0.0/10")
        .put("custom_dns_bypass", "")
        .put("overwrite_rules", "")
        .put("wan_ac_black_ips", "")
        .put("wan_ac_black_ports", "")
        .put("custom_hosts", "")
        .put("urltest_interval", 30)
        .put("urltest_url", "https://www.gstatic.com/generate_204")
        .put("enable_meta_core", true)
        .put("stream_auto_select", false)
        .put("find_process_mode", "strict")
        .put("global_client_fingerprint", "chrome")
        .put("keep_alive_interval", 15)
        .put("tcp_concurrent", true)
        .put("unified_delay", true)
        .put("geodata_loader", "memconservative")
        .put("geo_auto_update", false)
        .put("geo_update_week_time", "1")
        .put("geosite_auto_update", false)
        .put("geo_custom_url", "")
        .put("geosite_custom_url", "")
        .put("enable_custom_clash_config", false)
        .put("append_wan_rules", false)
        .put("enable_custom_domain_dns_server", false)
        .put("fakeip_filter", "")
        .put("overwrite_dns", true)
        .put("overwrite_hosts", true)
        .put("overwrite_sniffer", true)
        .put("router_self_proxy", true)
        .put("skip_proxy_address", true)
        .put("small_flash_memory", false)
        .put("auto_update", false)
        .put("subscriptions", JSONArray())
        .put("auto_system_proxy", true)
        .put("auto_vpn", true)
        .put("active_profile", "reyre-s")
        .put("global_target", "direct")
        .put("desired_state", "stopped")
        .put("groups", JSONArray())
        .put("rules", JSONArray())

    fun sortRouterRules(rules: JSONArray): JSONArray {
        val active = mutableListOf<JSONObject>()
        val paused = mutableListOf<JSONObject>()
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            if (r.optBoolean("enabled", true)) active.add(r) else paused.add(r)
        }
        return JSONArray().apply {
            active.forEach { put(it) }
            paused.forEach { put(it) }
        }
    }

    fun parseClashPatternEntry(tok: String): String? {
        val clean = tok.trim().trim('"', '\'', '-')
        if (clean.isEmpty() || clean.startsWith("#")) return null
        val commaIdx = clean.indexOf(',')
        if (commaIdx < 0) {
            val dom = clean.lowercase()
            if (!Regex("""^[a-z0-9._-]+$""").matches(dom)) return null
            return "DOMAIN-SUFFIX,$dom"
        }
        val parts = clean.split(",")
        if (parts.size < 2) return null
        val kind = parts[0].trim().uppercase()
        val valRaw = parts[1].trim()
        if (valRaw.isEmpty()) return null
        return when (kind) {
            "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD" -> {
                val v = valRaw.lowercase()
                if (!Regex("""^[a-z0-9._-]+$""").matches(v)) null else "$kind,$v"
            }
            "IP-CIDR", "IP-CIDR6" -> {
                val base = valRaw.substringBefore("/")
                if (!isValidIp(base)) null else "IP-CIDR,$valRaw"
            }
            "DST-PORT" -> {
                if (!Regex("""^\d+(-\d+)?$""").matches(valRaw)) null else "DST-PORT,$valRaw"
            }
            else -> null
        }
    }

    fun parseRulePatterns(raw: String, matchType: String): List<String> {
        val tokens = raw.split(Regex("[\r\n,;\t]+"))
            .map { it.trim().trim('"', '\'') }
            .filter { it.isNotEmpty() }

        val valid = linkedSetOf<String>()
        if (matchType == "clash") {
            val lines = raw.split(Regex("[\r\n]+"))
            for (ln in lines) {
                val clean = ln.trim().trimStart('-').trim()
                if (clean.isEmpty() || clean.startsWith("#")) continue
                if (clean.contains(",")) {
                    parseClashPatternEntry(clean)?.let { valid.add(it) }
                } else {
                    for (sub in clean.split(Regex("""[,\s]+"""))) {
                        parseClashPatternEntry(sub)?.let { valid.add(it) }
                    }
                }
            }
            if (valid.isEmpty()) {
                throw IllegalArgumentException("Ingresa reglas Clash válidas (ej. DOMAIN-SUFFIX,youtube.com o IP-CIDR,1.1.1.0/24)")
            }
            return valid.toList()
        }

        for (t0 in tokens) {
            var t = t0
            if (matchType == "ip") {
                val base = t.substringBefore("/")
                if (!isValidIp(base)) {
                    throw IllegalArgumentException("IP/CIDR inválido: $t0")
                }
                if (t.contains("/")) {
                    val prefix = t.substringAfter("/").toIntOrNull() ?: -1
                    val maxBits = if (base.contains(":")) 128 else 32
                    if (prefix < 0 || prefix > maxBits) {
                        throw IllegalArgumentException("Máscara CIDR inválida en: $t0")
                    }
                }
                valid.add(t)
            } else {
                if (t.contains("://")) {
                    t = try { URI(t).host ?: t } catch (_: Exception) { t }
                }
                t = t.trimStart('.').lowercase()
                if (t.isEmpty() || !Regex("""^[a-z0-9._-]+$""").matches(t)) {
                    throw IllegalArgumentException("Patrón de dominio inválido: $t0")
                }
                valid.add(t)
            }
        }
        if (valid.isEmpty()) {
            throw IllegalArgumentException("Debes indicar al menos un sitio, dominio o IP")
        }
        return valid.toList()
    }

    fun routerOutboundTag(target: String, tunnelsById: Map<String, JSONObject>): String = when {
        target == "direct" -> "direct"
        target == "block" -> "block"
        tunnelsById.containsKey(target) -> "tun_$target"
        else -> "direct"
    }

    fun routerBalancerTag(groupId: String): String = "bal_$groupId"

    fun buildRouterXrayConfig(
        router: JSONObject,
        tunnels: List<JSONObject>,
        apiPortOverride: Int? = null
    ): JSONObject {
        val tunnelsById = tunnels.associateBy { it.optString("id") }
        val tunnelIdByName = tunnels.associate { it.optString("name").trim().lowercase() to it.optString("id") }
        val groupsById = linkedMapOf<String, JSONObject>()
        val groupIdByName = mutableMapOf<String, String>()
        val rawGroups = router.optJSONArray("groups") ?: JSONArray()
        for (i in 0 until rawGroups.length()) {
            val g = rawGroups.optJSONObject(i) ?: continue
            val members = g.optJSONArray("members") ?: JSONArray()
            val validMembers = mutableListOf<String>()
            for (j in 0 until members.length()) {
                val mid = members.optString(j)
                if (tunnelsById.containsKey(mid)) validMembers.add(mid)
            }
            if (validMembers.isNotEmpty()) {
                val gCopy = JSONObject(g.toString())
                gCopy.put("members", JSONArray(validMembers))
                val gid = gCopy.optString("id")
                groupsById[gid] = gCopy
                groupIdByName[gCopy.optString("name").trim().lowercase()] = gid
            }
        }

        val proxyMode = router.optString("proxy_mode", "rule")
        val globalTarget = router.optString("global_target", "direct")
        val usedTunnelIds = linkedSetOf<String>()
        val usedGroupIds = linkedSetOf<String>()

        fun resolveTargetName(rawRef: String): String {
            val ref = rawRef.trim()
            val lk = ref.lowercase()
            return when {
                lk in setOf("direct", "directo") -> "direct"
                lk in setOf("block", "reject", "bloquear") -> "block"
                lk == "proxy" -> globalTarget
                groupsById.containsKey(ref) || tunnelsById.containsKey(ref) -> ref
                groupIdByName.containsKey(lk) -> groupIdByName[lk]!!
                tunnelIdByName.containsKey(lk) -> tunnelIdByName[lk]!!
                else -> "direct"
            }
        }

        fun applyTarget(ruleObj: JSONObject, target: String) {
            val g = groupsById[target]
            if (g != null) {
                usedGroupIds.add(target)
                val mem = g.optJSONArray("members") ?: JSONArray()
                for (i in 0 until mem.length()) usedTunnelIds.add(mem.optString(i))
                ruleObj.put("balancerTag", routerBalancerTag(target))
            } else {
                if (tunnelsById.containsKey(target)) usedTunnelIds.add(target)
                ruleObj.put("outboundTag", routerOutboundTag(target, tunnelsById))
            }
        }

        val apiPort = apiPortOverride ?: router.optInt("api_port", DEFAULT_API_PORT)
        val xrayRules = JSONArray().put(
            JSONObject()
                .put("type", "field")
                .put("inboundTag", JSONArray().put("api"))
                .put("outboundTag", "api")
        )

        // Bypass LAN / private IPs if enabled
        if (router.optBoolean("bypass_lan", true) && proxyMode != "direct") {
            xrayRules.put(
                JSONObject()
                    .put("type", "field")
                    .put("ip", JSONArray().put("10.0.0.0/8").put("172.16.0.0/12").put("192.168.0.0/16").put("127.0.0.0/8"))
                    .put("outboundTag", "direct")
            )
        }

        // Disable QUIC UDP:443
        if (router.optBoolean("disable_quic", false) && proxyMode != "direct") {
            xrayRules.put(
                JSONObject()
                    .put("type", "field")
                    .put("network", "udp")
                    .put("port", "443")
                    .put("outboundTag", "block")
            )
        }

        // WAN Bypass Blacklist IPs / CIDRs (always direct)
        val blackIpsRaw = router.optString("wan_ac_black_ips", "").trim()
        if (blackIpsRaw.isNotEmpty() && proxyMode != "direct") {
            val bIps = JSONArray()
            blackIpsRaw.split(Regex("[\r\n,;\\s]+"))
                .map { it.trim() }
                .filter { it.isNotEmpty() && isValidIp(it.substringBefore("/")) }
                .forEach { bIps.put(it) }
            if (bIps.length() > 0) {
                xrayRules.put(
                    JSONObject()
                        .put("type", "field")
                        .put("ip", bIps)
                        .put("outboundTag", "direct")
                )
            }
        }

        // WAN Bypass Ports (always direct)
        val blackPortsRaw = router.optString("wan_ac_black_ports", "").trim()
        if (blackPortsRaw.isNotEmpty() && proxyMode != "direct") {
            val bPorts = blackPortsRaw.replace(" ", ",")
                .split(Regex("[,\r\n;]+"))
                .map { it.trim() }
                .filter { Regex("""^\d+(-\d+)?$""").matches(it) }
                .joinToString(",")
            if (bPorts.isNotEmpty()) {
                xrayRules.put(
                    JSONObject()
                        .put("type", "field")
                        .put("port", bPorts)
                        .put("outboundTag", "direct")
                )
            }
        }

        // Custom DNS Bypass Domains (always direct)
        val customDnsBypassRaw = router.optString("custom_dns_bypass", "").trim()
        if (customDnsBypassRaw.isNotEmpty() && proxyMode != "direct") {
            val bypassDomains = JSONArray()
            customDnsBypassRaw.split(Regex("[\r\n,;]+"))
                .map { it.trim().trimStart('.').lowercase() }
                .filter { it.isNotEmpty() && Regex("""^[a-z0-9._-]+$""").matches(it) }
                .forEach { bypassDomains.put("domain:$it") }
            if (bypassDomains.length() > 0) {
                xrayRules.put(
                    JSONObject()
                        .put("type", "field")
                        .put("domain", bypassDomains)
                        .put("outboundTag", "direct")
                )
            }
        }

        if (proxyMode == "rule") {
            // Overwrite custom rules prepended before regular category rules
            val overwriteRaw = router.optString("overwrite_rules", "").trim()
            if (overwriteRaw.isNotEmpty()) {
                for (rawLine in overwriteRaw.split(Regex("[\r\n]+"))) {
                    val ln = rawLine.trim().trimStart('-').trim()
                    if (ln.isEmpty() || ln.startsWith("#")) continue
                    val parts = ln.split(",").map { it.trim() }
                    if (parts.size < 3) continue
                    val kind = parts[0].uppercase()
                    val value = parts[1]
                    val target = resolveTargetName(parts[2])
                    val ruleObj = JSONObject().put("type", "field")
                    when (kind) {
                        "DOMAIN" -> ruleObj.put("domain", JSONArray().put("full:${value.lowercase()}"))
                        "DOMAIN-SUFFIX" -> ruleObj.put("domain", JSONArray().put("domain:${value.lowercase()}"))
                        "DOMAIN-KEYWORD" -> ruleObj.put("domain", JSONArray().put("keyword:${value.lowercase()}"))
                        "IP-CIDR", "IP-CIDR6" -> ruleObj.put("ip", JSONArray().put(value))
                        "DST-PORT" -> ruleObj.put("port", value)
                        else -> continue
                    }
                    applyTarget(ruleObj, target)
                    xrayRules.put(ruleObj)
                }
            }

            val rules = router.optJSONArray("rules") ?: JSONArray()
            for (i in 0 until rules.length()) {
                val r = rules.optJSONObject(i) ?: continue
                if (!r.optBoolean("enabled", true)) continue
                val pats = r.optJSONArray("patterns") ?: continue
                if (pats.length() == 0) continue
                val target = r.optString("target", "direct")
                val mt = r.optString("match_type", "domain")

                if (mt == "clash") {
                    val domains = JSONArray()
                    val ips = JSONArray()
                    val ports = mutableListOf<String>()
                    for (j in 0 until pats.length()) {
                        val pat = pats.optString(j)
                        if (!pat.contains(",")) {
                            domains.put("domain:$pat")
                            continue
                        }
                        val kind = pat.substringBefore(",").trim().uppercase()
                        val v = pat.substringAfter(",").trim()
                        if (v.isEmpty()) continue
                        when (kind) {
                            "DOMAIN" -> domains.put("full:$v")
                            "DOMAIN-SUFFIX" -> domains.put("domain:$v")
                            "DOMAIN-KEYWORD" -> domains.put("keyword:$v")
                            "IP-CIDR" -> ips.put(v)
                            "DST-PORT" -> ports.add(v)
                        }
                    }
                    if (domains.length() > 0) {
                        val rr = JSONObject().put("type", "field").put("domain", domains)
                        applyTarget(rr, target)
                        xrayRules.put(rr)
                    }
                    if (ips.length() > 0) {
                        val rr = JSONObject().put("type", "field").put("ip", ips)
                        applyTarget(rr, target)
                        xrayRules.put(rr)
                    }
                    if (ports.isNotEmpty()) {
                        val rr = JSONObject().put("type", "field").put("port", ports.joinToString(","))
                        applyTarget(rr, target)
                        xrayRules.put(rr)
                    }
                } else if (mt == "ip") {
                    val rr = JSONObject().put("type", "field").put("ip", pats)
                    applyTarget(rr, target)
                    xrayRules.put(rr)
                } else {
                    val prefix = when (mt) {
                        "full" -> "full:"
                        "keyword" -> "keyword:"
                        else -> "domain:"
                    }
                    val doms = JSONArray()
                    for (j in 0 until pats.length()) doms.put(prefix + pats.optString(j))
                    val rr = JSONObject().put("type", "field").put("domain", doms)
                    applyTarget(rr, target)
                    xrayRules.put(rr)
                }
            }

            if (router.optBoolean("common_ports_only", false)) {
                val cPorts = router.optString("common_ports", "").replace(" ", ",")
                    .split(",").map { it.trim() }.filter { it.isNotEmpty() }.joinToString(",")
                if (cPorts.isNotEmpty()) {
                    val cpRule = JSONObject().put("type", "field").put("port", cPorts)
                    applyTarget(cpRule, globalTarget)
                    xrayRules.put(cpRule)
                    xrayRules.put(JSONObject().put("type", "field").put("network", "tcp,udp").put("outboundTag", "direct"))
                } else {
                    val catchAll = JSONObject().put("type", "field").put("network", "tcp,udp")
                    applyTarget(catchAll, globalTarget)
                    xrayRules.put(catchAll)
                }
            } else {
                val catchAll = JSONObject().put("type", "field").put("network", "tcp,udp")
                applyTarget(catchAll, globalTarget)
                xrayRules.put(catchAll)
            }
        } else if (proxyMode == "global") {
            val catchAll = JSONObject().put("type", "field").put("network", "tcp,udp")
            applyTarget(catchAll, globalTarget)
            xrayRules.put(catchAll)
        } else {
            xrayRules.put(
                JSONObject()
                    .put("type", "field")
                    .put("network", "tcp,udp")
                    .put("outboundTag", "direct")
            )
        }

        val outboundsMap = linkedMapOf<String, JSONObject>()
        for (tid in usedTunnelIds) {
            val t = tunnelsById[tid] ?: continue
            val tag = routerOutboundTag(tid, tunnelsById)
            outboundsMap[tag] = JSONObject()
                .put("tag", tag)
                .put("protocol", "socks")
                .put("settings", JSONObject().put("servers", JSONArray().put(
                    JSONObject()
                        .put("address", t.optString("listen_host", "127.0.0.1"))
                        .put("port", t.optInt("listen_port", 1080))
                )))
        }
        outboundsMap["direct"] = JSONObject().put("tag", "direct").put("protocol", "freedom")
        outboundsMap["block"] = JSONObject().put("tag", "block").put("protocol", "blackhole")

        val defaultTag = if (proxyMode == "direct") {
            "direct"
        } else if (tunnelsById.containsKey(globalTarget) || globalTarget == "block") {
            routerOutboundTag(globalTarget, tunnelsById)
        } else {
            "direct"
        }
        val orderedOutbounds = JSONArray()
        outboundsMap.remove(defaultTag)?.let { orderedOutbounds.put(it) }
        outboundsMap.values.forEach { orderedOutbounds.put(it) }

        val balancers = JSONArray()
        val observedTags = linkedSetOf<String>()
        for (gid in usedGroupIds) {
            val g = groupsById[gid] ?: continue
            val members = g.optJSONArray("members") ?: JSONArray()
            val sel = JSONArray()
            for (i in 0 until members.length()) {
                sel.put(routerOutboundTag(members.optString(i), tunnelsById))
            }
            val isLb = g.optString("type", "failover") == "load_balance"
            val bal = JSONObject()
                .put("tag", routerBalancerTag(gid))
                .put("selector", sel)
                .put("strategy", JSONObject().put("type", if (isLb) "roundRobin" else "leastPing"))
            if (!isLb) {
                bal.put("fallbackTag", if (g.optString("fallback", "direct") == "block") "block" else "direct")
                for (i in 0 until sel.length()) observedTags.add(sel.optString(i))
            }
            balancers.put(bal)
        }

        val snifferOn = router.optBoolean("sniffer", true)
        val sniffCfg = if (snifferOn) {
            JSONObject()
                .put("enabled", true)
                .put("destOverride", JSONArray().put("http").put("tls").put("quic"))
                .put("routeOnly", false)
        } else {
            JSONObject().put("enabled", false)
        }

        val listenHost = router.optString("listen_host", "127.0.0.1")
        val udpEnabled = router.optBoolean("udp_proxy", true)
        val authUser = router.optString("proxy_auth_user", "").trim()
        val authPass = router.optString("proxy_auth_pass", "")
        val hasAuth = authUser.isNotEmpty() && authPass.isNotEmpty()

        val socksSettings = JSONObject().put("udp", udpEnabled)
        if (hasAuth) {
            socksSettings.put("auth", "password")
                .put("accounts", JSONArray().put(JSONObject().put("user", authUser).put("pass", authPass)))
        }

        val inbounds = JSONArray().put(
            JSONObject()
                .put("tag", "socks-in")
                .put("listen", listenHost)
                .put("port", router.optInt("socks_port", 1070))
                .put("protocol", "socks")
                .put("settings", socksSettings)
                .put("sniffing", sniffCfg)
        )
        val httpPort = router.optInt("http_port", 7890)
        if (httpPort > 0) {
            val httpIn = JSONObject()
                .put("tag", "http-in")
                .put("listen", listenHost)
                .put("port", httpPort)
                .put("protocol", "http")
                .put("sniffing", sniffCfg)
            if (hasAuth) {
                httpIn.put("settings", JSONObject().put("accounts", JSONArray().put(
                    JSONObject().put("user", authUser).put("pass", authPass)
                )))
            }
            inbounds.put(httpIn)
        }

        val routing = JSONObject()
            .put("domainStrategy", "AsIs")
            .put("rules", xrayRules)
        if (balancers.length() > 0) {
            routing.put("balancers", balancers)
        }

        val apiServices = JSONArray().put("StatsService").put("RoutingService")
        if (observedTags.isNotEmpty()) apiServices.put("ObservatoryService")

        val logLevel = router.optString("log_level", "warning").let {
            if (it in setOf("debug", "info", "warning", "error", "none")) it else "warning"
        }

        val dnsObj = JSONObject().put("servers", JSONArray().put(router.optString("dns_server", "1.1.1.1").ifEmpty { "1.1.1.1" }))
        val customHostsRaw = router.optString("custom_hosts", "").trim()
        if (customHostsRaw.isNotEmpty()) {
            val hostsMap = JSONObject()
            for (rawLn in customHostsRaw.split(Regex("[\r\n]+"))) {
                val ln = rawLn.trim()
                if (ln.isEmpty() || ln.startsWith("#")) continue
                val parts = if (":" in ln && !isValidIp(ln)) {
                    ln.split(":", limit = 2).map { it.trim().trim('"', '\'') }
                } else {
                    ln.split(Regex("""\s+""")).map { it.trim() }
                }
                if (parts.size >= 2) {
                    val dom: String
                    val ip: String
                    if (isValidIp(parts[0])) {
                        ip = parts[0]; dom = parts[1].lowercase()
                    } else if (isValidIp(parts[1])) {
                        dom = parts[0].lowercase(); ip = parts[1]
                    } else continue
                    if (dom.isNotEmpty()) hostsMap.put(dom, ip)
                }
            }
            if (hostsMap.length() > 0) dnsObj.put("hosts", hostsMap)
        }

        val cfg = JSONObject()
            .put("log", JSONObject().put("loglevel", logLevel))
            .put("dns", dnsObj)
            .put("stats", JSONObject())
            .put("api", JSONObject()
                .put("tag", "api")
                .put("listen", "127.0.0.1:$apiPort")
                .put("services", apiServices)
            )
            .put("policy", JSONObject().put("system", JSONObject()
                .put("statsInboundUplink", true)
                .put("statsInboundDownlink", true)
                .put("statsOutboundUplink", true)
                .put("statsOutboundDownlink", true)
            ))
            .put("inbounds", inbounds)
            .put("outbounds", orderedOutbounds)
            .put("routing", routing)

        if (observedTags.isNotEmpty()) {
            val selArr = JSONArray()
            observedTags.forEach { selArr.put(it) }
            val probeUrl = router.optString("urltest_url", "https://www.gstatic.com/generate_204").trim()
                .ifEmpty { "https://www.gstatic.com/generate_204" }
            val probeSec = router.optInt("urltest_interval", 30).coerceIn(5, 3600)
            cfg.put("observatory", JSONObject()
                .put("subjectSelector", selArr)
                .put("probeURL", probeUrl)
                .put("probeInterval", "${probeSec}s")
            )
        }
        return cfg
    }

    fun ipInCidr(ip: String, cidr: String): Boolean {
        if (!cidr.contains("/")) return ip == cidr
        val netStr = cidr.substringBefore("/")
        val bits = cidr.substringAfter("/").toIntOrNull() ?: return false
        return try {
            val ipBin = InetAddress.getByName(ip).address
            val netBin = InetAddress.getByName(netStr).address
            if (ipBin.size != netBin.size) return false
            val fullBytes = bits / 8
            val rem = bits % 8
            for (i in 0 until fullBytes) {
                if (ipBin[i] != netBin[i]) return false
            }
            if (rem > 0) {
                val maskByte = (0xFF shl (8 - rem)) and 0xFF
                if ((ipBin[fullBytes].toInt() and maskByte) != (netBin[fullBytes].toInt() and maskByte)) {
                    return false
                }
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    fun matchRouterRule(router: JSONObject, urlStr: String): JSONObject {
        val proxyMode = router.optString("proxy_mode", "rule")
        if (proxyMode == "direct") {
            return JSONObject()
                .put("matched", false)
                .put("rule_id", JSONObject.NULL)
                .put("rule_name", "Modo Direct")
                .put("pattern", "*")
                .put("match_type", "direct")
                .put("target", "direct")
        }
        if (proxyMode == "global") {
            return JSONObject()
                .put("matched", false)
                .put("rule_id", JSONObject.NULL)
                .put("rule_name", "Modo Global")
                .put("pattern", "*")
                .put("match_type", "global")
                .put("target", router.optString("global_target", "direct"))
        }

        val uri = try { URI(urlStr) } catch (_: Exception) { null }
        val host = (uri?.host ?: "").lowercase().trim('[', ']')
        val port = if (uri != null && uri.port > 0) uri.port else if (urlStr.lowercase().startsWith("https://")) 443 else 80
        val isIp = isIpLiteral(host)

        val rules = router.optJSONArray("rules") ?: JSONArray()
        for (i in 0 until rules.length()) {
            val r = rules.optJSONObject(i) ?: continue
            if (!r.optBoolean("enabled", true)) continue
            val mt = r.optString("match_type", "domain")
            val pats = r.optJSONArray("patterns") ?: JSONArray()
            for (j in 0 until pats.length()) {
                val pat = pats.optString(j)
                var hit = false
                if (mt == "clash") {
                    if (pat.contains(",")) {
                        val kind = pat.substringBefore(",").trim().uppercase()
                        val v = pat.substringAfter(",").trim().lowercase()
                        hit = when (kind) {
                            "IP-CIDR" -> isIp && ipInCidr(host, v)
                            "DST-PORT" -> if (v.contains("-")) {
                                val min = v.substringBefore("-").toIntOrNull() ?: -1
                                val max = v.substringAfter("-").toIntOrNull() ?: -1
                                port in min..max
                            } else {
                                port == (v.toIntOrNull() ?: -1)
                            }
                            else -> if (!isIp && host.isNotEmpty()) {
                                when (kind) {
                                    "DOMAIN" -> host == v
                                    "DOMAIN-KEYWORD" -> host.contains(v)
                                    "DOMAIN-SUFFIX" -> host == v || host.endsWith(".$v")
                                    else -> false
                                }
                            } else false
                        }
                    } else if (!isIp && host.isNotEmpty()) {
                        hit = host == pat || host.endsWith(".$pat")
                    }
                } else if (mt == "ip") {
                    hit = isIp && ipInCidr(host, pat)
                } else if (!isIp && host.isNotEmpty()) {
                    hit = when (mt) {
                        "full" -> host == pat
                        "keyword" -> host.contains(pat)
                        else -> host == pat || host.endsWith(".$pat")
                    }
                }
                if (hit) {
                    return JSONObject()
                        .put("matched", true)
                        .put("rule_id", r.optString("id"))
                        .put("rule_name", r.optString("name"))
                        .put("pattern", pat)
                        .put("match_type", mt)
                        .put("target", r.optString("target"))
                }
            }
        }

        return JSONObject()
            .put("matched", false)
            .put("rule_id", JSONObject.NULL)
            .put("rule_name", "Regla Global")
            .put("pattern", "*")
            .put("match_type", "global")
            .put("target", router.optString("global_target", "direct"))
    }
}
