package com.bywzero.openclash

import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

data class ParsedXray(
    val isJson: Boolean = false,
    val jsonBase: JSONObject? = null,
    val outbounds: JSONArray = JSONArray(),
    val proxyIdx: Int = 0,
    val proto: String,
    val host: String,
    val port: Int,
    val secret: String = "",
    val encryption: String = "none",
    val flow: String = "",
    val security: String = "none",
    val network: String = "tcp",
    val sni: String = "",
    val wsHost: String = "",
    val path: String = "/",
    val serviceName: String = "",
    val fp: String = "",
    val alpn: String = "",
    val insecure: Boolean = false,
    val pcs: String = "",
    val vcn: String = "",
    val pbk: String = "",
    val sid: String = "",
    val spx: String = "",
    val name: String = "",
    val label: String = "",
)

object XrayParser {

    fun fetchPeerCertSha256(host: String, port: Int, sni: String): String? {
        return try {
            val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, trustAll, SecureRandom())
            val socket = ctx.socketFactory.createSocket() as SSLSocket
            socket.use { s ->
                val targetSni = sni.ifBlank { host }
                val params = s.sslParameters
                if (targetSni.any { it.isLetter() }) {
                    params.serverNames = listOf(SNIHostName(targetSni))
                }
                s.sslParameters = params
                s.soTimeout = 5000
                s.connect(InetSocketAddress(host, port), 5000)
                s.startHandshake()
                val cert = s.session.peerCertificates.firstOrNull() ?: return null
                val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                digest.joinToString("") { "%02x".format(it) }
            }
        } catch (_: Exception) {
            null
        }
    }

    fun extractXrayOutboundEndpoint(ob: JSONObject): Pair<String, Int> {
        val settings = ob.optJSONObject("settings")
        if (settings != null) {
            val vnext = settings.optJSONArray("vnext")
            if (vnext != null && vnext.length() > 0) {
                val v = vnext.optJSONObject(0)
                if (v != null) {
                    return Pair(v.optString("address", ""), v.optInt("port", 443))
                }
            }
            val servers = settings.optJSONArray("servers")
            if (servers != null && servers.length() > 0) {
                val s = servers.optJSONObject(0)
                if (s != null) {
                    return Pair(s.optString("address", ""), s.optInt("port", 443))
                }
            }
        }
        val host = ob.optString("address", ob.optString("server", ""))
        val port = ob.optInt("port", 443)
        return Pair(host, port)
    }

    fun normalizeFlatXrayOutbound(j: JSONObject): JSONObject {
        val proto = j.optString("protocol", j.optString("proto", "vless")).trim().lowercase()
        val host = j.optString("address", j.optString("server", j.optString("add", ""))).trim()
        val port = j.optInt("port", 443)
        val id = j.optString("id", j.optString("uuid", j.optString("password", j.optString("secret", "")))).trim()
        if (host.isEmpty() || id.isEmpty()) {
            throw IllegalArgumentException("JSON Xray incompleto (falta address/server o id/password)")
        }
        val enc = j.optString("encryption", if (proto == "vmess") "auto" else "none").trim()
        val flow = j.optString("flow", "").trim()
        val net = j.optString("network", j.optString("type", "tcp")).trim().lowercase().ifEmpty { "tcp" }
        val defaultSec = if (proto == "trojan") "tls" else "none"
        val sec = j.optString("security", defaultSec).trim().lowercase().ifEmpty { "none" }
        val sni = j.optString("sni", j.optString("serverName", "")).trim()
        val fp = j.optString("fp", j.optString("fingerprint", "")).trim()
        val path = j.optString("path", "/").ifEmpty { "/" }
        val wsh = j.optString("host", j.optString("ws_host", "")).trim()
        val insec = j.optBoolean("allowInsecure", false) || j.optBoolean("insecure", false)

        val ob = JSONObject().put("protocol", proto)
        when (proto) {
            "vless" -> {
                val u = JSONObject()
                    .put("id", id)
                    .put("encryption", enc.ifEmpty { "none" })
                if (flow.isNotEmpty()) u.put("flow", flow)
                ob.put("settings", JSONObject().put("vnext", JSONArray().put(
                    JSONObject().put("address", host).put("port", port).put("users", JSONArray().put(u))
                )))
            }
            "trojan" -> {
                ob.put("settings", JSONObject().put("servers", JSONArray().put(
                    JSONObject().put("address", host).put("port", port).put("password", id)
                )))
            }
            else -> {
                val u = JSONObject().put("id", id).put("security", enc.ifEmpty { "auto" })
                ob.put("settings", JSONObject().put("vnext", JSONArray().put(
                    JSONObject().put("address", host).put("port", port).put("users", JSONArray().put(u))
                )))
            }
        }

        val stream = JSONObject()
            .put("network", net)
            .put("security", sec)
        when (net) {
            "ws" -> {
                val ws = JSONObject().put("path", path)
                if (wsh.isNotEmpty()) ws.put("headers", JSONObject().put("Host", wsh))
                stream.put("wsSettings", ws)
            }
            "grpc" -> {
                stream.put("grpcSettings", JSONObject().put("serviceName", j.optString("serviceName", path.trimStart('/'))))
            }
            "httpupgrade" -> {
                val hu = JSONObject().put("path", path)
                if (wsh.isNotEmpty()) hu.put("host", wsh)
                stream.put("httpupgradeSettings", hu)
            }
            "xhttp", "splithttp" -> {
                val xh = JSONObject().put("path", path)
                if (wsh.isNotEmpty()) xh.put("host", wsh)
                stream.put("xhttpSettings", xh)
            }
        }
        if (sec == "tls") {
            val tls = JSONObject().put("serverName", sni.ifEmpty { host })
            val rawAlpn = j.opt("alpn")
            if (rawAlpn is JSONArray && rawAlpn.length() > 0) {
                tls.put("alpn", rawAlpn)
            } else if (rawAlpn is String && rawAlpn.isNotBlank()) {
                val arr = JSONArray()
                rawAlpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                if (arr.length() > 0) tls.put("alpn", arr)
            }
            if (fp.isNotEmpty()) tls.put("fingerprint", fp)
            val pcs = j.optString("pinnedPeerCertSha256", j.optString("pcs", "")).trim()
            val vcn = j.optString("verifyPeerCertByName", j.optString("vcn", "")).trim()
            when {
                pcs.isNotEmpty() -> tls.put("pinnedPeerCertSha256", pcs)
                vcn.isNotEmpty() -> tls.put("verifyPeerCertByName", vcn)
                insec -> tls.put("allowInsecure", true)
            }
            stream.put("tlsSettings", tls)
        } else if (sec == "reality") {
            stream.put("realitySettings", JSONObject()
                .put("serverName", sni.ifEmpty { host })
                .put("fingerprint", fp.ifEmpty { "chrome" })
                .put("publicKey", j.optString("publicKey", j.optString("pbk", "")).trim())
                .put("shortId", j.optString("shortId", j.optString("sid", "")).trim())
                .put("spiderX", j.optString("spiderX", j.optString("spx", "")))
            )
        }
        ob.put("streamSettings", stream)
        return ob
    }

    fun parseXrayJsonInput(raw: String): ParsedXray {
        val trimmed = raw.trim()
        val outbounds: JSONArray
        var baseCfg: JSONObject? = null
        var remarks = ""

        try {
            if (trimmed.startsWith("[")) {
                outbounds = JSONArray(trimmed)
            } else {
                val decoded = JSONObject(trimmed)
                remarks = decoded.optString("remarks", decoded.optString("ps", decoded.optString("name", ""))).trim()
                when {
                    decoded.has("outbounds") && decoded.opt("outbounds") is JSONArray -> {
                        baseCfg = decoded
                        outbounds = decoded.getJSONArray("outbounds")
                    }
                    decoded.has("protocol") -> {
                        val normalized = if (decoded.optJSONObject("settings") != null) decoded else normalizeFlatXrayOutbound(decoded)
                        outbounds = JSONArray().put(normalized)
                    }
                    decoded.has("address") || decoded.has("server") || decoded.has("add") -> {
                        outbounds = JSONArray().put(normalizeFlatXrayOutbound(decoded))
                    }
                    else -> throw IllegalArgumentException("JSON sin bloque outbounds ni protocolo VLESS/Trojan/VMess válido")
                }
            }
        } catch (e: IllegalArgumentException) {
            throw e
        } catch (e: Exception) {
            throw IllegalArgumentException("JSON Xray inválido: ${e.message}")
        }

        val skipProtos = setOf("freedom", "blackhole", "dns", "loopback")
        var proxyIdx = -1
        var proxyOb: JSONObject? = null
        for (i in 0 until outbounds.length()) {
            val ob = outbounds.optJSONObject(i) ?: continue
            val proto = ob.optString("protocol", "").lowercase()
            if (proto.isNotEmpty() && proto !in skipProtos) {
                proxyIdx = i
                proxyOb = ob
                break
            }
        }
        if (proxyOb == null) {
            throw IllegalArgumentException("No se encontró un outbound proxy (vless/trojan/vmess/...) en el JSON")
        }

        val proto = proxyOb.optString("protocol", "xray").lowercase()
        val (host, port) = extractXrayOutboundEndpoint(proxyOb)
        if (host.isEmpty()) {
            throw IllegalArgumentException("El outbound JSON no contiene dirección de servidor (address)")
        }
        val stream = proxyOb.optJSONObject("streamSettings") ?: JSONObject()
        val net = stream.optString("network", "tcp").lowercase().ifEmpty { "tcp" }
        val sec = stream.optString("security", "none").lowercase().ifEmpty { "none" }
        val tls = stream.optJSONObject("tlsSettings") ?: JSONObject()
        val real = stream.optJSONObject("realitySettings") ?: JSONObject()
        val sni = tls.optString("serverName", real.optString("serverName", "")).trim()
        val pcs = tls.optString("pinnedPeerCertSha256", "").trim()
        val vcn = tls.optString("verifyPeerCertByName", "").trim()
        val insec = tls.optBoolean("allowInsecure", false)

        if (remarks.isEmpty()) {
            val tag = proxyOb.optString("tag", "").trim()
            remarks = if (tag.isEmpty() || tag.lowercase() in setOf("proxy", "out", "vless", "vmess", "trojan")) host else tag
        }

        val label = "$host:$port · $net" + (if (sec != "none") " · $sec" else "") + " · JSON"
        return ParsedXray(
            isJson = true,
            jsonBase = baseCfg,
            outbounds = outbounds,
            proxyIdx = proxyIdx,
            proto = proto,
            host = host,
            port = port,
            security = sec,
            network = net,
            sni = sni,
            insecure = insec,
            pcs = pcs,
            vcn = vcn,
            name = remarks,
            label = label,
        )
    }

    private fun decodeUrl(s: String): String {
        return try {
            URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8.name())
        } catch (_: Exception) {
            s
        }
    }

    private fun decodeQuery(rawQuery: String?): Map<String, String> {
        val map = mutableMapOf<String, String>()
        if (rawQuery.isNullOrEmpty()) return map
        for (pair in rawQuery.split("&")) {
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val k = decodeUrl(pair.substring(0, idx))
                val v = decodeUrl(pair.substring(idx + 1))
                map[k] = v
            } else if (pair.isNotEmpty()) {
                map[decodeUrl(pair)] = ""
            }
        }
        return map
    }

    private data class LenientParts(
        val scheme: String,
        val user: String,
        val host: String,
        val port: Int,
        val rawQuery: String,
        val rawFragment: String
    )

    private fun parseLenientUri(rawUri: String): LenientParts {
        val schemeIdx = rawUri.indexOf("://")
        if (schemeIdx <= 0) {
            throw IllegalArgumentException("URI inválida (usa vless://, trojan://, vmess:// o JSON)")
        }
        val scheme = rawUri.substring(0, schemeIdx).trim().lowercase()
        var rest = rawUri.substring(schemeIdx + 3)

        val hashIdx = rest.indexOf('#')
        val rawFrag = if (hashIdx >= 0) {
            val f = rest.substring(hashIdx + 1)
            rest = rest.substring(0, hashIdx)
            f
        } else ""

        val qIdx = rest.indexOf('?')
        val rawQuery = if (qIdx >= 0) {
            val q = rest.substring(qIdx + 1)
            rest = rest.substring(0, qIdx)
            q
        } else ""

        val slashIdx = rest.indexOf('/')
        val authority = (if (slashIdx >= 0) rest.substring(0, slashIdx) else rest).trim()
        val atIdx = authority.lastIndexOf('@')
        if (atIdx <= 0) {
            throw IllegalArgumentException("URI inválida: falta usuario/UUID antes de @")
        }
        val user = decodeUrl(authority.substring(0, atIdx))
        val hostPort = authority.substring(atIdx + 1).trim()
        val host: String
        val port: Int
        if (hostPort.startsWith("[")) {
            val endBr = hostPort.indexOf(']')
            if (endBr <= 1) throw IllegalArgumentException("URI inválida: IPv6 mal formado")
            host = hostPort.substring(1, endBr).trim()
            val after = hostPort.substring(endBr + 1)
            port = if (after.startsWith(":")) after.substring(1).toIntOrNull() ?: 443 else 443
        } else {
            val colIdx = hostPort.lastIndexOf(':')
            if (colIdx > 0) {
                host = hostPort.substring(0, colIdx).trim()
                port = hostPort.substring(colIdx + 1).toIntOrNull() ?: 443
            } else {
                host = hostPort
                port = 443
            }
        }
        return LenientParts(scheme, user, host, port.coerceIn(1, 65535), rawQuery, rawFrag)
    }

    fun parseXrayUri(raw: String): ParsedXray {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            throw IllegalArgumentException("La URI o JSON Xray es obligatorio")
        }
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            return parseXrayJsonInput(trimmed)
        }
        val uriStr = trimmed.lineSequence().map { it.trim() }.firstOrNull {
            it.startsWith("vless://", true) || it.startsWith("trojan://", true) || it.startsWith("vmess://", true)
        } ?: trimmed

        if (uriStr.startsWith("vmess://", ignoreCase = true)) {
            val b64Raw = uriStr.substring(8).substringBefore('#').trim().replace('-', '+').replace('_', '/')
            val pad = (4 - b64Raw.length % 4) % 4
            val padded = b64Raw + "=".repeat(pad)
            val jsonText = String(Base64.getDecoder().decode(padded), StandardCharsets.UTF_8)
            val cfg = JSONObject(jsonText)
            val host = cfg.optString("add", "").trim()
            val secret = cfg.optString("id", "").trim()
            if (host.isEmpty() || secret.isEmpty()) {
                throw IllegalArgumentException("URI vmess:// inválida")
            }
            val port = cfg.optInt("port", 443)
            val net = cfg.optString("net", "tcp").lowercase().ifEmpty { "tcp" }
            val sec = if (cfg.optString("tls", "").lowercase() == "tls") "tls" else "none"
            val sni = cfg.optString("sni", cfg.optString("host", "")).trim()
            val label = "$host:$port · $net" + (if (sec != "none") " · $sec" else "")
            return ParsedXray(
                proto = "vmess",
                host = host,
                port = port,
                secret = secret,
                encryption = cfg.optString("scy", "auto").trim().ifEmpty { "auto" },
                security = sec,
                network = net,
                sni = sni,
                wsHost = cfg.optString("host", "").trim(),
                path = cfg.optString("path", "/").trim().ifEmpty { "/" },
                serviceName = cfg.optString("path", "").trim(),
                fp = cfg.optString("fp", "").trim(),
                alpn = cfg.optString("alpn", "").trim(),
                insecure = cfg.optBoolean("allowInsecure", false) || cfg.optInt("allowInsecure", 0) == 1,
                name = cfg.optString("ps", "").trim(),
                label = label,
            )
        }

        val parsed = parseLenientUri(uriStr)
        val scheme = parsed.scheme
        val host = parsed.host
        val user = parsed.user
        if (scheme !in setOf("vless", "trojan") || host.isEmpty() || user.isEmpty()) {
            throw IllegalArgumentException("URI inválida (usa vless://, trojan://, vmess:// o JSON)")
        }
        val port = parsed.port
        val q = decodeQuery(parsed.rawQuery)
        val network = (q["type"] ?: "tcp").trim().lowercase().ifEmpty { "tcp" }
        val defaultSec = if (scheme == "trojan") "tls" else "none"
        val security = (q["security"] ?: defaultSec).trim().lowercase().ifEmpty { "none" }
        val flow = (q["flow"] ?: "").trim()
        val insecFlag = q["insecure"]
        val allowFlag = q["allowInsecure"]
        val insecure = (!insecFlag.isNullOrEmpty() && insecFlag != "0" && insecFlag != "false") ||
            (!allowFlag.isNullOrEmpty() && allowFlag != "0" && allowFlag != "false")

        val labelParts = mutableListOf("$host:$port", network)
        if (security != "none") labelParts.add(security)
        if (flow.isNotEmpty()) labelParts.add(flow)

        return ParsedXray(
            proto = scheme,
            host = host,
            port = port,
            secret = user,
            encryption = (q["encryption"] ?: "none").trim().ifEmpty { "none" },
            flow = flow,
            security = security,
            network = network,
            sni = (q["sni"] ?: "").trim(),
            wsHost = (q["host"] ?: "").trim(),
            path = (q["path"] ?: "/").ifEmpty { "/" },
            serviceName = q["serviceName"] ?: "",
            fp = (q["fp"] ?: "").trim(),
            alpn = q["alpn"] ?: "",
            insecure = insecure,
            pcs = (q["pcs"] ?: q["pinnedPeerCertSha256"] ?: "").trim(),
            vcn = (q["vcn"] ?: q["verifyPeerCertByName"] ?: "").trim(),
            pbk = (q["pbk"] ?: "").trim(),
            sid = (q["sid"] ?: "").trim(),
            spx = q["spx"] ?: "",
            name = decodeUrl(parsed.rawFragment).trim(),
            label = labelParts.joinToString(" · "),
        )
    }

    fun buildXrayTunnelConfig(tunnel: JSONObject, fetchCert: Boolean = true): JSONObject {
        val p = parseXrayUri(tunnel.optString("uri", ""))
        val listenHost = tunnel.optString("listen_host", "127.0.0.1")
        val listenPort = tunnel.optInt("listen_port", 1080)

        val inbound = JSONObject()
            .put("listen", listenHost)
            .put("port", listenPort)
            .put("protocol", "socks")
            .put("settings", JSONObject().put("udp", true))

        if (p.isJson) {
            val cfg = if (p.jsonBase != null) JSONObject(p.jsonBase.toString()) else JSONObject()
            val outList = mutableListOf<JSONObject>()
            for (i in 0 until p.outbounds.length()) {
                val ob = p.outbounds.optJSONObject(i) ?: continue
                val obCopy = JSONObject(ob.toString())
                val stream = obCopy.optJSONObject("streamSettings")
                val tls = stream?.optJSONObject("tlsSettings")
                if (tls != null) {
                    val allowInsec = tls.optBoolean("allowInsecure", false)
                    tls.remove("allowInsecure")
                    if (allowInsec &&
                        tls.optString("pinnedPeerCertSha256", "").isEmpty() &&
                        tls.optString("verifyPeerCertByName", "").isEmpty() &&
                        fetchCert
                    ) {
                        val (oHost, oPort) = extractXrayOutboundEndpoint(obCopy)
                        val oSni = tls.optString("serverName", "").trim().ifEmpty { oHost }
                        if (oHost.isNotEmpty()) {
                            fetchPeerCertSha256(oHost, oPort, oSni)?.let { sha ->
                                tls.put("pinnedPeerCertSha256", sha)
                            }
                        }
                    }
                }
                outList.add(obCopy)
            }
            val routing = cfg.optJSONObject("routing")
            val hasRules = (routing?.optJSONArray("rules")?.length() ?: 0) > 0
            if (p.proxyIdx > 0 && p.proxyIdx < outList.size && !hasRules) {
                val mainOb = outList.removeAt(p.proxyIdx)
                outList.add(0, mainOb)
            }
            cfg.remove("stats")
            cfg.remove("api")
            cfg.remove("observatory")
            cfg.put("log", JSONObject().put("loglevel", "warning"))
            cfg.put("inbounds", JSONArray().put(inbound))
            val outArr = JSONArray()
            outList.forEach { outArr.put(it) }
            cfg.put("outbounds", outArr)
            return cfg
        }

        val outbound = JSONObject().put("protocol", p.proto)
        when (p.proto) {
            "vless" -> {
                val user = JSONObject()
                    .put("id", p.secret)
                    .put("encryption", p.encryption)
                if (p.flow.isNotEmpty()) user.put("flow", p.flow)
                outbound.put("settings", JSONObject().put("vnext", JSONArray().put(
                    JSONObject().put("address", p.host).put("port", p.port).put("users", JSONArray().put(user))
                )))
            }
            "trojan" -> {
                outbound.put("settings", JSONObject().put("servers", JSONArray().put(
                    JSONObject().put("address", p.host).put("port", p.port).put("password", p.secret)
                )))
            }
            "vmess" -> {
                outbound.put("settings", JSONObject().put("vnext", JSONArray().put(
                    JSONObject().put("address", p.host).put("port", p.port).put("users", JSONArray().put(
                        JSONObject().put("id", p.secret).put("security", p.encryption.ifEmpty { "auto" })
                    ))
                )))
            }
        }

        val stream = JSONObject()
            .put("network", p.network)
            .put("security", p.security)
        when (p.network) {
            "ws" -> {
                val ws = JSONObject().put("path", p.path)
                if (p.wsHost.isNotEmpty()) ws.put("headers", JSONObject().put("Host", p.wsHost))
                stream.put("wsSettings", ws)
            }
            "grpc" -> {
                stream.put("grpcSettings", JSONObject().put("serviceName", p.serviceName.ifEmpty { p.path.trimStart('/') }))
            }
            "httpupgrade" -> {
                val hu = JSONObject().put("path", p.path)
                if (p.wsHost.isNotEmpty()) hu.put("host", p.wsHost)
                stream.put("httpupgradeSettings", hu)
            }
            "xhttp", "splithttp" -> {
                val xh = JSONObject().put("path", p.path)
                if (p.wsHost.isNotEmpty()) xh.put("host", p.wsHost)
                stream.put("xhttpSettings", xh)
            }
        }
        if (p.security == "tls") {
            val sniName = p.sni.ifEmpty { p.host }
            val tls = JSONObject().put("serverName", sniName)
            if (p.alpn.isNotEmpty()) {
                val arr = JSONArray()
                p.alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }.forEach { arr.put(it) }
                if (arr.length() > 0) tls.put("alpn", arr)
            }
            if (p.fp.isNotEmpty()) tls.put("fingerprint", p.fp)
            when {
                p.pcs.isNotEmpty() -> tls.put("pinnedPeerCertSha256", p.pcs)
                p.vcn.isNotEmpty() -> tls.put("verifyPeerCertByName", p.vcn)
                p.insecure && fetchCert -> {
                    fetchPeerCertSha256(p.host, p.port, sniName)?.let { sha ->
                        tls.put("pinnedPeerCertSha256", sha)
                    }
                }
            }
            stream.put("tlsSettings", tls)
        } else if (p.security == "reality") {
            stream.put("realitySettings", JSONObject()
                .put("serverName", p.sni.ifEmpty { p.host })
                .put("fingerprint", p.fp.ifEmpty { "chrome" })
                .put("publicKey", p.pbk)
                .put("shortId", p.sid)
                .put("spiderX", p.spx)
            )
        }
        outbound.put("streamSettings", stream)

        return JSONObject()
            .put("log", JSONObject().put("loglevel", "warning"))
            .put("inbounds", JSONArray().put(inbound))
            .put("outbounds", JSONArray().put(outbound))
    }
}
