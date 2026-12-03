package com.bywzero.openclash

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreEngineTests {

    @Test
    fun parseVlessUriAndJsonVariants() {
        val uri = "vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?type=ws&security=tls&sni=vpn.example.com&host=cdn.example.com&path=%2Fws#Nodo1"
        val p1 = XrayParser.parseXrayUri(uri)
        assertEquals("vless", p1.proto)
        assertEquals("vpn.example.com", p1.host)
        assertEquals(443, p1.port)
        assertEquals("ws", p1.network)
        assertEquals("tls", p1.security)
        assertEquals("Nodo1", p1.name)

        val tun1 = JSONObject().put("listen_host", "127.0.0.1").put("listen_port", 1081).put("uri", uri)
        val cfg1 = XrayParser.buildXrayTunnelConfig(tun1, fetchCert = false)
        assertEquals(1081, cfg1.getJSONArray("inbounds").getJSONObject(0).getInt("port"))

        val flatJson = """
            {"remarks":"FlatVLESS","protocol":"vless","address":"1.2.3.4","port":443,"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","network":"tcp","security":"tls","sni":"1.2.3.4","allowInsecure":true}
        """.trimIndent()
        val p2 = XrayParser.parseXrayUri(flatJson)
        assertTrue(p2.isJson)
        assertEquals("vless", p2.proto)
        assertEquals("FlatVLESS", p2.name)
        val cfg2 = XrayParser.buildXrayTunnelConfig(
            JSONObject().put("listen_host", "127.0.0.1").put("listen_port", 1082).put("uri", flatJson),
            fetchCert = false
        )
        val ob2 = cfg2.getJSONArray("outbounds").getJSONObject(0)
        assertFalse(ob2.getJSONObject("streamSettings").getJSONObject("tlsSettings").optBoolean("allowInsecure", false))

        // Lenient VLESS URI with spaces, emojis, brackets, pipe and underscored subdomain
        val emojiUri = "vless://11111111-2222-3333-4444-555555555555@sg_1.example.com:443?security=tls&type=ws&path=/ws?ed=2048#🇵🇪 Peru | [SG 1]"
        val p3 = XrayParser.parseXrayUri(emojiUri)
        assertEquals("vless", p3.proto)
        assertEquals("sg_1.example.com", p3.host)
        assertEquals(443, p3.port)
        assertEquals("🇵🇪 Peru | [SG 1]", p3.name)
    }

    @Test
    fun buildRouterConfigWithPluginSettingsAndOverwrite() {
        val router = RouterConfigEngine.defaultRouterConfig()
            .put("bypass_lan", true)
            .put("disable_quic", true)
            .put("udp_proxy", false)
            .put("proxy_auth_user", "alice")
            .put("proxy_auth_pass", "secret")
            .put("wan_ac_black_ips", "1.0.0.1/32")
            .put("custom_hosts", "127.0.0.1 router.local")
            .put("urltest_interval", 45)
            .put("overwrite_rules", "DOMAIN-SUFFIX,chatgpt.com,tun-1\nIP-CIDR,1.1.1.1/32,DIRECT")
            .put("global_target", "grp-1")
            .put("groups", JSONArray().put(
                JSONObject()
                    .put("id", "grp-1")
                    .put("name", "Failover")
                    .put("type", "failover")
                    .put("members", JSONArray().put("tun-1"))
                    .put("fallback", "direct")
            ))

        val tunnels = listOf(
            JSONObject().put("id", "tun-1").put("name", "US-1").put("listen_host", "127.0.0.1").put("listen_port", 1080)
        )
        val cfg = RouterConfigEngine.buildRouterXrayConfig(router, tunnels)
        assertEquals(9090, router.getInt("cn_port"))
        assertEquals("127.0.0.1", cfg.getJSONObject("dns").getJSONObject("hosts").getString("router.local"))
        assertEquals("45s", cfg.getJSONObject("observatory").getString("probeInterval"))
        val socksIn = cfg.getJSONArray("inbounds").getJSONObject(0)
        assertEquals("password", socksIn.getJSONObject("settings").getString("auth"))
        assertFalse(socksIn.getJSONObject("settings").getBoolean("udp"))

        val rules = cfg.getJSONObject("routing").getJSONArray("rules")
        assertTrue(rules.length() >= 5)
        assertEquals("leastPing", cfg.getJSONObject("routing").getJSONArray("balancers").getJSONObject(0).getJSONObject("strategy").getString("type"))
    }

    @Test
    fun yamlExportImportAndClashSubscriptionSupport() {
        val clashYaml = """
            proxy-mode: rule
            sniffer: true
            disable-quic: true
            proxies:
              - name: "Node A"
                type: vless
                server: nodea.example.com
                port: 443
                uuid: 11111111-1111-1111-1111-111111111111
                tls: true
                servername: nodea.example.com
                network: ws
                ws-opts:
                  path: /ws
                  headers:
                    Host: cdn.example.com
            proxy-groups:
              - id: grp-main
                name: AutoGroup
                type: failover
                members:
                  - Node A
            global-target: AutoGroup
            rules:
              - DOMAIN-SUFFIX,youtube.com,AutoGroup
        """.trimIndent()

        val (tunnels, router, counts) = YamlCodec.importOpenClashYaml(
            clashYaml,
            "full",
            emptyList(),
            RouterConfigEngine.defaultRouterConfig(),
            emptyMap()
        )
        assertEquals(1, counts.first)
        assertEquals(1, counts.second)
        assertEquals("Node A", tunnels[0].getString("name"))

        val exported = YamlCodec.exportOpenClashYaml(router, tunnels, emptyMap(), "full")
        assertTrue(exported.contains("proxies:"))
        assertTrue(exported.contains("proxy-groups:"))
        assertTrue(exported.contains("rules:"))
    }
}
