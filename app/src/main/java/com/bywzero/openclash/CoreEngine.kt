package com.bywzero.openclash

import android.app.ActivityManager
import android.content.Context
import android.net.TrafficStats
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class CoreEngine(val context: Context) {
    val store = ConfigStore(context)
    val ssh = SshSocksManager(store)
    val xray = XrayProcessManager(context, store)
    val clashBridge = ClashBridgeServer(this)

    val vpnRunning = AtomicBoolean(false)
    @Volatile var vpnLastError: String? = null
    @Volatile var onVpnStateRequest: ((Boolean) -> Unit)? = null

    private val prevStatsTs = AtomicLong(0L)
    private val prevUpTotal = AtomicLong(0L)
    private val prevDownTotal = AtomicLong(0L)
    @Volatile private var cachedUpBps: Long = 0L
    @Volatile private var cachedDownBps: Long = 0L
    @Volatile private var cachedStats = XrayProcessManager.StatsResult(false)
    private val statsRefreshRunning = AtomicBoolean(false)

    init {
        startStatsPoller()
    }

    private fun startStatsPoller() {
        val t = Thread({
            while (true) {
                try {
                    val router = store.loadRouterConfig()
                    if (xray.isProcAlive(RouterConfigEngine.ROUTER_ID)) {
                        val apiPort = router.optInt("api_port", RouterConfigEngine.DEFAULT_API_PORT)
                        val st = xray.queryRouterStats(apiPort)
                        if (st.ok) {
                            val now = System.currentTimeMillis()
                            val prevTs = prevStatsTs.getAndSet(now)
                            val pUp = prevUpTotal.getAndSet(st.upTotal)
                            val pDown = prevDownTotal.getAndSet(st.downTotal)
                            if (prevTs > 0L) {
                                val dtSec = maxOf(0.5, (now - prevTs) / 1000.0)
                                cachedUpBps = maxOf(0L, ((st.upTotal - pUp) / dtSec).toLong())
                                cachedDownBps = maxOf(0L, ((st.downTotal - pDown) / dtSec).toLong())
                            }
                            cachedStats = st
                        }
                    } else {
                        cachedUpBps = 0L
                        cachedDownBps = 0L
                        prevStatsTs.set(0L)
                    }
                    Thread.sleep(2800)
                } catch (_: InterruptedException) {
                    break
                } catch (_: Exception) {
                    Thread.sleep(3000)
                }
            }
        }, "openclash-stats-poller")
        t.isDaemon = true
        t.start()
    }

    fun startTunnel(id: String) {
        val t = store.findTunnel(id) ?: throw RuntimeException("Túnel no encontrado")
        store.setTunnelDesiredState(id, "running")
        val type = t.optString("type", "ssh")
        if (type == "xray") {
            ssh.stop(id)
            xray.start(id, false) {
                val latest = store.findTunnel(id) ?: t
                val cfg = XrayParser.buildXrayTunnelConfig(latest, fetchCert = true)
                var pinWatch: XrayProcessManager.PinWatch? = null
                val parsed = XrayParser.parseXrayUri(latest.optString("uri", ""))
                if (parsed.security == "tls" && parsed.insecure && parsed.pcs.isEmpty() && parsed.vcn.isEmpty()) {
                    val outbounds = cfg.optJSONArray("outbounds") ?: JSONArray()
                    for (i in 0 until outbounds.length()) {
                        val ob = outbounds.optJSONObject(i) ?: continue
                        val proto = ob.optString("protocol").lowercase()
                        if (proto in setOf("freedom", "blackhole", "dns", "loopback")) continue
                        val sha = ob.optJSONObject("streamSettings")
                            ?.optJSONObject("tlsSettings")
                            ?.optString("pinnedPeerCertSha256", "")
                            ?: ""
                        if (sha.isNotEmpty()) {
                            pinWatch = XrayProcessManager.PinWatch(
                                parsed.host,
                                parsed.port,
                                parsed.sni.ifEmpty { parsed.host },
                                sha
                            )
                        }
                        break
                    }
                }
                Pair(cfg, pinWatch)
            }
        } else {
            xray.stop(id)
            ssh.start(t)
        }
    }

    fun stopTunnel(id: String) {
        store.setTunnelDesiredState(id, "stopped")
        ssh.stop(id)
        xray.stop(id)
        store.appendTunnelLog(id, "Túnel detenido manualmente.")
    }

    fun getTunnelRuntime(t: JSONObject): JSONObject {
        val id = t.optString("id")
        val type = t.optString("type", "ssh")
        val desired = t.optString("desired_state", "stopped")
        val listenHost = t.optString("listen_host", "127.0.0.1")
        val listenPort = t.optInt("listen_port", 1080)

        val supAlive = if (type == "xray") xray.isRunning(id) else ssh.isRunning(id)
        val connAlive = if (type == "xray") xray.isProcAlive(id) else ssh.isConnected(id)
        val portOpen = store.isPortListening(listenHost, listenPort)

        val status = when {
            supAlive && connAlive && portOpen -> "running"
            supAlive && desired == "running" -> "connecting"
            else -> "stopped"
        }
        val uptime = if (status == "running") {
            if (type == "xray") xray.uptime(id) else ssh.uptime(id)
        } else null
        val logs = store.readTunnelLogs(id, 40)
        val lastLog = logs.lastOrNull()

        return JSONObject()
            .put("status", status)
            .put("runner_pid", if (supAlive) 1 else JSONObject.NULL)
            .put("ssh_pid", if (type == "xray") (xray.pid(id) ?: JSONObject.NULL) else JSONObject.NULL)
            .put("port_open", portOpen)
            .put("uptime", uptime ?: JSONObject.NULL)
            .put("last_log", lastLog ?: JSONObject.NULL)
    }

    fun startRouter() {
        val cfg = store.loadRouterConfig()
        val tunnels = store.loadTunnels()
        val autostart = linkedSetOf<String>()
        if (cfg.optString("proxy_mode", "rule") != "direct") {
            val tunnelsById = tunnels.associateBy { it.optString("id") }
            val groupsById = (0 until (cfg.optJSONArray("groups")?.length() ?: 0))
                .mapNotNull { cfg.optJSONArray("groups")!!.optJSONObject(it) }
                .associateBy { it.optString("id") }

            fun collectTarget(target: String) {
                val g = groupsById[target]
                if (g != null) {
                    val mem = g.optJSONArray("members") ?: JSONArray()
                    for (i in 0 until mem.length()) {
                        val mid = mem.optString(i)
                        if (tunnelsById.containsKey(mid)) autostart.add(mid)
                    }
                } else if (tunnelsById.containsKey(target)) {
                    autostart.add(target)
                }
            }
            collectTarget(cfg.optString("global_target", "direct"))
            if (cfg.optString("proxy_mode", "rule") == "rule") {
                val rules = cfg.optJSONArray("rules") ?: JSONArray()
                for (i in 0 until rules.length()) {
                    val r = rules.optJSONObject(i) ?: continue
                    if (r.optBoolean("enabled", true)) collectTarget(r.optString("target", "direct"))
                }
            }
        }
        for (tid in autostart) {
            val t = store.findTunnel(tid) ?: continue
            val rt = getTunnelRuntime(t)
            if (rt.optString("status") == "stopped") {
                runCatching { startTunnel(tid) }
            }
        }
        store.setRouterDesiredState("running")
        clashBridge.ensureRunning()
        xray.start(RouterConfigEngine.ROUTER_ID, true) {
            val latest = store.loadRouterConfig()
            val allTunnels = store.loadTunnels()
            Pair(RouterConfigEngine.buildRouterXrayConfig(latest, allTunnels), null)
        }
    }

    fun stopRouter() {
        store.setRouterDesiredState("stopped")
        xray.stop(RouterConfigEngine.ROUTER_ID)
        store.appendTunnelLog(RouterConfigEngine.ROUTER_ID, "OpenClash Router detenido.")
    }

    fun reloadRouterIfRunning(): Boolean {
        val router = store.loadRouterConfig()
        val supAlive = xray.isRunning(RouterConfigEngine.ROUTER_ID)
        if (!supAlive && router.optString("desired_state") != "running") return false
        startRouter()
        return true
    }

    fun getRouterRuntime(router: JSONObject = store.loadRouterConfig()): JSONObject {
        val listenHost = router.optString("listen_host", "127.0.0.1")
        val socksPort = router.optInt("socks_port", 1070)
        val httpPort = router.optInt("http_port", 7890)
        val desired = router.optString("desired_state", "stopped")

        val supAlive = xray.isRunning(RouterConfigEngine.ROUTER_ID)
        val procAlive = xray.isProcAlive(RouterConfigEngine.ROUTER_ID)
        val socksOpen = store.isPortListening(listenHost, socksPort)
        val httpOpen = if (httpPort > 0) store.isPortListening(listenHost, httpPort) else false

        val status = when {
            supAlive && procAlive && socksOpen -> "running"
            supAlive && desired == "running" -> "connecting"
            else -> "stopped"
        }
        val uptime = if (status == "running") xray.uptime(RouterConfigEngine.ROUTER_ID) else null
        val logs = store.readTunnelLogs(RouterConfigEngine.ROUTER_ID, 250)
        val netCount = logs.count { it.contains(" accepted ") }

        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val mi = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(mi)
        val usedRamMb = ((Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()) / (1024.0 * 1024.0))
        val ramMb = Math.round(usedRamMb * 10.0) / 10.0

        val vpnStats = if (vpnRunning.get()) runCatching { hev.htproxy.TProxyService.TProxyGetStats() }.getOrNull() else null
        val uidTx = TrafficStats.getUidTxBytes(android.os.Process.myUid()).coerceAtLeast(0L)
        val uidRx = TrafficStats.getUidRxBytes(android.os.Process.myUid()).coerceAtLeast(0L)

        val upTotal = if (cachedStats.ok && cachedStats.upTotal > 0L) cachedStats.upTotal else (vpnStats?.getOrNull(1) ?: uidTx)
        val downTotal = if (cachedStats.ok && cachedStats.downTotal > 0L) cachedStats.downTotal else (vpnStats?.getOrNull(3) ?: uidRx)

        return JSONObject()
            .put("status", status)
            .put("runner_pid", if (supAlive) 1 else JSONObject.NULL)
            .put("proc_pid", xray.pid(RouterConfigEngine.ROUTER_ID) ?: JSONObject.NULL)
            .put("socks_open", socksOpen)
            .put("http_open", httpOpen)
            .put("uptime", uptime ?: JSONObject.NULL)
            .put("last_log", logs.lastOrNull() ?: JSONObject.NULL)
            .put("ram_mb", ramMb)
            .put("cpu_pct", 0.0)
            .put("active_conns", if (status == "running") netCount.coerceAtMost(99) else 0)
            .put("net_count", netCount)
            .put("load_avg", if (vpnRunning.get()) "VPN ON" else "Local")
            .put("up_bps", cachedUpBps)
            .put("down_bps", cachedDownBps)
            .put("up_total", upTotal)
            .put("down_total", downTotal)
            .put("per_tag", cachedStats.perTag)
            .put("xray_version", xray.cachedCoreVersion)
            .put("oc_version", RouterConfigEngine.OC_MOD_VERSION)
            .put("vpn_running", vpnRunning.get())
            .put("vpn_error", vpnLastError ?: JSONObject.NULL)
    }

    fun closeRouterConnections(): Boolean {
        val router = store.loadRouterConfig()
        val wasRunning = xray.isRunning(RouterConfigEngine.ROUTER_ID) || router.optString("desired_state") == "running"
        store.clearRouterLogs()
        if (!wasRunning) return false
        startRouter()
        return true
    }

    fun testTunnel(id: String, url: String, timeoutMs: Int = 8000): JSONObject {
        val t = store.findTunnel(id) ?: throw RuntimeException("Túnel no encontrado")
        val host = t.optString("listen_host", "127.0.0.1")
        val port = t.optInt("listen_port", 1080)
        if (!store.isPortListening(host, port)) {
            throw RuntimeException("El puerto SOCKS5 $host:$port no está escuchando. Inicia el túnel primero.")
        }
        val r = store.socks5HttpGet(host, port, url, timeoutMs)
        return JSONObject()
            .put("ok", r.ok)
            .put("http_code", r.httpCode)
            .put("latency_ms", r.latencyMs)
            .put("body", r.body)
            .put("error", r.error ?: JSONObject.NULL)
    }

    fun testRouter(url: String): JSONObject {
        val router = store.loadRouterConfig()
        val host = router.optString("listen_host", "127.0.0.1")
        val port = router.optInt("socks_port", 1070)
        if (!store.isPortListening(host, port)) {
            throw RuntimeException("El Router OpenClash ($host:$port) no está activo. Enciéndelo primero.")
        }
        val r = store.socks5HttpGet(host, port, url, 8000)
        val match = RouterConfigEngine.matchRouterRule(router, url)
        return JSONObject()
            .put("ok", r.ok)
            .put("http_code", r.httpCode)
            .put("latency_ms", r.latencyMs)
            .put("body", r.body)
            .put("error", r.error ?: JSONObject.NULL)
            .put("match", match)
    }

    fun requestVpnToggle(enable: Boolean) {
        onVpnStateRequest?.invoke(enable)
    }

    fun shutdownAll() {
        clashBridge.stop()
        ssh.stopAll()
        xray.stopAll()
    }
}
