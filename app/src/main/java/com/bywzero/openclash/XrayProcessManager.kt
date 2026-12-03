package com.bywzero.openclash

import android.content.Context
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

class XrayProcessManager(
    private val context: Context,
    private val store: ConfigStore
) {
    data class XrayWorker(
        val id: String,
        val isRouter: Boolean,
        val stopFlag: AtomicBoolean = AtomicBoolean(false),
        @Volatile var process: Process? = null,
        @Volatile var pid: Int? = null,
        @Volatile var startedAtMs: Long = 0L,
        var thread: Thread? = null
    )

    private val workers = ConcurrentHashMap<String, XrayWorker>()
    private val assetsDir = File(store.dataDir(), "xray_assets").apply { mkdirs() }
    @Volatile var cachedCoreVersion: String = "Xray"
        private set

    init {
        extractAssetsIfNeeded()
        resolveCoreVersionAsync()
    }

    private fun extractAssetsIfNeeded() {
        for (name in listOf("geoip.dat", "geosite.dat")) {
            val out = File(assetsDir, name)
            if (!out.exists() || out.length() < 1024) {
                runCatching {
                    context.assets.open("xray/$name").use { inp ->
                        out.writeBytes(inp.readBytes())
                    }
                }
            }
        }
    }

    fun xrayBinPath(): String = File(context.applicationInfo.nativeLibraryDir, "libxray.so").absolutePath

    private fun resolveCoreVersionAsync() {
        Thread {
            runCatching {
                val bin = xrayBinPath()
                if (File(bin).exists()) {
                    val pb = ProcessBuilder(bin, "version")
                    pb.redirectErrorStream(true)
                    val p = pb.start()
                    val firstLine = BufferedReader(InputStreamReader(p.inputStream)).readLine() ?: ""
                    p.waitFor()
                    val m = Regex("""Xray\s+([0-9.]+)""").find(firstLine)
                    if (m != null) cachedCoreVersion = "Xray ${m.groupValues[1]}"
                }
            }
        }.start()
    }

    fun isRunning(id: String): Boolean = workers[id]?.let { !it.stopFlag.get() && it.thread?.isAlive == true } == true

    fun isProcAlive(id: String): Boolean = workers[id]?.process?.isAlive == true

    fun pid(id: String): Int? = workers[id]?.takeIf { it.process?.isAlive == true }?.pid

    fun uptime(id: String): String? {
        val w = workers[id] ?: return null
        if (w.process?.isAlive != true || w.startedAtMs <= 0L) return null
        return store.formatUptime(w.startedAtMs)
    }

    private fun extractPid(p: Process): Int? {
        val m = Regex("""pid=(\d+)""").find(p.toString())
        return m?.groupValues?.getOrNull(1)?.toIntOrNull()
    }

    fun start(id: String, isRouter: Boolean, configSupplier: () -> Pair<JSONObject, PinWatch?>) {
        stop(id)
        val worker = XrayWorker(id, isRouter)
        workers[id] = worker
        val thread = Thread({
            runSupervisor(worker, configSupplier)
        }, "xray-$id")
        worker.thread = thread
        thread.isDaemon = true
        thread.start()
    }

    fun stop(id: String) {
        val w = workers.remove(id) ?: return
        w.stopFlag.set(true)
        runCatching { w.process?.destroy() }
        Thread.sleep(80)
        runCatching {
            if (w.process?.isAlive == true) w.process?.destroyForcibly()
        }
        runCatching { w.thread?.interrupt() }
    }

    fun stopAll() {
        workers.keys.toList().forEach { stop(it) }
    }

    data class PinWatch(val host: String, val port: Int, val sni: String, val sha256: String)

    fun queryRouterStats(apiPort: Int): StatsResult {
        return try {
            val bin = xrayBinPath()
            if (!File(bin).exists()) return StatsResult(false)
            val pb = ProcessBuilder(bin, "api", "statsquery", "--server=127.0.0.1:$apiPort")
            pb.environment()["XRAY_LOCATION_ASSET"] = assetsDir.absolutePath
            pb.redirectErrorStream(true)
            val p = pb.start()
            val out = BufferedReader(InputStreamReader(p.inputStream)).readText()
            val code = p.waitFor()
            if (code != 0 || out.isBlank()) return StatsResult(false)
            val j = JSONObject(out)
            val statArr = j.optJSONArray("stat") ?: return StatsResult(true)
            var inUp = 0L; var inDown = 0L; var outUp = 0L; var outDown = 0L
            val perTag = mutableMapOf<String, Pair<Long, Long>>()
            for (i in 0 until statArr.length()) {
                val st = statArr.optJSONObject(i) ?: continue
                val name = st.optString("name")
                val v = st.optLong("value", 0L)
                Regex("""^inbound>>>([^>]+)>>>traffic>>>(uplink|downlink)$""").find(name)?.let {
                    if (it.groupValues[1] != "api") {
                        if (it.groupValues[2] == "uplink") inUp += v else inDown += v
                    }
                }
                Regex("""^outbound>>>([^>]+)>>>traffic>>>(uplink|downlink)$""").find(name)?.let {
                    val tag = it.groupValues[1]
                    val dir = it.groupValues[2]
                    if (tag != "api") {
                        val cur = perTag[tag] ?: (0L to 0L)
                        if (dir == "uplink") {
                            outUp += v
                            perTag[tag] = (cur.first + v) to cur.second
                        } else {
                            outDown += v
                            perTag[tag] = cur.first to (cur.second + v)
                        }
                    }
                }
            }
            val upTotal = maxOf(inUp, outUp)
            val downTotal = maxOf(inDown, outDown)
            val tagJson = JSONObject()
            perTag.forEach { (k, pair) ->
                tagJson.put(k, JSONObject().put("up", pair.first).put("down", pair.second))
            }
            StatsResult(true, upTotal, downTotal, tagJson)
        } catch (_: Exception) {
            StatsResult(false)
        }
    }

    data class StatsResult(
        val ok: Boolean,
        val upTotal: Long = 0L,
        val downTotal: Long = 0L,
        val perTag: JSONObject = JSONObject()
    )

    private fun runSupervisor(w: XrayWorker, configSupplier: () -> Pair<JSONObject, PinWatch?>) {
        val logPrefix = if (w.isRouter) "ROUTER: " else "XRAY: "
        val bin = xrayBinPath()
        if (!File(bin).exists()) {
            store.appendTunnelLog(w.id, "Error: binario libxray.so no encontrado en $bin")
            return
        }

        while (!w.stopFlag.get()) {
            val latest = if (w.isRouter) store.loadRouterConfig() else store.findTunnel(w.id)
            if (latest == null || latest.optString("desired_state", "stopped") != "running") {
                break
            }
            val listenHost = latest.optString("listen_host", "127.0.0.1")
            val listenPort = latest.optInt(if (w.isRouter) "socks_port" else "listen_port", if (w.isRouter) 1070 else 1080)
            val autoReconn = if (w.isRouter) true else latest.optBoolean("auto_reconnect", true)

            val (cfgJson, pinWatch) = try {
                configSupplier()
            } catch (e: Exception) {
                store.appendTunnelLog(w.id, "Error config Xray: ${e.message}")
                if (w.isRouter) store.setRouterDesiredState("stopped") else store.setTunnelDesiredState(w.id, "stopped")
                break
            }

            val cfgFile = File(store.configsDir(), "${w.id}.json")
            cfgFile.writeText(cfgJson.toString(2), StandardCharsets.UTF_8)

            var certRotated = false
            var proc: Process? = null
            try {
                val pb = ProcessBuilder(bin, "run", "-c", cfgFile.absolutePath)
                pb.environment()["XRAY_LOCATION_ASSET"] = assetsDir.absolutePath
                pb.redirectErrorStream(true)
                proc = pb.start()
                w.process = proc
                w.pid = extractPid(proc)
                w.startedAtMs = System.currentTimeMillis()

                val readerThread = Thread({
                    runCatching {
                        BufferedReader(InputStreamReader(proc.inputStream, StandardCharsets.UTF_8)).use { br ->
                            var line: String?
                            while (br.readLine().also { line = it } != null) {
                                val ln = line!!.trim()
                                if (ln.isNotEmpty() && !ln.startsWith("Xray ") && !ln.startsWith("A unified platform")) {
                                    store.appendTunnelLog(w.id, logPrefix + ln)
                                }
                            }
                        }
                    }
                }, "xray-log-${w.id}")
                readerThread.isDaemon = true
                readerThread.start()

                var announcedReady = false
                var lastPinCheck = System.currentTimeMillis()

                while (!w.stopFlag.get() && proc.isAlive) {
                    val curLatest = if (w.isRouter) store.loadRouterConfig() else store.findTunnel(w.id)
                    if (curLatest == null || curLatest.optString("desired_state", "stopped") != "running") {
                        w.stopFlag.set(true)
                        proc.destroy()
                        break
                    }
                    if (!announcedReady && store.isPortListening(listenHost, listenPort)) {
                        announcedReady = true
                        store.appendTunnelLog(
                            w.id,
                            if (w.isRouter) "OpenClash Router activo en socks5://$listenHost:$listenPort"
                            else "Túnel SOCKS5 activo en $listenHost:$listenPort"
                        )
                    }
                    if (pinWatch != null && System.currentTimeMillis() - lastPinCheck >= 45_000L) {
                        lastPinCheck = System.currentTimeMillis()
                        val liveSha = XrayParser.fetchPeerCertSha256(pinWatch.host, pinWatch.port, pinWatch.sni)
                        if (liveSha != null && !liveSha.equals(pinWatch.sha256, ignoreCase = true)) {
                            store.appendTunnelLog(w.id, "Certificado TLS del servidor rotó ($liveSha); recargando Xray...")
                            certRotated = true
                            proc.destroy()
                            break
                        }
                    }
                    Thread.sleep(400)
                }
            } catch (_: InterruptedException) {
                runCatching { proc?.destroy() }
                break
            } catch (e: Exception) {
                store.appendTunnelLog(w.id, "Error ejecutando Xray: ${e.message}")
            } finally {
                runCatching {
                    if (proc?.isAlive == true) proc.destroyForcibly()
                }
                w.process = null
                w.pid = null
            }

            if (w.stopFlag.get()) break
            if (!certRotated) {
                store.appendTunnelLog(w.id, "Proceso Xray finalizó.")
                if (!autoReconn) {
                    store.appendTunnelLog(w.id, "Auto-reconexión desactivada. Detenido.")
                    break
                }
                store.appendTunnelLog(w.id, "Reintentando en 3s...")
                try {
                    Thread.sleep(3000)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }
    }
}
