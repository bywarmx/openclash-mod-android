package com.bywzero.openclash

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import hev.htproxy.TProxyService
import java.io.File
import java.nio.charset.StandardCharsets

class OpenClashVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.bywzero.openclash.VPN_START"
        const val ACTION_STOP = "com.bywzero.openclash.VPN_STOP"
        private const val CHANNEL_ID = "openclash_vpn"
        private const val NOTIF_ID = 101
    }

    private var tunFd: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                START_NOT_STICKY
            }
            ACTION_START -> {
                startForegroundCompat("Iniciando OpenClash VPN...")
                Thread({
                    startVpnInternal()
                }, "openclash-vpn-start").start()
                START_STICKY
            }
            else -> START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun startForegroundCompat(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(CHANNEL_ID, "OpenClash VPN", NotificationManager.IMPORTANCE_LOW)
            nm.createNotificationChannel(ch)
        }
        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopPi = PendingIntent.getService(
            this,
            1,
            Intent(this, OpenClashVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notif: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("OpenClash Mod Android")
            .setContentText(text)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setOngoing(true)
            .setContentIntent(pi)
            .addAction(0, "Detener", stopPi)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    @Synchronized
    private fun startVpnInternal() {
        val engine = OpenClashApp.engine ?: return
        engine.vpnLastError = null
        try {
            val router = engine.store.loadRouterConfig()
            val listenHost = router.optString("listen_host", "127.0.0.1")
            val targetHost = if (listenHost == "0.0.0.0" || listenHost == "::") "127.0.0.1" else listenHost
            val socksPort = router.optInt("socks_port", 1070)
            val mtu = router.optInt("mtu", 8500).coerceIn(1280, 9000)
            val udpMode = if (router.optBoolean("udp_proxy", true)) "udp" else "tcp"
            val mapdnsOn = router.optBoolean("mapdns_enabled", true)
            val dnsServer = router.optString("dns_server", "1.1.1.1").ifEmpty { "1.1.1.1" }
            val ipv6On = router.optBoolean("ipv6_enable", false)
            val authUser = router.optString("proxy_auth_user", "")
            val authPass = router.optString("proxy_auth_pass", "")
            val logLevel = when (router.optString("log_level", "warning").lowercase()) {
                "debug" -> "debug"
                "info" -> "info"
                "error" -> "error"
                else -> "warn"
            }

            if (!engine.store.isPortListening(targetHost, socksPort)) {
                engine.startRouter()
                var tries = 0
                while (tries < 20 && !engine.store.isPortListening(targetHost, socksPort)) {
                    Thread.sleep(250)
                    tries++
                }
                if (!engine.store.isPortListening(targetHost, socksPort)) {
                    throw RuntimeException("El Gateway OpenClash ($targetHost:$socksPort) no abrió a tiempo")
                }
            }

            if (tunFd != null) {
                runCatching { TProxyService.TProxyStopService() }
                runCatching { tunFd?.close() }
                tunFd = null
            }

            val builder = Builder()
                .setSession("OpenClash Mod Android")
                .setMtu(mtu)
                .addAddress("198.18.0.1", 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(if (mapdnsOn) "198.18.0.2" else dnsServer)
                .addDisallowedApplication(packageName)

            if (ipv6On) {
                runCatching {
                    builder.addAddress("fc00::1", 128)
                    builder.addRoute("::", 0)
                }
            }

            val pfd = builder.establish() ?: throw RuntimeException("El sistema rechazó crear la interfaz VPN")
            tunFd = pfd

            val tunCfgFile = File(engine.store.configsDir(), "tun2socks.yml")
            val authBlock = if (authUser.isNotEmpty() && authPass.isNotEmpty()) {
                "  username: '${authUser.replace("'", "''")}'\n  password: '${authPass.replace("'", "''")}'\n"
            } else ""
            val mapdnsBlock = if (mapdnsOn) {
                """
mapdns:
  address: 198.18.0.2
  port: 53
  network: 100.64.0.0
  netmask: 255.192.0.0
  cache-size: 10000
"""
            } else ""
            val yml = """
tunnel:
  name: tun0
  mtu: $mtu
  multi-queue: false
  ipv4: 198.18.0.1
${if (ipv6On) "  ipv6: 'fc00::1'\n" else ""}  icmp: reply
socks5:
  port: $socksPort
  address: $targetHost
  udp: '$udpMode'
$authBlock$mapdnsBlock
misc:
  task-stack-size: 81920
  connect-timeout: 5000
  read-write-timeout: 60000
  log-level: $logLevel
""".trimStart()
            tunCfgFile.writeText(yml, StandardCharsets.UTF_8)

            val ok = TProxyService.TProxyStartService(tunCfgFile.absolutePath, pfd.fd)
            if (!ok) {
                throw RuntimeException("Error iniciando motor nativo hev-socks5-tunnel")
            }
            engine.vpnRunning.set(true)
            val profile = router.optString("active_profile", "reyre-s")
            val modeLabel = router.optString("proxy_mode", "rule").uppercase()
            engine.store.appendTunnelLog(RouterConfigEngine.ROUTER_ID, "VPN Android TUN activa -> modo $modeLabel ($profile)")
            startForegroundCompat("VPN Activa · Modo $modeLabel ($profile)")
        } catch (e: Exception) {
            engine.vpnLastError = e.message ?: "Error VPN"
            engine.store.appendTunnelLog(RouterConfigEngine.ROUTER_ID, "Error VPN Android: ${e.message}")
            stopVpn()
        }
    }

    @Synchronized
    private fun stopVpn() {
        val engine = OpenClashApp.engine
        engine?.vpnRunning?.set(false)
        runCatching { TProxyService.TProxyStopService() }
        runCatching { tunFd?.close() }
        tunFd = null
        engine?.store?.appendTunnelLog(RouterConfigEngine.ROUTER_ID, "VPN Android TUN detenida.")
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }
}
