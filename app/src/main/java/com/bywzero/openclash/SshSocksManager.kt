package com.bywzero.openclash

import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import org.json.JSONObject
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.Properties
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class SshSocksManager(private val store: ConfigStore) {

    data class SshWorker(
        val id: String,
        val stopFlag: AtomicBoolean = AtomicBoolean(false),
        @Volatile var session: Session? = null,
        @Volatile var serverSocket: ServerSocket? = null,
        @Volatile var startedAtMs: Long = 0L,
        @Volatile var connected: Boolean = false,
        var workerThread: Thread? = null
    )

    private val workers = ConcurrentHashMap<String, SshWorker>()
    private val clientPool: ExecutorService = Executors.newCachedThreadPool()

    fun isRunning(id: String): Boolean = workers[id]?.let { !it.stopFlag.get() && it.workerThread?.isAlive == true } == true

    fun isConnected(id: String): Boolean = workers[id]?.let { !it.stopFlag.get() && it.connected && it.session?.isConnected == true && it.serverSocket?.isBound == true } == true

    fun uptime(id: String): String? {
        val w = workers[id] ?: return null
        if (!isConnected(id) || w.startedAtMs <= 0L) return null
        return store.formatUptime(w.startedAtMs)
    }

    fun start(tunnel: JSONObject) {
        val id = tunnel.optString("id")
        stop(id)

        val worker = SshWorker(id)
        workers[id] = worker
        val thread = Thread({
            runSupervisor(tunnel, worker)
        }, "ssh-socks-$id")
        worker.workerThread = thread
        thread.isDaemon = true
        thread.start()
    }

    fun stop(id: String) {
        val w = workers.remove(id) ?: return
        w.stopFlag.set(true)
        w.connected = false
        runCatching { w.serverSocket?.close() }
        runCatching { w.session?.disconnect() }
        runCatching { w.workerThread?.interrupt() }
    }

    fun stopAll() {
        workers.keys.toList().forEach { stop(it) }
    }

    private fun runSupervisor(tunnel: JSONObject, w: SshWorker) {
        val id = tunnel.optString("id")
        val sshHost = tunnel.optString("ssh_host")
        val sshPort = tunnel.optInt("ssh_port", 22)
        val sshUser = tunnel.optString("ssh_user")
        val sshPass = tunnel.optString("ssh_pass")
        val listenHost = tunnel.optString("listen_host", "127.0.0.1")
        val listenPort = tunnel.optInt("listen_port", 1080)
        val autoReconn = tunnel.optBoolean("auto_reconnect", true)

        store.appendTunnelLog(id, "Supervisor SSH iniciado ($sshUser@$sshHost:$sshPort -> $listenHost:$listenPort)")

        var backoffMs = 2000L
        while (!w.stopFlag.get()) {
            var ss: ServerSocket? = null
            var sess: Session? = null
            try {
                store.appendTunnelLog(id, "Conectando SSH a $sshHost:$sshPort ...")
                val jsch = JSch()
                sess = jsch.getSession(sshUser, sshHost, sshPort)
                sess.setPassword(sshPass)
                val cfg = Properties()
                cfg["StrictHostKeyChecking"] = "no"
                cfg["PreferredAuthentications"] = "password,keyboard-interactive"
                cfg["Compression"] = "no"
                sess.setConfig(cfg)
                sess.setServerAliveInterval(20_000)
                sess.setServerAliveCountMax(3)
                sess.connect(12_000)

                ss = ServerSocket(listenPort, 64, InetAddress.getByName(listenHost))
                w.session = sess
                w.serverSocket = ss
                w.startedAtMs = System.currentTimeMillis()
                w.connected = true
                backoffMs = 2000L
                store.appendTunnelLog(id, "Túnel SSH SOCKS5 activo en socks5://$listenHost:$listenPort")

                while (!w.stopFlag.get() && sess.isConnected && !ss.isClosed) {
                    val client = ss.accept()
                    clientPool.submit { handleSocksClient(client, sess, id) }
                }
            } catch (e: Exception) {
                if (!w.stopFlag.get()) {
                    store.appendTunnelLog(id, "SSH desconectado: ${e.message ?: "error de conexión"}")
                }
            } finally {
                w.connected = false
                runCatching { ss?.close() }
                runCatching { sess?.disconnect() }
                w.serverSocket = null
                w.session = null
            }

            if (w.stopFlag.get()) break
            if (!autoReconn) {
                store.appendTunnelLog(id, "Auto-reconexión desactivada. Detenido.")
                break
            }
            store.appendTunnelLog(id, "Reintentando en ${backoffMs / 1000}s...")
            try {
                Thread.sleep(backoffMs)
            } catch (_: InterruptedException) {
                break
            }
            backoffMs = minOf(15_000L, backoffMs + 2000L)
        }
        w.connected = false
    }

    private fun handleSocksClient(sock: Socket, session: Session, tunnelId: String) {
        var channel: ChannelDirectTCPIP? = null
        try {
            sock.soTimeout = 15_000
            val inp = sock.getInputStream()
            val out = sock.getOutputStream()

            val ver = inp.read()
            val nMethods = inp.read()
            if (ver != 5 || nMethods <= 0) {
                sock.close()
                return
            }
            val methods = ByteArray(nMethods)
            readExact(inp, methods)
            out.write(byteArrayOf(0x05, 0x00)) // NO AUTH
            out.flush()

            val header = ByteArray(4)
            readExact(inp, header)
            val cmd = header[1].toInt() and 0xFF
            val atyp = header[3].toInt() and 0xFF
            if (cmd != 1) {
                out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                out.flush()
                sock.close()
                return
            }

            val destHost = when (atyp) {
                1 -> {
                    val ip = ByteArray(4)
                    readExact(inp, ip)
                    InetAddress.getByAddress(ip).hostAddress ?: ""
                }
                3 -> {
                    val len = inp.read()
                    if (len <= 0) throw RuntimeException("Dominio vacío")
                    val db = ByteArray(len)
                    readExact(inp, db)
                    String(db, StandardCharsets.UTF_8)
                }
                4 -> {
                    val ip = ByteArray(16)
                    readExact(inp, ip)
                    InetAddress.getByAddress(ip).hostAddress ?: ""
                }
                else -> throw RuntimeException("ATYP inválido: $atyp")
            }
            val portHi = inp.read()
            val portLo = inp.read()
            val destPort = ((portHi and 0xFF) shl 8) or (portLo and 0xFF)

            if (!session.isConnected) throw RuntimeException("Sesión SSH cerrada")
            channel = session.openChannel("direct-tcpip") as ChannelDirectTCPIP
            channel.setHost(destHost)
            channel.setPort(destPort)
            val chIn = channel.inputStream
            val chOut = channel.outputStream
            channel.connect(10_000)

            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            sock.soTimeout = 0

            val tUp = clientPool.submit {
                pump(inp, chOut)
                runCatching { chOut.close() }
            }
            pump(chIn, out)
            runCatching { tUp.get() }
        } catch (_: Exception) {
            // Connection closed / failed
        } finally {
            runCatching { channel?.disconnect() }
            runCatching { sock.close() }
        }
    }

    private fun readExact(inp: InputStream, buf: ByteArray) {
        var off = 0
        while (off < buf.size) {
            val n = inp.read(buf, off, buf.size - off)
            if (n < 0) throw RuntimeException("EOF")
            off += n
        }
    }

    private fun pump(inp: InputStream, out: OutputStream) {
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = try {
                inp.read(buf)
            } catch (_: Exception) {
                -1
            }
            if (n <= 0) break
            try {
                out.write(buf, 0, n)
                out.flush()
            } catch (_: Exception) {
                break
            }
        }
    }
}
