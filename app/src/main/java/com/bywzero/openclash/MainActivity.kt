package com.bywzero.openclash

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.webkit.JavascriptInterface
import android.webkit.JsResult
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import java.io.File
import java.nio.charset.StandardCharsets

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == RESULT_OK) {
            launchVpnService(true)
        } else {
            runOnUiThread {
                Toast.makeText(this, "Permiso VPN denegado por el usuario", Toast.LENGTH_SHORT).show()
                webView.evaluateJavascript("refreshList && refreshList()", null)
            }
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        OpenClashApp.engine?.onVpnStateRequest = { enable ->
            runOnUiThread { handleVpnToggle(enable) }
        }

        webView = WebView(this)
        setContentView(webView)

        val ws = webView.settings
        ws.javaScriptEnabled = true
        ws.domStorageEnabled = true
        ws.cacheMode = WebSettings.LOAD_NO_CACHE
        ws.mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
        ws.useWideViewPort = true
        ws.loadWithOverviewMode = true

        webView.addJavascriptInterface(AndroidBridge(), "AndroidBridge")
        webView.webChromeClient = object : WebChromeClient() {
            override fun onJsConfirm(view: WebView?, url: String?, message: String?, result: JsResult?): Boolean {
                AlertDialog.Builder(this@MainActivity)
                    .setMessage(message ?: "¿Confirmar?")
                    .setPositiveButton("Sí") { _, _ -> result?.confirm() }
                    .setNegativeButton("Cancelar") { _, _ -> result?.cancel() }
                    .setOnCancelListener { result?.cancel() }
                    .show()
                return true
            }
        }
        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                val url = request?.url?.toString() ?: return false
                if (url.startsWith("http://127.0.0.1:18080/")) return false
                return false
            }
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                val curUrl = webView.url ?: ""
                if (curUrl.contains("/ui/") && webView.canGoBack()) {
                    webView.goBack()
                    return
                }
                webView.evaluateJavascript("window.closeTopModalIfOpen && window.closeTopModalIfOpen()") { res ->
                    if (res != "true") {
                        if (webView.canGoBack()) {
                            webView.goBack()
                        } else {
                            moveTaskToBack(true)
                        }
                    }
                }
            }
        })

        webView.loadUrl("http://127.0.0.1:18080/")

        val engine = OpenClashApp.engine
        val autoVpn = runCatching { engine?.store?.loadRouterConfig()?.optBoolean("auto_vpn", true) }.getOrNull() ?: true
        if (autoVpn && engine?.vpnRunning?.get() == false) {
            webView.postDelayed({ handleVpnToggle(true) }, 350)
        }
    }

    override fun onDestroy() {
        if (OpenClashApp.engine?.onVpnStateRequest != null) {
            OpenClashApp.engine?.onVpnStateRequest = null
        }
        super.onDestroy()
    }

    private fun handleVpnToggle(enable: Boolean) {
        if (!enable) {
            launchVpnService(false)
            return
        }
        val prep = VpnService.prepare(this)
        if (prep != null) {
            vpnConsentLauncher.launch(prep)
        } else {
            launchVpnService(true)
        }
    }

    private fun launchVpnService(enable: Boolean) {
        val intent = Intent(this, OpenClashVpnService::class.java).apply {
            action = if (enable) OpenClashVpnService.ACTION_START else OpenClashVpnService.ACTION_STOP
        }
        if (enable && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        webView.postDelayed({
            webView.evaluateJavascript("refreshList && refreshList()", null)
        }, 700)
    }

    inner class AndroidBridge {
        @JavascriptInterface
        fun saveDownloadFile(filename: String, content: String): String {
            return try {
                val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
                dir.mkdirs()
                val f = File(dir, filename.replace(Regex("""[^a-zA-Z0-9._-]"""), "_"))
                f.writeText(content, StandardCharsets.UTF_8)
                "Guardado en Descargas: ${f.name}"
            } catch (e: Exception) {
                val appDir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: filesDir
                val f = File(appDir, filename)
                f.writeText(content, StandardCharsets.UTF_8)
                "Guardado en: ${f.absolutePath}"
            }
        }
    }
}
