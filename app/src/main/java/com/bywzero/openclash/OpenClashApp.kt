package com.bywzero.openclash

import android.app.Application

class OpenClashApp : Application() {
    companion object {
        @Volatile var engine: CoreEngine? = null
        @Volatile var webServer: LocalWebServer? = null
    }

    override fun onCreate() {
        super.onCreate()
        val eng = CoreEngine(this)
        engine = eng
        eng.clashBridge.ensureRunning()
        val srv = LocalWebServer(this, eng, 18080)
        webServer = srv
        srv.start()
    }

    override fun onTerminate() {
        webServer?.stop()
        engine?.shutdownAll()
        super.onTerminate()
    }
}
