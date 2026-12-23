package com.xrljosedv.nexusscope

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ComponentCallbacks2
import android.os.Build
import android.os.Looper
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.engine.CacheCleaner
import com.xrljosedv.nexusscope.engine.RemoteAssetLoader

class NexusScopeApp : Application() {

    override fun onCreate() {
        super.onCreate()
        instance = this
        installCrashShield()
        createChannels()
        Thread {
            try { CacheCleaner.autoCleanIfLarge(applicationContext, 12L * 1024L * 1024L) } catch (_: Throwable) {}
        }.start()
    }

    private fun installCrashShield() {
        val defaultHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                if (throwable is OutOfMemoryError) {
                    RemoteAssetLoader.clearTransientCaches()
                    ScopeRepository.trimMemoryKeepRecent()
                }
                if (thread != Looper.getMainLooper().thread) {
                    return@setDefaultUncaughtExceptionHandler
                }
            } catch (_: Throwable) {
            }
            defaultHandler?.uncaughtException(thread, throwable)
        }
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_MODERATE) {
            try {
                RemoteAssetLoader.clearTransientCaches()
                ScopeRepository.trimMemoryKeepRecent()
                CacheCleaner.autoCleanIfLarge(applicationContext, 8L * 1024L * 1024L)
            } catch (_: Throwable) {}
        }
    }

    override fun onLowMemory() {
        super.onLowMemory()
        try {
            RemoteAssetLoader.clearTransientCaches()
            ScopeRepository.trimMemoryKeepRecent()
            CacheCleaner.cleanAllCaches(applicationContext, trimMemory = true)
        } catch (_: Throwable) {}
    }

    private fun createChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_OVERLAY, "NexusScope Flotante", NotificationManager.IMPORTANCE_LOW)
            )
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_VPN, "NexusScope VPN MITM", NotificationManager.IMPORTANCE_LOW)
            )
        }
    }

    companion object {
        const val CHANNEL_OVERLAY = "nexusscope_overlay"
        const val CHANNEL_VPN = "nexusscope_vpn"
        const val CUSTOM_ICON_URL = "https://iili.io/oARTQS9.png"
        const val CUSTOM_BG_URL = "https://iili.io/oARTYGV.jpg"
        lateinit var instance: NexusScopeApp
            private set
    }
}
