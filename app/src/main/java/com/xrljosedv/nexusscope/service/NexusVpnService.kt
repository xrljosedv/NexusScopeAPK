package com.xrljosedv.nexusscope.service

import android.app.Notification
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.xrljosedv.nexusscope.NexusScopeApp
import com.xrljosedv.nexusscope.R
import com.xrljosedv.nexusscope.data.SavedSessionsStore
import com.xrljosedv.nexusscope.data.ScopeRepository
import com.xrljosedv.nexusscope.engine.ApkExtractor
import com.xrljosedv.nexusscope.engine.LocalProxyServer
import com.xrljosedv.nexusscope.engine.VpnTcpRelay
import com.xrljosedv.nexusscope.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream

class NexusVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private var mitmBridgeServer: LocalProxyServer? = null
    private var tcpRelay: VpnTcpRelay? = null
    private var serviceScope: CoroutineScope? = null
    private var readerJob: Job? = null
    @Volatile private var lastVpnAppPkg: String = ""

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            stopSelf()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_RESET_PINNED) {
            LocalProxyServer.clearPinnedBypassGlobal()
            return START_STICKY
        }
        startForegroundCompat()
        startVpn()
        return START_STICKY
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    override fun onRevoke() {
        ScopeRepository.setVpnStatus(false, "VPN revocada por Android o por otra app VPN")
        stopVpn()
        super.onRevoke()
    }

    private fun startForegroundCompat() {
        val openIntent = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stopIntent = PendingIntent.getService(this, 2, Intent(this, NexusVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        val notification: Notification = NotificationCompat.Builder(this, NexusScopeApp.CHANNEL_VPN)
            .setSmallIcon(R.drawable.ic_nexus_hex)
            .setContentTitle("❄ NexusScope Pro v27 ProMax · VPN Turbo Activa")
            .setContentText("Capturando DNS, SNI, TCP y HTTPS MITM en tiempo real")
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Detener VPN", stopIntent)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun startVpn() {
        if (vpnInterface != null) {
            ScopeRepository.setVpnStatus(true, "")
            return
        }
        try {
            val proxy = LocalProxyServer(applicationContext, LocalProxyServer.DEFAULT_PORT) { socket ->
                protect(socket)
            }
            val activeMitmPort = proxy.start()
            mitmBridgeServer = proxy

            val builder = Builder()
                .setSession("❄ NexusScope Pro v27 ProMax")
                .setMtu(1500)
                .addAddress("10.8.0.2", 32)
                .addDnsServer("10.8.0.1")
                .addRoute("0.0.0.0", 0)
            try {
                builder.addAddress("fd00:1:fd00:1::2", 128)
                builder.addRoute("::", 0)
            } catch (_: Exception) {}

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            val systemExcluded = listOf(
                packageName,
                "com.google.android.gms",
                "com.google.android.gsf",
                "com.android.vending",
                "com.android.systemui",
                "com.samsung.android.lool",
                "com.samsung.android.honeyboard",
                "com.google.android.inputmethod.latin",
                "com.sec.android.app.launcher"
            )
            for (exPkg in systemExcluded) {
                try { builder.addDisallowedApplication(exPkg) } catch (_: Exception) {}
            }

            val tun = builder.establish()
            if (tun == null) {
                ScopeRepository.setVpnStatus(false, "Permiso VPN no concedido o bloqueado por otra VPN")
                stopVpn()
                return
            }

            vpnInterface = tun
            ScopeRepository.setVpnStatus(true, "")

            val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            serviceScope = scope

            val tunIn = FileInputStream(tun.fileDescriptor)
            val tunOut = FileOutputStream(tun.fileDescriptor)

            val relay = VpnTcpRelay(
                context = applicationContext,
                vpnService = this,
                tunOutput = tunOut,
                mitmPort = activeMitmPort
            ) { detectedPkg, detectedLabel ->
                val screenActive = ScopeRepository.screenObserverRunning.get()
                val currentFg = ScopeRepository.activeForegroundPackage.value
                ScopeRepository.registerRecognizedApp(detectedPkg, detectedLabel, isOnScreen = detectedPkg == currentFg)
                // NEVER hijack foreground app from background VPN traffic if screen observer is active or an app is already focused!
                if (!screenActive && currentFg.isBlank()) {
                    lastVpnAppPkg = detectedPkg
                    ScopeRepository.setActiveForegroundApp(detectedPkg, detectedLabel)
                }
                if (detectedPkg == ScopeRepository.activeForegroundPackage.value &&
                    ScopeRepository.autoScanApps.get() && !ScopeRepository.isAlreadyScanned(detectedPkg)
                ) {
                    scope.launch {
                        ApkExtractor.scanInstalledPackage(applicationContext, detectedPkg, forceRescan = false)
                    }
                }
            }
            relay.startMaintenance()
            tcpRelay = relay

            readerJob = scope.launch {
                val packet = ByteArray(32768)
                while (isActive) {
                    val len = try { tunIn.read(packet) } catch (_: Exception) { break }
                    if (len > 0) {
                        relay.handleIpPacket(packet, len)
                    }
                }
            }
        } catch (ex: Exception) {
            ScopeRepository.setVpnStatus(false, "Error VPN: ${ex.message ?: ex.javaClass.simpleName}")
            stopVpn()
        }
    }

    private fun stopVpn() {
        ScopeRepository.setVpnStatus(false, ScopeRepository.vpnLastError.value)
        readerJob?.cancel()
        tcpRelay?.shutdown()
        tcpRelay = null
        serviceScope?.cancel()
        serviceScope = null
        mitmBridgeServer?.stop()
        mitmBridgeServer = null
        try { vpnInterface?.close() } catch (_: Exception) {}
        vpnInterface = null
    }

    companion object {
        const val ACTION_STOP = "com.xrljosedv.nexusscope.STOP_VPN"
        const val ACTION_RESET_PINNED = "com.xrljosedv.nexusscope.RESET_PINNED"
        private const val NOTIF_ID = 2042
    }
}
