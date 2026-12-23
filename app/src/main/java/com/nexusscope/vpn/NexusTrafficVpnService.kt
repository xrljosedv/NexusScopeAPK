package com.nexusscope.vpn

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
import com.nexusscope.data.NexusTrafficRepository
import com.nexusscope.network.NetworkRelayEngine
import com.nexusscope.ui.NexusScopeComposeActivity
import com.xrljosedv.nexusscope.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.FileInputStream
import java.io.FileOutputStream

class NexusTrafficVpnService : VpnService() {

    private lateinit var repository: NexusTrafficRepository
    private var vpnInterface: ParcelFileDescriptor? = null
    private var relayEngine: NetworkRelayEngine? = null
    private var serviceScope: CoroutineScope? = null
    private var readerJob: Job? = null
    @Volatile private var activeSessionId: Long? = null

    override fun onCreate() {
        super.onCreate()
        repository = NexusTrafficRepository.getInstance(applicationContext)
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopCapture("STOPPED_BY_USER")
            stopSelf()
            return START_NOT_STICKY
        }
        startForegroundCompat()
        startCapture()
        return START_STICKY
    }

    override fun onRevoke() {
        runBlocking(Dispatchers.IO) {
            repository.recordError(activeSessionId, "VPNService", "Permiso VPN revocado por el sistema")
        }
        stopCapture("REVOKED")
        super.onRevoke()
    }

    override fun onDestroy() {
        stopCapture("STOPPED")
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    "NEXUSSCOPE Captura VPN",
                    NotificationManager.IMPORTANCE_LOW
                )
            )
        }
    }

    private fun startForegroundCompat() {
        val openPending = PendingIntent.getActivity(
            this,
            101,
            Intent(this, NexusScopeComposeActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopPending = PendingIntent.getService(
            this,
            102,
            Intent(this, NexusTrafficVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )

        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_nexus_hex)
            .setContentTitle("NEXUSSCOPE · Captura activa")
            .setContentText("Analizando metadatos de red de las apps seleccionadas")
            .setOngoing(true)
            .setContentIntent(openPending)
            .addAction(0, "Detener", stopPending)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun startCapture() {
        if (vpnInterface != null) return
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        serviceScope = scope

        scope.launch {
            try {
                val selectedPackages = repository.getSelectedPackageNames()
                val sessionId = repository.startCaptureSession(selectedPackages)
                activeSessionId = sessionId

                val builder = Builder()
                    .setSession("NEXUSSCOPE Traffic Analyzer")
                    .setMtu(1500)
                    .addAddress("10.12.0.2", 32)
                    .addDnsServer("10.12.0.1")
                    .addRoute("0.0.0.0", 0)

                try {
                    builder.addAddress("fd00:12:0:1::2", 128)
                    builder.addRoute("::", 0)
                } catch (_: Exception) {
                }

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    builder.setMetered(false)
                }

                if (selectedPackages.isNotEmpty()) {
                    var allowedAdded = 0
                    for (pkg in selectedPackages) {
                        if (pkg == packageName) continue
                        try {
                            builder.addAllowedApplication(pkg)
                            allowedAdded++
                        } catch (ex: Exception) {
                            repository.recordError(sessionId, "AppFilter", "No se pudo filtrar $pkg", ex.message)
                        }
                    }
                    if (allowedAdded == 0) {
                        try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
                    }
                } else {
                    try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
                }

                val tun = builder.establish()
                if (tun == null) {
                    repository.recordError(sessionId, "VPNService", "No se pudo establecer la interfaz TUN (permiso denegado o conflicto VPN)")
                    stopCapture("FAILED")
                    stopSelf()
                    return@launch
                }

                vpnInterface = tun
                val tunIn = FileInputStream(tun.fileDescriptor)
                val tunOut = FileOutputStream(tun.fileDescriptor)

                val engine = NetworkRelayEngine(
                    context = applicationContext,
                    vpnService = this@NexusTrafficVpnService,
                    tunOutput = tunOut,
                    repository = repository,
                    sessionId = sessionId
                )
                engine.startMaintenance()
                relayEngine = engine

                readerJob = launch {
                    val packet = ByteArray(32768)
                    while (isActive) {
                        val len = try {
                            tunIn.read(packet)
                        } catch (_: Exception) {
                            break
                        }
                        if (len > 0) {
                            engine.processPacket(packet, len)
                        }
                    }
                }
            } catch (ex: Exception) {
                repository.recordError(activeSessionId, "VPNService", "Error iniciando captura VPN", ex.message)
                stopCapture("ERROR")
                stopSelf()
            }
        }
    }

    private fun stopCapture(status: String) {
        val sid = activeSessionId
        activeSessionId = null
        readerJob?.cancel()
        readerJob = null
        relayEngine?.shutdown()
        relayEngine = null
        try { vpnInterface?.close() } catch (_: Exception) {}
        vpnInterface = null
        serviceScope?.cancel()
        serviceScope = null

        if (sid != null) {
            CoroutineScope(Dispatchers.IO).launch {
                repository.finishCaptureSession(sid, status)
            }
        } else {
            repository.updateRuntimeStatus { it.copy(isRunning = false, activeConnectionsCount = 0) }
        }
    }

    companion object {
        const val ACTION_START = "com.nexusscope.vpn.ACTION_START"
        const val ACTION_STOP = "com.nexusscope.vpn.ACTION_STOP"
        private const val CHANNEL_ID = "nexusscope_traffic_vpn_channel"
        private const val NOTIF_ID = 4109
    }
}
