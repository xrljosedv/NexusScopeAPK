package com.xrljosedv.nexusscope.engine

import android.content.Context
import android.os.PowerManager
import com.xrljosedv.nexusscope.data.ScopeRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentHashMap

object ContinuousLiveCollector {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(2))
    private val hostInspectedAt = ConcurrentHashMap<String, Long>()
    private val lastInteractionAt = ConcurrentHashMap<String, Long>()
    private val screenBurstCount = ConcurrentHashMap<String, Int>()
    private val lastHarvestAt = ConcurrentHashMap<String, Long>()

    private fun isScreenOn(context: Context): Boolean {
        return try {
            val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            pm?.isInteractive != false
        } catch (_: Throwable) {
            true
        }
    }

    fun onLiveHostObserved(
        context: Context,
        packageName: String,
        appName: String,
        host: String
    ) {
        if (packageName.isBlank() || packageName == context.packageName) return
        if (ScopeRepository.isPaused.get() || !isScreenOn(context)) return
        val clean = host.trim().lowercase()
        if (!clean.contains('.') || SdkNoiseFilter.isAdOrSdkHost(clean) || DeviceFilter.isDeviceOsNoiseUrl("https://$clean")) return

        val now = System.currentTimeMillis()
        val hKey = "$packageName|$clean"
        if (now - (hostInspectedAt[hKey] ?: 0L) < 180_000L) return
        hostInspectedAt[hKey] = now

        scope.launch {
            runCatching {
                CryptoSslAnalyzer.inspectUpstreamTlsHost(packageName, appName, clean, 443)
                HiddenWebDiscoveryEngine.discoverHiddenForDomain(clean, packageName, appName, force = false)
            }
            // Also combine newly observed live host with any relative routes already discovered in this APK!
            runCatching {
                AggressiveDexAndNativeExtractor.combineLiveHostWithRelativeRoutes(packageName, appName, clean)
            }
        }
    }

    fun onLiveInteraction(
        context: Context,
        packageName: String,
        appName: String,
        visibleTexts: List<String> = emptyList(),
        detectedHosts: List<String> = emptyList(),
        clickedHint: String = ""
    ) {
        if (packageName.isBlank() || packageName == context.packageName) return
        if (ScopeRepository.isPaused.get() || !isScreenOn(context)) return

        val now = System.currentTimeMillis()
        if (now - (lastInteractionAt[packageName] ?: 0L) < 12_000L && detectedHosts.isEmpty()) return
        lastInteractionAt[packageName] = now

        val appCtx = context.applicationContext
        val hits = (screenBurstCount[packageName] ?: 0) + 1
        screenBurstCount[packageName] = hits

        for (h in detectedHosts.take(2)) {
            onLiveHostObserved(appCtx, packageName, appName, h)
        }

        scope.launch {
            // Only trigger deep API/media re-harvest gently (at most once every 45s per app)
            val prevHarvest = lastHarvestAt[packageName] ?: 0L
            if (hits % 3 == 0 && now - prevHarvest >= 45_000L) {
                lastHarvestAt[packageName] = now
                runCatching {
                    LiveAppDeepHarvester.forceHarvestRealMediaAndApis(packageName, appName)
                }
            }
        }
    }
}
