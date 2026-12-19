package com.xrljosedv.nexusscope.engine

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import com.xrljosedv.nexusscope.model.DeviceTelemetryInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.URL
import java.util.Locale
import java.util.TimeZone

object DeviceTelemetry {

    @Volatile
    private var cachedPublicIp: String = "Consultando..."

    fun collectSnapshot(context: Context): DeviceTelemetryInfo {
        val batIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = batIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val pct = if (level >= 0 && scale > 0) (level * 100) / scale else 0
        val statusInt = batIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val statusStr = when (statusInt) {
            BatteryManager.BATTERY_STATUS_CHARGING -> "Cargando"
            BatteryManager.BATTERY_STATUS_FULL -> "Completa"
            BatteryManager.BATTERY_STATUS_DISCHARGING -> "Descargando"
            BatteryManager.BATTERY_STATUS_NOT_CHARGING -> "Sin carga"
            else -> "Normal"
        }
        val plugInt = batIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
        val plugStr = when (plugInt) {
            BatteryManager.BATTERY_PLUGGED_AC -> "Corriente AC"
            BatteryManager.BATTERY_PLUGGED_USB -> "USB"
            BatteryManager.BATTERY_PLUGGED_WIRELESS -> "Inalámbrica"
            else -> "Batería"
        }
        val tempC = (batIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) ?: 0) / 10f
        val voltageMv = batIntent?.getIntExtra(BatteryManager.EXTRA_VOLTAGE, 0) ?: 0

        val localIp = findLocalIpv4()
        val netType = detectNetworkType(context)
        val dm = context.resources.displayMetrics
        val screenSpec = "${dm.widthPixels}x${dm.heightPixels} (${dm.densityDpi} dpi)"

        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        val mi = ActivityManager.MemoryInfo()
        am.getMemoryInfo(mi)
        val availMb = mi.availMem / (1024L * 1024L)
        val totalMb = mi.totalMem / (1024L * 1024L)

        val loc = Locale.getDefault()
        val locTag = "${loc.language}-${loc.country}"
        val ua = "Dalvik/2.1.0 (Linux; U; Android ${Build.VERSION.RELEASE}; ${Build.MODEL} Build/${Build.ID})"

        return DeviceTelemetryInfo(
            manufacturer = Build.MANUFACTURER.replaceFirstChar { it.uppercase() },
            brand = Build.BRAND.replaceFirstChar { it.uppercase() },
            model = Build.MODEL,
            device = Build.DEVICE,
            androidVersion = Build.VERSION.RELEASE,
            sdkInt = Build.VERSION.SDK_INT,
            securityPatch = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) Build.VERSION.SECURITY_PATCH else "N/A",
            abis = Build.SUPPORTED_ABIS.joinToString(", "),
            batteryLevel = pct,
            batteryStatus = statusStr,
            batteryTempC = tempC,
            batteryVoltageMv = voltageMv,
            batteryPlugType = plugStr,
            localIp = localIp,
            publicIp = cachedPublicIp,
            networkType = netType,
            screenSpec = screenSpec,
            cpuCores = Runtime.getRuntime().availableProcessors(),
            ramSummary = "$availMb MB libre / $totalMb MB total",
            locale = locTag,
            timezone = TimeZone.getDefault().id,
            defaultUserAgent = ua
        )
    }

    suspend fun refreshPublicIp(): String = withContext(Dispatchers.IO) {
        val endpoints = listOf("https://api.ipify.org", "https://ifconfig.me/ip")
        for (ep in endpoints) {
            try {
                val conn = (URL(ep).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 4500
                    readTimeout = 4500
                    setRequestProperty("User-Agent", "NexusScopePro/4.0")
                }
                if (conn.responseCode in 200..299) {
                    val ip = conn.inputStream.bufferedReader().use { it.readText() }.trim()
                    if (ip.length in 7..45) {
                        cachedPublicIp = ip
                        return@withContext ip
                    }
                }
            } catch (_: Exception) {}
        }
        cachedPublicIp = "Sin acceso"
        cachedPublicIp
    }

    fun buildAppUserAgent(appSlug: String, versionName: String): String {
        val loc = Locale.getDefault()
        val langCountry = "${loc.language}-${loc.country}"
        return "androidapp.$appSlug/$versionName (${Build.MODEL}; U; Android ${Build.VERSION.SDK_INT}; $langCountry; ${loc.language};)"
    }

    fun buildSuggestedAndroidHeaders(packageName: String, appSlug: String, versionName: String, certSha1NoColons: String = ""): Map<String, String> {
        val loc = Locale.getDefault()
        val m = LinkedHashMap<String, String>()
        m["user-agent"] = buildAppUserAgent(appSlug, versionName)
        m["content-type"] = "application/json"
        m["accept"] = "application/json, text/plain, */*"
        m["accept-encoding"] = "gzip"
        m["accept-language"] = "${loc.language}-${loc.country},${loc.language};q=0.9"
        m["x-android-package"] = packageName
        if (certSha1NoColons.isNotBlank()) m["x-android-cert"] = certSha1NoColons
        m["x-device-model"] = "${Build.BRAND} ${Build.MODEL}"
        m["x-os-version"] = "Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})"
        return m
    }

    private fun findLocalIpv4(): String {
        return try {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                if (!nif.isUp || nif.isLoopback) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (!addr.isLoopbackAddress && addr is Inet4Address) {
                        val ip = addr.hostAddress ?: continue
                        return ip
                    }
                }
            }
            "127.0.0.1"
        } catch (_: Exception) {
            "127.0.0.1"
        }
    }

    private fun detectNetworkType(context: Context): String {
        return try {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val net = cm.activeNetwork ?: return "Sin red"
            val caps = cm.getNetworkCapabilities(net) ?: return "Conectado"
            val parts = ArrayList<String>()
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) parts.add("Wi-Fi")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) parts.add("Datos Móviles")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) parts.add("Ethernet")
            if (parts.isEmpty()) "Internet" else parts.joinToString(" + ")
        } catch (_: Exception) {
            "Internet"
        }
    }
}
