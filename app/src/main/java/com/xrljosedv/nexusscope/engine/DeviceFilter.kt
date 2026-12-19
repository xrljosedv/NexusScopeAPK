package com.xrljosedv.nexusscope.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build

object DeviceFilter {

    private val DEVICE_PACKAGE_PREFIXES = listOf(
        "android",
        "com.android.",
        "com.google.android.gms",
        "com.google.android.gsf",
        "com.google.android.ext.",
        "com.google.android.providers.",
        "com.google.android.webview",
        "com.google.android.inputmethod",
        "com.google.android.setupwizard",
        "com.google.android.permissioncontroller",
        "com.google.android.packageinstaller",
        "com.google.android.networkstack",
        "com.google.android.captiveportallogin",
        "com.google.android.overlay.",
        "com.google.android.cellbroadcast",
        "com.google.android.bluetooth",
        "com.google.android.adservices",
        "com.google.mainline.",
        "com.samsung.android.",
        "com.sec.android.",
        "com.sec.epdg",
        "com.sec.imsservice",
        "com.miui.",
        "com.xiaomi.",
        "com.qualcomm.",
        "com.qti.",
        "com.mediatek.",
        "com.huawei.android.",
        "com.coloros.",
        "com.oplus.",
        "com.oppo.",
        "com.vivo.",
        "com.oneplus.",
        "com.motorola."
    )

    private val DEVICE_OS_DOMAINS = listOf(
        "schemas.android.com",
        "www.w3.org",
        "ns.adobe.com",
        "purl.org",
        "xml.org",
        "apache.org/licenses",
        "opensource.org/licenses",
        "connectivitycheck.gstatic.com",
        "clients3.google.com",
        "clients4.google.com",
        "mtalk.google.com",
        "device-provisioning.googleapis.com",
        "time.android.com",
        "ota.googlezip.net"
    )

    private val DUMMY_PLACEHOLDER_PATTERNS = listOf(
        "akm.ssacdn.com",
        "ssacdn.com/users/cdn/",
        "/videofile.mp4",
        "/imgfile.png",
        "example.com",
        "example.org",
        "example.net",
        "placeholder.com",
        "dummyimage.com",
        "yourdomain.com",
        "myserver.com",
        "test.mp4",
        "sample.mp4",
        "sample.png"
    )

    fun isDeviceOrSystemPackage(packageName: String, appInfo: ApplicationInfo? = null): Boolean {
        val pkg = packageName.lowercase().trim()
        if (pkg.isBlank() || pkg == "android") return true
        if (pkg.contains("launcher") || pkg.contains("systemui") || pkg.contains("inputmethod") || pkg.contains("keyboard")) return true
        if (DEVICE_PACKAGE_PREFIXES.any { pkg == it || pkg.startsWith(it) }) return true
        if (appInfo != null) {
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isUpdatedSystem = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            if (isSystem && !isUpdatedSystem) return true
        }
        return false
    }

    fun isUserTargetApp(context: Context, packageName: String, allowSystem: Boolean): Boolean {
        if (packageName.isBlank() || packageName == context.packageName) return false
        if (allowSystem) return true
        return try {
            val pm = context.packageManager
            val ai = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(packageName, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(packageName, 0)
            }
            !isDeviceOrSystemPackage(packageName, ai)
        } catch (_: Exception) {
            !isDeviceOrSystemPackage(packageName, null)
        }
    }

    fun isDeviceOsNoiseUrl(url: String): Boolean {
        val low = url.lowercase()
        if (DEVICE_OS_DOMAINS.any { low.contains(it) }) return true
        if (DUMMY_PLACEHOLDER_PATTERNS.any { low.contains(it) }) return true
        return false
    }
}
