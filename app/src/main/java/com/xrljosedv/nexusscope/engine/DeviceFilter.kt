package com.xrljosedv.nexusscope.engine

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build

object DeviceFilter {

    private val ALWAYS_ALLOWED_USER_APPS = setOf(
        "com.android.vending",
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.google.android.youtube",
        "com.google.android.apps.youtube.music",
        "com.google.android.gm",
        "com.google.android.apps.maps",
        "com.google.android.apps.photos",
        "com.google.android.apps.docs",
        "com.google.android.apps.messaging",
        "com.google.android.play.games",
        "com.google.android.videos",
        "com.google.android.googlequicksearchbox",
        "com.sec.android.app.sbrowser",
        "com.sec.android.app.samsungapps",
        "com.mi.globalbrowser",
        "com.opera.browser",
        "org.mozilla.firefox",
        "com.brave.browser",
        "com.microsoft.emmx"
    )

    private val DEVICE_PACKAGE_PREFIXES = listOf(
        "android",
        "com.android.systemui",
        "com.android.settings",
        "com.android.providers.",
        "com.android.phone",
        "com.android.server.",
        "com.android.incallui",
        "com.android.permissioncontroller",
        "com.android.packageinstaller",
        "com.android.networkstack",
        "com.android.captiveportallogin",
        "com.android.shell",
        "com.android.inputmethod",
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
        "com.samsung.android.honeyboard",
        "com.samsung.android.incallui",
        "com.samsung.android.lool",
        "com.samsung.android.biometrics",
        "com.sec.epdg",
        "com.sec.imsservice",
        "com.qualcomm.",
        "com.qti.",
        "com.mediatek."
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
        if (pkg in ALWAYS_ALLOWED_USER_APPS) return false
        if (pkg.contains("launcher") || pkg.contains("systemui") || pkg.contains("inputmethod") || pkg.contains("keyboard") || pkg.contains("honeyboard")) return true
        if (DEVICE_PACKAGE_PREFIXES.any { pkg == it || pkg.startsWith(it) }) return true
        if (appInfo != null) {
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isUpdatedSystem = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            if (isSystem && !isUpdatedSystem) return true
        }
        return false
    }

    fun isUserTargetApp(context: Context, packageName: String, allowSystem: Boolean): Boolean {
        val pkg = packageName.lowercase().trim()
        if (pkg.isBlank() || pkg == context.packageName.lowercase()) return false
        if (pkg in ALWAYS_ALLOWED_USER_APPS) return true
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
