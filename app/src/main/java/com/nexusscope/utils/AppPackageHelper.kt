package com.nexusscope.utils

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build

object AppPackageHelper {

    data class InstalledPackageMeta(
        val packageName: String,
        val appName: String,
        val uid: Int,
        val isSystemApp: Boolean
    )

    fun loadInstalledApps(context: Context): List<InstalledPackageMeta> {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val apps = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(0)
        }

        val out = ArrayList<InstalledPackageMeta>(apps.size)
        for (ai in apps) {
            if (ai.packageName == selfPkg) continue
            val isSys = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
            val label = try {
                pm.getApplicationLabel(ai)?.toString()?.trim().orEmpty().ifBlank { ai.packageName }
            } catch (_: Exception) {
                ai.packageName
            }
            out.add(
                InstalledPackageMeta(
                    packageName = ai.packageName,
                    appName = label,
                    uid = ai.uid,
                    isSystemApp = isSys
                )
            )
        }
        return out.sortedWith(compareBy<InstalledPackageMeta> { it.isSystemApp }.thenBy { it.appName.lowercase() })
    }

    fun resolveAppForUid(context: Context, uid: Int): Pair<String, String>? {
        if (uid <= 0) return null
        return try {
            val pm = context.packageManager
            val pkg = pm.getPackagesForUid(uid)?.firstOrNull() ?: return null
            if (pkg == context.packageName) return null
            val ai = pm.getApplicationInfo(pkg, 0)
            val label = pm.getApplicationLabel(ai)?.toString()?.trim().orEmpty().ifBlank { pkg }
            pkg to label
        } catch (_: Exception) {
            null
        }
    }
}
