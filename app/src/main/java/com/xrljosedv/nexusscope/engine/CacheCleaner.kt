package com.xrljosedv.nexusscope.engine

import android.content.Context
import android.webkit.WebView
import com.xrljosedv.nexusscope.data.ScopeRepository
import java.io.File

object CacheCleaner {

    private val PRESERVED_CACHE_FILES = setOf(
        "nexus_custom_bg_v5.jpg",
        "nexus_custom_icon_v5.png",
        "nexus_custom_bg_v4.jpg",
        "nexus_custom_icon_v4.png"
    )

    data class CleanResult(
        val freedBytes: Long,
        val filesRemoved: Int
    ) {
        fun formattedFreed(): String {
            return when {
                freedBytes >= 1024L * 1024L -> String.format("%.2f MB", freedBytes / (1024.0 * 1024.0))
                freedBytes >= 1024L -> "${freedBytes / 1024L} KB"
                else -> "$freedBytes B"
            }
        }
    }

    fun getCacheSizeBytes(context: Context): Long {
        var total = 0L
        listOfNotNull(context.cacheDir, context.externalCacheDir, context.codeCacheDir).forEach { dir ->
            total += dirSize(dir)
        }
        return total
    }

    fun autoCleanIfLarge(context: Context, thresholdBytes: Long = 16L * 1024L * 1024L): CleanResult? {
        return try {
            val current = getCacheSizeBytes(context)
            if (current >= thresholdBytes) {
                cleanAllCaches(context, trimMemory = true)
            } else {
                null
            }
        } catch (_: Throwable) {
            null
        }
    }

    fun cleanAllCaches(context: Context, trimMemory: Boolean = true): CleanResult {
        var freed = 0L
        var removed = 0

        try { RemoteAssetLoader.clearTransientCaches() } catch (_: Throwable) {}
        if (trimMemory) {
            try { ScopeRepository.trimMemoryKeepRecent() } catch (_: Throwable) {}
        }

        val dirs = listOfNotNull(context.cacheDir, context.externalCacheDir, context.codeCacheDir)
        for (dir in dirs) {
            val res = deleteChildrenSafe(dir)
            freed += res.first
            removed += res.second
        }

        // Also clear stale WebView cache directory if present
        try {
            val wvCache = File(context.dataDir, "app_webview/Default/Cache")
            if (wvCache.exists()) {
                val res = deleteChildrenSafe(wvCache)
                freed += res.first
                removed += res.second
            }
        } catch (_: Throwable) {}

        return CleanResult(freed, removed)
    }

    fun clearWebViewCacheOnMain(context: Context) {
        try {
            WebView(context).apply {
                clearCache(true)
                clearHistory()
                destroy()
            }
        } catch (_: Throwable) {}
    }

    private fun dirSize(file: File): Long {
        if (!file.exists()) return 0L
        if (file.isFile) return if (file.name in PRESERVED_CACHE_FILES) 0L else file.length()
        var sum = 0L
        val kids = file.listFiles() ?: return 0L
        for (k in kids) sum += dirSize(k)
        return sum
    }

    private fun deleteChildrenSafe(dir: File): Pair<Long, Int> {
        if (!dir.exists() || !dir.isDirectory) return 0L to 0
        var freed = 0L
        var count = 0
        val children = dir.listFiles() ?: return 0L to 0
        for (child in children) {
            if (child.isFile && child.name in PRESERVED_CACHE_FILES) continue
            if (child.isDirectory) {
                val sub = deleteChildrenSafe(child)
                freed += sub.first
                count += sub.second
                if (child.listFiles().isNullOrEmpty()) {
                    try { child.delete() } catch (_: Throwable) {}
                }
            } else {
                val len = child.length()
                if (try { child.delete() } catch (_: Throwable) { false }) {
                    freed += len
                    count++
                }
            }
        }
        return freed to count
    }
}
