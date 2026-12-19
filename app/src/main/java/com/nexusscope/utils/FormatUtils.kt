package com.nexusscope.utils

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

object FormatUtils {

    fun formatBytes(bytes: Long): String {
        val v = maxOf(0L, bytes)
        return when {
            v >= 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f GB", v / (1024.0 * 1024.0 * 1024.0))
            v >= 1024L * 1024L -> String.format(Locale.US, "%.2f MB", v / (1024.0 * 1024.0))
            v >= 1024L -> String.format(Locale.US, "%.1f KB", v / 1024.0)
            else -> "$v B"
        }
    }

    fun formatIsoUtc(epochMillis: Long): String {
        if (epochMillis <= 0L) return ""
        val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        sdf.timeZone = TimeZone.getTimeZone("UTC")
        return sdf.format(Date(epochMillis))
    }

    fun formatLocalDateTime(epochMillis: Long): String {
        if (epochMillis <= 0L) return "-"
        val sdf = SimpleDateFormat("dd/MM/yyyy HH:mm:ss", Locale.getDefault())
        return sdf.format(Date(epochMillis))
    }

    fun formatShortTime(epochMillis: Long): String {
        if (epochMillis <= 0L) return "--:--:--"
        val sdf = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
        return sdf.format(Date(epochMillis))
    }

    fun formatDuration(startMillis: Long, endMillis: Long): String {
        if (startMillis <= 0L) return "0s"
        val end = if (endMillis > startMillis) endMillis else System.currentTimeMillis()
        val secs = maxOf(0L, (end - startMillis) / 1000L)
        val hrs = secs / 3600L
        val mins = (secs % 3600L) / 60L
        val rem = secs % 60L
        return when {
            hrs > 0L -> String.format(Locale.US, "%dh %02dm %02ds", hrs, mins, rem)
            mins > 0L -> String.format(Locale.US, "%dm %02ds", mins, rem)
            else -> "${rem}s"
        }
    }
}
