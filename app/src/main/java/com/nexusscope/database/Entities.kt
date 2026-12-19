package com.nexusscope.database

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(tableName = "monitored_apps")
data class AppEntity(
    @PrimaryKey
    val packageName: String,
    val appName: String,
    val uid: Int,
    val isSystemApp: Boolean,
    val isSelected: Boolean = false,
    val updatedAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "capture_sessions")
data class CaptureSessionEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    val startedAt: Long,
    val finishedAt: Long? = null,
    val selectedPackagesCsv: String = "",
    val connectionCount: Int = 0,
    val dnsCount: Int = 0,
    val totalBytesSent: Long = 0L,
    val totalBytesReceived: Long = 0L,
    val status: String = "ACTIVE"
)

@Entity(
    tableName = "network_connections",
    indices = [
        Index(value = ["sessionId"]),
        Index(value = ["packageName"]),
        Index(value = ["timestamp"]),
        Index(value = ["dedupKey"])
    ]
)
data class ConnectionEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    val sessionId: Long,
    val dedupKey: String,
    val appName: String,
    val packageName: String,
    val domain: String?,
    val destinationIp: String?,
    val destinationPort: Int,
    val protocol: String,
    val timestamp: Long,
    val bytesSent: Long = 0L,
    val bytesReceived: Long = 0L,
    val dnsDomain: String? = null,
    val httpMethod: String? = null,
    val httpPath: String? = null,
    val httpStatusCode: Int? = null,
    val contentType: String? = null,
    val tlsVersion: String? = null,
    val tlsAlpn: String? = null,
    val metadata: String? = null
)

@Entity(
    tableName = "dns_queries",
    indices = [
        Index(value = ["sessionId"]),
        Index(value = ["domain"]),
        Index(value = ["timestamp"])
    ]
)
data class DnsQueryEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    val sessionId: Long,
    val domain: String,
    val appName: String,
    val packageName: String,
    val resolvedIp: String? = null,
    val queryType: String = "A",
    val timestamp: Long
)

@Entity(
    tableName = "error_events",
    indices = [Index(value = ["timestamp"])]
)
data class ErrorEventEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    val sessionId: Long? = null,
    val component: String,
    val message: String,
    val detail: String? = null,
    val timestamp: Long = System.currentTimeMillis()
)
