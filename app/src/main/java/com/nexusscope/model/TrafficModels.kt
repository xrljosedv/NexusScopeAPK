package com.nexusscope.model

import kotlinx.serialization.Serializable

enum class ProtocolType {
    TCP,
    UDP,
    HTTP,
    HTTPS,
    DNS,
    UNKNOWN
}

data class CaptureRuntimeStatus(
    val isRunning: Boolean = false,
    val activeSessionId: Long? = null,
    val startedAtMillis: Long = 0L,
    val selectedAppCount: Int = 0,
    val activeConnectionsCount: Int = 0,
    val lastErrorMessage: String? = null
)

data class DashboardMetrics(
    val totalConnections: Int = 0,
    val httpsConnections: Int = 0,
    val httpConnections: Int = 0,
    val dnsQueriesCount: Int = 0,
    val totalBytesSent: Long = 0L,
    val totalBytesReceived: Long = 0L,
    val selectedAppsCount: Int = 0,
    val errorEventsCount: Int = 0
)

data class ConnectionFilter(
    val query: String = "",
    val protocol: String = "ALL",
    val packageFilter: String = ""
)

@Serializable
data class ExportRootPayload(
    val project: String = "NEXUSSCOPE",
    val platform: String = "Android",
    val capture: ExportCaptureBlock
)

@Serializable
data class ExportCaptureBlock(
    val startedAt: String,
    val finishedAt: String,
    val sessionId: Long? = null,
    val selectedPackages: List<String> = emptyList(),
    val dnsQueries: List<ExportDnsRecord> = emptyList(),
    val connections: List<ExportConnectionRecord>
)

@Serializable
data class ExportDnsRecord(
    val domain: String,
    val appName: String,
    val packageName: String,
    val resolvedIp: String? = null,
    val observedAt: String
)

@Serializable
data class ExportConnectionRecord(
    val appName: String,
    val packageName: String,
    val domain: String? = null,
    val destinationIp: String? = null,
    val destinationPort: Int,
    val protocol: String,
    val observedAt: String,
    val bytesSent: Long,
    val bytesReceived: Long,
    val dnsDomain: String? = null,
    val httpMethod: String? = null,
    val httpPath: String? = null,
    val httpStatusCode: Int? = null,
    val contentType: String? = null,
    val tlsVersion: String? = null,
    val tlsAlpn: String? = null,
    val connectionMetadata: String? = null
)
