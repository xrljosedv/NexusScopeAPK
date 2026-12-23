package com.nexusscope.analyzer

data class TlsObservedMetadata(
    val sniDomain: String?,
    val tlsVersion: String,
    val alpnProtocols: List<String>,
    val cipherSuiteCount: Int
) {
    fun toSummary(): String {
        val alpn = if (alpnProtocols.isEmpty()) "none" else alpnProtocols.joinToString(",")
        return "TLS=$tlsVersion | ALPN=$alpn | Ciphers=$cipherSuiteCount"
    }
}

data class HttpObservedRequest(
    val method: String,
    val path: String,
    val host: String?,
    val contentType: String?
)

data class HttpObservedResponse(
    val statusCode: Int,
    val contentType: String?
)

data class DnsObservedQuery(
    val domain: String,
    val queryType: String
)
