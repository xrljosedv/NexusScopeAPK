package com.nexusscope.analyzer

object HttpMetadataAnalyzer {

    private val HTTP_METHODS = setOf("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")

    fun parsePlainRequest(payload: ByteArray): HttpObservedRequest? {
        if (payload.size < 12) return null
        val preview = try {
            String(payload, 0, minOf(payload.size, 4096), Charsets.ISO_8859_1)
        } catch (_: Exception) {
            return null
        }
        val firstLine = preview.substringBefore("\r\n")
        val parts = firstLine.split(" ")
        if (parts.size < 3 || parts[0] !in HTTP_METHODS || !parts[2].startsWith("HTTP/")) return null

        val headerSection = preview.substringBefore("\r\n\r\n")
        var host: String? = null
        var contentType: String? = null
        headerSection.split("\r\n").drop(1).forEach { line ->
            val idx = line.indexOf(':')
            if (idx > 0) {
                val key = line.substring(0, idx).trim()
                val value = line.substring(idx + 1).trim()
                if (key.equals("Host", ignoreCase = true)) host = value.substringBefore(':')
                if (key.equals("Content-Type", ignoreCase = true)) contentType = value.substringBefore(';')
            }
        }
        return HttpObservedRequest(
            method = parts[0],
            path = parts[1].take(512),
            host = host,
            contentType = contentType
        )
    }

    fun parsePlainResponse(payload: ByteArray): HttpObservedResponse? {
        if (payload.size < 12) return null
        val preview = try {
            String(payload, 0, minOf(payload.size, 4096), Charsets.ISO_8859_1)
        } catch (_: Exception) {
            return null
        }
        val firstLine = preview.substringBefore("\r\n")
        if (!firstLine.startsWith("HTTP/")) return null
        val parts = firstLine.split(" ")
        val statusCode = parts.getOrNull(1)?.toIntOrNull() ?: return null

        val headerSection = preview.substringBefore("\r\n\r\n")
        var contentType: String? = null
        headerSection.split("\r\n").drop(1).forEach { line ->
            val idx = line.indexOf(':')
            if (idx > 0) {
                val key = line.substring(0, idx).trim()
                if (key.equals("Content-Type", ignoreCase = true)) {
                    contentType = line.substring(idx + 1).trim().substringBefore(';')
                }
            }
        }
        return HttpObservedResponse(statusCode = statusCode, contentType = contentType)
    }
}
