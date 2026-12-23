package com.nexusscope.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

object ConnectivityProbe {

    data class HeadProbeResult(
        val url: String,
        val statusCode: Int?,
        val contentType: String?,
        val protocol: String?,
        val serverHeader: String?,
        val durationMs: Long,
        val error: String? = null
    )

    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .followRedirects(false)
        .build()

    suspend fun probeHeadMetadata(host: String, port: Int, isHttps: Boolean): HeadProbeResult =
        withContext(Dispatchers.IO) {
            val scheme = if (isHttps) "https" else "http"
            val portSuffix = if ((isHttps && port == 443) || (!isHttps && port == 80)) "" else ":$port"
            val url = "$scheme://$host$portSuffix/"
            val start = System.currentTimeMillis()
            try {
                val req = Request.Builder().url(url).head().build()
                client.newCall(req).execute().use { resp ->
                    HeadProbeResult(
                        url = url,
                        statusCode = resp.code,
                        contentType = resp.header("Content-Type"),
                        protocol = resp.protocol.toString(),
                        serverHeader = resp.header("Server"),
                        durationMs = System.currentTimeMillis() - start
                    )
                }
            } catch (ex: Exception) {
                HeadProbeResult(
                    url = url,
                    statusCode = null,
                    contentType = null,
                    protocol = null,
                    serverHeader = null,
                    durationMs = System.currentTimeMillis() - start,
                    error = ex.message ?: ex.javaClass.simpleName
                )
            }
        }
}
