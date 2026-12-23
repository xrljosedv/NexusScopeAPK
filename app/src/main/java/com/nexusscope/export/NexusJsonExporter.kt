package com.nexusscope.export

import android.content.ContentValues
import android.content.Context
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import com.nexusscope.database.CaptureSessionEntity
import com.nexusscope.database.ConnectionEntity
import com.nexusscope.database.DnsQueryEntity
import com.nexusscope.model.ExportCaptureBlock
import com.nexusscope.model.ExportConnectionRecord
import com.nexusscope.model.ExportDnsRecord
import com.nexusscope.model.ExportRootPayload
import com.nexusscope.utils.FormatUtils
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File

object NexusJsonExporter {

    @OptIn(ExperimentalSerializationApi::class)
    private val jsonFormatter = Json {
        prettyPrint = true
        encodeDefaults = true
        explicitNulls = false
    }

    fun buildJson(
        session: CaptureSessionEntity?,
        connections: List<ConnectionEntity>,
        dnsQueries: List<DnsQueryEntity>
    ): String {
        val startedMillis = session?.startedAt ?: connections.firstOrNull()?.timestamp ?: System.currentTimeMillis()
        val finishedMillis = session?.finishedAt ?: connections.lastOrNull()?.timestamp ?: System.currentTimeMillis()
        val selectedPkgs = session?.selectedPackagesCsv
            ?.split(",")
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?: emptyList()

        val exportConnections = connections.map { c ->
            ExportConnectionRecord(
                appName = c.appName,
                packageName = c.packageName,
                domain = c.domain?.takeIf { it.isNotBlank() },
                destinationIp = c.destinationIp?.takeIf { it.isNotBlank() },
                destinationPort = c.destinationPort,
                protocol = c.protocol,
                observedAt = FormatUtils.formatIsoUtc(c.timestamp),
                bytesSent = c.bytesSent,
                bytesReceived = c.bytesReceived,
                dnsDomain = c.dnsDomain?.takeIf { it.isNotBlank() },
                httpMethod = c.httpMethod?.takeIf { it.isNotBlank() },
                httpPath = c.httpPath?.takeIf { it.isNotBlank() },
                httpStatusCode = c.httpStatusCode,
                contentType = c.contentType?.takeIf { it.isNotBlank() },
                tlsVersion = c.tlsVersion?.takeIf { it.isNotBlank() },
                tlsAlpn = c.tlsAlpn?.takeIf { it.isNotBlank() },
                connectionMetadata = c.metadata?.takeIf { it.isNotBlank() }
            )
        }

        val exportDns = dnsQueries.map { d ->
            ExportDnsRecord(
                domain = d.domain,
                appName = d.appName,
                packageName = d.packageName,
                resolvedIp = d.resolvedIp?.takeIf { it.isNotBlank() },
                observedAt = FormatUtils.formatIsoUtc(d.timestamp)
            )
        }

        val payload = ExportRootPayload(
            project = "NEXUSSCOPE",
            platform = "Android",
            capture = ExportCaptureBlock(
                startedAt = FormatUtils.formatIsoUtc(startedMillis),
                finishedAt = FormatUtils.formatIsoUtc(finishedMillis),
                sessionId = session?.id,
                selectedPackages = selectedPkgs,
                dnsQueries = exportDns,
                connections = exportConnections
            )
        )
        return jsonFormatter.encodeToString(payload)
    }

    fun saveJsonToDownloads(context: Context, fileName: String, jsonContent: String): String? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, fileName)
                    put(MediaStore.Downloads.MIME_TYPE, "application/json")
                    put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/NexusScope")
                }
                val uri = context.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return null
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(jsonContent.toByteArray(Charsets.UTF_8))
                }
                "Downloads/NexusScope/$fileName"
            } else {
                val dir = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "NexusScope").apply { mkdirs() }
                val file = File(dir, fileName)
                file.writeText(jsonContent, Charsets.UTF_8)
                file.absolutePath
            }
        } catch (_: Exception) {
            null
        }
    }
}
