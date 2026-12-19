package com.nexusscope.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.nexusscope.database.ConnectionEntity
import com.nexusscope.ui.NexusColors
import com.nexusscope.utils.FormatUtils
import com.nexusscope.viewmodel.NexusScopeViewModel

@Composable
fun ConnectionDetailScreen(
    connection: ConnectionEntity,
    viewModel: NexusScopeViewModel
) {
    val probeResult by viewModel.probeResult.collectAsStateWithLifecycle()
    val isProbing by viewModel.isProbing.collectAsStateWithLifecycle()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        DetailSectionCard(
            title = "IDENTIDAD Y DESTINO",
            rows = listOf(
                "Aplicación" to connection.appName,
                "Paquete" to connection.packageName,
                "Dominio / Host" to (connection.domain ?: "No observado"),
                "IP Destino" to (connection.destinationIp ?: "No disponible"),
                "Puerto" to connection.destinationPort.toString(),
                "Protocolo" to connection.protocol,
                "Fecha y Hora" to FormatUtils.formatLocalDateTime(connection.timestamp)
            )
        )

        DetailSectionCard(
            title = "TRÁFICO Y PROTOCOLO",
            rows = listOf(
                "Bytes Enviados (TX)" to FormatUtils.formatBytes(connection.bytesSent),
                "Bytes Recibidos (RX)" to FormatUtils.formatBytes(connection.bytesReceived),
                "Dominio DNS Asociado" to (connection.dnsDomain ?: "No observado"),
                "Método HTTP" to (connection.httpMethod ?: "No visible (cifrado o no HTTP)"),
                "Ruta HTTP" to (connection.httpPath ?: "No visible"),
                "Código Respuesta" to (connection.httpStatusCode?.toString() ?: "No disponible"),
                "Content-Type" to (connection.contentType ?: "No disponible")
            )
        )

        DetailSectionCard(
            title = "METADATOS HTTPS / TLS",
            rows = listOf(
                "Versión TLS" to (connection.tlsVersion ?: "No aplicable / No observada"),
                "ALPN Negociado" to (connection.tlsAlpn ?: "No observado"),
                "Metadatos" to (connection.metadata ?: "Sin metadatos adicionales")
            )
        )

        if (connection.protocol in setOf("HTTPS", "HTTP")) {
            Button(
                onClick = { viewModel.runHeadMetadataProbe(connection) },
                enabled = !isProbing,
                colors = ButtonDefaults.buttonColors(
                    containerColor = NexusColors.CyanAccent,
                    contentColor = Color(0xFF041421)
                ),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                if (isProbing) {
                    CircularProgressIndicator(color = Color(0xFF041421), strokeWidth = 2.dp)
                } else {
                    Text("SONDEAR METADATOS HEAD (OKHTTP)", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }
            }
        }

        val probe = probeResult
        if (probe != null) {
            DetailSectionCard(
                title = "RESULTADO SONDEO OKHTTP (HEAD)",
                rows = listOf(
                    "URL" to probe.url,
                    "Código HTTP" to (probe.statusCode?.toString() ?: "Error"),
                    "Protocolo" to (probe.protocol ?: "-"),
                    "Content-Type" to (probe.contentType ?: "-"),
                    "Server" to (probe.serverHeader ?: "-"),
                    "Latencia" to "${probe.durationMs} ms",
                    "Error" to (probe.error ?: "Ninguno")
                )
            )
        }
    }
}

@Composable
private fun DetailSectionCard(
    title: String,
    rows: List<Pair<String, String>>
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = NexusColors.BgCard),
        border = BorderStroke(1.dp, NexusColors.BorderSubtle),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(
                text = title,
                color = NexusColors.CyanAccent,
                fontWeight = FontWeight.Bold,
                fontSize = 11.5.sp,
                fontFamily = FontFamily.Monospace
            )
            Spacer(modifier = Modifier.height(8.dp))
            rows.forEachIndexed { idx, (label, value) ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = label,
                        color = NexusColors.TextSecondary,
                        fontSize = 11.5.sp,
                        modifier = Modifier.weight(0.42f)
                    )
                    Text(
                        text = value,
                        color = NexusColors.TextPrimary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.5.sp,
                        modifier = Modifier.weight(0.58f)
                    )
                }
                if (idx < rows.lastIndex) {
                    HorizontalDivider(color = NexusColors.BorderSubtle.copy(alpha = 0.5f))
                }
            }
        }
    }
}
