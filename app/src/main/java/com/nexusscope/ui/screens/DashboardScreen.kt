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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.nexusscope.ui.NexusColors
import com.nexusscope.utils.FormatUtils
import com.nexusscope.viewmodel.NexusScopeViewModel

@Composable
fun DashboardScreen(
    viewModel: NexusScopeViewModel,
    onStartVpn: () -> Unit,
    onStopVpn: () -> Unit,
    onNavigateToApps: () -> Unit,
    onNavigateToCapture: () -> Unit
) {
    val runtime by viewModel.runtimeStatus.collectAsStateWithLifecycle()
    val metrics by viewModel.dashboardMetrics.collectAsStateWithLifecycle()
    val errors by viewModel.errorEvents.collectAsStateWithLifecycle()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Card(
            colors = CardDefaults.cardColors(containerColor = NexusColors.BgCard),
            border = BorderStroke(1.dp, if (runtime.isRunning) NexusColors.EmeraldOk else NexusColors.BorderSubtle),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = if (runtime.isRunning) "CAPTURA VPN ACTIVA" else "CAPTURA EN ESPERA",
                    color = if (runtime.isRunning) NexusColors.EmeraldOk else NexusColors.CyanAccent,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = if (runtime.isRunning) {
                        "Sesión #${runtime.activeSessionId ?: "-"} · Flujos activos: ${runtime.activeConnectionsCount} · Apps filtradas: ${if (metrics.selectedAppsCount == 0) "Todas" else metrics.selectedAppsCount}"
                    } else {
                        "Selecciona las aplicaciones a observar o inicia la captura para registrar metadatos reales de tráfico DNS, HTTP y HTTPS."
                    },
                    color = NexusColors.TextSecondary,
                    fontSize = 12.sp
                )
                if (!runtime.lastErrorMessage.isNullOrBlank()) {
                    Text(
                        text = runtime.lastErrorMessage.orEmpty(),
                        color = NexusColors.CrimsonErr,
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }

                Button(
                    onClick = { if (runtime.isRunning) onStopVpn() else onStartVpn() },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (runtime.isRunning) NexusColors.CrimsonErr else NexusColors.CyanAccent,
                        contentColor = if (runtime.isRunning) Color.White else Color(0xFF041421)
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Icon(
                        imageVector = if (runtime.isRunning) Icons.Filled.Stop else Icons.Filled.PlayArrow,
                        contentDescription = null,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = if (runtime.isRunning) "DETENER CAPTURA VPN" else "INICIAR CAPTURA VPN",
                        fontWeight = FontWeight.Bold,
                        fontSize = 13.sp
                    )
                }

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = onNavigateToApps,
                        border = BorderStroke(1.dp, NexusColors.BorderSubtle),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(text = "Apps (${metrics.selectedAppsCount})", color = NexusColors.TextPrimary, fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = onNavigateToCapture,
                        border = BorderStroke(1.dp, NexusColors.BorderSubtle),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(text = "Ver Captura", color = NexusColors.CyanAccent, fontSize = 12.sp)
                    }
                }
            }
        }

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            MetricTile("Conexiones", metrics.totalConnections.toString(), NexusColors.CyanAccent, Modifier.weight(1f))
            MetricTile("HTTPS / TLS", metrics.httpsConnections.toString(), NexusColors.EmeraldOk, Modifier.weight(1f))
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            MetricTile("HTTP Plano", metrics.httpConnections.toString(), NexusColors.AmberWarn, Modifier.weight(1f))
            MetricTile("Consultas DNS", metrics.dnsQueriesCount.toString(), NexusColors.VioletInfo, Modifier.weight(1f))
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            MetricTile("Enviado (TX)", FormatUtils.formatBytes(metrics.totalBytesSent), NexusColors.CyanAccent, Modifier.weight(1f))
            MetricTile("Recibido (RX)", FormatUtils.formatBytes(metrics.totalBytesReceived), NexusColors.EmeraldOk, Modifier.weight(1f))
        }

        if (errors.isNotEmpty()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = NexusColors.BgCard),
                border = BorderStroke(1.dp, NexusColors.CrimsonErr.copy(alpha = 0.5f)),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.Warning, contentDescription = null, tint = NexusColors.CrimsonErr, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "EVENTOS DE ERROR RECIENTES (${errors.size})",
                            color = NexusColors.CrimsonErr,
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.5.sp
                        )
                    }
                    errors.take(4).forEach { err ->
                        Text(
                            text = "[${FormatUtils.formatShortTime(err.timestamp)}] ${err.component}: ${err.message}",
                            color = NexusColors.TextSecondary,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun MetricTile(
    title: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = NexusColors.BgCard),
        border = BorderStroke(1.dp, NexusColors.BorderSubtle),
        shape = RoundedCornerShape(14.dp),
        modifier = modifier
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(text = title, color = NexusColors.TextSecondary, fontSize = 11.sp)
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = value,
                color = accent,
                fontSize = 19.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace
            )
        }
    }
}
