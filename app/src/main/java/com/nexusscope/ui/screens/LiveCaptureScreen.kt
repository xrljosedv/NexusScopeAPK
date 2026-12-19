package com.nexusscope.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.nexusscope.database.ConnectionEntity
import com.nexusscope.ui.NexusColors
import com.nexusscope.utils.FormatUtils
import com.nexusscope.viewmodel.NexusScopeViewModel

@Composable
fun LiveCaptureScreen(
    viewModel: NexusScopeViewModel,
    onOpenDetail: (ConnectionEntity) -> Unit
) {
    val connections by viewModel.filteredConnections.collectAsStateWithLifecycle()
    val filter by viewModel.connectionFilter.collectAsStateWithLifecycle()
    val protocols = listOf("ALL", "HTTPS", "HTTP", "TCP", "UDP")

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        OutlinedTextField(
            value = filter.query,
            onValueChange = { viewModel.updateConnectionSearch(it) },
            placeholder = { Text("Filtrar dominio, IP, puerto, app...", fontSize = 12.sp) },
            leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            protocols.forEach { proto ->
                val selected = filter.protocol == proto
                FilterChip(
                    selected = selected,
                    onClick = { viewModel.updateConnectionProtocol(proto) },
                    label = { Text(proto, fontSize = 11.sp) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = NexusColors.BgElevated,
                        selectedLabelColor = NexusColors.CyanAccent
                    )
                )
            }
        }

        if (connections.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    text = "Sin conexiones observadas todavía.\nInicia la captura VPN desde Inicio y usa tus aplicaciones.",
                    color = NexusColors.TextSecondary,
                    fontSize = 13.sp
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(connections, key = { it.id }) { conn ->
                    ConnectionRowCard(conn = conn, onClick = { onOpenDetail(conn) })
                }
            }
        }
    }
}

@Composable
fun ConnectionRowCard(
    conn: ConnectionEntity,
    onClick: () -> Unit
) {
    val protoColor = when (conn.protocol.uppercase()) {
        "HTTPS" -> NexusColors.EmeraldOk
        "HTTP" -> NexusColors.AmberWarn
        "UDP" -> NexusColors.VioletInfo
        else -> NexusColors.CyanAccent
    }
    val hostLabel = conn.domain?.takeIf { it.isNotBlank() } ?: conn.destinationIp ?: "Desconocido"

    Card(
        colors = CardDefaults.cardColors(containerColor = NexusColors.BgCard),
        border = BorderStroke(1.dp, NexusColors.BorderSubtle),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onClick() }
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "${conn.protocol} · ${conn.appName}",
                    color = protoColor,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    text = FormatUtils.formatShortTime(conn.timestamp),
                    color = NexusColors.TextSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp
                )
            }
            Spacer(modifier = Modifier.height(3.dp))
            Text(
                text = "$hostLabel:${conn.destinationPort}${if (!conn.httpPath.isNullOrBlank()) conn.httpPath else ""}",
                color = NexusColors.TextPrimary,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Spacer(modifier = Modifier.height(4.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = buildString {
                        if (!conn.httpMethod.isNullOrBlank()) append("${conn.httpMethod} ")
                        if (conn.httpStatusCode != null) append("HTTP ${conn.httpStatusCode} · ")
                        if (!conn.tlsVersion.isNullOrBlank()) append("${conn.tlsVersion} · ")
                        append(conn.destinationIp ?: "")
                    }.trim().trimEnd('·'),
                    color = NexusColors.TextSecondary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    text = "↑${FormatUtils.formatBytes(conn.bytesSent)} ↓${FormatUtils.formatBytes(conn.bytesReceived)}",
                    color = NexusColors.CyanAccent,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp
                )
            }
        }
    }
}
