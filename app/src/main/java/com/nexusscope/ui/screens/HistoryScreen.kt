package com.nexusscope.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChevronLeft
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.nexusscope.database.ConnectionEntity
import com.nexusscope.ui.NexusColors
import com.nexusscope.viewmodel.NexusScopeViewModel

@Composable
fun HistoryScreen(
    viewModel: NexusScopeViewModel,
    onOpenDetail: (ConnectionEntity) -> Unit
) {
    val sessions by viewModel.sessions.collectAsStateWithLifecycle()
    val pageState by viewModel.historyPage.collectAsStateWithLifecycle()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "SESIONES ROOM (${sessions.size})",
                color = NexusColors.CyanAccent,
                fontWeight = FontWeight.Bold,
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace
            )
            TextButton(onClick = { viewModel.clearAllHistory() }) {
                Icon(Icons.Filled.Delete, contentDescription = null, tint = NexusColors.CrimsonErr, modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.width(4.dp))
                Text("Limpiar todo", color = NexusColors.CrimsonErr, fontSize = 11.5.sp)
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            FilterChip(
                selected = pageState.selectedSessionId == null,
                onClick = { viewModel.loadHistoryPage(0, null) },
                label = { Text("Todas", fontSize = 11.sp) },
                colors = FilterChipDefaults.filterChipColors(
                    selectedContainerColor = NexusColors.BgElevated,
                    selectedLabelColor = NexusColors.CyanAccent
                )
            )
            sessions.take(12).forEach { sess ->
                FilterChip(
                    selected = pageState.selectedSessionId == sess.id,
                    onClick = { viewModel.loadHistoryPage(0, sess.id) },
                    label = { Text("Sesión #${sess.id} (${sess.connectionCount})", fontSize = 11.sp) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = NexusColors.BgElevated,
                        selectedLabelColor = NexusColors.EmeraldOk
                    )
                )
            }
        }

        if (pageState.items.isEmpty()) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "Sin registros almacenados en esta página.",
                    color = NexusColors.TextSecondary,
                    fontSize = 13.sp
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(pageState.items, key = { it.id }) { conn ->
                    ConnectionRowCard(conn = conn, onClick = { onOpenDetail(conn) })
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            OutlinedButton(
                onClick = { viewModel.loadHistoryPage(pageState.currentPage - 1) },
                enabled = pageState.currentPage > 0 && !pageState.isLoading,
                border = BorderStroke(1.dp, NexusColors.BorderSubtle),
                shape = RoundedCornerShape(10.dp)
            ) {
                Icon(Icons.Filled.ChevronLeft, contentDescription = null, modifier = Modifier.size(18.dp))
                Text("Anterior", fontSize = 11.5.sp)
            }
            Text(
                text = "Página ${pageState.currentPage + 1}",
                color = NexusColors.TextSecondary,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp
            )
            OutlinedButton(
                onClick = { viewModel.loadHistoryPage(pageState.currentPage + 1) },
                enabled = pageState.hasNextPage && !pageState.isLoading,
                border = BorderStroke(1.dp, NexusColors.BorderSubtle),
                shape = RoundedCornerShape(10.dp)
            ) {
                Text("Siguiente", fontSize = 11.5.sp)
                Icon(Icons.Filled.ChevronRight, contentDescription = null, modifier = Modifier.size(18.dp))
            }
        }
    }
}
