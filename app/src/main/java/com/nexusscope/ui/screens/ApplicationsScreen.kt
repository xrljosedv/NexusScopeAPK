package com.nexusscope.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import com.nexusscope.ui.NexusColors
import com.nexusscope.viewmodel.NexusScopeViewModel

@Composable
fun ApplicationsScreen(viewModel: NexusScopeViewModel) {
    val apps by viewModel.apps.collectAsStateWithLifecycle()
    val query by viewModel.appSearchQuery.collectAsStateWithLifecycle()
    val showSystem by viewModel.showSystemApps.collectAsStateWithLifecycle()

    val filtered = apps.filter { app ->
        val sysOk = showSystem || !app.isSystemApp || app.isSelected
        val q = query.trim().lowercase()
        val qOk = q.isEmpty() || app.appName.lowercase().contains(q) || app.packageName.lowercase().contains(q)
        sysOk && qOk
    }
    val selectedCount = apps.count { it.isSelected }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { viewModel.updateAppSearchQuery(it) },
                placeholder = { Text("Buscar aplicación o paquete...", fontSize = 12.sp) },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            IconButton(onClick = { viewModel.refreshInstalledApps() }) {
                Icon(Icons.Filled.Refresh, contentDescription = "Actualizar", tint = NexusColors.CyanAccent)
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Switch(
                    checked = showSystem,
                    onCheckedChange = { viewModel.setShowSystemApps(it) }
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("Apps de sistema", color = NexusColors.TextSecondary, fontSize = 12.sp)
            }
            if (selectedCount > 0) {
                TextButton(onClick = { viewModel.clearSelectedApps() }) {
                    Text("Limpiar ($selectedCount)", color = NexusColors.AmberWarn, fontSize = 12.sp)
                }
            } else {
                Text("Sin filtro = Todas", color = NexusColors.TextSecondary, fontSize = 11.sp)
            }
        }

        LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            items(filtered, key = { it.packageName }) { app ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = NexusColors.BgCard),
                    border = BorderStroke(
                        1.dp,
                        if (app.isSelected) NexusColors.CyanAccent else NexusColors.BorderSubtle
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { viewModel.toggleAppSelection(app.packageName, !app.isSelected) }
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = app.appName,
                                color = NexusColors.TextPrimary,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 13.5.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = "${app.packageName} · UID ${app.uid}",
                                color = NexusColors.TextSecondary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 10.5.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Checkbox(
                            checked = app.isSelected,
                            onCheckedChange = { viewModel.toggleAppSelection(app.packageName, it) },
                            colors = CheckboxDefaults.colors(checkedColor = NexusColors.CyanAccent)
                        )
                    }
                }
            }
        }
    }
}
