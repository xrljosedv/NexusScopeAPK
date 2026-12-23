package com.nexusscope.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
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
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.nexusscope.ui.NexusColors
import com.nexusscope.viewmodel.NexusScopeViewModel

@Composable
fun ExportScreen(viewModel: NexusScopeViewModel) {
    val context = LocalContext.current
    val exportState by viewModel.exportState.collectAsStateWithLifecycle()

    LaunchedEffect(Unit) {
        if (exportState.jsonPreview.isBlank()) {
            viewModel.generateExportPreview()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Card(
            colors = CardDefaults.cardColors(containerColor = NexusColors.BgCard),
            border = BorderStroke(1.dp, NexusColors.BorderSubtle),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "EXPORTACIÓN JSON (KOTLIN SERIALIZATION)",
                    color = NexusColors.CyanAccent,
                    fontWeight = FontWeight.Bold,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text("Solo última sesión", color = NexusColors.TextPrimary, fontSize = 12.5.sp)
                    Switch(
                        checked = exportState.exportOnlyLatestSession,
                        onCheckedChange = { viewModel.setExportOnlyLatestSession(it) }
                    )
                }
                if (!exportState.statusMessage.isNullOrBlank()) {
                    Text(
                        text = exportState.statusMessage.orEmpty(),
                        color = NexusColors.EmeraldOk,
                        fontSize = 11.5.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = { viewModel.saveExportToDownloads() },
                        enabled = !exportState.isGenerating,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = NexusColors.EmeraldOk,
                            contentColor = Color(0xFF031F15)
                        ),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Guardar JSON", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText("NEXUSSCOPE JSON", exportState.jsonPreview))
                            Toast.makeText(context, "JSON copiado al portapapeles", Toast.LENGTH_SHORT).show()
                        },
                        enabled = exportState.jsonPreview.isNotBlank(),
                        border = BorderStroke(1.dp, NexusColors.BorderSubtle),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("Copiar", fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = { viewModel.generateExportPreview() },
                        border = BorderStroke(1.dp, NexusColors.BorderSubtle),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    }
                }
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = NexusColors.BgSurface),
            border = BorderStroke(1.dp, NexusColors.BorderSubtle),
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(12.dp)
            ) {
                Text(
                    text = exportState.jsonPreview.take(40_000).ifBlank { "Generando vista previa JSON..." },
                    color = NexusColors.TextPrimary,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    lineHeight = 15.sp
                )
            }
        }
    }
}
