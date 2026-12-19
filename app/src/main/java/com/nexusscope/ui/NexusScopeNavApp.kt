package com.nexusscope.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.nexusscope.ui.screens.ApplicationsScreen
import com.nexusscope.ui.screens.ConnectionDetailScreen
import com.nexusscope.ui.screens.DashboardScreen
import com.nexusscope.ui.screens.DnsQueriesScreen
import com.nexusscope.ui.screens.ExportScreen
import com.nexusscope.ui.screens.HistoryScreen
import com.nexusscope.ui.screens.LiveCaptureScreen
import com.nexusscope.viewmodel.NexusScopeViewModel

private enum class NexusDestination(val label: String, val icon: ImageVector) {
    DASHBOARD("Inicio", Icons.Filled.Dashboard),
    APPS("Apps", Icons.Filled.Apps),
    CAPTURE("Captura", Icons.Filled.Wifi),
    DNS("DNS", Icons.Filled.Dns),
    HISTORY("Historial", Icons.Filled.History),
    EXPORT("JSON", Icons.Filled.Download)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NexusScopeNavApp(
    viewModel: NexusScopeViewModel,
    onStartVpn: () -> Unit,
    onStopVpn: () -> Unit,
    onExitModule: () -> Unit
) {
    var currentTab by rememberSaveable { mutableStateOf(NexusDestination.DASHBOARD) }
    val runtimeStatus by viewModel.runtimeStatus.collectAsStateWithLifecycle()
    val selectedConnection by viewModel.selectedConnection.collectAsStateWithLifecycle()

    Scaffold(
        containerColor = NexusColors.BgPrimary,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = NexusColors.BgSurface,
                    titleContentColor = NexusColors.TextPrimary
                ),
                navigationIcon = {
                    IconButton(
                        onClick = {
                            if (selectedConnection != null) {
                                viewModel.clearSelectedConnection()
                            } else {
                                onExitModule()
                            }
                        }
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Volver",
                            tint = NexusColors.TextPrimary
                        )
                    }
                },
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(9.dp)
                                .clip(CircleShape)
                                .background(if (runtimeStatus.isRunning) NexusColors.EmeraldOk else NexusColors.TextSecondary)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = if (selectedConnection != null) "DETALLES DE CONEXIÓN" else "NEXUSSCOPE · ${currentTab.label.uppercase()}",
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            )
        },
        bottomBar = {
            if (selectedConnection == null) {
                NavigationBar(
                    containerColor = NexusColors.BgSurface,
                    contentColor = NexusColors.TextPrimary
                ) {
                    NexusDestination.entries.forEach { dest ->
                        val selected = currentTab == dest
                        NavigationBarItem(
                            selected = selected,
                            onClick = {
                                currentTab = dest
                                if (dest == NexusDestination.HISTORY) {
                                    viewModel.loadHistoryPage(0)
                                } else if (dest == NexusDestination.EXPORT) {
                                    viewModel.generateExportPreview()
                                }
                            },
                            icon = { Icon(imageVector = dest.icon, contentDescription = dest.label, modifier = Modifier.size(20.dp)) },
                            label = { Text(text = dest.label, fontSize = 10.sp, maxLines = 1) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = NexusColors.CyanAccent,
                                selectedTextColor = NexusColors.CyanAccent,
                                unselectedIconColor = NexusColors.TextSecondary,
                                unselectedTextColor = NexusColors.TextSecondary,
                                indicatorColor = NexusColors.BgElevated
                            )
                        )
                    }
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .background(NexusColors.BgPrimary)
        ) {
            val detailItem = selectedConnection
            if (detailItem != null) {
                ConnectionDetailScreen(
                    connection = detailItem,
                    viewModel = viewModel
                )
            } else {
                when (currentTab) {
                    NexusDestination.DASHBOARD -> DashboardScreen(
                        viewModel = viewModel,
                        onStartVpn = onStartVpn,
                        onStopVpn = onStopVpn,
                        onNavigateToApps = { currentTab = NexusDestination.APPS },
                        onNavigateToCapture = { currentTab = NexusDestination.CAPTURE }
                    )
                    NexusDestination.APPS -> ApplicationsScreen(viewModel = viewModel)
                    NexusDestination.CAPTURE -> LiveCaptureScreen(
                        viewModel = viewModel,
                        onOpenDetail = { viewModel.selectConnection(it) }
                    )
                    NexusDestination.DNS -> DnsQueriesScreen(viewModel = viewModel)
                    NexusDestination.HISTORY -> HistoryScreen(
                        viewModel = viewModel,
                        onOpenDetail = { viewModel.selectConnection(it) }
                    )
                    NexusDestination.EXPORT -> ExportScreen(viewModel = viewModel)
                }
            }
        }
    }
}
