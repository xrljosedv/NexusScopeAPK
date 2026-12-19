package com.nexusscope.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.nexusscope.data.NexusTrafficRepository
import com.nexusscope.database.AppEntity
import com.nexusscope.database.CaptureSessionEntity
import com.nexusscope.database.ConnectionEntity
import com.nexusscope.database.DnsQueryEntity
import com.nexusscope.database.ErrorEventEntity
import com.nexusscope.export.NexusJsonExporter
import com.nexusscope.model.CaptureRuntimeStatus
import com.nexusscope.model.ConnectionFilter
import com.nexusscope.model.DashboardMetrics
import com.nexusscope.network.ConnectivityProbe
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class HistoryPageState(
    val items: List<ConnectionEntity> = emptyList(),
    val currentPage: Int = 0,
    val pageSize: Int = 25,
    val hasNextPage: Boolean = false,
    val selectedSessionId: Long? = null,
    val isLoading: Boolean = false
)

data class ExportUiState(
    val jsonPreview: String = "",
    val connectionCount: Int = 0,
    val dnsCount: Int = 0,
    val savedFilePath: String? = null,
    val statusMessage: String? = null,
    val isGenerating: Boolean = false,
    val exportOnlyLatestSession: Boolean = false
)

class NexusScopeViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = NexusTrafficRepository.getInstance(application)

    val runtimeStatus: StateFlow<CaptureRuntimeStatus> = repository.runtimeStatus

    val apps: StateFlow<List<AppEntity>> = repository.appsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), emptyList())

    val recentConnections: StateFlow<List<ConnectionEntity>> = repository.recentConnectionsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), emptyList())

    val recentDns: StateFlow<List<DnsQueryEntity>> = repository.recentDnsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), emptyList())

    val sessions: StateFlow<List<CaptureSessionEntity>> = repository.sessionsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), emptyList())

    val errorEvents: StateFlow<List<ErrorEventEntity>> = repository.errorsFlow
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), emptyList())

    val dashboardMetrics: StateFlow<DashboardMetrics> = combine(
        combine(
            repository.totalConnectionsCountFlow,
            repository.httpsConnectionsCountFlow,
            repository.httpConnectionsCountFlow,
            repository.dnsCountFlow
        ) { total, https, http, dns -> listOf(total, https, http, dns) },
        combine(
            repository.totalBytesSentFlow,
            repository.totalBytesReceivedFlow,
            repository.selectedAppCountFlow,
            repository.errorCountFlow
        ) { sent, recv, appsSel, errs -> Triple(sent to recv, appsSel, errs) }
    ) { counts, extra ->
        DashboardMetrics(
            totalConnections = counts[0],
            httpsConnections = counts[1],
            httpConnections = counts[2],
            dnsQueriesCount = counts[3],
            totalBytesSent = extra.first.first,
            totalBytesReceived = extra.first.second,
            selectedAppsCount = extra.second,
            errorEventsCount = extra.third
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), DashboardMetrics())

    private val _connectionFilter = MutableStateFlow(ConnectionFilter())
    val connectionFilter: StateFlow<ConnectionFilter> = _connectionFilter.asStateFlow()

    val filteredConnections: StateFlow<List<ConnectionEntity>> = combine(
        recentConnections,
        _connectionFilter
    ) { list, filter ->
        val q = filter.query.trim().lowercase()
        val proto = filter.protocol
        val pkg = filter.packageFilter
        list.filter { c ->
            val protoOk = proto == "ALL" || c.protocol.equals(proto, ignoreCase = true)
            val pkgOk = pkg.isBlank() || c.packageName.equals(pkg, ignoreCase = true)
            val qOk = q.isEmpty() ||
                c.appName.lowercase().contains(q) ||
                c.packageName.lowercase().contains(q) ||
                (c.domain?.lowercase()?.contains(q) == true) ||
                (c.destinationIp?.contains(q) == true) ||
                (c.httpPath?.lowercase()?.contains(q) == true) ||
                c.destinationPort.toString().contains(q)
            protoOk && pkgOk && qOk
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000L), emptyList())

    private val _appSearchQuery = MutableStateFlow("")
    val appSearchQuery: StateFlow<String> = _appSearchQuery.asStateFlow()

    private val _showSystemApps = MutableStateFlow(false)
    val showSystemApps: StateFlow<Boolean> = _showSystemApps.asStateFlow()

    private val _dnsSearchQuery = MutableStateFlow("")
    val dnsSearchQuery: StateFlow<String> = _dnsSearchQuery.asStateFlow()

    private val _selectedConnection = MutableStateFlow<ConnectionEntity?>(null)
    val selectedConnection: StateFlow<ConnectionEntity?> = _selectedConnection.asStateFlow()

    private val _probeResult = MutableStateFlow<ConnectivityProbe.HeadProbeResult?>(null)
    val probeResult: StateFlow<ConnectivityProbe.HeadProbeResult?> = _probeResult.asStateFlow()

    private val _isProbing = MutableStateFlow(false)
    val isProbing: StateFlow<Boolean> = _isProbing.asStateFlow()

    private val _historyPage = MutableStateFlow(HistoryPageState())
    val historyPage: StateFlow<HistoryPageState> = _historyPage.asStateFlow()

    private val _exportState = MutableStateFlow(ExportUiState())
    val exportState: StateFlow<ExportUiState> = _exportState.asStateFlow()

    init {
        refreshInstalledApps()
        loadHistoryPage(page = 0, sessionId = null)
    }

    fun refreshInstalledApps() {
        viewModelScope.launch { repository.syncInstalledApps() }
    }

    fun toggleAppSelection(packageName: String, selected: Boolean) {
        viewModelScope.launch { repository.setAppSelected(packageName, selected) }
    }

    fun clearSelectedApps() {
        viewModelScope.launch { repository.clearSelectedApps() }
    }

    fun updateAppSearchQuery(query: String) {
        _appSearchQuery.value = query
    }

    fun setShowSystemApps(show: Boolean) {
        _showSystemApps.value = show
    }

    fun updateConnectionSearch(query: String) {
        _connectionFilter.value = _connectionFilter.value.copy(query = query)
    }

    fun updateConnectionProtocol(protocol: String) {
        _connectionFilter.value = _connectionFilter.value.copy(protocol = protocol)
    }

    fun updateDnsSearchQuery(query: String) {
        _dnsSearchQuery.value = query
    }

    fun selectConnection(connection: ConnectionEntity) {
        _selectedConnection.value = connection
        _probeResult.value = null
    }

    fun clearSelectedConnection() {
        _selectedConnection.value = null
        _probeResult.value = null
    }

    fun runHeadMetadataProbe(connection: ConnectionEntity) {
        val targetHost = connection.domain?.takeIf { it.isNotBlank() }
            ?: connection.destinationIp?.takeIf { it.isNotBlank() }
            ?: return
        val isHttps = connection.protocol.equals("HTTPS", true) || connection.destinationPort == 443
        viewModelScope.launch {
            _isProbing.value = true
            _probeResult.value = ConnectivityProbe.probeHeadMetadata(targetHost, connection.destinationPort, isHttps)
            _isProbing.value = false
        }
    }

    fun loadHistoryPage(page: Int, sessionId: Long? = _historyPage.value.selectedSessionId) {
        viewModelScope.launch {
            val safePage = maxOf(0, page)
            val pageSize = _historyPage.value.pageSize
            _historyPage.value = _historyPage.value.copy(isLoading = true, selectedSessionId = sessionId)
            val fetched = repository.getConnectionsPaged(safePage, pageSize + 1, sessionId)
            val hasNext = fetched.size > pageSize
            _historyPage.value = HistoryPageState(
                items = if (hasNext) fetched.take(pageSize) else fetched,
                currentPage = safePage,
                pageSize = pageSize,
                hasNextPage = hasNext,
                selectedSessionId = sessionId,
                isLoading = false
            )
        }
    }

    fun clearAllHistory() {
        viewModelScope.launch {
            repository.clearAllHistory()
            _selectedConnection.value = null
            _exportState.value = ExportUiState()
            loadHistoryPage(page = 0, sessionId = null)
        }
    }

    fun setExportOnlyLatestSession(onlyLatest: Boolean) {
        _exportState.value = _exportState.value.copy(exportOnlyLatestSession = onlyLatest)
        generateExportPreview()
    }

    fun generateExportPreview() {
        viewModelScope.launch(Dispatchers.IO) {
            _exportState.value = _exportState.value.copy(isGenerating = true, statusMessage = null)
            try {
                val onlyLatest = _exportState.value.exportOnlyLatestSession
                val session = repository.getLatestSession()
                val sessionId = if (onlyLatest) session?.id else null
                val conns = repository.getExportConnections(sessionId)
                val dns = repository.getExportDns(sessionId)
                val json = NexusJsonExporter.buildJson(session, conns, dns)
                _exportState.value = _exportState.value.copy(
                    jsonPreview = json,
                    connectionCount = conns.size,
                    dnsCount = dns.size,
                    isGenerating = false,
                    statusMessage = "JSON generado con ${conns.size} conexiones y ${dns.size} consultas DNS observadas"
                )
            } catch (ex: Exception) {
                repository.recordError(null, "Export", "Error generando JSON", ex.message)
                _exportState.value = _exportState.value.copy(
                    isGenerating = false,
                    statusMessage = "Error generando JSON: ${ex.message}"
                )
            }
        }
    }

    fun saveExportToDownloads() {
        viewModelScope.launch(Dispatchers.IO) {
            _exportState.value = _exportState.value.copy(isGenerating = true)
            try {
                val content = _exportState.value.jsonPreview.ifBlank {
                    val onlyLatest = _exportState.value.exportOnlyLatestSession
                    val session = repository.getLatestSession()
                    val sid = if (onlyLatest) session?.id else null
                    NexusJsonExporter.buildJson(
                        session,
                        repository.getExportConnections(sid),
                        repository.getExportDns(sid)
                    )
                }
                val fileName = "nexusscope-traffic-${System.currentTimeMillis()}.json"
                val savedPath = NexusJsonExporter.saveJsonToDownloads(getApplication(), fileName, content)
                _exportState.value = _exportState.value.copy(
                    jsonPreview = content,
                    savedFilePath = savedPath,
                    isGenerating = false,
                    statusMessage = if (savedPath != null) "Guardado en $savedPath" else "No se pudo guardar el archivo JSON"
                )
            } catch (ex: Exception) {
                repository.recordError(null, "Export", "Error guardando JSON", ex.message)
                _exportState.value = _exportState.value.copy(
                    isGenerating = false,
                    statusMessage = "Error al guardar: ${ex.message}"
                )
            }
        }
    }

    fun recordUiError(component: String, message: String) {
        viewModelScope.launch { repository.recordError(runtimeStatus.value.activeSessionId, component, message) }
    }
}
