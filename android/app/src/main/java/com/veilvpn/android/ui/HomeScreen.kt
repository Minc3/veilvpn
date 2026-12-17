package com.veilvpn.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Https
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.StarBorder
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.veilvpn.android.data.ConfigExporter
import com.veilvpn.android.data.ExportFormat
import com.veilvpn.android.model.AppRoutingMode
import com.veilvpn.android.model.ConnectionStatus
import com.veilvpn.android.model.DnsRoutingMode
import com.veilvpn.android.model.TunnelState
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.model.VpnType

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    profiles: List<VpnProfile>,
    tunnelState: TunnelState,
    storageError: String? = null,
    onConnect: (VpnProfile) -> Unit,
    onDisconnect: () -> Unit,
    onToggleFullRoute: (Boolean) -> Unit,
    onAddProfile: (VpnType) -> Unit,
    onScanWireGuardQr: () -> Unit,
    onImportConfigFile: () -> Unit,
    onImportConfigText: (String, String, (Result<List<VpnProfile>>) -> Unit) -> Unit,
    onExportProfile: (VpnProfile, ExportFormat) -> Unit,
    onExportAllProfiles: (List<VpnProfile>) -> Unit,
    onCopySensitiveConfig: (String, String) -> Unit,
    onEditProfile: (VpnProfile) -> Unit,
    onDeleteProfile: (VpnProfile) -> Unit,
    onSetDefaultProfile: (VpnProfile) -> Unit
) {
    var showAddMenu by remember { mutableStateOf(false) }
    var showImportDialog by remember { mutableStateOf(false) }
    var exportCandidate by remember { mutableStateOf<VpnProfile?>(null) }
    var showExportAllDialog by remember { mutableStateOf(false) }
    var deleteCandidate by remember { mutableStateOf<VpnProfile?>(null) }
    val defaultProfile = remember(profiles) {
        profiles.firstOrNull { it.isDefault } ?: profiles.firstOrNull()
    }
    val profileNamesById = remember(profiles) { profiles.associate { it.id to it.name } }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Default.Shield,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary
                        )
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text("VeilVPN", fontWeight = FontWeight.Bold)
                            Text(
                                "WireGuard + HTTPS/443 Stealth",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                },
                actions = {
                    if (profiles.isNotEmpty()) {
                        IconButton(onClick = { showExportAllDialog = true }) {
                            Icon(
                                imageVector = Icons.Default.Download,
                                contentDescription = "Download All Configs"
                            )
                        }
                    }
                }
            )
        },
        floatingActionButton = {
            Column(horizontalAlignment = Alignment.End) {
                DropdownMenu(
                    expanded = showAddMenu,
                    onDismissRequest = { showAddMenu = false }
                ) {
                    DropdownMenuItem(
                        text = { Text("New HTTPS/443 (VeilTLS)") },
                        leadingIcon = { Icon(Icons.Default.Https, contentDescription = null) },
                        onClick = {
                            showAddMenu = false
                            onAddProfile(VpnType.VEIL_TLS)
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("New WireGuard Tunnel") },
                        leadingIcon = { Icon(Icons.Default.VpnKey, contentDescription = null) },
                        onClick = {
                            showAddMenu = false
                            onAddProfile(VpnType.WIREGUARD)
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Scan QR Code (WireGuard / HTTPS)") },
                        leadingIcon = { Icon(Icons.Default.QrCodeScanner, contentDescription = null) },
                        onClick = {
                            showAddMenu = false
                            onScanWireGuardQr()
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Import Config File (.json / .conf)") },
                        leadingIcon = { Icon(Icons.Default.FileOpen, contentDescription = null) },
                        onClick = {
                            showAddMenu = false
                            onImportConfigFile()
                        }
                    )
                    DropdownMenuItem(
                        text = { Text("Paste Config / URI") },
                        leadingIcon = { Icon(Icons.Default.Add, contentDescription = null) },
                        onClick = {
                            showAddMenu = false
                            showImportDialog = true
                        }
                    )
                }
                FloatingActionButton(onClick = { showAddMenu = true }) {
                    Icon(Icons.Default.Add, contentDescription = "Add VPN Profile")
                }
            }
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                StatusCard(
                    state = tunnelState,
                    defaultProfile = defaultProfile,
                    onConnectDefault = { defaultProfile?.let(onConnect) },
                    onDisconnect = onDisconnect,
                    onToggleFullRoute = onToggleFullRoute
                )
            }

            if (storageError != null) {
                item {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
                    ) {
                        Text(
                            text = storageError,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }
            }

            item {
                Text(
                    text = "VPN Profiles (${profiles.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }

            if (profiles.isEmpty()) {
                item {
                    EmptyProfilesCard(
                        onAddVeilTls = { onAddProfile(VpnType.VEIL_TLS) },
                        onAddWireGuard = { onAddProfile(VpnType.WIREGUARD) },
                        onScanWireGuardQr = onScanWireGuardQr
                    )
                }
            } else {
                items(profiles, key = { it.id }) { profile ->
                    val isActive = tunnelState.activeProfileId == profile.id &&
                        (tunnelState.status == ConnectionStatus.CONNECTED || tunnelState.status == ConnectionStatus.CONNECTING)
                    val isAutoSwitchedPrimary = tunnelState.primaryProfileId == profile.id &&
                        tunnelState.activeProfileId != profile.id &&
                        (tunnelState.status == ConnectionStatus.CONNECTED || tunnelState.status == ConnectionStatus.CONNECTING)
                    val isPaused = (tunnelState.primaryProfileId == profile.id || tunnelState.activeProfileId == profile.id) &&
                        tunnelState.status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI
                    val switchTargetName = profile.routing.autoSwitchProfileId?.let { profileNamesById[it] }
                    ProfileCard(
                        profile = profile,
                        isActive = isActive || isAutoSwitchedPrimary,
                        isAutoSwitchedPrimary = isAutoSwitchedPrimary,
                        isPaused = isPaused,
                        switchTargetName = switchTargetName,
                        onToggle = {
                            if (isActive || isAutoSwitchedPrimary) onDisconnect() else onConnect(profile)
                        },
                        onSetDefault = { onSetDefaultProfile(profile) },
                        onExport = { exportCandidate = profile },
                        onEdit = { onEditProfile(profile) },
                        onDelete = { deleteCandidate = profile }
                    )
                }
            }

            item { Spacer(Modifier.height(80.dp)) }
        }
    }

    if (showImportDialog) {
        ImportConfigDialog(
            onImport = { name, text, cb -> onImportConfigText(name, text, cb) },
            onDismiss = { showImportDialog = false }
        )
    }

    exportCandidate?.let { candidate ->
        ExportConfigDialog(
            profile = candidate,
            onDownload = { format ->
                exportCandidate = null
                onExportProfile(candidate, format)
            },
            onCopyStandard = { label, text ->
                exportCandidate = null
                onCopySensitiveConfig(label, text)
            },
            onDismiss = { exportCandidate = null }
        )
    }

    if (showExportAllDialog) {
        AlertDialog(
            onDismissRequest = { showExportAllDialog = false },
            title = { Text("Download All Configs?") },
            text = {
                Text(
                    "Export all ${profiles.size} VPN profiles to a portable .veilvpn.json file for VeilVPN on Windows, Linux (Ubuntu), or Android.\n\n" +
                        "Warning: The exported file contains unencrypted private keys. Transfer it securely and delete it once imported."
                )
            },
            confirmButton = {
                Button(onClick = {
                    showExportAllDialog = false
                    onExportAllProfiles(profiles)
                }) {
                    Icon(Icons.Default.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("Download Bundle")
                }
            },
            dismissButton = {
                TextButton(onClick = { showExportAllDialog = false }) { Text("Cancel") }
            }
        )
    }

    deleteCandidate?.let { candidate ->
        AlertDialog(
            onDismissRequest = { deleteCandidate = null },
            title = { Text("Delete profile?") },
            text = { Text("Remove \"${candidate.name}\" and its stored keys from this device?") },
            confirmButton = {
                TextButton(onClick = {
                    onDeleteProfile(candidate)
                    deleteCandidate = null
                }) { Text("Delete", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(onClick = { deleteCandidate = null }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun StatusCard(
    state: TunnelState,
    defaultProfile: VpnProfile?,
    onConnectDefault: () -> Unit,
    onDisconnect: () -> Unit,
    onToggleFullRoute: (Boolean) -> Unit
) {
    val (statusLabel, accentColor) = when (state.status) {
        ConnectionStatus.CONNECTED -> "Connected" to Color(0xFF22C55E)
        ConnectionStatus.CONNECTING ->
            (if (state.retryMessage != null) "Retrying…" else "Connecting…") to Color(0xFFF59E0B)
        ConnectionStatus.PAUSED_ON_TRUSTED_WIFI -> "Paused on Trusted Wi-Fi" to Color(0xFF0EA5E9)
        ConnectionStatus.ERROR -> "Error" to MaterialTheme.colorScheme.error
        ConnectionStatus.DISCONNECTED -> "Disconnected" to MaterialTheme.colorScheme.onSurfaceVariant
    }
    val showFullRouteButton = state.status == ConnectionStatus.CONNECTED && state.canToggleFullRoute
    val fullRouteActive = state.fullRouteOverride && state.canToggleFullRoute &&
        (state.status == ConnectionStatus.CONNECTED || state.status == ConnectionStatus.CONNECTING)

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        border = if (fullRouteActive) {
            BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f))
        } else {
            null
        }
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = if (showFullRouteButton) Alignment.Top else Alignment.CenterVertically
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Default.Shield,
                        contentDescription = null,
                        tint = accentColor,
                        modifier = Modifier.size(32.dp)
                    )
                    Spacer(Modifier.width(12.dp))
                    Column {
                        Text(
                            text = statusLabel,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = accentColor,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        val subtitle = when (state.status) {
                            ConnectionStatus.PAUSED_ON_TRUSTED_WIFI ->
                                "${state.primaryProfileName ?: state.activeProfileName ?: "VPN"} paused on ${state.pausedSsid ?: "trusted Wi-Fi"} — will auto-reconnect when disconnected"
                            ConnectionStatus.DISCONNECTED ->
                                if (defaultProfile != null) {
                                    "Default: ${defaultProfile.name}"
                                } else {
                                    "Select a WireGuard or HTTPS/443 profile below"
                                }
                            else ->
                                state.activeProfileName ?: "Select a WireGuard or HTTPS/443 profile below"
                        }
                        Text(
                            text = subtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                if (state.status == ConnectionStatus.CONNECTED ||
                    state.status == ConnectionStatus.CONNECTING ||
                    state.status == ConnectionStatus.PAUSED_ON_TRUSTED_WIFI ||
                    (state.status == ConnectionStatus.ERROR && state.activeProfileId != null)
                ) {
                    Spacer(Modifier.width(8.dp))
                    Column(
                        modifier = Modifier.width(IntrinsicSize.Max),
                        horizontalAlignment = Alignment.End
                    ) {
                        Button(
                            onClick = onDisconnect,
                            modifier = Modifier.fillMaxWidth(),
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                        ) {
                            Icon(Icons.Default.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(
                                when (state.status) {
                                    ConnectionStatus.PAUSED_ON_TRUSTED_WIFI -> "Turn Off"
                                    else -> "Stop"
                                }
                            )
                        }
                        if (showFullRouteButton) {
                            Spacer(Modifier.height(6.dp))
                            val compactPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
                            if (state.fullRouteOverride) {
                                Button(
                                    onClick = { onToggleFullRoute(false) },
                                    modifier = Modifier.fillMaxWidth(),
                                    contentPadding = compactPadding
                                ) {
                                    Icon(Icons.Default.Check, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Text("Full Route", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            } else {
                                OutlinedButton(
                                    onClick = { onToggleFullRoute(true) },
                                    modifier = Modifier.fillMaxWidth(),
                                    contentPadding = compactPadding,
                                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary)
                                ) {
                                    Icon(Icons.Default.Public, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(5.dp))
                                    Text("Full Route", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                        }
                    }
                } else if (defaultProfile != null) {
                    Spacer(Modifier.width(8.dp))
                    Button(onClick = onConnectDefault) {
                        Text("Connect")
                    }
                }
            }

            if (fullRouteActive) {
                Spacer(Modifier.height(10.dp))
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f))
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            imageVector = Icons.Default.Public,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (state.status == ConnectionStatus.CONNECTING) {
                                "Connecting with Full Route — all traffic (0.0.0.0/0), all apps & VPN DNS (temporary)"
                            } else {
                                "Full Route active — all traffic (0.0.0.0/0), all apps & VPN DNS (temporary)"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onPrimaryContainer
                        )
                    }
                }
            }

            if (state.autoSwitchedReason != null &&
                (state.status == ConnectionStatus.CONNECTED || state.status == ConnectionStatus.CONNECTING)
            ) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = "Auto-switched from ${state.primaryProfileName ?: "default"} on ${state.autoSwitchedReason}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }

            if (state.status == ConnectionStatus.CONNECTED) {
                Spacer(Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Mode: ${if (state.activeVpnType == VpnType.VEIL_TLS) "HTTPS/443 (VeilTLS)" else "WireGuard"}",
                        style = MaterialTheme.typography.bodySmall
                    )
                    state.assignedIp?.let {
                        Text(text = "Tunnel IP: $it", style = MaterialTheme.typography.bodySmall)
                    }
                }
                state.activeDnsSummary?.let {
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "DNS: $it",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Down: ${formatBytes(state.stats.rxBytes)}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.secondary
                    )
                    Text(
                        text = "Up: ${formatBytes(state.stats.txBytes)}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }

            state.retryMessage?.let { retryMsg ->
                if (state.status == ConnectionStatus.CONNECTING) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = retryMsg,
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFFF59E0B)
                    )
                }
            }

            state.errorMessage?.let { err ->
                Spacer(Modifier.height(8.dp))
                Text(
                    text = err,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ProfileCard(
    profile: VpnProfile,
    isActive: Boolean,
    isAutoSwitchedPrimary: Boolean,
    isPaused: Boolean,
    switchTargetName: String?,
    onToggle: () -> Unit,
    onSetDefault: () -> Unit,
    onExport: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    val endpointText = when (profile.type) {
        VpnType.WIREGUARD -> profile.wireGuard?.endpoint.orEmpty()
        VpnType.VEIL_TLS -> "${profile.veilTls?.serverHost.orEmpty()}:${profile.veilTls?.serverPort ?: 443}"
    }
    val appSummary = when (profile.routing.appRoutingMode) {
        AppRoutingMode.ALL_APPS -> "All Apps"
        AppRoutingMode.INCLUDE_SELECTED -> "Only ${profile.routing.selectedPackages.size} Apps"
        AppRoutingMode.EXCLUDE_SELECTED -> "Exclude ${profile.routing.selectedPackages.size} Apps"
    }
    val ipSummary = if (profile.routing.includedCidrs == listOf("0.0.0.0/0") && profile.routing.excludedCidrs.isEmpty()) {
        "All IPv4"
    } else {
        "Split IP (${profile.routing.includedCidrs.size} in / ${profile.routing.excludedCidrs.size} out)"
    }
    val dnsSummary = when (profile.routing.dnsRoutingMode) {
        DnsRoutingMode.VPN_SERVER -> "DNS: Over VPN"
        DnsRoutingMode.VPN_CUSTOM -> "DNS: Custom VPN"
        DnsRoutingMode.BYPASS_VPN -> "DNS: Bypass"
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = profile.name,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = endpointText,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onSetDefault) {
                        Icon(
                            imageVector = if (profile.isDefault) Icons.Default.Star else Icons.Default.StarBorder,
                            contentDescription = if (profile.isDefault) "Default profile" else "Set as default",
                            tint = if (profile.isDefault) Color(0xFFF59E0B) else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(onClick = onExport) {
                        Icon(Icons.Default.Download, contentDescription = "Download Config")
                    }
                    IconButton(onClick = onEdit) {
                        Icon(Icons.Default.Edit, contentDescription = "Edit")
                    }
                    IconButton(onClick = onDelete) {
                        Icon(Icons.Default.Delete, contentDescription = "Delete")
                    }
                    Button(onClick = onToggle) {
                        Text(
                            when {
                                isActive -> "Disconnect"
                                isPaused -> "Resume Now"
                                else -> "Connect"
                            }
                        )
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                if (profile.isDefault) {
                    AssistChip(onClick = onSetDefault, label = { Text("Default") })
                }
                if (isAutoSwitchedPrimary) {
                    AssistChip(onClick = onEdit, label = { Text("Auto-Switched") })
                }
                AssistChip(
                    onClick = onEdit,
                    label = {
                        Text(if (profile.type == VpnType.VEIL_TLS) "HTTPS/443 VeilTLS" else "WireGuard")
                    }
                )
                AssistChip(onClick = onEdit, label = { Text(appSummary) })
                AssistChip(onClick = onEdit, label = { Text(ipSummary) })
                AssistChip(onClick = onEdit, label = { Text(dnsSummary) })
                val trustedRules = profile.routing.autoDisableSsids + profile.routing.autoDisableSubnets
                if (trustedRules.isNotEmpty()) {
                    val preview = trustedRules.take(2).joinToString(", ") +
                        if (trustedRules.size > 2) " +${trustedRules.size - 2}" else ""
                    AssistChip(onClick = onEdit, label = { Text("Auto-Pause: $preview") })
                }
                val switchRules = profile.routing.autoSwitchSsids + profile.routing.autoSwitchSubnets
                if (switchTargetName != null && switchRules.isNotEmpty()) {
                    val preview = switchRules.take(2).joinToString(", ") +
                        if (switchRules.size > 2) " +${switchRules.size - 2}" else ""
                    AssistChip(onClick = onEdit, label = { Text("Switch → $switchTargetName ($preview)") })
                }
            }
        }
    }
}

@Composable
private fun EmptyProfilesCard(
    onAddVeilTls: () -> Unit,
    onAddWireGuard: () -> Unit,
    onScanWireGuardQr: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("No VPN profiles yet", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            Text(
                "Create a key-authenticated HTTPS/443 (VeilTLS) profile for your Go server, or add/scan a WireGuard tunnel with full app, IP, and DNS routing controls.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(onClick = onAddVeilTls, modifier = Modifier.weight(1f)) {
                    Text("Add HTTPS/443")
                }
                OutlinedButton(onClick = onAddWireGuard, modifier = Modifier.weight(1f)) {
                    Text("Add WireGuard")
                }
            }
            OutlinedButton(onClick = onScanWireGuardQr, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Default.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Scan QR Code (WireGuard / HTTPS)")
            }
        }
    }
}

@Composable
private fun ExportConfigDialog(
    profile: VpnProfile,
    onDownload: (ExportFormat) -> Unit,
    onCopyStandard: (String, String) -> Unit,
    onDismiss: () -> Unit
) {
    val isWireGuard = profile.type == VpnType.WIREGUARD
    val standardFormat = if (isWireGuard) ExportFormat.WIREGUARD_CONF else ExportFormat.VEILTLS_URI
    val standardLabel = if (isWireGuard) "WireGuard .conf" else "VeilTLS URI (.veiltls.txt)"
    var copyError by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Download Config") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Export \"${profile.name}\" to easily copy it to VeilVPN on Windows, Ubuntu Linux, or another device.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "Warning: Exported configs contain your private keys in plaintext. Transfer securely and delete temporary files after import.",
                    style = MaterialTheme.typography.bodySmall,
                    color = Color(0xFFF59E0B)
                )
                Button(
                    onClick = { onDownload(ExportFormat.VEILVPN_BUNDLE) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Download VeilVPN (.veilvpn.json)")
                }
                OutlinedButton(
                    onClick = { onDownload(standardFormat) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Download $standardLabel")
                }
                OutlinedButton(
                    onClick = {
                        val res = runCatching {
                            if (isWireGuard) {
                                ConfigExporter.exportWireGuardConf(profile)
                            } else {
                                ConfigExporter.exportVeilTlsUri(profile)
                            }
                        }
                        res.onSuccess { text ->
                            onCopyStandard(standardLabel, text)
                        }.onFailure { err ->
                            copyError = err.message ?: "Failed to format config"
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Copy $standardLabel")
                }
                copyError?.let {
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        }
    )
}

@Composable
private fun ImportConfigDialog(
    onImport: (String, String, (Result<List<VpnProfile>>) -> Unit) -> Unit,
    onDismiss: () -> Unit
) {
    var name by remember { mutableStateOf("Imported VPN") }
    var rawText by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var importing by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = { if (!importing) onDismiss() },
        title = { Text("Paste Config / URI") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Profile Name (for WireGuard .conf)") },
                    singleLine = true,
                    enabled = !importing,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = rawText,
                    onValueChange = {
                        rawText = it
                        error = null
                    },
                    label = { Text("Paste .veilvpn.json, veiltls:// URI, or WireGuard .conf") },
                    keyboardOptions = KeyboardOptions(
                        autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Password
                    ),
                    enabled = !importing,
                    minLines = 6,
                    maxLines = 10,
                    modifier = Modifier.fillMaxWidth()
                )
                error?.let {
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !importing,
                onClick = {
                    importing = true
                    error = null
                    onImport(name, rawText) { res ->
                        importing = false
                        if (res.isSuccess) {
                            onDismiss()
                        } else {
                            error = res.exceptionOrNull()?.message ?: "Invalid configuration"
                        }
                    }
                }
            ) { Text(if (importing) "Importing…" else "Import") }
        },
        dismissButton = {
            TextButton(enabled = !importing, onClick = onDismiss) { Text("Cancel") }
        }
    )
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024) return String.format("%.1f KB", kb)
    val mb = kb / 1024.0
    if (mb < 1024) return String.format("%.2f MB", mb)
    return String.format("%.2f GB", mb / 1024.0)
}
