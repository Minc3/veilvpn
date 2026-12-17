package com.veilvpn.android.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.veilvpn.android.crypto.VeilTlsCrypto
import com.veilvpn.android.data.ProfileRepository
import com.veilvpn.android.model.AppRoutingMode
import com.veilvpn.android.model.DnsRoutingMode
import com.veilvpn.android.model.PortRoutingMode
import com.veilvpn.android.model.RoutingConfig
import com.veilvpn.android.model.VeilTlsConfig
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.model.VpnType
import com.veilvpn.android.model.WireGuardConfig
import com.veilvpn.android.routing.CidrCalculator
import com.veilvpn.android.routing.IPv4Cidr
import com.veilvpn.android.vpn.VeilTlsClient
import com.veilvpn.android.vpn.WifiSsidMonitor
import com.veilvpn.android.vpn.WireGuardController
import com.wireguard.config.InetEndpoint
import com.wireguard.config.InetNetwork
import java.util.Base64

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ProfileEditorScreen(
    initialProfile: VpnProfile?,
    initialType: VpnType,
    availableProfiles: List<VpnProfile> = emptyList(),
    onSave: (VpnProfile) -> Unit,
    onCancel: () -> Unit
) {
    val context = LocalContext.current
    val type = initialProfile?.type ?: initialType

    BackHandler(onBack = onCancel)

    var name by remember { mutableStateOf(initialProfile?.name ?: if (type == VpnType.VEIL_TLS) "HTTPS/443 VPN" else "WireGuard VPN") }
    var isDefault by remember { mutableStateOf(initialProfile?.isDefault ?: availableProfiles.isEmpty()) }

    // WireGuard state
    val initWg = initialProfile?.wireGuard ?: WireGuardConfig()
    var wgPrivKey by remember { mutableStateOf(initWg.privateKey) }
    var wgAddresses by remember { mutableStateOf(initWg.addresses) }
    var wgDns by remember { mutableStateOf(initWg.dns) }
    var wgMtu by remember { mutableStateOf(initWg.mtu.toString()) }
    var wgPeerPubKey by remember { mutableStateOf(initWg.peerPublicKey) }
    var wgPsk by remember { mutableStateOf(initWg.presharedKey) }
    var wgEndpoint by remember { mutableStateOf(initWg.endpoint) }
    var wgKeepalive by remember { mutableStateOf(initWg.persistentKeepalive.toString()) }

    // VeilTLS state
    val initVeil = initialProfile?.veilTls ?: VeilTlsConfig()
    var veilHost by remember { mutableStateOf(initVeil.serverHost) }
    var veilPort by remember { mutableStateOf(initVeil.serverPort.toString()) }
    var veilSni by remember { mutableStateOf(initVeil.sniHost) }
    var veilPath by remember { mutableStateOf(initVeil.upgradePath) }
    var veilTokenHeader by remember { mutableStateOf(initVeil.tokenHeader) }
    var veilRespHeader by remember { mutableStateOf(initVeil.responseHeader) }
    var veilServerPub by remember { mutableStateOf(initVeil.serverPublicKey) }
    var veilClientPriv by remember { mutableStateOf(initVeil.clientPrivateKey) }
    var veilPsk by remember { mutableStateOf(initVeil.presharedKey) }
    var veilSpkiPin by remember { mutableStateOf(initVeil.spkiPin) }
    var veilMaxPadding by remember { mutableStateOf(initVeil.maxPadding.toString()) }

    // Routing state (Apps + IP/CIDR + DNS)
    val initRouting = initialProfile?.routing ?: RoutingConfig()
    var appMode by remember { mutableStateOf(initRouting.appRoutingMode) }
    var selectedPackages by remember { mutableStateOf(initRouting.selectedPackages) }
    var includedCidrsText by remember { mutableStateOf(initRouting.includedCidrs.joinToString(", ")) }
    var excludedCidrsText by remember { mutableStateOf(initRouting.excludedCidrs.joinToString(", ")) }
    var dnsMode by remember { mutableStateOf(initRouting.dnsRoutingMode) }
    var customDnsText by remember { mutableStateOf(initRouting.customDnsServers.joinToString(", ")) }
    var autoDisableSsidsText by remember { mutableStateOf(initRouting.autoDisableSsids.joinToString(", ")) }
    var autoDisableSubnetsText by remember { mutableStateOf(initRouting.autoDisableSubnets.joinToString(", ")) }
    val switchCandidates = remember(availableProfiles, initialProfile?.id, type) {
        availableProfiles
            .filter { it.id != initialProfile?.id }
            .sortedBy { if (it.type != type) 0 else 1 }
    }
    var autoSwitchProfileId by remember {
        mutableStateOf(
            initRouting.autoSwitchProfileId?.takeIf { id -> switchCandidates.any { it.id == id } }
        )
    }
    var autoSwitchSsidsText by remember { mutableStateOf(initRouting.autoSwitchSsids.joinToString(", ")) }
    var autoSwitchSubnetsText by remember { mutableStateOf(initRouting.autoSwitchSubnets.joinToString(", ")) }

    var hasFineLocation by remember { mutableStateOf(WifiSsidMonitor.hasForegroundLocationPermission(context)) }
    var hasBgLocation by remember { mutableStateOf(WifiSsidMonitor.hasBackgroundLocationPermission(context)) }
    var currentWifiSsid by remember(hasFineLocation) {
        mutableStateOf(
            (WifiSsidMonitor.readCurrentWifiState(context) as? WifiSsidMonitor.WifiEvent.Connected)?.ssid
        )
    }
    val currentWifiSubnets = remember { WifiSsidMonitor.readCurrentWifiSubnets(context) }

    val fineLocationLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) {
        hasFineLocation = WifiSsidMonitor.hasForegroundLocationPermission(context)
        hasBgLocation = WifiSsidMonitor.hasBackgroundLocationPermission(context)
        currentWifiSsid = (WifiSsidMonitor.readCurrentWifiState(context) as? WifiSsidMonitor.WifiEvent.Connected)?.ssid
    }

    val bgLocationLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        hasBgLocation = WifiSsidMonitor.hasBackgroundLocationPermission(context)
    }

    var showAppPicker by remember { mutableStateOf(false) }
    var validationError by remember { mutableStateOf<String?>(null) }

    val isSplitTunnelPreview = remember(includedCidrsText) {
        runCatching {
            val parsed = CidrCalculator.parseListStrict(listOf(includedCidrsText))
            val coalesced = CidrCalculator.coalesce(parsed)
            coalesced.isNotEmpty() && coalesced.none { it.prefixLength == 0 }
        }.getOrDefault(false)
    }

    val derivedPublicKey = remember(type, wgPrivKey, veilClientPriv) {
        runCatching {
            val priv = if (type == VpnType.VEIL_TLS) veilClientPriv else wgPrivKey
            if (priv.isBlank()) "" else {
                val raw = VeilTlsCrypto.parseKey(priv)
                try {
                    Base64.getEncoder().encodeToString(VeilTlsCrypto.publicKeyFromPrivate(raw))
                } finally {
                    raw.fill(0)
                }
            }
        }.getOrDefault("")
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(if (type == VpnType.VEIL_TLS) "HTTPS/443 (VeilTLS) Profile" else "WireGuard Profile")
                },
                navigationIcon = {
                    IconButton(onClick = onCancel) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text("Profile Name") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            FilterChip(
                selected = isDefault,
                onClick = { isDefault = !isDefault },
                label = { Text(if (isDefault) "Default Profile (Primary)" else "Set as Default Profile") }
            )

            if (type == VpnType.VEIL_TLS) {
                SectionHeader("HTTPS/443 Server & Keys (No Username/Password)")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = veilHost,
                        onValueChange = { veilHost = it },
                        label = { Text("Server Host / IP") },
                        singleLine = true,
                        modifier = Modifier.weight(2f)
                    )
                    OutlinedTextField(
                        value = veilPort,
                        onValueChange = { veilPort = it },
                        label = { Text("Port") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                OutlinedTextField(
                    value = veilSni,
                    onValueChange = { veilSni = it },
                    label = { Text("TLS SNI Hostname (optional, defaults to host)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = veilServerPub,
                    onValueChange = { veilServerPub = it },
                    label = { Text("Server Public Key (Base64 X25519)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                SecretKeyField(
                    value = veilClientPriv,
                    onValueChange = { veilClientPriv = it },
                    label = "Client Private Key (Base64 X25519)"
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = {
                        val kp = VeilTlsCrypto.generateKeyPair()
                        veilClientPriv = kp.privateKeyBase64()
                        kp.zero()
                    }) {
                        Icon(Icons.Default.Key, contentDescription = null)
                        Spacer(Modifier.padding(3.dp))
                        Text("Generate Keypair")
                    }
                    if (derivedPublicKey.isNotEmpty()) {
                        OutlinedButton(onClick = { copyToClipboard(context, "Client Public Key", derivedPublicKey) }) {
                            Icon(Icons.Default.ContentCopy, contentDescription = null)
                            Spacer(Modifier.padding(3.dp))
                            Text("Copy Public Key")
                        }
                    }
                }
                if (derivedPublicKey.isNotEmpty()) {
                    Text(
                        text = "Client Public Key (add to server config.yaml): $derivedPublicKey",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                SecretKeyField(
                    value = veilPsk,
                    onValueChange = { veilPsk = it },
                    label = "Preshared Key (optional Base64)"
                )
                OutlinedTextField(
                    value = veilSpkiPin,
                    onValueChange = { veilSpkiPin = it },
                    label = { Text("TLS SPKI Pin (optional, e.g. sha256/...)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = veilPath,
                    onValueChange = { veilPath = it },
                    label = { Text("HTTPS Upgrade Path") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = veilTokenHeader,
                        onValueChange = { veilTokenHeader = it },
                        label = { Text("Token Header") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = veilRespHeader,
                        onValueChange = { veilRespHeader = it },
                        label = { Text("Response Header") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                OutlinedTextField(
                    value = veilMaxPadding,
                    onValueChange = { veilMaxPadding = it },
                    label = { Text("Traffic Padding Max Bytes (0..64)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            } else {
                SectionHeader("WireGuard Interface & Peer")
                SecretKeyField(
                    value = wgPrivKey,
                    onValueChange = { wgPrivKey = it },
                    label = "Interface Private Key"
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = {
                        val (priv, _) = WireGuardController.generateKeyPair()
                        wgPrivKey = priv
                    }) {
                        Icon(Icons.Default.Key, contentDescription = null)
                        Spacer(Modifier.padding(3.dp))
                        Text("Generate Keypair")
                    }
                    if (derivedPublicKey.isNotEmpty()) {
                        OutlinedButton(onClick = { copyToClipboard(context, "WireGuard Public Key", derivedPublicKey) }) {
                            Icon(Icons.Default.ContentCopy, contentDescription = null)
                            Spacer(Modifier.padding(3.dp))
                            Text("Copy Public Key")
                        }
                    }
                }
                if (derivedPublicKey.isNotEmpty()) {
                    Text(
                        text = "Public Key: $derivedPublicKey",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
                OutlinedTextField(
                    value = wgAddresses,
                    onValueChange = { wgAddresses = it },
                    label = { Text("Interface Addresses (e.g. 10.0.0.2/32)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = wgDns,
                        onValueChange = { wgDns = it },
                        label = { Text("Profile DNS") },
                        singleLine = true,
                        modifier = Modifier.weight(2f)
                    )
                    OutlinedTextField(
                        value = wgMtu,
                        onValueChange = { wgMtu = it },
                        label = { Text("MTU") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
                OutlinedTextField(
                    value = wgPeerPubKey,
                    onValueChange = { wgPeerPubKey = it },
                    label = { Text("Peer Public Key") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                SecretKeyField(
                    value = wgPsk,
                    onValueChange = { wgPsk = it },
                    label = "Preshared Key (optional)"
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = wgEndpoint,
                        onValueChange = { wgEndpoint = it },
                        label = { Text("Peer Endpoint (host:51820)") },
                        singleLine = true,
                        modifier = Modifier.weight(2f)
                    )
                    OutlinedTextField(
                        value = wgKeepalive,
                        onValueChange = { wgKeepalive = it },
                        label = { Text("Keepalive") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
            }

            HorizontalDivider()
            SectionHeader("App Split Tunneling")
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = appMode == AppRoutingMode.ALL_APPS,
                    onClick = { appMode = AppRoutingMode.ALL_APPS },
                    label = { Text("All Apps") }
                )
                FilterChip(
                    selected = appMode == AppRoutingMode.INCLUDE_SELECTED,
                    onClick = { appMode = AppRoutingMode.INCLUDE_SELECTED },
                    label = { Text("Only Selected") }
                )
                FilterChip(
                    selected = appMode == AppRoutingMode.EXCLUDE_SELECTED,
                    onClick = { appMode = AppRoutingMode.EXCLUDE_SELECTED },
                    label = { Text("Exclude Selected") }
                )
            }
            if (appMode != AppRoutingMode.ALL_APPS) {
                OutlinedButton(
                    onClick = { showAppPicker = true },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Select Apps (${selectedPackages.size} selected)")
                }
            }

            HorizontalDivider()
            SectionHeader("IP / CIDR Routing Control")
            OutlinedTextField(
                value = includedCidrsText,
                onValueChange = { includedCidrsText = it },
                label = { Text("Included IPv4 CIDRs (routed over VPN)") },
                supportingText = {
                    Text("Only these IPs/subnets use the VPN; everything else uses your normal internet path. Default: 0.0.0.0/0 (all IPv4).")
                },
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = excludedCidrsText,
                onValueChange = { excludedCidrsText = it },
                label = { Text("Excluded IPv4 CIDRs (bypass VPN)") },
                supportingText = { Text("Carved out of Included CIDRs above so these IPs stay off the tunnel") },
                modifier = Modifier.fillMaxWidth()
            )
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                AssistChip(
                    onClick = {
                        includedCidrsText = "0.0.0.0/0"
                        excludedCidrsText = ""
                        dnsMode = DnsRoutingMode.VPN_SERVER
                    },
                    label = { Text("Full Tunnel") }
                )
                AssistChip(
                    onClick = {
                        includedCidrsText = "0.0.0.0/0"
                        excludedCidrsText = CidrCalculator.LOCAL_LAN_CIDRS.joinToString(", ")
                    },
                    label = { Text("Bypass Local LAN") }
                )
                AssistChip(
                    onClick = {
                        includedCidrsText = "10.0.0.0/8"
                        excludedCidrsText = ""
                        dnsMode = DnsRoutingMode.BYPASS_VPN
                    },
                    label = { Text("Only 10.0.0.0/8 (Bypass Internet)") }
                )
                AssistChip(
                    onClick = {
                        includedCidrsText = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"
                        excludedCidrsText = ""
                        dnsMode = DnsRoutingMode.BYPASS_VPN
                    },
                    label = { Text("Only Private LANs (Bypass Internet)") }
                )
            }

            HorizontalDivider()
            SectionHeader("DNS Routing Control")
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = dnsMode == DnsRoutingMode.VPN_SERVER,
                    onClick = { dnsMode = DnsRoutingMode.VPN_SERVER },
                    label = { Text("Over VPN (Server DNS)") }
                )
                FilterChip(
                    selected = dnsMode == DnsRoutingMode.VPN_CUSTOM,
                    onClick = { dnsMode = DnsRoutingMode.VPN_CUSTOM },
                    label = { Text("Over VPN (Custom DNS)") }
                )
                FilterChip(
                    selected = dnsMode == DnsRoutingMode.BYPASS_VPN,
                    onClick = { dnsMode = DnsRoutingMode.BYPASS_VPN },
                    label = { Text("Bypass VPN (System DNS)") }
                )
            }
            if (isSplitTunnelPreview && dnsMode != DnsRoutingMode.BYPASS_VPN) {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.secondaryContainer
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "Split-tunnel DNS notice: \"Over VPN\" sends all device DNS lookups through the tunnel. If your VPN only routes private IPs (such as 10.0.0.0/8) and not internet DNS, normal websites will stop loading unless you use Bypass VPN (System DNS).",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                        OutlinedButton(onClick = { dnsMode = DnsRoutingMode.BYPASS_VPN }) {
                            Text("Use System DNS (Bypass VPN)")
                        }
                    }
                }
            }
            if (dnsMode == DnsRoutingMode.VPN_CUSTOM) {
                OutlinedTextField(
                    value = customDnsText,
                    onValueChange = { customDnsText = it },
                    label = { Text("Custom DNS IPv4 Servers (comma-separated)") },
                    supportingText = { Text("Routed inside the VPN tunnel, e.g. 1.1.1.1, 9.9.9.9") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            } else if (dnsMode == DnsRoutingMode.BYPASS_VPN) {
                Text(
                    text = "DNS will use your phone's active Wi-Fi/cellular DNS servers and bypass the VPN tunnel.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            HorizontalDivider()
            SectionHeader("Auto-Disable on Trusted Wi-Fi (SSID / Subnet)")
            Text(
                text = "Automatically pauses the VPN on trusted Wi-Fi and reconnects when you leave (unless you manually turned the VPN off). Uses event-driven Android callbacks (no polling).",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            OutlinedTextField(
                value = autoDisableSubnetsText,
                onValueChange = { autoDisableSubnetsText = it },
                label = { Text("Trusted Wi-Fi Subnets (CIDR, no Location permission needed)") },
                supportingText = { Text("Example: 192.168.1.0/24, 10.0.0.0/24 — works even with Location off") },
                modifier = Modifier.fillMaxWidth()
            )
            if (currentWifiSubnets.isNotEmpty()) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (subnet in currentWifiSubnets) {
                        AssistChip(
                            onClick = {
                                val existing = autoDisableSubnetsText.split(",", "\n")
                                    .map { it.trim() }
                                    .filter { it.isNotEmpty() }
                                if (subnet !in existing) {
                                    autoDisableSubnetsText = (existing + subnet).joinToString(", ")
                                }
                            },
                            label = { Text("+ Add current subnet ($subnet)") }
                        )
                    }
                }
            }

            OutlinedTextField(
                value = autoDisableSsidsText,
                onValueChange = { autoDisableSsidsText = it },
                label = { Text("Trusted Wi-Fi SSID Names (comma-separated)") },
                supportingText = { Text("Example: lava, HomeWiFi (requires Android Location permission)") },
                modifier = Modifier.fillMaxWidth()
            )
            if (currentWifiSsid != null) {
                val detected = currentWifiSsid!!
                AssistChip(
                    onClick = {
                        val existing = autoDisableSsidsText.split(",", "\n")
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                        if (detected !in existing) {
                            autoDisableSsidsText = (existing + detected).joinToString(", ")
                        }
                    },
                    label = { Text("+ Add current Wi-Fi (\"$detected\")") }
                )
            }

            HorizontalDivider()
            SectionHeader("Auto-Switch Tunnel on Wi-Fi (SSID / Subnet)")
            Text(
                text = "Use this profile by default, and automatically switch to another tunnel (e.g. HTTPS/443 when WireGuard UDP is blocked) on matching Wi-Fi networks or subnets. Switches back automatically when you leave.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (switchCandidates.isEmpty()) {
                Text(
                    text = "Create a second profile (e.g. HTTPS/443 or WireGuard) first to enable conditional tunnel auto-switching.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = autoSwitchProfileId == null,
                        onClick = { autoSwitchProfileId = null },
                        label = { Text("Off") }
                    )
                    for (candidate in switchCandidates) {
                        val badge = if (candidate.type == VpnType.VEIL_TLS) "HTTPS" else "WG"
                        FilterChip(
                            selected = autoSwitchProfileId == candidate.id,
                            onClick = { autoSwitchProfileId = candidate.id },
                            label = { Text("${candidate.name} ($badge)") }
                        )
                    }
                }
                if (autoSwitchProfileId != null) {
                    OutlinedTextField(
                        value = autoSwitchSubnetsText,
                        onValueChange = { autoSwitchSubnetsText = it },
                        label = { Text("Auto-Switch Wi-Fi Subnets (CIDR, no Location permission needed)") },
                        supportingText = { Text("Example: 172.16.0.0/16, 10.20.0.0/16 — switches tunnel when Wi-Fi IP matches") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (currentWifiSubnets.isNotEmpty()) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            for (subnet in currentWifiSubnets) {
                                AssistChip(
                                    onClick = {
                                        val existing = autoSwitchSubnetsText.split(",", "\n")
                                            .map { it.trim() }
                                            .filter { it.isNotEmpty() }
                                        if (subnet !in existing) {
                                            autoSwitchSubnetsText = (existing + subnet).joinToString(", ")
                                        }
                                    },
                                    label = { Text("+ Add current subnet ($subnet)") }
                                )
                            }
                        }
                    }
                    OutlinedTextField(
                        value = autoSwitchSsidsText,
                        onValueChange = { autoSwitchSsidsText = it },
                        label = { Text("Auto-Switch Wi-Fi SSID Names (comma-separated)") },
                        supportingText = { Text("Example: CorpWiFi, HotelGuest (requires Android Location permission)") },
                        modifier = Modifier.fillMaxWidth()
                    )
                    if (currentWifiSsid != null) {
                        val detected = currentWifiSsid!!
                        AssistChip(
                            onClick = {
                                val existing = autoSwitchSsidsText.split(",", "\n")
                                    .map { it.trim() }
                                    .filter { it.isNotEmpty() }
                                if (detected !in existing) {
                                    autoSwitchSsidsText = (existing + detected).joinToString(", ")
                                }
                            },
                            label = { Text("+ Add current Wi-Fi (\"$detected\")") }
                        )
                    }
                }
            }

            val wantsSsidMatching = autoDisableSsidsText.isNotBlank() ||
                (autoSwitchProfileId != null && autoSwitchSsidsText.isNotBlank())
            if (!hasFineLocation) {
                if (wantsSsidMatching) {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                text = "Android requires Location permission to read Wi-Fi SSID names. Grant it below, or use Trusted Wi-Fi Subnets above with zero permissions.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSecondaryContainer
                            )
                            OutlinedButton(onClick = {
                                fineLocationLauncher.launch(
                                    arrayOf(
                                        Manifest.permission.ACCESS_FINE_LOCATION,
                                        Manifest.permission.ACCESS_COARSE_LOCATION
                                    )
                                )
                            }) {
                                Text("Grant Location Permission")
                            }
                        }
                    }
                }
            } else if (wantsSsidMatching && !hasBgLocation) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "To detect Wi-Fi SSID changes while VeilVPN is in the background, allow Location \"All the time\" (or use Trusted Wi-Fi Subnets above).",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                        OutlinedButton(onClick = {
                            bgLocationLauncher.launch(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
                        }) {
                            Text("Allow Background Wi-Fi Detection")
                        }
                    }
                }
            }
            if (wantsSsidMatching && hasFineLocation && !WifiSsidMonitor.isLocationServicesEnabled(context)) {
                Text(
                    text = "Note: System Location is currently turned off; Android hides Wi-Fi SSID names until Location is enabled (Trusted Wi-Fi Subnets still work with Location off).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }

            validationError?.let { err ->
                Text(
                    text = err,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall
                )
            }

            Spacer(Modifier.height(4.dp))
            Button(
                onClick = {
                    val result = validateAndBuild(
                        existingId = initialProfile?.id,
                        name = name,
                        type = type,
                        isDefault = isDefault,
                        wgPrivKey = wgPrivKey,
                        wgAddresses = wgAddresses,
                        wgDns = wgDns,
                        wgMtu = wgMtu,
                        wgPeerPubKey = wgPeerPubKey,
                        wgPsk = wgPsk,
                        wgEndpoint = wgEndpoint,
                        wgKeepalive = wgKeepalive,
                        veilHost = veilHost,
                        veilPort = veilPort,
                        veilSni = veilSni,
                        veilPath = veilPath,
                        veilTokenHeader = veilTokenHeader,
                        veilRespHeader = veilRespHeader,
                        veilServerPub = veilServerPub,
                        veilClientPriv = veilClientPriv,
                        veilPsk = veilPsk,
                        veilSpkiPin = veilSpkiPin,
                        veilMaxPadding = veilMaxPadding,
                        appMode = appMode,
                        selectedPackages = selectedPackages,
                        includedCidrsText = includedCidrsText,
                        excludedCidrsText = excludedCidrsText,
                        dnsMode = dnsMode,
                        customDnsText = customDnsText,
                        autoDisableSsidsText = autoDisableSsidsText,
                        autoDisableSubnetsText = autoDisableSubnetsText,
                        autoSwitchProfileId = autoSwitchProfileId,
                        autoSwitchSsidsText = autoSwitchSsidsText,
                        autoSwitchSubnetsText = autoSwitchSubnetsText,
                        preservedPortRoutingMode = initRouting.portRoutingMode,
                        preservedRoutedPorts = initRouting.routedPorts
                    )
                    if (result.isSuccess) {
                        onSave(result.getOrThrow())
                    } else {
                        validationError = result.exceptionOrNull()?.message ?: "Invalid configuration"
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Save Profile")
            }

            Spacer(Modifier.height(32.dp))
        }
    }

    if (showAppPicker) {
        AppPickerDialog(
            initialSelected = selectedPackages,
            onConfirm = {
                selectedPackages = it
                showAppPicker = false
            },
            onDismiss = { showAppPicker = false }
        )
    }
}

@Composable
private fun SecretKeyField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String
) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        singleLine = true,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(
            autoCorrectEnabled = false,
            keyboardType = KeyboardType.Password
        ),
        trailingIcon = {
            IconButton(onClick = { visible = !visible }) {
                Icon(
                    imageVector = if (visible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                    contentDescription = if (visible) "Hide key" else "Show key"
                )
            }
        },
        modifier = Modifier.fillMaxWidth()
    )
}

@Composable
private fun SectionHeader(title: String) {
    Text(
        text = title,
        style = MaterialTheme.typography.titleSmall,
        fontWeight = FontWeight.Bold,
        color = MaterialTheme.colorScheme.primary
    )
}

private fun copyToClipboard(context: Context, label: String, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    val clip = ClipData.newPlainText(label, text).apply {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
    }
    cm.setPrimaryClip(clip)
    Toast.makeText(context, "$label copied", Toast.LENGTH_SHORT).show()
}

private fun validateAndBuild(
    existingId: String?,
    name: String,
    type: VpnType,
    isDefault: Boolean,
    wgPrivKey: String,
    wgAddresses: String,
    wgDns: String,
    wgMtu: String,
    wgPeerPubKey: String,
    wgPsk: String,
    wgEndpoint: String,
    wgKeepalive: String,
    veilHost: String,
    veilPort: String,
    veilSni: String,
    veilPath: String,
    veilTokenHeader: String,
    veilRespHeader: String,
    veilServerPub: String,
    veilClientPriv: String,
    veilPsk: String,
    veilSpkiPin: String,
    veilMaxPadding: String,
    appMode: AppRoutingMode,
    selectedPackages: List<String>,
    includedCidrsText: String,
    excludedCidrsText: String,
    dnsMode: DnsRoutingMode,
    customDnsText: String,
    autoDisableSsidsText: String,
    autoDisableSubnetsText: String,
    autoSwitchProfileId: String?,
    autoSwitchSsidsText: String,
    autoSwitchSubnetsText: String,
    preservedPortRoutingMode: PortRoutingMode = PortRoutingMode.DISABLED,
    preservedRoutedPorts: List<String> = emptyList()
): Result<VpnProfile> = runCatching {
    require(name.trim().isNotEmpty()) { "Profile name is required" }
    val cleanName = ProfileRepository.sanitizeDisplayName(name)

    val parsedIncluded = CidrCalculator.parseListStrict(listOf(includedCidrsText))
    val parsedExcluded = CidrCalculator.parseListStrict(listOf(excludedCidrsText))
    val included = parsedIncluded.map { it.toString() }
    val excluded = parsedExcluded.map { it.toString() }
    val customDns = customDnsText.split(",", " ", "\n")
        .map { it.trim() }
        .filter { it.isNotEmpty() }
    if (dnsMode == DnsRoutingMode.VPN_CUSTOM) {
        require(customDns.isNotEmpty()) { "At least one custom DNS IPv4 address is required" }
        customDns.forEach { dns ->
            require(IPv4Cidr.parseIPv4(dns) != null) { "Invalid custom DNS IPv4 address: $dns" }
        }
    }
    val effectivePreview = CidrCalculator.computeEffectiveRoutes(parsedIncluded, parsedExcluded)
    require(effectivePreview.isNotEmpty()) { "Excluded CIDRs cancel out all Included CIDRs" }
    if (appMode == AppRoutingMode.INCLUDE_SELECTED) {
        require(selectedPackages.isNotEmpty()) {
            "Select at least one app when using 'Only Selected' app split tunneling"
        }
    }

    val parsedAutoDisableSsids = WifiSsidMonitor.parseSsidListStrict(autoDisableSsidsText)
    val parsedAutoDisableSubnets = CidrCalculator.parseListStrict(listOf(autoDisableSubnetsText))
        .map { it.toString() }
        .distinct()
    require(parsedAutoDisableSubnets.size <= WifiSsidMonitor.MAX_TRUSTED_SUBNETS) {
        "Too many trusted Wi-Fi subnets (max ${WifiSsidMonitor.MAX_TRUSTED_SUBNETS})"
    }

    val sanitizedSwitchId = autoSwitchProfileId?.takeIf { it.isNotBlank() && it != existingId }
    val parsedAutoSwitchSsids = if (sanitizedSwitchId != null) {
        WifiSsidMonitor.parseSsidListStrict(autoSwitchSsidsText)
    } else {
        emptyList()
    }
    val parsedAutoSwitchSubnets = if (sanitizedSwitchId != null) {
        CidrCalculator.parseListStrict(listOf(autoSwitchSubnetsText))
            .map { it.toString() }
            .distinct()
    } else {
        emptyList()
    }
    require(parsedAutoSwitchSubnets.size <= WifiSsidMonitor.MAX_TRUSTED_SUBNETS) {
        "Too many auto-switch Wi-Fi subnets (max ${WifiSsidMonitor.MAX_TRUSTED_SUBNETS})"
    }
    if (sanitizedSwitchId != null) {
        require(parsedAutoSwitchSsids.isNotEmpty() || parsedAutoSwitchSubnets.isNotEmpty()) {
            "Specify at least one Wi-Fi SSID or subnet for Auto-Switch, or turn Auto-Switch Off"
        }
    }

    val routing = RoutingConfig(
        appRoutingMode = appMode,
        selectedPackages = selectedPackages,
        includedCidrs = included.ifEmpty { listOf("0.0.0.0/0") },
        excludedCidrs = excluded,
        dnsRoutingMode = dnsMode,
        customDnsServers = customDns.ifEmpty { listOf("1.1.1.1", "9.9.9.9") },
        portRoutingMode = preservedPortRoutingMode,
        routedPorts = preservedRoutedPorts,
        autoDisableSsids = parsedAutoDisableSsids,
        autoDisableSubnets = parsedAutoDisableSubnets,
        autoSwitchProfileId = sanitizedSwitchId,
        autoSwitchSsids = parsedAutoSwitchSsids,
        autoSwitchSubnets = parsedAutoSwitchSubnets
    )

    val headerNameRegex = Regex("^[A-Za-z0-9_-]{1,64}$")
    fun isStrictAscii(s: String) = s.isNotEmpty() && s.all { it.code in 0x21..0x7E }

    if (type == VpnType.VEIL_TLS) {
        val host = veilHost.trim()
        require(isStrictAscii(host) && host.none { it in "/@?#[]" }) { "Valid printable ASCII server host is required" }
        val sni = veilSni.trim()
        require(sni.isEmpty() || (isStrictAscii(sni) && sni.none { it in "/@?#[]" })) {
            "TLS SNI hostname must be printable ASCII without delimiters"
        }
        val port = veilPort.trim().toIntOrNull()
        require(port != null && port in 1..65535) { "Port must be 1..65535" }
        val serverPubBytes = VeilTlsCrypto.parseKey(veilServerPub)
        require(serverPubBytes.any { it != 0.toByte() }) { "Server public key cannot be all zeros" }
        val clientPrivBytes = VeilTlsCrypto.parseKey(veilClientPriv)
        try {
            VeilTlsCrypto.publicKeyFromPrivate(clientPrivBytes)
        } finally {
            clientPrivBytes.fill(0)
        }
        if (veilPsk.isNotBlank()) {
            val pskBytes = VeilTlsCrypto.parseKey(veilPsk)
            try {
                require(pskBytes.any { it != 0.toByte() }) { "Preshared key cannot be all zeros" }
            } finally {
                pskBytes.fill(0)
            }
        }
        require(VeilTlsClient.isValidSpkiPin(veilSpkiPin)) { "TLS SPKI Pin must be sha256/<32-byte-base64>" }
        val path = veilPath.trim()
        require(path.startsWith("/") && isStrictAscii(path) && !path.contains('?') && !path.contains('#')) {
            "Upgrade path must start with '/', be printable ASCII, and contain no '?' or '#'"
        }
        val tokHeader = veilTokenHeader.trim().ifEmpty { "X-Veil-Token" }
        val rspHeader = veilRespHeader.trim().ifEmpty { "X-Veil-Session" }
        require(headerNameRegex.matches(tokHeader)) { "Invalid Token Header name" }
        require(headerNameRegex.matches(rspHeader)) { "Invalid Response Header name" }
        val maxPad = veilMaxPadding.trim().toIntOrNull()
        require(maxPad != null && maxPad in 0..VeilTlsCrypto.MAX_PADDING_LEN) {
            "Traffic padding must be 0..${VeilTlsCrypto.MAX_PADDING_LEN}"
        }

        val base = VpnProfile(
            name = cleanName,
            type = VpnType.VEIL_TLS,
            isDefault = isDefault,
            veilTls = VeilTlsConfig(
                serverHost = host,
                serverPort = port,
                sniHost = sni,
                upgradePath = path,
                tokenHeader = tokHeader,
                responseHeader = rspHeader,
                serverPublicKey = veilServerPub.trim(),
                clientPrivateKey = veilClientPriv.trim(),
                presharedKey = veilPsk.trim(),
                spkiPin = veilSpkiPin.trim(),
                maxPadding = maxPad
            ),
            routing = routing
        )
        if (existingId != null) base.copy(id = existingId) else base
    } else {
        val wgPrivBytes = VeilTlsCrypto.parseKey(wgPrivKey)
        try {
            VeilTlsCrypto.publicKeyFromPrivate(wgPrivBytes)
        } finally {
            wgPrivBytes.fill(0)
        }
        val peerPubBytes = VeilTlsCrypto.parseKey(wgPeerPubKey)
        require(peerPubBytes.any { it != 0.toByte() }) { "Peer public key cannot be all zeros" }
        if (wgPsk.isNotBlank()) {
            val pskBytes = VeilTlsCrypto.parseKey(wgPsk)
            try {
                require(pskBytes.any { it != 0.toByte() }) { "Preshared key cannot be all zeros" }
            } finally {
                pskBytes.fill(0)
            }
        }
        val addrs = wgAddresses.split(",", " ").map { it.trim() }.filter { it.isNotEmpty() }
        require(addrs.isNotEmpty()) { "WireGuard interface address is required" }
        addrs.forEach { InetNetwork.parse(it) }
        InetEndpoint.parse(wgEndpoint.trim())
        val wgDnsTokens = wgDns.split(",", " ", "\n").map { it.trim() }.filter { it.isNotEmpty() }
        wgDnsTokens.forEach { dns ->
            require(IPv4Cidr.parseIPv4(dns) != null) { "Invalid Profile DNS IPv4 address: $dns" }
        }
        val mtu = if (wgMtu.trim().isEmpty()) 1420 else {
            wgMtu.trim().toIntOrNull() ?: throw IllegalArgumentException("MTU must be a number (576..1500)")
        }
        require(mtu in 576..1500) { "MTU must be 576..1500" }
        val keepalive = if (wgKeepalive.trim().isEmpty()) 25 else {
            wgKeepalive.trim().toIntOrNull() ?: throw IllegalArgumentException("Keepalive must be a number (0..65535)")
        }
        require(keepalive in 0..65535) { "Keepalive must be 0..65535" }

        val base = VpnProfile(
            name = cleanName,
            type = VpnType.WIREGUARD,
            isDefault = isDefault,
            wireGuard = WireGuardConfig(
                privateKey = wgPrivKey.trim(),
                addresses = wgAddresses.trim(),
                dns = wgDns.trim(),
                mtu = mtu,
                peerPublicKey = wgPeerPubKey.trim(),
                presharedKey = wgPsk.trim(),
                endpoint = wgEndpoint.trim(),
                persistentKeepalive = keepalive
            ),
            routing = routing
        )
        if (existingId != null) base.copy(id = existingId) else base
    }
}
