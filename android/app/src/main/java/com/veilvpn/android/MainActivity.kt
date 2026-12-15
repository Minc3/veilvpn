package com.veilvpn.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.ui.EditorTarget
import com.veilvpn.android.ui.HomeScreen
import com.veilvpn.android.ui.ProfileEditorScreen
import com.veilvpn.android.ui.QrScannerScreen
import com.veilvpn.android.ui.VpnViewModel
import com.veilvpn.android.ui.theme.VeilVpnTheme

class MainActivity : ComponentActivity() {
    private val viewModel: VpnViewModel by viewModels()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val pending = viewModel.pendingProfileToConnect
        viewModel.pendingProfileToConnect = null
        if (result.resultCode == RESULT_OK && pending != null) {
            viewModel.connect(pending)
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional notification permission on Android 13+ */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Prevent screenshots, screen recording, and Recents thumbnails from capturing VPN private keys
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        enableEdgeToEdge()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        setContent {
            VeilVpnTheme {
                val profiles by viewModel.profiles.collectAsState()
                val storageError by viewModel.storageError.collectAsState()
                val tunnelState by viewModel.tunnelState.collectAsState()
                val editorTarget by viewModel.editorTarget.collectAsState()

                when (val target = editorTarget) {
                    EditorTarget.ScanQr -> {
                        QrScannerScreen(
                            onProfileScanned = { scannedProfile ->
                                viewModel.openEditEditor(scannedProfile)
                            },
                            onCancel = { viewModel.closeEditor() }
                        )
                    }
                    is EditorTarget.Edit -> {
                        ProfileEditorScreen(
                            initialProfile = target.profile,
                            initialType = target.profile.type,
                            availableProfiles = profiles,
                            onSave = { updated ->
                                viewModel.saveProfile(updated)
                                viewModel.closeEditor()
                            },
                            onCancel = { viewModel.closeEditor() }
                        )
                    }
                    is EditorTarget.Create -> {
                        ProfileEditorScreen(
                            initialProfile = null,
                            initialType = target.type,
                            availableProfiles = profiles,
                            onSave = { created ->
                                viewModel.saveProfile(created)
                                viewModel.closeEditor()
                            },
                            onCancel = { viewModel.closeEditor() }
                        )
                    }
                    EditorTarget.None -> {
                        HomeScreen(
                            profiles = profiles,
                            tunnelState = tunnelState,
                            storageError = storageError,
                            onConnect = { profile -> requestVpnAndConnect(profile) },
                            onDisconnect = { viewModel.disconnect() },
                            onToggleFullRoute = { enabled -> viewModel.setFullRouteOverride(enabled) },
                            onAddProfile = { type -> viewModel.openCreateEditor(type) },
                            onScanWireGuardQr = { viewModel.openQrScanner() },
                            onImportWireGuardConf = { name, conf -> viewModel.importWireGuardConf(name, conf) },
                            onEditProfile = { viewModel.openEditEditor(it) },
                            onDeleteProfile = { viewModel.deleteProfile(it.id) },
                            onSetDefaultProfile = { viewModel.setDefaultProfile(it.id) }
                        )
                    }
                }
            }
        }
    }

    private fun requestVpnAndConnect(profile: VpnProfile) {
        val prepareIntent: Intent? = VpnService.prepare(this)
        if (prepareIntent != null) {
            viewModel.pendingProfileToConnect = profile
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            viewModel.connect(profile)
        }
    }
}
