package com.veilvpn.android

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import com.veilvpn.android.data.ConfigExporter
import com.veilvpn.android.data.ExportFormat
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.ui.EditorTarget
import com.veilvpn.android.ui.HomeScreen
import com.veilvpn.android.ui.PendingExportFile
import com.veilvpn.android.ui.ProfileEditorScreen
import com.veilvpn.android.ui.QrScannerScreen
import com.veilvpn.android.ui.VpnViewModel
import com.veilvpn.android.ui.theme.VeilVpnTheme

private class CreateExportDocumentContract : ActivityResultContract<Pair<String, String>, Uri?>() {
    override fun createIntent(context: Context, input: Pair<String, String>): Intent {
        val (fileName, mimeType) = input
        return Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = mimeType
            putExtra(Intent.EXTRA_TITLE, fileName)
        }
    }

    override fun parseResult(resultCode: Int, intent: Intent?): Uri? {
        return if (resultCode == Activity.RESULT_OK) intent?.data else null
    }
}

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

    private val exportDocumentLauncher = registerForActivityResult(
        CreateExportDocumentContract()
    ) { uri ->
        viewModel.writePendingExportToUri(contentResolver, uri) { result ->
            result?.onSuccess { name ->
                Toast.makeText(
                    this,
                    "Saved $name — contains private keys, delete after copying",
                    Toast.LENGTH_LONG
                ).show()
            }?.onFailure { err ->
                Toast.makeText(this, "Export failed: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private val importDocumentLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        viewModel.importConfigFromUri(contentResolver, uri) { result ->
            result.onSuccess { imported ->
                val msg = if (imported.size == 1) {
                    "Imported \"${imported.first().name}\""
                } else {
                    "Imported ${imported.size} VPN profiles"
                }
                Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
            }.onFailure { err ->
                Toast.makeText(this, "Import failed: ${err.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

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
                            onImportConfigFile = { launchConfigImportPicker() },
                            onImportConfigText = { name, text, cb -> viewModel.importConfigTextAsync(name, text, cb) },
                            onExportProfile = { profile, format -> launchProfileExport(profile, format) },
                            onExportAllProfiles = { list -> launchAllProfilesExport(list) },
                            onCopySensitiveConfig = { label, text -> copySensitiveToClipboard(label, text) },
                            onEditProfile = { viewModel.openEditEditor(it) },
                            onDeleteProfile = { viewModel.deleteProfile(it.id) },
                            onSetDefaultProfile = { viewModel.setDefaultProfile(it.id) }
                        )
                    }
                }
            }
        }
    }

    private fun launchConfigImportPicker() {
        importDocumentLauncher.launch(arrayOf("application/json", "text/plain", "application/octet-stream", "*/*"))
    }

    private fun launchProfileExport(profile: VpnProfile, format: ExportFormat) {
        try {
            val content = when (format) {
                ExportFormat.VEILVPN_BUNDLE -> ConfigExporter.exportBundleJson(listOf(profile))
                ExportFormat.WIREGUARD_CONF -> ConfigExporter.exportWireGuardConf(profile)
                ExportFormat.VEILTLS_URI -> ConfigExporter.exportVeilTlsUri(profile)
            }
            val fileName = ConfigExporter.suggestedFileName(profile, format)
            viewModel.setPendingExport(
                PendingExportFile(
                    suggestedName = fileName,
                    mimeType = format.mimeType,
                    contentBytes = content.toByteArray(Charsets.UTF_8)
                )
            )
            exportDocumentLauncher.launch(fileName to format.mimeType)
        } catch (e: Exception) {
            Toast.makeText(this, "Cannot export config: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun launchAllProfilesExport(profiles: List<VpnProfile>) {
        if (profiles.isEmpty()) return
        try {
            val content = ConfigExporter.exportBundleJson(profiles)
            val fileName = ConfigExporter.suggestedFileName(null, ExportFormat.VEILVPN_BUNDLE)
            viewModel.setPendingExport(
                PendingExportFile(
                    suggestedName = fileName,
                    mimeType = ExportFormat.VEILVPN_BUNDLE.mimeType,
                    contentBytes = content.toByteArray(Charsets.UTF_8)
                )
            )
            exportDocumentLauncher.launch(fileName to ExportFormat.VEILVPN_BUNDLE.mimeType)
        } catch (e: Exception) {
            Toast.makeText(this, "Cannot export profiles: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private fun copySensitiveToClipboard(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText(label, text).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
        }
        cm.setPrimaryClip(clip)
        Toast.makeText(this, "Copied $label (sensitive)", Toast.LENGTH_SHORT).show()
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
