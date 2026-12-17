package com.veilvpn.android.ui

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.veilvpn.android.VeilVpnApp
import com.veilvpn.android.data.ConfigExporter
import com.veilvpn.android.data.ProfileRepository
import com.veilvpn.android.model.TunnelState
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.model.VpnType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream

data class PendingExportFile(
    val suggestedName: String,
    val mimeType: String,
    val contentBytes: ByteArray
) {
    fun wipe() {
        contentBytes.fill(0)
    }
}

sealed interface EditorTarget {
    data object None : EditorTarget
    data object ScanQr : EditorTarget
    data class Create(val type: VpnType) : EditorTarget
    data class Edit(val profile: VpnProfile) : EditorTarget
}

class VpnViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as VeilVpnApp

    val profiles: StateFlow<List<VpnProfile>> = app.repository.profiles
    val storageError: StateFlow<String?> = app.repository.storageError
    val tunnelState: StateFlow<TunnelState> = app.vpnManager.state

    private val _editorTarget = MutableStateFlow<EditorTarget>(EditorTarget.None)
    val editorTarget: StateFlow<EditorTarget> = _editorTarget.asStateFlow()

    var pendingProfileToConnect: VpnProfile? = null

    @Volatile
    private var pendingExport: PendingExportFile? = null

    fun setPendingExport(file: PendingExportFile) {
        pendingExport?.wipe()
        pendingExport = file
    }

    fun consumePendingExport(): PendingExportFile? {
        val cur = pendingExport
        pendingExport = null
        return cur
    }

    fun openQrScanner() {
        _editorTarget.value = EditorTarget.ScanQr
    }

    fun openCreateEditor(type: VpnType) {
        _editorTarget.value = EditorTarget.Create(type)
    }

    fun openEditEditor(profile: VpnProfile) {
        _editorTarget.value = EditorTarget.Edit(profile)
    }

    fun closeEditor() {
        _editorTarget.value = EditorTarget.None
    }

    fun saveProfile(profile: VpnProfile) {
        viewModelScope.launch(Dispatchers.IO) {
            if (app.repository.upsert(profile).isSuccess) {
                app.vpnManager.onProfileUpdated(profile)
            }
        }
    }

    fun setDefaultProfile(profileId: String) {
        viewModelScope.launch(Dispatchers.IO) {
            app.repository.setDefault(profileId)
        }
    }

    fun deleteProfile(profileId: String) {
        viewModelScope.launch(Dispatchers.IO) {
            if (app.repository.delete(profileId).isSuccess) {
                app.vpnManager.onProfileDeleted(profileId)
            }
        }
    }

    fun importConfigTextAsync(
        name: String,
        rawText: String,
        onResult: (Result<List<VpnProfile>>) -> Unit
    ) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val imported = ConfigExporter.parseAnyConfig(name, rawText)
                    app.repository.upsertAll(imported).getOrThrow()
                    imported
                }
            }
            onResult(res)
        }
    }

    fun writePendingExportToUri(
        contentResolver: ContentResolver,
        uri: Uri?,
        onResult: (Result<String>?) -> Unit
    ) {
        val export = consumePendingExport() ?: return
        if (uri == null) {
            export.wipe()
            onResult(null)
            return
        }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                try {
                    val stream = runCatching { contentResolver.openOutputStream(uri, "wt") }.getOrNull()
                        ?: contentResolver.openOutputStream(uri, "w")
                        ?: throw IllegalStateException("Unable to open destination file")
                    stream.use { out ->
                        out.write(export.contentBytes)
                        out.flush()
                    }
                    Result.success(export.suggestedName)
                } catch (e: Exception) {
                    Result.failure(e)
                } finally {
                    export.wipe()
                }
            }
            onResult(res)
        }
    }

    fun importConfigFromUri(
        contentResolver: ContentResolver,
        uri: Uri,
        onResult: (Result<List<VpnProfile>>) -> Unit
    ) {
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    val rawBytes = readUriBounded(contentResolver, uri, MAX_IMPORT_BYTES)
                    val text = try {
                        String(rawBytes, Charsets.UTF_8)
                    } finally {
                        rawBytes.fill(0)
                    }
                    val suggestedName = queryDisplayName(contentResolver, uri)
                        ?.substringBeforeLast('.')
                        ?.ifBlank { "Imported VPN" }
                        ?: "Imported VPN"
                    val imported = ConfigExporter.parseAnyConfig(suggestedName, text)
                    app.repository.upsertAll(imported).getOrThrow()
                    imported
                }
            }
            onResult(res)
        }
    }

    fun importWireGuardConf(name: String, confText: String): Result<VpnProfile> = runCatching {
        val profile = ProfileRepository.parseWireGuardConf(name, confText)
        viewModelScope.launch(Dispatchers.IO) {
            app.repository.upsert(profile)
        }
        profile
    }

    fun connect(profile: VpnProfile) {
        app.vpnManager.connect(profile)
    }

    fun disconnect() {
        app.vpnManager.disconnect()
    }

    fun setFullRouteOverride(enabled: Boolean) {
        app.vpnManager.setFullRouteOverride(enabled)
    }

    override fun onCleared() {
        pendingExport?.wipe()
        pendingExport = null
        _editorTarget.value = EditorTarget.None
        pendingProfileToConnect = null
        super.onCleared()
    }

    private fun readUriBounded(contentResolver: ContentResolver, uri: Uri, maxBytes: Int): ByteArray {
        val input = contentResolver.openInputStream(uri)
            ?: throw IllegalStateException("Unable to open selected file")
        input.use { stream ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(4096)
            var total = 0
            while (true) {
                val n = stream.read(buf)
                if (n <= 0) break
                total += n
                if (total > maxBytes) {
                    buf.fill(0)
                    throw IllegalArgumentException("File exceeds maximum allowed size (${maxBytes / 1024} KB)")
                }
                out.write(buf, 0, n)
            }
            buf.fill(0)
            return out.toByteArray()
        }
    }

    private fun queryDisplayName(contentResolver: ContentResolver, uri: Uri): String? {
        return runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
        }.getOrNull()
    }

    companion object {
        private const val MAX_IMPORT_BYTES = 262_144
    }
}
