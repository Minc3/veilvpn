package com.veilvpn.android.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.veilvpn.android.VeilVpnApp
import com.veilvpn.android.data.ProfileRepository
import com.veilvpn.android.model.TunnelState
import com.veilvpn.android.model.VpnProfile
import com.veilvpn.android.model.VpnType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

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
        _editorTarget.value = EditorTarget.None
        pendingProfileToConnect = null
        super.onCleared()
    }
}
