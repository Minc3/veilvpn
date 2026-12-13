package com.veilvpn.android

import android.app.Application
import com.veilvpn.android.data.ProfileRepository
import com.veilvpn.android.vpn.VpnManager

class VeilVpnApp : Application() {
    lateinit var repository: ProfileRepository
        private set

    lateinit var vpnManager: VpnManager
        private set

    override fun onCreate() {
        super.onCreate()
        repository = ProfileRepository(this)
        vpnManager = VpnManager(this) { id -> repository.getById(id) }
    }
}
