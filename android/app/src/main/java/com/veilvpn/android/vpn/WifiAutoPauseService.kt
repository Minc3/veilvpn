package com.veilvpn.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.veilvpn.android.MainActivity
import com.veilvpn.android.R
import com.veilvpn.android.VeilVpnApp

/**
 * Lightweight foreground service active ONLY while a profile with Trusted Wi-Fi SSIDs
 * is running or auto-paused on trusted Wi-Fi. Keeps the process eligible to restart
 * the VPN foreground service in the background on Android 12+ when leaving trusted Wi-Fi.
 */
class WifiAutoPauseService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val app = application as VeilVpnApp
        when (intent?.action) {
            ACTION_START_OR_UPDATE -> {
                val text = intent.getStringExtra(EXTRA_NOTIFICATION_TEXT)
                    ?: "Monitoring trusted Wi-Fi auto-pause"
                val isPaused = intent.getBooleanExtra(EXTRA_IS_PAUSED, false)
                // Satisfy Android 12+ startForegroundService contract immediately
                startForegroundWithNotification(text, isPaused)
                if (!app.vpnManager.shouldKeepWifiMonitorRunning()) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                app.vpnManager.ensureWifiMonitorStarted()
            }
            ACTION_CANCEL_AUTO_RESUME -> {
                // User explicitly turned off VPN from notification -> do NOT auto-resume later
                app.vpnManager.disconnect()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
            }
            ACTION_STOP -> {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
            }
            else -> {
                stopSelf(startId)
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    private fun startForegroundWithNotification(text: String, isPaused: Boolean) {
        ensureNotificationChannel()
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, buildNotification(text, isPaused), fgsType)
    }

    private fun buildNotification(text: String, isPaused: Boolean): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val cancelIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, WifiAutoPauseService::class.java).apply { action = ACTION_CANCEL_AUTO_RESUME },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(if (isPaused) "VeilVPN — Paused on Trusted Wi-Fi" else "VeilVPN — Trusted Wi-Fi Monitor")
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openIntent)
            .addAction(0, if (isPaused) "Turn Off VPN" else "Stop Monitor", cancelIntent)
            .setPriority(NotificationCompat.PRIORITY_LOW)
        return builder.build()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_ID,
                        "VeilVPN Trusted Wi-Fi Auto-Pause",
                        NotificationManager.IMPORTANCE_LOW
                    ).apply {
                        setShowBadge(false)
                    }
                )
            }
        }
    }

    companion object {
        const val ACTION_START_OR_UPDATE = "com.veilvpn.android.action.WIFI_MONITOR_START"
        const val ACTION_STOP = "com.veilvpn.android.action.WIFI_MONITOR_STOP"
        const val ACTION_CANCEL_AUTO_RESUME = "com.veilvpn.android.action.WIFI_MONITOR_CANCEL"
        const val EXTRA_NOTIFICATION_TEXT = "notification_text"
        const val EXTRA_IS_PAUSED = "is_paused"
        private const val CHANNEL_ID = "veilvpn_wifi_monitor_channel"
        private const val NOTIFICATION_ID = 44302
    }
}
