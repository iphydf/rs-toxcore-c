package chat.tox.rtox

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.Log

/**
 * Keeps the process running while the app is in the background. rTox runs in this process. During a call, the
 * service also keeps the microphone, which Android otherwise silences in the background.
 */
class RtoxService : Service() {
    override fun onCreate() {
        super.onCreate()
        running = this
    }

    override fun onDestroy() {
        running = null
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.running_channel), NotificationManager.IMPORTANCE_MIN))
        // A new activity starts the service again, maybe during a call.
        foreground((application as RtoxApp).calls.calling)

        // rTox only starts with the activity. A restarted service would have nothing to keep running.
        return START_NOT_STICKY
    }

    /** Hold the microphone during a call. Release it after. */
    fun calling(on: Boolean) = Handler(Looper.getMainLooper()).post {
        try {
            foreground(on)
        } catch (e: SecurityException) {
            // Android 14 needs the microphone permission first. We try again once the user gives it.
            Log.w(TAG, "No microphone in the background: $e")
        }
    }

    private fun foreground(calling: Boolean) {
        val notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.running))
            .setContentIntent(MainActivity.opening(this, null))
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val microphone = if (calling) ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE else 0
            startForeground(NOTIFICATION, notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING or microphone)
        } else {
            startForeground(NOTIFICATION, notification)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val CHANNEL = "running"
        private const val NOTIFICATION = 1
        private const val TAG = "rtox"

        /** The running service. */
        @Volatile
        var running: RtoxService? = null
            private set
    }
}
