package chat.tox.rtox

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.media.AudioAttributes
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.media.RingtoneManager
import android.os.Build

/** Plays calls on the earpiece or the speaker. Rings for friends that call. */
class Calls(private val context: Context) {
    private val audio = context.getSystemService(AudioManager::class.java)
    private val notifications = context.getSystemService(NotificationManager::class.java)

    init {
        val ringtone = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
            .build()
        notifications.createNotificationChannel(
            NotificationChannel(CHANNEL, context.getString(R.string.calls_channel),
                NotificationManager.IMPORTANCE_HIGH).apply {
                setSound(RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE), ringtone)
            })
    }

    /** True while rTox has a call. */
    @Volatile
    var calling = false
        set(value) {
            field = value
            RtoxService.running?.calling(value)
        }

    /** Switch Android to call mode or back. Call mode cancels echo and plays on the earpiece. */
    fun inCall(on: Boolean) {
        audio.mode = if (on) AudioManager.MODE_IN_COMMUNICATION else AudioManager.MODE_NORMAL
        if (!on) speaker(false)
    }

    /** Play the call on the speaker, or on the earpiece. */
    fun speaker(on: Boolean) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val speaker = audio.availableCommunicationDevices
                .firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER }
            if (on && speaker != null) audio.setCommunicationDevice(speaker) else audio.clearCommunicationDevice()
        } else {
            @Suppress("DEPRECATION")
            audio.isSpeakerphoneOn = on
        }
    }

    /** Ring for `name`, who calls in `chat`. An empty chat stops the ringing. */
    fun ringing(chat: String, name: String) {
        if (chat.isEmpty()) {
            notifications.cancel(NOTIFICATION)
            return
        }

        val notification = Notification.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(name)
            .setContentText(context.getString(R.string.calling))
            .setContentIntent(MainActivity.opening(context, chat))
            .setCategory(Notification.CATEGORY_CALL)
            .setOngoing(true)
            .build()
        notifications.notify(NOTIFICATION, notification)
    }

    private companion object {
        const val CHANNEL = "calls"
        const val NOTIFICATION = 3
    }
}
