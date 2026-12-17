package chat.tox.rtox

import android.app.Application

/** The rTox application. Its notifications outlive the activity. */
class RtoxApp : Application() {
    lateinit var messages: Messages
        private set
    lateinit var calls: Calls
        private set
    lateinit var camera: Camera
        private set

    override fun onCreate() {
        super.onCreate()
        messages = Messages(this)
        calls = Calls(this)
        camera = Camera(this)
    }
}
