package chat.tox.rtox

import android.Manifest
import android.app.NativeActivity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.PixelFormat
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.OpenableColumns
import android.provider.Settings
import android.view.View
import android.view.WindowInsets
import com.blinc.BlincNativeBridge
import android.util.Log
import android.widget.Toast
import androidx.core.view.WindowCompat
import java.io.File
import java.io.IOException
import java.nio.file.Files

class MainActivity : NativeActivity() {
    companion object {
        private const val PICK_FILE = 1
        private const val PICK_AVATAR = 2
        private const val MICROPHONE = 3
        private const val CAMERA = 4
        private const val TAG = "rtox"
        private const val CHAT = "chat"

        init {
            System.loadLibrary("rtox")
        }

        /** Return the intent that opens rTox on `chat`. Without a chat, rTox opens as it was. */
        fun opening(context: Context, chat: String?): PendingIntent = PendingIntent.getActivity(context,
            chat.hashCode(), Intent(context, MainActivity::class.java).putExtra(CHAT, chat),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    /** Configure rTox before it starts: directories, device name and system name. */
    private external fun configure(files: String, downloads: String, device: String, os: String)

    /** Save the profile. Android may kill rTox without warning. */
    private external fun save()

    /** Use the picked file at `path`. It goes to the chat on screen or becomes the avatar. */
    private external fun picked(path: String, avatar: Boolean)

    /** Show `chat`, a chat key from a notification. */
    private external fun show(chat: String)

    /** Build the screen again from the latest state and insets. */
    private external fun wake()

    /** Tell rTox whether the screen is on show. */
    private external fun visible(visible: Boolean)

    private val messages get() = (application as RtoxApp).messages
    private val calls get() = (application as RtoxApp).calls
    private val camera get() = (application as RtoxApp).camera

    override fun onCreate(savedInstanceState: Bundle?) {
        // super.onCreate starts the native thread. That thread uses the bridge
        // and the directories.
        BlincNativeBridge.registerDefaults(this)
        BlincNativeBridge.register("rtox", "pick_file") { args ->
            val avatar = args.optString(0) == "avatar"
            runOnUiThread { pickFile(avatar) }
        }
        BlincNativeBridge.register("rtox", "message") { args ->
            messages.add(args.getString(0), args.getString(1), args.getString(2))
        }
        BlincNativeBridge.register("rtox", "ringing") { args -> calls.ringing(args.getString(0), args.getString(1)) }
        BlincNativeBridge.register("rtox", "in_call") { args -> calls.inCall(args.getBoolean(0)) }
        BlincNativeBridge.register("rtox", "speaker") { args -> calls.speaker(args.getBoolean(0)) }
        BlincNativeBridge.register("rtox", "calling") { args -> calls.calling = args.getBoolean(0) }
        BlincNativeBridge.register("rtox", "camera") { args ->
            if (!args.getBoolean(0)) {
                camera.stop()
            } else {
                camera.start()
                if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
                    runOnUiThread { requestPermissions(arrayOf(Manifest.permission.CAMERA), CAMERA) }
                }
            }
        }
        // rTox asks again until we may use the microphone.
        BlincNativeBridge.register("rtox", "microphone") { args ->
            val allowed = checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
            if (!allowed && args.getBoolean(0)) {
                runOnUiThread { requestPermissions(arrayOf(Manifest.permission.RECORD_AUDIO), MICROPHONE) }
            }
            allowed
        }
        val downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        val device = Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME) ?: Build.MODEL
        configure(filesDir.path, downloads.path, device, "Android ${Build.VERSION.RELEASE}")
        super.onCreate(savedInstanceState)
        // A translucent native window shows nothing on some Vulkan drivers.
        window.setFormat(PixelFormat.OPAQUE)
        showBars(resources.configuration)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 0)
        }
        startForegroundService(Intent(this, RtoxService::class.java))
        intent?.getStringExtra(CHAT)?.let(::show)
        // Blinc reads the keyboard height on the decor view, before us, but
        // doesn't build the screen again. Without this, the composer stays
        // behind the keyboard.
        var last: WindowInsets? = null
        findViewById<View>(android.R.id.content).setOnApplyWindowInsetsListener { view, insets ->
            if (insets != last) {
                last = insets
                wake()
            }
            view.onApplyWindowInsets(insets)
        }
    }

    // The activity stays when the system turns dark colours on or off.
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        showBars(newConfig)
    }

    /** Draw dark icons in the system bars if the screen is light. */
    private fun showBars(configuration: Configuration) {
        val light = configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK != Configuration.UI_MODE_NIGHT_YES
        val bars = WindowCompat.getInsetsController(window, window.decorView)
        bars.isAppearanceLightStatusBars = light
        bars.isAppearanceLightNavigationBars = light
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        intent.getStringExtra(CHAT)?.let(::show)
    }

    override fun onStart() {
        super.onStart()
        messages.seen = true
        // Messages may have come in the background.
        visible(true)
    }

    private fun pickFile(avatar: Boolean) {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType(if (avatar) "image/*" else "*/*")
        startActivityForResult(intent, if (avatar) PICK_AVATAR else PICK_FILE)
    }

    @Deprecated("NativeActivity has no activity result API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val uri = data?.data
        val avatar = requestCode == PICK_AVATAR
        if ((requestCode != PICK_FILE && !avatar) || resultCode != RESULT_OK || uri == null) {
            return
        }
        val name = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { if (it.moveToFirst()) it.getString(0) else null }
            ?: "file"
        // Copy the document into the cache. Tox reads files by path. Each file
        // has a directory of its own, so files with the same name don't meet.
        Thread {
            try {
                val sent = File(cacheDir, "sent").apply { mkdirs() }
                val file = File(Files.createTempDirectory(sent.toPath(), "").toFile(), File(name).name)
                val input = contentResolver.openInputStream(uri) ?: throw IOException("no content")
                input.use { file.outputStream().use { output -> it.copyTo(output) } }
                picked(file.path, avatar)
            } catch (e: Exception) {
                Log.w(TAG, "Can't read $uri: $e")
                runOnUiThread { Toast.makeText(this, R.string.unreadable, Toast.LENGTH_SHORT).show() }
            }
        }.start()
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, results)
        // The service needs the permission to hold the microphone.
        if (requestCode == MICROPHONE && calls.calling) {
            RtoxService.running?.calling(true)
        }
        if (requestCode == CAMERA && camera.wanted) {
            camera.start()
        }
    }

    override fun onStop() {
        messages.seen = false
        visible(false)
        save()
        super.onStop()
    }
}
