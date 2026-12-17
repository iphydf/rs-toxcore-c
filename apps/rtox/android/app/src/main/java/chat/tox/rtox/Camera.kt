package chat.tox.rtox

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.ImageFormat
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.media.Image
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.util.Log
import android.util.Size
import kotlin.math.abs

/** Films with the front camera for video calls and passes the frames to rTox. */
class Camera(private val context: Context) {
    /** The thread of the camera. Opening, frames and closing happen on it, in order. */
    private val handler = Handler(HandlerThread("camera").apply { start() }.looper)
    private var session: Session? = null

    /** True while a call wants the camera. */
    @Volatile
    var wanted = false
        private set

    /** Take an I420 frame. `rotation` turns it upright, in degrees clockwise. */
    private external fun filmed(data: ByteArray, width: Int, height: Int, rotation: Int)

    /** Tell rTox that the camera doesn't film. */
    private external fun failed()

    /** Start filming. A call without the permission films once the user gives it. */
    @Synchronized
    fun start() {
        wanted = true
        if (session != null ||
            context.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        session = Session().also { it.open() }
    }

    /** Stop filming. */
    @Synchronized
    fun stop() {
        wanted = false
        session?.close()
        session = null
    }

    @Synchronized
    private fun ended(ended: Session) {
        if (session === ended) {
            session = null
        }
    }

    /** One time of filming, from opening the camera to closing it. */
    private inner class Session {
        private var reader: ImageReader? = null
        private var device: CameraDevice? = null
        private var last = 0L
        private var closed = false

        @SuppressLint("MissingPermission")
        fun open() = handler.post {
            try {
                val manager = context.getSystemService(CameraManager::class.java)
                val id = manager.cameraIdList.firstOrNull {
                    manager.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) ==
                        CameraCharacteristics.LENS_FACING_FRONT
                } ?: manager.cameraIdList.firstOrNull() ?: throw IllegalStateException("no camera")
                val characteristics = manager.getCameraCharacteristics(id)
                val rotation = characteristics.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 0
                val size = characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)
                    ?.getOutputSizes(ImageFormat.YUV_420_888)
                    ?.minByOrNull { abs(it.width * it.height - SIZE.width * SIZE.height) }
                    ?: SIZE
                val imageReader = ImageReader.newInstance(size.width, size.height, ImageFormat.YUV_420_888, 2)
                imageReader.setOnImageAvailableListener({ it.acquireLatestImage()?.use { image -> pass(image, rotation) } }, handler)
                reader = imageReader
                manager.openCamera(id, object : CameraDevice.StateCallback() {
                    override fun onOpened(camera: CameraDevice) = opened(camera)

                    override fun onDisconnected(camera: CameraDevice) {
                        camera.close()
                        fail("Camera taken by another app")
                    }

                    override fun onError(camera: CameraDevice, error: Int) {
                        camera.close()
                        fail("Camera error $error")
                    }
                }, handler)
            } catch (e: Exception) {
                fail("No camera: $e")
            }
        }

        /** End the session after the work that waits on the camera thread. */
        fun close() = handler.post { finish() }

        private fun opened(camera: CameraDevice) {
            val imageReader = reader
            // The session may have ended while the camera opened.
            if (closed || imageReader == null) {
                camera.close()
                return
            }
            device = camera
            val request = camera.createCaptureRequest(CameraDevice.TEMPLATE_RECORD).apply {
                addTarget(imageReader.surface)
            }.build()
            @Suppress("DEPRECATION")
            camera.createCaptureSession(listOf(imageReader.surface), object : CameraCaptureSession.StateCallback() {
                override fun onConfigured(session: CameraCaptureSession) {
                    if (!closed) {
                        session.setRepeatingRequest(request, null, handler)
                    }
                }

                override fun onConfigureFailed(session: CameraCaptureSession) = fail("No camera session")
            }, handler)
        }

        private fun fail(problem: String) {
            Log.w(TAG, problem)
            if (!closed) {
                failed()
            }
            finish()
        }

        /** Close the camera and then the reader. */
        private fun finish() {
            if (closed) {
                return
            }
            closed = true
            ended(this)
            device?.close()
            device = null
            reader?.close()
            reader = null
        }

        private fun pass(image: Image, rotation: Int) {
            // Pass at most 15 frames a second.
            val now = SystemClock.elapsedRealtime()
            if (closed || now - last < FRAME_MS) {
                return
            }
            last = now
            filmed(i420(image), image.width, image.height, rotation)
        }
    }

    /** Copy the planes of `image` into one I420 array. */
    private fun i420(image: Image): ByteArray {
        val (width, height) = image.width to image.height
        val (halfWidth, halfHeight) = (width + 1) / 2 to (height + 1) / 2
        val out = ByteArray(width * height + 2 * halfWidth * halfHeight)
        var at = 0
        for ((index, plane) in image.planes.withIndex()) {
            val (planeWidth, planeHeight) = if (index == 0) width to height else halfWidth to halfHeight
            val buffer = plane.buffer
            for (row in 0 until planeHeight) {
                val start = row * plane.rowStride
                if (plane.pixelStride == 1) {
                    buffer.position(start)
                    buffer.get(out, at, planeWidth)
                    at += planeWidth
                } else {
                    for (column in 0 until planeWidth) {
                        out[at++] = buffer.get(start + column * plane.pixelStride)
                    }
                }
            }
        }
        return out
    }

    private companion object {
        const val TAG = "rtox"
        val SIZE = Size(640, 480)
        const val FRAME_MS = 66L
    }
}
