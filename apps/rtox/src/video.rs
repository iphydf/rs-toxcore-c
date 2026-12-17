//! The camera and the screen for video calls. The screens draw the newest
//! pictures, which the Tox thread and the camera put in `Pictures`.

use crate::app::{redraw, wake};
use crate::ui::Actions;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use tox_client::call_bridge::{Frame, Video};
use toxcore::types::{AvHeight, AvWidth};

/// True if this device films for video calls.
pub const CAMERA: bool = cfg!(any(target_os = "android", target_os = "linux"));

/// The camera frames that wait for Tox. More are dropped.
const MAX_FRAMES: usize = 2;

/// A picture to draw: RGBA pixels, row by row.
#[derive(Clone)]
pub struct Rgba {
    pub width: u32,
    pub height: u32,
    pub pixels: Arc<Vec<u8>>,
}

/// The pictures that a video call shows now.
#[derive(Clone, Default)]
pub struct Pictures(Arc<Mutex<Shown>>);

#[derive(Default)]
struct Shown {
    friend: Option<Rgba>,
    own: Option<Rgba>,
}

impl Pictures {
    fn shown(&self) -> std::sync::MutexGuard<'_, Shown> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the newest picture from the friend.
    pub fn friend(&self) -> Option<Rgba> {
        self.shown().friend.clone()
    }

    /// Returns the newest picture that we filmed.
    pub fn own(&self) -> Option<Rgba> {
        self.shown().own.clone()
    }

    /// Puts a picture from the friend on the screen. The screens build again
    /// when the friend's video starts or stops.
    pub fn set_friend(&self, picture: Option<Rgba>) {
        let started = {
            let mut shown = self.shown();
            let started = shown.friend.is_some() != picture.is_some();
            shown.friend = picture;
            started
        };
        if started { wake() } else { redraw() }
    }

    /// Shows a picture that we filmed.
    pub fn set_own(&self, picture: Option<Rgba>) {
        self.shown().own = picture;
        redraw();
    }
}

/// Returns the RGBA picture of `frame`. With `mirrored`, left and right swap,
/// like in a mirror.
pub fn rgba(frame: &Frame, mirrored: bool) -> Rgba {
    let width = usize::from(frame.width.0);
    let height = usize::from(frame.height.0);
    let half = width.div_ceil(2);
    let mut pixels = Vec::with_capacity(width * height * 4);
    for row in 0..height {
        for column in 0..width {
            let x = if mirrored { width - 1 - column } else { column };
            let y = i32::from(frame.y.get(row * width + x).copied().unwrap_or(0)) - 16;
            let chroma = (row / 2) * half + x / 2;
            let u = i32::from(frame.u.get(chroma).copied().unwrap_or(128)) - 128;
            let v = i32::from(frame.v.get(chroma).copied().unwrap_or(128)) - 128;
            // BT.601 with the video range of Y.
            let channel =
                |value: i32| u8::try_from(((value + 128) >> 8).clamp(0, 255)).unwrap_or(0);
            pixels.extend([
                channel(298 * y + 409 * v),
                channel(298 * y - 100 * u - 208 * v),
                channel(298 * y + 516 * u),
                u8::MAX,
            ]);
        }
    }
    Rgba {
        width: u32::from(frame.width.0),
        height: u32::from(frame.height.0),
        pixels: Arc::new(pixels),
    }
}

/// Turns a full-range frame into one with the video range of BT.601: Y from
/// 16 to 235, U and V from 16 to 240. VP8 and `rgba` take that range.
pub fn video_range(mut frame: Frame) -> Frame {
    let scale = |sample: &mut u8, low: u16, span: u16| {
        let scaled = low + u16::from(*sample) * span / u16::from(u8::MAX);
        *sample = u8::try_from(scaled).unwrap_or(u8::MAX);
    };
    for sample in &mut frame.y {
        scale(sample, 16, 219);
    }
    for sample in frame.u.iter_mut().chain(&mut frame.v) {
        scale(sample, 16, 224);
    }
    frame
}

/// Turns YUYV, two pixels in four bytes, into an I420 frame. Each row takes
/// `stride` bytes. Returns `None` if `data` is too short.
pub fn from_yuyv(data: &[u8], width: u16, height: u16, stride: usize) -> Option<Frame> {
    let (width, height) = (usize::from(width), usize::from(height));
    let pairs = width / 2;
    if stride < pairs * 4 {
        return None;
    }
    let data = data.get(..stride * height)?;
    let mut y = Vec::with_capacity(width * height);
    let (mut u, mut v) = (Vec::new(), Vec::new());
    for (row, line) in data.chunks_exact(stride).enumerate() {
        for &[y0, u0, y1, v0] in line[..pairs * 4].as_chunks::<4>().0 {
            y.extend([y0, y1]);
            // Keep the colour of every other row.
            if row % 2 == 0 {
                u.push(u0);
                v.push(v0);
            }
        }
    }
    Some(Frame {
        width: AvWidth(u16::try_from(pairs * 2).ok()?),
        height: AvHeight(u16::try_from(height).ok()?),
        y,
        u,
        v,
    })
}

/// Turns an RGB picture into an I420 frame in the video range of BT.601.
pub fn from_rgb(picture: &image::RgbImage) -> Option<Frame> {
    let (width, height) = picture.dimensions();
    let to =
        |value: i32, offset: i32| u8::try_from(((value + 128) >> 8) + offset).unwrap_or(u8::MAX);
    let rgb = |x: u32, y: u32| {
        let [r, g, b] = picture.get_pixel(x.min(width - 1), y.min(height - 1)).0;
        (i32::from(r), i32::from(g), i32::from(b))
    };
    let mut luma = Vec::new();
    for y in 0..height {
        for x in 0..width {
            let (r, g, b) = rgb(x, y);
            luma.push(to(66 * r + 129 * g + 25 * b, 16));
        }
    }
    let (mut u, mut v) = (Vec::new(), Vec::new());
    for y in (0..height).step_by(2) {
        for x in (0..width).step_by(2) {
            // The colour of each square of four pixels.
            let block = [rgb(x, y), rgb(x + 1, y), rgb(x, y + 1), rgb(x + 1, y + 1)];
            let (r, g, b) = block.iter().fold((0, 0, 0), |(r, g, b), (pr, pg, pb)| {
                (r + pr, g + pg, b + pb)
            });
            let (r, g, b) = (r / 4, g / 4, b / 4);
            u.push(to(-38 * r - 74 * g + 112 * b, 128));
            v.push(to(112 * r - 94 * g - 18 * b, 128));
        }
    }
    Some(Frame {
        width: AvWidth(u16::try_from(width).ok()?),
        height: AvHeight(u16::try_from(height).ok()?),
        y: luma,
        u,
        v,
    })
}

/// Rotates a plane of `width` by `height` samples clockwise by `quarters`
/// quarter turns.
fn rotate_plane(plane: &[u8], width: usize, height: usize, quarters: u32) -> Vec<u8> {
    let mut out = vec![0; width * height];
    for row in 0..height {
        for column in 0..width {
            let to = match quarters % 4 {
                1 => column * height + (height - 1 - row),
                2 => (height - 1 - row) * width + (width - 1 - column),
                3 => (width - 1 - column) * height + row,
                _ => row * width + column,
            };
            if let (Some(sample), Some(slot)) = (plane.get(row * width + column), out.get_mut(to)) {
                *slot = *sample;
            }
        }
    }
    out
}

/// Rotates `frame` clockwise by `quarters` quarter turns.
pub fn rotate(frame: Frame, quarters: u32) -> Frame {
    if quarters.is_multiple_of(4) {
        return frame;
    }
    let (width, height) = (usize::from(frame.width.0), usize::from(frame.height.0));
    let (half_width, half_height) = (width.div_ceil(2), height.div_ceil(2));
    let turned = !quarters.is_multiple_of(2);
    Frame {
        width: if turned {
            AvWidth(frame.height.0)
        } else {
            frame.width
        },
        height: if turned {
            AvHeight(frame.width.0)
        } else {
            frame.height
        },
        y: rotate_plane(&frame.y, width, height, quarters),
        u: rotate_plane(&frame.u, half_width, half_height, quarters),
        v: rotate_plane(&frame.v, half_width, half_height, quarters),
    }
}

/// The camera and the screen of this device.
pub struct DeviceVideo {
    actions: Actions,
    pictures: Pictures,
    filmed: Option<mpsc::Receiver<Frame>>,
}

impl DeviceVideo {
    pub fn new(actions: Actions, pictures: Pictures) -> Self {
        Self {
            actions,
            pictures,
            filmed: None,
        }
    }
}

impl Video for DeviceVideo {
    fn film(&mut self, on: bool) {
        if on {
            let (tx, rx) = mpsc::sync_channel(MAX_FRAMES);
            camera::start(tx, self.actions.clone());
            self.filmed = Some(rx);
        } else {
            camera::stop();
            self.filmed = None;
            self.pictures.set_own(None);
        }
    }

    fn filmed(&mut self) -> Option<Frame> {
        let frame = self.filmed.as_ref()?.try_recv().ok()?;
        // We see ourselves like in a mirror.
        self.pictures.set_own(Some(rgba(&frame, true)));
        Some(frame)
    }

    fn show(&mut self, frame: Option<Frame>) {
        self.pictures
            .set_friend(frame.map(|frame| rgba(&frame, false)));
    }
}

#[cfg(target_os = "android")]
use crate::android::camera;

/// The first video4linux camera.
#[cfg(target_os = "linux")]
mod camera {
    use super::{from_rgb, from_yuyv};
    use crate::ui::{Actions, no_device};
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, PoisonError, mpsc};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};
    use tox_client::call_bridge::Frame;
    use v4l::buffer::Type;
    use v4l::io::mmap::Stream;
    use v4l::io::traits::CaptureStream;
    use v4l::video::Capture;
    use v4l::{Device, FourCC};

    /// The time between the frames that we pass: 15 a second.
    const FRAME: Duration = Duration::from_millis(66);

    /// The thread that films, and true while it should go on.
    static FILMING: Mutex<Option<(Arc<AtomicBool>, JoinHandle<()>)>> = Mutex::new(None);

    pub fn start(frames: mpsc::SyncSender<Frame>, actions: Actions) {
        let mut filming = FILMING.lock().unwrap_or_else(PoisonError::into_inner);
        let before = filming.take();
        if let Some((on, _)) = &before {
            on.store(false, Ordering::Relaxed);
        }
        let on = Arc::new(AtomicBool::new(true));
        let thread = std::thread::spawn({
            let on = on.clone();
            move || {
                // Wait for the thread before to let the camera go. That
                // thread ends after its next frame.
                if let Some((_, thread)) = before
                    && thread.join().is_err()
                {
                    eprintln!("The camera thread panicked");
                }
                if let Err(e) = film(&frames, &on) {
                    eprintln!("Camera: {e}");
                    no_device(&actions, "camera");
                }
            }
        });
        *filming = Some((on, thread));
    }

    pub fn stop() {
        if let Some((on, _)) = FILMING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            on.store(false, Ordering::Relaxed);
        }
    }

    fn film(frames: &mpsc::SyncSender<Frame>, on: &AtomicBool) -> io::Result<()> {
        let device = Device::new(0)?;
        let mut format = device.format()?;
        (format.width, format.height, format.fourcc) = (640, 480, FourCC::new(b"YUYV"));
        // The camera may choose another size or MJPEG.
        let format = device.set_format(&format)?;
        let size = |n: u32| u16::try_from(n).map_err(io::Error::other);
        let (width, height) = (size(format.width)?, size(format.height)?);
        let stride = usize::try_from(format.stride).map_err(io::Error::other)?;
        let mut stream = Stream::with_buffers(&device, Type::VideoCapture, 4)?;
        let mut passed: Option<Instant> = None;
        while on.load(Ordering::Relaxed) {
            let (data, _) = stream.next()?;
            if passed.is_some_and(|at| at.elapsed() < FRAME) {
                continue;
            }
            passed = Some(Instant::now());
            let frame = match &format.fourcc.repr {
                b"YUYV" => from_yuyv(data, width, height, stride),
                b"MJPG" => image::load_from_memory_with_format(data, image::ImageFormat::Jpeg)
                    .ok()
                    .and_then(|picture| from_rgb(&picture.to_rgb8())),
                _ => return Err(io::Error::other(format!("it films {}", format.fourcc))),
            };
            if let Some(frame) = frame {
                // Tox is behind. Drop the frame.
                drop(frames.try_send(frame));
            }
        }
        Ok(())
    }
}

/// No camera on other systems.
#[cfg(not(any(target_os = "android", target_os = "linux")))]
mod camera {
    use crate::ui::Actions;
    use std::sync::mpsc;
    use tox_client::call_bridge::Frame;

    pub fn start(_frames: mpsc::SyncSender<Frame>, _actions: Actions) {}

    pub fn stop() {}
}
