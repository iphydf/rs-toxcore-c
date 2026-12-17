use rtox::video::{from_rgb, from_yuyv, rgba, rotate, video_range};
use tox_client::call_bridge::Frame;
use toxcore::types::{AvHeight, AvWidth};

/// Returns a frame of `width` by `height` in one colour.
fn plain(width: u16, height: u16, (y, u, v): (u8, u8, u8)) -> Frame {
    let luma = usize::from(width) * usize::from(height);
    let chroma = usize::from(width).div_ceil(2) * usize::from(height).div_ceil(2);
    Frame {
        width: AvWidth(width),
        height: AvHeight(height),
        y: vec![y; luma],
        u: vec![u; chroma],
        v: vec![v; chroma],
    }
}

#[test]
fn red_in_the_video_range_is_red() {
    let picture = rgba(&plain(2, 2, (81, 90, 240)), false);
    let pixel = &picture.pixels[..4];
    assert!(pixel[0] > 250 && pixel[1] < 5 && pixel[2] < 5, "{pixel:?}");
}

#[test]
fn the_full_range_fits_into_the_video_range() {
    let white = video_range(plain(2, 2, (255, 128, 128)));
    assert_eq!((white.y[0], white.u[0], white.v[0]), (235, 128, 128));
    let black = video_range(plain(2, 2, (0, 0, 255)));
    assert_eq!((black.y[0], black.u[0], black.v[0]), (16, 16, 240));
}

#[test]
fn a_quarter_turn_goes_clockwise() {
    let mut frame = plain(2, 2, (0, 128, 128));
    // 1 2
    // 3 4
    frame.y = vec![1, 2, 3, 4];
    let turned = rotate(frame, 1);
    // 3 1
    // 4 2
    assert_eq!(turned.y, vec![3, 1, 4, 2]);
    let wide = rotate(plain(4, 2, (0, 128, 128)), 1);
    assert_eq!((wide.width.0, wide.height.0), (2, 4));
}

#[test]
fn yuyv_keeps_every_pixel_and_every_other_row_of_colour() {
    // Two rows of two pixels: Y U Y V each.
    let data = [10, 100, 20, 200, 30, 101, 40, 201];
    let frame = from_yuyv(&data, 2, 2, 4).unwrap();
    assert_eq!(frame.y, vec![10, 20, 30, 40]);
    assert_eq!((frame.u, frame.v), (vec![100], vec![200]));
    assert!(from_yuyv(&data[..4], 2, 2, 4).is_none());
    // Rows may end in padding.
    let padded = [10, 100, 20, 200, 0, 0, 30, 101, 40, 201, 0, 0];
    assert_eq!(from_yuyv(&padded, 2, 2, 6).unwrap().y, vec![10, 20, 30, 40]);
}

#[test]
fn red_from_a_jpeg_camera_is_red_in_the_video_range() {
    let red = image::RgbImage::from_pixel(2, 2, image::Rgb([255, 0, 0]));
    let frame = from_rgb(&red).unwrap();
    assert_eq!((frame.y[0], frame.u[0], frame.v[0]), (82, 90, 240));
}
