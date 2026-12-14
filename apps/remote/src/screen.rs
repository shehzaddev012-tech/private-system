//! Primary-monitor capture, changed-tile detection and JPEG coding.
//!
//! Frame message: width u16, height u16, then for each changed tile
//! x u16, y u16, w u16, h u16, length u32, JPEG bytes. Integers are big-endian.

use std::{mem, ptr};

use anyhow::{anyhow, bail, ensure, Result};
use jpeg_encoder::{ColorType, Encoder, SamplingFactor};
use windows_sys::Win32::{
    Foundation::{BOOL, LPARAM, RECT},
    Graphics::Gdi::{
        BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, EnumDisplayMonitors,
        GetDC, GetMonitorInfoW, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        CAPTUREBLT, DIB_RGB_COLORS, HDC, HMONITOR, MONITORINFO, SRCCOPY,
    },
    UI::WindowsAndMessaging::{
        DrawIconEx, GetCursorInfo, GetIconInfo, GetSystemMetrics, CURSORINFO, CURSOR_SHOWING,
        DI_NORMAL, ICONINFO, MONITORINFOF_PRIMARY, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN,
        SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
    },
};
use zune_jpeg::{
    zune_core::{colorspace::ColorSpace, options::DecoderOptions},
    JpegDecoder,
};

const TILE: usize = 128;
/// From this JPEG quality up, colour is kept at full resolution.
const SHARP_COLOUR_FROM: u8 = 50;
const MAX_SIDE: usize = 16_384;

/// 32-bit BGRA pixels, top row first.
#[derive(Clone, Default)]
pub struct Image {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u8>,
}

/// A connected monitor's bounds, in the same absolute coordinate space as the pointer
/// (which can be negative: a monitor placed left of or above the primary one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Monitor {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub primary: bool,
}

unsafe extern "system" fn collect_monitor(
    handle: HMONITOR,
    _dc: HDC,
    _rect: *mut RECT,
    data: LPARAM,
) -> BOOL {
    let mut info: MONITORINFO = mem::zeroed();
    info.cbSize = mem::size_of::<MONITORINFO>() as u32;
    if GetMonitorInfoW(handle, &mut info) != 0 {
        let r = info.rcMonitor;
        (*(data as *mut Vec<Monitor>)).push(Monitor {
            left: r.left,
            top: r.top,
            width: r.right - r.left,
            height: r.bottom - r.top,
            primary: info.dwFlags & MONITORINFOF_PRIMARY != 0,
        });
    }
    1
}

/// Every connected monitor, left to right then top to bottom. This order is what a
/// viewer's chosen monitor index (1-based; 0 means all of them combined) refers to.
pub fn monitors() -> Vec<Monitor> {
    let mut list: Vec<Monitor> = Vec::new();
    // SAFETY: `collect_monitor` only ever writes through `data`, which points at `list`
    // for the duration of this call and nowhere else.
    unsafe {
        EnumDisplayMonitors(
            ptr::null_mut(),
            ptr::null(),
            Some(collect_monitor),
            ptr::addr_of_mut!(list) as LPARAM,
        );
    }
    list.sort_by_key(|m| (m.top, m.left));
    list
}

/// Capture the desktop, or just `region` of it if given. The pointer is drawn in only if
/// `with_cursor`; sessions send it separately so it can move without waiting for a frame.
pub fn capture(with_cursor: bool, region: Option<Monitor>) -> Result<Image> {
    // SAFETY: every GDI object created here is released before returning, and the
    // DIB section is exactly width * height * 4 bytes.
    unsafe {
        let origin = (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
        );
        // The whole desktop by default, so every monitor is shared as one picture.
        let region = region.unwrap_or(Monitor {
            left: origin.0,
            top: origin.1,
            width: GetSystemMetrics(SM_CXVIRTUALSCREEN),
            height: GetSystemMetrics(SM_CYVIRTUALSCREEN),
            primary: true,
        });
        let (width, height) = (region.width, region.height);
        ensure!(width > 0 && height > 0, "no screen");
        let screen = GetDC(ptr::null_mut());
        ensure!(!screen.is_null(), "no screen device");
        let memory = CreateCompatibleDC(screen);
        let mut info: BITMAPINFO = mem::zeroed();
        info.bmiHeader.biSize = mem::size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = width;
        info.bmiHeader.biHeight = -height;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        let mut bits = ptr::null_mut();
        let bitmap = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0);
        let result = if memory.is_null() || bitmap.is_null() || bits.is_null() {
            Err(anyhow!("could not create capture bitmap"))
        } else {
            let previous = SelectObject(memory, bitmap);
            // Fails while the secure desktop (UAC, lock screen) is showing. Source
            // coordinates are relative to the virtual screen's own origin, which is why
            // the region's absolute position is offset by it (and lands on 0,0 for the
            // default, whole-desktop region).
            let copied = BitBlt(
                memory,
                0,
                0,
                width,
                height,
                screen,
                region.left - origin.0,
                region.top - origin.1,
                SRCCOPY | CAPTUREBLT,
            );
            let image = if copied == 0 {
                Err(anyhow!("screen is not capturable right now"))
            } else {
                if with_cursor {
                    draw_cursor(memory, region.left, region.top);
                }
                let length = width as usize * height as usize * 4;
                Ok(Image {
                    width: width as usize,
                    height: height as usize,
                    pixels: std::slice::from_raw_parts(bits.cast::<u8>(), length).to_vec(),
                })
            };
            SelectObject(memory, previous);
            image
        };
        if !bitmap.is_null() {
            DeleteObject(bitmap);
        }
        if !memory.is_null() {
            DeleteDC(memory);
        }
        ReleaseDC(ptr::null_mut(), screen);
        result
    }
}

/// # Safety
/// `target` must be a valid device context.
unsafe fn draw_cursor(target: HDC, left: i32, top: i32) {
    let mut cursor: CURSORINFO = mem::zeroed();
    cursor.cbSize = mem::size_of::<CURSORINFO>() as u32;
    if GetCursorInfo(&mut cursor) == 0 || cursor.flags != CURSOR_SHOWING {
        return;
    }
    let mut icon: ICONINFO = mem::zeroed();
    if GetIconInfo(cursor.hCursor, &mut icon) == 0 {
        return;
    }
    DrawIconEx(
        target,
        cursor.ptScreenPos.x - left - icon.xHotspot as i32,
        cursor.ptScreenPos.y - top - icon.yHotspot as i32,
        cursor.hCursor,
        0,
        0,
        0,
        ptr::null_mut(),
        DI_NORMAL,
    );
    DeleteObject(icon.hbmMask);
    DeleteObject(icon.hbmColor);
}

/// Encode the tiles of `now` that differ from `before`. `None` if nothing changed.
#[cfg(test)]
pub fn encode_changes(before: Option<&Image>, now: &Image, quality: u8) -> Result<Option<Vec<u8>>> {
    encode_tiles(now, &changed_tiles(before, now), quality)
}

/// Top-left corners of the tiles of `now` that differ from `before` (all of them when
/// `before` is missing or a different size).
pub fn changed_tiles(before: Option<&Image>, now: &Image) -> Vec<(usize, usize)> {
    let before = before.filter(|b| b.width == now.width && b.height == now.height);
    let mut tiles = Vec::new();
    for y in (0..now.height).step_by(TILE) {
        let h = TILE.min(now.height - y);
        for x in (0..now.width).step_by(TILE) {
            let w = TILE.min(now.width - x);
            let row = |r: usize| {
                let start = ((y + r) * now.width + x) * 4;
                start..start + w * 4
            };
            if !before.is_some_and(|b| (0..h).all(|r| b.pixels[row(r)] == now.pixels[row(r)])) {
                tiles.push((x, y));
            }
        }
    }
    tiles
}

/// A frame message carrying the given tiles of `now` at `quality`. `None` if no tiles.
pub fn encode_tiles(now: &Image, tiles: &[(usize, usize)], quality: u8) -> Result<Option<Vec<u8>>> {
    if tiles.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&u16::try_from(now.width)?.to_be_bytes());
    out.extend_from_slice(&u16::try_from(now.height)?.to_be_bytes());
    let mut tile = Vec::with_capacity(TILE * TILE * 4);
    for &(x, y) in tiles {
        let (w, h) = (TILE.min(now.width - x), TILE.min(now.height - y));
        tile.clear();
        for r in 0..h {
            let start = ((y + r) * now.width + x) * 4;
            tile.extend_from_slice(&now.pixels[start..start + w * 4]);
        }
        let mut jpeg = Vec::new();
        let mut encoder = Encoder::new(&mut jpeg, quality);
        // Full colour resolution: halving it (the JPEG default) is what makes coloured
        // text and thin lines look smeared. Only the lowest qualities save bytes there.
        if quality >= SHARP_COLOUR_FROM {
            encoder.set_sampling_factor(SamplingFactor::R_4_4_4);
        }
        encoder.encode(&tile, w as u16, h as u16, ColorType::Bgra)?;
        for value in [x, y, w, h] {
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        out.extend_from_slice(&u32::try_from(jpeg.len())?.to_be_bytes());
        out.extend_from_slice(&jpeg);
    }
    Ok(Some(out))
}

/// Area-average downscale to `width` x `height` (each at most the source size).
pub fn resize(src: &Image, width: usize, height: usize) -> Image {
    let (width, height) = (width.clamp(1, src.width), height.clamp(1, src.height));
    let mut pixels = vec![0u8; width * height * 4];
    for y in 0..height {
        let (y0, y1) = (
            y * src.height / height,
            ((y + 1) * src.height / height).max(y * src.height / height + 1),
        );
        for x in 0..width {
            let (x0, x1) = (
                x * src.width / width,
                ((x + 1) * src.width / width).max(x * src.width / width + 1),
            );
            let mut sum = [0u32; 4];
            for sy in y0..y1 {
                let row = &src.pixels[(sy * src.width + x0) * 4..(sy * src.width + x1) * 4];
                for px in row.as_chunks::<4>().0 {
                    for c in 0..4 {
                        sum[c] += u32::from(px[c]);
                    }
                }
            }
            let count = ((y1 - y0) * (x1 - x0)) as u32;
            let at = (y * width + x) * 4;
            for c in 0..4 {
                pixels[at + c] = (sum[c] / count) as u8;
            }
        }
    }
    Image {
        width,
        height,
        pixels,
    }
}

/// A pointer image: size, hotspot and straight-alpha BGRA pixels.
pub struct CursorImage {
    pub width: usize,
    pub height: usize,
    pub hot_x: usize,
    pub hot_y: usize,
    pub bgra: Vec<u8>,
}

/// Where the pointer is on the captured desktop (0..=65535 each way), whether it is
/// shown, and its handle (identifies the shape).
pub fn cursor_state() -> Option<(u16, u16, bool, usize)> {
    // SAFETY: plain queries with properly sized structures.
    unsafe {
        let mut cursor: CURSORINFO = mem::zeroed();
        cursor.cbSize = mem::size_of::<CURSORINFO>() as u32;
        if GetCursorInfo(&mut cursor) == 0 {
            return None;
        }
        let (left, top) = (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
        );
        let width = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(2);
        let height = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(2);
        let scale = |v: i32, size: i32| {
            ((i64::from(v.clamp(0, size - 1)) * 65535) / i64::from(size - 1)) as u16
        };
        Some((
            scale(cursor.ptScreenPos.x - left, width),
            scale(cursor.ptScreenPos.y - top, height),
            cursor.flags == CURSOR_SHOWING,
            cursor.hCursor as usize,
        ))
    }
}

/// Render a pointer into BGRA with alpha, by drawing it on black and on white.
pub fn cursor_image(handle: usize) -> Option<CursorImage> {
    // SAFETY: every GDI object created here is released before returning.
    unsafe {
        let cursor = handle as windows_sys::Win32::UI::WindowsAndMessaging::HCURSOR;
        let mut icon: ICONINFO = mem::zeroed();
        if GetIconInfo(cursor, &mut icon) == 0 {
            return None;
        }
        let (hot_x, hot_y) = (icon.xHotspot as usize, icon.yHotspot as usize);
        DeleteObject(icon.hbmMask);
        DeleteObject(icon.hbmColor);
        let size = GetSystemMetrics(windows_sys::Win32::UI::WindowsAndMessaging::SM_CXCURSOR)
            .clamp(16, 128);
        let screen = GetDC(ptr::null_mut());
        let render = |fill: u8| -> Option<Vec<u8>> {
            let memory = CreateCompatibleDC(screen);
            let mut info: BITMAPINFO = mem::zeroed();
            info.bmiHeader.biSize = mem::size_of::<BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = size;
            info.bmiHeader.biHeight = -size;
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            let mut bits = ptr::null_mut();
            let bitmap =
                CreateDIBSection(screen, &info, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0);
            if memory.is_null() || bitmap.is_null() || bits.is_null() {
                return None;
            }
            let length = (size * size * 4) as usize;
            ptr::write_bytes(bits.cast::<u8>(), fill, length);
            let previous = SelectObject(memory, bitmap);
            DrawIconEx(
                memory,
                0,
                0,
                cursor,
                size,
                size,
                0,
                ptr::null_mut(),
                DI_NORMAL,
            );
            let out = std::slice::from_raw_parts(bits.cast::<u8>(), length).to_vec();
            SelectObject(memory, previous);
            DeleteObject(bitmap);
            DeleteDC(memory);
            Some(out)
        };
        let on_black = render(0);
        let on_white = render(255);
        ReleaseDC(ptr::null_mut(), screen);
        let (black, white) = (on_black?, on_white?);
        let mut bgra = vec![0u8; black.len()];
        for i in (0..black.len()).step_by(4) {
            // alpha = 1 - (white - black); colour = black / alpha.
            let diff = (0..3)
                .map(|c| i32::from(white[i + c]) - i32::from(black[i + c]))
                .sum::<i32>()
                / 3;
            let alpha = (255 - diff).clamp(0, 255);
            for c in 0..3 {
                bgra[i + c] = if alpha == 0 {
                    0
                } else {
                    (i32::from(black[i + c]) * 255 / alpha).min(255) as u8
                };
            }
            bgra[i + 3] = alpha as u8;
        }
        let size = size as usize;
        Some(CursorImage {
            width: size,
            height: size,
            hot_x: hot_x.min(size - 1),
            hot_y: hot_y.min(size - 1),
            bgra,
        })
    }
}

fn take<'a>(data: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
    if data.len() < count {
        bail!("truncated frame");
    }
    let (head, tail) = data.split_at(count);
    *data = tail;
    Ok(head)
}

fn take_u16(data: &mut &[u8]) -> Result<usize> {
    let b = take(data, 2)?;
    Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
}

/// Draw a frame message onto `image`. Input is untrusted and fully bounds-checked.
pub fn apply(image: &mut Image, mut data: &[u8]) -> Result<()> {
    let width = take_u16(&mut data)?;
    let height = take_u16(&mut data)?;
    ensure!(
        (1..=MAX_SIDE).contains(&width) && (1..=MAX_SIDE).contains(&height),
        "bad screen size"
    );
    ensure!(width * height <= 64 * 1024 * 1024, "screen too large");
    if image.width != width || image.height != height {
        *image = Image {
            width,
            height,
            pixels: vec![0; width * height * 4],
        };
    }
    while !data.is_empty() {
        let x = take_u16(&mut data)?;
        let y = take_u16(&mut data)?;
        let w = take_u16(&mut data)?;
        let h = take_u16(&mut data)?;
        let length = take(&mut data, 4)?;
        let length = u32::from_be_bytes([length[0], length[1], length[2], length[3]]) as usize;
        let jpeg = take(&mut data, length)?;
        ensure!(
            (1..=TILE).contains(&w) && (1..=TILE).contains(&h) && x + w <= width && y + h <= height,
            "tile out of bounds"
        );
        let options = DecoderOptions::default()
            .set_max_width(TILE)
            .set_max_height(TILE)
            .jpeg_set_out_colorspace(ColorSpace::BGRA);
        let pixels = JpegDecoder::new_with_options(jpeg, options)
            .decode()
            .map_err(|e| anyhow!("bad tile: {e:?}"))?;
        ensure!(pixels.len() == w * h * 4, "tile size mismatch");
        for r in 0..h {
            let start = ((y + r) * width + x) * 4;
            image.pixels[start..start + w * 4].copy_from_slice(&pixels[r * w * 4..(r + 1) * w * 4]);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn solid(width: usize, height: usize, bgra: [u8; 4]) -> Image {
        Image {
            width,
            height,
            pixels: bgra.repeat(width * height),
        }
    }

    fn close_to(image: &Image, other: &Image) -> bool {
        image
            .pixels
            .chunks(4)
            .zip(other.pixels.chunks(4))
            .all(|(a, b)| (0..3).all(|i| a[i].abs_diff(b[i]) <= 6))
    }

    /// A synthetic 1080p screen with detail in every tile, like video or scrolling, where
    /// the whole screen changes at once. Measures the encoded size across the quality
    /// ladder at the fixed full resolution. Smaller bytes mean proportionally lower lag.
    #[test]
    fn quality_steps_shrink_a_busy_screen() {
        let (w, h) = (1920usize, 1080usize);
        let mut pixels = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let i = (y * w + x) * 4;
                let v = ((x * 7 + y * 13) ^ (x >> 2) ^ (y >> 1)) as u8;
                pixels[i] = v;
                pixels[i + 1] = v.wrapping_add(80);
                pixels[i + 2] = v.wrapping_mul(3);
                pixels[i + 3] = 255;
            }
        }
        let full = Image {
            width: w,
            height: h,
            pixels,
        };
        let bytes = |q: u8, percent: usize| {
            let img = if percent < 100 {
                resize(&full, w * percent / 100, h * percent / 100)
            } else {
                full.clone()
            };
            let tiles = changed_tiles(None, &img);
            encode_tiles(&img, &tiles, q)
                .unwrap()
                .map_or(0, |v| v.len())
        };
        let top = bytes(85, 100);
        let mid = bytes(50, 100);
        let bottom = bytes(28, 100);
        // One sharpening burst: 48 tiles at quality 95, the old unbudgeted maximum.
        let tiles: Vec<_> = changed_tiles(None, &full).into_iter().take(48).collect();
        let burst = encode_tiles(&full, &tiles, 95)
            .unwrap()
            .map_or(0, |v| v.len());
        eprintln!(
            "busy 1080p screen, sharpen burst (48 tiles q95): {} KB",
            burst / 1024
        );
        eprintln!(
            "busy 1080p screen, top step    (q85, 100%): {} KB",
            top / 1024
        );
        eprintln!(
            "busy 1080p screen, middle step (q50, 100%): {} KB",
            mid / 1024
        );
        eprintln!(
            "busy 1080p screen, bottom step (q28, 100%): {} KB",
            bottom / 1024
        );
        assert!(
            bottom * 2 < top,
            "the bottom step must clearly shrink a busy screen: {bottom} vs {top} bytes"
        );
    }

    #[test]
    fn only_changes_are_sent_and_colours_survive() {
        let first = solid(300, 200, [200, 100, 30, 255]);
        let mut shown = Image::default();
        apply(
            &mut shown,
            &encode_changes(None, &first, 70).unwrap().unwrap(),
        )
        .unwrap();
        assert!(close_to(&shown, &first));
        assert!(encode_changes(Some(&first), &first, 70).unwrap().is_none());

        let mut second = first.clone();
        second.pixels[..4].copy_from_slice(&[0, 0, 0, 255]);
        let full = encode_changes(None, &second, 70).unwrap().unwrap();
        let delta = encode_changes(Some(&first), &second, 70).unwrap().unwrap();
        assert!(delta.len() < full.len() / 2);
    }

    /// The real screen, sent at the moving-picture quality and then sharpened the way a
    /// still screen is: the viewer's copy must end up practically identical.
    #[test]
    fn a_still_screen_ends_up_nearly_exact() {
        let Ok(now) = capture(false, None) else {
            return;
        };
        let tiles = changed_tiles(None, &now);
        let mut shown = Image::default();
        apply(
            &mut shown,
            &encode_tiles(&now, &tiles, 80).unwrap().unwrap(),
        )
        .unwrap();
        let error = |shown: &Image| {
            let sum: u64 = shown
                .pixels
                .iter()
                .zip(&now.pixels)
                .enumerate()
                .filter(|(i, _)| i % 4 != 3)
                .map(|(_, (a, b))| u64::from(a.abs_diff(*b)))
                .sum();
            sum as f64 / (now.pixels.len() as f64 * 0.75)
        };
        let moving = error(&shown);
        apply(
            &mut shown,
            &encode_tiles(&now, &tiles, 95).unwrap().unwrap(),
        )
        .unwrap();
        let still = error(&shown);
        eprintln!("mean error per colour value: moving {moving:.2}, sharpened {still:.2}");
        assert!(still < 1.5, "sharpened screen still differs by {still:.2}");
        assert!(still < moving);
    }

    /// Coloured one-pixel detail (like text on a coloured background) must survive.
    #[test]
    fn colour_detail_stays_sharp() {
        let mut image = solid(128, 128, [255, 255, 255, 255]);
        for (i, px) in image.pixels.chunks_mut(4).enumerate() {
            if (i % 128) % 2 == 0 {
                px.copy_from_slice(&[0, 0, 255, 255]); // red columns on white
            }
        }
        let frame = encode_tiles(&image, &[(0, 0)], 80).unwrap().unwrap();
        let mut shown = Image::default();
        apply(&mut shown, &frame).unwrap();
        let error: u64 = shown
            .pixels
            .iter()
            .zip(&image.pixels)
            .map(|(a, b)| u64::from(a.abs_diff(*b)))
            .sum();
        let mean = error as f64 / image.pixels.len() as f64;
        assert!(mean < 12.0, "colour detail smeared: mean error {mean:.1}");
    }

    #[test]
    fn resize_averages_and_keeps_colour() {
        let big = solid(301, 200, [10, 20, 30, 255]);
        let small = resize(&big, 150, 100);
        assert_eq!((small.width, small.height), (150, 100));
        assert!(small.pixels.chunks(4).all(|p| p == [10, 20, 30, 255]));
    }

    /// Every real machine running this test has at least one monitor, with a sane size,
    /// and exactly one of them marked primary.
    #[test]
    fn monitors_lists_at_least_one_with_exactly_one_primary() {
        let list = monitors();
        if list.is_empty() {
            eprintln!("no monitors reported here");
            return;
        }
        assert!(list.iter().all(|m| m.width > 0 && m.height > 0));
        assert_eq!(list.iter().filter(|m| m.primary).count(), 1);
    }

    /// Capturing just one monitor gives exactly that monitor's size.
    #[test]
    fn capturing_one_monitor_matches_its_own_size() {
        let Some(monitor) = monitors().into_iter().next() else {
            eprintln!("no monitors reported here");
            return;
        };
        let Ok(image) = capture(false, Some(monitor)) else {
            eprintln!("screen not capturable here");
            return;
        };
        assert_eq!(
            (image.width, image.height),
            (monitor.width as usize, monitor.height as usize)
        );
    }

    #[test]
    fn the_pointer_can_be_read() {
        let Some((_, _, _, handle)) = cursor_state() else {
            return;
        };
        if handle == 0 {
            return;
        }
        let image = cursor_image(handle).expect("pointer image");
        assert!(
            image.bgra.chunks(4).any(|p| p[3] > 200),
            "pointer has opaque pixels"
        );
        assert!(
            image.bgra.chunks(4).any(|p| p[3] == 0),
            "pointer has transparent pixels"
        );
    }

    #[test]
    fn malformed_frames_are_rejected() {
        let mut image = Image::default();
        assert!(apply(&mut image, &[]).is_err());
        assert!(apply(&mut image, &[0, 0, 0, 0]).is_err());
        // A tile claiming to lie outside a 10x10 screen.
        let bad = [0, 10, 0, 10, 0, 9, 0, 9, 0, 8, 0, 8, 0, 0, 0, 0];
        assert!(apply(&mut image, &bad).is_err());
    }

    /// Captures this machine's real screen and checks it survives the trip.
    #[test]
    fn real_screen_capture_roundtrips() {
        let Ok(now) = capture(true, None) else {
            // No interactive desktop (locked screen or a service session).
            eprintln!("screen not capturable here");
            return;
        };
        let frame = encode_changes(None, &now, 70).unwrap().unwrap();
        let mut shown = Image::default();
        apply(&mut shown, &frame).unwrap();
        assert_eq!((shown.width, shown.height), (now.width, now.height));
        eprintln!(
            "captured {}x{}, first frame {} KB",
            now.width,
            now.height,
            frame.len() / 1024
        );
    }
}
