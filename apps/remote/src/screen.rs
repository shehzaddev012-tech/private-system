//! Primary-monitor capture, changed-tile detection and JPEG coding.
//!
//! Frame message: width u16, height u16, then for each changed tile
//! x u16, y u16, w u16, h u16, length u32, JPEG bytes. Integers are big-endian.

use std::{mem, ptr};

use anyhow::{anyhow, bail, ensure, Result};
use jpeg_encoder::{ColorType, Encoder};
use windows_sys::Win32::{
    Graphics::Gdi::{
        BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC,
        SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, HDC,
        SRCCOPY,
    },
    UI::WindowsAndMessaging::{
        DrawIconEx, GetCursorInfo, GetIconInfo, GetSystemMetrics, CURSORINFO, CURSOR_SHOWING,
        DI_NORMAL, ICONINFO, SM_CXSCREEN, SM_CYSCREEN,
    },
};
use zune_jpeg::{
    zune_core::{colorspace::ColorSpace, options::DecoderOptions},
    JpegDecoder,
};

const TILE: usize = 128;
const QUALITY: u8 = 70;
const MAX_SIDE: usize = 16_384;

/// 32-bit BGRA pixels, top row first.
#[derive(Clone, Default)]
pub struct Image {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u8>,
}

/// Capture the primary monitor, including the mouse pointer.
pub fn capture() -> Result<Image> {
    // SAFETY: every GDI object created here is released before returning, and the
    // DIB section is exactly width * height * 4 bytes.
    unsafe {
        let width = GetSystemMetrics(SM_CXSCREEN);
        let height = GetSystemMetrics(SM_CYSCREEN);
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
            // Fails while the secure desktop (UAC, lock screen) is showing.
            let copied = BitBlt(
                memory,
                0,
                0,
                width,
                height,
                screen,
                0,
                0,
                SRCCOPY | CAPTUREBLT,
            );
            let image = if copied == 0 {
                Err(anyhow!("screen is not capturable right now"))
            } else {
                draw_cursor(memory);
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
unsafe fn draw_cursor(target: HDC) {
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
        cursor.ptScreenPos.x - icon.xHotspot as i32,
        cursor.ptScreenPos.y - icon.yHotspot as i32,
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
pub fn encode_changes(before: Option<&Image>, now: &Image) -> Result<Option<Vec<u8>>> {
    let before = before.filter(|b| b.width == now.width && b.height == now.height);
    let mut out = Vec::new();
    out.extend_from_slice(&u16::try_from(now.width)?.to_be_bytes());
    out.extend_from_slice(&u16::try_from(now.height)?.to_be_bytes());
    let header = out.len();
    let mut tile = Vec::with_capacity(TILE * TILE * 4);
    for y in (0..now.height).step_by(TILE) {
        let h = TILE.min(now.height - y);
        for x in (0..now.width).step_by(TILE) {
            let w = TILE.min(now.width - x);
            let row = |r: usize| {
                let start = ((y + r) * now.width + x) * 4;
                start..start + w * 4
            };
            if before.is_some_and(|b| (0..h).all(|r| b.pixels[row(r)] == now.pixels[row(r)])) {
                continue;
            }
            tile.clear();
            for r in 0..h {
                tile.extend_from_slice(&now.pixels[row(r)]);
            }
            let mut jpeg = Vec::new();
            Encoder::new(&mut jpeg, QUALITY).encode(&tile, w as u16, h as u16, ColorType::Bgra)?;
            for value in [x, y, w, h] {
                out.extend_from_slice(&(value as u16).to_be_bytes());
            }
            out.extend_from_slice(&u32::try_from(jpeg.len())?.to_be_bytes());
            out.extend_from_slice(&jpeg);
        }
    }
    Ok((out.len() > header).then_some(out))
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

    #[test]
    fn only_changes_are_sent_and_colours_survive() {
        let first = solid(300, 200, [200, 100, 30, 255]);
        let mut shown = Image::default();
        apply(&mut shown, &encode_changes(None, &first).unwrap().unwrap()).unwrap();
        assert!(close_to(&shown, &first));
        assert!(encode_changes(Some(&first), &first).unwrap().is_none());

        let mut second = first.clone();
        second.pixels[..4].copy_from_slice(&[0, 0, 0, 255]);
        let full = encode_changes(None, &second).unwrap().unwrap();
        let delta = encode_changes(Some(&first), &second).unwrap().unwrap();
        assert!(delta.len() < full.len() / 2);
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
        let Ok(now) = capture() else {
            // No interactive desktop (locked screen or a service session).
            eprintln!("screen not capturable here");
            return;
        };
        let frame = encode_changes(None, &now).unwrap().unwrap();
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
