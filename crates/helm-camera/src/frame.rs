//! Raw video frames and the pixel helpers shared by the capture side, the virtual camera
//! media source and the codec: letterbox scaling, BGRA -> NV12 conversion, the
//! "waiting for camera" placeholder and a recognisable test pattern.

use std::time::Duration;

/// One uncompressed video frame: tightly packed, top-down BGRA (`stride == width * 4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    /// `width * height * 4` bytes, B, G, R, A per pixel, first row is the top row.
    pub data: Vec<u8>,
    /// Capture time relative to the start of the capture session.
    pub timestamp: Duration,
}

impl Frame {
    /// Creates a frame, checking that `data` has exactly `width * height * 4` bytes.
    pub fn new(width: u32, height: u32, data: Vec<u8>, timestamp: Duration) -> Option<Self> {
        (width > 0 && height > 0 && data.len() == bgra_len(width, height)).then_some(Self {
            width,
            height,
            data,
            timestamp,
        })
    }
}

/// Number of bytes of a packed BGRA image.
pub fn bgra_len(width: u32, height: u32) -> usize {
    width as usize * height as usize * 4
}

/// Number of bytes of an NV12 image (`width` and `height` must be even).
pub fn nv12_len(width: u32, height: u32) -> usize {
    width as usize * height as usize * 3 / 2
}

/// Scales `src` (packed BGRA, `sw` x `sh`) into `dst` (packed BGRA, `dw` x `dh`) keeping the aspect
/// ratio; the unused border is filled with black. Nearest-neighbour sampling: cheap enough to run
/// per frame inside the Frame Server and good enough for webcam material at these sizes.
pub fn fit_bgra(src: &[u8], sw: u32, sh: u32, dst: &mut [u8], dw: u32, dh: u32) {
    let (sw_, sh_, dw_, dh_) = (sw as usize, sh as usize, dw as usize, dh as usize);
    assert!(src.len() >= sw_ * sh_ * 4 && dst.len() >= dw_ * dh_ * 4);
    if sw == 0 || sh == 0 || dw == 0 || dh == 0 {
        return;
    }
    // Largest rectangle with the source aspect ratio inside the destination.
    let (tw, th) = if dw_ * sh_ <= dh_ * sw_ {
        (dw_, (dw_ * sh_ / sw_).max(1))
    } else {
        ((dh_ * sw_ / sh_).max(1), dh_)
    };
    let (ox, oy) = ((dw_ - tw) / 2, (dh_ - th) / 2);
    let black = [0u8, 0, 0, 255];
    let xmap: Vec<usize> = (0..tw).map(|x| (x * sw_ / tw).min(sw_ - 1) * 4).collect();
    for y in 0..dh_ {
        let row = &mut dst[y * dw_ * 4..(y + 1) * dw_ * 4];
        if y < oy || y >= oy + th {
            row.as_chunks_mut::<4>()
                .0
                .iter_mut()
                .for_each(|p| p.copy_from_slice(&black));
            continue;
        }
        let sy = ((y - oy) * sh_ / th).min(sh_ - 1);
        let srow = &src[sy * sw_ * 4..(sy + 1) * sw_ * 4];
        for (x, p) in row.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            if x < ox || x >= ox + tw {
                p.copy_from_slice(&black);
            } else {
                let s = xmap[x - ox];
                p.copy_from_slice(&srow[s..s + 4]);
                p[3] = 255;
            }
        }
    }
}

/// Converts packed BGRA to NV12 (BT.601, limited range), the format webcams and the Frame Server
/// prefer. `width` and `height` must be even and `dst` at least [`nv12_len`] bytes.
pub fn bgra_to_nv12(src: &[u8], width: u32, height: u32, dst: &mut [u8]) {
    let (w, h) = (width as usize, height as usize);
    assert!(w % 2 == 0 && h % 2 == 0, "NV12 needs even dimensions");
    assert!(src.len() >= w * h * 4 && dst.len() >= w * h * 3 / 2);
    let (luma, chroma) = dst.split_at_mut(w * h);
    for y in 0..h {
        let srow = &src[y * w * 4..(y + 1) * w * 4];
        let lrow = &mut luma[y * w..(y + 1) * w];
        for (l, p) in lrow.iter_mut().zip(srow.as_chunks::<4>().0.iter()) {
            let (b, g, r) = (p[0] as i32, p[1] as i32, p[2] as i32);
            *l = (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16) as u8;
        }
    }
    for y in (0..h).step_by(2) {
        let crow = &mut chroma[(y / 2) * w..(y / 2) * w + w];
        for x in (0..w).step_by(2) {
            let (mut b, mut g, mut r) = (0i32, 0i32, 0i32);
            for (dy, dx) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
                let i = ((y + dy) * w + x + dx) * 4;
                b += src[i] as i32;
                g += src[i + 1] as i32;
                r += src[i + 2] as i32;
            }
            let (b, g, r) = (b / 4, g / 4, r / 4);
            crow[x] = (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
            crow[x + 1] = (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128).clamp(0, 255) as u8;
        }
    }
}

/// Converts NV12 (BT.601, limited range) back to packed BGRA. Used by tests and diagnostics.
pub fn nv12_to_bgra(src: &[u8], width: u32, height: u32, dst: &mut [u8]) {
    let (w, h) = (width as usize, height as usize);
    assert!(src.len() >= w * h * 3 / 2 && dst.len() >= w * h * 4);
    let (luma, chroma) = src.split_at(w * h);
    for y in 0..h {
        for x in 0..w {
            let c = (y / 2) * w + (x / 2) * 2;
            let yy = (luma[y * w + x] as i32 - 16) * 298;
            let u = chroma[c] as i32 - 128;
            let v = chroma[c + 1] as i32 - 128;
            let i = (y * w + x) * 4;
            dst[i] = ((yy + 516 * u + 128) >> 8).clamp(0, 255) as u8;
            dst[i + 1] = ((yy - 100 * u - 208 * v + 128) >> 8).clamp(0, 255) as u8;
            dst[i + 2] = ((yy + 409 * v + 128) >> 8).clamp(0, 255) as u8;
            dst[i + 3] = 255;
        }
    }
}

/// Colours of the vertical bars drawn by [`test_pattern`], left to right, as (B, G, R).
pub const TEST_PATTERN_BARS: [[u8; 3]; 4] =
    [[0, 0, 255], [0, 255, 0], [255, 0, 0], [255, 255, 255]];

/// A recognisable test image: four vertical bars (red, green, blue, white). It survives scaling,
/// JPEG and NV12 round trips, so a consumer can check it by sampling the bar centres.
pub fn test_pattern(width: u32, height: u32) -> Vec<u8> {
    let mut out = vec![0u8; bgra_len(width, height)];
    for (i, p) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let x = (i % width as usize) * 4 / width as usize;
        let [b, g, r] = TEST_PATTERN_BARS[x];
        p.copy_from_slice(&[b, g, r, 255]);
    }
    out
}

/// Checks that a BGRA image shows [`test_pattern`] (possibly scaled, letterboxed vertically or
/// lossy-compressed): samples the middle of each bar and allows `tolerance` per channel.
pub fn matches_test_pattern(bgra: &[u8], width: u32, height: u32, tolerance: u8) -> bool {
    if width < 8 || height < 2 || bgra.len() < bgra_len(width, height) {
        return false;
    }
    let y = height as usize / 2;
    TEST_PATTERN_BARS.iter().enumerate().all(|(bar, expected)| {
        let x = (2 * bar + 1) * width as usize / 8;
        let i = (y * width as usize + x) * 4;
        expected
            .iter()
            .zip(&bgra[i..i + 3])
            .all(|(e, a)| e.abs_diff(*a) <= tolerance)
    })
}

const GLYPH_ROWS: usize = 7;

fn glyph(c: char) -> [u8; GLYPH_ROWS] {
    match c {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x15, 0x0A],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        _ => [0; GLYPH_ROWS],
    }
}

fn draw_text(
    dst: &mut [u8],
    width: usize,
    height: usize,
    text: &str,
    cy: usize,
    scale: usize,
    color: [u8; 4],
) {
    let advance = 6 * scale;
    let text_w = text.chars().count() * advance;
    let x0 = width.saturating_sub(text_w) / 2;
    let y0 = cy.saturating_sub(GLYPH_ROWS * scale / 2);
    for (n, c) in text.chars().enumerate() {
        let rows = glyph(c);
        for (gy, bits) in rows.iter().enumerate() {
            for gx in 0..5 {
                if bits & (0x10 >> gx) == 0 {
                    continue;
                }
                for sy in 0..scale {
                    for sx in 0..scale {
                        let (x, y) = (x0 + n * advance + gx * scale + sx, y0 + gy * scale + sy);
                        if x < width && y < height {
                            let i = (y * width + x) * 4;
                            dst[i..i + 4].copy_from_slice(&color);
                        }
                    }
                }
            }
        }
    }
}

/// The image the virtual camera shows while no frames arrive: dark grey with
/// "WAITING FOR CAMERA" and `dots` (0..=3) animated dots.
pub fn placeholder(width: u32, height: u32, dots: usize) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let mut out = vec![0u8; bgra_len(width, height)];
    out.as_chunks_mut::<4>()
        .0
        .iter_mut()
        .for_each(|p| p.copy_from_slice(&[40, 36, 32, 255]));
    let scale = (w / 160).max(1);
    let mut text = String::from("WAITING FOR CAMERA");
    text.push_str(&".".repeat(dots.min(3)));
    text.push_str(&" ".repeat(3 - dots.min(3)));
    draw_text(
        &mut out,
        w,
        h,
        "HELM",
        h / 2 - 12 * scale,
        scale * 2,
        [230, 180, 90, 255],
    );
    draw_text(
        &mut out,
        w,
        h,
        &text,
        h / 2 + 8 * scale,
        scale,
        [220, 220, 220, 255],
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_new_checks_length() {
        assert!(Frame::new(2, 2, vec![0; 16], Duration::ZERO).is_some());
        assert!(Frame::new(2, 2, vec![0; 15], Duration::ZERO).is_none());
        assert!(Frame::new(0, 2, vec![], Duration::ZERO).is_none());
    }

    #[test]
    fn pattern_survives_scaling_and_nv12() {
        let src = test_pattern(640, 360);
        assert!(matches_test_pattern(&src, 640, 360, 0));
        let mut scaled = vec![0u8; bgra_len(1280, 720)];
        fit_bgra(&src, 640, 360, &mut scaled, 1280, 720);
        assert!(matches_test_pattern(&scaled, 1280, 720, 0));
        let mut nv12 = vec![0u8; nv12_len(1280, 720)];
        bgra_to_nv12(&scaled, 1280, 720, &mut nv12);
        let mut back = vec![0u8; bgra_len(1280, 720)];
        nv12_to_bgra(&nv12, 1280, 720, &mut back);
        assert!(matches_test_pattern(&back, 1280, 720, 6));
        assert!(!matches_test_pattern(
            &placeholder(1280, 720, 1),
            1280,
            720,
            40
        ));
    }

    #[test]
    fn letterbox_keeps_aspect() {
        // 4:3 source into 16:9 target: black bars left and right.
        let src = vec![255u8; bgra_len(640, 480)];
        let mut dst = vec![7u8; bgra_len(1280, 720)];
        fit_bgra(&src, 640, 480, &mut dst, 1280, 720);
        let px = |x: usize, y: usize| &dst[(y * 1280 + x) * 4..(y * 1280 + x) * 4 + 4];
        assert_eq!(px(10, 360), &[0, 0, 0, 255]);
        assert_eq!(px(640, 360), &[255, 255, 255, 255]);
        assert_eq!(px(1270, 360), &[0, 0, 0, 255]);
    }

    #[test]
    fn placeholder_has_text() {
        let img = placeholder(640, 360, 3);
        let distinct = img.as_chunks::<4>().0.iter().filter(|p| p[0] > 200).count();
        assert!(distinct > 500, "text pixels drawn: {distinct}");
    }
}
