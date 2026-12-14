//! The answer: the settled desktop as raw RGB (8 bits per channel,
//! row-major, no padding), zlib-compressed and base64-encoded. The vault
//! inflates it with a hard bound of exactly one 1280x800 frame and encodes
//! the PNG itself (`agent_rdp/frame.rs`), so nothing but pixels crosses.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::error::{Code, WorkerError};
use crate::request::{DESKTOP_HEIGHT, DESKTOP_WIDTH};

/// One frame of RGB.
pub const FRAME_BYTES: usize = DESKTOP_WIDTH as usize * DESKTOP_HEIGHT as usize * 3;

/// The largest compressed frame sent. A plugin message is at most 4 MiB
/// (`process_mux::MAX_LINE_BYTES`) and the pixels are base64'd twice on the
/// way (the answer, then the protocol's `data_b64`): 16/9 of this plus the
/// envelope stays under it.
pub const MAX_ZLIB_BYTES: usize = 2_250_000;

/// zlib level: the default trade-off; a desktop compresses well at it.
const ZLIB_LEVEL: u8 = 6;

/// RGB out of an RGBA32 framebuffer (bytes R, G, B, A per pixel) with
/// `stride` bytes per row.
pub fn rgba_to_rgb(rgba: &[u8], width: usize, height: usize, stride: usize) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
    if stride < width * 4 || rgba.len() < stride * height.saturating_sub(1) + width * 4 {
        return Err(WorkerError::new(Code::Internal, "the framebuffer is smaller than the desktop"));
    }
    let mut rgb = Zeroizing::new(Vec::with_capacity(width * height * 3));
    for row in rgba.chunks(stride).take(height) {
        for px in row[..width * 4].as_chunks::<4>().0 {
            rgb.extend_from_slice(&px[..3]);
        }
    }
    Ok(rgb)
}

/// The success answer's `data` for one captured frame.
pub fn answer(rgb: &[u8], actions_applied: u32, security: &str) -> Result<Value, WorkerError> {
    if rgb.len() != FRAME_BYTES {
        return Err(WorkerError::new(Code::Internal, format!("a frame is {FRAME_BYTES} bytes, not {}", rgb.len())));
    }
    let compressed = Zeroizing::new(miniz_oxide::deflate::compress_to_vec_zlib(rgb, ZLIB_LEVEL));
    if compressed.len() > MAX_ZLIB_BYTES {
        return Err(WorkerError::new(
            Code::FrameTooLarge,
            format!(
                "the screen compresses to {} bytes, more than one plugin message carries ({MAX_ZLIB_BYTES})",
                compressed.len()
            ),
        ));
    }
    Ok(json!({
        "width": DESKTOP_WIDTH,
        "height": DESKTOP_HEIGHT,
        "actions_applied": actions_applied,
        "security": security,
        "pixel_format": "rgb8",
        "encoding": "zlib",
        "pixels": STANDARD.encode(compressed.as_slice()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desktop() -> Vec<u8> {
        let (w, h) = (DESKTOP_WIDTH as usize, DESKTOP_HEIGHT as usize);
        (0..w * h).flat_map(|i| [(i % w / 5) as u8, (i / w / 4) as u8, 0x40]).collect()
    }

    #[test]
    fn rgba_rows_become_packed_rgb() {
        // 2x2 with a padded stride of 12 bytes.
        let rgba = [1, 2, 3, 255, 4, 5, 6, 255, 0, 0, 0, 0, 7, 8, 9, 255, 10, 11, 12, 255, 0, 0, 0, 0];
        assert_eq!(rgba_to_rgb(&rgba, 2, 2, 12).unwrap().as_slice(), &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        assert!(rgba_to_rgb(&rgba[..20], 2, 2, 12).is_ok(), "the last row needs no padding");
        assert!(rgba_to_rgb(&rgba[..19], 2, 2, 12).is_err(), "a short buffer is refused");
        assert!(rgba_to_rgb(&rgba, 4, 2, 12).is_err(), "a stride narrower than a row is refused");
    }

    /// The answer is what `agent_rdp::frame_from_answer` accepts: zlib that
    /// inflates to exactly one frame, and the fixed fields.
    #[test]
    fn the_answer_inflates_to_exactly_the_frame() {
        let rgb = desktop();
        let a = answer(&rgb, 3, "nla").unwrap();
        assert_eq!(
            (a["width"].as_u64(), a["height"].as_u64(), a["actions_applied"].as_u64()),
            (Some(1280), Some(800), Some(3))
        );
        assert_eq!(
            (a["pixel_format"].as_str(), a["encoding"].as_str(), a["security"].as_str()),
            (Some("rgb8"), Some("zlib"), Some("nla"))
        );
        let zlib = STANDARD.decode(a["pixels"].as_str().unwrap()).unwrap();
        assert_eq!(&zlib[..1], &[0x78], "RFC 1950 header");
        let inflated = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&zlib, FRAME_BYTES).unwrap();
        assert_eq!(inflated, rgb);
        assert!(answer(&rgb[3..], 0, "nla").is_err());
    }

    /// Even an incompressible frame, sent as an answer, fits one 4 MiB
    /// plugin message once wrapped twice in base64.
    #[test]
    fn the_worst_answer_fits_one_plugin_message() {
        let mut x: u32 = 0x9E37_79B9;
        let noise: Vec<u8> = (0..FRAME_BYTES)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect();
        match answer(&noise, 0, "nla") {
            Ok(a) => {
                let body = serde_json::to_vec(&json!({ "data": a })).unwrap();
                let line = serde_json::to_vec(
                    &json!({ "type": "done", "id": 1, "status": 0, "data_b64": STANDARD.encode(&body) }),
                )
                .unwrap();
                assert!(line.len() < 4 * 1024 * 1024, "{}", line.len());
            }
            Err(e) => assert_eq!(e.code, Code::FrameTooLarge),
        }
        let max_line = (MAX_ZLIB_BYTES.div_ceil(3) * 4 + 512).div_ceil(3) * 4 + 128;
        assert!(max_line < 4 * 1024 * 1024, "the cap itself fits: {max_line}");
    }
}
