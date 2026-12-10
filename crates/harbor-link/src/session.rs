//! Messages exchanged during a session, on top of [`crate::channel`].
//!
//! Every message starts with a kind byte. Integers are big-endian. Decoding is strict:
//! anything malformed is an error, and the caller ends the session.

use anyhow::{anyhow, bail, ensure, Result};

use crate::{channel::Lane, input::Input};

/// Host to viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostMessage {
    /// The person at the host allowed (`true`) or declined the connection.
    Answer(bool),
    /// A screen update (see the screen codec in the app).
    Frame(Vec<u8>),
    /// Pointer position on the shared picture, 0..=65535 on each axis.
    Cursor { x: u16, y: u16, visible: bool },
    /// Pointer image, 32-bit BGRA with alpha, top row first.
    CursorShape {
        /// Shapes are cached by id on the viewer.
        id: u32,
        width: u16,
        height: u16,
        hot_x: u16,
        hot_y: u16,
        bgra: Vec<u8>,
    },
    /// Pointer image already sent before.
    CursorCached(u32),
    /// Encoded sound from the host's speakers.
    Audio(Vec<u8>),
    /// Something the viewer should show, e.g. why the microphone cannot be used.
    Notice(String),
    /// Link quality as the host sees it, for the viewer's status line.
    Stats {
        /// Estimated bandwidth towards the viewer, kbit/s.
        kbps: u32,
        /// Round-trip time, ms.
        rtt_ms: u16,
        /// Screen quality step, 0 = best.
        level: u8,
    },
    /// Text just copied at the host, so the viewer can paste it too.
    Clipboard(String),
    /// The host's monitors (width, height each), sent once per session so the viewer can
    /// offer to show just one instead of all of them combined.
    Monitors(Vec<(u16, u16)>),
    /// Whether an offered file was accepted and should now be sent.
    FileAnswer(bool),
    /// The file just received was written out completely (`true`) or something went
    /// wrong partway through (`false`); either way the transfer is over.
    FileResult(bool),
}

/// Viewer to host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewerMessage {
    /// Mouse, keyboard and pacing.
    Input(Input),
    /// Encoded microphone sound, to be played into the host's virtual microphone.
    Mic(Vec<u8>),
    /// One camera picture (JPEG), for the host's virtual camera.
    Camera(Vec<u8>),
    /// Whether the viewer wants to hear the host's sound.
    WantSound(bool),
    /// The viewer turned their camera off.
    CameraOff,
    /// Text just copied at the viewer, so the host can paste it too.
    Clipboard(String),
    /// Which of the host's monitors to show from now on: 0 = all combined, else that
    /// monitor alone (1-indexed, matching the order of [`HostMessage::Monitors`]).
    SelectMonitor(u8),
    /// A file is about to be sent: its name (just the base name, no path) and size.
    FileOffer { name: String, size: u64 },
    /// A piece of the offered file's bytes, in order.
    FileChunk(Vec<u8>),
    /// Every piece of the offered file has been sent.
    FileDone,
}

const ANSWER: u8 = 0x10;
const FRAME: u8 = 0x11;
const CURSOR: u8 = 0x12;
const CURSOR_SHAPE: u8 = 0x13;
const CURSOR_CACHED: u8 = 0x14;
const AUDIO: u8 = 0x15;
const NOTICE: u8 = 0x16;
const STATS: u8 = 0x17;
const HOST_CLIPBOARD: u8 = 0x18;
const MONITORS: u8 = 0x19;
const FILE_ANSWER: u8 = 0x1A;
const FILE_RESULT: u8 = 0x1B;

const INPUT: u8 = 0x01;
const MIC: u8 = 0x02;
const CAMERA: u8 = 0x03;
const WANT_SOUND: u8 = 0x04;
const CAMERA_OFF: u8 = 0x05;
const VIEWER_CLIPBOARD: u8 = 0x06;
const SELECT_MONITOR: u8 = 0x07;
const FILE_OFFER: u8 = 0x08;
const FILE_CHUNK: u8 = 0x09;
const FILE_DONE: u8 = 0x0A;

/// Largest pointer image accepted (pixels per side).
pub const MAX_CURSOR_SIDE: u16 = 128;
/// Longest clipboard text accepted either way, in bytes.
pub const MAX_CLIPBOARD: usize = 256 * 1024;
/// Longest file name accepted, in bytes.
pub const MAX_FILE_NAME: usize = 1024;
/// Largest single chunk of file data accepted.
pub const MAX_FILE_CHUNK: usize = 1024 * 1024;

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}

impl HostMessage {
    /// The lane this message travels on.
    pub fn lane(&self) -> Lane {
        match self {
            Self::Frame(_) => Lane::Bulk,
            Self::Audio(_) => Lane::Audio,
            _ => Lane::Control,
        }
    }

    /// Wire form.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Answer(yes) => vec![ANSWER, u8::from(*yes)],
            Self::Frame(data) => [&[FRAME][..], data].concat(),
            Self::Cursor { x, y, visible } => {
                let mut out = vec![CURSOR];
                out.extend_from_slice(&x.to_be_bytes());
                out.extend_from_slice(&y.to_be_bytes());
                out.push(u8::from(*visible));
                out
            }
            Self::CursorShape {
                id,
                width,
                height,
                hot_x,
                hot_y,
                bgra,
            } => {
                let mut out = vec![CURSOR_SHAPE];
                out.extend_from_slice(&id.to_be_bytes());
                for value in [width, height, hot_x, hot_y] {
                    out.extend_from_slice(&value.to_be_bytes());
                }
                out.extend_from_slice(bgra);
                out
            }
            Self::CursorCached(id) => [&[CURSOR_CACHED][..], &id.to_be_bytes()].concat(),
            Self::Audio(data) => [&[AUDIO][..], data].concat(),
            Self::Notice(text) => [&[NOTICE][..], text.as_bytes()].concat(),
            Self::Stats {
                kbps,
                rtt_ms,
                level,
            } => {
                let mut out = vec![STATS];
                out.extend_from_slice(&kbps.to_be_bytes());
                out.extend_from_slice(&rtt_ms.to_be_bytes());
                out.push(*level);
                out
            }
            Self::Clipboard(text) => [&[HOST_CLIPBOARD][..], text.as_bytes()].concat(),
            Self::Monitors(list) => {
                let mut out = vec![MONITORS, list.len().min(255) as u8];
                for (width, height) in list.iter().take(255) {
                    out.extend_from_slice(&width.to_be_bytes());
                    out.extend_from_slice(&height.to_be_bytes());
                }
                out
            }
            Self::FileAnswer(yes) => vec![FILE_ANSWER, u8::from(*yes)],
            Self::FileResult(ok) => vec![FILE_RESULT, u8::from(*ok)],
        }
    }

    /// Parse; anything unexpected is an error.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let Some((&kind, body)) = data.split_first() else {
            bail!("empty message");
        };
        Ok(match kind {
            ANSWER if body.len() == 1 => Self::Answer(body[0] == 1),
            FRAME => Self::Frame(body.to_vec()),
            CURSOR if body.len() == 5 => Self::Cursor {
                x: u16_at(body, 0),
                y: u16_at(body, 2),
                visible: body[4] != 0,
            },
            CURSOR_SHAPE if body.len() >= 12 => {
                let (width, height) = (u16_at(body, 4), u16_at(body, 6));
                let (hot_x, hot_y) = (u16_at(body, 8), u16_at(body, 10));
                ensure!(
                    (1..=MAX_CURSOR_SIDE).contains(&width)
                        && (1..=MAX_CURSOR_SIDE).contains(&height)
                        && hot_x < width
                        && hot_y < height,
                    "bad pointer image"
                );
                let bgra = body[12..].to_vec();
                ensure!(
                    bgra.len() == usize::from(width) * usize::from(height) * 4,
                    "bad pointer image size"
                );
                Self::CursorShape {
                    id: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                    width,
                    height,
                    hot_x,
                    hot_y,
                    bgra,
                }
            }
            CURSOR_CACHED if body.len() == 4 => {
                Self::CursorCached(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
            }
            AUDIO => Self::Audio(body.to_vec()),
            NOTICE if body.len() <= 1024 => {
                Self::Notice(String::from_utf8_lossy(body).into_owned())
            }
            STATS if body.len() == 7 => Self::Stats {
                kbps: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                rtt_ms: u16_at(body, 4),
                level: body[6],
            },
            HOST_CLIPBOARD if body.len() <= MAX_CLIPBOARD => {
                Self::Clipboard(String::from_utf8_lossy(body).into_owned())
            }
            MONITORS => {
                ensure!(!body.is_empty(), "missing monitor count");
                let count = usize::from(body[0]);
                let rest = &body[1..];
                ensure!(rest.len() == count * 4, "bad monitor list");
                Self::Monitors(
                    rest.as_chunks::<4>()
                        .0
                        .iter()
                        .map(|c| (u16_at(c, 0), u16_at(c, 2)))
                        .collect(),
                )
            }
            FILE_ANSWER if body.len() == 1 => Self::FileAnswer(body[0] == 1),
            FILE_RESULT if body.len() == 1 => Self::FileResult(body[0] == 1),
            _ => bail!("unknown message from the host"),
        })
    }
}

impl ViewerMessage {
    /// The lane this message travels on.
    pub fn lane(&self) -> Lane {
        match self {
            Self::Mic(_) => Lane::Audio,
            Self::Camera(_) => Lane::Media,
            // Never dropped and ordered, like the screen frames that travel the other
            // way on this same lane; the host only ever accepts it from a viewer while
            // a file transfer is actually in progress.
            Self::FileChunk(_) => Lane::Bulk,
            _ => Lane::Control,
        }
    }

    /// Wire form.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Input(input) => [&[INPUT][..], &input.encode()].concat(),
            Self::Mic(data) => [&[MIC][..], data].concat(),
            Self::Camera(data) => [&[CAMERA][..], data].concat(),
            Self::WantSound(on) => vec![WANT_SOUND, u8::from(*on)],
            Self::CameraOff => vec![CAMERA_OFF],
            Self::Clipboard(text) => [&[VIEWER_CLIPBOARD][..], text.as_bytes()].concat(),
            Self::SelectMonitor(choice) => vec![SELECT_MONITOR, *choice],
            Self::FileOffer { name, size } => {
                let mut out = vec![FILE_OFFER];
                out.extend_from_slice(&(name.len() as u16).to_be_bytes());
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(&size.to_be_bytes());
                out
            }
            Self::FileChunk(data) => [&[FILE_CHUNK][..], data].concat(),
            Self::FileDone => vec![FILE_DONE],
        }
    }

    /// Parse; anything unexpected is an error.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let Some((&kind, body)) = data.split_first() else {
            bail!("empty message");
        };
        Ok(match kind {
            INPUT => Self::Input(Input::decode(body)?),
            MIC if !body.is_empty() => Self::Mic(body.to_vec()),
            CAMERA if !body.is_empty() => Self::Camera(body.to_vec()),
            WANT_SOUND if body.len() == 1 => Self::WantSound(body[0] == 1),
            CAMERA_OFF if body.is_empty() => Self::CameraOff,
            VIEWER_CLIPBOARD if body.len() <= MAX_CLIPBOARD => {
                Self::Clipboard(String::from_utf8_lossy(body).into_owned())
            }
            SELECT_MONITOR if body.len() == 1 => Self::SelectMonitor(body[0]),
            FILE_OFFER if body.len() >= 2 => {
                let name_len = usize::from(u16_at(body, 0));
                ensure!(
                    name_len <= MAX_FILE_NAME && body.len() == 2 + name_len + 8,
                    "bad file offer"
                );
                let name = String::from_utf8(body[2..2 + name_len].to_vec())
                    .map_err(|_| anyhow!("bad file name"))?;
                let size_at = 2 + name_len;
                let size = u64::from_be_bytes(body[size_at..size_at + 8].try_into().unwrap());
                Self::FileOffer { name, size }
            }
            FILE_CHUNK if !body.is_empty() && body.len() <= MAX_FILE_CHUNK => {
                Self::FileChunk(body.to_vec())
            }
            FILE_DONE if body.is_empty() => Self::FileDone,
            _ => bail!("unknown message from the viewer"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_messages_roundtrip() {
        for message in [
            HostMessage::Answer(true),
            HostMessage::Answer(false),
            HostMessage::Frame(vec![1, 2, 3]),
            HostMessage::Cursor {
                x: 1,
                y: 65535,
                visible: true,
            },
            HostMessage::CursorShape {
                id: 7,
                width: 2,
                height: 1,
                hot_x: 1,
                hot_y: 0,
                bgra: vec![9; 8],
            },
            HostMessage::CursorCached(7),
            HostMessage::Audio(vec![5; 40]),
            HostMessage::Notice("hello".into()),
            HostMessage::Stats {
                kbps: 1500,
                rtt_ms: 120,
                level: 2,
            },
            HostMessage::Clipboard("copied at the host".into()),
            HostMessage::Monitors(vec![(1920, 1080), (2560, 1440)]),
            HostMessage::Monitors(vec![]),
            HostMessage::FileAnswer(true),
            HostMessage::FileAnswer(false),
            HostMessage::FileResult(true),
            HostMessage::FileResult(false),
        ] {
            assert_eq!(HostMessage::decode(&message.encode()).unwrap(), message);
        }
        assert_eq!(HostMessage::Frame(vec![]).lane(), Lane::Bulk);
        assert_eq!(HostMessage::Audio(vec![]).lane(), Lane::Audio);
    }

    #[test]
    fn viewer_messages_roundtrip() {
        for message in [
            ViewerMessage::Input(Input::Move { x: 3, y: 4 }),
            ViewerMessage::Mic(vec![1; 30]),
            ViewerMessage::Camera(vec![0xFF, 0xD8]),
            ViewerMessage::WantSound(false),
            ViewerMessage::CameraOff,
            ViewerMessage::Clipboard("copied at the viewer".into()),
            ViewerMessage::SelectMonitor(0),
            ViewerMessage::SelectMonitor(2),
            ViewerMessage::FileOffer {
                name: "report.pdf".into(),
                size: 123_456,
            },
            ViewerMessage::FileOffer {
                name: String::new(),
                size: 0,
            },
            ViewerMessage::FileChunk(vec![1, 2, 3, 4]),
            ViewerMessage::FileDone,
        ] {
            assert_eq!(ViewerMessage::decode(&message.encode()).unwrap(), message);
        }
        assert_eq!(ViewerMessage::Camera(vec![1]).lane(), Lane::Media);
        assert_eq!(ViewerMessage::FileChunk(vec![1]).lane(), Lane::Bulk);
    }

    #[test]
    fn malformed_messages_are_rejected() {
        assert!(HostMessage::decode(&[]).is_err());
        assert!(HostMessage::decode(&[CURSOR, 0, 0]).is_err());
        assert!(HostMessage::decode(
            &[[HOST_CLIPBOARD].as_slice(), &vec![b'x'; MAX_CLIPBOARD + 1]].concat()
        )
        .is_err());
        // Claims two monitors but only gives one's worth of bytes.
        assert!(HostMessage::decode(&[MONITORS, 2, 0, 1, 0, 2]).is_err());
        assert!(ViewerMessage::decode(&[SELECT_MONITOR]).is_err());
        // Claims a 10-byte name but only gives 3.
        assert!(ViewerMessage::decode(&[FILE_OFFER, 0, 10, b'a', b'b', b'c']).is_err());
        assert!(ViewerMessage::decode(&[FILE_CHUNK]).is_err());
        assert!(ViewerMessage::decode(&[FILE_DONE, 0]).is_err());
        // Pointer image claiming 200x200.
        let mut shape = vec![CURSOR_SHAPE, 0, 0, 0, 1, 0, 200, 0, 200, 0, 0, 0, 0];
        shape.extend(vec![0; 200 * 200 * 4]);
        assert!(HostMessage::decode(&shape).is_err());
        // Pixel data of the wrong length.
        assert!(
            HostMessage::decode(&[CURSOR_SHAPE, 0, 0, 0, 1, 0, 2, 0, 2, 0, 0, 0, 0, 1]).is_err()
        );
        assert!(ViewerMessage::decode(&[0x7E]).is_err());
        assert!(ViewerMessage::decode(&[WANT_SOUND]).is_err());
        assert!(ViewerMessage::decode(&[INPUT, 2, 9, 1]).is_err());
    }
}
