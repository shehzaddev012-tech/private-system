//! Viewer-to-host messages.

use anyhow::{bail, Result};

/// One thing the viewer tells the host. The host decodes untrusted bytes with [`Input::decode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// Position on the shared screen, 0..=65535 on each axis.
    Move {
        /// Horizontal, 0 is the left edge.
        x: u16,
        /// Vertical, 0 is the top edge.
        y: u16,
    },
    /// 0 left, 1 right, 2 middle.
    Button {
        /// Which button.
        button: u8,
        /// Pressed or released.
        down: bool,
    },
    /// Wheel movement in Windows wheel units (120 per notch).
    Wheel {
        /// Amount, signed.
        delta: i16,
        /// Horizontal wheel instead of vertical.
        horizontal: bool,
    },
    /// A key by hardware scan code.
    Key {
        /// Scan code.
        scan: u16,
        /// Extended-key prefix (arrows, right Ctrl, ...).
        extended: bool,
        /// Pressed or released.
        down: bool,
    },
    /// Release every key and button this viewer holds.
    ReleaseAll,
    /// A frame has been drawn; the host may send another.
    FrameDone,
    /// Keeps an idle session alive through the hub.
    Ping,
}

impl Input {
    /// Wire form.
    pub fn encode(self) -> Vec<u8> {
        match self {
            Self::Move { x, y } => {
                let mut out = vec![1];
                out.extend_from_slice(&x.to_be_bytes());
                out.extend_from_slice(&y.to_be_bytes());
                out
            }
            Self::Button { button, down } => vec![2, button, u8::from(down)],
            Self::Wheel { delta, horizontal } => {
                let [a, b] = delta.to_be_bytes();
                vec![3, a, b, u8::from(horizontal)]
            }
            Self::Key {
                scan,
                extended,
                down,
            } => {
                let [a, b] = scan.to_be_bytes();
                vec![4, a, b, u8::from(extended), u8::from(down)]
            }
            Self::ReleaseAll => vec![5],
            Self::FrameDone => vec![6],
            Self::Ping => vec![7],
        }
    }

    /// Parse a message; anything unexpected is an error.
    pub fn decode(data: &[u8]) -> Result<Self> {
        Ok(match *data {
            [1, a, b, c, d] => Self::Move {
                x: u16::from_be_bytes([a, b]),
                y: u16::from_be_bytes([c, d]),
            },
            [2, button @ 0..=2, down] => Self::Button {
                button,
                down: down != 0,
            },
            [3, a, b, horizontal] => Self::Wheel {
                delta: i16::from_be_bytes([a, b]),
                horizontal: horizontal != 0,
            },
            [4, a, b, extended, down] => Self::Key {
                scan: u16::from_be_bytes([a, b]),
                extended: extended != 0,
                down: down != 0,
            },
            [5] => Self::ReleaseAll,
            [6] => Self::FrameDone,
            [7] => Self::Ping,
            _ => bail!("unknown input message"),
        })
    }
}

/// Largest message a host accepts from a viewer.
pub const MAX_INPUT_MESSAGE: usize = 64;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rejects_garbage() {
        for input in [
            Input::Move { x: 1, y: 65535 },
            Input::Button {
                button: 2,
                down: true,
            },
            Input::Wheel {
                delta: -120,
                horizontal: false,
            },
            Input::Key {
                scan: 0x1d,
                extended: true,
                down: false,
            },
            Input::ReleaseAll,
            Input::FrameDone,
            Input::Ping,
        ] {
            assert_eq!(Input::decode(&input.encode()).unwrap(), input);
        }
        assert!(Input::decode(&[]).is_err());
        assert!(Input::decode(&[2, 9, 1]).is_err());
        assert!(Input::decode(&[1, 0, 0]).is_err());
    }
}
