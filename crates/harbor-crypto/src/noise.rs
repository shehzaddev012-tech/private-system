//! Noise `XX` wrapper: the end-to-end layer that runs inside every QUIC or
//! relayed connection between a developer client and a host.
//!
//! Pattern: `Noise_XX_25519_ChaChaPoly_BLAKE2s`. Static keys are the X25519
//! halves of the peers' identities. After the handshake the caller must
//! compare [`Handshake::into_transport`]'s remote static key with the key
//! named in the session ticket.

use harbor_proto::Key32;

use crate::{Error, Result};

/// Noise protocol name.
pub const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
/// Pattern with a pre-shared key mixed into the last message: only a peer that knows the
/// secret can finish the handshake, even when a relay sits between the two.
pub const PATTERN_PSK: &str = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s";
/// Largest Noise message on the wire.
pub const MAX_MESSAGE: usize = 65_535;
/// Largest plaintext that fits one transport message (16-byte tag).
pub const MAX_PLAINTEXT: usize = MAX_MESSAGE - 16;

/// In-progress handshake.
pub struct Handshake {
    state: snow::HandshakeState,
}

impl Handshake {
    /// Start as initiator (the developer client).
    pub fn initiator(local_static: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            state: builder(local_static)?.build_initiator()?,
        })
    }

    /// Start as responder (the host).
    pub fn responder(local_static: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            state: builder(local_static)?.build_responder()?,
        })
    }

    /// Start as initiator with a pre-shared key (`XXpsk3`).
    pub fn initiator_psk(local_static: &[u8; 32], psk: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            state: builder_psk(local_static, psk)?.build_initiator()?,
        })
    }

    /// Start as responder with a pre-shared key (`XXpsk3`).
    pub fn responder_psk(local_static: &[u8; 32], psk: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            state: builder_psk(local_static, psk)?.build_responder()?,
        })
    }

    /// Produce the next handshake message carrying optional `payload`.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; MAX_MESSAGE];
        let n = self.state.write_message(payload, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// Consume the peer's handshake message, returning its payload.
    pub fn read_message(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; MAX_MESSAGE];
        let n = self.state.read_message(msg, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// Whether both sides have exchanged every handshake message.
    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Finish, returning the transport and the peer's static key.
    pub fn into_transport(self) -> Result<(Transport, Key32)> {
        if !self.state.is_handshake_finished() {
            return Err(Error::HandshakeIncomplete);
        }
        let remote = self
            .state
            .get_remote_static()
            .ok_or(Error::HandshakeIncomplete)?;
        let remote =
            Key32::from_slice(remote).map_err(|_| Error::MalformedKey("remote static key"))?;
        Ok((
            Transport {
                state: self.state.into_transport_mode()?,
            },
            remote,
        ))
    }
}

fn builder(local_static: &[u8; 32]) -> Result<snow::Builder<'_>> {
    let params = PATTERN
        .parse()
        .map_err(|_| Error::MalformedKey("noise pattern"))?;
    Ok(snow::Builder::new(params).local_private_key(local_static)?)
}

fn builder_psk<'a>(local_static: &'a [u8; 32], psk: &'a [u8; 32]) -> Result<snow::Builder<'a>> {
    let params = PATTERN_PSK
        .parse()
        .map_err(|_| Error::MalformedKey("noise pattern"))?;
    Ok(snow::Builder::new(params)
        .local_private_key(local_static)?
        .psk(3, psk)?)
}

/// Established session. Each direction has its own strictly increasing nonce.
pub struct Transport {
    state: snow::TransportState,
}

impl Transport {
    /// Encrypt one message. `plaintext` must be at most [`MAX_PLAINTEXT`] bytes.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_PLAINTEXT {
            return Err(Error::TooLarge);
        }
        let mut out = vec![0u8; plaintext.len() + 16];
        let n = self.state.write_message(plaintext, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// Decrypt one message.
    ///
    /// An error is fatal to the session: the receiving nonce has advanced and no later
    /// message from the peer will decrypt. Callers must close the connection.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() > MAX_MESSAGE {
            return Err(Error::TooLarge);
        }
        let mut out = vec![0u8; ciphertext.len()];
        let n = self.state.read_message(ciphertext, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// Messages sent so far (the sending nonce).
    pub fn sending_nonce(&self) -> u64 {
        self.state.sending_nonce()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    fn run_handshake() -> ((Transport, Key32), (Transport, Key32), Identity, Identity) {
        let client = Identity::generate();
        let host = Identity::generate();
        let mut i = Handshake::initiator(&client.agreement_secret()).unwrap();
        let mut r = Handshake::responder(&host.agreement_secret()).unwrap();
        // -> e
        let m1 = i.write_message(b"").unwrap();
        r.read_message(&m1).unwrap();
        // <- e, ee, s, es
        let m2 = r.write_message(b"hello from host").unwrap();
        assert_eq!(i.read_message(&m2).unwrap(), b"hello from host");
        // -> s, se
        let m3 = i.write_message(b"hello from client").unwrap();
        assert_eq!(r.read_message(&m3).unwrap(), b"hello from client");
        assert!(i.is_finished() && r.is_finished());
        (
            i.into_transport().unwrap(),
            r.into_transport().unwrap(),
            client,
            host,
        )
    }

    #[test]
    fn xx_handshake_authenticates_static_keys() {
        let ((mut ct, host_seen), (mut ht, client_seen), client, host) = run_handshake();
        assert_eq!(host_seen, host.public().agreement);
        assert_eq!(client_seen, client.public().agreement);
        let c = ct.encrypt(b"input event").unwrap();
        assert_eq!(ht.decrypt(&c).unwrap(), b"input event");
        let c2 = ht.encrypt(b"frame").unwrap();
        assert_eq!(ct.decrypt(&c2).unwrap(), b"frame");
        assert_eq!(ct.sending_nonce(), 1);
    }

    #[test]
    fn tampered_ciphertext_is_fatal_to_the_session() {
        // A failed decrypt advances the receiving nonce (Noise spec, CipherState.DecryptWithAd),
        // so the session is desynchronised afterwards. Callers must tear the connection down
        // on the first decrypt error rather than skip the message.
        let ((mut ct, _), (mut ht, _), _, _) = run_handshake();
        let mut c = ct.encrypt(b"x").unwrap();
        c[0] ^= 0x01;
        assert!(ht.decrypt(&c).is_err());
        let c = ct.encrypt(b"y").unwrap();
        assert!(
            ht.decrypt(&c).is_err(),
            "session must not recover after tampering"
        );
    }

    #[test]
    fn replayed_ciphertext_is_rejected() {
        let ((mut ct, _), (mut ht, _), _, _) = run_handshake();
        let c = ct.encrypt(b"once").unwrap();
        assert_eq!(ht.decrypt(&c).unwrap(), b"once");
        assert!(ht.decrypt(&c).is_err());
    }

    #[test]
    fn too_large_plaintext_is_refused() {
        let ((mut ct, _), _, _, _) = run_handshake();
        assert!(matches!(
            ct.encrypt(&vec![0u8; MAX_PLAINTEXT + 1]),
            Err(Error::TooLarge)
        ));
        assert!(ct.encrypt(&vec![0u8; MAX_PLAINTEXT]).is_ok());
    }

    fn psk_pair(a: [u8; 32], b: [u8; 32]) -> crate::Result<()> {
        let (ci, hi) = (Identity::generate(), Identity::generate());
        let mut i = Handshake::initiator_psk(&ci.agreement_secret(), &a)?;
        let mut r = Handshake::responder_psk(&hi.agreement_secret(), &b)?;
        let m1 = i.write_message(b"")?;
        r.read_message(&m1)?;
        let m2 = r.write_message(b"")?;
        i.read_message(&m2)?;
        let m3 = i.write_message(b"")?;
        r.read_message(&m3)?;
        let (mut it, _) = i.into_transport()?;
        let (mut rt, _) = r.into_transport()?;
        assert_eq!(rt.decrypt(&it.encrypt(b"hi")?)?, b"hi");
        Ok(())
    }

    #[test]
    fn psk_handshake_needs_the_same_secret() {
        psk_pair([7; 32], [7; 32]).unwrap();
        assert!(psk_pair([7; 32], [8; 32]).is_err());
    }

    #[test]
    fn unfinished_handshake_cannot_become_transport() {
        let id = Identity::generate();
        let i = Handshake::initiator(&id.agreement_secret()).unwrap();
        assert!(matches!(
            i.into_transport(),
            Err(Error::HandshakeIncomplete)
        ));
    }
}
