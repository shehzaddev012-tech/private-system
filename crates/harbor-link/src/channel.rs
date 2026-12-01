//! The end-to-end encrypted channel between viewer and host.
//!
//! Runs inside the connection the hub joins, so the hub only ever sees ciphertext. Both
//! sides derive a pre-shared key from the host's password; a hub (or anyone else) in the
//! middle that does not know the password cannot complete the handshake.

use std::{
    io::{Read, Write},
    net::{Shutdown, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{anyhow, bail, ensure, Result};
use harbor_crypto::{
    noise::{Handshake, Transport, MAX_PLAINTEXT},
    Identity,
};

use crate::proto::{HOST_BUSY, HOST_READY};

/// Largest message a viewer accepts from a host.
pub const MAX_FRAME_MESSAGE: usize = 32 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn write_packet(stream: &mut TcpStream, data: &[u8]) -> Result<()> {
    let length = u16::try_from(data.len())?;
    let mut packet = Vec::with_capacity(data.len() + 2);
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(data);
    stream.write_all(&packet)?;
    Ok(())
}

fn read_packet(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let mut data = vec![0; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut data)?;
    Ok(data)
}

/// Sending half. Cloneable; messages from different threads never interleave.
#[derive(Clone)]
pub struct Sender {
    stream: Arc<Mutex<TcpStream>>,
    transport: Arc<Mutex<Transport>>,
}

impl Sender {
    /// Encrypt and send one message.
    pub fn send(&self, message: &[u8]) -> Result<()> {
        let mut data = u32::try_from(message.len())?.to_be_bytes().to_vec();
        data.extend_from_slice(message);
        let mut stream = self.stream.lock().map_err(|_| anyhow!("poisoned"))?;
        for chunk in data.chunks(MAX_PLAINTEXT) {
            let sealed = self
                .transport
                .lock()
                .map_err(|_| anyhow!("poisoned"))?
                .encrypt(chunk)?;
            write_packet(&mut stream, &sealed)?;
        }
        Ok(())
    }
}

/// Receiving half.
pub struct Receiver {
    stream: TcpStream,
    transport: Arc<Mutex<Transport>>,
}

impl Receiver {
    fn chunk(&mut self) -> Result<Vec<u8>> {
        let sealed = read_packet(&mut self.stream)?;
        let plain = self
            .transport
            .lock()
            .map_err(|_| anyhow!("poisoned"))?
            .decrypt(&sealed)?;
        Ok(plain)
    }

    /// Receive one message of at most `limit` bytes. Any error ends the session.
    pub fn receive(&mut self, limit: usize) -> Result<Vec<u8>> {
        let mut data = self.chunk()?;
        ensure!(data.len() >= 4, "short message");
        let length = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        ensure!(length <= limit, "message too large");
        data.drain(..4);
        while data.len() < length {
            let next = self.chunk()?;
            ensure!(!next.is_empty(), "empty chunk");
            data.extend_from_slice(&next);
        }
        ensure!(data.len() == length, "message length mismatch");
        Ok(data)
    }
}

fn split(stream: TcpStream, transport: Transport) -> Result<(Sender, Receiver)> {
    let transport = Arc::new(Mutex::new(transport));
    let sender = Sender {
        stream: Arc::new(Mutex::new(stream.try_clone()?)),
        transport: transport.clone(),
    };
    Ok((sender, Receiver { stream, transport }))
}

/// Close both directions, unblocking any thread that is reading or writing.
pub fn close(stream: &TcpStream) {
    let _ = stream.shutdown(Shutdown::Both);
}

/// Host side, on a freshly paired connection: tell the viewer to go ahead, then handshake.
pub fn host_handshake(
    mut stream: TcpStream,
    identity: &Identity,
    psk: &[u8; 32],
) -> Result<(Sender, Receiver)> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.write_all(&[HOST_READY])?;
    let mut handshake = Handshake::responder_psk(&identity.agreement_secret(), psk)?;
    handshake.read_message(&read_packet(&mut stream)?)?;
    write_packet(&mut stream, &handshake.write_message(b"")?)?;
    // Fails here when the viewer does not know the password.
    handshake.read_message(&read_packet(&mut stream)?)?;
    let (transport, _) = handshake.into_transport()?;
    stream.set_read_timeout(None)?;
    split(stream, transport)
}

/// Host side: tell a viewer we are already in a session, then hang up.
pub fn refuse_busy(mut stream: TcpStream) {
    let _ = stream.write_all(&[HOST_BUSY]);
    close(&stream);
}

/// Viewer side, on a freshly paired connection.
pub fn viewer_handshake(mut stream: TcpStream, psk: &[u8; 32]) -> Result<(Sender, Receiver)> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let mut first = [0u8; 1];
    stream
        .read_exact(&mut first)
        .map_err(|_| anyhow!("the other computer did not answer"))?;
    match first[0] {
        HOST_READY => {}
        HOST_BUSY => bail!("the other computer is already in a session"),
        _ => bail!("unexpected reply from the other computer"),
    }
    let identity = Identity::generate();
    let mut handshake = Handshake::initiator_psk(&identity.agreement_secret(), psk)?;
    write_packet(&mut stream, &handshake.write_message(b"")?)?;
    handshake.read_message(&read_packet(&mut stream)?)?;
    write_packet(&mut stream, &handshake.write_message(b"")?)?;
    let (transport, _) = handshake.into_transport()?;
    // The person at the host may take a while to press Allow, so no read timeout now.
    stream.set_read_timeout(None)?;
    split(stream, transport)
}

#[cfg(test)]
mod tests {
    use std::{net::TcpListener, thread};

    use super::*;

    fn pair(host_psk: [u8; 32], viewer_psk: [u8; 32]) -> (Result<()>, Result<()>) {
        let identity = Identity::generate();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let host = thread::spawn(move || -> Result<()> {
            let (stream, _) = listener.accept()?;
            let (sender, mut receiver) = host_handshake(stream, &identity, &host_psk)?;
            let big = receiver.receive(1 << 20)?;
            sender.send(&big)?;
            Ok(())
        });
        let viewer = (|| -> Result<()> {
            let (sender, mut receiver) =
                viewer_handshake(TcpStream::connect(address)?, &viewer_psk)?;
            let big: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
            sender.send(&big)?;
            ensure!(receiver.receive(1 << 20)? == big, "echo differs");
            Ok(())
        })();
        (host.join().unwrap(), viewer)
    }

    #[test]
    fn right_password_connects_and_large_messages_survive() {
        let (host, viewer) = pair([5; 32], [5; 32]);
        host.unwrap();
        viewer.unwrap();
    }

    #[test]
    fn wrong_password_is_refused_by_the_host() {
        let (host, viewer) = pair([5; 32], [6; 32]);
        assert!(host.is_err());
        assert!(viewer.is_err());
    }

    #[test]
    fn busy_host_says_so() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let host = thread::spawn(move || refuse_busy(listener.accept().unwrap().0));
        let error = viewer_handshake(TcpStream::connect(address).unwrap(), &[1; 32])
            .err()
            .unwrap();
        host.join().unwrap();
        assert!(error.to_string().contains("already in a session"));
    }
}
