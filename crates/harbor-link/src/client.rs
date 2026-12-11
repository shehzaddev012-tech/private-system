//! Blocking client side of the hub protocol.

use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};

use anyhow::{anyhow, bail, ensure, Context, Result};
use harbor_crypto::Identity;

use crate::proto::*;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a viewer waits for the host to pick up.
const PAIR_TIMEOUT: Duration = Duration::from_secs(30);
/// Poll interval; a ping goes out every fourth quiet tick (20 s).
const TICK: Duration = Duration::from_secs(5);

fn connect(hub: &str) -> Result<TcpStream> {
    let address = with_default_port(hub);
    let target = address
        .to_socket_addrs()
        .with_context(|| format!("unknown server address {hub}"))?
        .next()
        .ok_or_else(|| anyhow!("unknown server address {hub}"))?;
    let stream = TcpStream::connect_timeout(&target, CONNECT_TIMEOUT)
        .with_context(|| format!("could not reach the server at {address}"))?;
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(REPLY_TIMEOUT))?;
    Ok(stream)
}

fn read_byte(stream: &mut TcpStream, timeout: Duration) -> Result<u8> {
    stream.set_read_timeout(Some(timeout))?;
    let mut byte = [0];
    stream
        .read_exact(&mut byte)
        .context("the server did not answer")?;
    Ok(byte[0])
}

/// A connected, registered host waiting for viewers.
pub struct HostLink {
    stream: TcpStream,
    /// The nine-digit id viewers type.
    pub id: u32,
}

/// Somebody wants to connect.
#[derive(Debug, Clone, Copy)]
pub struct Incoming {
    /// Pass to [`accept`].
    pub ticket: [u8; 16],
    /// The viewer's address as the hub saw it (IPv4-mapped when IPv4).
    pub viewer_ip: [u8; 16],
}

impl Incoming {
    /// The viewer's address for showing to a person.
    pub fn viewer_ip_text(&self) -> String {
        let ip = std::net::Ipv6Addr::from(self.viewer_ip);
        ip.to_ipv4_mapped()
            .map_or_else(|| ip.to_string(), |v4| v4.to_string())
    }
}

/// Register with the hub and prove ownership of `identity`.
pub fn register(hub: &str, identity: &Identity) -> Result<HostLink> {
    let mut stream = connect(hub)?;
    let mut hello = vec![OP_HOST];
    hello.extend_from_slice(identity.public().signing.as_bytes());
    stream.write_all(&hello)?;
    stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
    let mut nonce = [0u8; 32];
    stream
        .read_exact(&mut nonce)
        .context("the server did not answer")?;
    let answer = identity.sign(&register_message(&nonce)).to_vec();
    stream.write_all(&answer)?;
    let status = read_byte(&mut stream, REPLY_TIMEOUT)?;
    match status {
        STATUS_OK => {}
        STATUS_BUSY => bail!("the server is busy, try again later"),
        _ => bail!("the server refused this computer"),
    }
    let mut id = [0u8; 4];
    stream.read_exact(&mut id).context("the server hung up")?;
    let id = u32::from_be_bytes(id);
    ensure!((ID_MIN..=ID_MAX).contains(&id), "the server sent a bad id");
    Ok(HostLink { stream, id })
}

impl HostLink {
    /// Block until a viewer asks for this host, keeping the connection alive meanwhile.
    /// `stop` is polled every few seconds; when it returns true this gives up.
    pub fn next_incoming(&mut self, stop: &dyn Fn() -> bool) -> Result<Incoming> {
        let mut quiet_ticks = 0u32;
        loop {
            if stop() {
                bail!("stopped");
            }
            self.stream.set_read_timeout(Some(TICK))?;
            let mut kind = [0u8];
            match self.stream.read_exact(&mut kind) {
                Ok(()) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    quiet_ticks += 1;
                    if quiet_ticks.is_multiple_of(4) {
                        self.stream
                            .write_all(&[MSG_PING])
                            .context("lost the connection to the server")?;
                    }
                    continue;
                }
                Err(e) => return Err(anyhow!(e).context("lost the connection to the server")),
            }
            ensure!(
                kind[0] == MSG_INCOMING,
                "unexpected message from the server"
            );
            self.stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
            let mut body = [0u8; 32];
            self.stream.read_exact(&mut body)?;
            let mut incoming = Incoming {
                ticket: [0; 16],
                viewer_ip: [0; 16],
            };
            incoming.ticket.copy_from_slice(&body[..16]);
            incoming.viewer_ip.copy_from_slice(&body[16..]);
            return Ok(incoming);
        }
    }
}

/// Host: answer a ticket. Returns the connection already joined to the viewer.
pub fn accept(hub: &str, ticket: &[u8; 16]) -> Result<TcpStream> {
    let mut stream = connect(hub)?;
    let mut hello = vec![OP_ACCEPT];
    hello.extend_from_slice(ticket);
    stream.write_all(&hello)?;
    ensure!(
        read_byte(&mut stream, REPLY_TIMEOUT)? == PAIRED,
        "the viewer is no longer waiting"
    );
    Ok(stream)
}

/// Viewer: ask the hub for host `id`. Returns the connection once the host has answered.
pub fn view(hub: &str, id: u32) -> Result<TcpStream> {
    let mut stream = connect(hub)?;
    let mut hello = vec![OP_VIEW];
    hello.extend_from_slice(&id.to_be_bytes());
    stream.write_all(&hello)?;
    match read_byte(&mut stream, REPLY_TIMEOUT)? {
        STATUS_OK => {}
        STATUS_OFFLINE => {
            bail!("that ID is not online (check the ID, and that Sky Bridge is open there)")
        }
        STATUS_BUSY => bail!("too many attempts, wait a minute and try again"),
        _ => bail!("the server refused the request"),
    }
    ensure!(
        read_byte(&mut stream, PAIR_TIMEOUT)? == PAIRED,
        "the other computer did not answer"
    );
    Ok(stream)
}
