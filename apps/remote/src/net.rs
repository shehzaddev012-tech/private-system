//! TCP keepalive on Sky Bridge's own connections, and abortive close for stuck ones.
//!
//! A second line of defence under the sessions' own silence limits: Windows itself probes
//! a connection that has gone quiet and fails it when the other end stopped answering.
//! Windows only probes while nothing it sent is waiting for an acknowledgement, so this
//! does not replace the application-level limits; it catches the quiet case they share.

use std::{ffi::c_void, mem, net::TcpStream, os::windows::io::AsRawSocket, ptr};

use anyhow::{bail, Result};
#[cfg(test)]
use windows_sys::Win32::Networking::WinSock::{getsockopt, SO_KEEPALIVE};
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, tcp_keepalive, WSAGetLastError, WSAIoctl, LINGER, SIO_KEEPALIVE_VALS, SOCKET,
    SOL_SOCKET as SOCKET_LEVEL, SO_LINGER,
};

/// Quiet time before the first probe.
pub const KEEPALIVE_IDLE_MS: u32 = 10_000;
/// Time between unanswered probes. Windows gives up after 10 of them (fixed since
/// Vista), so a dead quiet connection fails about 20 s after it went quiet.
pub const KEEPALIVE_INTERVAL_MS: u32 = 1_000;

/// Turn on keepalive with the timings above.
pub fn keepalive(stream: &TcpStream) -> Result<()> {
    let settings = tcp_keepalive {
        onoff: 1,
        keepalivetime: KEEPALIVE_IDLE_MS,
        keepaliveinterval: KEEPALIVE_INTERVAL_MS,
    };
    let mut returned = 0u32;
    // SAFETY: a live socket, and an input buffer of exactly the size stated; no output
    // buffer and no overlapped I/O.
    let result = unsafe {
        WSAIoctl(
            stream.as_raw_socket() as SOCKET,
            SIO_KEEPALIVE_VALS,
            ptr::from_ref(&settings).cast::<c_void>(),
            mem::size_of::<tcp_keepalive>() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
            None,
        )
    };
    if result != 0 {
        // SAFETY: no preconditions.
        bail!("could not turn on keepalive (error {})", unsafe {
            WSAGetLastError()
        });
    }
    Ok(())
}

/// Make closing this connection reset it at once instead of finishing politely.
///
/// For a connection whose network path stopped delivering: a normal close queues its
/// "finished" signal behind the data that is already stuck, so the other end (through the
/// hub, the viewer) would only learn of it from its own silence limit. A reset is sent
/// straight away, discarding the stuck data, which nobody wants any more. Takes effect
/// when the last handle to the connection is closed.
pub fn reset_on_close(stream: &TcpStream) -> Result<()> {
    let linger = LINGER {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: a live socket and an input buffer of exactly the size stated.
    let result = unsafe {
        setsockopt(
            stream.as_raw_socket() as SOCKET,
            SOCKET_LEVEL,
            SO_LINGER,
            ptr::from_ref(&linger).cast::<u8>(),
            mem::size_of::<LINGER>() as i32,
        )
    };
    if result != 0 {
        // SAFETY: no preconditions.
        bail!("could not set an abortive close (error {})", unsafe {
            WSAGetLastError()
        });
    }
    Ok(())
}

/// Whether Windows reports keepalive as on for this socket.
#[cfg(test)]
fn keepalive_enabled(stream: &TcpStream) -> bool {
    let mut value = 0u32;
    let mut size = mem::size_of::<u32>() as i32;
    // SAFETY: a live socket and an output buffer of the size stated.
    let result = unsafe {
        getsockopt(
            stream.as_raw_socket() as SOCKET,
            SOCKET_LEVEL,
            SO_KEEPALIVE,
            ptr::from_mut(&mut value).cast::<u8>(),
            &mut size,
        )
    };
    result == 0 && value != 0
}

#[cfg(test)]
mod tests {
    use std::{
        io::{ErrorKind, Read, Write},
        net::{Shutdown, TcpListener},
        time::Duration,
    };

    use super::*;

    #[test]
    fn keepalive_is_really_turned_on_and_shared_with_clones() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        assert!(!keepalive_enabled(&client), "off by default");
        keepalive(&client).unwrap();
        assert!(keepalive_enabled(&client));
        // It belongs to the connection, so handles cloned for other threads see it too
        // (unlike a read timeout, which on Windows belongs to one handle).
        assert!(keepalive_enabled(&client.try_clone().unwrap()));
        keepalive(&server).unwrap();
        assert!(keepalive_enabled(&server));
    }

    /// How a connection ends for a reader when the writer closes with data still stuck
    /// in its send queue (the reader has not taken any yet, like a stalled network path).
    fn end_seen_by_reader(reset: bool) -> std::result::Result<usize, ErrorKind> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut writer = server.try_clone().unwrap();
        if reset {
            reset_on_close(&writer).unwrap();
        }
        writer.set_nonblocking(true).unwrap();
        let block = vec![7u8; 64 * 1024];
        while writer.write(&block).is_ok() {}
        server.shutdown(Shutdown::Both).unwrap();
        drop(server);
        drop(writer);
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buffer = vec![0u8; 64 * 1024];
        let mut total = 0;
        loop {
            match client.read(&mut buffer) {
                Ok(0) => return Ok(total),
                Ok(n) => total += n,
                Err(error) => return Err(error.kind()),
            }
        }
    }

    /// With the abortive close the stuck data is thrown away and the reader is told at
    /// once; without it the reader gets everything and then a polite end.
    #[test]
    fn reset_on_close_does_not_wait_behind_stuck_data() {
        assert!(matches!(end_seen_by_reader(false), Ok(n) if n > 0));
        assert!(matches!(
            end_seen_by_reader(true),
            Err(ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted)
        ));
    }
}
