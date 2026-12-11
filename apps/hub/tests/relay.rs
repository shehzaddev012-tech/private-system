//! The hub, host client and viewer client talking over real sockets on loopback.

use std::{
    io::{Read, Write},
    net::TcpStream,
    thread,
};

use anyhow::Result;
use harbor_crypto::Identity;
use harbor_hub::{serve, Config};
use harbor_link::{
    channel::{self, Lane},
    client, password,
    proto::*,
};
use tokio::{net::TcpListener, runtime::Runtime};

struct TestHub {
    address: String,
    _runtime: Runtime,
    _data: tempfile::TempDir,
}

fn start(change: impl FnOnce(&mut Config)) -> TestHub {
    let runtime = Runtime::new().unwrap();
    let data = tempfile::tempdir().unwrap();
    let mut config = Config::new(data.path());
    change(&mut config);
    let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let address = listener.local_addr().unwrap().to_string();
    runtime.spawn(serve(listener, config));
    TestHub {
        address,
        _runtime: runtime,
        _data: data,
    }
}

/// Host side: wait for one viewer, then run the encrypted channel and echo one message.
fn host_once(
    hub: &str,
    mut link: client::HostLink,
    identity: Identity,
    psk: [u8; 32],
) -> thread::JoinHandle<Result<()>> {
    let hub = hub.to_string();
    thread::spawn(move || {
        let incoming = link.next_incoming(&|| false)?;
        let stream = client::accept(&hub, &incoming.ticket)?;
        let (sender, mut receiver, _) = channel::host_handshake(stream, &identity, &psk)?;
        let (lane, message) = receiver.receive()?;
        sender.send(lane, message)?;
        Ok(())
    })
}

fn view_and_echo(hub: &str, id: u32, psk: &[u8; 32]) -> Result<()> {
    let stream = client::view(hub, id)?;
    let (sender, mut receiver) = channel::viewer_handshake(stream, &Identity::generate(), psk)?;
    let payload: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
    sender.send(Lane::Bulk, payload.clone())?;
    let (_, received) = receiver.receive()?;
    assert_eq!(received, payload);
    Ok(())
}

#[test]
fn a_viewer_with_the_password_reaches_the_host_through_the_hub() {
    let hub = start(|_| {});
    let identity = Identity::generate();
    let link = client::register(&hub.address, &identity).unwrap();
    let id = link.id;
    let psk = password::psk(id, "ABCDEFGHJKLM").unwrap();
    let host = host_once(&hub.address, link, identity, *psk);
    view_and_echo(&hub.address, id, &psk).unwrap();
    host.join().unwrap().unwrap();
}

#[test]
fn a_wrong_password_never_gets_a_session() {
    let hub = start(|_| {});
    let identity = Identity::generate();
    let link = client::register(&hub.address, &identity).unwrap();
    let id = link.id;
    let host = host_once(
        &hub.address,
        link,
        identity,
        *password::psk(id, "ABCDEFGHJKLM").unwrap(),
    );
    let wrong = password::psk(id, "ABCDEFGHJKLN").unwrap();
    assert!(view_and_echo(&hub.address, id, &wrong).is_err());
    assert!(host.join().unwrap().is_err());
}

#[test]
fn unknown_and_offline_ids_look_the_same() {
    let hub = start(|_| {});
    let error = client::view(&hub.address, 123_456_789).unwrap_err();
    assert!(error.to_string().contains("not online"));
    let identity = Identity::generate();
    let id = client::register(&hub.address, &identity).unwrap().id;
    // The registration connection was dropped, so the host is now offline.
    thread::sleep(std::time::Duration::from_millis(200));
    let error = client::view(&hub.address, id).unwrap_err();
    assert!(error.to_string().contains("not online"));
}

#[test]
fn a_host_keeps_its_id_and_ids_differ_between_hosts() {
    let hub = start(|_| {});
    let first = Identity::generate();
    let a = client::register(&hub.address, &first).unwrap().id;
    let again = client::register(&hub.address, &first).unwrap().id;
    let b = client::register(&hub.address, &Identity::generate())
        .unwrap()
        .id;
    assert_eq!(a, again);
    assert_ne!(a, b);
}

#[test]
fn registering_without_the_key_is_denied() {
    let hub = start(|_| {});
    let mut stream = TcpStream::connect(&hub.address).unwrap();
    let victim = Identity::generate();
    let mut hello = vec![OP_HOST];
    hello.extend_from_slice(victim.public().signing.as_bytes());
    stream.write_all(&hello).unwrap();
    let mut nonce = [0u8; 32];
    stream.read_exact(&mut nonce).unwrap();
    // Signed by somebody else.
    let forged = Identity::generate().sign(&register_message(&nonce));
    stream.write_all(&forged).unwrap();
    let mut status = [0u8];
    stream.read_exact(&mut status).unwrap();
    assert_eq!(status[0], STATUS_DENIED);
}

#[test]
fn too_many_requests_from_one_address_are_refused() {
    let hub = start(|c| c.view_per_minute = 3);
    for _ in 0..3 {
        let error = client::view(&hub.address, 123_456_789).unwrap_err();
        assert!(error.to_string().contains("not online"));
    }
    let error = client::view(&hub.address, 123_456_789).unwrap_err();
    assert!(error.to_string().contains("too many attempts"), "{error}");
}

#[test]
fn new_ids_are_limited_per_address() {
    let hub = start(|c| c.new_ids_per_hour = 2);
    client::register(&hub.address, &Identity::generate()).unwrap();
    client::register(&hub.address, &Identity::generate()).unwrap();
    let error = client::register(&hub.address, &Identity::generate())
        .err()
        .unwrap();
    assert!(error.to_string().contains("busy"), "{error}");
}
