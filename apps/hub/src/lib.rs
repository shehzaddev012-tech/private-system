//! The Harbor hub.
//!
//! Hosts register with a public key and are given a nine-digit id. A viewer names an id;
//! the hub tells that host, the host opens a second connection, and the hub joins the two
//! sockets. Everything after that is end-to-end encrypted between host and viewer, so the
//! hub learns who connected to whom and when, never what was said or shown.

mod limits;
mod registry;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use anyhow::Result;
use harbor_crypto::{identity, random};
use harbor_link::proto::*;
use harbor_proto::Key32;
use limits::{ConnectionCount, RateLimit};
use registry::{Lookup, Registry};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpListener, TcpStream,
    },
    sync::{mpsc, Semaphore},
    time::{sleep, timeout},
};

const STEP_TIMEOUT: Duration = Duration::from_secs(10);
const HOST_IDLE: Duration = Duration::from_secs(70);
const TICKET_LIFE: Duration = Duration::from_secs(30);
const SESSION_IDLE: Duration = Duration::from_secs(180);
const MAX_PENDING_PER_HOST: usize = 4;

/// Hub settings.
pub struct Config {
    /// Where `hosts.txt` lives.
    pub data_dir: PathBuf,
    /// Most ids ever handed out.
    pub max_hosts: usize,
    /// Most simultaneous connections.
    pub max_connections: usize,
    /// Most simultaneous connections from one address.
    pub max_per_ip: usize,
    /// Viewer requests per minute per address.
    pub view_per_minute: u32,
    /// New ids per hour per address.
    pub new_ids_per_hour: u32,
}

impl Config {
    /// Sensible limits for a small team or a small SaaS on one VPS.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            max_hosts: 200_000,
            max_connections: 20_000,
            max_per_ip: 256,
            view_per_minute: 30,
            new_ids_per_hour: 20,
        }
    }
}

struct OnlineHost {
    incoming: mpsc::Sender<[u8; 32]>,
    generation: u64,
}

struct Pending {
    viewer: TcpStream,
    host_id: u32,
}

struct Hub {
    registry: Mutex<Registry>,
    online: Mutex<HashMap<u32, OnlineHost>>,
    pending: Mutex<HashMap<[u8; 16], Pending>>,
    generation: AtomicU64,
    sessions: AtomicUsize,
    view_limit: RateLimit,
    new_id_limit: RateLimit,
    per_ip: ConnectionCount,
    total: Arc<Semaphore>,
    started: Instant,
}

/// Accept connections on `listener` forever.
pub async fn serve(listener: TcpListener, config: Config) -> Result<()> {
    let hub = Arc::new(Hub {
        registry: Mutex::new(Registry::open(&config.data_dir, config.max_hosts)?),
        online: Mutex::default(),
        pending: Mutex::default(),
        generation: AtomicU64::new(0),
        sessions: AtomicUsize::new(0),
        view_limit: RateLimit::new(config.view_per_minute, Duration::from_secs(60)),
        new_id_limit: RateLimit::new(config.new_ids_per_hour, Duration::from_secs(3600)),
        per_ip: ConnectionCount::new(config.max_per_ip),
        total: Arc::new(Semaphore::new(config.max_connections)),
        started: Instant::now(),
    });
    tracing::info!(address = %listener.local_addr()?, "hub listening");
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(%error, "accept failed");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = hub.total.clone().try_acquire_owned() else {
            continue;
        };
        let Some(slot) = hub.per_ip.take(peer.ip()) else {
            continue;
        };
        let hub = hub.clone();
        tokio::spawn(async move {
            let _guards = (permit, slot);
            if let Err(error) = handle(hub, stream, peer).await {
                tracing::debug!(%peer, %error, "connection ended");
            }
        });
    }
}

async fn read_exact<const N: usize>(stream: &mut TcpStream) -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    timeout(STEP_TIMEOUT, stream.read_exact(&mut buf)).await??;
    Ok(buf)
}

async fn handle(hub: Arc<Hub>, mut stream: TcpStream, peer: SocketAddr) -> Result<()> {
    stream.set_nodelay(true)?;
    let [op] = read_exact::<1>(&mut stream).await?;
    match op {
        OP_HOST => host(hub, stream, peer.ip()).await,
        OP_VIEW => view(hub, stream, peer.ip()).await,
        OP_ACCEPT => accept(hub, stream).await,
        _ => Ok(()),
    }
}

async fn host(hub: Arc<Hub>, mut stream: TcpStream, ip: IpAddr) -> Result<()> {
    let key = read_exact::<32>(&mut stream).await?;
    let nonce = random::bytes::<32>();
    stream.write_all(&nonce).await?;
    let signature = read_exact::<64>(&mut stream).await?;
    if identity::verify(&Key32(key), &register_message(&nonce), &signature).is_err() {
        stream.write_all(&[STATUS_DENIED]).await?;
        return Ok(());
    }
    // A key that is already known never counts against the new-id limit.
    let known = {
        let mut registry = hub.registry.lock().unwrap();
        matches!(registry.lookup(key, false)?, Lookup::Known(_))
    };
    let may_create = known || hub.new_id_limit.allow(ip);
    let outcome = {
        let mut registry = hub.registry.lock().unwrap();
        registry.lookup(key, may_create)
    };
    let id = match outcome? {
        Lookup::Known(id) => id,
        Lookup::Created(id) => {
            tracing::info!(id, "new host registered");
            id
        }
        Lookup::Full => {
            stream.write_all(&[STATUS_BUSY]).await?;
            return Ok(());
        }
    };
    let (tx, mut rx) = mpsc::channel::<[u8; 32]>(8);
    let generation = hub.generation.fetch_add(1, Ordering::SeqCst);
    // A newer connection from the same host replaces the old one (whose channel then closes).
    hub.online.lock().unwrap().insert(
        id,
        OnlineHost {
            incoming: tx,
            generation,
        },
    );
    let mut reply = vec![STATUS_OK];
    reply.extend_from_slice(&id.to_be_bytes());
    let result = hold_host(&mut stream, &mut rx, &reply).await;
    let mut online = hub.online.lock().unwrap();
    if online.get(&id).is_some_and(|h| h.generation == generation) {
        online.remove(&id);
    }
    result
}

async fn hold_host(
    stream: &mut TcpStream,
    rx: &mut mpsc::Receiver<[u8; 32]>,
    reply: &[u8],
) -> Result<()> {
    stream.write_all(reply).await?;
    let (mut reader, mut writer) = stream.split();
    let mut byte = [0u8; 1];
    loop {
        tokio::select! {
            message = rx.recv() => {
                let Some(body) = message else { return Ok(()) };
                let mut frame = vec![MSG_INCOMING];
                frame.extend_from_slice(&body);
                writer.write_all(&frame).await?;
            }
            read = timeout(HOST_IDLE, reader.read(&mut byte)) => {
                match read {
                    Ok(Ok(1)) => {}
                    _ => return Ok(()),
                }
            }
        }
    }
}

fn mapped(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

async fn view(hub: Arc<Hub>, mut stream: TcpStream, ip: IpAddr) -> Result<()> {
    let id = u32::from_be_bytes(read_exact::<4>(&mut stream).await?);
    if !hub.view_limit.allow(ip) {
        stream.write_all(&[STATUS_BUSY]).await?;
        return Ok(());
    }
    let incoming = hub
        .online
        .lock()
        .unwrap()
        .get(&id)
        .map(|host| host.incoming.clone());
    let Some(incoming) = incoming else {
        stream.write_all(&[STATUS_OFFLINE]).await?;
        return Ok(());
    };
    let crowded = hub
        .pending
        .lock()
        .unwrap()
        .values()
        .filter(|p| p.host_id == id)
        .count()
        >= MAX_PENDING_PER_HOST;
    if crowded {
        stream.write_all(&[STATUS_BUSY]).await?;
        return Ok(());
    }
    stream.write_all(&[STATUS_OK]).await?;
    let ticket = random::bytes::<16>();
    hub.pending.lock().unwrap().insert(
        ticket,
        Pending {
            viewer: stream,
            host_id: id,
        },
    );
    let mut body = [0u8; 32];
    body[..16].copy_from_slice(&ticket);
    body[16..].copy_from_slice(&mapped(ip));
    if incoming.try_send(body).is_err() {
        hub.pending.lock().unwrap().remove(&ticket);
        return Ok(());
    }
    tracing::info!(host = id, viewer = %ip, "connection requested");
    // If the host never answers, dropping the parked socket tells the viewer.
    let expiring = hub.clone();
    tokio::spawn(async move {
        sleep(TICKET_LIFE).await;
        expiring.pending.lock().unwrap().remove(&ticket);
    });
    Ok(())
}

async fn accept(hub: Arc<Hub>, mut host_stream: TcpStream) -> Result<()> {
    let ticket = read_exact::<16>(&mut host_stream).await?;
    let Some(pending) = hub.pending.lock().unwrap().remove(&ticket) else {
        return Ok(());
    };
    let mut viewer = pending.viewer;
    viewer.write_all(&[PAIRED]).await?;
    host_stream.write_all(&[PAIRED]).await?;
    hub.sessions.fetch_add(1, Ordering::SeqCst);
    tracing::info!(host = pending.host_id, "session started");
    let started = Instant::now();
    pipe(viewer, host_stream, hub.started).await;
    hub.sessions.fetch_sub(1, Ordering::SeqCst);
    tracing::info!(
        host = pending.host_id,
        seconds = started.elapsed().as_secs(),
        "session ended"
    );
    Ok(())
}

/// Copy both ways until either side closes or nothing moves for [`SESSION_IDLE`].
async fn pipe(a: TcpStream, b: TcpStream, epoch: Instant) {
    let (ar, aw) = a.into_split();
    let (br, bw) = b.into_split();
    let last = Arc::new(AtomicU64::new(epoch.elapsed().as_secs()));
    tokio::select! {
        _ = copy(ar, bw, last.clone(), epoch) => {}
        _ = copy(br, aw, last.clone(), epoch) => {}
        _ = idle(last, epoch) => {}
    }
}

async fn copy(
    mut from: OwnedReadHalf,
    mut to: OwnedWriteHalf,
    last: Arc<AtomicU64>,
    epoch: Instant,
) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match from.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                last.store(epoch.elapsed().as_secs(), Ordering::Relaxed);
                if to.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        }
    }
}

async fn idle(last: Arc<AtomicU64>, epoch: Instant) {
    loop {
        sleep(Duration::from_secs(15)).await;
        let quiet = epoch.elapsed().as_secs() - last.load(Ordering::Relaxed);
        if quiet >= SESSION_IDLE.as_secs() {
            return;
        }
    }
}
