//! The end-to-end encrypted channel between viewer and host.
//!
//! Runs inside the connection the hub joins, so the hub only ever sees ciphertext. Both
//! sides derive a pre-shared key from the host's password; a hub (or anyone else) in the
//! middle that does not know the password cannot complete the handshake.
//!
//! # Lanes and latency
//!
//! Everything shares one TCP connection, which on a slow link is the problem: a mouse
//! click or 20 ms of sound queued behind a 200 KB screen frame waits for that frame. So
//! messages travel in [`Lane`]s with strict priority, large messages are cut into
//! [`CHUNK`]-sized pieces that the writer interleaves, and the two flow-controlled lanes
//! ([`Lane::Media`], [`Lane::Bulk`]) may only have about one bandwidth-delay product of
//! data on the way at a time. The receiver acknowledges those bytes; from the
//! acknowledgements the sender estimates bottleneck bandwidth and minimum round-trip time
//! (in the spirit of BBR) and sizes its window to keep the link full without building a
//! queue in front of the urgent lanes. Without this, every buffer between the two
//! computers fills with screen data and input lags by seconds.
//!
//! # Wire format
//!
//! Each Noise transport message carries one chunk: `lane[1] flags[1] data`. Bit 0 of
//! `flags` marks the last chunk of a message. Lane `0x7F` is internal: its data is the
//! receiver's running total of flow-controlled bytes received (`u64`, big-endian).

use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::{Shutdown, TcpStream},
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, ensure, Result};
use harbor_crypto::{
    noise::{Handshake, Transport},
    Identity,
};

use crate::proto::{HOST_BUSY, HOST_READY};

/// Largest screen message a viewer accepts from a host.
pub const MAX_FRAME_MESSAGE: usize = 32 * 1024 * 1024;
/// Largest piece of a message written at once. The actual size follows the measured
/// bandwidth (about 8 ms of data, at least 1 KB), which bounds how long an urgent message
/// can wait behind a piece already on the wire.
pub const CHUNK: usize = 16 * 1024;
const MIN_CHUNK: usize = 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const LAST: u8 = 1;
const FLOW_LANE: u8 = 0x7F;
/// Unsent audio messages kept before the oldest is dropped (about 160 ms of 20 ms packets).
const MAX_QUEUED_AUDIO: usize = 8;

/// Message classes, highest priority first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Lane {
    /// Input, control and status messages. Never dropped, always first.
    Control = 0,
    /// Real-time audio. When the link cannot keep up the oldest unsent packet is dropped,
    /// which keeps audio current instead of ever later.
    Audio = 1,
    /// Self-contained media such as camera frames. Only the newest unsent one is kept.
    /// Flow-controlled.
    Media = 2,
    /// Large ordered data such as screen updates. Never dropped. Flow-controlled.
    Bulk = 3,
}

impl Lane {
    const ALL: [Lane; 4] = [Lane::Control, Lane::Audio, Lane::Media, Lane::Bulk];

    fn index(self) -> usize {
        self as usize
    }

    fn from_byte(byte: u8) -> Result<Self> {
        Self::ALL
            .get(usize::from(byte))
            .copied()
            .ok_or_else(|| anyhow!("unknown lane {byte}"))
    }

    fn flow_controlled(self) -> bool {
        matches!(self, Lane::Media | Lane::Bulk)
    }
}

/// What the sender currently knows about the link.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinkStats {
    /// Estimated bottleneck bandwidth in bytes per second (0 until measured).
    pub bandwidth: f64,
    /// Smallest recent round-trip time (zero until measured).
    pub min_rtt: Duration,
    /// Flow-controlled bytes sent but not yet acknowledged.
    pub in_flight: u64,
    /// Current limit on [`LinkStats::in_flight`].
    pub window: u64,
    /// Bytes waiting in the bulk lane.
    pub queued_bulk: usize,
}

/// Window control and link estimates for the flow-controlled lanes.
struct Flow {
    sent: u64,
    acked: u64,
    window: u64,
    /// (offset after this send, when) for RTT samples.
    sends: VecDeque<(u64, Instant)>,
    /// (when, acked total) for delivery-rate samples.
    deliveries: VecDeque<(Instant, u64)>,
    /// Recent bandwidth samples (when, bytes/s), for reporting.
    bandwidth: VecDeque<(Instant, f64)>,
    /// Recent RTT samples; their minimum is the base (empty-queue) RTT.
    rtts: VecDeque<(Instant, Duration)>,
    /// Smoothed RTT in seconds (0 until measured).
    srtt: f64,
}

/// Queueing delay the window aims for. Small enough that audio and input barely notice
/// it, large enough to keep the link busy despite timing noise.
pub const TARGET_QUEUE_DELAY: Duration = Duration::from_millis(30);
/// Largest change of the window per round trip, as a fraction of it.
const GAIN: f64 = 0.15;
const MIN_WINDOW: u64 = 8 * 1024;
const START_WINDOW: u64 = 32 * 1024;
const MAX_WINDOW: u64 = 16 * 1024 * 1024;
const RTT_SPAN: Duration = Duration::from_secs(30);
const BANDWIDTH_SPAN: Duration = Duration::from_secs(5);

impl Flow {
    fn new() -> Self {
        Self {
            sent: 0,
            acked: 0,
            window: START_WINDOW,
            sends: VecDeque::new(),
            deliveries: VecDeque::new(),
            bandwidth: VecDeque::new(),
            rtts: VecDeque::new(),
            srtt: 0.0,
        }
    }

    fn can_send(&self) -> bool {
        self.sent - self.acked < self.window
    }

    /// Piece size for the current link speed.
    fn chunk_size(&self) -> usize {
        let bandwidth = self.bandwidth_estimate();
        if bandwidth <= 0.0 {
            2 * MIN_CHUNK
        } else {
            ((bandwidth * 0.008) as usize).clamp(MIN_CHUNK, CHUNK)
        }
    }

    fn on_sent(&mut self, bytes: usize, now: Instant) {
        self.sent += bytes as u64;
        self.sends.push_back((self.sent, now));
    }

    /// Recent delivery rate in bytes per second (0 until measured).
    fn bandwidth_estimate(&self) -> f64 {
        self.bandwidth.iter().map(|(_, b)| *b).fold(0.0, f64::max)
    }

    /// Smallest RTT seen recently.
    fn rtt_estimate(&self) -> Option<Duration> {
        self.rtts.iter().map(|(_, r)| *r).min()
    }

    fn on_ack(&mut self, total: u64, now: Instant) {
        if total <= self.acked || total > self.sent {
            return;
        }
        let in_flight_before = self.sent - self.acked;
        let newly_acked = total - self.acked;
        let mut sample = None;
        while let Some(&(offset, when)) = self.sends.front() {
            if offset > total {
                break;
            }
            self.sends.pop_front();
            sample = Some(now - when);
        }
        self.acked = total;
        if let Some(rtt) = sample {
            self.rtts.push_back((now, rtt));
            self.srtt = if self.srtt == 0.0 {
                rtt.as_secs_f64()
            } else {
                0.875 * self.srtt + 0.125 * rtt.as_secs_f64()
            };
        }
        while self.rtts.len() > 1
            && self
                .rtts
                .front()
                .is_some_and(|(t, _)| now.duration_since(*t) > RTT_SPAN)
        {
            self.rtts.pop_front();
        }

        // Delivery rate over at least a quarter second, so bursty acknowledgements do not
        // inflate it.
        self.deliveries.push_back((now, total));
        while self.deliveries.len() > 2
            && self
                .deliveries
                .get(1)
                .is_some_and(|(t, _)| now.duration_since(*t) >= Duration::from_millis(250))
        {
            self.deliveries.pop_front();
        }
        if let Some(&(first_time, first_total)) = self.deliveries.front() {
            let span = now.duration_since(first_time).as_secs_f64();
            if span >= 0.25 {
                self.bandwidth
                    .push_back((now, (total - first_total) as f64 / span));
            }
        }
        while self
            .bandwidth
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > BANDWIDTH_SPAN)
        {
            self.bandwidth.pop_front();
        }

        let (Some(_), Some(base)) = (sample, self.rtt_estimate()) else {
            return;
        };
        // "Standing" RTT: the smallest sample over the last half round trip, which filters
        // out jitter (Wi-Fi, timers) that is not a queue.
        let span = Duration::from_secs_f64((self.srtt / 2.0).max(0.03));
        let standing = self
            .rtts
            .iter()
            .rev()
            .take_while(|(t, _)| now.duration_since(*t) <= span)
            .map(|(_, r)| *r)
            .min()
            .unwrap_or(base);
        let queueing = standing.saturating_sub(base).as_secs_f64();
        let target = TARGET_QUEUE_DELAY.as_secs_f64();
        let off_target = ((target - queueing) / target).clamp(-1.0, 1.0);
        // Growing a window that is not being used would only allow a burst later.
        if off_target > 0.0 && in_flight_before * 2 < self.window {
            return;
        }
        // Gentle steps keep it stable despite a full round trip of feedback delay.
        let change = GAIN * off_target * newly_acked as f64;
        let window = (self.window as f64 + change).max(0.0) as u64;
        self.window = window.clamp(MIN_WINDOW, MAX_WINDOW);
    }
}

struct Queues {
    lanes: [VecDeque<Vec<u8>>; 4],
    /// Bytes of each lane's front message already written.
    progress: [usize; 4],
    /// Acknowledgement to send to the peer.
    pending_ack: Option<u64>,
    closed: bool,
    flow: Flow,
}

struct Link {
    queues: Mutex<Queues>,
    wake: Condvar,
    transport: Mutex<Transport>,
}

impl Link {
    fn close(&self) {
        if let Ok(mut queues) = self.queues.lock() {
            queues.closed = true;
        }
        self.wake.notify_all();
    }

    fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>> {
        self.transport
            .lock()
            .map_err(|_| anyhow!("poisoned"))?
            .encrypt(plain)
            .map_err(Into::into)
    }

    fn decrypt(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        self.transport
            .lock()
            .map_err(|_| anyhow!("poisoned"))?
            .decrypt(sealed)
            .map_err(Into::into)
    }
}

/// Picks the next chunk to write, waiting until there is one. `None` once closed.
fn next_chunk(link: &Link) -> Option<Vec<u8>> {
    let mut queues = link.queues.lock().ok()?;
    loop {
        if queues.closed {
            return None;
        }
        if let Some(total) = queues.pending_ack.take() {
            let mut chunk = vec![FLOW_LANE, LAST];
            chunk.extend_from_slice(&total.to_be_bytes());
            return Some(chunk);
        }
        let can_flow = queues.flow.can_send();
        let lane = Lane::ALL.into_iter().find(|lane| {
            !queues.lanes[lane.index()].is_empty() && (!lane.flow_controlled() || can_flow)
        });
        if let Some(lane) = lane {
            let index = lane.index();
            let start = queues.progress[index];
            let size = queues.flow.chunk_size();
            let (data, last) = {
                let message = &queues.lanes[index][0];
                let end = (start + size).min(message.len());
                (message[start..end].to_vec(), end == message.len())
            };
            if last {
                queues.lanes[index].pop_front();
                queues.progress[index] = 0;
            } else {
                queues.progress[index] = start + data.len();
            }
            if lane.flow_controlled() {
                queues.flow.on_sent(data.len(), Instant::now());
            }
            let mut chunk = Vec::with_capacity(data.len() + 2);
            chunk.push(lane as u8);
            chunk.push(if last { LAST } else { 0 });
            chunk.extend_from_slice(&data);
            return Some(chunk);
        }
        queues = link.wake.wait(queues).ok()?;
    }
}

fn writer(link: Arc<Link>, mut stream: TcpStream) {
    while let Some(chunk) = next_chunk(&link) {
        let sent = link
            .encrypt(&chunk)
            .and_then(|sealed| write_packet(&mut stream, &sealed));
        if sent.is_err() {
            break;
        }
    }
    link.close();
    let _ = stream.shutdown(Shutdown::Both);
}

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

/// Add `message` to its lane, dropping stale audio or media that has not started yet.
fn enqueue(queues: &mut Queues, lane: Lane, message: Vec<u8>) {
    let index = lane.index();
    // Index of the first message not yet partly written; earlier ones must finish.
    let first_unsent = usize::from(queues.progress[index] > 0);
    match lane {
        Lane::Audio => {
            while queues.lanes[index].len() >= MAX_QUEUED_AUDIO + first_unsent {
                queues.lanes[index].remove(first_unsent);
            }
        }
        Lane::Media => queues.lanes[index].truncate(first_unsent),
        Lane::Control | Lane::Bulk => {}
    }
    queues.lanes[index].push_back(message);
}

/// Sending half. Cheap to clone; a background thread does the writing.
#[derive(Clone)]
pub struct Sender {
    link: Arc<Link>,
}

impl Sender {
    /// Queue `message` on `lane`. Fails once the connection is closed.
    pub fn send(&self, lane: Lane, message: Vec<u8>) -> Result<()> {
        let mut queues = self.link.queues.lock().map_err(|_| anyhow!("poisoned"))?;
        ensure!(!queues.closed, "the connection is closed");
        enqueue(&mut queues, lane, message);
        drop(queues);
        self.link.wake.notify_all();
        Ok(())
    }

    /// Current link estimates.
    pub fn stats(&self) -> LinkStats {
        let Ok(queues) = self.link.queues.lock() else {
            return LinkStats::default();
        };
        let flow = &queues.flow;
        LinkStats {
            bandwidth: flow.bandwidth_estimate(),
            min_rtt: flow.rtt_estimate().unwrap_or_default(),
            in_flight: flow.sent - flow.acked,
            window: flow.window,
            queued_bulk: queues.lanes[Lane::Bulk.index()]
                .iter()
                .map(Vec::len)
                .sum::<usize>()
                - queues.progress[Lane::Bulk.index()],
        }
    }

    /// Messages waiting on `lane` (including one partly written).
    pub fn queued(&self, lane: Lane) -> usize {
        self.link
            .queues
            .lock()
            .map(|q| q.lanes[lane.index()].len())
            .unwrap_or(0)
    }

    /// Stop the writer; queued messages are discarded.
    pub fn shutdown(&self) {
        self.link.close();
    }
}

/// Receiving half. It must be read continuously (one thread looping on
/// [`Receiver::receive`]): acknowledgements from the peer are processed there, and without
/// them the flow-controlled lanes of the local [`Sender`] stop.
pub struct Receiver {
    stream: TcpStream,
    link: Arc<Link>,
    partial: [Vec<u8>; 4],
    limits: [usize; 4],
    flow_received: u64,
}

impl Receiver {
    /// Refuse messages on `lane` larger than `max` bytes (0 forbids the lane).
    pub fn set_limit(&mut self, lane: Lane, max: usize) {
        self.limits[lane.index()] = max;
    }

    /// The next complete message on any lane. Any error ends the session.
    pub fn receive(&mut self) -> Result<(Lane, Vec<u8>)> {
        let result = self.receive_inner();
        if result.is_err() {
            self.link.close();
        }
        result
    }

    fn receive_inner(&mut self) -> Result<(Lane, Vec<u8>)> {
        loop {
            let sealed = read_packet(&mut self.stream)?;
            let plain = self.link.decrypt(&sealed)?;
            ensure!(plain.len() >= 2, "short chunk");
            let (lane_byte, flags, data) = (plain[0], plain[1], &plain[2..]);
            if lane_byte == FLOW_LANE {
                let total: [u8; 8] = data.try_into().map_err(|_| anyhow!("bad ack"))?;
                let mut queues = self.link.queues.lock().map_err(|_| anyhow!("poisoned"))?;
                queues
                    .flow
                    .on_ack(u64::from_be_bytes(total), Instant::now());
                drop(queues);
                self.link.wake.notify_all();
                continue;
            }
            let lane = Lane::from_byte(lane_byte)?;
            let index = lane.index();
            ensure!(
                self.partial[index].len() + data.len() <= self.limits[index],
                "message too large on {lane:?}"
            );
            self.partial[index].extend_from_slice(data);
            if lane.flow_controlled() {
                self.flow_received += data.len() as u64;
                let mut queues = self.link.queues.lock().map_err(|_| anyhow!("poisoned"))?;
                queues.pending_ack = Some(self.flow_received);
                drop(queues);
                self.link.wake.notify_all();
            }
            if flags & LAST != 0 {
                return Ok((lane, std::mem::take(&mut self.partial[index])));
            }
        }
    }
}

fn split(stream: TcpStream, transport: Transport) -> Result<(Sender, Receiver)> {
    let link = Arc::new(Link {
        queues: Mutex::new(Queues {
            lanes: Default::default(),
            progress: [0; 4],
            pending_ack: None,
            closed: false,
            flow: Flow::new(),
        }),
        wake: Condvar::new(),
        transport: Mutex::new(transport),
    });
    let writer_stream = stream.try_clone()?;
    let writer_link = link.clone();
    thread::Builder::new()
        .name("helm-writer".into())
        .spawn(move || writer(writer_link, writer_stream))?;
    Ok((
        Sender { link: link.clone() },
        Receiver {
            stream,
            link,
            partial: Default::default(),
            limits: [64 * 1024, 16 * 1024, 2 * 1024 * 1024, MAX_FRAME_MESSAGE],
            flow_received: 0,
        },
    ))
}

/// Close both directions, unblocking any thread that is reading or writing.
pub fn close(stream: &TcpStream) {
    let _ = stream.shutdown(Shutdown::Both);
}

/// Host side, on a freshly paired connection: tell the viewer to go ahead, then handshake.
///
/// Also returns the viewer's static public key, which the handshake proved it holds the
/// private half of. A viewer that keeps the same key between runs can be recognised, and
/// remembered as approved, by that key.
pub fn host_handshake(
    mut stream: TcpStream,
    identity: &Identity,
    psk: &[u8; 32],
) -> Result<(Sender, Receiver, [u8; 32])> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.write_all(&[HOST_READY])?;
    let mut handshake = Handshake::responder_psk(&identity.agreement_secret(), psk)?;
    handshake.read_message(&read_packet(&mut stream)?)?;
    write_packet(&mut stream, &handshake.write_message(b"")?)?;
    // Fails here when the viewer does not know the password.
    handshake.read_message(&read_packet(&mut stream)?)?;
    let (transport, viewer_key) = handshake.into_transport()?;
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    let (sender, receiver) = split(stream, transport)?;
    Ok((sender, receiver, *viewer_key.as_bytes()))
}

/// Host side: tell a viewer we are already in a session, then hang up.
pub fn refuse_busy(mut stream: TcpStream) {
    let _ = stream.write_all(&[HOST_BUSY]);
    close(&stream);
}

/// Viewer side, on a freshly paired connection. `identity` is this computer's own key: the
/// host learns its public half and may remember it as approved for next time.
pub fn viewer_handshake(
    mut stream: TcpStream,
    identity: &Identity,
    psk: &[u8; 32],
) -> Result<(Sender, Receiver)> {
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
    let mut handshake = Handshake::initiator_psk(&identity.agreement_secret(), psk)?;
    write_packet(&mut stream, &handshake.write_message(b"")?)?;
    handshake.read_message(&read_packet(&mut stream)?)?;
    write_packet(&mut stream, &handshake.write_message(b"")?)?;
    let (transport, _) = handshake.into_transport()?;
    // The person at the host may take a while to press Allow, so no read timeout now.
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    split(stream, transport)
}

#[cfg(test)]
mod tests {
    use std::{
        net::TcpListener,
        sync::atomic::{AtomicBool, Ordering},
    };

    use super::*;

    type Pair = Result<(Sender, Receiver)>;
    type HostPair = Result<(Sender, Receiver, [u8; 32])>;
    type DelayQueue = Arc<(Mutex<VecDeque<(Instant, Vec<u8>)>>, Condvar)>;

    fn connected(host_psk: [u8; 32], viewer_psk: [u8; 32]) -> (HostPair, Pair) {
        connected_as(&Identity::generate(), host_psk, viewer_psk)
    }

    fn connected_as(
        viewer: &Identity,
        host_psk: [u8; 32],
        viewer_psk: [u8; 32],
    ) -> (HostPair, Pair) {
        let identity = Identity::generate();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept()?;
            host_handshake(stream, &identity, &host_psk)
        });
        let viewer = TcpStream::connect(address)
            .map_err(Into::into)
            .and_then(|s| viewer_handshake(s, viewer, &viewer_psk));
        (host.join().unwrap(), viewer)
    }

    /// The host learns which key the viewer used, so the same viewer is recognised next
    /// time while a different one is not.
    #[test]
    fn host_learns_the_viewers_key() {
        let viewer = Identity::generate();
        let (first, _) = connected_as(&viewer, [5; 32], [5; 32]);
        let (again, _) = connected_as(&viewer, [5; 32], [5; 32]);
        let (other, _) = connected([5; 32], [5; 32]);
        let key = first.unwrap().2;
        assert_eq!(key, *viewer.public().agreement.as_bytes());
        assert_eq!(again.unwrap().2, key);
        assert_ne!(other.unwrap().2, key);
    }

    #[test]
    fn right_password_connects_and_large_messages_survive() {
        let (host, viewer) = connected([5; 32], [5; 32]);
        let (host_tx, mut host_rx, _) = host.unwrap();
        let (viewer_tx, mut viewer_rx) = viewer.unwrap();
        let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
        let expected = big.clone();
        let host = thread::spawn(move || {
            let first = host_rx.receive().unwrap();
            host_tx.send(Lane::Bulk, big).unwrap();
            // Keep reading so acknowledgements are processed until the viewer hangs up.
            while host_rx.receive().is_ok() {}
            first
        });
        viewer_tx.send(Lane::Control, b"click".to_vec()).unwrap();
        assert_eq!(viewer_rx.receive().unwrap(), (Lane::Bulk, expected));
        viewer_tx.shutdown();
        assert_eq!(host.join().unwrap(), (Lane::Control, b"click".to_vec()));
    }

    #[test]
    fn wrong_password_is_refused_by_the_host() {
        let (host, viewer) = connected([5; 32], [6; 32]);
        assert!(host.is_err());
        // The viewer's side of the handshake completes; its first read then fails.
        if let Ok((_, mut rx)) = viewer {
            assert!(rx.receive().is_err());
        }
    }

    #[test]
    fn busy_host_says_so() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let host = thread::spawn(move || refuse_busy(listener.accept().unwrap().0));
        let error = viewer_handshake(
            TcpStream::connect(address).unwrap(),
            &Identity::generate(),
            &[1; 32],
        )
        .err()
        .unwrap();
        host.join().unwrap();
        assert!(error.to_string().contains("already in a session"));
    }

    #[test]
    fn oversized_messages_end_the_session() {
        let (host, viewer) = connected([5; 32], [5; 32]);
        let (_host_tx, mut host_rx, _) = host.unwrap();
        let (viewer_tx, _viewer_rx) = viewer.unwrap();
        host_rx.set_limit(Lane::Bulk, 0);
        viewer_tx.send(Lane::Bulk, vec![1; 10]).unwrap();
        assert!(host_rx.receive().is_err());
    }

    fn empty_queues() -> Queues {
        Queues {
            lanes: Default::default(),
            progress: [0; 4],
            pending_ack: None,
            closed: false,
            flow: Flow::new(),
        }
    }

    #[test]
    fn audio_and_media_queues_drop_stale_messages() {
        let mut q = empty_queues();
        for i in 0..5u8 {
            enqueue(&mut q, Lane::Media, vec![i]);
        }
        let media: Vec<u8> = q.lanes[Lane::Media.index()].iter().map(|m| m[0]).collect();
        assert_eq!(media, vec![4], "only the newest camera frame is kept");

        // A message already partly on the wire is never dropped.
        q.progress[Lane::Media.index()] = 1;
        enqueue(&mut q, Lane::Media, vec![5]);
        enqueue(&mut q, Lane::Media, vec![6]);
        let media: Vec<u8> = q.lanes[Lane::Media.index()].iter().map(|m| m[0]).collect();
        assert_eq!(media, vec![4, 6]);

        for i in 0..20u8 {
            enqueue(&mut q, Lane::Audio, vec![i]);
        }
        let audio: Vec<u8> = q.lanes[Lane::Audio.index()].iter().map(|m| m[0]).collect();
        assert_eq!(
            audio,
            (12..20).collect::<Vec<u8>>(),
            "newest audio kept, oldest dropped"
        );

        for i in 0..50u8 {
            enqueue(&mut q, Lane::Control, vec![i]);
            enqueue(&mut q, Lane::Bulk, vec![i]);
        }
        assert_eq!(
            q.lanes[Lane::Control.index()].len(),
            50,
            "input is never dropped"
        );
        assert_eq!(
            q.lanes[Lane::Bulk.index()].len(),
            50,
            "screen data is never dropped"
        );
    }

    #[test]
    fn flow_window_follows_bandwidth_and_rtt() {
        let mut flow = Flow::new();
        let start = Instant::now();
        // 100 KB/s with 100 ms RTT: send 1 KB every 10 ms, acknowledged 100 ms later.
        for step in 0..300u64 {
            let now = start + Duration::from_millis(step * 10);
            flow.on_sent(1000, now);
            if step >= 10 {
                flow.on_ack((step - 9) * 1000, now);
            }
        }
        let bw = flow.bandwidth_estimate();
        let rtt = flow.rtt_estimate().unwrap();
        assert!((90_000.0..110_000.0).contains(&bw), "bandwidth {bw}");
        assert!(
            rtt >= Duration::from_millis(95) && rtt <= Duration::from_millis(115),
            "rtt {rtt:?}"
        );
        // About one bandwidth-delay product (12 KB) times the gain, but never below the floor.
        assert!(
            flow.window >= MIN_WINDOW && flow.window < 40_000,
            "window {}",
            flow.window
        );
    }

    /// Simulated bottleneck: the sender may push data whenever its window allows, the
    /// link drains it at a fixed rate after a fixed delay, and acknowledgements come back
    /// after the same delay. The controller must keep the link busy while the standing
    /// queue (extra delay for everything else) stays near the target.
    fn simulate(rate: f64, one_way: Duration, seconds: u64) -> (f64, Duration) {
        let start = Instant::now();
        let mut flow = Flow::new();
        let mut link_free_at = 0.0f64; // seconds
        let mut acks: VecDeque<(f64, u64)> = VecDeque::new();
        let mut delivered = 0u64;
        let mut queue_delays = Vec::new();
        let step = 0.001;
        let mut t = 0.0;
        while t < seconds as f64 {
            let now = start + Duration::from_secs_f64(t);
            while acks.front().is_some_and(|(at, _)| *at <= t) {
                let (_, total) = acks.pop_front().unwrap();
                flow.on_ack(total, now);
            }
            while flow.can_send() {
                let chunk = flow.chunk_size();
                flow.on_sent(chunk, now);
                let begin = link_free_at.max(t + one_way.as_secs_f64());
                link_free_at = begin + chunk as f64 / rate;
                if t > seconds as f64 / 2.0 {
                    queue_delays.push(begin - (t + one_way.as_secs_f64()));
                }
                acks.push_back((link_free_at + one_way.as_secs_f64(), flow.sent));
                if link_free_at <= seconds as f64 && t > seconds as f64 / 2.0 {
                    delivered += chunk as u64;
                }
            }
            t += step;
        }
        queue_delays.sort_by(f64::total_cmp);
        let p95 = queue_delays[queue_delays.len() * 95 / 100];
        (
            delivered as f64 / (seconds as f64 / 2.0),
            Duration::from_secs_f64(p95),
        )
    }

    #[test]
    fn controller_fills_slow_and_fast_links_without_a_standing_queue() {
        for (rate, one_way) in [
            (62_500.0, Duration::from_millis(100)), // 0.5 Mbit/s, 200 ms RTT
            (125_000.0, Duration::from_millis(60)), // 1 Mbit/s
            (1_250_000.0, Duration::from_millis(40)), // 10 Mbit/s
            (6_250_000.0, Duration::from_millis(15)), // 50 Mbit/s
        ] {
            let (throughput, queue) = simulate(rate, one_way, 30);
            eprintln!(
                "{:>5.1} Mbit/s, {:?} one way: {:.0}% used, queue p95 {:?}",
                rate * 8.0 / 1e6,
                one_way,
                100.0 * throughput / rate,
                queue
            );
            assert!(throughput > rate * 0.8, "underused at {rate}: {throughput}");
            assert!(
                queue < Duration::from_millis(90),
                "queue too long at {rate}: {queue:?}"
            );
        }
    }

    /// A TCP relay that behaves like a slow internet link: limited bandwidth, a fixed
    /// one-way delay, and an unlimited buffer in front of the bottleneck (as real routers
    /// often have). Returns the address to connect to.
    fn slow_link(
        target: std::net::SocketAddr,
        bytes_per_second: f64,
        delay: Duration,
    ) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (client, _) = listener.accept().unwrap();
            let server = TcpStream::connect(target).unwrap();
            client.set_nodelay(true).unwrap();
            server.set_nodelay(true).unwrap();
            let pipe = |mut from: TcpStream, to: TcpStream, rate: Option<f64>| {
                let queue: DelayQueue = Arc::default();
                let feeder = queue.clone();
                thread::spawn(move || {
                    let mut free_at = Instant::now();
                    let mut buf = vec![0u8; 1460]; // one packet at a time, like a router
                    while let Ok(n) = from.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        let now = Instant::now();
                        let start = free_at.max(now);
                        free_at = start
                            + rate
                                .map_or(Duration::ZERO, |r| Duration::from_secs_f64(n as f64 / r));
                        let (lock, wake) = &*feeder;
                        lock.lock()
                            .unwrap()
                            .push_back((free_at + delay, buf[..n].to_vec()));
                        wake.notify_one();
                    }
                });
                thread::spawn(move || {
                    let mut to = to;
                    loop {
                        let (due, data) = {
                            let (lock, wake) = &*queue;
                            let mut q = lock.lock().unwrap();
                            while q.is_empty() {
                                q = wake.wait(q).unwrap();
                            }
                            q.pop_front().unwrap()
                        };
                        let now = Instant::now();
                        if due > now {
                            thread::sleep(due - now);
                        }
                        if to.write_all(&data).is_err() {
                            break;
                        }
                    }
                });
            };
            // Host (server side) to viewer (client side) is the slow, bloated direction.
            pipe(
                server.try_clone().unwrap(),
                client.try_clone().unwrap(),
                Some(bytes_per_second),
            );
            pipe(client, server, None);
        });
        address
    }

    /// The point of the lanes and the flow control: on a 1 Mbit/s link with 60 ms one-way
    /// delay, a host pushing screen data as fast as it can must not delay small urgent
    /// messages by more than a fraction of a second, and must still use most of the link.
    #[test]
    fn urgent_messages_stay_fast_on_a_saturated_slow_link() {
        let rate = 125_000.0; // 1 Mbit/s
        let delay = Duration::from_millis(60);
        let identity = Identity::generate();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow = slow_link(listener.local_addr().unwrap(), rate, delay);
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            host_handshake(stream, &identity, &[9; 32]).unwrap()
        });
        let (_viewer_tx, mut viewer_rx) = viewer_handshake(
            TcpStream::connect(slow).unwrap(),
            &Identity::generate(),
            &[9; 32],
        )
        .unwrap();
        let (host_tx, mut host_rx, _) = host.join().unwrap();
        let drain = thread::spawn(move || while host_rx.receive().is_ok() {});

        let epoch = Instant::now();
        let running = Arc::new(AtomicBool::new(true));
        let (bulk_tx, ping_tx, flag) = (host_tx.clone(), host_tx.clone(), running.clone());
        // Screen data: always keep a frame queued, like a busy screen on a slow link.
        let bulk = thread::spawn(move || {
            while flag.load(Ordering::SeqCst) {
                if bulk_tx.queued(Lane::Bulk) < 2 {
                    bulk_tx.send(Lane::Bulk, vec![0xAB; 100_000]).unwrap();
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        let flag = running.clone();
        let pings = thread::spawn(move || {
            while flag.load(Ordering::SeqCst) {
                let at = epoch.elapsed().as_micros() as u64;
                ping_tx
                    .send(Lane::Audio, at.to_be_bytes().to_vec())
                    .unwrap();
                thread::sleep(Duration::from_millis(20));
            }
        });

        let mut delays = Vec::new();
        let mut bulk_bytes = 0usize;
        let measure_from = Duration::from_secs(2); // let the estimator settle
        while epoch.elapsed() < Duration::from_secs(8) {
            let (lane, message) = viewer_rx.receive().unwrap();
            if epoch.elapsed() < measure_from {
                continue;
            }
            match lane {
                Lane::Audio => {
                    let sent = u64::from_be_bytes(message.try_into().unwrap());
                    let now = epoch.elapsed().as_micros() as u64;
                    delays.push(Duration::from_micros(now - sent));
                }
                Lane::Bulk => bulk_bytes += message.len(),
                _ => {}
            }
        }
        running.store(false, Ordering::SeqCst);
        host_tx.shutdown();
        let _ = (bulk.join(), pings.join());
        drop(viewer_rx);
        let _ = drain;

        delays.sort();
        let p95 = delays[delays.len() * 95 / 100];
        let throughput = bulk_bytes as f64 / 6.0;
        let stats = host_tx.stats();
        eprintln!(
            "audio delay p50 {:?} p95 {:?}; bulk {:.0} KB/s of {:.0}; est bw {:.0} KB/s rtt {:?} window {} KB",
            delays[delays.len() / 2],
            p95,
            throughput / 1000.0,
            rate / 1000.0,
            stats.bandwidth / 1000.0,
            stats.min_rtt,
            stats.window / 1024
        );
        // One-way delay is 60 ms; allow a few chunks of queueing on top.
        assert!(
            p95 < Duration::from_millis(250),
            "urgent messages lag: p95 {p95:?}"
        );
        assert!(
            throughput > rate * 0.6,
            "link underused: {throughput:.0} B/s"
        );
    }

    /// Measures how far behind the viewer's newest screen is, under a bandwidth-limited
    /// link, for a given cap on frames in flight. This is the capture-to-receipt lag the
    /// person at the viewer feels. Models the host's capture gate: a new screen is only
    /// sent once the last one is on its way and the viewer is at most `cap` frames behind,
    /// and the viewer acknowledges each one (like its `FrameDone`).
    fn frame_lag(cap: u64, rate: f64, delay: Duration, frame_bytes: usize) -> (Duration, Duration) {
        let identity = Identity::generate();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let slow = slow_link(listener.local_addr().unwrap(), rate, delay);
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            host_handshake(stream, &identity, &[7; 32]).unwrap()
        });
        let (viewer_tx, mut viewer_rx) = viewer_handshake(
            TcpStream::connect(slow).unwrap(),
            &Identity::generate(),
            &[7; 32],
        )
        .unwrap();
        let (host_tx, mut host_rx, _) = host.join().unwrap();

        let epoch = Instant::now();
        let drawn = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let ack_drawn = drawn.clone();
        // The host learns the viewer has shown a frame from its acknowledgements.
        let acks = thread::spawn(move || {
            while host_rx.receive().is_ok() {
                ack_drawn.fetch_add(1, Ordering::SeqCst);
            }
        });

        let running = Arc::new(AtomicBool::new(true));
        let send_flag = running.clone();
        let send_tx = host_tx.clone();
        let send_drawn = drawn.clone();
        let sender = thread::spawn(move || {
            let mut sent = 0u64;
            while send_flag.load(Ordering::SeqCst) {
                if send_tx.queued(Lane::Bulk) > 0 || sent - send_drawn.load(Ordering::SeqCst) >= cap
                {
                    thread::sleep(Duration::from_millis(1));
                    continue;
                }
                let mut msg = vec![0u8; frame_bytes];
                let stamp = epoch.elapsed().as_micros() as u64;
                msg[..8].copy_from_slice(&stamp.to_be_bytes());
                if send_tx.send(Lane::Bulk, msg).is_err() {
                    break;
                }
                sent += 1;
            }
        });

        let mut lags = Vec::new();
        let warmup = Duration::from_secs(1);
        while epoch.elapsed() < Duration::from_secs(4) {
            let Ok((lane, data)) = viewer_rx.receive() else {
                break;
            };
            if lane != Lane::Bulk {
                continue;
            }
            // Acknowledge, like the viewer's FrameDone, so the host's `drawn` advances.
            let _ = viewer_tx.send(Lane::Control, vec![1]);
            if epoch.elapsed() < warmup {
                continue;
            }
            let stamp = u64::from_be_bytes(data[..8].try_into().unwrap());
            let now = epoch.elapsed().as_micros() as u64;
            lags.push(Duration::from_micros(now.saturating_sub(stamp)));
        }
        running.store(false, Ordering::SeqCst);
        host_tx.shutdown();
        viewer_tx.shutdown();
        let _ = (acks.join(), sender.join());

        let max = lags.iter().copied().max().unwrap_or_default();
        let avg = if lags.is_empty() {
            Duration::ZERO
        } else {
            lags.iter().sum::<Duration>() / lags.len() as u32
        };
        (avg, max)
    }

    /// The capture gate already serializes to about one frame in flight, so the lag the
    /// viewer feels is one frame's transmit time: it is set by how BIG each screen is, not
    /// by the in-flight cap. On a 1 Mbit/s link a 400 KB full-quality screen lags seconds
    /// behind, while the same screen sent small (as the pace shrinks it under load) arrives
    /// quickly. This is why the fix shrinks frames rather than touching the cap.
    #[test]
    fn smaller_screens_reach_the_viewer_sooner() {
        let (rate, delay) = (125_000.0, Duration::from_millis(25));
        // The busy full-screen sizes the screen codec test measures at the lowest step:
        // ~574 KB before any downscaling, ~286 KB at the balanced bottom (q34 at 65%),
        // ~56 KB at the over-aggressive bottom that looked blurry.
        let big = frame_lag(3, rate, delay, 574_000);
        let balanced = frame_lag(3, rate, delay, 286_000);
        let small = frame_lag(3, rate, delay, 56_000);
        eprintln!(
            "574 KB screen (pre-fix bottom):   average lag {:?}, worst {:?}",
            big.0, big.1
        );
        eprintln!(
            "286 KB screen (balanced bottom):  average lag {:?}, worst {:?}",
            balanced.0, balanced.1
        );
        eprintln!(
            " 56 KB screen (blurry bottom):    average lag {:?}, worst {:?}",
            small.0, small.1
        );
        // The in-flight cap does not change the lag; the frame size does.
        assert!(
            small.1 * 4 < big.1,
            "a screen a tenth the size must reach the viewer far sooner: small {:?} vs big {:?}",
            small.1,
            big.1
        );
    }
}
