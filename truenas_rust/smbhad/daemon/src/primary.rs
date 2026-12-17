// Copyright (C) iXsystems, Inc. 2026
// SPDX-License-Identifier: GPL-3.0-or-later

//! The primary role without I/O.
//!
//! `serve` passes requests and timer ticks to it and runs the `Effect`s that
//! it returns. An `Effect` is an epoch file write or the close of a
//! replication connection. Replies that must wait are kept as `Waiter`s. The
//! core runs on the server thread. It uses no locks.

use crate::auth::{self, LinkKey, Nonce, Proof, Side, Transcript};
use crate::epoch::{self, Bumped, EpochError};
use crate::proto::encode;
use crate::proto::local::{HelloOk, Origin, RehydratePage, Reply, Synced};
use crate::proto::repl::{
    Batch, Challenge, ReplHello, ReplReply, ReplRequest, Snapshot,
};
use crate::proto::{
    self, BootId, CONNS_VERSION, Conn, Node, Op, Owner, Protection,
    SYNCED_VERSION, VERSION,
};
use crate::store::{self, Header, Store};
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use truenas_ros::log::{Level, Logger};
use truenas_xdr::FixedOpaque;

/// A request that gets its reply later. The core replies to it or closes its
/// connection.
pub trait Waiter {
    /// Sends the framed reply `bytes`.
    fn reply(self, bytes: Vec<u8>);
    /// Closes the connection without a reply.
    fn close(self);
}

/// An action that the I/O layer runs for the core. `Bump` and `Advance`
/// report their result to the core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Fence. Write an epoch above `floor` to the epoch file. Then call
    /// `Primary::epoch_bumped` with the result.
    Bump {
        /// The new epoch must be greater than this value.
        floor: u64,
    },
    /// Make the replica restorable. Write `tag` to the epoch file. Then call
    /// `Primary::epoch_advanced` with the result.
    Advance {
        /// The tag of the complete replica.
        tag: u64,
        /// The epoch that the core wrote last. The write fails if the file
        /// contains another epoch.
        from: u64,
    },
    /// Close the replication connection `conn`.
    Close {
        /// The connection number given to `Primary::repl_connect`.
        conn: u64,
    },
    /// Stop the primary. Start a new primary with an empty copy and a new
    /// instance. smbd then sends its handles again.
    Restart,
    /// Read the epoch file. Then call `Primary::epoch_read` with `writes`
    /// and the result.
    Read {
        /// The number of epoch file writes that the core started before.
        writes: u64,
    },
}

/// The settings and the identity that the core uses.
#[derive(Clone, Debug)]
pub struct Settings {
    /// If the core holds a poll for this time, it replies with a heartbeat.
    pub heartbeat: Duration,
    /// The standby must send its next request within this time after a reply.
    pub link_timeout: Duration,
    /// The core loses the standby when the unacknowledged operations exceed
    /// this number of bytes.
    pub max_lag_bytes: usize,
    /// The size limit of a snapshot chunk, a batch and a rehydration page,
    /// in bytes.
    pub chunk_bytes: usize,
    /// The maximum size of a record body, in bytes.
    pub max_record_bytes: usize,
    /// The path of the epoch file. `HelloOk` reports it.
    pub epoch_file: String,
    /// This controller.
    pub node: Node,
    /// The boot id of this controller.
    pub boot: BootId,
    /// A random value that identifies this primary. `HelloOk` reports it.
    /// smbd sends all its handles again when it changes.
    pub instance: u64,
    /// The source of random bytes for nonces.
    pub random: fn(&mut [u8]),
}

/// The protection state of the primary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// A bump of the epoch file is not complete. Promises wait.
    Fencing,
    /// No replica is restorable.
    Unprotected,
    /// A standby receives a snapshot.
    Resyncing,
    /// The standby has the complete snapshot. The core waits until the
    /// standby acknowledges every operation applied before this state.
    Reprotecting,
    /// A write of the replica tag to the epoch file is in progress.
    Advancing,
    /// The replica is restorable.
    Protected,
}

enum Stage {
    Hello,
    Prove(Challenged),
    Ready,
    Snapshot {
        cursor: u64,
        sent_first: bool,
        sent_last: bool,
    },
    Stream,
}

/// A standby's hello and the challenge of this primary: the values of the
/// proofs.
struct Challenged {
    hello: ReplHello,
    version: u32,
    nonce: Nonce,
}

struct Session<W> {
    conn: u64,
    stage: Stage,
    /// The version of the session, once it authenticated.
    version: u32,
    tag: u64,
    snap_seq: u64,
    acked: u64,
    outbox: VecDeque<(u64, Op, usize)>,
    outbox_bytes: usize,
    poll: Option<(W, Instant)>,
    deadline: Option<Instant>,
    /// The generation of the connections that the standby has.
    conns_gen: u64,
}

/// The copy, the protection state and the standby session of the primary.
pub struct Primary<W> {
    s: Settings,
    log: Logger,
    /// None: no link, see `serve::run`.
    key: Option<LinkKey>,
    store: Store,
    header: Header,
    origin: Origin,
    next: Option<Store>,
    seq: u64,
    epoch: u64,
    last_tag: u64,
    reprotect_at: u64,
    state: State,
    retry_bump_at: Option<Instant>,
    /// The tag of an advance that failed after an unknown result.
    maybe_written: Option<u64>,
    /// The number of `Bump` and `Advance` effects.
    writes: u64,
    /// When `tick` reads the epoch file next.
    read_at: Option<Instant>,
    /// The local connection that started the rehydration.
    rehydrator: Option<u64>,
    /// The copy can lack changes. See `discard`.
    discarded: bool,
    session: Option<Session<W>>,
    pending: Option<Session<W>>,
    waiters: VecDeque<(u64, W)>,
    effects: Vec<Effect>,
    /// The SMB client connections of each smbd process from `report_conns`.
    process_conns: HashMap<Owner, Vec<Conn>>,
    /// The sorted connections of all processes without duplicates.
    conns: Vec<Conn>,
    /// Counts the changes of `conns`.
    conns_gen: u64,
    /// The SMB client connections of the other controller when this one took
    /// over from it. `done` clears them.
    peer_conns: Vec<Conn>,
}

impl<W> std::fmt::Debug for Primary<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Primary")
            .field("state", &self.state)
            .field("epoch", &self.epoch)
            .field("seq", &self.seq)
            .field("records", &self.store.len())
            .finish_non_exhaustive()
    }
}

fn send<W: Waiter, T: Serialize>(w: W, v: &T) {
    match encode(v) {
        Some(bytes) => w.reply(bytes),
        None => w.close(),
    }
}

fn op_charge(op: &Op) -> usize {
    match op {
        Op::Put(r) => store::charge(r),
        Op::Del(_) => 12,
        Op::Synced => 4,
    }
}

impl<W: Waiter> Primary<W> {
    /// Creates a primary that serves `store` under `epoch`. The caller has
    /// written `epoch` with `EpochFile::bump`. No replica is restorable.
    pub fn new(
        s: Settings,
        key: Option<LinkKey>,
        store: Store,
        header: Header,
        origin: Origin,
        epoch: u64,
        log: Logger,
    ) -> Primary<W> {
        let last_tag = epoch.max(header.tag);
        Primary {
            s,
            log,
            key,
            store,
            header,
            origin,
            next: None,
            seq: 0,
            epoch,
            last_tag,
            reprotect_at: 0,
            state: State::Unprotected,
            retry_bump_at: None,
            maybe_written: None,
            writes: 0,
            read_at: None,
            rehydrator: None,
            discarded: false,
            session: None,
            pending: None,
            waiters: VecDeque::new(),
            effects: Vec::new(),
            process_conns: HashMap::new(),
            conns: Vec::new(),
            // A new standby gets the list even if it is empty.
            conns_gen: 1,
            peer_conns: Vec::new(),
        }
    }

    /// Keeps the SMB client connections of the controller that this primary
    /// took over from. `peer_conns` returns them.
    #[must_use]
    pub fn with_peer_conns(mut self, conns: Vec<Conn>) -> Primary<W> {
        self.peer_conns = conns;
        self
    }

    /// Returns the protection state.
    pub fn state(&self) -> State {
        self.state
    }

    /// Returns the last known epoch in the epoch file.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the number of operations applied to the copy.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Returns the number of records in the copy.
    pub fn records(&self) -> usize {
        self.store.len()
    }

    /// Returns the protection for `HelloOk` and for a `SyncLevel::Local` reply.
    pub fn protection(&self) -> Protection {
        if self.state == State::Protected && self.next.is_none() {
            Protection::Protected
        } else {
            Protection::Unprotected
        }
    }

    /// Returns true after the core asked for a restart with an empty copy.
    pub fn discarded(&self) -> bool {
        self.discarded
    }

    /// Returns and clears the effects added since the last call.
    pub fn take_effects(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.effects)
    }

    /// Returns the copy for the next role. If a rehydration is in progress,
    /// the next generation is discarded.
    pub fn into_copy(self) -> (Store, Header, Origin) {
        (self.store, self.header, self.origin)
    }

    // ---- smbd -------------------------------------------------------------

    /// Returns the `HelloOk` reply to a `Hello`.
    pub fn hello(&self) -> HelloOk {
        HelloOk {
            version: VERSION,
            instance: self.s.instance,
            protection: self.protection(),
            epoch: self.epoch,
            epoch_file: self.s.epoch_file.clone(),
            node: self.s.node,
        }
    }

    /// Replaces each put of a `Submit` that the copy cannot hold with a
    /// delete of its id: a record body larger than `max_record_bytes` or a
    /// share name longer than 256 bytes. The handle is then not restored.
    /// `serve` calls it before `submit`. Returns the number of replaced puts.
    pub fn fit_ops(&self, ops: &mut [Op]) -> usize {
        let mut replaced = 0;
        for op in ops.iter_mut() {
            if let Op::Put(r) = op
                && (r.body.0.len() > self.s.max_record_bytes
                    || r.share.len() > 256)
            {
                *op = Op::Del(r.id);
                replaced += 1;
            }
        }
        replaced
    }

    /// Applies the operations of a `Submit`. The caller then replies by the
    /// sync level: `synced()` for `SyncLevel::Local`, `sync_remote()` for
    /// `SyncLevel::Remote`.
    pub fn submit(&mut self, ops: Vec<Op>, now: Instant) {
        for op in ops {
            self.apply(op);
        }
        self.after_apply(now);
    }

    /// Deletes the records and the connections of a process that exited,
    /// except those of the processes in `keep`.
    pub fn forget_owner(&mut self, owner: Owner, keep: &[Owner], now: Instant) {
        let before = self.process_conns.len();
        self.process_conns
            .retain(|o, _| !owner.matches(*o) || keep.contains(o));
        let conns_changed = self.process_conns.len() != before;
        // During a rehydration, apply() changes the next generation only.
        let gone = self
            .next
            .as_ref()
            .unwrap_or(&self.store)
            .owned_by(owner, keep);
        for id in gone {
            self.apply(Op::Del(id));
        }
        self.after_apply(now);
        if conns_changed {
            self.update_conns(now);
        }
    }

    /// Returns a page of the copy for the smbd parent process on the local
    /// connection `conn`. A page starts an empty next generation if its
    /// cursor is 0 or if no rehydration is in progress. Until `done`, the
    /// core applies submitted operations to the next generation only.
    pub fn rehydrate(
        &mut self,
        cursor: u64,
        max_bytes: usize,
        conn: u64,
    ) -> RehydratePage {
        if cursor == 0 || self.next.is_none() {
            self.next = Some(Store::default());
        }
        self.rehydrator = Some(conn);
        let (records, next_cursor, last) = if self.origin == Origin::None {
            (Vec::new(), 0, true)
        } else {
            self.store.page(cursor, max_bytes.min(self.s.chunk_bytes))
        };
        RehydratePage {
            origin: self.origin,
            epoch: self.epoch,
            writer_node: self.header.writer_node,
            writer_boot: self.header.writer_boot,
            next_cursor,
            last,
            synced: self.origin == Origin::Replica && self.header.synced,
            records,
        }
    }

    /// Ends a rehydration. Returns the new generation number. If a
    /// rehydration is in progress, the next generation becomes the copy. The
    /// core ends the standby session and fences the replica. The standby
    /// then reconnects and gets a full resync.
    pub fn done(&mut self) -> u64 {
        if let Some(next) = self.next.take() {
            self.store = next;
        }
        self.rehydrator = None;
        self.peer_conns.clear();
        // The processes of the earlier smbd are gone.
        self.process_conns.clear();
        self.conns.clear();
        self.conns_gen += 1;
        self.header.generation += 1;
        self.header.tag = 0;
        self.header.writer_node = self.s.node;
        self.header.writer_boot = self.s.boot;
        self.header.synced = false;
        self.origin = Origin::Own;
        if self.session.is_some() {
            self.lose_standby("the copy was replaced after a rehydration");
        }
        if matches!(
            self.state,
            State::Protected | State::Reprotecting | State::Advancing
        ) {
            self.fence();
        }
        if self.state == State::Unprotected {
            self.release_all();
        }
        truenas_ros::log!(
            self.log,
            Level::Notice,
            "rehydration done: generation {}, {} records",
            self.header.generation,
            self.store.len()
        );
        self.header.generation
    }

    /// Handles the close of the local connection `conn`. A parent that
    /// closes its connection before `done` ends its rehydration. The copy
    /// then has the records that the parent sent.
    pub fn local_closed(&mut self, conn: u64) {
        if self.rehydrator == Some(conn) && self.next.is_some() {
            truenas_ros::log!(
                self.log,
                Level::Warning,
                "smbd's parent closed its connection during a rehydration"
            );
            self.done();
        }
    }

    /// The reply to a submit with `SyncLevel::Local`.
    pub fn synced(&self) -> Synced {
        Synced {
            protection: self.protection(),
            epoch: self.epoch,
        }
    }

    fn reply_synced(&self, w: W, protection: Protection) {
        send(
            w,
            &Reply::Synced(Synced {
                protection,
                epoch: self.epoch,
            }),
        );
    }

    fn acked(&self) -> u64 {
        match &self.session {
            Some(s) if matches!(s.stage, Stage::Stream) => s.acked,
            _ => 0,
        }
    }

    /// Replies to `w` when the standby has the submitted operations, or
    /// after a fence. For a submit with `SyncLevel::Remote`.
    pub fn sync_remote(&mut self, w: W) {
        if self.next.is_some() {
            // A rehydration is in progress. The operations are in the next
            // generation. No standby has the next generation. The reply waits
            // until the replica is fenced.
            match self.state {
                State::Unprotected => {
                    self.reply_synced(w, Protection::Unprotected);
                }
                State::Resyncing => {
                    // The snapshot has the frozen copy without the change.
                    // Its tag is not in the epoch file yet.
                    self.lose_standby("a promise during a rehydration");
                    self.reply_synced(w, Protection::Unprotected);
                }
                State::Fencing => self.waiters.push_back((u64::MAX, w)),
                State::Protected | State::Reprotecting | State::Advancing => {
                    self.waiters.push_back((u64::MAX, w));
                    self.lose_standby("a promise during a rehydration");
                }
            }
            return;
        }
        let target = self.seq;
        match self.state {
            State::Unprotected | State::Resyncing => {
                self.reply_synced(w, Protection::Unprotected);
            }
            State::Fencing | State::Reprotecting | State::Advancing => {
                self.waiters.push_back((target, w));
            }
            State::Protected => {
                if self.acked() >= target {
                    self.reply_synced(w, Protection::Protected);
                } else {
                    self.waiters.push_back((target, w));
                }
            }
        }
    }

    /// Marks the copy as synced for a `MarkSynced` and replies to `w`:
    /// `Protected` once the standby has the mark, as `sync_remote`. Replies
    /// `Unprotected` at once if no standby can restore with the mark: the
    /// replica is not protected, a rehydration runs, or the standby speaks
    /// a version without `Op::Synced`.
    pub fn mark_synced(&mut self, w: W, now: Instant) {
        let version = self.session.as_ref().map_or(0, |s| s.version);
        if self.protection() != Protection::Protected
            || version < SYNCED_VERSION
        {
            self.reply_synced(w, Protection::Unprotected);
            return;
        }
        truenas_ros::log!(
            self.log,
            Level::Notice,
            "marking the replica as synced at {}",
            self.seq + 1
        );
        self.apply(Op::Synced);
        self.after_apply(now);
        self.sync_remote(w);
    }

    fn release_acked(&mut self, acked: u64) {
        while self.waiters.front().is_some_and(|(t, _)| *t <= acked) {
            if let Some((_, w)) = self.waiters.pop_front() {
                self.reply_synced(w, Protection::Protected);
            }
        }
    }

    fn release_all(&mut self) {
        while let Some((_, w)) = self.waiters.pop_front() {
            self.reply_synced(w, Protection::Unprotected);
        }
    }

    fn apply(&mut self, op: Op) {
        if let Some(next) = &mut self.next {
            next.apply(op);
            return;
        }
        if self.origin == Origin::None && !matches!(op, Op::Synced) {
            // Nothing was restorable at start. The first operation makes the
            // copy `Origin::Own`. The writer becomes this node and boot.
            self.origin = Origin::Own;
            self.header.writer_node = self.s.node;
            self.header.writer_boot = self.s.boot;
        }
        self.seq += 1;
        if let Some(s) = &mut self.session
            && matches!(s.stage, Stage::Snapshot { .. } | Stage::Stream)
        {
            let c = op_charge(&op);
            s.outbox_bytes += c;
            s.outbox.push_back((self.seq, op.clone(), c));
        }
        self.store.apply(op);
    }

    fn after_apply(&mut self, now: Instant) {
        if self
            .session
            .as_ref()
            .is_some_and(|s| s.outbox_bytes > self.s.max_lag_bytes)
        {
            self.lose_standby(
                "the standby fell more than max_lag_bytes behind",
            );
            return;
        }
        self.send_batch(now);
    }

    fn send_batch(&mut self, now: Instant) {
        let chunk = self.s.chunk_bytes;
        let link_timeout = self.s.link_timeout;
        let Some(s) = &mut self.session else { return };
        if !matches!(s.stage, Stage::Stream) || s.outbox.is_empty() {
            return;
        }
        let Some((w, _)) = s.poll.take() else { return };
        let first_seq = s.outbox.front().map_or(0, |(seq, ..)| *seq);
        let mut ops = Vec::new();
        let mut bytes = 0;
        for (_, op, c) in &s.outbox {
            if !ops.is_empty() && bytes + c > chunk {
                break;
            }
            bytes += c;
            ops.push(op.clone());
        }
        s.deadline = Some(now + link_timeout);
        send(w, &ReplReply::Batch(Batch { first_seq, ops }));
    }

    // ---- the standby --------------------------------------------------------

    /// Adds a new connection from the peer address. A new connection
    /// replaces the session only after it authenticates. A connection
    /// without the key cannot end a protected session.
    pub fn repl_connect(&mut self, conn: u64, now: Instant) {
        if self.discarded {
            self.effects.push(Effect::Close { conn });
            return;
        }
        if let Some(old) = self.pending.take() {
            self.close_session(old);
        }
        self.pending = Some(Session {
            conn,
            stage: Stage::Hello,
            version: 0,
            tag: 0,
            snap_seq: 0,
            acked: 0,
            outbox: VecDeque::new(),
            outbox_bytes: 0,
            poll: None,
            deadline: Some(now + self.s.link_timeout),
            conns_gen: 0,
        });
    }

    /// Closes the connection of session `s` and the poll that it holds.
    fn close_session(&mut self, s: Session<W>) {
        if let Some((w, _)) = s.poll {
            w.close();
        }
        self.effects.push(Effect::Close { conn: s.conn });
    }

    /// Handles the close of a replication connection.
    pub fn repl_closed(&mut self, conn: u64) {
        if self.pending.as_ref().is_some_and(|p| p.conn == conn) {
            self.pending = None;
        } else if self.session.as_ref().is_some_and(|s| s.conn == conn) {
            self.lose_standby("the standby connection closed");
        }
    }

    /// Handles a request on a replication connection. The core replies
    /// through `w`, now or later.
    pub fn repl_request(
        &mut self,
        conn: u64,
        req: ReplRequest,
        w: W,
        now: Instant,
    ) {
        if self.pending.as_ref().is_some_and(|p| p.conn == conn) {
            self.handshake(req, w, now);
            return;
        }
        let Some(s) = self.session.as_mut().filter(|s| s.conn == conn) else {
            w.close();
            return;
        };
        s.deadline = None;
        let stage = std::mem::replace(&mut s.stage, Stage::Ready);
        match (stage, req) {
            (Stage::Ready, ReplRequest::Poll(_)) => {
                s.stage = Stage::Ready;
                match self.state {
                    // No snapshot starts during a rehydration. After `done`,
                    // the standby reconnects and gets a full resync.
                    State::Unprotected if self.next.is_none() => {
                        self.start_snapshot(w, now);
                    }
                    State::Unprotected | State::Fencing => {
                        if let Some(s) = self.session.as_mut() {
                            s.poll = Some((w, now));
                        }
                    }
                    _ => {
                        w.close();
                        self.lose_standby("a standby polled out of turn");
                    }
                }
            }
            (stage @ Stage::Snapshot { .. }, ReplRequest::Poll(acked)) => {
                s.stage = stage;
                self.snapshot_poll(acked, w, now);
            }
            (Stage::Stream, ReplRequest::Poll(acked)) => {
                s.stage = Stage::Stream;
                self.stream_poll(acked, w, now);
            }
            (stage, _) => {
                s.stage = stage;
                w.close();
                self.lose_standby("the standby broke the protocol");
            }
        }
    }

    /// The values of the proofs of a handshake with this primary.
    fn transcript<'a>(&self, c: &'a Challenged) -> Transcript<'a> {
        Transcript {
            standby_version: c.hello.version,
            standby_node: c.hello.node,
            standby_nonce: &c.hello.nonce,
            version: c.version,
            primary_node: self.s.node,
            primary_nonce: &c.nonce,
        }
    }

    /// The proof of this primary. None without a link key, or if OpenSSL
    /// fails.
    fn link_proof(&self, c: &Challenged) -> Option<Proof> {
        let key = self.key.as_ref()?;
        auth::proof(key, Side::Primary, &self.transcript(c))
            .inspect_err(|e| {
                truenas_ros::log!(
                    self.log,
                    Level::Warning,
                    "computing the link proof: {e}"
                );
            })
            .ok()
    }

    /// Handles a request of a connection that has not authenticated yet.
    fn handshake(&mut self, req: ReplRequest, w: W, now: Instant) {
        let link_timeout = self.s.link_timeout;
        let Some(mut p) = self.pending.take() else {
            w.close();
            return;
        };
        p.deadline = None;
        let stage = std::mem::replace(&mut p.stage, Stage::Hello);
        match (stage, req) {
            (Stage::Hello, ReplRequest::Hello(h)) if h.node == self.s.node => {
                truenas_ros::log!(
                    self.log,
                    Level::Warning,
                    "a standby says that it is node {} too",
                    h.node
                );
                w.close();
                self.close_session(p);
            }
            (Stage::Hello, ReplRequest::Hello(h))
                if h.version >= proto::MIN_VERSION =>
            {
                let mut nonce = [0u8; 32];
                (self.s.random)(&mut nonce);
                let c = Challenged {
                    version: VERSION.min(h.version),
                    hello: h,
                    nonce: FixedOpaque(nonce),
                };
                let Some(proof) = self.link_proof(&c) else {
                    w.close();
                    self.close_session(p);
                    return;
                };
                let challenge = Challenge {
                    version: c.version,
                    node: self.s.node,
                    nonce: c.nonce,
                    proof,
                };
                p.stage = Stage::Prove(c);
                p.deadline = Some(now + link_timeout);
                self.pending = Some(p);
                send(w, &ReplReply::Challenge(challenge));
            }
            (Stage::Prove(c), ReplRequest::Prove(proof)) => {
                let ok = self.key.as_ref().is_some_and(|key| {
                    auth::verify(
                        key,
                        Side::Standby,
                        &self.transcript(&c),
                        &proof,
                    )
                });
                if !ok {
                    truenas_ros::log!(
                        self.log,
                        Level::Warning,
                        "a standby failed authentication"
                    );
                    w.close();
                    self.close_session(p);
                    return;
                }
                if self.session.is_some() {
                    self.lose_standby("a new standby connection replaced it");
                }
                p.version = c.version;
                p.stage = Stage::Ready;
                p.deadline = Some(now + link_timeout);
                self.session = Some(p);
                truenas_ros::log!(
                    self.log,
                    Level::Notice,
                    "standby authenticated"
                );
                send(w, &ReplReply::Welcome(self.header.generation));
            }
            _ => {
                w.close();
                self.close_session(p);
            }
        }
    }

    fn start_snapshot(&mut self, w: W, now: Instant) {
        self.last_tag = epoch::next_tag(self.last_tag.max(self.epoch));
        let tag = self.last_tag;
        let seq = self.seq;
        let Some(s) = &mut self.session else {
            w.close();
            return;
        };
        s.tag = tag;
        s.snap_seq = seq;
        s.stage = Stage::Snapshot {
            cursor: 0,
            sent_first: false,
            sent_last: false,
        };
        self.state = State::Resyncing;
        truenas_ros::log!(
            self.log,
            Level::Notice,
            "resyncing the standby: {} records under tag {tag}",
            self.store.len()
        );
        self.snapshot_poll(0, w, now);
    }

    fn snapshot_poll(&mut self, acked: u64, w: W, now: Instant) {
        let link_timeout = self.s.link_timeout;
        let chunk = self.s.chunk_bytes;
        let Some(s) = &mut self.session else {
            w.close();
            return;
        };
        let Stage::Snapshot {
            cursor,
            sent_first,
            sent_last,
        } = &s.stage
        else {
            w.close();
            return;
        };
        let (cursor, sent_first, sent_last) =
            (*cursor, *sent_first, *sent_last);
        if sent_last {
            if acked != s.snap_seq {
                w.close();
                self.lose_standby(
                    "the standby acknowledged the wrong snapshot",
                );
                return;
            }
            s.stage = Stage::Stream;
            self.state = State::Reprotecting;
            self.reprotect_at = self.seq;
            self.stream_poll(acked, w, now);
            return;
        }
        let (records, next, last) = self.store.page(cursor, chunk);
        s.stage = Stage::Snapshot {
            cursor: next,
            sent_first: true,
            sent_last: last,
        };
        s.deadline = Some(now + link_timeout);
        send(
            w,
            &ReplReply::Snapshot(Snapshot {
                generation: self.header.generation,
                tag: s.tag,
                writer_node: self.header.writer_node,
                writer_boot: self.header.writer_boot,
                first: !sent_first,
                last,
                seq: s.snap_seq,
                records,
            }),
        );
    }

    fn stream_poll(&mut self, acked: u64, w: W, now: Instant) {
        let seq = self.seq;
        let Some(s) = &mut self.session else {
            w.close();
            return;
        };
        if acked < s.acked || acked > seq {
            w.close();
            self.lose_standby("the standby acknowledged out of range");
            return;
        }
        s.acked = acked;
        while s.outbox.front().is_some_and(|(q, ..)| *q <= acked) {
            if let Some((_, _, c)) = s.outbox.pop_front() {
                s.outbox_bytes -= c;
            }
        }
        s.poll = Some((w, now));
        let tag = s.tag;
        if self.state == State::Reprotecting && acked >= self.reprotect_at {
            self.state = State::Advancing;
            self.writes += 1;
            self.effects.push(Effect::Advance {
                tag,
                from: self.epoch,
            });
        }
        if self.state == State::Protected {
            self.release_acked(acked);
        }
        self.send_batch(now);
        self.send_conns(now);
    }

    /// Replaces the SMB client connections of the smbd process `owner`.
    pub fn report_conns(
        &mut self,
        owner: Owner,
        conns: Vec<Conn>,
        now: Instant,
    ) {
        self.process_conns.insert(owner, conns);
        self.update_conns(now);
    }

    /// The standby gets the connections of all processes at its next poll if
    /// they changed.
    fn update_conns(&mut self, now: Instant) {
        let mut conns: Vec<Conn> =
            self.process_conns.values().flatten().copied().collect();
        conns.sort_unstable();
        conns.dedup();
        if conns == self.conns {
            return;
        }
        self.conns = conns;
        self.conns_gen += 1;
        self.send_conns(now);
    }

    /// Returns the SMB client connections from `with_peer_conns`.
    pub fn peer_conns(&self) -> Vec<Conn> {
        self.peer_conns.clone()
    }

    /// Answers a held poll with the connections if the standby lacks them.
    /// Operations go first.
    fn send_conns(&mut self, now: Instant) {
        let link_timeout = self.s.link_timeout;
        let generation = self.conns_gen;
        let Some(s) = &mut self.session else { return };
        if !matches!(s.stage, Stage::Stream)
            || s.version < CONNS_VERSION
            || s.conns_gen == generation
            || !s.outbox.is_empty()
        {
            return;
        }
        let Some((w, _)) = s.poll.take() else { return };
        s.conns_gen = generation;
        s.deadline = Some(now + link_timeout);
        send(w, &ReplReply::Conns(self.conns.clone()));
    }

    /// Runs the timers: the retry of a failed fence, the check of the epoch
    /// file, the handshake deadline, the heartbeat and the link timeout.
    pub fn tick(&mut self, now: Instant) {
        if self.state == State::Fencing
            && self.retry_bump_at.is_some_and(|t| t <= now)
        {
            self.retry_bump_at = None;
            self.writes += 1;
            self.effects.push(Effect::Bump {
                floor: self.floor(),
            });
        }
        // smbd fences when it cannot reach the daemon. Once a second, a
        // protected primary checks that the file still has its tag.
        if self.state == State::Protected
            && self.read_at.is_none_or(|t| t <= now)
        {
            self.read_at = Some(now + Duration::from_secs(1));
            self.effects.push(Effect::Read {
                writes: self.writes,
            });
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.deadline.is_some_and(|d| now >= d))
            && let Some(p) = self.pending.take()
        {
            self.close_session(p);
        }
        let heartbeat = self.s.heartbeat;
        let link_timeout = self.s.link_timeout;
        let seq = self.seq;
        let Some(s) = &mut self.session else { return };
        match s.poll.take() {
            Some((w, since)) if now.duration_since(since) >= heartbeat => {
                s.deadline = Some(now + link_timeout);
                send(w, &ReplReply::Heartbeat(seq));
            }
            Some(parked) => s.poll = Some(parked),
            None => {
                if s.deadline.is_some_and(|d| now >= d) {
                    self.lose_standby("the standby went silent");
                }
            }
        }
    }

    /// Handles the result of an `Effect::Bump`.
    pub fn epoch_bumped(
        &mut self,
        result: Result<Bumped, String>,
        now: Instant,
    ) {
        match result {
            Ok(Bumped { previous, epoch }) => {
                let foreign = previous != self.epoch
                    && Some(previous) != self.maybe_written;
                self.epoch = self.epoch.max(epoch);
                self.last_tag = self.last_tag.max(epoch);
                self.maybe_written = None;
                if foreign {
                    self.discard(previous);
                    return;
                }
                if self.state != State::Fencing {
                    return;
                }
                self.state = State::Unprotected;
                truenas_ros::log!(
                    self.log,
                    Level::Notice,
                    "fenced: epoch {epoch}, unprotected"
                );
                self.release_all();
                // No snapshot starts during a rehydration.
                let rehydrating = self.next.is_some();
                let parked = match &mut self.session {
                    Some(s)
                        if matches!(s.stage, Stage::Ready) && !rehydrating =>
                    {
                        s.poll.take().map(|(w, _)| w)
                    }
                    _ => None,
                };
                if let Some(w) = parked {
                    self.start_snapshot(w, now);
                }
            }
            Err(e) => {
                truenas_ros::log!(
                    self.log,
                    Level::Warning,
                    "fencing failed, promises stay held: {e}"
                );
                if self.state == State::Fencing {
                    self.retry_bump_at = Some(now + Duration::from_secs(1));
                }
            }
        }
    }

    /// Handles the result of an `Effect::Read`. A read is out of date if
    /// the core started a write after it.
    pub fn epoch_read(&mut self, writes: u64, result: Result<u64, String>) {
        if writes != self.writes || self.state != State::Protected {
            return;
        }
        match result {
            Ok(found) if found != self.epoch => self.discard(found),
            Ok(_) => {}
            Err(e) => truenas_ros::log!(
                self.log,
                Level::Warning,
                "reading the epoch file: {e}"
            ),
        }
    }

    /// Handles the result of an `Effect::Advance` for `tag`.
    pub fn epoch_advanced(&mut self, tag: u64, result: Result<(), EpochError>) {
        match result {
            Ok(()) => {
                self.epoch = self.epoch.max(tag);
                if self.state == State::Advancing {
                    self.state = State::Protected;
                    truenas_ros::log!(
                        self.log,
                        Level::Notice,
                        "protected: epoch {tag}"
                    );
                    let acked = self.acked();
                    self.release_acked(acked);
                }
            }
            Err(EpochError::Stale { current }) => {
                self.last_tag = self.last_tag.max(current);
                self.discard(current);
            }
            // It is not known if the file contains the tag.
            Err(e) => {
                truenas_ros::log!(
                    self.log,
                    Level::Warning,
                    "advancing the epoch failed: {e}"
                );
                // The file can have the tag. A later bump reads it.
                self.maybe_written = Some(tag);
                if self.state == State::Advancing {
                    self.lose_standby("the epoch file could not be advanced");
                }
            }
        }
    }

    /// The epoch file has `found`, an epoch that this core did not write.
    /// An smbd process fenced because it could not reach the daemon. The
    /// copy can lack changes of that process. A later advance must not
    /// make such a copy restorable. The core answers the waiting promises
    /// unprotected: the file holds a fence. Then the I/O layer starts a new
    /// primary with an empty copy.
    fn discard(&mut self, found: u64) {
        if self.discarded {
            return;
        }
        truenas_ros::log!(
            self.log,
            Level::Warning,
            "another writer fenced the epoch file at {found}; dropping the \
             copy of {} records",
            self.store.len()
        );
        self.discarded = true;
        if let Some(s) = self.session.take() {
            self.close_session(s);
        }
        if let Some(p) = self.pending.take() {
            self.close_session(p);
        }
        self.state = State::Unprotected;
        self.release_all();
        self.effects.push(Effect::Restart);
    }

    fn floor(&self) -> u64 {
        self.epoch.max(self.last_tag)
    }

    fn fence(&mut self) {
        self.state = State::Fencing;
        self.writes += 1;
        self.effects.push(Effect::Bump {
            floor: self.floor(),
        });
    }

    fn lose_standby(&mut self, why: &str) {
        let Some(s) = self.session.take() else { return };
        truenas_ros::log!(self.log, Level::Warning, "standby lost: {why}");
        self.close_session(s);
        match self.state {
            State::Protected | State::Reprotecting | State::Advancing => {
                self.fence();
            }
            State::Resyncing => self.state = State::Unprotected,
            State::Unprotected | State::Fencing => {}
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::single_match_else
)]
mod tests;
