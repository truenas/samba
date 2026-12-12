// Copyright (C) iXsystems, Inc. 2026
// SPDX-License-Identifier: MIT

//! These tests check the stream offsets that SENT events and
//! `tn_smbros_conn_acked()` report.

#![allow(unsafe_code)]
// The test patterns use the low byte of a number.
#![allow(clippy::cast_possible_truncation)]

use std::ffi::c_int;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use truenas_smbros::ffi::{
    TN_SMBROS_SENT, tn_smbros_adopt, tn_smbros_close, tn_smbros_conn_acked,
    tn_smbros_ctx_free, tn_smbros_ctx_new, tn_smbros_next, tn_smbros_send,
};
use truenas_smbros::{Conn, Ctx, TnSmbrosEvent};

const NONE: usize = usize::MAX;
/// This `lend_min` lends the bodies of the test PDUs without a flush.
const LEND: usize = 4096;
/// A PDU of this size does not fit in the socket buffers of `pair()`.
const BIG: usize = 8 << 20;

/// The reactor serves one end of a loopback TCP pair and the test holds the
/// other end as `peer`.
struct Rig {
    ctx: *mut Ctx,
    conn: *mut Conn,
    peer: Option<TcpStream>,
    sock: TcpStream,
}

impl Rig {
    fn new(zero_copy_min: usize) -> Rig {
        let (peer, sock) = pair();
        Rig::adopt(peer, sock, zero_copy_min)
    }

    /// The socket sends up to `len` bytes before the reactor takes it. The
    /// peer reads none of them yet, so the ones that do not fit in its buffer
    /// are not acknowledged. Returns the rig and the bytes that went out.
    fn with_prefix(len: usize) -> (Rig, usize) {
        let (peer, mut sock) = pair();
        sock.set_nonblocking(true).unwrap();
        let buf = vec![6u8; len];
        let mut sent = 0;
        while sent < len {
            match sock.write(&buf[sent..]) {
                Ok(n) => sent += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("write: {e}"),
            }
        }
        sock.set_nonblocking(false).unwrap();
        let mut queued: c_int = 0;
        // SAFETY: TIOCOUTQ writes one int.
        unsafe {
            libc::ioctl(sock.as_raw_fd(), libc::TIOCOUTQ, &raw mut queued)
        };
        assert!(queued > 0, "the prefix is acknowledged already");
        (Rig::adopt(peer, sock, NONE), sent)
    }

    fn adopt(peer: TcpStream, sock: TcpStream, zero_copy_min: usize) -> Rig {
        let ctx = tn_smbros_ctx_new();
        assert!(!ctx.is_null());
        let mut err = 0;
        // SAFETY: the context is live and the socket is open.
        let conn = unsafe {
            tn_smbros_adopt(
                ctx,
                sock.as_raw_fd(),
                1,
                16,
                false,
                NONE,
                NONE,
                zero_copy_min,
                &raw mut err,
            )
        };
        assert!(!conn.is_null(), "adopt failed with {err}");
        Rig {
            ctx,
            conn,
            peer: Some(peer),
            sock,
        }
    }

    fn send(&self, pdu: &[u8], lend_min: usize, cookie: u64) {
        let vecs = [iov(&pdu[..4]), iov(&pdu[4..])];
        let mut lent = false;
        // SAFETY: the vectors stay valid and unchanged until their SENT
        // events.
        let rc = unsafe {
            tn_smbros_send(
                self.conn,
                vecs.as_ptr(),
                2,
                lend_min,
                cookie,
                &raw mut lent,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(lent, lend_min != NONE);
    }

    fn send_all(&self, pdus: &[Vec<u8>], lend_min: usize) {
        for (i, p) in pdus.iter().enumerate() {
            self.send(p, lend_min, i as u64);
        }
    }

    fn next_event(&self, end: Instant) -> Option<TnSmbrosEvent> {
        let mut ev = TnSmbrosEvent::bare(0, 0);
        while Instant::now() < end {
            // SAFETY: the context is live and `ev` has room for one event.
            if unsafe { tn_smbros_next(self.ctx, &raw mut ev) } {
                return Some(ev);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        None
    }

    fn sent_ends(&self, n: usize) -> Vec<u64> {
        let end = Instant::now() + Duration::from_secs(5);
        let mut ends = vec![0u64; n];
        let mut got = 0;
        while got < n {
            let Some(ev) = self.next_event(end) else {
                break;
            };
            if ev.kind == TN_SMBROS_SENT {
                ends[ev.cookie as usize] = ev.sent_end;
                got += 1;
            }
        }
        assert_eq!(got, n, "SENT events");
        ends
    }

    fn acked(&self) -> u64 {
        let mut acked = 0;
        // SAFETY: the connection is live, `sock` is the adopted socket and
        // `acked` has room for a u64.
        let rc = unsafe {
            tn_smbros_conn_acked(
                self.conn,
                self.sock.as_raw_fd(),
                &raw mut acked,
            )
        };
        assert_eq!(rc, 0);
        acked
    }

    /// Wait until the acked offset is `want`, and fail if it passes `want`.
    fn wait_acked(&self, want: u64) {
        let end = Instant::now() + Duration::from_secs(5);
        while self.acked() < want && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(self.acked(), want);
    }

    /// The bytes that the kernel of the peer received.
    fn peer_received(&self) -> u64 {
        // SAFETY: tcp_info is plain data, so zero bytes are a valid value.
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len =
            libc::socklen_t::try_from(size_of::<libc::tcp_info>()).unwrap();
        let fd = self.peer.as_ref().unwrap().as_raw_fd();
        // SAFETY: getsockopt writes at most `len` bytes to `info`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                (&raw mut info).cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0);
        info.tcpi_bytes_received
    }

    fn read_all(&mut self, bytes: usize) -> Vec<u8> {
        let mut got = vec![0u8; bytes];
        self.peer.as_mut().unwrap().read_exact(&mut got).unwrap();
        got
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        // SAFETY: the test does not use them after this.
        unsafe {
            tn_smbros_close(self.conn);
            tn_smbros_ctx_free(self.ctx);
        }
    }
}

/// This makes a loopback TCP pair of the peer and the socket for the reactor.
/// Fixed buffer sizes keep the tests independent of the TCP sysctls.
fn pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (sock, _) = l.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    set_int(&peer, libc::SOL_SOCKET, libc::SO_RCVBUF, 256 << 10);
    set_int(&sock, libc::SOL_SOCKET, libc::SO_SNDBUF, 256 << 10);
    (peer, sock)
}

fn set_int(s: &TcpStream, level: c_int, name: c_int, value: c_int) {
    let len = libc::socklen_t::try_from(size_of::<c_int>()).unwrap();
    // SAFETY: setsockopt reads one int.
    let rc = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            len,
        )
    };
    assert_eq!(rc, 0);
}

fn iov(b: &[u8]) -> libc::iovec {
    libc::iovec {
        iov_base: b.as_ptr().cast_mut().cast(),
        iov_len: b.len(),
    }
}

fn pdu(size: usize, fill: u8) -> Vec<u8> {
    let mut p = vec![fill; 4 + size];
    p[..4].copy_from_slice(&(size as u32).to_be_bytes());
    p
}

fn pdus(sizes: &[usize]) -> Vec<Vec<u8>> {
    sizes
        .iter()
        .enumerate()
        .map(|(i, &n)| pdu(n, i as u8))
        .collect()
}

fn check_ends(ends: &[u64], p: &[Vec<u8>], start: u64) {
    let mut want = start;
    for (i, pdu) in p.iter().enumerate() {
        want += pdu.len() as u64;
        assert_eq!(ends[i], want, "end of PDU {i}");
    }
}

/// A `lend_min` of 0 flushes each PDU, so each one goes out in a send of its
/// own and the offsets add up over the sends.
#[test]
fn sent_end_is_the_stream_offset_after_the_pdu() {
    let mut rig = Rig::new(NONE);
    let p = pdus(&[60, 1000, 8, 300_000, 64, 700_000, 100]);
    let total: usize = p.iter().map(Vec::len).sum();
    rig.send_all(&p, 0);
    // The reactor can only send all of it while the peer reads.
    assert_eq!(rig.read_all(total), p.concat());
    check_ends(&rig.sent_ends(p.len()), &p, 0);
    rig.wait_acked(total as u64);
}

/// Lent PDUs without a flush share zero-copy sends, and the first of these
/// sends starts after a flushed PDU.
#[test]
fn sent_end_with_zero_copy() {
    let mut rig = Rig::new(64 * 1024);
    let first = pdu(100, 9);
    rig.send(&first, 0, 0);
    assert_eq!(rig.read_all(first.len()), first);
    assert_eq!(rig.sent_ends(1)[0], first.len() as u64);
    let p = pdus(&[70_000, 300_000, 5_000, 200_000, 65_536]);
    let total: usize = p.iter().map(Vec::len).sum();
    rig.send_all(&p, LEND);
    assert_eq!(rig.read_all(total), p.concat());
    check_ends(&rig.sent_ends(p.len()), &p, first.len() as u64);
    rig.wait_acked((first.len() + total) as u64);
}

/// Copied PDUs get no SENT event but count in the end of a later lent PDU.
#[test]
fn copied_pdus_count_in_the_offsets() {
    let mut rig = Rig::new(NONE);
    let copied = pdus(&[100, 200, 300]);
    rig.send_all(&copied, NONE);
    let lent = pdu(50, 7);
    rig.send(&lent, 0, 0);
    let total = copied.iter().map(Vec::len).sum::<usize>() + lent.len();
    rig.read_all(total);
    assert_eq!(rig.sent_ends(1)[0], total as u64);
    rig.wait_acked(total as u64);
}

/// The send of a flushed PDU ends with it. Its SENT event comes while the
/// peer has not read the large PDU behind it.
#[test]
fn a_flushed_pdu_ends_the_send() {
    let mut rig = Rig::new(NONE);
    let ahead = pdu(BIG, 1);
    let flushed = pdu(100, 2);
    let behind = pdu(BIG, 3);
    rig.send(&ahead, LEND, 0);
    rig.send(&flushed, 0, 1);
    rig.send(&behind, LEND, 2);
    rig.read_all(ahead.len() + flushed.len());
    let ends = rig.sent_ends(2);
    assert_eq!(ends[1], (ahead.len() + flushed.len()) as u64);
}

/// The acked offset is what the kernel of the peer received, also while a
/// send waits for room in the socket.
#[test]
fn the_acked_offset_is_exact_during_a_send() {
    let mut rig = Rig::new(NONE);
    let first = pdu(108, 4);
    rig.send(&first, 0, 0);
    rig.read_all(first.len());
    rig.wait_acked(first.len() as u64);
    let behind = pdu(BIG, 5);
    rig.send(&behind, LEND, 1);
    // The peer does not read, so the send fills both buffers and waits.
    let end = Instant::now() + Duration::from_secs(5);
    let mut same = None;
    while same.is_none() && Instant::now() < end {
        let received = rig.peer_received();
        if received > first.len() as u64 && rig.acked() == received {
            same = Some(received);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let acked = same.expect("the acked offset is what the peer received");
    assert!(acked < (first.len() + behind.len()) as u64, "acked {acked}");
}

/// Bytes that went out before the reactor took the socket are not part of
/// its byte stream, also the ones that the peer did not acknowledge yet.
#[test]
fn the_acked_offset_starts_at_the_reactor() {
    let (mut rig, prefix) = Rig::with_prefix(BIG);
    let p = pdu(200, 6);
    rig.send(&p, 0, 0);
    rig.read_all(prefix + p.len());
    assert_eq!(rig.sent_ends(1)[0], p.len() as u64);
    rig.wait_acked(p.len() as u64);
}

/// A PDU that waits behind a send when the connection breaks gets a SENT
/// event with an end of 0.
#[test]
fn an_unsent_pdu_ends_at_zero() {
    let mut rig = Rig::new(NONE);
    let ahead = pdu(BIG, 1);
    let waiting = pdu(100, 2);
    rig.send(&ahead, LEND, 0);
    // The send of `ahead` runs, so `waiting` stays in the queue.
    rig.read_all(4096);
    rig.send(&waiting, 0, 1);
    std::thread::sleep(Duration::from_millis(50));
    // A close with unread bytes resets the connection.
    rig.peer = None;
    let ends = rig.sent_ends(2);
    assert_eq!(ends[0], ahead.len() as u64);
    assert_eq!(ends[1], 0);
}
