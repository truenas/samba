// Copyright (C) iXsystems, Inc. 2026
// SPDX-License-Identifier: GPL-3.0-or-later

//! The copy: durable handle records, sorted by persistent id. Rehydration
//! and snapshots read the copy in pages by id.

use crate::proto::{BootId, Node, Op, Owner, Record};
use std::collections::BTreeMap;

/// Metadata of the copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The primary increments it when a rehydration ends.
    pub generation: u64,
    /// On the standby, the epoch of the last complete snapshot. It is 0
    /// while a snapshot arrives. A copy with tag 0 is not restorable.
    pub tag: u64,
    /// The node whose smbd wrote the records.
    pub writer_node: Node,
    /// The boot of that node.
    pub writer_boot: BootId,
    /// On the standby, the primary marked the replica as synced
    /// (`Op::Synced`), and the mark is still valid, see `Standby`. A primary
    /// that serves the replica reports it in each rehydration page.
    pub synced: bool,
}

impl Header {
    /// Returns a header with generation 0, tag 0, no synced mark and the
    /// given writer.
    pub fn empty(writer_node: Node, writer_boot: BootId) -> Header {
        Header {
            generation: 0,
            tag: 0,
            writer_node,
            writer_boot,
            synced: false,
        }
    }
}

/// The records.
#[derive(Debug, Default)]
pub struct Store {
    records: BTreeMap<u64, Record>,
}

/// Returns the size that `r` counts against the byte limits of the daemon.
pub fn charge(r: &Record) -> usize {
    // 40 is an estimate of the fixed fields and the XDR padding.
    40 + r.share.len() + r.body.0.len()
}

impl Store {
    /// Applies `op` to the records.
    pub fn apply(&mut self, op: Op) {
        match op {
            Op::Put(record) => {
                self.records.insert(record.id, record);
            }
            Op::Del(id) => {
                self.records.remove(&id);
            }
            // A mark for the header of the standby, see `Standby`.
            Op::Synced => {}
        }
    }

    /// Returns the ids of the records that `owner` holds, in id order,
    /// except the records of the processes in `keep`. See `Owner::matches`.
    /// Disconnected handles have no owner.
    pub fn owned_by(&self, owner: Owner, keep: &[Owner]) -> Vec<u64> {
        self.records
            .iter()
            .filter(|(_, r)| owner.matches(r.owner) && !keep.contains(&r.owner))
            .map(|(&id, _)| id)
            .collect()
    }

    /// Removes every record.
    pub fn clear(&mut self) {
        self.records.clear();
    }

    /// Returns the number of records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns true if there are no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns a page of records with an id at or above `cursor`, in id
    /// order. If records remain, the page holds at least one. It holds more
    /// only while its charge stays within `max_bytes`. Also returns the
    /// cursor of the next page and whether this is the last page.
    pub fn page(
        &self,
        cursor: u64,
        max_bytes: usize,
    ) -> (Vec<Record>, u64, bool) {
        let mut out = Vec::new();
        let mut used = 0;
        let mut next = cursor;
        for (&id, r) in self.records.range(cursor..) {
            if !out.is_empty() && used + charge(r) > max_bytes {
                return (out, next, false);
            }
            used += charge(r);
            out.push(r.clone());
            match id.checked_add(1) {
                Some(n) => next = n,
                None => return (out, id, true),
            }
        }
        (out, next, true)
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
mod tests {
    use super::*;
    use crate::proto::tests::record;

    #[test]
    fn a_put_replaces_the_record_of_its_id_and_a_delete_removes_it() {
        let mut s = Store::default();
        s.apply(Op::Put(record(1, 10, b"aaaa")));
        s.apply(Op::Put(record(2, 10, b"bb")));
        s.apply(Op::Put(record(1, 11, b"a")));
        s.apply(Op::Del(2));
        s.apply(Op::Del(3));
        assert_eq!(s.page(0, usize::MAX).0, vec![record(1, 11, b"a")]);
        s.clear();
        assert!(s.is_empty());
    }

    #[test]
    fn owned_by_skips_other_processes_and_disconnected_handles() {
        let mut s = Store::default();
        s.apply(Op::Put(record(1, 10, b"x")));
        s.apply(Op::Put(record(2, 20, b"x")));
        s.apply(Op::Put(record(3, 0, b"x")));
        let mut gone = record(4, 10, b"x");
        gone.owner.unique_id = 8;
        s.apply(Op::Put(gone));
        let ten = Owner {
            pid: 10,
            unique_id: 7,
        };
        assert_eq!(s.owned_by(ten, &[]), vec![1]);
        assert_eq!(s.owned_by(Owner::DISCONNECTED, &[]), Vec::<u64>::new());
    }

    #[test]
    fn pages_cover_every_record_once_in_id_order() {
        let mut s = Store::default();
        for id in [5u64, 1, 9, 3, u64::MAX] {
            s.apply(Op::Put(record(id, 1, &[0; 100])));
        }
        let one = charge(&record(1, 1, &[0; 100]));
        let mut cursor = 0;
        let mut seen = Vec::new();
        loop {
            let (records, next, last) = s.page(cursor, 2 * one);
            assert!(!records.is_empty() && records.len() <= 2);
            seen.extend(records.iter().map(|r| r.id));
            if last {
                break;
            }
            cursor = next;
        }
        assert_eq!(seen, vec![1, 3, 5, 9, u64::MAX]);
        let (records, _, last) = s.page(0, 0);
        assert_eq!((records.len(), last), (1, false));
    }

    #[test]
    fn a_unique_id_of_zero_matches_any_process_with_the_pid() {
        let mut s = Store::default();
        s.apply(Op::Put(record(1, 10, b"x")));
        let mut other = record(2, 10, b"x");
        other.owner.unique_id = 99;
        s.apply(Op::Put(other));
        s.apply(Op::Put(record(3, 11, b"x")));
        assert_eq!(
            s.owned_by(
                Owner {
                    pid: 10,
                    unique_id: 0
                },
                &[]
            ),
            vec![1, 2]
        );
    }
}
