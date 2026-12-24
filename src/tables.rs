use crate::announce_cap::release_precedes;
use crate::constants::{PACKET_HASH_LENGTH, PUBLIC_KEY_LENGTH, RANDOM_HASH_LENGTH};
use crate::packet_buffer::PacketBuffer;

pub type InterfaceId = u8;
pub type Hash16 = [u8; 16];
pub type Hash32 = [u8; PACKET_HASH_LENGTH];

/// Fixed-capacity FIFO queue. Storage fields are public but hidden from the
/// generated API so the FFI constructor can initialize large tables in place.
/// Normal callers must use the methods: direct field mutation can violate the
/// length, head and occupancy invariants those methods assume. This placement
/// restriction also applies to the hidden storage fields of the tables below.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Queue<T: Copy, const N: usize> {
    #[doc(hidden)]
    pub entries: [Option<T>; N],
    #[doc(hidden)]
    pub head: usize,
    #[doc(hidden)]
    pub len: usize,
}

impl<T: Copy, const N: usize> Queue<T, N> {
    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            head: 0,
            len: 0,
        }
    }

    /// Empty the queue in place without constructing its storage on the stack.
    pub fn clear(&mut self) {
        self.entries.fill(None);
        self.head = 0;
        self.len = 0;
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Push `value`, replacing the oldest entry when full. Returns `true` only
    /// when an existing entry was evicted. With `N == 0`, discards the supplied
    /// value and returns `false`; the result is not an insertion-success flag.
    pub fn push_drop_oldest(&mut self, value: T) -> bool {
        if N == 0 {
            return false;
        }
        if self.len == N {
            self.entries[self.head] = Some(value);
            self.head = (self.head + 1) % N;
            true
        } else {
            let idx = (self.head + self.len) % N;
            self.entries[idx] = Some(value);
            self.len += 1;
            false
        }
    }

    /// Borrow the front entry without removing it (so a consumer can size a buffer before popping).
    pub fn peek(&self) -> Option<&T> {
        if self.len == 0 || N == 0 {
            return None;
        }
        self.entries[self.head].as_ref()
    }

    /// Borrow entries in FIFO order without changing queue state.
    /// Use the queue methods to preserve the underlying ring invariants.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        (0..self.len).filter_map(|offset| {
            let idx = (self.head + offset) % N.max(1);
            self.entries[idx].as_ref()
        })
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.entries.iter_mut().flatten()
    }

    pub(crate) fn get_mut(&mut self, offset: usize) -> Option<&mut T> {
        if offset >= self.len || N == 0 {
            return None;
        }
        self.entries[(self.head + offset) % N].as_mut()
    }

    /// Remove the entry at `offset` in FIFO order, preserving the remaining entries' order.
    /// Returns `None` if the offset is absent.
    pub fn remove(&mut self, offset: usize) -> Option<T> {
        if offset >= self.len || N == 0 {
            return None;
        }

        let idx = (self.head + offset) % N;
        let value = self.entries[idx].take();
        for shift in offset..self.len - 1 {
            let from = (self.head + shift + 1) % N;
            let to = (self.head + shift) % N;
            self.entries[to] = self.entries[from].take();
        }
        self.len -= 1;
        value
    }

    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 || N == 0 {
            return None;
        }
        let value = self.entries[self.head].take();
        self.head = (self.head + 1) % N;
        self.len -= 1;
        value
    }
}

impl<T: Copy, const N: usize> Default for Queue<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketHashEntry {
    hash: Hash32,
    expires_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketHashTable<const N: usize> {
    #[doc(hidden)]
    pub entries: [Option<PacketHashEntry>; N],
}

impl<const N: usize> PacketHashTable<N> {
    /// Clear entries in their final storage, without a capacity-sized temporary.
    pub fn clear(&mut self) {
        self.entries.fill(None);
    }

    pub const fn new() -> Self {
        Self { entries: [None; N] }
    }

    /// Expire old entries, then retain an unseen hash, evicting the earliest
    /// expiry if full. Returns `false` for a retained duplicate without refreshing
    /// its expiry. With `N == 0`, returns `true` but retains nothing. The caller
    /// supplies a future expiry and monotonic `now_ms`.
    pub fn insert(&mut self, hash: Hash32, expires_ms: u64, now_ms: u64) -> bool {
        self.expire(now_ms);
        for entry in self.entries.iter().flatten() {
            if entry.hash == hash {
                return false;
            }
        }

        let replacement = self
            .entries
            .iter()
            .position(Option::is_none)
            .or_else(|| oldest_index(&self.entries, |entry| entry.expires_ms));
        if let Some(idx) = replacement {
            self.entries[idx] = Some(PacketHashEntry { hash, expires_ms });
        }
        true
    }

    /// Non-inserting membership check, so duplicate detection can precede a fallible
    /// send while the hash is only consumed after the send succeeds.
    pub fn contains(&mut self, hash: &Hash32, now_ms: u64) -> bool {
        self.expire(now_ms);
        self.entries
            .iter()
            .flatten()
            .any(|entry| entry.hash == *hash)
    }

    pub fn expire(&mut self, now_ms: u64) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| now_ms >= entry.expires_ms) {
                *slot = None;
            }
        }
    }
}

impl<const N: usize> Default for PacketHashTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`PathTable::upsert`] did with an announce's path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathInsert {
    /// Not stored.
    Refused,
    /// Stored as a new or fresher path.
    Updated,
    /// Stored over an unresponsive route with the same emission; the
    /// announce is not rebroadcast.
    TableOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathEntry {
    pub destination_hash: Hash16,
    pub next_hop: Option<Hash16>,
    pub hops: u8,
    pub interface_id: InterfaceId,
    pub expires_ms: u64,
    pub last_seen_ms: u64,
    pub packet_hash: Hash32,
    pub random_hash: [u8; RANDOM_HASH_LENGTH],
    pub public_key: [u8; PUBLIC_KEY_LENGTH],
    /// Low-priority path learned from unsolicited bulk-interface traffic.
    /// For a new destination, eviction prefers bulk entries; a bulk newcomer
    /// cannot evict a non-bulk path. Existing-destination updates are separate.
    pub bulk: bool,
    /// A failed link attempt marked this route unresponsive (Transport.py).
    pub unresponsive: bool,
}

impl PathEntry {
    /// Unexpired, or instance-local (0 hops), which never times out (Transport.py).
    pub fn is_live(self, now_ms: u64) -> bool {
        self.hops == 0 || now_ms < self.expires_ms
    }

    /// When the path stops being live: never for an instance-local path,
    /// which eviction therefore takes last.
    pub fn live_until(self) -> u64 {
        if self.hops == 0 {
            u64::MAX
        } else {
            self.expires_ms
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathTable<const N: usize> {
    #[doc(hidden)]
    pub entries: [Option<PathEntry>; N],
    /// Placement-only bookkeeping. Do not reset while owner-held tokens exist.
    #[doc(hidden)]
    pub generations: [u64; N],
    /// A compact cost slot beside each path. Zero means no advertised cost.
    #[doc(hidden)]
    pub link_costs: [u16; N],
    #[doc(hidden)]
    pub last_generation: u64,
}

impl<const N: usize> PathTable<N> {
    /// Clear entries in their final storage, without a capacity-sized temporary.
    pub fn clear(&mut self) {
        self.entries.fill(None);
        self.link_costs.fill(0);
    }

    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            generations: [0; N],
            link_costs: [0; N],
            last_generation: 0,
        }
    }

    // Identities belong to this table instance and are never recycled, including
    // after expiry/removal. Zero is the invalid/unassigned identity.
    pub(crate) fn next_generation(&self) -> Option<u64> {
        if N == 0 {
            None
        } else {
            self.last_generation.checked_add(1)
        }
    }

    pub(crate) fn generation(&self, key: &Hash16, now_ms: u64) -> Option<u64> {
        self.entries
            .iter()
            .zip(self.generations.iter())
            .find_map(|(slot, generation)| {
                slot.as_ref()
                    .filter(|entry| &entry.destination_hash == key && entry.is_live(now_ms))
                    .and_then(|_| (*generation != 0).then_some(*generation))
            })
    }

    pub(crate) fn get_generation(&self, generation: u64, now_ms: u64) -> Option<&PathEntry> {
        if generation == 0 {
            return None;
        }
        self.entries
            .iter()
            .zip(self.generations.iter())
            .find_map(|(slot, current)| {
                slot.as_ref()
                    .filter(|entry| *current == generation && entry.is_live(now_ms))
            })
    }

    /// Look up a stored path without checking expiry. Use [`Self::get_live`]
    /// before routing traffic through it.
    pub fn get(&self, destination_hash: &Hash16) -> Option<&PathEntry> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| &entry.destination_hash == destination_hash)
    }

    pub fn get_live(&self, destination_hash: &Hash16, now_ms: u64) -> Option<&PathEntry> {
        self.get(destination_hash)
            .and_then(|entry| entry.is_live(now_ms).then_some(entry))
    }

    /// The latest accepted stamp's Link cost, if the route is live.
    pub fn link_cost_fp(&self, destination_hash: &Hash16, now_ms: u64) -> Option<u16> {
        self.entries
            .iter()
            .zip(self.link_costs.iter().copied())
            .find_map(|(entry, cost)| {
                entry.as_ref().filter(|entry| {
                    &entry.destination_hash == destination_hash && entry.is_live(now_ms)
                })?;
                cost.checked_sub(1)
            })
    }

    /// Renew a route on proof of destination liveness, like Python `mark_path_responsive`
    /// (Transport.py): the lifetime restarts at `now_ms` with the span it
    /// was learned with, and the route is responsive again.
    pub fn mark_responsive(&mut self, destination_hash: &Hash16, now_ms: u64) -> bool {
        let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| &entry.destination_hash == destination_hash && entry.is_live(now_ms))
        else {
            return false;
        };
        let lifetime = entry.expires_ms.saturating_sub(entry.last_seen_ms);
        entry.last_seen_ms = now_ms;
        entry.expires_ms = now_ms.saturating_add(lifetime);
        entry.unresponsive = false;
        true
    }

    /// Python `mark_path_unresponsive` (Transport.py).
    pub fn mark_unresponsive(&mut self, destination_hash: &Hash16) -> bool {
        let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| &entry.destination_hash == destination_hash)
        else {
            return false;
        };
        entry.unresponsive = true;
        true
    }

    /// Set a route's hop count in place, as a transit LRPROOF rebalance does
    /// (Transport.py).
    pub fn set_hops(&mut self, destination_hash: &Hash16, hops: u8) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| &entry.destination_hash == destination_hash)
        {
            entry.hops = hops;
        }
    }

    /// Borrow a stored path's public key without checking expiry or authenticity.
    /// This is path-cache state, not a separate trusted identity store.
    pub fn known_public_key(&self, destination_hash: &Hash16) -> Option<&[u8; PUBLIC_KEY_LENGTH]> {
        self.get(destination_hash).map(|entry| &entry.public_key)
    }

    /// Immediately remove a failed route, like trusted rns-transport's
    /// PathTable::expire(destination). Known identities are stored separately.
    /// An instance-local (0-hop) route is reported and kept, as upstream's is.
    pub fn drop_path(&mut self, destination_hash: &Hash16) -> bool {
        if let Some(slot) = self.entries.iter_mut().find(|slot| {
            slot.as_ref()
                .is_some_and(|entry| &entry.destination_hash == destination_hash)
        }) {
            if slot.is_some_and(|entry| entry.hops != 0) {
                *slot = None;
            }
            true
        } else {
            false
        }
    }

    /// Drop every path via a replaced interface (trusted `drop_all_via`).
    pub fn remove_interface(&mut self, interface: InterfaceId) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| entry.interface_id == interface) {
                *slot = None;
            }
        }
    }

    pub fn live_count(&self, now_ms: u64) -> usize {
        self.entries
            .iter()
            .flatten()
            .filter(|entry| entry.is_live(now_ms))
            .count()
    }

    /// Insert an already-validated announce's path after expiring old routes.
    /// For a retained destination, require a different random hash and a newer
    /// 40-bit emission value; no earlier announce history survives route removal.
    /// New destinations use free space or the bulk-aware eviction policy. Returns
    /// `false` for a rejected replacement, no eligible slot, or generation exhaustion.
    /// The caller checks signatures, key binding and the new entry's expiry.
    pub fn insert_or_update(&mut self, entry: PathEntry, now_ms: u64) -> bool {
        self.upsert(entry, now_ms) != PathInsert::Refused
    }

    /// As [`Self::insert_or_update`], saying whether the entry only replaced
    /// an unresponsive route with the same emission, which is not rebroadcast
    /// (Transport.py).
    pub fn upsert(&mut self, entry: PathEntry, now_ms: u64) -> PathInsert {
        self.upsert_with_link_cost(entry, now_ms, None)
    }

    pub(crate) fn upsert_with_link_cost(
        &mut self,
        entry: PathEntry,
        now_ms: u64,
        cost: Option<u16>,
    ) -> PathInsert {
        let cost = cost.map_or(0, |value| value.saturating_add(1));
        self.expire(now_ms);
        if let Some(idx) = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|old| old.destination_hash == entry.destination_hash))
        {
            let old = self.entries[idx].unwrap();
            // Emission-timebase freshness / anti-replay gate (upstream Transport.py,
            // rns-transport actor/inbound.rs:365-382). `announce_emitted` is the big-endian timestamp in
            // random_hash[5:10]. NOTE: the lite keeps a 1-deep blob history per path (the bounded
            // random_blob ring is a deliberate MCU memory trade-off); the emission-timebase
            // comparison is the primary replay defense, so a replayed announce (emitted <= stored)
            // cannot pin or evict a live path even with single-blob history.
            let new_emitted = announce_emitted(&entry.random_hash);
            let old_emitted = announce_emitted(&old.random_hash);
            let random_seen = entry.random_hash == old.random_hash;
            let (should_replace, outcome) = if entry.hops <= old.hops {
                // Equal-or-closer hop: accept only an unseen, more-recently-emitted announce.
                (
                    !random_seen && new_emitted > old_emitted,
                    PathInsert::Updated,
                )
            } else if !old.is_live(now_ms) || new_emitted > old_emitted {
                // Farther hop: accept only if the path expired or the announce is newer.
                (!random_seen, PathInsert::Updated)
            } else {
                // Transport.py: the same emission replaces only an unresponsive route.
                (
                    new_emitted == old_emitted && old.unresponsive,
                    PathInsert::TableOnly,
                )
            };
            return if should_replace && self.replace_entry(idx, entry, cost) {
                outcome
            } else {
                PathInsert::Refused
            };
        }

        let replacement =
            self.entries.iter().position(Option::is_none).or_else(|| {
                class_victim(&self.entries, entry.bulk, |e| e.bulk, PathEntry::live_until)
            });
        match replacement {
            Some(idx) if self.replace_entry(idx, entry, cost) => PathInsert::Updated,
            _ => PathInsert::Refused,
        }
    }

    fn replace_entry(&mut self, idx: usize, entry: PathEntry, cost: u16) -> bool {
        // A fresh announce over the same live route does not invalidate queued bytes.
        // Removal/expiry clears the slot first, so a later relearn still mints a new owner.
        if self.entries[idx].is_some_and(|old| {
            old.destination_hash == entry.destination_hash
                && old.interface_id == entry.interface_id
                && old.next_hop == entry.next_hop
                && old.hops == entry.hops
        }) {
            self.entries[idx] = Some(entry);
            self.link_costs[idx] = cost;
            return true;
        }
        let Some(generation) = self.next_generation() else {
            return false;
        };
        self.entries[idx] = Some(entry);
        self.link_costs[idx] = cost;
        self.generations[idx] = generation;
        self.last_generation = generation;
        true
    }

    pub fn expire(&mut self, now_ms: u64) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| !entry.is_live(now_ms)) {
                *slot = None;
            }
        }
    }
}

impl<const N: usize> Default for PathTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CachedAnnounce {
    pub destination_hash: Hash16,
    pub raw: PacketBuffer,
    pub hops: u8,
    pub expires_ms: u64,
    /// Follows [`PathEntry::bulk`].
    pub bulk: bool,
}

impl CachedAnnounce {
    /// Kept as long as its path: an instance-local one never times out.
    fn is_live(self, now_ms: u64) -> bool {
        self.hops == 0 || now_ms < self.expires_ms
    }

    fn retention(self) -> u64 {
        if self.hops == 0 {
            u64::MAX
        } else {
            self.expires_ms
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnnounceCache<const N: usize> {
    #[doc(hidden)]
    pub entries: [Option<CachedAnnounce>; N],
}

impl<const N: usize> AnnounceCache<N> {
    /// Clear entries in their final storage, without a capacity-sized temporary.
    pub fn clear(&mut self) {
        self.entries.fill(None);
    }

    pub const fn new() -> Self {
        Self { entries: [None; N] }
    }

    pub fn get(&self, destination_hash: &Hash16, now_ms: u64) -> Option<&CachedAnnounce> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| &entry.destination_hash == destination_hash && entry.is_live(now_ms))
    }

    /// Cache an already-validated announce, replacing an existing destination
    /// without a freshness comparison. New destinations follow bulk-aware
    /// eviction; insertion can silently do nothing when no slot is eligible.
    /// The caller checks consistency with the selected live path.
    pub fn insert(&mut self, entry: CachedAnnounce, now_ms: u64) {
        self.expire(now_ms);
        if let Some(slot) = self
            .entries
            .iter_mut()
            .find(|slot| slot.is_some_and(|old| old.destination_hash == entry.destination_hash))
        {
            *slot = Some(entry);
            return;
        }
        let replacement = self.entries.iter().position(Option::is_none).or_else(|| {
            class_victim(
                &self.entries,
                entry.bulk,
                |e| e.bulk,
                CachedAnnounce::retention,
            )
        });
        if let Some(idx) = replacement {
            self.entries[idx] = Some(entry);
        }
    }

    /// Discard cached announces whose destination has no live route.
    /// This checks route presence, not signature validity or whether cached bytes
    /// belong to the route's current announce.
    pub fn retain_paths<const P: usize>(&mut self, paths: &PathTable<P>, now_ms: u64) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| paths.get_live(&entry.destination_hash, now_ms).is_none()) {
                *slot = None;
            }
        }
    }

    pub fn expire(&mut self, now_ms: u64) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| !entry.is_live(now_ms)) {
                *slot = None;
            }
        }
    }
}

impl<const N: usize> Default for AnnounceCache<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScheduledAnnounce {
    pub destination_hash: Hash16,
    pub packet: PacketBuffer,
    pub interface_id: InterfaceId,
    pub due_ms: u64,
    pub expires_ms: u64,
    pub block_rebroadcast: bool,
    /// Post-increment hops of the learned announce (trusted `AnnounceEntry::hops`).
    pub hops: u8,
    pub retries: u8,
    pub local_rebroadcasts: u8,
    /// Registry interface slots still owed this rebroadcast, each waiting on its announce gate
    /// (trusted per-interface announce queue). Zero for hosts without a registry.
    pub pending_targets: u8,
    /// Set aside while a path response for the destination waits (Python `held_announces`,
    /// Transport.py): never due and invisible to destination lookups.
    pub held: bool,
}

impl ScheduledAnnounce {
    /// `due_ms` of an entry with no send left to schedule, kept only for its pending targets.
    pub const PENDING_ONLY: u64 = u64::MAX;

    pub(crate) const fn pending_only(&self) -> bool {
        self.due_ms == Self::PENDING_ONLY
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnnounceSchedule<const N: usize> {
    #[doc(hidden)]
    pub entries: [Option<ScheduledAnnounce>; N],
}

impl<const N: usize> AnnounceSchedule<N> {
    /// Clear entries in their final storage, without a capacity-sized temporary.
    pub fn clear(&mut self) {
        self.entries.fill(None);
    }

    pub const fn new() -> Self {
        Self { entries: [None; N] }
    }

    /// Insert or replace by destination after expiring old entries.
    /// When full, evict a pending-only entry with the most hops, then latest
    /// expiry; if none exists, evict the earliest-expiring entry. Equal values
    /// use physical slot order. Insertion itself does not check an airtime gate.
    pub fn insert(&mut self, entry: ScheduledAnnounce, now_ms: u64) {
        self.expire(now_ms);
        if let Some(slot) = self.entries.iter_mut().find(|slot| {
            slot.is_some_and(|old| !old.held && old.destination_hash == entry.destination_hash)
        }) {
            *slot = Some(entry);
            return;
        }

        let replacement = self
            .entries
            .iter()
            .position(Option::is_none)
            .or_else(|| self.last_released_pending())
            .or_else(|| oldest_index(&self.entries, |entry| entry.expires_ms));
        if let Some(idx) = replacement {
            self.entries[idx] = Some(entry);
        }
    }

    fn last_released_pending(&self) -> Option<usize> {
        let mut last: Option<(usize, ScheduledAnnounce)> = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            let Some(entry) = entry.filter(ScheduledAnnounce::pending_only) else {
                continue;
            };
            if last.is_none_or(|(_, worst)| {
                release_precedes(worst.hops, worst.expires_ms, entry.hops, entry.expires_ms)
            }) {
                last = Some((idx, entry));
            }
        }
        last.map(|(idx, _)| idx)
    }

    /// Take the next announce owed to registry `slot` (0..7), preferring fewer
    /// hops then earlier expiry, and clear its pending bit. Expiry order represents
    /// learn order only when callers use a common lifetime. This does not check
    /// the interface gate or transmit; the caller handles failure after release.
    pub fn release_pending(&mut self, slot: usize, now_ms: u64) -> Option<ScheduledAnnounce> {
        self.expire(now_ms);
        let bit = 1u8.checked_shl(u32::try_from(slot).ok()?)?;
        let mut first: Option<(usize, ScheduledAnnounce)> = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            let Some(entry) = entry.filter(|entry| entry.pending_targets & bit != 0) else {
                continue;
            };
            if first.is_none_or(|(_, best)| {
                release_precedes(entry.hops, entry.expires_ms, best.hops, best.expires_ms)
            }) {
                first = Some((idx, entry));
            }
        }
        let (idx, mut released) = first?;
        released.pending_targets &= !bit;
        self.entries[idx] =
            (released.pending_targets != 0 || !released.pending_only()).then_some(released);
        Some(released)
    }

    /// Forget every rebroadcast still owed to registry `slot`.
    pub fn clear_target(&mut self, slot: usize) {
        let Some(bit) = u32::try_from(slot).ok().and_then(|s| 1u8.checked_shl(s)) else {
            return;
        };
        for entry in &mut self.entries {
            if let Some(scheduled) = entry {
                scheduled.pending_targets &= !bit;
                if scheduled.pending_targets == 0 && scheduled.pending_only() {
                    *entry = None;
                }
            }
        }
    }

    /// Expire entries and remove the first due entry in physical slot order.
    /// This does not select the earliest deadline, check an interface gate or
    /// preserve pending-target bits elsewhere; the returned entry belongs to the caller.
    pub fn pop_due(&mut self, now_ms: u64) -> Option<ScheduledAnnounce> {
        self.expire(now_ms);
        let idx = self
            .entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| !entry.held && now_ms >= entry.due_ms))?;
        self.entries[idx].take()
    }

    pub fn get_mut(&mut self, destination_hash: &Hash16) -> Option<&mut ScheduledAnnounce> {
        self.entries
            .iter_mut()
            .flatten()
            .find(|entry| !entry.held && entry.destination_hash == *destination_hash)
    }

    pub fn remove(&mut self, destination_hash: &Hash16) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| !entry.held && entry.destination_hash == *destination_hash)
            {
                *slot = None;
            }
        }
    }

    /// Hold the destination's queued entry, replacing any entry held before.
    pub fn hold(&mut self, destination_hash: &Hash16) {
        if self.get_mut(destination_hash).is_none() {
            return;
        }
        for slot in &mut self.entries {
            if let Some(entry) = slot
                .as_mut()
                .filter(|e| e.destination_hash == *destination_hash)
            {
                if entry.held {
                    *slot = None;
                } else {
                    entry.held = true;
                }
            }
        }
    }

    /// Reinsert the destination's held entry (Transport.py).
    pub fn release_held(&mut self, destination_hash: &Hash16) -> bool {
        if !self
            .entries
            .iter()
            .flatten()
            .any(|entry| entry.held && entry.destination_hash == *destination_hash)
        {
            return false;
        }
        self.remove(destination_hash);
        for entry in self.entries.iter_mut().flatten() {
            if entry.destination_hash == *destination_hash {
                entry.held = false;
            }
        }
        true
    }

    pub fn remove_interface(&mut self, interface: InterfaceId) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| entry.interface_id == interface) {
                *slot = None;
            }
        }
    }

    pub fn expire(&mut self, now_ms: u64) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| now_ms >= entry.expires_ms) {
                *slot = None;
            }
        }
    }
}

impl<const N: usize> Default for AnnounceSchedule<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReverseEntry {
    pub proof_hash: Hash16,
    pub receiving_interface: InterfaceId,
    pub outbound_interface: InterfaceId,
    pub expires_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReverseTable<const N: usize> {
    #[doc(hidden)]
    pub entries: [Option<ReverseEntry>; N],
    /// Placement-only bookkeeping. Do not reset while owner-held tokens exist.
    #[doc(hidden)]
    pub generations: [u64; N],
    #[doc(hidden)]
    pub last_generation: u64,
}

impl<const N: usize> ReverseTable<N> {
    /// Clear entries in their final storage, without a capacity-sized temporary.
    pub fn clear(&mut self) {
        self.entries.fill(None);
    }

    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            generations: [0; N],
            last_generation: 0,
        }
    }

    // Identities belong to this table instance and are never recycled, including
    // after expiry/removal. Zero is the invalid/unassigned identity.
    pub(crate) fn next_generation(&self) -> Option<u64> {
        if N == 0 {
            None
        } else {
            self.last_generation.checked_add(1)
        }
    }

    #[cfg(test)]
    pub(crate) fn generation(&self, key: &Hash16, now_ms: u64) -> Option<u64> {
        self.entries
            .iter()
            .zip(self.generations.iter())
            .find_map(|(slot, generation)| {
                slot.as_ref()
                    .filter(|entry| &entry.proof_hash == key && now_ms < entry.expires_ms)
                    .and_then(|_| (*generation != 0).then_some(*generation))
            })
    }

    pub(crate) fn get_generation(&self, generation: u64, now_ms: u64) -> Option<&ReverseEntry> {
        if generation == 0 {
            return None;
        }
        self.entries
            .iter()
            .zip(self.generations.iter())
            .find_map(|(slot, current)| {
                slot.as_ref()
                    .filter(|entry| *current == generation && now_ms < entry.expires_ms)
            })
    }

    /// Replace a matching proof hash, use a free slot, or evict the earliest
    /// expiry after purging expired entries. Does nothing when capacity is zero
    /// or the generation counter is exhausted. The caller validates the entry.
    pub fn insert(&mut self, entry: ReverseEntry, now_ms: u64) {
        self.expire(now_ms);
        let Some(generation) = self.next_generation() else {
            return;
        };
        let replacement = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|old| old.proof_hash == entry.proof_hash))
            .or_else(|| self.entries.iter().position(Option::is_none))
            .or_else(|| oldest_index(&self.entries, |entry| entry.expires_ms));
        if let Some(idx) = replacement {
            self.entries[idx] = Some(entry);
            self.generations[idx] = generation;
            self.last_generation = generation;
        }
    }

    pub fn get(&self, proof_hash: &Hash16, now_ms: u64) -> Option<&ReverseEntry> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| &entry.proof_hash == proof_hash && now_ms < entry.expires_ms)
    }

    pub fn remove(&mut self, proof_hash: &Hash16, now_ms: u64) -> Option<ReverseEntry> {
        self.take_with_generation(proof_hash, now_ms)
            .map(|(entry, _)| entry)
    }

    pub(crate) fn take_with_generation(
        &mut self,
        proof_hash: &Hash16,
        now_ms: u64,
    ) -> Option<(ReverseEntry, u64)> {
        self.expire(now_ms);
        let idx = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|entry| &entry.proof_hash == proof_hash))?;
        self.entries[idx]
            .take()
            .map(|entry| (entry, self.generations[idx]))
    }

    /// Undo a just-consumed reverse entry after queue admission failed. No table mutation
    /// may intervene: enqueue only changes outbound storage, leaving the original slot free.
    pub(crate) fn restore_consumed(&mut self, entry: ReverseEntry, generation: u64) {
        if let Some(idx) = self.entries.iter().position(Option::is_none) {
            self.entries[idx] = Some(entry);
            self.generations[idx] = generation;
        }
    }

    pub fn remove_interface(&mut self, interface: InterfaceId) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| {
                entry.receiving_interface == interface || entry.outbound_interface == interface
            }) {
                *slot = None;
            }
        }
    }

    pub fn expire(&mut self, now_ms: u64) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| now_ms >= entry.expires_ms) {
                *slot = None;
            }
        }
    }
}

impl<const N: usize> Default for ReverseTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkEntry {
    pub link_id: Hash16,
    /// Destination the link request was forwarded to.
    pub destination_hash: Hash16,
    /// Identity authenticated by the destination's announce when the request was admitted.
    /// Retained independently of the route table so path churn cannot break LRPROOF validation.
    pub destination_ed25519: Option<[u8; 32]>,
    pub receiving_interface: InterfaceId,
    pub outbound_interface: InterfaceId,
    pub remaining_hops: u8,
    pub taken_hops: u8,
    pub requested_mode: u8,
    pub accepted_mtu_ceiling: u16,
    pub validated: bool,
    /// An end closed the Link: it still routes, but a new Link may take its slot.
    pub closed: bool,
    pub expires_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkTable<const N: usize> {
    #[doc(hidden)]
    pub entries: [Option<LinkEntry>; N],
    /// Placement-only bookkeeping. Do not reset while owner-held tokens exist.
    #[doc(hidden)]
    pub generations: [u64; N],
    #[doc(hidden)]
    pub last_generation: u64,
}

impl<const N: usize> LinkTable<N> {
    /// Clear entries in their final storage, without a capacity-sized temporary.
    pub fn clear(&mut self) {
        self.entries.fill(None);
    }

    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            generations: [0; N],
            last_generation: 0,
        }
    }

    // Identities belong to this table instance and are never recycled, including
    // after expiry/removal. Zero is the invalid/unassigned identity.
    pub(crate) fn next_generation(&self) -> Option<u64> {
        if N == 0 {
            None
        } else {
            self.last_generation.checked_add(1)
        }
    }

    pub(crate) fn generation(&self, key: &Hash16, now_ms: u64) -> Option<u64> {
        self.entries
            .iter()
            .zip(self.generations.iter())
            .find_map(|(slot, generation)| {
                slot.as_ref()
                    .filter(|entry| &entry.link_id == key && now_ms < entry.expires_ms)
                    .and_then(|_| (*generation != 0).then_some(*generation))
            })
    }

    pub(crate) fn get_generation(&self, generation: u64, now_ms: u64) -> Option<&LinkEntry> {
        if generation == 0 {
            return None;
        }
        self.entries
            .iter()
            .zip(self.generations.iter())
            .find_map(|(slot, current)| {
                slot.as_ref()
                    .filter(|entry| *current == generation && now_ms < entry.expires_ms)
            })
    }

    /// Replace a matching Link, use a free slot, take a closed Link's, or evict the
    /// earliest expiry. Call [`Self::has_free_slot`] first when admitting a new Link must
    /// not evict an open one. Zero capacity or generation exhaustion prevents insertion;
    /// this method does not validate handshake evidence or report insertion success.
    pub fn insert(&mut self, entry: LinkEntry, now_ms: u64) {
        self.expire(now_ms);
        let Some(generation) = self.next_generation() else {
            return;
        };
        let replacement = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|old| old.link_id == entry.link_id))
            .or_else(|| self.entries.iter().position(Option::is_none))
            .or_else(|| {
                oldest_index(&self.entries, |entry| {
                    entry.expires_ms | (u64::from(!entry.closed) << 63)
                })
            });
        if let Some(idx) = replacement {
            self.entries[idx] = Some(entry);
            self.generations[idx] = generation;
            self.last_generation = generation;
        }
    }

    /// Expire old entries and report whether a slot is free or held by a closed Link.
    /// Call this before inserting a new Link when evicting an open one is forbidden.
    /// It does not reserve the slot or check whether the generation counter is exhausted.
    pub fn has_free_slot(&mut self, now_ms: u64) -> bool {
        self.expire(now_ms);
        self.entries
            .iter()
            .any(|slot| slot.is_none_or(|entry| entry.closed))
    }

    pub fn get(&self, link_id: &Hash16, now_ms: u64) -> Option<&LinkEntry> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| &entry.link_id == link_id && now_ms < entry.expires_ms)
    }

    pub fn remove_interface(&mut self, interface: InterfaceId) {
        for entry in &mut self.entries {
            if entry.is_some_and(|link| {
                link.receiving_interface == interface || link.outbound_interface == interface
            }) {
                *entry = None;
            }
        }
    }

    pub fn contains_live(&self, link_id: &Hash16, now_ms: u64) -> bool {
        self.get(link_id, now_ms).is_some()
    }

    /// Mark an existing live Link validated and replace its expiry.
    /// The caller must verify the proof first; this setter performs no verification.
    pub fn mark_validated(&mut self, link_id: &Hash16, expires_ms: u64, now_ms: u64) {
        self.expire(now_ms);
        if let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| &entry.link_id == link_id && now_ms < entry.expires_ms)
        {
            entry.validated = true;
            entry.expires_ms = expires_ms;
        }
    }

    /// Set a live Link's remaining hops after a validated rebalancing proof.
    pub fn set_remaining_hops(&mut self, link_id: &Hash16, hops: u8, now_ms: u64) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| &entry.link_id == link_id && now_ms < entry.expires_ms)
        {
            entry.remaining_hops = hops;
        }
    }

    /// Extend a live Link that carried traffic. It is open, whatever a close said: a relay
    /// cannot check one.
    pub fn touch(&mut self, link_id: &Hash16, expires_ms: u64, now_ms: u64) {
        self.expire(now_ms);
        if let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| &entry.link_id == link_id && now_ms < entry.expires_ms)
        {
            entry.expires_ms = expires_ms;
            entry.closed = false;
        }
    }

    /// Mark a live Link whose close packet was relayed.
    pub fn mark_closed(&mut self, link_id: &Hash16, now_ms: u64) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| &entry.link_id == link_id && now_ms < entry.expires_ms)
        {
            entry.closed = true;
        }
    }

    /// Clear expired validated Links. Expired unvalidated Links stay, invisible to
    /// lookups, until [`Self::pop_unproven`] takes them.
    pub fn expire(&mut self, now_ms: u64) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| entry.validated && now_ms >= entry.expires_ms) {
                *slot = None;
            }
        }
    }

    /// Remove and return one expired unvalidated Link, for the link-table cull
    /// of Transport.py
    pub fn pop_unproven(&mut self, now_ms: u64) -> Option<LinkEntry> {
        let slot = self.entries.iter_mut().find(|slot| {
            slot.is_some_and(|entry| !entry.validated && now_ms >= entry.expires_ms)
        })?;
        slot.take()
    }
}

impl<const N: usize> Default for LinkTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestTagEntry {
    pub key: [u8; 32],
    pub expires_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestTagTable<const N: usize> {
    #[doc(hidden)]
    pub entries: [Option<RequestTagEntry>; N],
}

impl<const N: usize> RequestTagTable<N> {
    /// Clear entries in their final storage, without a capacity-sized temporary.
    pub fn clear(&mut self) {
        self.entries.fill(None);
    }

    pub const fn new() -> Self {
        Self { entries: [None; N] }
    }

    /// Retain a new request tag after expiry cleanup, evicting the earliest
    /// expiry when full. A retained duplicate returns `false` without refresh.
    /// With `N == 0`, returns `true` but retains nothing. Supply a future expiry.
    pub fn insert_if_new(&mut self, key: [u8; 32], expires_ms: u64, now_ms: u64) -> bool {
        self.expire(now_ms);
        if self.entries.iter().flatten().any(|entry| entry.key == key) {
            return false;
        }
        let replacement = self
            .entries
            .iter()
            .position(Option::is_none)
            .or_else(|| oldest_index(&self.entries, |entry| entry.expires_ms));
        if let Some(idx) = replacement {
            self.entries[idx] = Some(RequestTagEntry { key, expires_ms });
        }
        true
    }

    pub fn expire(&mut self, now_ms: u64) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| now_ms >= entry.expires_ms) {
                *slot = None;
            }
        }
    }
}

/// Announce validation results by packet hash, oldest replaced first (Python
/// `announce_valid_cache` / `announce_invalid_cache`, Identity.py, at a size an
/// MCU can hold). The packet hash covers the destination hash and every signed field, so a
/// cached verdict holds for every copy; checks against local state are not cached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnnounceValidations<const N: usize> {
    #[doc(hidden)]
    pub entries: [Option<(Hash32, Option<crate::identity::AnnounceError>)>; N],
    #[doc(hidden)]
    pub next: usize,
}

impl<const N: usize> AnnounceValidations<N> {
    pub fn clear(&mut self) {
        self.entries.fill(None);
        self.next = 0;
    }

    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            next: 0,
        }
    }

    /// `Some(None)` for a valid announce, `Some(Some(error))` for an invalid one.
    pub fn get(&self, packet_hash: &Hash32) -> Option<Option<crate::identity::AnnounceError>> {
        self.entries
            .iter()
            .flatten()
            .find(|(hash, _)| hash == packet_hash)
            .map(|(_, verdict)| *verdict)
    }

    pub fn insert(&mut self, packet_hash: Hash32, verdict: Option<crate::identity::AnnounceError>) {
        if N == 0 {
            return;
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|(hash, _)| *hash == packet_hash)
        {
            entry.1 = verdict;
            return;
        }
        self.entries[self.next % N] = Some((packet_hash, verdict));
        self.next = (self.next + 1) % N;
    }
}

impl<const N: usize> Default for AnnounceValidations<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// When this node last requested a path to each destination (Python `path_requests`,
/// Transport.py). When full, the oldest request is forgotten.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathRequestTimes<const N: usize> {
    #[doc(hidden)]
    pub entries: [Option<(Hash16, u64)>; N],
}

impl<const N: usize> PathRequestTimes<N> {
    pub fn clear(&mut self) {
        self.entries.fill(None);
    }

    pub const fn new() -> Self {
        Self { entries: [None; N] }
    }

    pub fn record(&mut self, destination_hash: Hash16, now_ms: u64) {
        let idx = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|(dest, _)| dest == destination_hash))
            .or_else(|| self.entries.iter().position(Option::is_none))
            .or_else(|| oldest_index(&self.entries, |(_, at)| at));
        if let Some(idx) = idx {
            self.entries[idx] = Some((destination_hash, now_ms));
        }
    }

    /// Forget the destination, returning whether it was recorded.
    pub fn take(&mut self, destination_hash: &Hash16) -> bool {
        let Some(slot) = self
            .entries
            .iter_mut()
            .find(|slot| slot.is_some_and(|(dest, _)| dest == *destination_hash))
        else {
            return false;
        };
        *slot = None;
        true
    }

    pub fn last(&self, destination_hash: &Hash16) -> Option<u64> {
        self.entries
            .iter()
            .flatten()
            .find(|(dest, _)| dest == destination_hash)
            .map(|(_, at)| *at)
    }
}

impl<const N: usize> Default for PathRequestTimes<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Requests a local client is expected to answer, each with the interface that
/// asked (Python `pending_local_path_requests`, Transport.py). Entries stay
/// packed oldest first; a full table drops its oldest request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingLocalRequests<const N: usize> {
    #[doc(hidden)]
    pub entries: [Option<(Hash16, InterfaceId)>; N],
}

impl<const N: usize> PendingLocalRequests<N> {
    pub fn clear(&mut self) {
        self.entries.fill(None);
    }

    pub const fn new() -> Self {
        Self { entries: [None; N] }
    }

    /// Remember the latest requester for the destination.
    pub fn record(&mut self, destination_hash: Hash16, requester: InterfaceId) {
        if N == 0 {
            return;
        }
        self.take(&destination_hash);
        let idx = match self.entries.iter().position(Option::is_none) {
            Some(idx) => idx,
            None => {
                self.entries.copy_within(1.., 0);
                N - 1
            }
        };
        self.entries[idx] = Some((destination_hash, requester));
    }

    /// Forget the destination, returning the interface that asked for it.
    pub fn take(&mut self, destination_hash: &Hash16) -> Option<InterfaceId> {
        let idx = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|(dest, _)| dest == *destination_hash))?;
        let requester = self.entries[idx].map(|(_, requester)| requester);
        self.entries.copy_within(idx + 1.., idx);
        self.entries[N - 1] = None;
        requester
    }

    /// Forget requests from an interface that is gone (Transport.py).
    pub fn remove_interface(&mut self, interface: InterfaceId) {
        let mut kept = 0;
        for idx in 0..N {
            if let Some(entry) = self.entries[idx].filter(|(_, requester)| *requester != interface)
            {
                self.entries[kept] = Some(entry);
                kept += 1;
            }
        }
        self.entries[kept..].fill(None);
    }
}

impl<const N: usize> Default for PendingLocalRequests<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Default for RequestTagTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Announce emission timebase: the big-endian integer in `random_hash[5:10]`, matching
/// upstream `Transport.timebase_from_random_blobs` / `int.from_bytes(blob[5:10], "big")`.
fn announce_emitted(random_hash: &[u8; RANDOM_HASH_LENGTH]) -> u64 {
    let mut buf = [0u8; 8];
    buf[3..8].copy_from_slice(&random_hash[5..10]);
    u64::from_be_bytes(buf)
}

/// Eviction victim for bounded tables with bulk entries: the oldest bulk entry, else, for a
/// newcomer that is not itself bulk, the oldest entry. A bulk newcomer never displaces others.
fn class_victim<T: Copy>(
    entries: &[Option<T>],
    newcomer_bulk: bool,
    bulk: impl Fn(T) -> bool,
    age: impl Fn(T) -> u64,
) -> Option<usize> {
    let mut oldest_bulk: Option<(usize, u64)> = None;
    for (idx, entry) in entries.iter().enumerate() {
        if let Some(entry) = entry.filter(|entry| bulk(*entry)) {
            let value = age(entry);
            if oldest_bulk.is_none_or(|(_, old_value)| value < old_value) {
                oldest_bulk = Some((idx, value));
            }
        }
    }
    oldest_bulk.map(|(idx, _)| idx).or_else(|| {
        (!newcomer_bulk)
            .then(|| oldest_index(entries, age))
            .flatten()
    })
}

fn oldest_index<T: Copy, F: Fn(T) -> u64>(entries: &[Option<T>], age: F) -> Option<usize> {
    let mut oldest: Option<(usize, u64)> = None;
    for (idx, entry) in entries.iter().enumerate() {
        if let Some(entry) = *entry {
            let value = age(entry);
            if oldest.is_none_or(|(_, old_value)| value < old_value) {
                oldest = Some((idx, value));
            }
        }
    }
    oldest.map(|(idx, _)| idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(byte: u8) -> Hash32 {
        [byte; 32]
    }

    fn path(destination: u8, expires_ms: u64) -> PathEntry {
        PathEntry {
            destination_hash: [destination; 16],
            next_hop: Some([0x11; 16]),
            hops: 1,
            interface_id: 1,
            expires_ms,
            last_seen_ms: 0,
            packet_hash: hash(destination),
            random_hash: [destination; RANDOM_HASH_LENGTH],
            public_key: [destination; PUBLIC_KEY_LENGTH],
            bulk: false,
            unresponsive: false,
        }
    }

    fn cached_announce(destination: u8, expires_ms: u64) -> CachedAnnounce {
        CachedAnnounce {
            destination_hash: [destination; 16],
            raw: PacketBuffer::new(),
            hops: 1,
            expires_ms,
            bulk: false,
        }
    }

    fn scheduled_announce(destination: u8, due_ms: u64, expires_ms: u64) -> ScheduledAnnounce {
        ScheduledAnnounce {
            destination_hash: [destination; 16],
            packet: PacketBuffer::new(),
            interface_id: 1,
            due_ms,
            expires_ms,
            block_rebroadcast: false,
            hops: 1,
            retries: 0,
            local_rebroadcasts: 0,
            pending_targets: 0,
            held: false,
        }
    }

    fn pending(destination: u8, hops: u8, learned_ms: u64, targets: u8) -> ScheduledAnnounce {
        ScheduledAnnounce {
            hops,
            pending_targets: targets,
            held: false,
            ..scheduled_announce(destination, ScheduledAnnounce::PENDING_ONLY, learned_ms)
        }
    }

    #[test]
    fn bulk_paths_only_displace_bulk_paths() {
        let bulk = |destination, expires_ms| PathEntry {
            bulk: true,
            unresponsive: false,
            ..path(destination, expires_ms)
        };
        let present =
            |table: &PathTable<3>, destination: u8| table.get(&[destination; 16]).is_some();
        let mut table: PathTable<3> = PathTable::new();
        assert!(table.insert_or_update(path(1, 100), 0));
        assert!(table.insert_or_update(bulk(2, 150), 0));
        assert!(table.insert_or_update(path(3, 300), 0));

        assert!(table.insert_or_update(bulk(4, 400), 0));
        assert!(!present(&table, 2) && present(&table, 1));
        assert!(table.insert_or_update(path(5, 500), 0));
        assert!(!present(&table, 4) && present(&table, 1));
        assert!(!table.insert_or_update(bulk(6, 600), 0));
        assert!(!present(&table, 6));
        assert!(table.insert_or_update(path(7, 700), 0));
        assert!(!present(&table, 1) && present(&table, 3) && present(&table, 5));
    }

    #[test]
    fn bulk_announces_only_displace_bulk_announces() {
        let mut cache: AnnounceCache<1> = AnnounceCache::new();
        cache.insert(cached_announce(1, 100), 0);
        let bulk = CachedAnnounce {
            bulk: true,
            ..cached_announce(2, 200)
        };
        cache.insert(bulk, 0);
        assert!(cache.get(&[1; 16], 0).is_some() && cache.get(&[2; 16], 0).is_none());
        cache.insert(cached_announce(3, 300), 0);
        cache.insert(bulk, 0);
        assert!(cache.get(&[3; 16], 0).is_some());
    }

    #[test]
    fn pending_announces_release_fewest_hops_then_oldest_per_target() {
        let mut schedule: AnnounceSchedule<4> = AnnounceSchedule::new();
        schedule.insert(pending(1, 3, 100, 0b01), 0);
        schedule.insert(pending(2, 2, 300, 0b11), 0);
        schedule.insert(pending(3, 2, 200, 0b10), 0);
        schedule.insert(scheduled_announce(4, 50, 400), 0);

        let order = |schedule: &mut AnnounceSchedule<4>, slot| {
            let mut released = [0u8; 4];
            let mut count = 0;
            while let Some(entry) = schedule.release_pending(slot, 0) {
                released[count] = entry.destination_hash[0];
                count += 1;
            }
            (released, count)
        };
        assert_eq!(order(&mut schedule, 1), ([3, 2, 0, 0], 2));
        assert!(schedule.get_mut(&[2; 16]).is_some());
        assert!(schedule.get_mut(&[3; 16]).is_none());
        assert_eq!(order(&mut schedule, 0), ([2, 1, 0, 0], 2));
        assert!(schedule.get_mut(&[2; 16]).is_none());
        assert!(schedule.get_mut(&[4; 16]).is_some());
        assert!(schedule.release_pending(8, 0).is_none());
    }

    #[test]
    fn released_bit_on_an_entry_with_a_send_due_keeps_the_entry() {
        let mut schedule: AnnounceSchedule<1> = AnnounceSchedule::new();
        let entry = ScheduledAnnounce {
            pending_targets: 0b1,
            held: false,
            ..scheduled_announce(1, 500, 1_000)
        };
        schedule.insert(entry, 0);
        assert!(schedule.release_pending(0, 0).is_some());
        assert_eq!(schedule.pop_due(500).map(|e| e.pending_targets), Some(0));
    }

    #[test]
    fn full_schedule_drops_the_pending_entry_released_last() {
        let mut schedule: AnnounceSchedule<3> = AnnounceSchedule::new();
        schedule.insert(pending(1, 1, 100, 1), 0);
        schedule.insert(pending(2, 3, 100, 1), 0);
        schedule.insert(pending(3, 3, 200, 1), 0);
        schedule.insert(pending(4, 4, 300, 1), 0);
        assert!(schedule.get_mut(&[3; 16]).is_none());
        assert!(schedule.get_mut(&[1; 16]).is_some() && schedule.get_mut(&[2; 16]).is_some());

        let mut active: AnnounceSchedule<2> = AnnounceSchedule::new();
        active.insert(scheduled_announce(1, 10, 100), 0);
        active.insert(pending(2, 9, 50, 1), 0);
        active.insert(scheduled_announce(3, 10, 300), 0);
        assert!(active.get_mut(&[2; 16]).is_none() && active.get_mut(&[1; 16]).is_some());
    }

    #[test]
    fn clearing_a_target_forgets_its_waiting_rebroadcasts() {
        let mut schedule: AnnounceSchedule<3> = AnnounceSchedule::new();
        schedule.insert(pending(1, 1, 100, 0b01), 0);
        schedule.insert(pending(2, 1, 100, 0b11), 0);
        schedule.insert(
            ScheduledAnnounce {
                pending_targets: 0b01,
                held: false,
                ..scheduled_announce(3, 10, 100)
            },
            0,
        );
        schedule.clear_target(0);
        assert!(schedule.get_mut(&[1; 16]).is_none());
        assert_eq!(
            schedule.get_mut(&[2; 16]).map(|e| e.pending_targets),
            Some(0b10)
        );
        assert_eq!(
            schedule.get_mut(&[3; 16]).map(|e| e.pending_targets),
            Some(0)
        );
        schedule.clear_target(9);
    }

    #[test]
    fn queue_drops_oldest_when_full() {
        let mut queue: Queue<u8, 2> = Queue::new();
        queue.push_drop_oldest(1);
        queue.push_drop_oldest(2);
        queue.push_drop_oldest(3);

        assert_eq!(queue.pop(), Some(2));
        assert_eq!(queue.pop(), Some(3));
        assert_eq!(queue.pop(), None);
    }

    #[test]
    fn packet_hash_table_rejects_duplicates_until_expiry() {
        let mut table: PacketHashTable<2> = PacketHashTable::new();
        let hash = [0xAB; 32];

        assert!(table.insert(hash, 10, 0));
        assert!(!table.insert(hash, 10, 5));
        assert!(table.insert(hash, 20, 10));
    }

    #[test]
    fn packet_hash_table_evicts_oldest_when_full() {
        let mut table: PacketHashTable<2> = PacketHashTable::new();
        assert!(table.insert(hash(1), 100, 0));
        assert!(table.insert(hash(2), 200, 0));
        assert!(table.insert(hash(3), 300, 0));

        assert!(
            !table
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.hash == hash(1))
        );
        assert!(
            table
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.hash == hash(2))
        );
        assert!(
            table
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.hash == hash(3))
        );
    }

    #[test]
    fn dropping_a_path_allows_the_same_announce_through_a_farther_transport() {
        let mut table: PathTable<2> = PathTable::new();
        let direct = path(1, 100);
        table.insert_or_update(direct, 0);
        table.insert_or_update(path(2, 100), 0);
        let mut relayed = direct;
        relayed.hops += 1;
        relayed.next_hop = Some([3; 16]);
        assert!(!table.insert_or_update(relayed, 1));
        assert!(table.drop_path(&direct.destination_hash));
        assert!(!table.drop_path(&direct.destination_hash));
        assert!(table.get_live(&[2; 16], 1).is_some());
        assert!(table.insert_or_update(relayed, 1));
        assert_eq!(table.get_live(&direct.destination_hash, 1), Some(&relayed));
    }

    #[test]
    fn path_table_evicts_oldest_when_full() {
        let mut table: PathTable<2> = PathTable::new();
        assert!(table.insert_or_update(path(1, 100), 0));
        assert!(table.insert_or_update(path(2, 200), 0));
        assert!(table.insert_or_update(path(3, 300), 0));

        assert!(table.get(&[1; 16]).is_none());
        assert!(table.get(&[2; 16]).is_some());
        assert!(table.get(&[3; 16]).is_some());
    }

    #[test]
    fn instance_local_paths_outlive_expiry_and_go_last() {
        let mut table: PathTable<2> = PathTable::new();
        let local = PathEntry {
            hops: 0,
            ..path(1, 100)
        };
        assert!(table.insert_or_update(local, 0));
        assert!(table.insert_or_update(path(2, 200), 0));
        table.expire(1_000);
        assert_eq!(table.get_live(&[1; 16], 1_000), Some(&local));
        assert!(table.get(&[2; 16]).is_none());
        assert!(table.drop_path(&[1; 16]));
        assert!(table.get(&[1; 16]).is_some());

        assert!(table.insert_or_update(path(3, 2_000), 1_000));
        assert!(table.insert_or_update(path(4, 3_000), 1_000));
        assert!(table.get(&[1; 16]).is_some());
        assert!(table.get(&[3; 16]).is_none());

        let mut cache: AnnounceCache<2> = AnnounceCache::new();
        let cached = CachedAnnounce {
            hops: 0,
            ..cached_announce(1, 100)
        };
        cache.insert(cached, 0);
        cache.insert(cached_announce(2, 200), 0);
        cache.expire(1_000);
        assert_eq!(cache.get(&[1; 16], 1_000), Some(&cached));
        cache.insert(cached_announce(3, 2_000), 1_000);
        cache.insert(cached_announce(4, 3_000), 1_000);
        assert!(cache.get(&[1; 16], 1_000).is_some());
    }

    #[test]
    fn same_emission_over_an_unresponsive_path_is_table_only() {
        let mut table: PathTable<2> = PathTable::new();
        let direct = path(1, 100);
        assert_eq!(table.upsert(direct, 0), PathInsert::Updated);
        let farther = PathEntry {
            hops: 2,
            interface_id: 2,
            ..direct
        };
        assert_eq!(table.upsert(farther, 1), PathInsert::Refused);
        assert!(table.mark_unresponsive(&direct.destination_hash));
        assert_eq!(table.upsert(farther, 1), PathInsert::TableOnly);
        assert_eq!(table.get_live(&[1; 16], 1), Some(&farther));
    }

    #[test]
    fn pending_local_requests_keep_the_latest_requester_oldest_first() {
        let mut pending: PendingLocalRequests<2> = PendingLocalRequests::new();
        pending.record([1; 16], 1);
        pending.record([2; 16], 2);
        pending.record([1; 16], 3);
        pending.record([3; 16], 4);
        assert_eq!(pending.take(&[2; 16]), None);
        assert_eq!(pending.take(&[1; 16]), Some(3));
        assert_eq!(pending.take(&[1; 16]), None);
        pending.record([4; 16], 4);
        pending.remove_interface(4);
        assert_eq!(pending.entries, [None, None]);
        let mut none: PendingLocalRequests<0> = PendingLocalRequests::new();
        none.record([1; 16], 1);
        assert_eq!(none.take(&[1; 16]), None);
    }

    #[test]
    fn announce_cache_evicts_oldest_when_full() {
        let mut table: AnnounceCache<2> = AnnounceCache::new();
        table.insert(cached_announce(1, 100), 0);
        table.insert(cached_announce(2, 200), 0);
        table.insert(cached_announce(3, 300), 0);

        assert!(table.get(&[1; 16], 0).is_none());
        assert!(table.get(&[2; 16], 0).is_some());
        assert!(table.get(&[3; 16], 0).is_some());
    }

    #[test]
    fn announce_schedule_evicts_oldest_when_full() {
        let mut table: AnnounceSchedule<2> = AnnounceSchedule::new();
        table.insert(scheduled_announce(1, 1000, 100), 0);
        table.insert(scheduled_announce(2, 1000, 200), 0);
        table.insert(scheduled_announce(3, 1000, 300), 0);

        assert!(
            !table
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.destination_hash == [1; 16])
        );
        assert!(
            table
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.destination_hash == [2; 16])
        );
        assert!(
            table
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.destination_hash == [3; 16])
        );
    }

    #[test]
    fn reverse_table_evicts_oldest_when_full() {
        let mut table: ReverseTable<2> = ReverseTable::new();
        table.insert(
            ReverseEntry {
                proof_hash: [1; 16],
                receiving_interface: 1,
                outbound_interface: 2,
                expires_ms: 100,
            },
            0,
        );
        table.insert(
            ReverseEntry {
                proof_hash: [2; 16],
                receiving_interface: 1,
                outbound_interface: 2,
                expires_ms: 200,
            },
            0,
        );
        table.insert(
            ReverseEntry {
                proof_hash: [3; 16],
                receiving_interface: 1,
                outbound_interface: 2,
                expires_ms: 300,
            },
            0,
        );

        assert!(table.remove(&[1; 16], 0).is_none());
        assert!(table.remove(&[2; 16], 0).is_some());
        assert!(table.remove(&[3; 16], 0).is_some());
    }

    #[test]
    fn link_table_evicts_oldest_when_full() {
        let mut table: LinkTable<2> = LinkTable::new();
        table.insert(
            LinkEntry {
                link_id: [1; 16],
                destination_hash: [1; 16],
                destination_ed25519: Some([0xAA; 32]),
                receiving_interface: 1,
                outbound_interface: 2,
                remaining_hops: 1,
                taken_hops: 1,
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                validated: true,
                closed: false,
                expires_ms: 100,
            },
            0,
        );
        table.insert(
            LinkEntry {
                link_id: [2; 16],
                destination_hash: [2; 16],
                destination_ed25519: Some([0xBB; 32]),
                receiving_interface: 1,
                outbound_interface: 2,
                remaining_hops: 1,
                taken_hops: 1,
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                validated: true,
                closed: false,
                expires_ms: 200,
            },
            0,
        );
        table.insert(
            LinkEntry {
                link_id: [3; 16],
                destination_hash: [3; 16],
                destination_ed25519: Some([0xCC; 32]),
                receiving_interface: 1,
                outbound_interface: 2,
                remaining_hops: 1,
                taken_hops: 1,
                requested_mode: 1,
                accepted_mtu_ceiling: 500,
                validated: true,
                closed: false,
                expires_ms: 300,
            },
            0,
        );

        assert!(table.get(&[1; 16], 0).is_none());
        assert!(table.get(&[2; 16], 0).is_some());
        assert!(table.get(&[3; 16], 0).is_some());
    }

    #[test]
    fn request_tag_table_evicts_oldest_when_full() {
        let mut table: RequestTagTable<2> = RequestTagTable::new();
        assert!(table.insert_if_new([1; 32], 100, 0));
        assert!(table.insert_if_new([2; 32], 200, 0));
        assert!(table.insert_if_new([3; 32], 300, 0));

        assert!(
            !table
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.key == [1; 32])
        );
        assert!(
            table
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.key == [2; 32])
        );
        assert!(
            table
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.key == [3; 32])
        );
    }

    fn reverse(key: u8, expires_ms: u64) -> ReverseEntry {
        ReverseEntry {
            proof_hash: [key; 16],
            receiving_interface: 1,
            outbound_interface: 2,
            expires_ms,
        }
    }

    fn link(key: u8, expires_ms: u64) -> LinkEntry {
        LinkEntry {
            link_id: [key; 16],
            destination_hash: [key; 16],
            destination_ed25519: Some([3; 32]),
            receiving_interface: 1,
            outbound_interface: 2,
            remaining_hops: 1,
            taken_hops: 1,
            requested_mode: 1,
            accepted_mtu_ceiling: 500,
            validated: false,
            closed: false,
            expires_ms,
        }
    }

    #[test]
    fn incarnation_path_changes_only_on_accepted_replacement() {
        let mut table = PathTable::<2>::new();
        let original = path(1, 100);
        assert!(table.insert_or_update(original, 0));
        let first = table.generation(&[1; 16], 0).unwrap();
        assert!(!table.insert_or_update(original, 0));
        assert!(table.insert_or_update(path(2, 200), 0));
        assert_eq!(table.generation(&[1; 16], 0), Some(first));
        let mut newer = original;
        newer.random_hash = [3; RANDOM_HASH_LENGTH];
        assert!(table.insert_or_update(newer, 0));
        assert!(table.get_generation(first, 0).is_some());
        let second = table.generation(&[1; 16], 0).unwrap();
        assert_eq!(first, second);
        assert!(table.drop_path(&[1; 16]));
        assert!(table.insert_or_update(newer, 0));
        assert!(table.get_generation(second, 0).is_none());
        let third = table.generation(&[1; 16], 0).unwrap();
        assert!(table.insert_or_update(path(3, 300), 0)); // evicts oldest
        assert!(table.get_generation(third, 0).is_none());
        assert!(table.insert_or_update(newer, 0));
        let fourth = table.generation(&[1; 16], 0).unwrap();
        table.expire(100);
        newer.expires_ms = 400;
        assert!(table.insert_or_update(newer, 100));
        assert!(table.get_generation(fourth, 100).is_none());
        assert!(table.generation(&[1; 16], 100).unwrap() > fourth);
    }

    #[test]
    fn incarnation_reverse_replacement_removal_expiry_eviction() {
        let mut table = ReverseTable::<2>::new();
        table.insert(reverse(1, 100), 0);
        table.insert(reverse(2, 200), 0);
        let held = table.generation(&[2; 16], 0).unwrap();
        table.remove(&[1; 16], 0); // earlier hole must not hide a later matching key
        table.insert(reverse(2, 200), 0);
        assert_eq!(table.entries.iter().flatten().count(), 1);
        assert!(table.get_generation(held, 0).is_none());
        let held = table.generation(&[2; 16], 0).unwrap();
        table.insert(reverse(1, 100), 0);
        assert!(table.get_generation(held, 0).is_some()); // unrelated insertion
        let entry = table.remove(&[2; 16], 0).unwrap();
        table.insert(entry, 0);
        assert!(table.get_generation(held, 0).is_none());
        let held = table.generation(&[1; 16], 0).unwrap();
        table.insert(reverse(3, 300), 0); // evicts oldest
        table.insert(reverse(1, 100), 0);
        assert!(table.get_generation(held, 0).is_none());
        let held = table.generation(&[1; 16], 0).unwrap();
        table.expire(100);
        table.insert(reverse(1, 400), 100);
        assert!(table.get_generation(held, 100).is_none());
        assert!(table.generation(&[1; 16], 100).unwrap() > held);
    }

    #[test]
    fn incarnation_link_replacement_expiry_eviction_preserves_activity() {
        let mut table = LinkTable::<2>::new();
        table.insert(link(1, 10), 0);
        table.insert(link(2, 100), 0);
        let held = table.generation(&[2; 16], 0).unwrap();
        table.touch(&[2; 16], 150, 0);
        table.mark_validated(&[2; 16], 200, 0);
        assert_eq!(table.generation(&[2; 16], 0), Some(held));
        assert!(table.get_generation(held, 199).unwrap().validated);
        table.expire(10); // earlier hole must not hide a later matching key
        assert_eq!(
            table.pop_unproven(10).map(|link| link.link_id),
            Some([1; 16])
        );
        table.insert(link(2, 200), 10);
        assert_eq!(table.entries.iter().flatten().count(), 1);
        assert!(table.get_generation(held, 10).is_none());
        let held = table.generation(&[2; 16], 10).unwrap();
        table.insert(link(1, 300), 10);
        assert!(table.get_generation(held, 10).is_some()); // unrelated insertion
        table.insert(link(3, 400), 10); // evicts oldest
        table.insert(link(2, 200), 10);
        assert!(table.get_generation(held, 10).is_none());
        let held = table.generation(&[2; 16], 10).unwrap();
        table.expire(200);
        table.insert(link(2, 500), 200);
        assert!(table.get_generation(held, 200).is_none());
        assert!(table.generation(&[2; 16], 200).unwrap() > held);
    }

    #[test]
    fn incarnation_generation_exhaustion_never_wraps_or_replaces_live_state() {
        let mut paths = PathTable::<1>::new();
        paths.last_generation = u64::MAX - 1;
        assert!(paths.insert_or_update(path(1, 100), 0));
        assert_eq!(paths.generation(&[1; 16], 0), Some(u64::MAX));
        let mut newer = path(1, 100);
        newer.random_hash = [3; RANDOM_HASH_LENGTH];
        assert!(paths.insert_or_update(newer, 0));
        assert_eq!(paths.generation(&[1; 16], 0), Some(u64::MAX));
        let saved = paths;
        newer.random_hash = [4; RANDOM_HASH_LENGTH];
        newer.interface_id = 2;
        assert!(!paths.insert_or_update(newer, 0));
        assert!(!paths.insert_or_update(path(2, 200), 0));
        assert_eq!(paths, saved);
        paths.drop_path(&[1; 16]);
        assert!(!paths.insert_or_update(path(1, 100), 0));
        assert_eq!(paths.next_generation(), None);

        let mut reverses = ReverseTable::<1>::new();
        reverses.last_generation = u64::MAX - 1;
        reverses.insert(reverse(1, 100), 0);
        assert_eq!(reverses.generation(&[1; 16], 0), Some(u64::MAX));
        let saved = reverses;
        reverses.insert(reverse(1, 200), 0);
        reverses.insert(reverse(2, 200), 0);
        assert_eq!(reverses, saved);
        reverses.remove(&[1; 16], 0);
        reverses.insert(reverse(1, 100), 0);
        assert!(reverses.get(&[1; 16], 0).is_none());
        assert_eq!(reverses.next_generation(), None);

        let mut links = LinkTable::<1>::new();
        links.last_generation = u64::MAX - 1;
        links.insert(link(1, 100), 0);
        assert_eq!(links.generation(&[1; 16], 0), Some(u64::MAX));
        let saved = links;
        links.insert(link(1, 200), 0);
        links.insert(link(2, 200), 0);
        assert_eq!(links, saved);
        links.expire(100);
        links.insert(link(1, 200), 100);
        assert!(links.get(&[1; 16], 100).is_none());
        assert_eq!(links.next_generation(), None);
        assert_eq!(PathTable::<0>::new().next_generation(), None);
        assert_eq!(ReverseTable::<0>::new().next_generation(), None);
        assert_eq!(LinkTable::<0>::new().next_generation(), None);
    }
}
