mod router;
use ed25519_dalek::Verifier;
pub use router::RouterOutboundFrame;

use crate::announce_admission::AnnounceAdmission;
use crate::announce_cap::{bitrate_spacing_ms, lora_spacing_ms};
use crate::config::{ConfigError, InterfaceConfig, InterfaceRegistry, InterfaceRole};
use crate::config::{InterfaceMode, LiteConfig};
use crate::constants::{
    AP_PATH_TIME_SECS, LINK_TIMEOUT_SECS, LOCAL_REBROADCASTS_MAX, MTU,
    PATH_REQUEST_DUPLICATE_GATE_SECS, PATH_REQUEST_TIMEOUT_SECS, PATHFINDER_E_SECS,
    PATHFINDER_G_SECS, PATHFINDER_M, PATHFINDER_R, QUEUED_ANNOUNCE_LIFE_SECS, REVERSE_TIMEOUT_SECS,
    ROAMING_PATH_TIME_SECS, TRANSPORT_ID_LENGTH,
};
use crate::discovery::{
    BeginDiscovery, Discoveries, REQUEST_GATE_MS, REQUESTERS, discovery_timeout, link_deadline,
};
use crate::identity::{
    ANNOUNCE_EXT_MARKER, AnnounceError, AnnounceStampCheck, AnnounceView, LXMF_DELIVERY_NAME,
    SIGNED_DATA_MAX, destination_hash_from_name, name_hash,
};
use crate::ifac::{IfacError, has_ifac_flag, ifac_sign_into, ifac_verify_into};
use crate::known_destinations::{
    KNOWN_DESTINATIONS_MICRO, KNOWN_DESTINATIONS_SMALL, KnownDestinationError, KnownDestinations,
};
use crate::lora::LoraModemConfig;
use crate::model::{Endpoint, Model, Router, RouterStats};
use crate::packet_buffer::{BufferError, PacketBuffer, WireBuffer};
use crate::pr_stamper::{
    PR_STAMP_CACHE_MAX, PathRequestStampJob, PathRequestStamper, PathRequestTarget,
    STAMPER_PR_QUEUE_SLOTS, StamperStep,
};
use crate::stamps::{NETWORK_STAMP_SIZE, StampPolicy};
use crate::tables::{
    AnnounceCache, AnnounceSchedule, AnnounceValidations, CachedAnnounce, Hash16, InterfaceId,
    LinkEntry, LinkTable, PacketHashTable, PathEntry, PathInsert, PathRequestTimes, PathTable,
    PendingLocalRequests, Queue, RequestTagTable, ReverseEntry, ReverseTable, ScheduledAnnounce,
};
use crate::wire::{
    DestinationType, HeaderType, PacketContext, PacketFlags, PacketHeader, PacketType, PacketView,
    TransportType, WireError, build_packet, link_id_from_raw, packet_hash, rewrite_with_header,
    truncated_packet_hash,
};

pub type SmallNode = LiteNode<256, 512, 64, 64, 32, 64, 64, KNOWN_DESTINATIONS_SMALL>;
pub type Esp32PsramNode = LiteNode<1024, 2048, 128, 128, 64, 256, 128, KNOWN_DESTINATIONS_SMALL>;
/// Smallest preset, paired with [`LiteConfig::ESP32_LORA_TRANSPORT_MICRO`].
/// Tests assert a 33 KiB node budget on their build target. Check the actual target layout,
/// construction temporaries and available device memory before allocating it.
/// Its path-request stamper searches one stamp at a time, since enforcing transport nodes drop
/// unstamped requests: other requests meanwhile are refused with
/// [`TransportError::StampQueueFull`].
pub type MicroNode = LiteNode<48, 64, 8, 8, 4, 8, 8, KNOWN_DESTINATIONS_MICRO, 8, Endpoint, 1, 1>;

/// Endpoint local slots, shared by own destinations and local Links without a Link cap.
pub const ENDPOINT_LOCAL_SLOTS: usize = 4;
/// Router local slots: [`LOCAL_LINKS_MAX`] Links plus at least two own destinations.
pub const ROUTER_LOCAL_SLOTS: usize = 8;
/// Local Links a router admits at once; [`LiteNode::register_local_link`] enforces it so
/// Links never take the slots its own destinations need.
pub const LOCAL_LINKS_MAX: usize = 6;
/// Destinations whose learned announces a router surfaces to its host.
pub const WATCHED_DESTINATIONS_MAX: usize = 4;

/// Own destination or local Link ownership slot; the pool size is the model's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalSlot {
    Empty,
    Destination(Hash16),
    Link(Hash16),
}

const HASHLIST_LIFETIME_MS: u64 = 120_000;
/// Announce validation verdicts kept; Python keeps 128 of each kind (Identity.py).
const ANNOUNCE_VALIDATION_CACHE: usize = 8;
/// Transport.py `PATH_REQUEST_GRACE`, `PATH_REQUEST_RG`, `PATH_REQUEST_MI`.
const PATH_REQUEST_GRACE_MS: u64 = 400;
const PATH_REQUEST_RG_MS: u64 = 1_500;
const PATH_REQUEST_MI_MS: u64 = 20_000;
/// Transport.py `PATH_REQUEST_GATE_TIMEOUT`.
const PATH_REQUEST_GATE_TIMEOUT_MS: u64 = 45_000;
// Upstream PATHFINDER_RW = 0.5s: announce rebroadcast jitter window is [0,500)ms.
// (No RNG on MCUs: the offset mixes the packet hash with the node's transport ID.)
const DEFAULT_ANNOUNCE_JITTER_MS: u64 = 500;
// Sized to the full single-packet announce signed_data (incl. wire-max app_data), shared with the
// endpoint path so the relay can't reject a long-display-name announce the endpoint would accept.
const ANNOUNCE_SCRATCH_MAX: usize = SIGNED_DATA_MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RxMeta {
    pub interface_id: InterfaceId,
    /// Mode of the interface that received this packet. Hosts with an interface
    /// registry should supply it so learned-path expiry follows that interface;
    /// `None` retains the node-wide compatibility fallback.
    pub interface_mode: Option<InterfaceMode>,
    pub rssi: Option<i16>,
    pub snr_quarter_db: Option<i8>,
}

impl RxMeta {
    pub const fn new(interface_id: InterfaceId) -> Self {
        Self {
            interface_id,
            interface_mode: None,
            rssi: None,
            snr_quarter_db: None,
        }
    }

    pub const fn with_mode(interface_id: InterfaceId, interface_mode: InterfaceMode) -> Self {
        Self {
            interface_id,
            interface_mode: Some(interface_mode),
            rssi: None,
            snr_quarter_db: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutboundFrame {
    pub interface_id: InterfaceId,
    /// Wire bytes: a plain packet, or an IFAC-wrapped frame up to MTU + tag.
    pub packet: WireBuffer,
    pub reason: OutboundReason,
    pub lifetime: OutboundLifetime,
}

/// Internal handheld adapter metadata. Not a wire or public packet representation.
#[doc(hidden)]
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutboundDelivery {
    pub identity: u64,
    pub interface_generations: [u32; 7],
    /// Before binding, allowed targets; afterwards, only still-unadmitted targets.
    pub pending_targets: u8,
    pub initialized: bool,
}

/// Internal queue entry; legacy consumers still receive the unchanged OutboundFrame.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueuedOutbound<D = OutboundDelivery> {
    pub frame: OutboundFrame,
    pub delivery: D,
}

/// Immutable local queue-wait ceiling, checked before a driver starts a packet.
/// Discovery operation timers, deduplication retention and on-air completion are
/// separate policies. Once started, an atomic radio burst may finish after this
/// queue deadline; route, reverse and link state is never extended by waiting.
pub const OUTBOUND_MAX_AGE_MS: u64 = 120_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutboundLifetime {
    pub enqueued_ms: u64,
    pub expires_ms: u64,
    path: u64,
    state: OutboundState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OutboundState {
    Independent,
    Reverse(u64),
    Link(u64),
    Discovery(u64),
}

impl OutboundLifetime {
    /// Portable owner-to-driver token. This is process-local metadata, never a
    /// Reticulum packet or persistent format. Explicit bytes avoid exposing Rust
    /// enum/Option layout across a C ABI. Hosts must retain the original token.
    pub const TOKEN_BYTES: usize = 88;

    /// Serialize process-local lifetime metadata with the current token version.
    /// Preserve it unchanged with the queued bytes; serialization neither authenticates it
    /// nor checks whether the referenced route or state is still live.
    pub fn to_token(self) -> [u8; Self::TOKEN_BYTES] {
        let mut token = [0; Self::TOKEN_BYTES];
        token[..4].copy_from_slice(b"RTX\x02");
        token[4] = u8::from(self.path != 0);
        token[8..16].copy_from_slice(&self.enqueued_ms.to_le_bytes());
        token[16..24].copy_from_slice(&self.expires_ms.to_le_bytes());
        token[24..32].copy_from_slice(&self.path.to_le_bytes());
        let (kind, generation) = match self.state {
            OutboundState::Independent => (0, 0),
            OutboundState::Reverse(generation) => (1, generation),
            OutboundState::Link(generation) => (2, generation),
            OutboundState::Discovery(identity) => (3, identity),
        };
        token[5] = kind;
        token[32..40].copy_from_slice(&generation.to_le_bytes());
        token
    }

    /// Decode only the defined token version and discriminants. The token is
    /// not authentication; in-process callers still obey the ownership contract.
    /// Version 1 hash snapshots are rejected. Checks reserved zero bytes, path/state
    /// discriminants and the maximum queue-age interval, but not current time or live tables.
    /// Pass the decoded value to [`LiteNode::outbound_lifetime_is_live`] before driver admission.
    pub fn from_token(token: &[u8; Self::TOKEN_BYTES]) -> Option<Self> {
        if &token[..4] != b"RTX\x02"
            || token[4] > 1
            || token[6..8] != [0; 2]
            || token[40..].iter().any(|&byte| byte != 0)
        {
            return None;
        }
        let enqueued_ms = u64::from_le_bytes(token[8..16].try_into().ok()?);
        let expires_ms = u64::from_le_bytes(token[16..24].try_into().ok()?);
        if expires_ms < enqueued_ms || expires_ms > enqueued_ms.saturating_add(OUTBOUND_MAX_AGE_MS)
        {
            return None;
        }
        let path = u64::from_le_bytes(token[24..32].try_into().ok()?);
        if (token[4] == 1) != (path != 0) {
            return None;
        }
        let generation = u64::from_le_bytes(token[32..40].try_into().ok()?);
        let state = match token[5] {
            0 if generation == 0 => OutboundState::Independent,
            1 if generation != 0 => OutboundState::Reverse(generation),
            2 if generation != 0 => OutboundState::Link(generation),
            3 if generation != 0 => OutboundState::Discovery(generation),
            _ => return None,
        };
        Some(Self {
            enqueued_ms,
            expires_ms,
            path,
            state,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboundReason {
    AnnounceRebroadcast,
    PathResponse,
    /// A path request this node FORWARDED on behalf of another (relay role).
    PathRequestForward,
    /// A path request this node ORIGINATED as an endpoint ([`LiteNode::request_path`]).
    PathRequest,
    TransportForward,
    ProofReturn,
    /// Packet originated by a registered local endpoint.
    Local,
}

impl OutboundReason {
    pub const fn gated(self) -> bool {
        matches!(self, Self::AnnounceRebroadcast)
    }
}

/// Ingress classification, not a transmission or application-delivery receipt.
/// `ForwardedTransport`/`ForwardedProof` can also mean a Link packet was consumed by
/// relay policy without queuing it, including duplicate, hop or capacity rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IngestAction {
    Accepted,
    Duplicate,
    LearnedAnnounce,
    /// Signature-valid announce that did not update the path, including freshness,
    /// quality or table-capacity refusal. Hosts must not commit its peer ratchet or
    /// mutate a KeyMap from it. Validated `lxmf.delivery` identities are learned before
    /// this path decision; other application names do not enter that identity cache.
    AnnounceIgnored,
    ScheduledAnnounce,
    AnsweredPathRequest,
    ForwardedPathRequest,
    ForwardedTransport,
    ForwardedProof,
    LocalEndpoint,
    LocalPlain,
    /// Router [`LiteNode::ingest_endpoint`] only: a signature-valid announce for a watched
    /// destination that updated its path, copied to the endpoint buffer. Routing is unchanged;
    /// `scheduled` is true where the action would otherwise be `ScheduledAnnounce`.
    WatchedAnnounce {
        scheduled: bool,
    },
    Dropped,
}

/// What [`LiteNode::request_path`] did with the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathRequestOutcome {
    /// The request is in the outbound queue.
    Queued,
    /// The request waits for its stamp; see [`LiteNode::step_path_request_stamp`].
    AwaitingStamp,
}

/// Saturating counters for individual processing paths, not an exhaustive packet accounting.
/// `accepted` increments after parsing and initial Link checks, before later policy/dedup
/// decisions. `queued_outbound` counts queue admissions, including replacement of an older
/// frame; it does not count driver starts or completed transmissions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub struct TransportStats {
    pub accepted: u64,
    pub duplicates: u64,
    pub learned_announces: u64,
    pub queued_outbound: u64,
    pub dropped: u64,
    pub validation_failures: u64,
    /// Recorded outbound losses: queue eviction, expiry, construction/capacity refusal,
    /// exhausted delivery IDs and retirement of all remaining targets. Includes `outbound_expired`.
    pub outbound_dropped: u64,
    /// Queued or driver-held frames discarded after their deadline/state became stale.
    pub outbound_expired: u64,
    /// Announces rejected by the pre-verify admission limiter.
    pub announces_rate_dropped: u64,
    /// Announces and path requests dropped for a missing or insufficient stamp under enforcement.
    pub stamp_dropped: u64,
    /// Inbound packets dropped as protocol violations: a header with no data field.
    pub protocol_violations: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportError {
    InvalidConfig,
    UnknownInterface,
    InterfaceOffline,
    InterfaceNotOutbound,
    InterfaceNotInbound,
    MtuExceeded,
    Backpressure,
    LinkCapacityUnavailable {
        interface_id: InterfaceId,
        clear_mtu: usize,
        required: usize,
    },
    InvalidLinkSignalling,
    UnsupportedTransitModeTransform,
    CapacityTooSmall,
    /// The path-request stamp queue is full; the request was dropped.
    StampQueueFull,
    /// The host's stamp hash disagreed with software on a hit; the job keeps its place.
    StampHashMismatch,
    Wire(WireError),
    Buffer(BufferError),
    Announce(AnnounceError),
    Ifac(IfacError),
    KnownDestination(KnownDestinationError),
}

impl From<WireError> for TransportError {
    fn from(value: WireError) -> Self {
        Self::Wire(value)
    }
}

impl From<BufferError> for TransportError {
    fn from(value: BufferError) -> Self {
        Self::Buffer(value)
    }
}

impl From<AnnounceError> for TransportError {
    fn from(value: AnnounceError) -> Self {
        Self::Announce(value)
    }
}

impl From<IfacError> for TransportError {
    fn from(value: IfacError) -> Self {
        Self::Ifac(value)
    }
}

impl From<KnownDestinationError> for TransportError {
    fn from(value: KnownDestinationError) -> Self {
        Self::KnownDestination(value)
    }
}

/// Host interface metadata without keys or packet storage. IDs map to at most eight
/// requester slots, independent of their numeric value. Hidden placement API; preserve invariants.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterfaceFacts {
    pub generation: u32,
    pub bitrate_bps: u32,
    pub clear_mtu: u16,
    pub id: u8,
    pub mode: InterfaceMode,
    // occupied1, outbound2, explicit host registration4, local client8.
    pub flags: u8,
}
impl InterfaceFacts {
    pub const EMPTY: Self = Self {
        generation: 0,
        bitrate_bps: 0,
        clear_mtu: 500,
        id: 0,
        mode: InterfaceMode::Full,
        flags: 0,
    };
    fn outbound(self) -> bool {
        self.flags & 2 != 0 && self.generation != 0
    }
}

/// Fixed-capacity transport state driven by the host's clock and packet I/O.
/// Construct with [`Self::new`] for validation or [`Self::new_const`] for static placement.
/// Large embedded tables and by-value construction can require substantial stack space;
/// measure the target layout and build profile.
///
/// Hidden public fields support the FFI placement constructor. They are accessible in Rust,
/// but direct changes can break table, generation and queue invariants; use the methods below.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiteNode<
    const PATHS: usize,
    const HASHES: usize,
    const ANNOUNCES: usize,
    const REVERSE: usize,
    const LINKS: usize,
    const TAGS: usize,
    const OUTBOUND: usize,
    const KNOWN_DESTINATIONS: usize = KNOWN_DESTINATIONS_SMALL,
    const SCHEDULED: usize = ANNOUNCES,
    M: Model = Endpoint,
    const PR_QUEUE: usize = STAMPER_PR_QUEUE_SLOTS,
    const PR_CACHE: usize = PR_STAMP_CACHE_MAX,
> {
    #[doc(hidden)]
    pub config: LiteConfig,
    #[doc(hidden)]
    pub clock_ms: u64,
    #[doc(hidden)]
    pub transport_id: Hash16,
    #[doc(hidden)]
    pub local: M::Local,
    #[doc(hidden)]
    pub announce_admission: AnnounceAdmission,
    #[doc(hidden)]
    pub known_destinations: KnownDestinations<KNOWN_DESTINATIONS>,
    #[doc(hidden)]
    pub packet_hashes: PacketHashTable<HASHES>,
    #[doc(hidden)]
    pub paths: PathTable<PATHS>,
    #[doc(hidden)]
    pub announce_cache: AnnounceCache<ANNOUNCES>,
    #[doc(hidden)]
    pub announce_schedule: AnnounceSchedule<SCHEDULED>,
    #[doc(hidden)]
    pub reverse: ReverseTable<REVERSE>,
    #[doc(hidden)]
    pub links: LinkTable<LINKS>,
    #[doc(hidden)]
    pub request_tags: RequestTagTable<TAGS>,
    pub path_request_times: PathRequestTimes<LINKS>,
    /// Path requests waiting on a local client's answer (Python `pending_local_path_requests`).
    pub pending_local_path_requests: PendingLocalRequests<LINKS>,
    /// Destinations with a path request being handled (Python `inflight_path_requests`).
    pub inflight_path_requests: PathRequestTimes<LINKS>,
    #[doc(hidden)]
    pub outbound: Queue<QueuedOutbound<M::Delivery>, OUTBOUND>,
    #[doc(hidden)]
    pub last_delivery_identity: u64,
    #[doc(hidden)]
    pub retained_owner_mode: bool,
    #[doc(hidden)]
    pub discoveries: Discoveries<LINKS>,
    #[doc(hidden)]
    pub interfaces: M,
    #[doc(hidden)]
    pub stats: TransportStats,
    pub announce_validations: AnnounceValidations<ANNOUNCE_VALIDATION_CACHE>,
    #[doc(hidden)]
    pub pr_stamper: PathRequestStamper<PR_QUEUE, PR_CACHE>,
}

impl<
    const PATHS: usize,
    const HASHES: usize,
    const ANNOUNCES: usize,
    const REVERSE: usize,
    const LINKS: usize,
    const TAGS: usize,
    const OUTBOUND: usize,
    const KNOWN_DESTINATIONS: usize,
    const SCHEDULED: usize,
    M: Model,
    const PR_QUEUE: usize,
    const PR_CACHE: usize,
>
    LiteNode<
        PATHS,
        HASHES,
        ANNOUNCES,
        REVERSE,
        LINKS,
        TAGS,
        OUTBOUND,
        KNOWN_DESTINATIONS,
        SCHEDULED,
        M,
        PR_QUEUE,
        PR_CACHE,
    >
{
    /// Validate configuration and return an empty node by value.
    /// This allocates no drivers, opens no interfaces and schedules no work until the host acts.
    pub fn new(config: LiteConfig, transport_id: Hash16) -> Result<Self, TransportError> {
        Self::validate_config(&config)?;
        Ok(Self::new_const(config, transport_id))
    }

    /// Run the same checks as [`Self::new`] before an external placement constructor writes.
    /// Validates `LiteConfig` and the path, hash, announce, reverse, Link, tag and outbound
    /// capacity comparisons. Does not check `KNOWN_DESTINATIONS` or `SCHEDULED`, or impose the
    /// configured counts as runtime limits on the larger const-generic tables.
    pub fn validate_config(config: &LiteConfig) -> Result<(), TransportError> {
        config
            .validate()
            .map_err(|_| TransportError::InvalidConfig)?;
        if config.table_caps.path_entries > PATHS
            || config.table_caps.packet_hashes > HASHES
            || config.table_caps.announce_entries > ANNOUNCES
            || config.table_caps.reverse_entries > REVERSE
            || config.table_caps.link_entries > LINKS
            || config.table_caps.path_request_tags > TAGS
            || config.table_caps.queued_announces_per_interface > OUTBOUND
            || config.table_caps.tx_queue_depth > OUTBOUND
        {
            return Err(TransportError::CapacityTooSmall);
        }
        Ok(())
    }

    /// Construct without validation, for example in static storage.
    /// The caller must satisfy [`Self::validate_config`] and choose usable known-destination
    /// and scheduled-announce capacities. Zero or undersized capacities can silently discard
    /// work. Use [`Self::new`] when runtime validation and stack budget permit.
    pub const fn new_const(config: LiteConfig, transport_id: Hash16) -> Self {
        Self {
            config,
            clock_ms: 0,
            transport_id,
            local: M::LOCAL_EMPTY,
            announce_admission: AnnounceAdmission::new(),
            known_destinations: KnownDestinations::new(),
            packet_hashes: PacketHashTable::new(),
            paths: PathTable::new(),
            announce_cache: AnnounceCache::new(),
            announce_schedule: AnnounceSchedule::new(),
            reverse: ReverseTable::new(),
            links: LinkTable::new(),
            request_tags: RequestTagTable::new(),
            path_request_times: PathRequestTimes::new(),
            pending_local_path_requests: PendingLocalRequests::new(),
            inflight_path_requests: PathRequestTimes::new(),
            outbound: Queue::new(),
            last_delivery_identity: 0,
            retained_owner_mode: false,
            discoveries: Discoveries::new(),
            interfaces: M::EMPTY,
            announce_validations: AnnounceValidations::new(),
            stats: TransportStats {
                accepted: 0,
                duplicates: 0,
                learned_announces: 0,
                queued_outbound: 0,
                dropped: 0,
                validation_failures: 0,
                outbound_dropped: 0,
                outbound_expired: 0,
                announces_rate_dropped: 0,
                stamp_dropped: 0,
                protocol_violations: 0,
            },
            pr_stamper: PathRequestStamper::new(),
        }
    }

    pub const fn transport_id(&self) -> Hash16 {
        self.transport_id
    }

    /// Whether this node owns the packet's next-hop address. Endpoint adapters must
    /// retain this decision when surfacing a non-forwardable packet for local delivery.
    /// Announce transport IDs advertise a route rather than name their recipient.
    pub fn accepts_transport_address(&self, header: &PacketHeader) -> bool {
        header.flags.packet_type == PacketType::Announce
            || header.transport_id.is_none()
            || header.transport_id == Some(self.transport_id)
    }

    /// Register one of this node's OWN destination hashes (e.g. its lxmf.delivery destination)
    /// so a relay-echoed copy of its own announce is never learned as a path or rebroadcast
    /// (trusted rns-transport inbound.rs "dropping own announce" — the phantom self-path hazard
    /// when `transport_enabled`). Idempotent; returns false if all slots are taken.
    pub fn register_own_destination(&mut self, destination_hash: Hash16) -> bool {
        self.register_local_destination(destination_hash)
    }

    pub fn register_local_destination(&mut self, destination_hash: Hash16) -> bool {
        self.register_local_slot(LocalSlot::Destination(destination_hash))
    }

    /// Idempotent; false when the pool is full or, on a router, [`LOCAL_LINKS_MAX`] Links
    /// are already registered.
    pub fn register_local_link(&mut self, link_id: Hash16) -> bool {
        let value = LocalSlot::Link(link_id);
        if !self.local.as_ref().contains(&value) && self.local_link_count() >= M::LOCAL_LINKS_MAX {
            return false;
        }
        self.register_local_slot(value)
    }

    pub fn local_link_count(&self) -> usize {
        self.local
            .as_ref()
            .iter()
            .filter(|slot| matches!(slot, LocalSlot::Link(_)))
            .count()
    }

    fn register_local_slot(&mut self, value: LocalSlot) -> bool {
        if self.local.as_ref().contains(&value) {
            return true;
        }
        if let Some(slot) = self
            .local
            .as_mut()
            .iter_mut()
            .find(|slot| **slot == LocalSlot::Empty)
        {
            *slot = value;
            true
        } else {
            false
        }
    }

    pub fn unregister_local_destination(&mut self, destination: &Hash16) {
        for slot in self.local.as_mut() {
            if *slot == LocalSlot::Destination(*destination) {
                *slot = LocalSlot::Empty;
            }
        }
    }

    pub fn unregister_local_link(&mut self, link: &Hash16) {
        for slot in self.local.as_mut() {
            if *slot == LocalSlot::Link(*link) {
                *slot = LocalSlot::Empty;
            }
        }
    }

    pub fn is_own_destination(&self, destination: &Hash16) -> bool {
        self.local
            .as_ref()
            .contains(&LocalSlot::Destination(*destination))
    }

    /// Registered own destinations, in slot order.
    pub fn own_destinations(&self) -> impl Iterator<Item = Hash16> {
        self.local.as_ref().iter().filter_map(|slot| match slot {
            LocalSlot::Destination(destination) => Some(*destination),
            _ => None,
        })
    }

    pub fn clear_local(&mut self) {
        self.local.as_mut().fill(LocalSlot::Empty);
    }

    /// Remove destination ownership without disturbing independently owned local Links.
    pub fn clear_own_destinations(&mut self) {
        for slot in self.local.as_mut() {
            if matches!(slot, LocalSlot::Destination(_)) {
                *slot = LocalSlot::Empty;
            }
        }
    }

    /// The signed announce behind a live path, with its received wire hops, for hosts that
    /// need app data learned before they watched the destination.
    pub fn cached_announce(&self, destination_hash: &Hash16, now_ms: u64) -> Option<&[u8]> {
        self.paths.get_live(destination_hash, now_ms)?;
        self.announce_cache
            .get(destination_hash, now_ms)
            .map(|cached| cached.raw.as_slice())
    }

    /// Clear runtime traffic state in place while keeping all incarnation counters monotonic.
    pub fn reset_in_place(
        &mut self,
        config: LiteConfig,
        transport_id: Hash16,
    ) -> Result<(), TransportError> {
        Self::validate_config(&config)?;
        if let Some(router) = self.interfaces.router_mut() {
            // Reserve a fresh registration epoch before changing any state.
            let generation = router
                .last_generation
                .checked_add(1)
                .ok_or(TransportError::InvalidConfig)?;
            router.last_generation = generation;
            router.generations.fill(generation);
            router
                .announce_gates
                .fill(crate::announce_cap::AnnounceGate::OPEN);
            router.stats = RouterStats::default();
            router.plain_sink = None;
            router.watched = [[0; 16]; WATCHED_DESTINATIONS_MAX];
            router.watched_len = 0;
        }
        self.config = config;
        self.transport_id = transport_id;
        self.clear_local();
        self.announce_admission = AnnounceAdmission::new();
        self.packet_hashes.clear();
        self.paths.clear();
        self.announce_cache.clear();
        self.announce_schedule.clear();
        self.reverse.clear();
        self.links.clear();
        self.request_tags.clear();
        self.path_request_times.clear();
        self.pending_local_path_requests.clear();
        self.inflight_path_requests.clear();
        self.outbound.clear();
        self.discoveries.clear();
        self.pr_stamper.clear();
        self.announce_validations.clear();
        self.stats = TransportStats::default();
        Ok(())
    }

    pub const fn stats(&self) -> TransportStats {
        self.stats
    }

    /// Change both announce-admission rates and reset the bucket if either changes.
    /// The grace duration is unchanged and remains relative to the host clock's zero point.
    pub fn set_announce_budget(&mut self, steady_per_sec: u16, grace_per_sec: u16) {
        if self.config.announce_admission.steady_per_sec == steady_per_sec
            && self.config.announce_admission.grace_per_sec == grace_per_sec
        {
            return;
        }
        self.config.announce_admission.steady_per_sec = steady_per_sec;
        self.config.announce_admission.grace_per_sec = grace_per_sec;
        self.announce_admission = AnnounceAdmission::new();
    }

    /// Recall a stored delivery key and refresh its eviction recency; no path or age check.
    pub fn known_destination_recall(&mut self, destination_hash: &Hash16) -> Option<[u8; 64]> {
        self.known_destinations.recall(destination_hash)
    }

    /// Learn a key bound to its `lxmf.delivery` destination hash; the caller authenticates it.
    /// Existing identical keys are a no-op, conflicts fail, and a full table evicts its least
    /// recent entry. Returns whether the table changed.
    pub fn known_destination_learn(
        &mut self,
        destination_hash: Hash16,
        public_key: [u8; 64],
        now: u64,
    ) -> Result<bool, KnownDestinationError> {
        self.known_destinations
            .learn(destination_hash, public_key, now)
    }

    /// Link-request cost a delivery destination last announced, in fixed point.
    pub fn known_destination_link_cost_fp(&self, destination_hash: &Hash16) -> Option<u16> {
        self.known_destinations.link_cost_fp(destination_hash)
    }

    /// The link cost from a live route, or a retained delivery announce when routing is cold.
    pub fn link_request_cost_fp(&self, destination: &Hash16, now_ms: u64) -> Option<u16> {
        let announced = if self.has_path(destination, now_ms) {
            self.paths.link_cost_fp(destination, now_ms)
        } else {
            self.known_destination_link_cost_fp(destination)
        };
        self.config.stamp_policy.link_request_cost_fp(announced)
    }

    /// Check an announce's stamp extension as received on `interface_id`, against that
    /// interface's `destination_cost_fp` or the policy's; nothing is checked while
    /// `stamps_enabled` is off (Identity.py).
    /// Use [`AnnounceStampCheck::app_data`] on `announce.signed_app_data` for the app_data
    /// upstream hands to announce handlers; relayed bytes are never changed.
    pub fn announce_stamp_check(
        &self,
        destination_hash: &Hash16,
        announce: &AnnounceView<'_>,
        interface_id: InterfaceId,
    ) -> AnnounceStampCheck {
        if !self.config.stamp_policy.stamps_enabled {
            return AnnounceStampCheck::default();
        }
        announce.check_stamp(
            destination_hash,
            self.interface_destination_cost_fp(interface_id),
        )
    }

    /// Python `Interface.destination_cost`: the registered interface's value, else the policy's.
    pub fn interface_destination_cost_fp(&self, interface_id: InterfaceId) -> u16 {
        self.config.stamp_policy.interface_destination_cost_fp(
            self.interfaces
                .router()
                .and_then(|router| router.interface(interface_id))
                .and_then(|interface| interface.destination_cost_fp),
        )
    }

    /// Python `Interface.pr_cost`: the registered interface's value, else the policy's.
    pub fn interface_pr_cost_fp(&self, interface_id: InterfaceId) -> u16 {
        self.config.stamp_policy.interface_pr_cost_fp(
            self.interfaces
                .router()
                .and_then(|router| router.interface(interface_id))
                .and_then(|interface| interface.pr_cost_fp),
        )
    }

    pub const fn stamp_policy(&self) -> StampPolicy {
        self.config.stamp_policy
    }

    /// Replace the stamp policy; queued generation and cached stamps are kept.
    pub fn set_stamp_policy(&mut self, policy: StampPolicy) {
        self.config.stamp_policy = policy;
    }

    /// A path-request stamp is queued or being searched; drive it with
    /// [`Self::step_path_request_stamp`].
    pub fn path_request_stamp_pending(&self) -> bool {
        self.pr_stamper.pending()
    }

    /// Generated path-request stamp for `destination_hash` and `tag`, if cached.
    pub fn cached_path_request_stamp(
        &self,
        destination_hash: &Hash16,
        tag: &[u8; 16],
    ) -> Option<[u8; NETWORK_STAMP_SIZE]> {
        self.pr_stamper.cached(destination_hash, tag)
    }

    /// Advance path-request stamp generation by at most `attempt_budget` candidates, each
    /// filled by `fill` from the host's cryptographic RNG. A finished stamp is cached and its
    /// request queued at once; a timed-out job sends nothing (Transport.py).
    /// Queue refusal of the finished request is returned as the error the caller would get
    /// from [`Self::request_path`]; the stamp stays cached.
    pub fn step_path_request_stamp(
        &mut self,
        now_ms: u64,
        attempt_budget: u32,
        fill: impl FnMut(&mut [u8; NETWORK_STAMP_SIZE]),
    ) -> Result<StamperStep, TransportError> {
        self.clock_ms = now_ms;
        self.expire_outbound(now_ms);
        let step = self.pr_stamper.step(now_ms, attempt_budget, fill);
        self.send_stamped_path_request(step, now_ms)
    }

    /// [`Self::step_path_request_stamp`] with each candidate hashed by `hash`, which returns the
    /// SHA-256 of the message it is given, for a hardware engine. Every hit is re-checked in
    /// software; a mismatch returns [`TransportError::StampHashMismatch`] and the job carries
    /// on with [`Self::step_path_request_stamp`].
    pub fn step_path_request_stamp_hashed(
        &mut self,
        now_ms: u64,
        attempt_budget: u32,
        fill: impl FnMut(&mut [u8; NETWORK_STAMP_SIZE]),
        hash: impl FnMut(&[u8]) -> [u8; 32],
    ) -> Result<StamperStep, TransportError> {
        self.clock_ms = now_ms;
        self.expire_outbound(now_ms);
        let step = self
            .pr_stamper
            .step_hashed(now_ms, attempt_budget, fill, hash)
            .map_err(|_| TransportError::StampHashMismatch)?;
        self.send_stamped_path_request(step, now_ms)
    }

    fn send_stamped_path_request(
        &mut self,
        step: StamperStep,
        now_ms: u64,
    ) -> Result<StamperStep, TransportError> {
        if let StamperStep::Ready { job, stamp } = step {
            let ext = stamped_path_request_ext(&stamp);
            match job.target {
                PathRequestTarget::Interface(interface_id) => {
                    self.send_path_request(
                        &job.destination_hash,
                        &job.tag,
                        interface_id,
                        Some(&ext),
                        now_ms,
                    )?;
                }
                // The node's own request, as `request_path_all` and rediscovery send it.
                PathRequestTarget::AllExcept(InterfaceId::MAX) => {
                    let request =
                        self.build_path_request(job.destination_hash, &job.tag, Some(&ext))?;
                    let mut queued = false;
                    for slot in 0..REQUESTERS {
                        let interface = self.interfaces.facts(slot);
                        if interface.outbound() {
                            queued |=
                                self.enqueue(interface.id, request, OutboundReason::PathRequest);
                        }
                    }
                    if !queued {
                        return Err(TransportError::Backpressure);
                    }
                }
                PathRequestTarget::AllExcept(source) => {
                    let request =
                        self.build_path_request(job.destination_hash, &job.tag, Some(&ext))?;
                    if self.enqueue_packet_broadcast(
                        source,
                        request,
                        OutboundReason::PathRequestForward,
                        false,
                    ) == 0
                    {
                        return Err(TransportError::Backpressure);
                    }
                }
            }
        }
        Ok(step)
    }

    pub const fn known_destination_count(&self) -> usize {
        self.known_destinations.len()
    }

    /// Write the known-destination blob into caller storage and return its length.
    /// The blob contains public keys and recency metadata without authentication; protect its
    /// integrity when persisting it. This method performs no storage I/O.
    pub fn known_destinations_export_into(
        &self,
        out: &mut [u8],
    ) -> Result<usize, KnownDestinationError> {
        self.known_destinations.export_into(out)
    }

    /// Replace known destinations from a complete trusted blob after validating every entry.
    /// Checks destination/key binding and duplicate entries, clamps recency to `now`, and leaves
    /// live state unchanged on error. These checks do not prove announcement authenticity.
    pub fn known_destinations_import(
        &mut self,
        blob: &[u8],
        now: u64,
    ) -> Result<(), KnownDestinationError> {
        self.known_destinations.import(blob, now)
    }

    pub fn has_path(&self, destination_hash: &Hash16, now_ms: u64) -> bool {
        self.paths.get_live(destination_hash, now_ms).is_some()
    }

    /// Read-only view of the live path entry for `destination_hash` (the same row `has_path`
    /// consults): hops / next_hop / interface / announced public key, for endpoint originate
    /// decisions (Python `Transport.outbound` HEADER_2 wrap + `Identity.recall`).
    pub fn path(&self, destination_hash: &Hash16, now_ms: u64) -> Option<&PathEntry> {
        self.paths.get_live(destination_hash, now_ms)
    }

    /// Number of live (unexpired) learned paths.
    pub fn path_count(&self, now_ms: u64) -> usize {
        self.paths.live_count(now_ms)
    }

    /// Forget a failed route before rediscovery without forgetting the peer's
    /// identity or cached announce. Adapted from trusted TransportQuery::DropPath.
    pub fn drop_path(&mut self, destination_hash: &Hash16) -> bool {
        self.paths.drop_path(destination_hash)
    }

    /// Build a path request with a caller-supplied random 16-byte tag and attempt to queue it.
    /// Payload is `dest_hash || transport_id || tag`, as every 1.6.0 node sends it, addressed to
    /// `rnstransport.path.request`. A successful queue attempt records the tag for echo filtering.
    /// Queue refusal returns a typed error. `Ok(())` confirms admission only, not
    /// transmission or a discovered path.
    /// `interface_id` is retained as frame metadata; the retained handheld adapter fans locally
    /// originated requests out to its eligible targets.
    /// Under the policy's `stamp_prs` a cached stamp is appended; otherwise generation is
    /// queued, nothing is sent yet and [`PathRequestOutcome::AwaitingStamp`] is returned
    /// (Transport.py). A full stamp queue drops the request.
    pub fn request_path(
        &mut self,
        destination_hash: &Hash16,
        tag: &[u8; 16],
        interface_id: InterfaceId,
        now_ms: u64,
    ) -> Result<PathRequestOutcome, TransportError> {
        self.clock_ms = now_ms;
        self.expire_outbound(now_ms);
        if !self.config.stamp_policy.stamp_prs {
            self.send_path_request(destination_hash, tag, interface_id, None, now_ms)?;
            return Ok(PathRequestOutcome::Queued);
        }
        if let Some(stamp) = self.pr_stamper.cached(destination_hash, tag) {
            let ext = stamped_path_request_ext(&stamp);
            self.send_path_request(destination_hash, tag, interface_id, Some(&ext), now_ms)?;
            return Ok(PathRequestOutcome::Queued);
        }
        // A stamp for an interface the router does not have would be found for nothing.
        if self
            .interfaces
            .router()
            .is_some_and(|router| router.interface(interface_id).is_none())
        {
            return Err(TransportError::UnknownInterface);
        }
        if self
            .pr_stamper
            .pending_for(destination_hash, PathRequestTarget::Interface(interface_id))
        {
            return Ok(PathRequestOutcome::AwaitingStamp);
        }
        self.queue_path_request_stamp(
            *destination_hash,
            *tag,
            PathRequestTarget::Interface(interface_id),
        )?;
        Ok(PathRequestOutcome::AwaitingStamp)
    }

    fn queue_path_request_stamp(
        &mut self,
        destination_hash: Hash16,
        tag: [u8; 16],
        target: PathRequestTarget,
    ) -> Result<(), TransportError> {
        let policy = self.config.stamp_policy;
        self.pr_stamper
            .enqueue(PathRequestStampJob {
                destination_hash,
                tag,
                target,
                value_fp: policy.pr_value_fp,
                timeout_ms: policy.pr_stamp_timeout_ms,
            })
            .map_err(|_| TransportError::StampQueueFull)
    }

    fn send_path_request(
        &mut self,
        destination_hash: &Hash16,
        tag: &[u8; 16],
        interface_id: InterfaceId,
        ext: Option<&[u8; PR_EXT_PAYLOAD_LENGTH]>,
        now_ms: u64,
    ) -> Result<(), TransportError> {
        let request = self.build_path_request(*destination_hash, tag, ext)?;
        // Send before recording: a request that never queued must not burn the
        // duplicate gate or register its tag (trusted send-before-record ordering).
        if !self.enqueue(interface_id, request, OutboundReason::PathRequest) {
            return Err(self.egress_error(interface_id, request.len()));
        }
        self.path_request_times.record(*destination_hash, now_ms);
        let mut tag_key = [0u8; 32];
        tag_key[..16].copy_from_slice(destination_hash);
        tag_key[16..].copy_from_slice(tag);
        self.request_tags.insert_if_new(
            tag_key,
            now_ms.saturating_add((PATH_REQUEST_DUPLICATE_GATE_SECS as u64) * 1000),
            now_ms,
        );
        Ok(())
    }

    /// Check the queue-age interval and referenced path/reverse/Link/discovery incarnation
    /// against `now_ms`. Drivers must recheck immediately before admission.
    /// This core's interface-online hook currently always returns true: the host must also
    /// verify the target interface generation, availability and endpoint Link ownership.
    /// Use the same monotonic clock as ingest, request_path and tick.
    pub fn outbound_lifetime_is_live(
        &self,
        interface_id: InterfaceId,
        lifetime: OutboundLifetime,
        now_ms: u64,
    ) -> bool {
        if now_ms < lifetime.enqueued_ms
            || now_ms >= lifetime.expires_ms
            || !self.outbound_interface_online(interface_id)
        {
            return false;
        }
        if lifetime.path != 0
            && !self
                .paths
                .get_generation(lifetime.path, now_ms)
                .is_some_and(|path| self.outbound_interface_online(path.interface_id))
        {
            return false;
        }
        match lifetime.state {
            OutboundState::Independent => true,
            OutboundState::Discovery(identity) => {
                self.config.transport_enabled && self.discoveries.live(identity, now_ms)
            }
            OutboundState::Reverse(generation) => self
                .reverse
                .get_generation(generation, now_ms)
                .is_some_and(|entry| {
                    entry.outbound_interface == interface_id
                        && self.outbound_interface_online(entry.receiving_interface)
                }),
            OutboundState::Link(generation) => self
                .links
                .get_generation(generation, now_ms)
                .is_some_and(|entry| {
                    (entry.outbound_interface == interface_id
                        || entry.receiving_interface == interface_id)
                        && self.outbound_interface_online(entry.outbound_interface)
                        && self.outbound_interface_online(entry.receiving_interface)
                }),
        }
    }

    /// Snapshot a locally constructed packet before a host driver retains it.
    /// The selected table incarnation identifies a learned route; endpoint Link
    /// membership is owned by the host's local Link registry, not the relay table.
    /// No reverse-route entry is created for local application data. If no live Single path
    /// exists, the result is independent rather than an error; this is not a route-availability
    /// check. The host still owns interface generation and endpoint Link validation.
    pub fn local_outbound_lifetime(
        &self,
        packet: &[u8],
        now_ms: u64,
    ) -> Result<OutboundLifetime, TransportError> {
        let header = PacketView::parse(packet)?.header;
        let mut lifetime = OutboundLifetime {
            enqueued_ms: now_ms,
            expires_ms: now_ms.saturating_add(OUTBOUND_MAX_AGE_MS),
            path: 0,
            state: OutboundState::Independent,
        };
        if header.flags.destination_type == DestinationType::Single {
            if let Some(path) = self.paths.get_live(&header.destination_hash, now_ms) {
                lifetime.path = self
                    .paths
                    .generation(&path.destination_hash, now_ms)
                    .unwrap_or(0);
                lifetime.expires_ms = lifetime.expires_ms.min(path.live_until());
            }
        }
        Ok(lifetime)
    }

    /// Increment both expiry and aggregate outbound-loss counters for a host-discarded frame.
    /// Does not remove any queued frame; call once for a loss owned by the host.
    pub fn record_expired_outbound(&mut self) {
        self.stats.outbound_expired = self.stats.outbound_expired.saturating_add(1);
        self.stats.outbound_dropped = self.stats.outbound_dropped.saturating_add(1);
    }

    pub fn outbound_oldest_age_ms(&self, now_ms: u64) -> u64 {
        self.outbound
            .iter()
            .map(|queued| now_ms.saturating_sub(queued.frame.lifetime.enqueued_ms))
            .max()
            .unwrap_or(0)
    }

    fn expire_outbound(&mut self, now_ms: u64) {
        loop {
            let stale = self.outbound.iter().position(|frame| {
                !self.outbound_lifetime_is_live(
                    frame.frame.interface_id,
                    frame.frame.lifetime,
                    now_ms,
                ) || !self
                    .interfaces
                    .delivery_is_current(frame.frame.interface_id, frame.delivery)
            });
            let Some(offset) = stale else { break };
            self.outbound.remove(offset);
            self.record_expired_outbound();
        }
    }

    fn packet_lifetime(&self, packet: &PacketBuffer, reason: OutboundReason) -> OutboundLifetime {
        let now_ms = self.clock_ms;
        let mut lifetime = OutboundLifetime {
            enqueued_ms: now_ms,
            expires_ms: now_ms.saturating_add(OUTBOUND_MAX_AGE_MS),
            path: 0,
            state: OutboundState::Independent,
        };
        let Ok(view) = PacketView::parse(packet.as_slice()) else {
            return lifetime;
        };
        let header = view.header;
        let path_dependent = header.flags.packet_type == PacketType::Announce
            || (header.flags.destination_type == DestinationType::Single
                && reason == OutboundReason::TransportForward);
        if let Some(path) = self
            .paths
            .get_live(&header.destination_hash, now_ms)
            .filter(|_| path_dependent)
        {
            lifetime.path = self
                .paths
                .generation(&path.destination_hash, now_ms)
                .unwrap_or(0);
            lifetime.expires_ms = lifetime.expires_ms.min(path.live_until());
            if header.flags.packet_type == PacketType::LinkRequest {
                // handle_link_request supplies the checked generation reserved
                // for the insertion after successful queue admission.
                lifetime.state = OutboundState::Link(0);
                lifetime.expires_ms = lifetime.expires_ms.min(link_deadline(
                    now_ms,
                    path.hops,
                    u64::from(self.interface_bitrate(path.interface_id)),
                ));
            } else if header.flags.packet_type == PacketType::Data {
                // handle_transport_forward supplies the checked generation
                // for the insertion after successful queue admission.
                lifetime.state = OutboundState::Reverse(0);
                lifetime.expires_ms = lifetime
                    .expires_ms
                    .min(now_ms.saturating_add(u64::from(REVERSE_TIMEOUT_SECS) * 1000));
            }
        }
        if header.flags.destination_type == DestinationType::Link
            || header.context == PacketContext::Lrproof
        {
            lifetime.state = OutboundState::Link(
                self.links
                    .generation(&header.destination_hash, now_ms)
                    .unwrap_or(0),
            );
            if let Some(link) = self.links.get(&header.destination_hash, now_ms) {
                // Successful admission promotes a verified establishment proof or
                // refreshes an already validated link's idle timeout. Snapshot that
                // resulting deadline, not the old idle deadline that this very frame
                // renews. Pending links retain their original establishment deadline.
                let link_deadline = if link.validated || header.context == PacketContext::Lrproof {
                    now_ms.saturating_add(u64::from(LINK_TIMEOUT_SECS) * 1000)
                } else {
                    link.expires_ms
                };
                lifetime.expires_ms = lifetime.expires_ms.min(link_deadline);
            }
        }
        lifetime
    }

    fn interface_slot(&self, id: u8) -> Option<usize> {
        self.interfaces.slot(id)
    }

    fn observe_interface(&mut self, meta: RxMeta) {
        let clear_mtu = self.default_clear_mtu();
        self.interfaces.observe(meta, &self.config, clear_mtu);
    }

    fn default_clear_mtu(&self) -> usize {
        // Conservative default for the fixed radio profile. Host interfaces with
        // a different proven wire budget publish it explicitly below.
        let tag = self.config.ifac.map_or(0, |ifac| usize::from(ifac.size));
        crate::constants::MTU
            .min(crate::constants::LORA_SPLIT_FRAME_PAYLOAD_MAX.saturating_sub(tag))
    }

    /// Return the registered clear-packet budget, or the fixed-profile fallback for an unknown ID.
    /// This does not establish that the interface exists or is online.
    pub fn interface_clear_mtu(&self, id: InterfaceId) -> usize {
        self.interface_slot(id).map_or_else(
            || self.default_clear_mtu(),
            |slot| usize::from(self.interfaces.facts(slot).clear_mtu),
        )
    }

    /// Require a clear-packet budget of at least 500 bytes for fixed-profile Links.
    /// Endpoint uses its fallback for an unknown interface. Router requires registration;
    /// success does not check online state.
    pub fn require_link_capacity(&self, interface_id: InterfaceId) -> Result<(), TransportError> {
        if M::ROUTER && self.interface_slot(interface_id).is_none() {
            return Err(TransportError::UnknownInterface);
        }
        let clear_mtu = self.interface_clear_mtu(interface_id);
        if clear_mtu < 500 {
            Err(TransportError::LinkCapacityUnavailable {
                interface_id,
                clear_mtu,
                required: 500,
            })
        } else {
            Ok(())
        }
    }

    fn interface_bitrate(&self, id: u8) -> u32 {
        self.interface_slot(id)
            .map(|s| self.interfaces.facts(s))
            .filter(|f| f.outbound())
            .map_or(0, |f| f.bitrate_bps)
    }
    fn slowest_outbound_bitrate(&self, requester: u8) -> u64 {
        (0..REQUESTERS)
            .map(|slot| self.interfaces.facts(slot))
            .filter(|f| {
                (f.id != requester
                    || self
                        .interfaces
                        .router()
                        .and_then(|r| r.interface(f.id))
                        .is_some_and(|i| i.direction.repeat))
                    && f.outbound()
                    && f.bitrate_bps > 0
            })
            .map(|f| u64::from(f.bitrate_bps))
            .min()
            .unwrap_or(0)
    }
    fn finish_discovery(
        &mut self,
        raw: &[u8],
        header: PacketHeader,
        meta: RxMeta,
        now_ms: u64,
    ) -> Result<(), TransportError> {
        if !self.config.transport_enabled {
            return Ok(());
        }
        let Some(owner) = self.discoveries.take(&header.destination_hash, now_ms) else {
            return Ok(());
        };
        let Ok(response) =
            self.path_response_from_cached_announce(raw, header.destination_hash, header.hops)
        else {
            self.stats.outbound_dropped = self
                .stats
                .outbound_dropped
                .saturating_add(u64::from(owner.requesters.count_ones()));
            return Ok(());
        };
        for slot in 0..REQUESTERS {
            let target = self.interfaces.facts(slot);
            if owner.requesters & (1 << slot) != 0
                && target.outbound()
                // Transport.py answers every requester; a local client edge is one peer.
                && (target.id != meta.interface_id || target.flags & 8 == 0)
            {
                // One bounded admission attempt. Existing enqueue accounts loss;
                // no packet or retry queue is introduced by the requester ledger.
                self.enqueue(target.id, response, OutboundReason::PathResponse);
            }
        }
        Ok(())
    }

    fn cull_unproven_links(&mut self, now_ms: u64) {
        self.links.expire(now_ms);
        while let Some(link) = self.links.pop_unproven(now_ms) {
            self.rediscover_after_unproven_link(link, now_ms);
        }
    }

    /// Transport.py: a transit link that never saw its proof may mean the
    /// path is gone or the destination moved; ask again, and distrust a one-hop route.
    fn rediscover_after_unproven_link(&mut self, link: LinkEntry, now_ms: u64) {
        let destination = link.destination_hash;
        let throttled = self
            .path_request_times
            .last(&destination)
            .is_some_and(|at| now_ms.saturating_sub(at) < PATH_REQUEST_MI_MS);
        let path_hops = self
            .paths
            .get_live(&destination, now_ms)
            .map(|path| path.hops);
        let blocked = if path_hops.is_none() {
            None
        } else if !throttled && link.taken_hops == 0 {
            // A local client's Link to an instance-local destination asks nothing.
            if path_hops == Some(0) {
                return;
            }
            None
        } else if !throttled && (path_hops == Some(1) || link.taken_hops == 1) {
            let boundary = self
                .interface_slot(link.receiving_interface)
                .is_some_and(|slot| self.interfaces.facts(slot).mode == InterfaceMode::Boundary);
            if self.config.transport_enabled && !boundary {
                self.paths.mark_unresponsive(&destination);
            }
            Some(link.receiving_interface)
        } else {
            return;
        };
        let _ = self.send_rediscovery_request(destination, blocked, now_ms);
        if !self.config.transport_enabled {
            self.paths.drop_path(&destination);
        }
    }

    /// Transport.py: one request on every interface but `blocked`.
    fn send_rediscovery_request(
        &mut self,
        destination: Hash16,
        blocked: Option<InterfaceId>,
        now_ms: u64,
    ) -> Result<(), TransportError> {
        self.path_request_times.record(destination, now_ms);
        // No RNG here: the tag only has to be fresh, so derive it from this node and the time.
        let mut material = [0u8; 40];
        material[..16].copy_from_slice(&self.transport_id);
        material[16..32].copy_from_slice(&destination);
        material[32..].copy_from_slice(&now_ms.to_be_bytes());
        let tag = crate::wire::truncated_hash(&material);
        if self.config.stamp_policy.stamp_prs {
            return self.queue_path_request_stamp(
                destination,
                tag,
                PathRequestTarget::AllExcept(blocked.unwrap_or(InterfaceId::MAX)),
            );
        }
        let request = self.build_path_request(destination, &tag, None)?;
        for slot in 0..REQUESTERS {
            let target = self.interfaces.facts(slot);
            if target.outbound() && Some(target.id) != blocked {
                self.enqueue(target.id, request, OutboundReason::PathRequest);
            }
        }
        Ok(())
    }

    fn outbound_interface_online(&self, interface_id: InterfaceId) -> bool {
        self.interfaces.online(interface_id)
    }

    /// Stored queue rows, including work not yet expired or retired by a mutating operation.
    pub const fn outbound_len(&self) -> usize {
        self.outbound.len()
    }

    /// Advance the host clock, expire tables and queue due announce work.
    /// Uses one monotonic millisecond timebase. This performs no driver I/O; a scheduled
    /// announce consumes its retry attempt even if the queue attempt fails.
    pub fn tick(&mut self, now_ms: u64) {
        self.clock_ms = now_ms;
        if !self.config.transport_enabled {
            self.discoveries.clear();
        }
        self.discoveries.expire(now_ms);
        self.packet_hashes.expire(now_ms);
        self.paths.expire(now_ms);
        self.announce_cache.expire(now_ms);
        self.announce_cache.retain_paths(&self.paths, now_ms);
        self.announce_schedule.expire(now_ms);
        self.reverse.expire(now_ms);
        self.cull_unproven_links(now_ms);
        self.request_tags.expire(now_ms);
        self.expire_outbound(now_ms);

        while let Some(mut announce) = self.announce_schedule.pop_due(now_ms) {
            let Some(path) = self.paths.get_live(&announce.destination_hash, now_ms) else {
                continue;
            };
            let path_hash = path.packet_hash;
            if !announce.block_rebroadcast && !same_emission_packet(&announce.packet, &path_hash) {
                continue;
            }
            if !announce.block_rebroadcast && M::ROUTER {
                let targets = self.announce_targets(announce.interface_id);
                if announce.pending_targets & targets == 0 {
                    announce.expires_ms =
                        now_ms.saturating_add(u64::from(QUEUED_ANNOUNCE_LIFE_SECS) * 1000);
                }
                announce.pending_targets |= targets;
            } else {
                self.enqueue(
                    announce.interface_id,
                    announce.packet,
                    if announce.block_rebroadcast {
                        OutboundReason::PathResponse
                    } else {
                        OutboundReason::AnnounceRebroadcast
                    },
                );
            }
            // Transport.py: a held announce takes the slot back after this send.
            if self
                .announce_schedule
                .release_held(&announce.destination_hash)
            {
                continue;
            }
            // Trusted maintenance.rs: count the send, retry once PATHFINDER_G later.
            announce.retries = announce.retries.saturating_add(1);
            if !announce.block_rebroadcast && announce.retries <= PATHFINDER_R {
                announce.due_ms = now_ms
                    .saturating_add(u64::from(PATHFINDER_G_SECS) * 1000)
                    .saturating_add(announce_jitter_ms(
                        &path_hash,
                        &self.transport_id,
                        announce.retries,
                    ));
                self.announce_schedule.insert(announce, now_ms);
            } else if announce.pending_targets != 0 {
                announce.due_ms = ScheduledAnnounce::PENDING_ONLY;
                self.announce_schedule.insert(announce, now_ms);
            }
        }
        self.release_gated_announces(now_ms);
    }

    /// Process a received frame using the supplied interface facts and monotonic time.
    /// Applies configured IFAC, wire, routing and announce checks, and may enqueue work.
    /// Returned actions classify processing; they do not authenticate application payloads
    /// or confirm transmission. Endpoint Links use [`Self::ingest_with_local_link`].
    pub fn ingest(
        &mut self,
        raw: &[u8],
        meta: RxMeta,
        now_ms: u64,
    ) -> Result<IngestAction, TransportError> {
        self.ingest_with_local_link(raw, meta, now_ms, None)
    }

    /// Ingest with an endpoint Link owned outside the relay's transit Link table.
    ///
    /// `local_link` must come from the caller's live endpoint registry, not from
    /// untrusted packet bytes alone. Only a matching Link destination defers
    /// global duplicate admission to that endpoint's interface/authentication and
    /// message-dedup owner. All normal ingress checks and relay policy still run.
    /// This mirrors rns-transport's registered-local-Link hashlist deferral without
    /// adding endpoint entries to the bounded transit table.
    pub fn ingest_with_local_link(
        &mut self,
        raw: &[u8],
        meta: RxMeta,
        now_ms: u64,
        local_link: Option<&Hash16>,
    ) -> Result<IngestAction, TransportError> {
        self.ingest_inner(raw, meta, now_ms, local_link, None)
    }

    /// Capture local endpoint traffic after all normal admission checks.
    pub fn ingest_endpoint(
        &mut self,
        raw: &[u8],
        meta: RxMeta,
        now_ms: u64,
        endpoint: &mut PacketBuffer,
    ) -> Result<IngestAction, TransportError> {
        self.ingest_inner(raw, meta, now_ms, None, Some(endpoint))
    }

    fn ingest_inner(
        &mut self,
        raw: &[u8],
        mut meta: RxMeta,
        now_ms: u64,
        local_link: Option<&Hash16>,
        endpoint: Option<&mut PacketBuffer>,
    ) -> Result<IngestAction, TransportError> {
        self.clock_ms = now_ms;
        self.observe_interface(meta);
        if !self.config.transport_enabled {
            self.discoveries.clear();
        }
        self.discoveries.expire(now_ms);
        self.expire_outbound(now_ms);
        if !self.router_ingress(meta.interface_id, raw.len())? {
            return Ok(IngestAction::Dropped);
        }
        if let Some(interface) = self
            .interfaces
            .router()
            .and_then(|r| r.interface(meta.interface_id))
        {
            meta.interface_mode = Some(interface.mode);
        }
        let mut ifac_plain = PacketBuffer::new();
        let raw = if let Some(ifac) = self.interfaces.ifac(meta.interface_id, &self.config) {
            match ifac_verify_into(raw, &ifac.key, ifac.size, &mut ifac_plain) {
                Ok(()) => ifac_plain.as_slice(),
                Err(_) => {
                    self.stats.validation_failures =
                        self.stats.validation_failures.saturating_add(1);
                    self.stats.dropped = self.stats.dropped.saturating_add(1);
                    return Ok(IngestAction::Dropped);
                }
            }
        } else {
            // Python parity (Transport.py): without IFAC configured, a flagged
            // packet is another network's masked traffic — drop before parse so
            // garbage never reaches the hashlist or routing tables.
            if has_ifac_flag(raw) {
                self.stats.validation_failures = self.stats.validation_failures.saturating_add(1);
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                return Ok(IngestAction::Dropped);
            }
            raw
        };

        if raw.len() > self.interface_clear_mtu(meta.interface_id) {
            return Ok(IngestAction::Dropped);
        }
        let view = PacketView::parse(raw)?;
        // The reference rejects a zero-length data field as malformed (Packet.py).
        if view.payload.is_empty() {
            self.stats.protocol_violations = self.stats.protocol_violations.saturating_add(1);
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(IngestAction::Dropped);
        }
        if view.header.flags.packet_type == PacketType::LinkRequest {
            crate::link::LinkRequestView::parse(view.payload)
                .map_err(|_| TransportError::InvalidLinkSignalling)?;
            self.require_link_capacity(meta.interface_id)?;
        }

        if self.interfaces.router().and_then(|r| r.plain_sink) == Some(view.header.destination_hash)
            && view.header.flags.packet_type == PacketType::Data
            && view.header.flags.destination_type == DestinationType::Plain
            && view.header.flags.transport_type == TransportType::Broadcast
        {
            // A configured sink is direct-only, including when local-client bridges
            // exist. A relayed copy must not fall through into bridge fan-out.
            if view.header.hops != 0 {
                return Ok(IngestAction::Dropped);
            }
            if let Some(endpoint) = endpoint {
                endpoint.clear();
                endpoint.extend_from_slice(view.payload)?;
                return Ok(IngestAction::LocalPlain);
            }
            return Ok(IngestAction::Dropped);
        }
        self.stats.accepted = self.stats.accepted.saturating_add(1);

        // Python 1.3.8 (Packet.py) / trusted actor/inbound.rs: reject an on-wire hop count
        // >= PATHFINDER_M for EVERY packet type, checked on the RAW hops byte before the
        // transport increment. Pre-1.3.8 only announces were capped.
        if view.header.hops >= PATHFINDER_M {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(IngestAction::Dropped);
        }

        // The canonical hash omits transport_id: an overheard copy for another
        // relay must not suppress the later copy routed to us. Check ownership
        // before hashlist deferral for known Links and repeating contexts too.
        // Adapted from trusted rsReticulum actor/inbound.rs (62e144e).
        if !self.accepts_transport_address(&view.header) {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(IngestAction::Dropped);
        }

        // Upstream packet_filter (Transport.py), as trusted actor/inbound.rs: after the
        // repeating contexts, PLAIN and GROUP packets are never announced and travel one hop at
        // most. Checked on wire hops before the hashlist, so a dropped copy reserves no hash.
        if !view.header.context.skip_hashlist()
            && matches!(
                view.header.flags.destination_type,
                DestinationType::Plain | DestinationType::Group
            )
            && (view.header.flags.packet_type == PacketType::Announce || view.header.hops > 1)
        {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(IngestAction::Dropped);
        }

        // Transport.py: a HEADER_1 announce must leave room for a relay's
        // transport id; oversize announces are protocol violations.
        if view.header.flags.packet_type == PacketType::Announce
            && (raw.len() > MTU
                || (view.header.flags.header_type == HeaderType::Header1
                    && raw.len() > MTU - TRANSPORT_ID_LENGTH))
        {
            self.stats.protocol_violations = self.stats.protocol_violations.saturating_add(1);
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(IngestAction::Dropped);
        }

        let defer_hashlist = self
            .links
            .contains_live(&view.header.destination_hash, now_ms)
            || view.header.flags.packet_type == PacketType::LinkRequest
            || view.header.context == PacketContext::Lrproof
            || (view.header.flags.destination_type == DestinationType::Link
                && (local_link == Some(&view.header.destination_hash)
                    || self
                        .local
                        .as_ref()
                        .contains(&LocalSlot::Link(view.header.destination_hash))));
        if !view.header.context.skip_hashlist() && !defer_hashlist {
            let hash = packet_hash(raw, view.header.flags.header_type);
            let inserted = self.packet_hashes.insert(
                hash,
                now_ms.saturating_add(HASHLIST_LIFETIME_MS),
                now_ms,
            );
            if !inserted {
                // Upstream carve-out (Transport.py): a duplicate SINGLE announce is NOT
                // dropped — SINGLE destinations re-announce to refresh paths, so an exact duplicate
                // must reach handle_announce. The emission-timebase gate there decides whether to
                // replace/rebroadcast, so a true duplicate cannot amplify.
                let single_announce = view.header.flags.packet_type == PacketType::Announce
                    && view.header.flags.destination_type == DestinationType::Single;
                if !single_announce {
                    self.stats.duplicates = self.stats.duplicates.saturating_add(1);
                    return Ok(IngestAction::Duplicate);
                }
            }
        }

        let mut header = view.header;
        header.hops = header.hops.saturating_add(1);
        if self.is_local_client_interface(meta.interface_id) {
            header.hops = header.hops.saturating_sub(1);
        }
        if (header.flags.packet_type == PacketType::LinkRequest
            && header.flags.destination_type == DestinationType::Single
            && self.is_own_destination(&header.destination_hash))
            || (header.flags.packet_type == PacketType::Data
                && ((header.flags.destination_type == DestinationType::Link
                    && self
                        .local
                        .as_ref()
                        .contains(&LocalSlot::Link(header.destination_hash)))
                    || (header.flags.destination_type == DestinationType::Single
                        && self.is_own_destination(&header.destination_hash))))
        {
            return Self::capture_endpoint(raw, header.hops, endpoint);
        }

        let result = match header.flags.packet_type {
            PacketType::Announce => self.handle_announce(raw, view, header, meta, now_ms),
            PacketType::Data => {
                if self.route_link_packet(
                    raw,
                    header,
                    meta,
                    now_ms,
                    OutboundReason::TransportForward,
                )? {
                    Ok(IngestAction::ForwardedTransport)
                } else if header.destination_hash == path_request_destination() {
                    self.handle_path_request(view.payload, meta, now_ms)
                } else if header.flags.destination_type == DestinationType::Plain
                    && header.flags.transport_type == TransportType::Broadcast
                {
                    self.bridge_plain_broadcast(raw, header, meta.interface_id)
                } else {
                    self.handle_transport_forward(raw, view.header, header, meta, now_ms)
                }
            }
            PacketType::LinkRequest => {
                self.handle_link_request(raw, view.header, header, meta, now_ms)
            }
            PacketType::Proof => self.handle_proof(raw, view.header, header, meta, now_ms),
        };

        if result == Ok(IngestAction::LocalEndpoint) {
            return Self::capture_endpoint(raw, header.hops, endpoint);
        }
        // As upstream announce handlers: only an announce that updated the path, so a
        // replayed or older copy cannot overwrite what the host learned.
        if let Ok(learned @ (IngestAction::LearnedAnnounce | IngestAction::ScheduledAnnounce)) =
            result
        {
            if self
                .interfaces
                .router()
                .is_some_and(|router| router.watches(&header.destination_hash))
                && endpoint.is_some()
                && Self::capture_endpoint(raw, header.hops, endpoint).is_ok()
            {
                return Ok(IngestAction::WatchedAnnounce {
                    scheduled: learned == IngestAction::ScheduledAnnounce,
                });
            }
        }
        if matches!(result, Err(TransportError::Announce(_))) {
            self.stats.validation_failures = self.stats.validation_failures.saturating_add(1);
        }
        result
    }

    fn capture_endpoint(
        raw: &[u8],
        hops: u8,
        endpoint: Option<&mut PacketBuffer>,
    ) -> Result<IngestAction, TransportError> {
        let Some(endpoint) = endpoint else {
            return Ok(IngestAction::Dropped);
        };
        endpoint.clear();
        endpoint.extend_from_slice(raw)?;
        endpoint.as_mut_slice()[1] = hops;
        Ok(IngestAction::LocalEndpoint)
    }

    fn handle_announce(
        &mut self,
        raw: &[u8],
        view: PacketView<'_>,
        header: PacketHeader,
        meta: RxMeta,
        now_ms: u64,
    ) -> Result<IngestAction, TransportError> {
        if !self.announce_admission.admit(
            self.config.announce_admission,
            header.context == PacketContext::PathResponse,
            now_ms,
        ) {
            self.stats.announces_rate_dropped = self.stats.announces_rate_dropped.saturating_add(1);
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(IngestAction::Dropped);
        }
        let announce = AnnounceView::parse(
            view.payload,
            view.header.flags.context_flag,
            self.config.max_announce_app_data,
        )?;
        // Identity.validate_announce (Identity.py): the stamp before the
        // signature; enforcement drops silently (Transport.py).
        let stamp =
            self.announce_stamp_check(&header.destination_hash, &announce, meta.interface_id);
        let policy = self.config.stamp_policy;
        if policy.stamps_enabled && policy.stamps_enforced && !stamp.validated {
            self.stats.stamp_dropped = self.stats.stamp_dropped.saturating_add(1);
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(IngestAction::Dropped);
        }
        let known_public_key = self
            .known_destinations
            .peek(&header.destination_hash)
            .or_else(|| self.paths.known_public_key(&header.destination_hash));
        let validation_hash = packet_hash(raw, view.header.flags.header_type);
        let identity_hash = match self.announce_validations.get(&validation_hash) {
            Some(Some(error)) => return Err(error.into()),
            Some(None) => {
                if known_public_key.is_some_and(|known| known != &announce.public_key) {
                    return Err(AnnounceError::PublicKeyChanged.into());
                }
                announce.identity_hash()
            }
            None => {
                let mut scratch = [0u8; ANNOUNCE_SCRATCH_MAX];
                match announce.validate(&header.destination_hash, known_public_key, &mut scratch) {
                    Ok(identity_hash) => {
                        self.announce_validations.insert(validation_hash, None);
                        identity_hash
                    }
                    Err(error) => {
                        if matches!(
                            error,
                            AnnounceError::SignatureInvalid
                                | AnnounceError::DestinationHashMismatch
                                | AnnounceError::InvalidPublicKey
                        ) {
                            self.announce_validations
                                .insert(validation_hash, Some(error));
                        }
                        return Err(error.into());
                    }
                }
            }
        };
        // Python remembers every validated announce, replays and path responses included,
        // before it decides the path (Transport.py, Identity.py), as trusted inbound.rs.
        if KNOWN_DESTINATIONS != 0 && announce.name_hash == name_hash(LXMF_DELIVERY_NAME) {
            self.known_destinations.learn_announce(
                header.destination_hash,
                announce.public_key,
                now_ms,
                stamp.lr_cost_fp,
            )?;
        }
        // Own announces are validated and remembered but route nothing (Transport.py).
        if self.is_own_destination(&header.destination_hash) {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(IngestAction::Dropped);
        }
        // Trusted inbound.rs announce gate on POST-INCREMENT hops, a deliberate tightening beyond
        // Python's `< M+1`: a path stored at PATHFINDER_M hops is provably dead under the parse
        // cap every peer applies.
        if header.hops >= PATHFINDER_M {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(IngestAction::Dropped);
        }

        let packet_hash = packet_hash(raw, view.header.flags.header_type);
        // Trusted inbound.rs: a neighbour carrying our queued rebroadcast cancels its retry. A
        // same-hop copy counts toward LOCAL_REBROADCASTS_MAX; a hops+1 copy before the retry is
        // due was passed on. Runs before the path update, which may replace the entry.
        // Transport.py: only relayed copies count, every same-hop copy is
        // counted, and only an entry already sent completes.
        if self.config.transport_enabled && view.header.transport_id.is_some() {
            let wire_hops = view.header.hops;
            let mut cancel = false;
            if let Some(entry) = self.announce_schedule.get_mut(&header.destination_hash) {
                if wire_hops == entry.hops {
                    entry.local_rebroadcasts = entry.local_rebroadcasts.saturating_add(1);
                    cancel =
                        entry.retries > 0 && entry.local_rebroadcasts >= LOCAL_REBROADCASTS_MAX;
                }
                if wire_hops == entry.hops.saturating_add(1)
                    && entry.retries > 0
                    && now_ms < entry.due_ms
                {
                    cancel = true;
                }
            }
            if cancel {
                self.announce_schedule.remove(&header.destination_hash);
            }
        }
        // Path expiry belongs to the receiving interface (trusted PathEntry::new), not the
        // node as a whole. Hosts predating the interface-scoped metadata retain the configured
        // node-wide mode as a compatibility fallback.
        let path_expiry_secs =
            announce_path_expiry_secs(meta.interface_mode.unwrap_or(self.config.mode));
        // A path this node asked for, or a destination it watches, is never bulk: bulk paths
        // churn out under a busy uplink, and a full table refuses them outright.
        let solicited = self.discoveries.entries.iter().any(|entry| {
            entry.identity != 0
                && entry.requesters != 0
                && entry.destination == header.destination_hash
                && now_ms < entry.expires_ms
        }) || self
            .path_request_times
            .last(&header.destination_hash)
            .is_some_and(|at| {
                now_ms.saturating_sub(at) < u64::from(PATH_REQUEST_TIMEOUT_SECS) * 1000
            });
        let bulk = self.interfaces.router().is_some_and(|r| {
            r.interface(meta.interface_id).is_some_and(|i| i.bulk_paths)
                && !r.watches(&header.destination_hash)
        }) && !solicited;
        let new_destination = self
            .paths
            .get_live(&header.destination_hash, now_ms)
            .is_none();
        let path_entry = PathEntry {
            destination_hash: header.destination_hash,
            next_hop: view.header.transport_id,
            hops: header.hops,
            interface_id: meta.interface_id,
            expires_ms: now_ms.saturating_add((path_expiry_secs as u64) * 1000),
            last_seen_ms: now_ms,
            packet_hash,
            random_hash: announce.random_hash,
            public_key: announce.public_key,
            bulk,
            unresponsive: false,
        };

        let inserted = self
            .paths
            .upsert_with_link_cost(path_entry, now_ms, stamp.lr_cost_fp);
        let learned = inserted != PathInsert::Refused;
        if bulk && new_destination {
            if let Some(router) = self.interfaces.router_mut() {
                let counter = if learned {
                    &mut router.stats.bulk_paths_learned
                } else {
                    &mut router.stats.bulk_paths_refused
                };
                *counter = counter.saturating_add(1);
            }
        }

        if learned {
            let _ = identity_hash;
            // Transport.py: a learned path resolves the in-flight request.
            self.inflight_path_requests.take(&header.destination_hash);
            self.stats.learned_announces = self.stats.learned_announces.saturating_add(1);

            // Cache the announce only when the path was actually learned/replaced. Upstream caches
            // inside `if should_add` (Transport.py); caching unconditionally would let a
            // freshness-rejected (replayed/older/higher-hop) announce poison the path-response
            // cache that handle_path_request answers from, while the path table kept the fresh entry.
            self.announce_cache.retain_paths(&self.paths, now_ms);
            self.announce_cache.insert(
                CachedAnnounce {
                    destination_hash: header.destination_hash,
                    raw: PacketBuffer::from_slice(raw)?,
                    hops: header.hops,
                    expires_ms: path_entry.expires_ms,
                    bulk: path_entry.bulk,
                },
                now_ms,
            );

            // Trusted recursive discovery completion is independent of ordinary
            // announce rebroadcast. In particular PATH_RESPONSE must reach each
            // retained requester, without becoming a general broadcast.
            self.finish_discovery(raw, header, meta, now_ms)?;

            // Rebroadcast only an announce that updated the path, and not one that only
            // replaced an unresponsive route (Transport.py). A local client's announce goes
            // out at once, once; its answer to a waiting request goes once, as a path
            // response, to the interface that asked.
            let from_local_client = M::ROUTER && self.is_local_client_interface(meta.interface_id);
            let answer_to = if header.context == PacketContext::PathResponse && from_local_client {
                self.pending_local_path_requests
                    .take(&header.destination_hash)
            } else {
                None
            };
            let rebroadcast = (self.config.transport_enabled || from_local_client)
                && header.context != PacketContext::PathResponse
                && inserted != PathInsert::TableOnly;
            if rebroadcast || answer_to.is_some() {
                let context = if answer_to.is_some() {
                    PacketContext::PathResponse
                } else {
                    PacketContext::None
                };
                if let Ok(packet) = self.transport_announce_from_raw(
                    raw,
                    header.destination_hash,
                    header.hops,
                    context,
                ) {
                    let jitter = announce_jitter_ms(&packet_hash, &self.transport_id, 0);
                    self.announce_schedule.insert(
                        ScheduledAnnounce {
                            destination_hash: header.destination_hash,
                            packet,
                            interface_id: answer_to.unwrap_or(meta.interface_id),
                            due_ms: if from_local_client {
                                now_ms
                            } else {
                                now_ms.saturating_add(jitter)
                            },
                            expires_ms: now_ms
                                .saturating_add((QUEUED_ANNOUNCE_LIFE_SECS as u64) * 1000),
                            block_rebroadcast: answer_to.is_some(),
                            hops: header.hops,
                            retries: if from_local_client { PATHFINDER_R } else { 0 },
                            local_rebroadcasts: 0,
                            pending_targets: 0,
                            held: false,
                        },
                        now_ms,
                    );
                    return Ok(IngestAction::ScheduledAnnounce);
                }
            }
        }

        Ok(if learned {
            IngestAction::LearnedAnnounce
        } else {
            IngestAction::AnnounceIgnored
        })
    }

    fn handle_path_request(
        &mut self,
        payload: &[u8],
        meta: RxMeta,
        now_ms: u64,
    ) -> Result<IngestAction, TransportError> {
        let interface_id = meta.interface_id;
        let mode = meta.interface_mode.unwrap_or(self.config.mode);
        // Transport.py: tagless, oversized and odd-length requests are dropped.
        if !matches!(
            payload.len(),
            PR_LEGACY_LENGTH | PR_LENGTH | PR_STAMPED_LENGTH
        ) {
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(IngestAction::Dropped);
        }

        let mut requested = [0u8; 16];
        requested.copy_from_slice(&payload[..16]);
        let (requestor_transport_id, tag, ext) = if payload.len() == PR_LEGACY_LENGTH {
            (None, &payload[16..32], None)
        } else {
            let mut id = [0u8; 16];
            id.copy_from_slice(&payload[16..32]);
            let ext = <&[u8; PR_EXT_PAYLOAD_LENGTH]>::try_from(&payload[PR_LENGTH..]).ok();
            (Some(id), &payload[32..48], ext)
        };

        let mut tag_key = [0u8; 32];
        tag_key[..16].copy_from_slice(&requested);
        tag_key[16..16 + tag.len()].copy_from_slice(tag);
        let is_new = self.request_tags.insert_if_new(
            tag_key,
            now_ms.saturating_add((PATH_REQUEST_DUPLICATE_GATE_SECS as u64) * 1000),
            now_ms,
        );
        if !is_new {
            self.stats.duplicates = self.stats.duplicates.saturating_add(1);
            return Ok(IngestAction::Duplicate);
        }
        // Transport.py: the flags byte is not read, so the lenient
        // 0xC1 0xFF marker fails like any invalid stamp.
        let policy = self.config.stamp_policy;
        if policy.stamps_enabled {
            let required_fp = self.interface_pr_cost_fp(interface_id);
            let stamp_ok = ext.is_some_and(|ext| {
                ext[0] == ANNOUNCE_EXT_MARKER
                    && path_request_stamp_valid(&requested, &tag_key[16..], &ext[2..], required_fp)
            });
            if !stamp_ok && policy.stamps_enforced {
                self.stats.stamp_dropped = self.stats.stamp_dropped.saturating_add(1);
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                return Ok(IngestAction::Dropped);
            }
        }

        // Transport.py: a request for a destination already in flight joins
        // its waiting requesters instead of being processed again. A local
        // client's request for a live path is answered from the table.
        let from_local_client = M::ROUTER && self.is_local_client_interface(interface_id);
        let answer_from_table =
            from_local_client && self.paths.get_live(&requested, now_ms).is_some();
        if !answer_from_table
            && self
                .inflight_path_requests
                .last(&requested)
                .is_some_and(|at| now_ms.saturating_sub(at) <= PATH_REQUEST_GATE_TIMEOUT_MS)
        {
            if self.config.transport_enabled || from_local_client {
                if let Some(slot) = self.interface_slot(interface_id) {
                    let timeout = discovery_timeout(self.slowest_outbound_bitrate(interface_id));
                    let _ = self.discoveries.begin(requested, slot, now_ms, timeout);
                }
            }
            return Ok(IngestAction::Accepted);
        }
        self.inflight_path_requests.record(requested, now_ms);
        // Trusted outbound.rs / Transport.py: a path request for one of our OWN
        // destinations is answered by the HOST (fresh signed announce), never forwarded.
        if self.is_own_destination(&requested) {
            self.inflight_path_requests.take(&requested);
            return Ok(IngestAction::LocalEndpoint);
        }
        // Transport.py: the local client's answer is passed on when it comes.
        if M::ROUTER
            && self
                .paths
                .get_live(&requested, now_ms)
                .is_some_and(|path| self.is_local_client_interface(path.interface_id))
        {
            self.pending_local_path_requests
                .record(requested, interface_id);
        }

        if let Some(path) = self.paths.get_live(&requested, now_ms) {
            // Transport.py: a transport node, or any node asked by a local client,
            // answers from its cache.
            let answers = self.config.transport_enabled || from_local_client;
            if requestor_transport_id.is_some_and(|requestor| path.next_hop == Some(requestor)) {
                // Transport.py: declined still counts as answered.
                if answers {
                    self.inflight_path_requests.take(&requested);
                }
                return Ok(IngestAction::Dropped);
            }
            // Roaming self-loop suppression: don't answer for a path learned from the same
            // interface the request arrived on (upstream Transport.py).
            if mode == crate::config::InterfaceMode::Roaming && path.interface_id == interface_id {
                if answers {
                    self.inflight_path_requests.take(&requested);
                }
                return Ok(IngestAction::Dropped);
            }
            if answers {
                let answer = self
                    .announce_cache
                    .get(&requested, now_ms)
                    .and_then(|cached| {
                        self.path_response_from_cached_announce(
                            cached.raw.as_slice(),
                            requested,
                            cached.hops,
                        )
                        .ok()
                        .map(|response| (response, cached.hops))
                    });
                if let Some((response, hops)) = answer {
                    // Transport.py: wait PATH_REQUEST_GRACE (plus PATH_REQUEST_RG
                    // on a roaming interface) so better-placed peers can answer first.
                    let delay_ms = if from_local_client
                        || (M::ROUTER && self.is_local_client_interface(path.interface_id))
                    {
                        0
                    } else if mode == crate::config::InterfaceMode::Roaming {
                        PATH_REQUEST_GRACE_MS + PATH_REQUEST_RG_MS
                    } else {
                        PATH_REQUEST_GRACE_MS
                    };
                    let due_ms = now_ms.saturating_add(delay_ms);
                    // A repeat request keeps the time of an answer already queued
                    // to the same interface, so a fast requester is still answered.
                    let queued_due = self
                        .announce_schedule
                        .get_mut(&requested)
                        .filter(|entry| {
                            entry.block_rebroadcast
                                && entry.interface_id == interface_id
                                && !entry.pending_only()
                        })
                        .map(|entry| entry.due_ms);
                    if queued_due.is_none() {
                        // Transport.py: a queued announce waits for the answer.
                        self.announce_schedule.hold(&requested);
                    }
                    self.announce_schedule.insert(
                        ScheduledAnnounce {
                            destination_hash: requested,
                            packet: response,
                            interface_id,
                            due_ms: queued_due.map_or(due_ms, |queued| queued.min(due_ms)),
                            expires_ms: now_ms
                                .saturating_add(u64::from(QUEUED_ANNOUNCE_LIFE_SECS) * 1000),
                            block_rebroadcast: true,
                            hops,
                            retries: PATHFINDER_R,
                            local_rebroadcasts: 0,
                            pending_targets: 0,
                            held: false,
                        },
                        now_ms,
                    );
                    self.inflight_path_requests.take(&requested);
                    return Ok(IngestAction::AnsweredPathRequest);
                }
            }
            // With signed cache material unavailable or unusable, fall through to the
            // ordinary discovery gates, where Python ignores the request; the bounded
            // cache makes this common. Python still counts it as answered, so the
            // search never holds the in-flight gate.
            if answers {
                self.inflight_path_requests.take(&requested);
            }
        }

        if from_local_client {
            // Transport.py: a stamping node stamps a local
            // client's unstamped request before forwarding it.
            let stamped;
            let ext = match ext {
                None if policy.stamp_prs => {
                    let mut tag16 = [0u8; 16];
                    tag16.copy_from_slice(tag);
                    match self.pr_stamper.cached(&requested, &tag16) {
                        Some(stamp) => {
                            stamped = stamped_path_request_ext(&stamp);
                            Some(&stamped)
                        }
                        None => {
                            if self
                                .queue_path_request_stamp(
                                    requested,
                                    tag16,
                                    PathRequestTarget::AllExcept(interface_id),
                                )
                                .is_ok()
                            {
                                return Ok(IngestAction::Accepted);
                            }
                            self.release_path_request_gate(&requested, now_ms);
                            return Ok(IngestAction::Dropped);
                        }
                    }
                }
                ext => ext,
            };
            let request = self.build_path_request(requested, tag, ext)?;
            if self.enqueue_packet_broadcast(
                interface_id,
                request,
                OutboundReason::PathRequestForward,
                false,
            ) > 0
            {
                return Ok(IngestAction::ForwardedPathRequest);
            }
            self.release_path_request_gate(&requested, now_ms);
            return Ok(IngestAction::Dropped);
        }
        // Transport.py: a stamping node relays someone else's
        // unstamped request with the lenient marker instead of a stamp.
        let relay_ext = match ext {
            None if policy.stamp_prs => Some(&LENIENT_PATH_REQUEST_EXT),
            ext => ext,
        };
        // An Endpoint's host fans a forwarded request out itself and cannot apply
        // `BOUNDARY_SEARCH_MODES`, so only a Router searches for a Boundary arrival.
        let searches = mode_discovers_unknown_paths(mode)
            && (M::ROUTER || mode != crate::config::InterfaceMode::Boundary);
        if self.config.transport_enabled && searches {
            let Some(slot) = self
                .interface_slot(interface_id)
                .filter(|&slot| self.interfaces.facts(slot).outbound())
            else {
                self.release_path_request_gate(&requested, now_ms);
                return Ok(IngestAction::Dropped);
            };
            // Transport.py: unreachable while enforcement drops above.
            if ext.is_none() && policy.stamps_enforced {
                self.release_path_request_gate(&requested, now_ms);
                return Ok(IngestAction::Dropped);
            }
            let timeout = discovery_timeout(self.slowest_outbound_bitrate(interface_id));
            match self.discoveries.begin(requested, slot, now_ms, timeout) {
                BeginDiscovery::Joined => return Ok(IngestAction::Accepted),
                BeginDiscovery::Refused => {
                    self.stats.dropped = self.stats.dropped.saturating_add(1);
                    self.release_path_request_gate(&requested, now_ms);
                    return Ok(IngestAction::Dropped);
                }
                BeginDiscovery::New(identity) => {
                    let request = self.build_path_request(requested, tag, relay_ext)?;
                    let lifetime = OutboundLifetime {
                        enqueued_ms: now_ms,
                        expires_ms: now_ms
                            .saturating_add(REQUEST_GATE_MS)
                            .min(self.discoveries.deadline(identity).unwrap_or(now_ms)),
                        path: 0,
                        state: OutboundState::Discovery(identity),
                    };
                    if self.enqueue_packet_broadcast_with_lifetime(
                        interface_id,
                        request,
                        OutboundReason::PathRequestForward,
                        false,
                        lifetime,
                    ) == 0
                    {
                        return Ok(IngestAction::Dropped);
                    }
                    return Ok(IngestAction::ForwardedPathRequest);
                }
            }
        }

        if M::ROUTER {
            let request = self.build_path_request(requested, tag, relay_ext)?;
            if self.enqueue_packet_broadcast(
                interface_id,
                request,
                OutboundReason::PathRequestForward,
                true,
            ) > 0
            {
                return Ok(IngestAction::ForwardedPathRequest);
            }
        }
        self.release_path_request_gate(&requested, now_ms);
        Ok(IngestAction::Dropped)
    }

    /// Release the in-flight gate after a request that left nothing pending,
    /// unless a search for the destination still is. Transport.py keeps it for
    /// 45 s, batching every later request.
    fn release_path_request_gate(&mut self, requested: &Hash16, now_ms: u64) {
        if !self.discoveries.live_for(requested, now_ms) {
            self.inflight_path_requests.take(requested);
        }
    }

    fn handle_transport_forward(
        &mut self,
        raw: &[u8],
        original_header: PacketHeader,
        header: PacketHeader,
        meta: RxMeta,
        now_ms: u64,
    ) -> Result<IngestAction, TransportError> {
        if !self.config.transport_enabled {
            return Ok(IngestAction::Dropped);
        }
        if original_header.transport_id != Some(self.transport_id) {
            return Ok(IngestAction::Dropped);
        }

        let Some((target_interface, forwarded)) =
            self.rewrite_forwarded_transport_packet(raw, original_header, header, now_ms)?
        else {
            return Ok(IngestAction::Dropped);
        };

        let proof_hash = truncated_packet_hash(raw, original_header.flags.header_type);
        // Check the next non-reused incarnation before accepting a forward.
        // enqueue_with_lifetime only wraps/pushes bytes and cannot mutate tables;
        // insertion below therefore commits exactly this generation. Failed
        // queue admission creates no reverse entry and consumes no generation.
        let Some(generation) = self.reverse.next_generation() else {
            return Ok(IngestAction::Dropped);
        };
        let mut lifetime = self.packet_lifetime(&forwarded, OutboundReason::TransportForward);
        lifetime.state = OutboundState::Reverse(generation);
        if !self.enqueue_forwarded_with_lifetime(
            meta.interface_id,
            target_interface,
            forwarded,
            OutboundReason::TransportForward,
            lifetime,
        ) {
            return Ok(IngestAction::Dropped);
        }
        self.reverse.insert(
            ReverseEntry {
                proof_hash,
                receiving_interface: meta.interface_id,
                outbound_interface: target_interface,
                expires_ms: now_ms.saturating_add((REVERSE_TIMEOUT_SECS as u64) * 1000),
            },
            now_ms,
        );
        Ok(IngestAction::ForwardedTransport)
    }

    fn handle_link_request(
        &mut self,
        raw: &[u8],
        original_header: PacketHeader,
        header: PacketHeader,
        meta: RxMeta,
        now_ms: u64,
    ) -> Result<IngestAction, TransportError> {
        if !self.config.transport_enabled {
            return Ok(IngestAction::Dropped);
        }
        // Upstream (Transport.py, rns-transport actor/inbound.rs:912)
        // forwards LINKREQUESTs only when explicitly addressed to this
        // transport instance. A Header1 broadcast overheard from a direct
        // conversation must not be re-transmitted or enter the link table.
        if original_header.transport_id != Some(self.transport_id) {
            return Ok(IngestAction::Dropped);
        }

        let link_id = link_id_from_raw(raw, original_header.flags.header_type);
        // Signalling suffixes change packet hashes, but not Link ID. A pending
        // or validated owner cannot be replaced/renewed by another suffix.
        if self.links.contains_live(&link_id, now_ms) {
            return Ok(IngestAction::Dropped);
        }
        // An unproven Link's slot is freed only after its rediscovery has run.
        self.cull_unproven_links(now_ms);
        // Trusted inbound.rs: a full transit table refuses the request instead
        // of evicting a Link that may still carry traffic.
        if !self.links.has_free_slot(now_ms) {
            return Ok(IngestAction::Dropped);
        }

        let Some((target_interface, mut forwarded)) =
            self.rewrite_forwarded_transport_packet(raw, original_header, header, now_ms)?
        else {
            return Ok(IngestAction::Dropped);
        };

        self.require_link_capacity(meta.interface_id)?;
        self.require_link_capacity(target_interface)?;
        let request = crate::link::LinkRequestView::parse(&raw[original_header.size()..])
            .map_err(|_| TransportError::InvalidLinkSignalling)?;
        request
            .signalling
            .effective_mtu()
            .map_err(|_| TransportError::InvalidLinkSignalling)?;
        if request.signalling.mode == crate::link::DEFAULT_MODE {
            // Fixed-capacity boundary: remove only a default-mode trailer. The
            // Link ID excludes it and legacy mode/MTU remain AES256/500.
            if raw.len() - original_header.size() == crate::link::LINK_REQUEST_LEN {
                forwarded.set_len(forwarded.len() - crate::link::LINK_MTU_SIZE)?;
            }
        } else if request.signalling.mtu > 500 {
            // Only an offer above the base needs a rewrite, which non-default modes cannot take.
            return Err(TransportError::UnsupportedTransitModeTransform);
        }

        let entry = self
            .paths
            .get_live(&header.destination_hash, now_ms)
            .map(|path| {
                let link_id = link_id_from_raw(raw, original_header.flags.header_type);
                LinkEntry {
                    link_id,
                    destination_hash: header.destination_hash,
                    destination_ed25519: path.public_key[32..].try_into().ok(),
                    receiving_interface: meta.interface_id,
                    outbound_interface: target_interface,
                    remaining_hops: path.hops,
                    taken_hops: header.hops,
                    requested_mode: request.signalling.mode,
                    accepted_mtu_ceiling: 500,
                    validated: false,
                    closed: false,
                    expires_ms: link_deadline(
                        now_ms,
                        path.hops,
                        u64::from(self.interface_bitrate(target_interface)),
                    ),
                }
            });

        let Some(entry) = entry else {
            return Ok(IngestAction::Dropped);
        };
        let Some(generation) = self.links.next_generation() else {
            return Ok(IngestAction::Dropped);
        };
        // As for reverse entries, queue success precedes state insertion, and
        // the checked generation is bound before any frame can leave the node.
        let mut lifetime = self.packet_lifetime(&forwarded, OutboundReason::TransportForward);
        lifetime.state = OutboundState::Link(generation);
        if !self.enqueue_forwarded_with_lifetime(
            meta.interface_id,
            target_interface,
            forwarded,
            OutboundReason::TransportForward,
            lifetime,
        ) {
            return Ok(IngestAction::Dropped);
        }
        self.links.insert(entry, now_ms);
        Ok(IngestAction::ForwardedTransport)
    }

    fn handle_proof(
        &mut self,
        raw: &[u8],
        _original_header: PacketHeader,
        header: PacketHeader,
        meta: RxMeta,
        now_ms: u64,
    ) -> Result<IngestAction, TransportError> {
        if header.context == PacketContext::Lrproof {
            if let Some(mut link) = self.links.get(&header.destination_hash, now_ms).copied() {
                // Transport.py: a validly signed proof that took a different
                // number of hops re-balances the link and the path before the hop check.
                if link.outbound_interface == meta.interface_id
                    && link.remaining_hops != header.hops
                    && !link.validated
                    && self.validate_transit_lrproof(raw, header, link)
                {
                    link.remaining_hops = header.hops;
                    self.links
                        .set_remaining_hops(&header.destination_hash, header.hops, now_ms);
                    self.paths.set_hops(&link.destination_hash, header.hops);
                    self.paths.mark_responsive(&link.destination_hash, now_ms);
                }
                if link.outbound_interface == meta.interface_id
                    && link.remaining_hops == header.hops
                {
                    if !self.validate_transit_lrproof(raw, header, link) {
                        return Ok(IngestAction::Dropped);
                    }
                    let hash = packet_hash(raw, header.flags.header_type);
                    if self.packet_hashes.contains(&hash, now_ms) {
                        self.stats.duplicates = self.stats.duplicates.saturating_add(1);
                        return Ok(IngestAction::Duplicate);
                    }
                    let packet = PacketBuffer::from_slice(raw)?.copy_with_hops(header.hops);
                    // Send before recording: only a queued proof consumes the packet
                    // hash and promotes the link to validated.
                    if !self.enqueue_forwarded(
                        meta.interface_id,
                        link.receiving_interface,
                        packet,
                        OutboundReason::ProofReturn,
                    ) {
                        return Ok(IngestAction::Dropped);
                    }
                    self.packet_hashes.insert(
                        hash,
                        now_ms.saturating_add(HASHLIST_LIFETIME_MS),
                        now_ms,
                    );
                    self.links.mark_validated(
                        &header.destination_hash,
                        now_ms.saturating_add((LINK_TIMEOUT_SECS as u64) * 1000),
                        now_ms,
                    );
                    // Transport.py: a forwarded link proof shows the destination is alive.
                    self.paths.mark_responsive(&link.destination_hash, now_ms);
                    return Ok(IngestAction::ForwardedProof);
                }
            }
        }

        if header.context == PacketContext::Lrproof {
            // A transit LRPROOF is terminal: it is only forwarded via the validated link-table
            // path above. If it did not match (unknown link / wrong interface / wrong hop count),
            // drop it — never forward an unvalidated proof through the generic routers. This
            // mirrors upstream, where the Lrproof block ends with an unconditional return so the
            // generic link router is unreachable for proofs.
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return Ok(IngestAction::Dropped);
        }

        if self.route_link_packet(raw, header, meta, now_ms, OutboundReason::ProofReturn)? {
            return Ok(IngestAction::ForwardedProof);
        }

        if self
            .reverse
            .get(&header.destination_hash, now_ms)
            .is_some_and(|reverse| reverse.outbound_interface == meta.interface_id)
        {
            if let Some((reverse, generation)) = self
                .reverse
                .take_with_generation(&header.destination_hash, now_ms)
            {
                let packet = PacketBuffer::from_slice(raw)?.copy_with_hops(header.hops);
                if !self.enqueue_forwarded_with_lifetime(
                    meta.interface_id,
                    reverse.receiving_interface,
                    packet,
                    OutboundReason::ProofReturn,
                    OutboundLifetime {
                        expires_ms: reverse
                            .expires_ms
                            .min(now_ms.saturating_add(OUTBOUND_MAX_AGE_MS)),
                        ..self.packet_lifetime(&packet, OutboundReason::ProofReturn)
                    },
                ) {
                    // A failed queue attempt is an undo: retained DATA keeps its owner.
                    self.reverse.restore_consumed(reverse, generation);
                    return Ok(IngestAction::Dropped);
                }
                return Ok(IngestAction::ForwardedProof);
            }
        }

        Ok(IngestAction::Dropped)
    }

    fn route_link_packet(
        &mut self,
        raw: &[u8],
        header: PacketHeader,
        meta: RxMeta,
        now_ms: u64,
        reason: OutboundReason,
    ) -> Result<bool, TransportError> {
        if !self.config.transport_enabled
            || header.flags.destination_type != DestinationType::Link
            || header.flags.packet_type == PacketType::LinkRequest
            || header.context == PacketContext::Lrproof
        {
            return Ok(false);
        }

        let Some(link) = self.links.get(&header.destination_hash, now_ms).copied() else {
            return Ok(false);
        };

        if raw.len() > usize::from(link.accepted_mtu_ceiling)
            || self
                .require_link_capacity(link.receiving_interface)
                .is_err()
            || self.require_link_capacity(link.outbound_interface).is_err()
        {
            return Ok(true);
        }

        let target_interface = if link.outbound_interface == link.receiving_interface {
            if header.hops == link.remaining_hops || header.hops == link.taken_hops {
                link.outbound_interface
            } else {
                return Ok(true);
            }
        } else if meta.interface_id == link.receiving_interface {
            if header.hops == link.taken_hops {
                link.outbound_interface
            } else {
                return Ok(true);
            }
        } else if meta.interface_id == link.outbound_interface {
            if header.hops == link.remaining_hops {
                link.receiving_interface
            } else {
                return Ok(true);
            }
        } else {
            return Ok(false);
        };

        let tracked_hash = if header.context.skip_hashlist() {
            None
        } else {
            let hash = packet_hash(raw, header.flags.header_type);
            if self.packet_hashes.contains(&hash, now_ms) {
                self.stats.duplicates = self.stats.duplicates.saturating_add(1);
                return Ok(true);
            }
            Some(hash)
        };

        let packet = PacketBuffer::from_slice(raw)?.copy_with_hops(header.hops);
        // Send before recording: a dropped forward must not consume the hash or
        // extend the link lifetime.
        if !self.enqueue_forwarded(meta.interface_id, target_interface, packet, reason) {
            return Ok(true);
        }
        if let Some(hash) = tracked_hash {
            self.packet_hashes
                .insert(hash, now_ms.saturating_add(HASHLIST_LIFETIME_MS), now_ms);
        }
        if link.validated && header.context == PacketContext::LinkClose {
            self.links.mark_closed(&link.link_id, now_ms);
        } else if link.validated {
            self.links.touch(
                &link.link_id,
                now_ms.saturating_add((LINK_TIMEOUT_SECS as u64) * 1000),
                now_ms,
            );
        }
        Ok(true)
    }

    fn validate_transit_lrproof(&self, raw: &[u8], header: PacketHeader, link: LinkEntry) -> bool {
        let payload_offset = header.size();
        if raw.len() < payload_offset {
            return false;
        }

        let proof = &raw[payload_offset..];
        if proof.len() != 96 && proof.len() != 99 {
            return false;
        }

        let Ok(parsed) = crate::link::LinkProofView::parse(proof) else {
            return false;
        };
        if parsed.signalling.mode != link.requested_mode
            || parsed
                .signalling
                .effective_mtu()
                .map_or(true, |mtu| mtu > u32::from(link.accepted_mtu_ceiling))
            || self
                .require_link_capacity(link.receiving_interface)
                .is_err()
            || self.require_link_capacity(link.outbound_interface).is_err()
        {
            return false;
        }

        let mut signature = [0u8; 64];
        signature.copy_from_slice(&proof[..64]);
        let Some(destination_ed25519) = link.destination_ed25519 else {
            return false;
        };
        let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&destination_ed25519) else {
            return false;
        };

        let mut signed = [0u8; 16 + 32 + 32 + 3];
        let mut pos = 0;
        signed[pos..pos + 16].copy_from_slice(&header.destination_hash);
        pos += 16;
        signed[pos..pos + 32].copy_from_slice(&proof[64..96]);
        pos += 32;
        signed[pos..pos + 32].copy_from_slice(&destination_ed25519);
        pos += 32;
        if proof.len() == 99 {
            signed[pos..pos + 3].copy_from_slice(&proof[96..99]);
            pos += 3;
        }

        let signature = ed25519_dalek::Signature::from_bytes(&signature);
        // Permissive verify() to match rsReticulum/Python (see identity.rs): a relay must accept
        // exactly what the network's source-of-truth verifier accepts.
        key.verify(&signed[..pos], &signature).is_ok()
    }

    fn rewrite_forwarded_transport_packet(
        &self,
        raw: &[u8],
        original_header: PacketHeader,
        header: PacketHeader,
        now_ms: u64,
    ) -> Result<Option<(InterfaceId, PacketBuffer)>, TransportError> {
        let Some(path) = self.paths.get_live(&header.destination_hash, now_ms) else {
            return Ok(None);
        };

        let mut flags = header.flags;
        let new_header = match path.hops.cmp(&1) {
            core::cmp::Ordering::Greater => {
                let Some(next_hop) = path.next_hop else {
                    return Ok(None);
                };
                flags.header_type = HeaderType::Header2;
                flags.transport_type = TransportType::Transport;
                PacketHeader {
                    flags,
                    hops: header.hops,
                    transport_id: Some(next_hop),
                    destination_hash: header.destination_hash,
                    context: header.context,
                }
            }
            core::cmp::Ordering::Equal => {
                flags.header_type = HeaderType::Header1;
                flags.transport_type = TransportType::Broadcast;
                PacketHeader {
                    flags,
                    hops: header.hops,
                    transport_id: None,
                    destination_hash: header.destination_hash,
                    context: header.context,
                }
            }
            core::cmp::Ordering::Less => {
                return Ok(Some((
                    path.interface_id,
                    PacketBuffer::from_slice(raw)?.copy_with_hops(header.hops),
                )));
            }
        };

        Ok(Some((
            path.interface_id,
            rewrite_with_header(raw, original_header, new_header)?,
        )))
    }

    fn transport_announce_from_raw(
        &self,
        cached_raw: &[u8],
        destination_hash: Hash16,
        hops: u8,
        context: PacketContext,
    ) -> Result<PacketBuffer, TransportError> {
        let cached = PacketView::parse(cached_raw)?;
        let flags = PacketFlags {
            header_type: HeaderType::Header2,
            context_flag: cached.header.flags.context_flag,
            transport_type: TransportType::Transport,
            destination_type: DestinationType::Single,
            packet_type: PacketType::Announce,
        };
        let header = PacketHeader {
            flags,
            hops,
            transport_id: Some(self.transport_id),
            destination_hash,
            context,
        };
        Ok(build_packet(header, cached.payload)?)
    }

    fn path_response_from_cached_announce(
        &self,
        cached_raw: &[u8],
        destination_hash: Hash16,
        hops: u8,
    ) -> Result<PacketBuffer, TransportError> {
        self.transport_announce_from_raw(
            cached_raw,
            destination_hash,
            hops,
            PacketContext::PathResponse,
        )
    }

    fn build_path_request(
        &self,
        destination_hash: Hash16,
        tag: &[u8],
        ext: Option<&[u8; PR_EXT_PAYLOAD_LENGTH]>,
    ) -> Result<PacketBuffer, TransportError> {
        // Transport.py: dst | own transport id | tag | received extension.
        let mut payload: PacketBuffer = PacketBuffer::new();
        payload.extend_from_slice(&destination_hash)?;
        payload.extend_from_slice(&self.transport_id)?;
        let mut tag_buf = [0u8; 16];
        tag_buf[..tag.len().min(16)].copy_from_slice(&tag[..tag.len().min(16)]);
        payload.extend_from_slice(&tag_buf)?;
        if let Some(ext) = ext {
            payload.extend_from_slice(ext)?;
        }

        let flags = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Plain,
            packet_type: PacketType::Data,
        };
        let header = PacketHeader {
            flags,
            hops: 0,
            transport_id: None,
            destination_hash: path_request_destination(),
            context: PacketContext::None,
        };
        Ok(build_packet(header, payload.as_slice())?)
    }

    /// Wrap (IFAC when configured) and queue one outbound packet. Returns false when the
    /// frame could not be produced — callers must not record routing state (tags, reverse
    /// entries, link promotion, hashlist) for a packet that never queued.
    fn enqueue(
        &mut self,
        interface_id: InterfaceId,
        packet: PacketBuffer,
        reason: OutboundReason,
    ) -> bool {
        self.enqueue_with_lifetime(
            interface_id,
            packet,
            reason,
            self.packet_lifetime(&packet, reason),
        )
    }

    fn enqueue_with_lifetime(
        &mut self,
        interface_id: InterfaceId,
        packet: PacketBuffer,
        reason: OutboundReason,
        lifetime: OutboundLifetime,
    ) -> bool {
        if let Some(router) = self.interfaces.router_mut() {
            if !router
                .interface(interface_id)
                .is_some_and(|interface| interface.online && interface.direction.outbound)
            {
                router.stats.interface_dropped = router.stats.interface_dropped.saturating_add(1);
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                return false;
            }
        }
        if packet.len() > self.interface_clear_mtu(interface_id) {
            self.stats.outbound_dropped = self.stats.outbound_dropped.saturating_add(1);
            if let Some(router) = self.interfaces.router_mut() {
                router.stats.mtu_dropped = router.stats.mtu_dropped.saturating_add(1);
                self.stats.dropped = self.stats.dropped.saturating_add(1);
            }
            return false;
        }
        let mut wire = WireBuffer::new();
        if let Some(ifac) = self.interfaces.ifac(interface_id, &self.config) {
            if ifac_sign_into(packet.as_slice(), &ifac.key, ifac.size, &mut wire).is_err() {
                self.stats.outbound_dropped = self.stats.outbound_dropped.saturating_add(1);
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                return false;
            }
        } else if wire.extend_from_slice(packet.as_slice()).is_err() {
            self.stats.outbound_dropped = self.stats.outbound_dropped.saturating_add(1);
            self.stats.dropped = self.stats.dropped.saturating_add(1);
            return false;
        }

        let Some(identity) = self.last_delivery_identity.checked_add(1) else {
            self.stats.outbound_dropped = self.stats.outbound_dropped.saturating_add(1);
            return false;
        };
        if !self.reserve_router_queue(interface_id, reason) {
            self.stats.outbound_dropped = self.stats.outbound_dropped.saturating_add(1);
            if M::ROUTER {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
            }
            return false;
        }
        self.last_delivery_identity = identity;
        let evicted = self.outbound.push_drop_oldest(QueuedOutbound {
            frame: OutboundFrame {
                interface_id,
                packet: wire,
                reason,
                lifetime,
            },
            delivery: self.interfaces.delivery(identity, interface_id),
        });
        if evicted {
            self.stats.outbound_dropped = self.stats.outbound_dropped.saturating_add(1);
        }
        self.stats.queued_outbound = self.stats.queued_outbound.saturating_add(1);
        true
    }
}

impl<
    const PATHS: usize,
    const HASHES: usize,
    const ANNOUNCES: usize,
    const REVERSE: usize,
    const LINKS: usize,
    const TAGS: usize,
    const OUTBOUND: usize,
    const KNOWN_DESTINATIONS: usize,
    const SCHEDULED: usize,
    const PR_QUEUE: usize,
    const PR_CACHE: usize,
>
    LiteNode<
        PATHS,
        HASHES,
        ANNOUNCES,
        REVERSE,
        LINKS,
        TAGS,
        OUTBOUND,
        KNOWN_DESTINATIONS,
        SCHEDULED,
        Endpoint,
        PR_QUEUE,
        PR_CACHE,
    >
{
    /// Private owner metadata. Call before ingest/tick. A generation change or loss of
    /// outbound availability is a reconnect: queued permission retires, routes stay. A mode
    /// change is a replacement. Rates are sampled only when a new operation begins.
    #[doc(hidden)]
    pub fn update_interface(
        &mut self,
        id: u8,
        generation: u32,
        mode: InterfaceMode,
        bitrate_bps: u32,
        outbound: bool,
        local_client: bool,
    ) -> bool {
        let slot = self
            .interface_slot(id)
            .or_else(|| self.interfaces.facts.iter().position(|f| f.flags & 1 == 0));
        let Some(slot) = slot else {
            return false;
        };
        let previous = self.interfaces.facts[slot];
        if previous.flags & 1 != 0 {
            if previous.mode != mode {
                self.retire_replaced_interface(id);
            } else if previous.generation != generation || !outbound {
                if previous.generation != generation {
                    self.pr_stamper.retire_interface(id);
                }
                self.retained_outbound_retire_interface(id);
            }
        }
        let previous = self.interfaces.facts[slot];
        self.interfaces.facts[slot] = InterfaceFacts {
            id,
            generation,
            mode,
            bitrate_bps,
            clear_mtu: if previous.flags & 1 != 0 {
                previous.clear_mtu
            } else {
                self.default_clear_mtu() as u16
            },
            flags: 1
                | 4
                | if outbound && generation != 0 { 2 } else { 0 }
                | if local_client { 8 } else { 0 },
        };
        true
    }

    /// Publish a clear-packet budget for the matching nonzero registered generation.
    /// Clamps the value to the fixed MTU. A change removes transit Links on that interface
    /// and expires dependent queued work; the host retires any separate endpoint Links.
    /// Returns false for an unknown ID or generation mismatch.
    pub fn update_interface_packet_capacity(
        &mut self,
        id: InterfaceId,
        generation: u32,
        clear_mtu: usize,
    ) -> bool {
        let Some(slot) = self.interface_slot(id) else {
            return false;
        };
        if generation == 0 || self.interfaces.facts[slot].generation != generation {
            return false;
        }
        let clear_mtu = clear_mtu.min(crate::constants::MTU) as u16;
        if self.interfaces.facts[slot].clear_mtu != clear_mtu {
            self.links.remove_interface(id);
            self.interfaces.facts[slot].clear_mtu = clear_mtu;
            self.expire_outbound(self.clock_ms);
        }
        true
    }

    /// Remove the next frame after expiring stale work using the last supplied host time.
    /// The driver must check lifetime and interface ownership again before starting it.
    /// Returns `None` after the retained handheld owner API has been selected, even if work remains.
    #[deprecated(note = "use retained_outbound_select and acknowledge or transfer its identity")]
    pub fn poll_tx(&mut self) -> Option<OutboundFrame> {
        // A legacy consumer cannot reinterpret partially admitted target bits.
        if self.retained_owner_mode {
            return None;
        }
        self.expire_outbound(self.clock_ms);
        self.outbound.pop().map(|queued| queued.frame)
    }

    /// Peek at the next queued byte length without consuming or expiring anything.
    /// It may describe stale work that [`Self::poll_tx`] will discard. Returns `None` in
    /// retained-owner mode; otherwise useful for sizing a legacy consumer's buffer.
    pub fn outbound_peek_len(&self) -> Option<usize> {
        if self.retained_owner_mode {
            return None;
        }
        self.outbound.peek().map(|f| f.frame.packet.len())
    }

    /// Private handheld owner API. Copies leave this borrow before driver callbacks.
    /// Seven target bits map to the existing handheld interface registry only.
    #[doc(hidden)]
    pub fn retained_outbound_select(
        &mut self,
        after: u64,
        blocked: u8,
        generations: [u32; 7],
    ) -> Option<&QueuedOutbound> {
        self.retained_owner_mode = true;
        self.expire_outbound(self.clock_ms);
        for queued in self.outbound.iter_mut() {
            let delivery = &mut queued.delivery;
            if !delivery.initialized {
                let selected = match queued.frame.reason {
                    OutboundReason::Local
                    | OutboundReason::PathResponse
                    | OutboundReason::TransportForward
                    | OutboundReason::ProofReturn => {
                        if queued.frame.interface_id < 7 {
                            1u8 << queued.frame.interface_id
                        } else {
                            0
                        }
                    }
                    OutboundReason::AnnounceRebroadcast | OutboundReason::PathRequestForward => {
                        if queued.frame.interface_id < 7 {
                            0x7f & !(1u8 << queued.frame.interface_id)
                        } else {
                            0x7f
                        }
                    }
                    OutboundReason::PathRequest => 0x7f,
                };
                delivery.pending_targets &= selected;
                delivery.interface_generations = generations;
                delivery.initialized = true;
            }
            for (id, generation) in generations.iter().enumerate() {
                if *generation == 0 || *generation != delivery.interface_generations[id] {
                    delivery.pending_targets &= !(1u8 << id);
                }
            }
        }
        loop {
            let offset = self
                .outbound
                .iter()
                .position(|q| q.delivery.pending_targets == 0);
            let Some(offset) = offset else {
                break;
            };
            self.outbound.remove(offset);
            // Fully acknowledged rows are removed by ack. Reaching this path
            // means the remaining delivery permission was retired or no live
            // target existed; expose that terminal loss through the existing
            // saturating queue-drop counter.
            self.stats.outbound_dropped = self.stats.outbound_dropped.saturating_add(1);
        }
        self.outbound
            .iter()
            .find(|q| q.delivery.identity > after && q.delivery.pending_targets & !blocked != 0)
    }

    #[doc(hidden)]
    pub fn retained_outbound_ack(&mut self, identity: u64, completed: u8) -> bool {
        if !self.retained_owner_mode || identity == 0 {
            return false;
        }
        let offset = self
            .outbound
            .iter()
            .position(|q| q.delivery.identity == identity);
        let Some(offset) = offset else {
            return false;
        };
        let queued = self
            .outbound
            .get_mut(offset)
            .expect("located occupied queue slot");
        if !queued.delivery.initialized {
            return false;
        }
        queued.delivery.pending_targets &= !completed;
        if queued.delivery.pending_targets == 0 {
            self.outbound.remove(offset);
        }
        true
    }

    #[doc(hidden)]
    pub fn retained_outbound_take(&mut self, identity: u64) -> bool {
        if !self.retained_owner_mode || identity == 0 {
            return false;
        }
        let offset = self
            .outbound
            .iter()
            .position(|q| q.delivery.identity == identity);
        offset
            .and_then(|offset| self.outbound.remove(offset))
            .is_some()
    }

    /// Also retire permission on rows that have never been peeked. Re-registering
    /// this physical interface cannot bind its replacement to old queued bytes.
    #[doc(hidden)]
    pub fn retained_outbound_retire_interface(&mut self, interface: u8) {
        if let Some(slot) = self.interface_slot(interface) {
            self.interfaces.facts[slot].flags &= !2;
        }
        if interface >= 7 {
            return;
        }
        for queued in self.outbound.iter_mut() {
            queued.delivery.pending_targets &= !(1u8 << interface);
        }
    }

    /// The interface behind `interface` was replaced or removed: drop every route through
    /// it and forget its facts, as trusted does on re-registration. A reconnect keeps them.
    #[doc(hidden)]
    pub fn retire_replaced_interface(&mut self, interface: u8) {
        self.pr_stamper.retire_interface(interface);
        self.retained_outbound_retire_interface(interface);
        if let Some(slot) = self.interface_slot(interface) {
            self.discoveries.retire_requester(slot);
            self.interfaces.facts[slot] = InterfaceFacts::EMPTY;
        }
        self.paths.remove_interface(interface);
        self.announce_schedule.remove_interface(interface);
        self.reverse.remove_interface(interface);
        self.links.remove_interface(interface);
        self.pending_local_path_requests.remove_interface(interface);
        self.announce_cache.retain_paths(&self.paths, self.clock_ms);
        self.expire_outbound(self.clock_ms);
    }
}

/// Path-request payload lengths (Transport.py).
pub const PR_LEGACY_LENGTH: usize = 32;
pub const PR_LENGTH: usize = 48;
pub const PR_STAMPED_LENGTH: usize = 64;
pub const PR_EXT_PAYLOAD_LENGTH: usize = PR_STAMPED_LENGTH - PR_LENGTH;

/// `0xC1 0x00` followed by the stamp (Transport.py).
pub fn stamped_path_request_ext(stamp: &[u8; NETWORK_STAMP_SIZE]) -> [u8; PR_EXT_PAYLOAD_LENGTH] {
    let mut ext = [0u8; PR_EXT_PAYLOAD_LENGTH];
    ext[0] = ANNOUNCE_EXT_MARKER;
    ext[2..].copy_from_slice(stamp);
    ext
}

/// Marks a relayed unstamped request from a stamping node (Transport.py).
pub const LENIENT_PATH_REQUEST_EXT: [u8; PR_EXT_PAYLOAD_LENGTH] = {
    let mut ext = [0u8; PR_EXT_PAYLOAD_LENGTH];
    ext[0] = ANNOUNCE_EXT_MARKER;
    ext[1] = 0xFF;
    ext
};

/// Python `Transport.validate_pr_stamp`: material `destination || tag`, unexpanded.
pub fn path_request_stamp_valid(
    destination_hash: &Hash16,
    tag: &[u8],
    stamp: &[u8],
    required_fp: u16,
) -> bool {
    if stamp.len() != NETWORK_STAMP_SIZE || tag.len() != 16 {
        return false;
    }
    let mut material = [0u8; 32];
    material[..16].copy_from_slice(destination_hash);
    material[16..].copy_from_slice(tag);
    crate::stamps::stamp_valid_fp(stamp, StampPolicy::clamp_cost_fp(required_fp), &material)
        .unwrap_or(false)
}

pub fn path_request_destination() -> Hash16 {
    destination_hash_from_name("rnstransport.path.request", None)
}

// Distinct per node and per retry round, so co-located relays do not collide repeatedly.
fn announce_jitter_ms(packet_hash: &[u8; 32], transport_id: &Hash16, round: u8) -> u64 {
    let i = usize::from(round.min(PATHFINDER_R)) * 2;
    let raw = u16::from_be_bytes([
        packet_hash[i] ^ transport_id[i],
        packet_hash[i + 1] ^ transport_id[i + 1],
    ]) as u64;
    raw % DEFAULT_ANNOUNCE_JITTER_MS
}

/// Whether a queued rebroadcast still carries the announce its path was learned from. A local
/// client's path response is rebroadcast with context NONE (Transport.py), so
/// either context matches.
fn same_emission_packet(packet: &PacketBuffer, path_hash: &[u8; 32]) -> bool {
    let Ok(view) = PacketView::parse(packet.as_slice()) else {
        return false;
    };
    let header_type = view.header.flags.header_type;
    if packet_hash(packet.as_slice(), header_type) == *path_hash {
        return true;
    }
    let mut bytes = [0u8; crate::constants::MTU];
    let raw = packet.as_slice();
    let Some(copy) = bytes.get_mut(..raw.len()) else {
        return false;
    };
    copy.copy_from_slice(raw);
    let context_at = view.header.size() - 1;
    copy[context_at] = PacketContext::PathResponse.to_byte();
    packet_hash(copy, header_type) == *path_hash
}

/// Transport.py: `DISCOVER_PATHS_FOR`, plus Boundary, which searches only
/// `BOUNDARY_SEARCH_MODES` (Interface.py).
fn mode_discovers_unknown_paths(mode: crate::config::InterfaceMode) -> bool {
    matches!(
        mode,
        crate::config::InterfaceMode::AccessPoint
            | crate::config::InterfaceMode::Gateway
            | crate::config::InterfaceMode::Roaming
            | crate::config::InterfaceMode::Internal
            | crate::config::InterfaceMode::Boundary
    )
}

/// Learned-path expiry by interface mode (upstream Transport.py).
fn announce_path_expiry_secs(mode: crate::config::InterfaceMode) -> u32 {
    match mode {
        crate::config::InterfaceMode::AccessPoint => AP_PATH_TIME_SECS,
        crate::config::InterfaceMode::Roaming => ROAMING_PATH_TIME_SECS,
        crate::config::InterfaceMode::Full
        | crate::config::InterfaceMode::PointToPoint
        | crate::config::InterfaceMode::Internal
        | crate::config::InterfaceMode::Gateway
        | crate::config::InterfaceMode::Boundary => PATHFINDER_E_SECS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{IfacConfig, LiteConfig};
    use crate::identity::{
        MAX_ANNOUNCE_APP_DATA, destination_hash_from_parts, identity_hash, name_hash,
    };
    use crate::ifac::{has_ifac_flag, ifac_sign_into, ifac_verify_into};
    use crate::wire::{PacketView, build_packet};
    use ed25519_dalek::{Signer, SigningKey};
    use std::vec::Vec;

    /// Routing tests run without network stamps, as before upstream 1.6.1;
    /// stamp behaviour is tested where a policy is set.
    const UNSTAMPED: StampPolicy = StampPolicy {
        stamps_enforced: false,
        lr_stamps_enforced: false,
        stamp_destinations: false,
        stamp_prs: false,
        always_stamp_lrs: false,
        ..StampPolicy::DEFAULT
    };
    const SMALL: LiteConfig = LiteConfig {
        stamp_policy: UNSTAMPED,
        ..LiteConfig::ESP32_LORA_TRANSPORT_SMALL
    };
    const MICRO: LiteConfig = LiteConfig {
        stamp_policy: UNSTAMPED,
        ..LiteConfig::ESP32_LORA_TRANSPORT_MICRO
    };

    // Protocol-level tests inspect queue output independently of a host's seven-target
    // retained adapter. Interface IDs in these cases cover the full u8 transport domain.
    trait TestQueueDrain {
        fn take_queued(&mut self) -> Option<OutboundFrame>;
    }
    impl<
        const P: usize,
        const H: usize,
        const A: usize,
        const R: usize,
        const L: usize,
        const T: usize,
        const O: usize,
        const K: usize,
        const S: usize,
        const PQ: usize,
        const PC: usize,
    > TestQueueDrain for LiteNode<P, H, A, R, L, T, O, K, S, Endpoint, PQ, PC>
    {
        fn take_queued(&mut self) -> Option<OutboundFrame> {
            self.expire_outbound(self.clock_ms);
            self.outbound.pop().map(|queued| queued.frame)
        }
    }

    #[test]
    fn recursive_capacity_and_identity_exhaustion_refuse_before_fanout() {
        let mut n = node();
        for index in 0..32u8 {
            let request = path_request([index; 16], [index; 16]);
            assert_eq!(
                n.ingest(
                    request.as_slice(),
                    RxMeta::new(IFACE),
                    1000 + u64::from(index)
                )
                .unwrap(),
                IngestAction::ForwardedPathRequest
            );
            assert!(n.take_queued().is_some());
            while n.take_queued().is_some() {}
        }
        let refused = path_request([99; 16], [99; 16]);
        assert_eq!(
            n.ingest(refused.as_slice(), RxMeta::new(IFACE), 1100)
                .unwrap(),
            IngestAction::Dropped
        );
        assert!(n.take_queued().is_none());
        assert!(n.stats.dropped > 0);
        n.discoveries.last_identity = u64::MAX;
        let exhausted = path_request([100; 16], [100; 16]);
        assert_eq!(
            n.ingest(exhausted.as_slice(), RxMeta::new(IFACE), 17000)
                .unwrap(),
            IngestAction::Dropped
        );
        assert!(n.take_queued().is_none());
        assert_eq!(n.discoveries.last_identity, u64::MAX);
        assert!(n.discoveries.entries.iter().all(|row| row.identity == 0));
    }

    #[test]
    fn recursive_micro_budget_capacity_and_disabled_retirement() {
        let mut n = MicroNode::new(MICRO, TRANSPORT_ID).unwrap();
        assert!(core::mem::size_of_val(&n) <= 33 * 1024);
        for index in 0..4u8 {
            let request = path_request([index; 16], [index; 16]);
            assert_eq!(
                n.ingest(request.as_slice(), RxMeta::new(IFACE), 1000)
                    .unwrap(),
                IngestAction::ForwardedPathRequest
            );
            assert!(n.take_queued().is_some());
        }
        let request = path_request([99; 16], [99; 16]);
        assert_eq!(
            n.ingest(request.as_slice(), RxMeta::new(IFACE), 1001)
                .unwrap(),
            IngestAction::Dropped
        );
        assert!(n.take_queued().is_none());
        n.config.transport_enabled = false;
        n.tick(1002);
        assert!(
            n.discoveries
                .entries
                .iter()
                .all(|entry| entry.identity == 0)
        );
        n.config.transport_enabled = true;
        let request = path_request([100; 16], [100; 16]);
        assert_eq!(
            n.ingest(request.as_slice(), RxMeta::new(IFACE), 1003)
                .unwrap(),
            IngestAction::ForwardedPathRequest
        );
        assert_eq!(n.discoveries.last_identity, 5);
    }

    const TRANSPORT_ID: [u8; 16] = [0x42; 16];
    const IFACE: InterfaceId = 1;

    struct SignedAnnounce {
        destination_hash: [u8; 16],
        raw: PacketBuffer,
        signing_seed: [u8; 32],
    }

    fn signed_announce(seed: [u8; 32], app_name: &str, app_data: &[u8]) -> SignedAnnounce {
        signed_announce_rh(seed, app_name, app_data, [0xBC; 10])
    }

    // `random_hash[5..10]` (big-endian) is the announce emission timebase used by the freshness
    // gate; vary it to craft fresher / replayed announces for the same destination.
    fn signed_announce_rh(
        seed: [u8; 32],
        app_name: &str,
        app_data: &[u8],
        random_hash: [u8; 10],
    ) -> SignedAnnounce {
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying = signing_key.verifying_key();

        let mut public_key = [0u8; 64];
        public_key[..32].copy_from_slice(&[0xA7; 32]);
        public_key[32..].copy_from_slice(verifying.as_bytes());

        let identity_hash = identity_hash(&public_key);
        let name_hash = name_hash(app_name);
        let destination_hash = destination_hash_from_parts(&name_hash, Some(&identity_hash));

        let mut signed = Vec::new();
        signed.extend_from_slice(&destination_hash);
        signed.extend_from_slice(&public_key);
        signed.extend_from_slice(&name_hash);
        signed.extend_from_slice(&random_hash);
        signed.extend_from_slice(app_data);
        let signature = signing_key.sign(&signed).to_bytes();

        let mut payload = Vec::new();
        payload.extend_from_slice(&public_key);
        payload.extend_from_slice(&name_hash);
        payload.extend_from_slice(&random_hash);
        payload.extend_from_slice(&signature);
        payload.extend_from_slice(app_data);

        let header = PacketHeader {
            flags: PacketFlags {
                header_type: HeaderType::Header1,
                context_flag: false,
                transport_type: TransportType::Broadcast,
                destination_type: DestinationType::Single,
                packet_type: PacketType::Announce,
            },
            hops: 0,
            transport_id: None,
            destination_hash,
            context: PacketContext::None,
        };
        SignedAnnounce {
            destination_hash,
            raw: build_packet(header, &payload).unwrap(),
            signing_seed: seed,
        }
    }

    fn path_request(destination_hash: [u8; 16], tag: [u8; 16]) -> PacketBuffer {
        let mut payload = Vec::new();
        payload.extend_from_slice(&destination_hash);
        payload.extend_from_slice(&tag);
        let header = PacketHeader {
            flags: PacketFlags {
                header_type: HeaderType::Header1,
                context_flag: false,
                transport_type: TransportType::Broadcast,
                destination_type: DestinationType::Plain,
                packet_type: PacketType::Data,
            },
            hops: 0,
            transport_id: None,
            destination_hash: path_request_destination(),
            context: PacketContext::None,
        };
        build_packet(header, &payload).unwrap()
    }

    #[test]
    fn endpoint_request_path_builds_wire_packet_and_enqueues() {
        let mut node = SmallNode::new(SMALL, TRANSPORT_ID).unwrap();
        let dest = [0x11u8; 16];
        let tag = [0x22u8; 16];
        node.request_path(&dest, &tag, IFACE, 1000).unwrap();

        let frame = node.take_queued().expect("path request queued");
        assert_eq!(frame.reason, OutboundReason::PathRequest);
        assert_eq!(frame.interface_id, IFACE);
        let view = PacketView::parse(frame.packet.as_slice()).unwrap();
        assert_eq!(view.header.flags.packet_type, PacketType::Data);
        assert_eq!(view.header.flags.destination_type, DestinationType::Plain);
        assert_eq!(view.header.flags.header_type, HeaderType::Header1);
        assert_eq!(view.header.destination_hash, path_request_destination());
        // payload = dest(16) || transport_id(16, transport_enabled) || tag(16)
        assert_eq!(&view.payload[..16], &dest);
        assert_eq!(&view.payload[16..32], &TRANSPORT_ID);
        assert_eq!(&view.payload[32..48], &tag);
    }

    #[test]
    fn relay_accepts_announce_with_large_app_data() {
        // app_data above the OLD relay caps (128 SMALL / 256) but within the single-packet wire
        // max — must be learned, not black-holed by the relay.
        let mut node = SmallNode::new(SMALL, TRANSPORT_ID).unwrap();
        let app_data = [0x5au8; 300];
        let ann = signed_announce([0x9u8; 32], "lxmf.delivery", &app_data);
        let action = node
            .ingest(ann.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        assert!(matches!(
            action,
            IngestAction::ScheduledAnnounce | IngestAction::LearnedAnnounce
        ));
        assert!(node.has_path(&ann.destination_hash, 1000));
    }

    #[test]
    fn header1_announce_without_room_for_a_transport_id_is_a_protocol_violation() {
        let mut node = SmallNode::new(SMALL, TRANSPORT_ID).unwrap();
        let fits = signed_announce([0xA1u8; 32], "lxmf.delivery", &[0x5au8; 317]);
        assert_eq!(fits.raw.len(), crate::constants::MTU - 16);
        assert_eq!(
            node.ingest(fits.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::ScheduledAnnounce
        );
        let over = signed_announce([0xA2u8; 32], "lxmf.delivery", &[0x5au8; 318]);
        assert_eq!(
            node.ingest(over.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::Dropped
        );
        assert!(!node.has_path(&over.destination_hash, 1000));
        assert_eq!(node.stats().protocol_violations, 1);
    }

    #[test]
    fn raw_hops_at_or_above_pathfinder_m_drop_for_every_packet_type() {
        // Python 1.3.8 Packet.py / trusted actor/inbound.rs: parse-reject raw hops >=
        // PATHFINDER_M for ALL packet types, before dedup — a second copy is still Dropped
        // (never Duplicate), proving the packet never reached the hashlist.
        let mut node = SmallNode::new(SMALL, TRANSPORT_ID).unwrap();
        let ann = signed_announce([0x77u8; 32], "lxmf.delivery", b"");
        let mut packets = [
            ann.raw,
            link_request([0x31u8; 16], 0),
            link_packet([0x32u8; 16], 0, PacketContext::None),
            link_proof([0x33u8; 16], 0, PacketContext::None),
            path_request([0x34u8; 16], [0x35u8; 16]),
        ];
        for pkt in packets.iter_mut() {
            pkt.as_mut_slice()[1] = PATHFINDER_M; // raw hops byte
            for _ in 0..2 {
                let action = node
                    .ingest(pkt.as_slice(), RxMeta::new(IFACE), 1000)
                    .unwrap();
                assert_eq!(action, IngestAction::Dropped);
            }
        }
        assert!(!node.has_path(&ann.destination_hash, 1000));
        // Announce boundary (S138-F01 tightened form, trusted parity): raw PATHFINDER_M - 1
        // post-increments to M and is dropped; raw M - 2 is the last accepted announce.
        let mut at_m_minus_1 = ann.raw;
        at_m_minus_1.as_mut_slice()[1] = PATHFINDER_M - 1;
        let action = node
            .ingest(at_m_minus_1.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        assert_eq!(action, IngestAction::Dropped);
        let mut ok = ann.raw;
        ok.as_mut_slice()[1] = PATHFINDER_M - 2;
        let action = node
            .ingest(ok.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        assert!(matches!(
            action,
            IngestAction::LearnedAnnounce | IngestAction::ScheduledAnnounce
        ));
        // Non-announce DATA still reaches the ordinary hashlist at raw M-1.
        // Rejected Link requests deliberately do not consume duplicate state.
        let mut data = h2_data([0x36; 16], b"boundary");
        data.as_mut_slice()[1] = PATHFINDER_M - 1;
        assert_ne!(
            node.ingest(data.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::Duplicate
        );
        assert_eq!(
            node.ingest(data.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::Duplicate
        );
    }

    #[test]
    fn own_destination_path_request_is_dropped_for_host_answer_not_forwarded() {
        // Trusted outbound.rs / Python Transport.py: a path request for our OWN
        // destination is never forwarded, even as a transport node — Dropped is the
        // signal the FFI turns into the host re-announce.
        let mut node = SmallNode::new(SMALL, TRANSPORT_ID).unwrap();
        assert!(node.config.transport_enabled);
        let own = [0x51u8; 16];
        assert!(node.register_own_destination(own));
        let req = path_request(own, [0x66u8; 16]);
        let action = node
            .ingest(req.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        assert_eq!(action, IngestAction::Dropped);
        node.tick(5000);
        assert!(
            node.take_queued().is_none(),
            "no spurious self path-request forward"
        );
    }

    #[test]
    fn clear_own_destinations_resets_registration() {
        let mut node = SmallNode::new(SMALL, TRANSPORT_ID).unwrap();
        let a = [0x71u8; 16];
        assert!(node.register_own_destination(a));
        assert!(node.is_own_destination(&a));
        node.clear_own_destinations();
        assert!(!node.is_own_destination(&a));
        let b = [0x72u8; 16];
        assert!(node.register_own_destination(b));
        assert!(node.is_own_destination(&b) && !node.is_own_destination(&a));
    }

    #[test]
    fn own_destination_announce_echo_is_validated_but_never_routed() {
        let mut node = SmallNode::new(SMALL, TRANSPORT_ID).unwrap();
        let ann = signed_announce([0x21u8; 32], "lxmf.delivery", b"self");
        assert!(node.register_own_destination(ann.destination_hash));
        let mut forged = ann.raw;
        let last = forged.len() - 1;
        forged.as_mut_slice()[last] ^= 0x01;
        forged.as_mut_slice()[1] = 1;
        assert!(matches!(
            node.ingest(forged.as_slice(), RxMeta::new(IFACE), 1000),
            Err(TransportError::Announce(_))
        ));
        assert_eq!(node.stats().validation_failures, 1);
        // A valid echo is remembered but learns no path and schedules no rebroadcast.
        let mut echoed = ann.raw;
        echoed.as_mut_slice()[1] = 1;
        let action = node
            .ingest(echoed.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        assert_eq!(action, IngestAction::Dropped);
        assert!(!node.has_path(&ann.destination_hash, 1000));
        assert!(
            node.known_destination_recall(&ann.destination_hash)
                .is_some()
        );
        node.tick(5000);
        assert!(node.take_queued().is_none());
        // Other destinations still learn normally.
        let other = signed_announce([0x22u8; 32], "lxmf.delivery", b"peer");
        let action = node
            .ingest(other.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        assert!(matches!(
            action,
            IngestAction::LearnedAnnounce | IngestAction::ScheduledAnnounce
        ));
        // Registration is idempotent and bounded to ENDPOINT_LOCAL_SLOTS slots.
        assert!(node.register_own_destination(ann.destination_hash));
        for i in 0..(ENDPOINT_LOCAL_SLOTS - 1) {
            assert!(node.register_own_destination([i as u8; 16]));
        }
        assert!(!node.register_own_destination([0x99u8; 16]));
    }

    fn retyped(packet: PacketBuffer, destination_type: DestinationType, hops: u8) -> PacketBuffer {
        let mut raw = packet;
        raw.as_mut_slice()[0] =
            (packet.as_slice()[0] & !(0b11 << 2)) | ((destination_type as u8) << 2);
        raw.as_mut_slice()[1] = hops;
        raw
    }

    #[test]
    fn plain_and_group_packets_travel_one_wire_hop() {
        // RNS 1.5.5 packet_filter (Transport.py), on wire hops as trusted inbound.rs.
        for destination_type in [DestinationType::Plain, DestinationType::Group] {
            let mut node = node();
            let one = retyped(path_request([0x11; 16], [0x22; 16]), destination_type, 1);
            for expected in [IngestAction::ForwardedPathRequest, IngestAction::Duplicate] {
                assert_eq!(
                    node.ingest(one.as_slice(), RxMeta::new(IFACE), 1000)
                        .unwrap(),
                    expected,
                    "{destination_type:?}"
                );
            }

            let request = path_request([0x33; 16], [0x44; 16]);
            let two = retyped(request, destination_type, 2);
            assert_eq!(
                node.ingest(two.as_slice(), RxMeta::new(IFACE), 1000)
                    .unwrap(),
                IngestAction::Dropped,
                "{destination_type:?}"
            );
            let direct = retyped(request, destination_type, 0);
            assert_eq!(
                node.ingest(direct.as_slice(), RxMeta::new(IFACE), 1000)
                    .unwrap(),
                IngestAction::ForwardedPathRequest,
                "{destination_type:?}: the dropped copy reserved no hash"
            );
        }
    }

    #[test]
    fn repeating_contexts_bypass_the_plain_hop_rule() {
        // Python admits these contexts before the PLAIN rule (Transport.py).
        for (index, context) in [
            PacketContext::Keepalive,
            PacketContext::Resource,
            PacketContext::ResourceReq,
            PacketContext::ResourcePrf,
            PacketContext::CacheRequest,
            PacketContext::Channel,
        ]
        .into_iter()
        .enumerate()
        {
            let mut node = node();
            let mut request = retyped(
                path_request([index as u8; 16], [0x55; 16]),
                DestinationType::Plain,
                3,
            );
            request.as_mut_slice()[crate::constants::HEADER_MINSIZE - 1] = context.to_byte();
            assert_eq!(
                node.ingest(request.as_slice(), RxMeta::new(IFACE), 1000)
                    .unwrap(),
                IngestAction::ForwardedPathRequest,
                "{context:?}"
            );
        }
    }

    fn h2_data(destination_hash: [u8; 16], payload: &[u8]) -> PacketBuffer {
        let header = PacketHeader {
            flags: PacketFlags {
                header_type: HeaderType::Header2,
                context_flag: false,
                transport_type: TransportType::Transport,
                destination_type: DestinationType::Single,
                packet_type: PacketType::Data,
            },
            hops: 0,
            transport_id: Some(TRANSPORT_ID),
            destination_hash,
            context: PacketContext::None,
        };
        build_packet(header, payload).unwrap()
    }

    fn link_request(destination_hash: [u8; 16], hops: u8) -> PacketBuffer {
        let header = PacketHeader {
            flags: PacketFlags {
                header_type: HeaderType::Header2,
                context_flag: false,
                transport_type: TransportType::Transport,
                destination_type: DestinationType::Single,
                packet_type: PacketType::LinkRequest,
            },
            hops,
            transport_id: Some(TRANSPORT_ID),
            destination_hash,
            context: PacketContext::None,
        };
        build_packet(header, &[0xA5; 64]).unwrap()
    }

    fn link_packet(link_id: [u8; 16], hops: u8, context: PacketContext) -> PacketBuffer {
        let header = PacketHeader {
            flags: PacketFlags {
                header_type: HeaderType::Header1,
                context_flag: false,
                transport_type: TransportType::Broadcast,
                destination_type: DestinationType::Link,
                packet_type: PacketType::Data,
            },
            hops,
            transport_id: None,
            destination_hash: link_id,
            context,
        };
        build_packet(header, b"link payload").unwrap()
    }

    fn link_proof(link_id: [u8; 16], hops: u8, context: PacketContext) -> PacketBuffer {
        let header = PacketHeader {
            flags: PacketFlags {
                header_type: HeaderType::Header1,
                context_flag: false,
                transport_type: TransportType::Broadcast,
                destination_type: DestinationType::Link,
                packet_type: PacketType::Proof,
            },
            hops,
            transport_id: None,
            destination_hash: link_id,
            context,
        };
        build_packet(header, &[0x7A; 64]).unwrap()
    }

    fn lrproof(link_id: [u8; 16], hops: u8, signing_seed: [u8; 32]) -> PacketBuffer {
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let identity_ed25519 = signing_key.verifying_key();
        let responder_x25519 = [0xD1; 32];
        let signalling = [0x20, 0x01, 0xF4];

        let mut signed = Vec::new();
        signed.extend_from_slice(&link_id);
        signed.extend_from_slice(&responder_x25519);
        signed.extend_from_slice(identity_ed25519.as_bytes());
        signed.extend_from_slice(&signalling);
        let signature = signing_key.sign(&signed).to_bytes();

        let mut payload = Vec::new();
        payload.extend_from_slice(&signature);
        payload.extend_from_slice(&responder_x25519);
        payload.extend_from_slice(&signalling);

        let header = PacketHeader {
            flags: PacketFlags {
                header_type: HeaderType::Header1,
                context_flag: false,
                transport_type: TransportType::Broadcast,
                destination_type: DestinationType::Link,
                packet_type: PacketType::Proof,
            },
            hops,
            transport_id: None,
            destination_hash: link_id,
            context: PacketContext::Lrproof,
        };
        build_packet(header, &payload).unwrap()
    }

    fn proof(proof_hash: [u8; 16]) -> PacketBuffer {
        let header = PacketHeader {
            flags: PacketFlags {
                header_type: HeaderType::Header1,
                context_flag: false,
                transport_type: TransportType::Broadcast,
                destination_type: DestinationType::Single,
                packet_type: PacketType::Proof,
            },
            hops: 0,
            transport_id: None,
            destination_hash: proof_hash,
            context: PacketContext::None,
        };
        build_packet(header, &[0x99; 64]).unwrap()
    }

    fn node() -> SmallNode {
        SmallNode::new(SMALL, TRANSPORT_ID).unwrap()
    }

    #[test]
    fn overheard_next_hop_does_not_consume_routed_packet_hash() {
        let announce = signed_announce([0x71; 32], "lxmf.delivery", b"receiver");
        for packet in [
            h2_data(announce.destination_hash, b"hidden receiver"),
            link_request(announce.destination_hash, 0),
        ] {
            let mut node = node();
            node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1_000)
                .unwrap();
            let view = PacketView::parse(packet.as_slice()).unwrap();
            let overheard = build_packet(
                PacketHeader {
                    transport_id: Some([0x99; 16]),
                    ..view.header
                },
                view.payload,
            )
            .unwrap();
            let hash = packet_hash(packet.as_slice(), HeaderType::Header2);
            assert_eq!(hash, packet_hash(overheard.as_slice(), HeaderType::Header2));

            assert_eq!(
                node.ingest(overheard.as_slice(), RxMeta::new(IFACE), 1_100)
                    .unwrap(),
                IngestAction::Dropped
            );
            assert!(node.take_queued().is_none());
            assert_eq!(
                node.ingest(packet.as_slice(), RxMeta::new(IFACE), 1_200)
                    .unwrap(),
                IngestAction::ForwardedTransport,
                "overhearing another next hop must not suppress our routed copy"
            );
            let forwarded = node.take_queued().unwrap();
            let view = PacketView::parse(forwarded.packet.as_slice()).unwrap();
            assert_eq!(view.header.flags.header_type, HeaderType::Header1);
            assert_eq!(view.header.transport_id, None);
            assert_eq!(view.header.hops, 1);
            assert_eq!(
                hash,
                packet_hash(forwarded.packet.as_slice(), HeaderType::Header1)
            );
            assert_eq!(node.stats().duplicates, 0);
        }
    }

    #[test]
    fn next_hop_admission_precedes_known_link_and_repeat_context_exceptions() {
        let announce = signed_announce([0x72; 32], "lxmf.delivery", b"receiver");
        for context in [
            PacketContext::None,
            PacketContext::Channel,
            PacketContext::Keepalive,
        ] {
            let mut node = node();
            node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1_000)
                .unwrap();
            let request = link_request(announce.destination_hash, 0);
            let link_id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
            assert_eq!(
                node.ingest(request.as_slice(), RxMeta::new(IFACE), 1_100)
                    .unwrap(),
                IngestAction::ForwardedTransport
            );
            node.take_queued().unwrap();
            let packet = link_packet(link_id, 0, context);
            let view = PacketView::parse(packet.as_slice()).unwrap();
            let overheard = build_packet(
                PacketHeader {
                    flags: PacketFlags {
                        header_type: HeaderType::Header2,
                        transport_type: TransportType::Transport,
                        ..view.header.flags
                    },
                    transport_id: Some([0x99; 16]),
                    ..view.header
                },
                view.payload,
            )
            .unwrap();
            assert_eq!(
                node.ingest(overheard.as_slice(), RxMeta::new(IFACE), 1_200)
                    .unwrap(),
                IngestAction::Dropped,
                "known links and repeat contexts do not bypass next-hop ownership"
            );
            assert!(node.take_queued().is_none());
            assert_eq!(
                node.ingest(packet.as_slice(), RxMeta::new(IFACE), 1_300)
                    .unwrap(),
                IngestAction::ForwardedTransport
            );
            assert!(node.take_queued().is_some());
        }
    }

    #[test]
    fn overheard_next_hop_proof_preserves_reverse_route() {
        let announce = signed_announce([0x73; 32], "lxmf.delivery", b"receiver");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1_000)
            .unwrap();
        let data = h2_data(announce.destination_hash, b"proof next hop");
        node.ingest(data.as_slice(), RxMeta::new(IFACE), 1_100)
            .unwrap();
        node.take_queued().unwrap();
        let packet = proof(truncated_packet_hash(data.as_slice(), HeaderType::Header2));
        let view = PacketView::parse(packet.as_slice()).unwrap();
        let overheard = build_packet(
            PacketHeader {
                flags: PacketFlags {
                    header_type: HeaderType::Header2,
                    transport_type: TransportType::Transport,
                    ..view.header.flags
                },
                transport_id: Some([0x99; 16]),
                ..view.header
            },
            view.payload,
        )
        .unwrap();
        assert_eq!(
            node.ingest(overheard.as_slice(), RxMeta::new(IFACE), 1_200)
                .unwrap(),
            IngestAction::Dropped
        );
        assert!(node.take_queued().is_none());
        assert_eq!(
            node.ingest(packet.as_slice(), RxMeta::new(IFACE), 1_300)
                .unwrap(),
            IngestAction::ForwardedProof
        );
        assert_eq!(
            node.take_queued().unwrap().reason,
            OutboundReason::ProofReturn
        );
    }

    #[test]
    fn endpoint_link_defers_hash_until_its_owner_accepts() {
        let id = [0x78; 16];
        let packet = link_packet(id, 0, PacketContext::None);
        let mut n = node();
        for iface in [1, 2, 2] {
            assert_eq!(
                n.ingest_with_local_link(packet.as_slice(), RxMeta::new(iface), 1000, Some(&id))
                    .unwrap(),
                IngestAction::Dropped // no relay route; endpoint owns local admission
            );
        }
        // Ending endpoint ownership immediately restores ordinary dedup policy.
        assert_eq!(
            n.ingest(packet.as_slice(), RxMeta::new(2), 1000).unwrap(),
            IngestAction::Dropped
        );
        assert_eq!(
            n.ingest(packet.as_slice(), RxMeta::new(2), 1000).unwrap(),
            IngestAction::Duplicate
        );
    }

    #[test]
    fn endpoint_link_hint_cannot_exempt_another_destination_or_kind() {
        let id = [0x79; 16];
        for flags in [0x00, 0x04, 0x08, 0x0c] {
            let mut packet = link_packet(id, 0, PacketContext::None);
            packet.as_mut_slice()[0] = flags;
            let mut n = node();
            let other = [0x80; 16];
            let registered = if flags == 0x0c { &other } else { &id };
            for expected in [IngestAction::Dropped, IngestAction::Duplicate] {
                assert_eq!(
                    n.ingest_with_local_link(
                        packet.as_slice(),
                        RxMeta::new(IFACE),
                        1000,
                        Some(registered)
                    )
                    .unwrap(),
                    expected
                );
            }
        }
        let mut packet = link_packet(id, PATHFINDER_M, PacketContext::None);
        let mut n = node();
        for _ in 0..2 {
            assert_eq!(
                n.ingest_with_local_link(packet.as_slice(), RxMeta::new(IFACE), 1000, Some(&id))
                    .unwrap(),
                IngestAction::Dropped
            );
        }
        packet.as_mut_slice()[1] = 0;
        // Rejected raw hops never poison an otherwise admissible ordinary frame.
        assert_eq!(
            n.ingest(packet.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::Dropped
        );
    }

    fn ifac_config() -> (LiteConfig, [u8; 64]) {
        let key = [0x73; 64];
        let mut config = SMALL;
        config.ifac = Some(IfacConfig { key, size: 8 });
        (config, key)
    }

    #[test]
    fn ifac_config_drops_clear_packets_before_routing() {
        let announce = signed_announce([0x31; 32], "lxmf.delivery", b"node");
        let (config, _) = ifac_config();
        let mut node = SmallNode::new(config, TRANSPORT_ID).unwrap();

        assert_eq!(
            node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::Dropped
        );
        assert_eq!(node.stats().validation_failures, 1);
        assert!(!node.has_path(&announce.destination_hash, 1000));
    }

    #[test]
    fn endpoint_link_hint_preserves_ifac_validation() {
        let id = [0x81; 16];
        let packet = link_packet(id, 0, PacketContext::None);
        let (config, key) = ifac_config();
        let mut n = SmallNode::new(config, TRANSPORT_ID).unwrap();
        let mut wrapped = PacketBuffer::new();
        ifac_sign_into(packet.as_slice(), &key, 8, &mut wrapped).unwrap();
        assert_eq!(
            n.ingest_with_local_link(packet.as_slice(), RxMeta::new(IFACE), 1000, Some(&id))
                .unwrap(),
            IngestAction::Dropped
        );
        assert_eq!(n.stats().validation_failures, 1);
        for iface in [1, 2] {
            assert_eq!(
                n.ingest_with_local_link(wrapped.as_slice(), RxMeta::new(iface), 1000, Some(&id))
                    .unwrap(),
                IngestAction::Dropped
            );
            assert_eq!(n.stats().validation_failures, 1);
        }
        wrapped.as_mut_slice()[3] ^= 1;
        assert_eq!(
            n.ingest_with_local_link(wrapped.as_slice(), RxMeta::new(IFACE), 1000, Some(&id))
                .unwrap(),
            IngestAction::Dropped
        );
        assert_eq!(n.stats().validation_failures, 2);
    }

    #[test]
    fn ifac_config_accepts_wrapped_packets_and_wraps_egress() {
        let announce = signed_announce([0x32; 32], "lxmf.delivery", b"node");
        let (config, key) = ifac_config();
        let mut node = SmallNode::new(config, TRANSPORT_ID).unwrap();

        let mut wrapped_announce = PacketBuffer::new();
        ifac_sign_into(announce.raw.as_slice(), &key, 8, &mut wrapped_announce).unwrap();
        assert_eq!(
            node.ingest(wrapped_announce.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::ScheduledAnnounce
        );
        assert!(node.has_path(&announce.destination_hash, 1000));

        node.tick(3000);
        let out = node.take_queued().unwrap();
        assert!(has_ifac_flag(out.packet.as_slice()));

        let mut plain = PacketBuffer::new();
        ifac_verify_into(out.packet.as_slice(), &key, 8, &mut plain).unwrap();
        let view = PacketView::parse(plain.as_slice()).unwrap();
        assert_eq!(view.header.flags.header_type, HeaderType::Header2);
        assert_eq!(view.header.transport_id, Some(TRANSPORT_ID));
        assert_eq!(view.header.flags.packet_type, PacketType::Announce);
    }

    #[test]
    fn clear_node_drops_ifac_flagged_packets_before_parse() {
        let announce = signed_announce([0x33; 32], "lxmf.delivery", b"node");
        let key = [0x73; 64];
        let mut wrapped = PacketBuffer::new();
        ifac_sign_into(announce.raw.as_slice(), &key, 8, &mut wrapped).unwrap();

        let mut node = node();
        assert_eq!(
            node.ingest(wrapped.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::Dropped
        );
        assert_eq!(node.stats().validation_failures, 1);
        assert_eq!(node.stats().accepted, 0);
    }

    #[test]
    fn signed_announce_learns_path_and_rebroadcasts_header2() {
        let announce = signed_announce([0x11; 32], "lxmf.delivery", b"node");
        let mut node = node();

        let action = node
            .ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        assert_eq!(action, IngestAction::ScheduledAnnounce);
        assert!(node.has_path(&announce.destination_hash, 1000));

        node.tick(3000);
        let out = node.take_queued().unwrap();
        assert_eq!(out.reason, OutboundReason::AnnounceRebroadcast);

        let view = PacketView::parse(out.packet.as_slice()).unwrap();
        assert_eq!(view.header.flags.header_type, HeaderType::Header2);
        assert_eq!(view.header.transport_id, Some(TRANSPORT_ID));
        assert_eq!(view.header.flags.packet_type, PacketType::Announce);
        assert_eq!(view.header.hops, 1);
    }

    // A neighbouring relay's actual rebroadcast of `raw`: Header2, its transport ID, hops + 1.
    fn relay_copy(raw: &[u8], relay: [u8; 16], now_ms: u64) -> WireBuffer {
        let mut relay_node = SmallNode::new(SMALL, relay).unwrap();
        assert_eq!(
            relay_node.ingest(raw, RxMeta::new(IFACE), now_ms).unwrap(),
            IngestAction::ScheduledAnnounce
        );
        relay_node.tick(now_ms + 500);
        relay_node.take_queued().expect("relay rebroadcast").packet
    }

    #[test]
    fn announce_rebroadcast_retries_once_after_pathfinder_g() {
        let announce = signed_announce([0x13; 32], "lxmf.delivery", b"retry");
        let mut node = node();
        assert_eq!(
            node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::ScheduledAnnounce
        );

        node.tick(1500);
        let first = node.take_queued().expect("first rebroadcast");
        assert_eq!(first.reason, OutboundReason::AnnounceRebroadcast);

        node.tick(6499);
        assert!(node.take_queued().is_none(), "the retry waits PATHFINDER_G");
        node.tick(7000);
        let retry = node.take_queued().expect("one retry");
        assert_eq!(retry.reason, OutboundReason::AnnounceRebroadcast);
        assert_eq!(retry.packet, first.packet);

        node.tick(60_000);
        assert!(
            node.take_queued().is_none(),
            "PATHFINDER_R allows one retry"
        );
        assert_eq!(node.announce_schedule.entries.iter().flatten().count(), 0);
    }

    #[test]
    fn local_rebroadcasts_cancel_the_pending_retry() {
        let announce = signed_announce([0x14; 32], "lxmf.delivery", b"local");
        let neighbour = relay_copy(announce.raw.as_slice(), [0x43; 16], 1000);
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();

        // Transport.py: a copy heard before our first send counts but
        // cannot complete the entry.
        assert_eq!(
            node.ingest(neighbour.as_slice(), RxMeta::new(IFACE), 1100)
                .unwrap(),
            IngestAction::AnnounceIgnored
        );
        assert_eq!(
            node.announce_schedule
                .get_mut(&announce.destination_hash)
                .map(|entry| entry.local_rebroadcasts),
            Some(1)
        );
        node.tick(1500);
        assert!(node.take_queued().is_some());

        node.ingest(neighbour.as_slice(), RxMeta::new(IFACE), 2000)
            .unwrap();
        node.tick(10_000);
        assert!(
            node.take_queued().is_none(),
            "LOCAL_REBROADCASTS_MAX copies cancel the retry"
        );
    }

    #[test]
    fn passed_on_rebroadcast_cancels_the_pending_retry() {
        let announce = signed_announce([0x15; 32], "lxmf.delivery", b"passed");
        let first_hop = relay_copy(announce.raw.as_slice(), [0x43; 16], 1000);
        let second_hop = relay_copy(first_hop.as_slice(), [0x44; 16], 1000);
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        node.tick(1500);
        assert!(node.take_queued().is_some());

        assert_eq!(
            node.ingest(second_hop.as_slice(), RxMeta::new(IFACE), 2000)
                .unwrap(),
            IngestAction::AnnounceIgnored
        );
        node.tick(10_000);
        assert!(
            node.take_queued().is_none(),
            "a hops+1 copy before the retry means it was passed on"
        );
    }

    #[test]
    fn rebroadcast_jitter_differs_between_relays() {
        let announce = signed_announce([0x17; 32], "lxmf.delivery", b"jitter");
        let due = |relay: [u8; 16]| {
            let mut n = SmallNode::new(SMALL, relay).unwrap();
            n.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap();
            n.announce_schedule
                .entries
                .iter()
                .flatten()
                .next()
                .unwrap()
                .due_ms
        };
        assert_ne!(due([0x42; 16]), due([0x43; 16]));
    }

    #[test]
    fn duplicate_single_announce_is_not_dropped_but_does_not_amplify() {
        // Upstream lets a duplicate SINGLE announce bypass the packet-hash dedup (Transport.py:
        // 1362-1369) so it reaches path processing; the emission-timebase gate then refuses to
        // replace/rebroadcast an exact duplicate, so it cannot amplify.
        let announce = signed_announce([0x12; 32], "lxmf.delivery", b"node");
        let mut node = node();

        assert_eq!(
            node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::ScheduledAnnounce
        );
        // Byte-identical re-announce: NOT dropped as Duplicate (reaches handle_announce), but the
        // freshness gate refuses to replace/rebroadcast (same random_hash).
        let action = node
            .ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1100)
            .unwrap();
        assert_eq!(action, IngestAction::AnnounceIgnored);
        // The duplicate was not learned (the real non-amplification guard; schedule dedup alone
        // would mask a removed `if learned` gate).
        assert_eq!(node.stats().learned_announces, 1);

        // Exactly one rebroadcast was scheduled (the duplicate did not amplify).
        node.tick(3000);
        assert_eq!(
            node.take_queued().unwrap().reason,
            OutboundReason::AnnounceRebroadcast
        );
        assert!(node.take_queued().is_none());
    }

    #[test]
    fn freshness_rejected_announce_does_not_poison_path_response_cache() {
        // A replayed/older announce that the freshness gate rejects must NOT overwrite the
        // path-response cache (upstream caches only on should_add): the answered path response must
        // carry the fresh announce's data, not the rejected one's.
        let mut node = node();
        let rh = |marker: u8, emitted: u64| {
            let mut h = [marker; 10];
            h[5..10].copy_from_slice(&emitted.to_be_bytes()[3..8]);
            h
        };
        let fresh = signed_announce_rh([0x44; 32], "lxmf.delivery", b"fresh", rh(0x01, 100));
        node.ingest(fresh.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _ = node.take_queued();
        // Older-emitted re-announce for the same destination: rejected by the gate.
        let stale = signed_announce_rh([0x44; 32], "lxmf.delivery", b"stale", rh(0x02, 50));
        assert_eq!(
            node.ingest(stale.raw.as_slice(), RxMeta::new(IFACE), 1100)
                .unwrap(),
            IngestAction::AnnounceIgnored
        );

        // A path request must be answered from the FRESH cached announce, not the stale one.
        let req = path_request(fresh.destination_hash, [0x55; 16]);
        assert_eq!(
            node.ingest(req.as_slice(), RxMeta::new(9), 1200).unwrap(),
            IngestAction::AnsweredPathRequest
        );
        node.tick(1200 + PATH_REQUEST_GRACE_MS);
        let out = node.take_queued().unwrap();
        let view = PacketView::parse(out.packet.as_slice()).unwrap();
        let app_data = &view.payload[view.payload.len() - 5..];
        assert_eq!(app_data, b"fresh");
    }

    #[test]
    fn freshness_gate_rejects_replay_accepts_newer_emission() {
        // Emission-timebase anti-replay (upstream Transport.py): for equal-hop announces,
        // only an unseen, more-recently-emitted announce may replace the path.
        let mut node = node();
        let rh = |marker: u8, emitted: u64| {
            let mut h = [marker; 10];
            h[5..10].copy_from_slice(&emitted.to_be_bytes()[3..8]);
            h
        };
        let mk = |marker: u8, emitted: u64| {
            signed_announce_rh([0x12; 32], "lxmf.delivery", b"node", rh(marker, emitted))
        };

        // First announce (emission 10): learned + rebroadcast.
        let a = mk(0x01, 10);
        assert_eq!(
            node.ingest(a.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::ScheduledAnnounce
        );
        node.tick(3000);
        assert_eq!(
            node.take_queued().unwrap().reason,
            OutboundReason::AnnounceRebroadcast
        );

        // Replayed announce (older emission 5, equal hops, different blob): rejected, no rebroadcast.
        let replay = mk(0x02, 5);
        let action = node
            .ingest(replay.raw.as_slice(), RxMeta::new(IFACE), 1100)
            .unwrap();
        assert_eq!(action, IngestAction::AnnounceIgnored);
        node.tick(4000);
        assert!(node.take_queued().is_none());

        // Fresher announce (newer emission 20): accepted, replaces + rebroadcasts.
        let newer = mk(0x03, 20);
        assert_eq!(
            node.ingest(newer.raw.as_slice(), RxMeta::new(IFACE), 1200)
                .unwrap(),
            IngestAction::ScheduledAnnounce
        );
        node.tick(6000);
        assert_eq!(
            node.take_queued().unwrap().reason,
            OutboundReason::AnnounceRebroadcast
        );
    }

    #[test]
    fn queued_rebroadcast_coalesces_destination_to_freshest_announce() {
        // Trusted rsReticulum b4c0358 / Python Transport.py retain one queued
        // rebroadcast per destination and replace it only when the wire emission time advances.
        // Lite obtains the same invariant from the path freshness gate plus AnnounceSchedule's
        // destination-keyed replacement; lock the composition here rather than duplicating packet
        // parsing inside the bounded schedule table.
        let mut node = node();
        let rh = |marker: u8, emitted: u64| {
            let mut h = [marker; 10];
            h[5..10].copy_from_slice(&emitted.to_be_bytes()[3..8]);
            h
        };
        let mk = |marker: u8, emitted: u64, app_data: &'static [u8]| {
            signed_announce_rh([0x5A; 32], "lxmf.delivery", app_data, rh(marker, emitted))
        };

        let initial = mk(0x01, 20, b"initial");
        assert_eq!(
            node.ingest(initial.raw.as_slice(), RxMeta::new(IFACE), 1_000)
                .unwrap(),
            IngestAction::ScheduledAnnounce
        );

        let older = mk(0x02, 19, b"older");
        assert_eq!(
            node.ingest(older.raw.as_slice(), RxMeta::new(IFACE), 1_100)
                .unwrap(),
            IngestAction::AnnounceIgnored
        );

        let newer = mk(0x03, 21, b"newer");
        assert_eq!(
            node.ingest(newer.raw.as_slice(), RxMeta::new(IFACE), 1_200)
                .unwrap(),
            IngestAction::ScheduledAnnounce
        );
        assert_eq!(
            node.announce_schedule.entries.iter().flatten().count(),
            1,
            "same-destination re-announces must occupy one schedule slot"
        );

        node.tick(10_000);
        let queued = node.take_queued().expect("freshest announce rebroadcast");
        let view = PacketView::parse(queued.packet.as_slice()).unwrap();
        let announce =
            AnnounceView::parse(view.payload, view.header.flags.context_flag, 32).unwrap();
        assert_eq!(announce.signed_app_data, b"newer");
        assert!(
            node.take_queued().is_none(),
            "older copies must not remain queued"
        );
    }

    #[test]
    fn invalid_signed_announce_is_rejected_and_counted() {
        let mut announce = signed_announce([0x16; 32], "lxmf.delivery", b"node");
        let last = announce.raw.len() - 1;
        announce.raw.as_mut_slice()[last] ^= 0x01;

        let mut node = node();
        let result = node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000);
        assert!(matches!(
            result,
            Err(TransportError::Announce(AnnounceError::SignatureInvalid))
        ));
        assert_eq!(node.stats().validation_failures, 1);
        assert!(!node.has_path(&announce.destination_hash, 1000));
    }

    #[test]
    fn admission_drop_happens_before_announce_validation_and_learning() {
        let mut config = SMALL;
        config.announce_admission = crate::announce_admission::AnnounceAdmissionConfig {
            steady_per_sec: 1,
            grace_per_sec: 1,
            grace_secs: 60,
        };
        let mut node = SmallNode::new(config, TRANSPORT_ID).unwrap();

        let admitted = signed_announce([0x61; 32], "lxmf.delivery", b"first");
        assert_eq!(
            node.ingest(admitted.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::ScheduledAnnounce
        );

        let mut rejected = signed_announce([0x62; 32], "lxmf.delivery", b"second");
        let last = rejected.raw.len() - 1;
        rejected.raw.as_mut_slice()[last] ^= 0x01;
        assert_eq!(
            node.ingest(rejected.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::Dropped
        );
        assert_eq!(node.stats().announces_rate_dropped, 1);
        assert_eq!(node.stats().validation_failures, 0);
        assert!(!node.has_path(&rejected.destination_hash, 1000));
        assert_eq!(node.known_destination_count(), 1);
    }

    #[test]
    fn path_response_announce_is_exempt_from_admission_budget() {
        let mut config = SMALL;
        config.announce_admission = crate::announce_admission::AnnounceAdmissionConfig {
            steady_per_sec: 1,
            grace_per_sec: 1,
            grace_secs: 60,
        };
        let mut node = SmallNode::new(config, TRANSPORT_ID).unwrap();
        let first = signed_announce([0x63; 32], "lxmf.delivery", b"first");
        node.ingest(first.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();

        let mut response = signed_announce([0x64; 32], "lxmf.delivery", b"response");
        let header_len = PacketView::parse(response.raw.as_slice())
            .unwrap()
            .header
            .size();
        response.raw.as_mut_slice()[header_len - 1] = PacketContext::PathResponse.to_byte();
        assert_eq!(
            node.ingest(response.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::LearnedAnnounce
        );
        assert!(node.has_path(&response.destination_hash, 1000));
        assert_eq!(node.stats().announces_rate_dropped, 0);
    }

    #[test]
    fn accepted_delivery_announce_populates_known_destination_table() {
        let announce = signed_announce([0x65; 32], "lxmf.delivery", b"known");
        let view = PacketView::parse(announce.raw.as_slice()).unwrap();
        let parsed = AnnounceView::parse(view.payload, false, MAX_ANNOUNCE_APP_DATA).unwrap();
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        assert_eq!(node.known_destination_count(), 1);
        assert_eq!(
            node.known_destination_recall(&announce.destination_hash),
            Some(parsed.public_key)
        );
    }

    #[test]
    fn learned_path_expires_on_tick() {
        let announce = signed_announce([0x17; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        assert!(node.has_path(&announce.destination_hash, 1000));

        let expired_at = 1000 + (PATHFINDER_E_SECS as u64) * 1000 + 1;
        node.tick(expired_at);
        assert!(!node.has_path(&announce.destination_hash, expired_at));
    }

    #[test]
    fn learned_path_expiry_uses_receiving_interface_mode() {
        let roaming = signed_announce([0x71; 32], "lxmf.delivery", b"roaming");
        let full = signed_announce([0x72; 32], "lxmf.delivery", b"full");
        let mut node = node();
        node.ingest(
            roaming.raw.as_slice(),
            RxMeta::with_mode(IFACE, InterfaceMode::Roaming),
            1000,
        )
        .unwrap();
        node.ingest(
            full.raw.as_slice(),
            RxMeta::with_mode(IFACE + 1, InterfaceMode::Full),
            1000,
        )
        .unwrap();

        let after_roaming_expiry = 1000 + (ROAMING_PATH_TIME_SECS as u64) * 1000 + 1;
        node.tick(after_roaming_expiry);
        assert!(!node.has_path(&roaming.destination_hash, after_roaming_expiry));
        assert!(node.has_path(&full.destination_hash, after_roaming_expiry));
    }

    #[test]
    fn header1_link_request_is_not_forwarded() {
        // Upstream Transport.py / rns-transport actor/inbound.rs:912: a
        // broadcast (no transport_id) link request overheard from a direct
        // conversation must be ignored, not repeated on the channel.
        let announce = signed_announce([0x41; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        node.tick(3000);
        let _rebroadcast = node.take_queued();

        let header = PacketHeader {
            flags: PacketFlags {
                header_type: HeaderType::Header1,
                context_flag: false,
                transport_type: TransportType::Broadcast,
                destination_type: DestinationType::Single,
                packet_type: PacketType::LinkRequest,
            },
            hops: 0,
            transport_id: None,
            destination_hash: announce.destination_hash,
            context: PacketContext::None,
        };
        let request = build_packet(header, &[0xA5; 64]).unwrap();

        assert_eq!(
            node.ingest(request.as_slice(), RxMeta::new(9), 3100)
                .unwrap(),
            IngestAction::Dropped
        );
        assert!(node.take_queued().is_none());
    }

    fn announced_key(raw: &PacketBuffer) -> [u8; 64] {
        let start = crate::constants::HEADER_MINSIZE;
        raw.as_slice()[start..start + 64].try_into().unwrap()
    }

    #[test]
    fn a_replayed_announce_still_teaches_its_identity() {
        // Python remembers every validated announce before it decides the path (Transport.py,
        // Identity.py), as trusted inbound.rs does; the replay leaves the path alone.
        let announce = signed_announce([0x5D; 32], "lxmf.delivery", b"peer");
        let public_key = announced_key(&announce.raw);
        let mut node = node();
        assert!(matches!(
            node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::LearnedAnnounce | IngestAction::ScheduledAnnounce
        ));
        let path = *node.paths.get(&announce.destination_hash).unwrap();
        node.known_destinations = KnownDestinations::new();

        let mut replay = announce.raw;
        replay.as_mut_slice()[crate::constants::HEADER_MINSIZE - 1] =
            PacketContext::PathResponse.to_byte();
        assert_eq!(
            node.ingest(replay.as_slice(), RxMeta::new(IFACE), 2000)
                .unwrap(),
            IngestAction::AnnounceIgnored
        );
        assert_eq!(
            node.known_destination_recall(&announce.destination_hash),
            Some(public_key)
        );
        assert_eq!(
            node.paths.get(&announce.destination_hash),
            Some(&path),
            "a replay must not refresh the path"
        );
    }

    #[test]
    fn an_announce_at_the_hop_limit_teaches_its_identity_but_no_path() {
        let announce = signed_announce([0x5E; 32], "lxmf.delivery", b"far");
        let mut far = announce.raw;
        far.as_mut_slice()[1] = PATHFINDER_M - 1;
        let mut node = node();
        assert_eq!(
            node.ingest(far.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap(),
            IngestAction::Dropped
        );
        assert!(!node.has_path(&announce.destination_hash, 1000));
        assert_eq!(
            node.known_destination_recall(&announce.destination_hash),
            Some(announced_key(&announce.raw))
        );
    }

    #[test]
    fn plain_and_group_announces_are_dropped_before_learning() {
        let announce = signed_announce([0x42; 32], "lxmf.delivery", b"node");
        let mut node = node();

        for dest_bits in [0b10u8, 0b01u8] {
            // Rewrite the destination-type bits (PLAIN=0b10, GROUP=0b01) in the
            // flags byte; the filter fires before signature validation.
            let mut raw: PacketBuffer = PacketBuffer::from_slice(announce.raw.as_slice()).unwrap();
            raw.as_mut_slice()[0] = (raw.as_slice()[0] & !(0b11 << 2)) | (dest_bits << 2);
            assert_eq!(
                node.ingest(raw.as_slice(), RxMeta::new(IFACE), 1000)
                    .unwrap(),
                IngestAction::Dropped
            );
            assert!(!node.has_path(&announce.destination_hash, 1000));
        }
    }

    #[test]
    fn path_request_for_live_path_with_evicted_cache_uses_trusted_discovery() {
        // Lite falls through to ordinary discovery when cache material is absent,
        // where Python ignores the request; either way it is no longer in flight.
        // One-slot announce cache so the second announce evicts the first.
        type TinyCacheNode = LiteNode<8, 16, 1, 4, 4, 8, 4>;
        let mut config = SMALL;
        config.mode = crate::config::InterfaceMode::Gateway; // discovery-capable
        config.table_caps = crate::config::TableCaps {
            path_entries: 8,
            announce_entries: 1,
            reverse_entries: 4,
            link_entries: 4,
            packet_hashes: 16,
            recent_announces: 16,
            path_request_tags: 8,
            random_blobs_per_path: 8,
            queued_announces_per_interface: 1,
            tx_queue_depth: 4,
        };
        let mut node = TinyCacheNode::new(config, TRANSPORT_ID).unwrap();

        let first = signed_announce([0x43; 32], "lxmf.delivery", b"node");
        let second = signed_announce([0x44; 32], "lxmf.delivery", b"node");
        node.ingest(first.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        node.tick(3000);
        while node.take_queued().is_some() {}
        // Second announce evicts the first from the 1-entry announce cache but
        // leaves its learned path live.
        node.ingest(second.raw.as_slice(), RxMeta::new(IFACE), 3100)
            .unwrap();
        node.tick(6000);
        while node.take_queued().is_some() {}
        assert!(node.has_path(&first.destination_hash, 6100));

        let request = path_request(first.destination_hash, [0x51; 16]);
        assert_eq!(
            node.ingest(request.as_slice(), RxMeta::new(9), 6200)
                .unwrap(),
            IngestAction::ForwardedPathRequest
        );
        assert_eq!(
            node.take_queued().unwrap().reason,
            OutboundReason::PathRequestForward
        );
        assert!(
            node.inflight_path_requests
                .last(&first.destination_hash)
                .is_none()
        );
    }

    fn drain_router(n: &mut TestRouter, ids: &[InterfaceId]) -> usize {
        let mut frames = 0;
        for &id in ids {
            while n.poll_tx_for_interface(id).is_some() {
                frames += 1;
            }
        }
        frames
    }

    #[test]
    fn an_ignored_path_request_releases_the_gate() {
        // Transport.py keeps a request ignored on a non-searching interface in
        // flight, so a searching requester was batched for 45 s instead of searched for.
        let requested = [0x61; 16];
        let mut node = node();
        assert_eq!(
            node.ingest(
                path_request(requested, [0x01; 16]).as_slice(),
                RxMeta::with_mode(9, InterfaceMode::Full),
                1000
            ),
            Ok(IngestAction::Dropped)
        );
        assert!(node.take_queued().is_none());
        assert_eq!(
            node.ingest(
                path_request(requested, [0x02; 16]).as_slice(),
                RxMeta::new(IFACE),
                1100
            ),
            Ok(IngestAction::ForwardedPathRequest)
        );

        let mut n = router(&[
            InterfaceConfig {
                mode: InterfaceMode::Full,
                ..InterfaceConfig::lora(1, 1000, 4)
            },
            InterfaceConfig::lora(2, 1000, 4),
        ]);
        assert_eq!(
            n.ingest(
                path_request(requested, [0x01; 16]).as_slice(),
                RxMeta::new(1),
                1000
            ),
            Ok(IngestAction::Dropped)
        );
        assert_eq!(drain_router(&mut n, &[1, 2]), 0);
        assert_eq!(
            n.ingest(
                path_request(requested, [0x02; 16]).as_slice(),
                RxMeta::new(2),
                1100
            ),
            Ok(IngestAction::ForwardedPathRequest)
        );
        assert_eq!(
            n.poll_tx_for_interface(1).unwrap().reason,
            OutboundReason::PathRequestForward
        );
    }

    #[test]
    fn a_refused_or_unslotted_search_releases_the_gate() {
        let mut n = router(&[
            InterfaceConfig {
                direction: crate::config::InterfaceDirection::INBOUND_ONLY,
                ..InterfaceConfig::lora(1, 1000, 4)
            },
            InterfaceConfig::lora(2, 1000, 4),
            InterfaceConfig::lora(3, 1000, 4),
        ]);
        let unslotted = [0x62; 16];
        assert_eq!(
            n.ingest(
                path_request(unslotted, [0x01; 16]).as_slice(),
                RxMeta::new(1),
                1000
            ),
            Ok(IngestAction::Dropped)
        );
        assert_eq!(
            n.ingest(
                path_request(unslotted, [0x02; 16]).as_slice(),
                RxMeta::new(2),
                1100
            ),
            Ok(IngestAction::ForwardedPathRequest)
        );
        drain_router(&mut n, &[1, 2, 3]);

        let refused = [0x63; 16];
        let last_identity = n.discoveries.last_identity;
        n.discoveries.last_identity = u64::MAX;
        assert_eq!(
            n.ingest(
                path_request(refused, [0x01; 16]).as_slice(),
                RxMeta::new(2),
                1200
            ),
            Ok(IngestAction::Dropped)
        );
        n.discoveries.last_identity = last_identity;
        assert_eq!(
            n.ingest(
                path_request(refused, [0x02; 16]).as_slice(),
                RxMeta::new(2),
                1300
            ),
            Ok(IngestAction::ForwardedPathRequest)
        );
        // A search in progress still batches later requesters.
        assert_eq!(
            n.ingest(
                path_request(refused, [0x03; 16]).as_slice(),
                RxMeta::new(3),
                1400
            ),
            Ok(IngestAction::Accepted)
        );
    }

    #[test]
    fn a_search_in_progress_keeps_the_gate() {
        // A 100 bps target keeps the search live past the 45 s gate.
        let mut n = router(&[
            InterfaceConfig {
                mode: InterfaceMode::Full,
                ..InterfaceConfig::lora(1, 1000, 4)
            },
            InterfaceConfig::lora(2, 1000, 4),
            InterfaceConfig::lora(3, 100, 4),
        ]);
        let requested = [0x68; 16];
        assert_eq!(
            n.ingest(
                path_request(requested, [0x01; 16]).as_slice(),
                RxMeta::new(2),
                1000
            ),
            Ok(IngestAction::ForwardedPathRequest)
        );
        let later = 1000 + PATH_REQUEST_GATE_TIMEOUT_MS + 1;
        assert_eq!(
            n.ingest(
                path_request(requested, [0x02; 16]).as_slice(),
                RxMeta::new(1),
                later
            ),
            Ok(IngestAction::Dropped)
        );
        assert_eq!(n.inflight_path_requests.last(&requested), Some(later));
    }

    #[test]
    fn a_local_client_forward_that_sends_nothing_releases_the_gate() {
        const NET: InterfaceId = 1;
        const LOCAL: InterfaceId = 2;
        let mut n = router(&[
            InterfaceConfig {
                online: false,
                ..InterfaceConfig::lora(NET, 1000, 4)
            },
            InterfaceConfig::local_client(LOCAL, 100_000, 4),
        ]);
        let requested = [0x64; 16];
        assert_eq!(
            n.ingest(
                path_request(requested, [0x01; 16]).as_slice(),
                RxMeta::new(LOCAL),
                1000
            ),
            Ok(IngestAction::Dropped)
        );
        n.set_interface_online(NET, true).unwrap();
        assert_eq!(
            n.ingest(
                path_request(requested, [0x02; 16]).as_slice(),
                RxMeta::new(LOCAL),
                1100
            ),
            Ok(IngestAction::ForwardedPathRequest)
        );

        // A stamping node whose stamp queue is full sends nothing either.
        n.config.stamp_policy.stamp_prs = true;
        let mut filler = 0u8;
        while n
            .queue_path_request_stamp(
                [filler; 16],
                [filler; 16],
                PathRequestTarget::AllExcept(LOCAL),
            )
            .is_ok()
        {
            filler += 1;
        }
        let unstamped = [0x65; 16];
        assert_eq!(
            n.ingest(
                path_request(unstamped, [0x01; 16]).as_slice(),
                RxMeta::new(LOCAL),
                1200
            ),
            Ok(IngestAction::Dropped)
        );
        assert!(n.inflight_path_requests.last(&unstamped).is_none());
    }

    #[test]
    fn a_local_client_is_answered_from_the_table_while_in_flight() {
        // Transport.py batches every request for an in-flight destination, so a
        // local client waited for a new announce although the instance held the path.
        const NET: InterfaceId = 1;
        const LOCAL: InterfaceId = 2;
        let mut n = router(&[
            InterfaceConfig::lora(NET, 1000, 4),
            InterfaceConfig::local_client(LOCAL, 100_000, 4),
        ]);
        n.config.transport_enabled = false;
        let announce = signed_announce([0x66; 32], "lxmf.delivery", b"node");
        let dest = announce.destination_hash;
        n.ingest(announce.raw.as_slice(), RxMeta::new(NET), 1000)
            .unwrap();
        n.tick(3000);
        drain_router(&mut n, &[NET, LOCAL]);

        // A leaf only forwards a network request to its local clients, holding the gate.
        assert_eq!(
            n.ingest(
                path_request(dest, [0x01; 16]).as_slice(),
                RxMeta::new(NET),
                3100
            ),
            Ok(IngestAction::ForwardedPathRequest)
        );
        assert_eq!(
            n.poll_tx_for_interface(LOCAL).unwrap().reason,
            OutboundReason::PathRequestForward
        );
        assert!(n.inflight_path_requests.last(&dest).is_some());

        assert_eq!(
            n.ingest(
                path_request(dest, [0x02; 16]).as_slice(),
                RxMeta::new(LOCAL),
                3200
            ),
            Ok(IngestAction::AnsweredPathRequest)
        );
        assert!(n.inflight_path_requests.last(&dest).is_none());
        n.tick(3200);
        let answer = n.poll_tx_for_interface(LOCAL).unwrap();
        assert_eq!(answer.reason, OutboundReason::PathResponse);
        let view = PacketView::parse(answer.packet.as_slice()).unwrap();
        assert_eq!(view.header.destination_hash, dest);
        assert_eq!(view.header.context, PacketContext::PathResponse);
    }

    #[test]
    fn an_unusable_cached_answer_releases_the_gate() {
        let announce = signed_announce([0x67; 32], "lxmf.delivery", b"node");
        let dest = announce.destination_hash;
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        node.tick(3000);
        while node.take_queued().is_some() {}
        let cached = node
            .announce_cache
            .entries
            .iter_mut()
            .flatten()
            .find(|cached| cached.destination_hash == dest)
            .unwrap();
        cached.raw = PacketBuffer::from_slice(&announce.raw.as_slice()[..2]).unwrap();

        assert_eq!(
            node.ingest(
                path_request(dest, [0x01; 16]).as_slice(),
                RxMeta::new(IFACE),
                3100
            ),
            Ok(IngestAction::ForwardedPathRequest)
        );
        assert!(node.inflight_path_requests.last(&dest).is_none());
    }

    #[test]
    fn repeated_announce_copies_reuse_the_cached_validation() {
        let announce = signed_announce([0x16; 32], "lxmf.delivery", b"cache");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let hash = packet_hash(announce.raw.as_slice(), HeaderType::Header1);
        assert_eq!(node.announce_validations.get(&hash), Some(None));
        let mut forged = announce.raw.as_slice().to_vec();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        let forged_hash = packet_hash(&forged, HeaderType::Header1);
        for now in [1100, 1200] {
            assert!(node.ingest(&forged, RxMeta::new(IFACE), now).is_err());
        }
        assert_eq!(
            node.announce_validations.get(&forged_hash),
            Some(Some(AnnounceError::SignatureInvalid))
        );
    }

    #[test]
    fn path_request_is_answered_from_cached_announce() {
        let announce = signed_announce([0x13; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();

        let request = path_request(announce.destination_hash, [0x55; 16]);
        let action = node
            .ingest(request.as_slice(), RxMeta::new(IFACE), 1200)
            .unwrap();
        assert_eq!(action, IngestAction::AnsweredPathRequest);

        node.tick(1200 + PATH_REQUEST_GRACE_MS);
        let out = node.take_queued().unwrap();
        assert_eq!(out.reason, OutboundReason::PathResponse);
        let view = PacketView::parse(out.packet.as_slice()).unwrap();
        assert_eq!(view.header.flags.header_type, HeaderType::Header2);
        assert_eq!(view.header.context, PacketContext::PathResponse);
        assert_eq!(view.header.transport_id, Some(TRANSPORT_ID));
        assert_eq!(view.header.destination_hash, announce.destination_hash);
    }

    #[test]
    fn a_repeated_path_request_keeps_the_queued_answer_time() {
        let announce = signed_announce([0x14; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        node.tick(2000);
        while node.take_queued().is_some() {}

        for (tag, at) in [(0x56, 3000), (0x57, 3300)] {
            let request = path_request(announce.destination_hash, [tag; 16]);
            assert_eq!(
                node.ingest(request.as_slice(), RxMeta::new(IFACE), at)
                    .unwrap(),
                IngestAction::AnsweredPathRequest
            );
        }
        node.tick(3000 + PATH_REQUEST_GRACE_MS);
        assert_eq!(
            node.take_queued().unwrap().reason,
            OutboundReason::PathResponse
        );
    }

    #[test]
    fn unknown_path_request_is_forwarded_with_transport_id() {
        let mut node = node();
        let requested = [0x77; 16];
        let request = path_request(requested, [0x66; 16]);

        let action = node
            .ingest(request.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        assert_eq!(action, IngestAction::ForwardedPathRequest);

        let out = node.take_queued().unwrap();
        assert_eq!(out.reason, OutboundReason::PathRequestForward);
        let view = PacketView::parse(out.packet.as_slice()).unwrap();
        assert_eq!(view.header.destination_hash, path_request_destination());
        assert_eq!(&view.payload[..16], &requested);
        assert_eq!(&view.payload[16..32], &TRANSPORT_ID);
    }

    #[test]
    fn default_policy_drops_unstamped_announces_and_path_requests() {
        let mut node =
            SmallNode::new(LiteConfig::ESP32_LORA_TRANSPORT_SMALL, TRANSPORT_ID).unwrap();
        let announce = signed_announce([0x15; 32], "lxmf.delivery", b"node");
        let request = path_request([0x77; 16], [0x66; 16]);
        for raw in [announce.raw.as_slice(), request.as_slice()] {
            let action = node.ingest(raw, RxMeta::new(IFACE), 1000).unwrap();
            assert_eq!(action, IngestAction::Dropped);
        }
        assert_eq!(node.stats().stamp_dropped, 2);
        assert!(node.take_queued().is_none());
    }

    #[test]
    fn endpoint_does_not_search_for_a_boundary_arrival() {
        // Upstream limits a Boundary search to BOUNDARY_SEARCH_MODES targets
        // (Transport.py); an Endpoint's host cannot apply that.
        let mut node = node();
        let request = path_request([0x77; 16], [0x66; 16]);
        let action = node
            .ingest(
                request.as_slice(),
                RxMeta::with_mode(IFACE, InterfaceMode::Boundary),
                1000,
            )
            .unwrap();
        assert_eq!(action, IngestAction::Dropped);
        assert!(node.take_queued().is_none());
    }

    #[test]
    fn header2_data_for_this_transport_is_unwrapped_for_direct_path() {
        let announce = signed_announce([0x14; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();

        let data = h2_data(announce.destination_hash, b"hello");
        let action = node
            .ingest(data.as_slice(), RxMeta::new(IFACE), 1300)
            .unwrap();
        assert_eq!(action, IngestAction::ForwardedTransport);

        let out = node.take_queued().unwrap();
        assert_eq!(out.reason, OutboundReason::TransportForward);
        let view = PacketView::parse(out.packet.as_slice()).unwrap();
        assert_eq!(view.header.flags.header_type, HeaderType::Header1);
        assert_eq!(view.header.transport_id, None);
        assert_eq!(view.header.hops, 1);
        assert_eq!(view.payload, b"hello");
    }

    #[test]
    fn header2_data_and_proof_route_between_distinct_interfaces() {
        let announce = signed_announce([0x1D; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(2), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();

        let data = h2_data(announce.destination_hash, b"bridge payload");
        let proof_hash = truncated_packet_hash(data.as_slice(), HeaderType::Header2);
        assert_eq!(
            node.ingest(data.as_slice(), RxMeta::new(1), 1300).unwrap(),
            IngestAction::ForwardedTransport
        );

        let out = node.take_queued().unwrap();
        assert_eq!(out.interface_id, 2);
        assert_eq!(out.reason, OutboundReason::TransportForward);
        let view = PacketView::parse(out.packet.as_slice()).unwrap();
        assert_eq!(view.header.flags.header_type, HeaderType::Header1);
        assert_eq!(view.header.transport_id, None);
        assert_eq!(view.payload, b"bridge payload");

        let proof = proof(proof_hash);
        assert_eq!(
            node.ingest(proof.as_slice(), RxMeta::new(2), 1400).unwrap(),
            IngestAction::ForwardedProof
        );

        let out = node.take_queued().unwrap();
        assert_eq!(out.interface_id, 1);
        assert_eq!(out.reason, OutboundReason::ProofReturn);
    }

    #[test]
    fn delivery_proof_routes_back_over_reverse_table() {
        let announce = signed_announce([0x15; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();

        let data = h2_data(announce.destination_hash, b"hello");
        let proof_hash = truncated_packet_hash(data.as_slice(), HeaderType::Header2);
        node.ingest(data.as_slice(), RxMeta::new(IFACE), 1300)
            .unwrap();
        let _forwarded = node.take_queued().unwrap();

        let proof = proof(proof_hash);
        let action = node
            .ingest(proof.as_slice(), RxMeta::new(IFACE), 1500)
            .unwrap();
        assert_eq!(action, IngestAction::ForwardedProof);

        let out = node.take_queued().unwrap();
        assert_eq!(out.reason, OutboundReason::ProofReturn);
        let view = PacketView::parse(out.packet.as_slice()).unwrap();
        assert_eq!(view.header.flags.packet_type, PacketType::Proof);
        assert_eq!(view.header.destination_hash, proof_hash);
    }

    #[test]
    fn full_transit_link_table_refuses_instead_of_evicting() {
        let announce = signed_announce([0x1A; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();
        let request = |seed: u8| {
            let mut request = link_request(announce.destination_hash, 0);
            let last = request.len() - 1;
            request.as_mut_slice()[last] = seed;
            request
        };
        let first = request(0);
        for seed in 0..32u8 {
            assert_eq!(
                node.ingest(request(seed).as_slice(), RxMeta::new(9), 1100)
                    .unwrap(),
                IngestAction::ForwardedTransport,
                "link {seed}"
            );
            let _ = node.take_queued();
        }
        assert_eq!(
            node.ingest(request(32).as_slice(), RxMeta::new(9), 1100)
                .unwrap(),
            IngestAction::Dropped
        );
        // The oldest Link still owns its route.
        let link_id = link_id_from_raw(first.as_slice(), HeaderType::Header2);
        let packet = link_packet(link_id, 0, PacketContext::Channel);
        assert_eq!(
            node.ingest(packet.as_slice(), RxMeta::new(9), 1200)
                .unwrap(),
            IngestAction::ForwardedTransport
        );
    }

    #[test]
    fn a_full_transit_link_table_reuses_only_a_closed_links_slot() {
        let announce = signed_announce([0x1B; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();
        let request = |seed: u8| {
            let mut request = link_request(announce.destination_hash, 0);
            let last = request.len() - 1;
            request.as_mut_slice()[last] = seed;
            request
        };
        let id = |seed: u8| link_id_from_raw(request(seed).as_slice(), HeaderType::Header2);
        for seed in 0..32u8 {
            node.ingest(request(seed).as_slice(), RxMeta::new(9), 1100)
                .unwrap();
            node.links.mark_validated(&id(seed), 900_000, 1100);
            let _ = node.take_queued();
        }
        fn relay(node: &mut SmallNode, raw: &[u8], now_ms: u64) -> IngestAction {
            let action = node.ingest(raw, RxMeta::new(9), now_ms).unwrap();
            let _ = node.take_queued();
            action
        }
        let close = |seed| link_packet(id(seed), 0, PacketContext::LinkClose);
        let traffic = |seed| link_packet(id(seed), 0, PacketContext::Keepalive);
        let forwarded = IngestAction::ForwardedTransport;
        let refused = IngestAction::Dropped;

        assert_eq!(relay(&mut node, request(32).as_slice(), 1200), refused);
        // Traffic after a close reopens the Link: a relay cannot tell a forged close.
        assert_eq!(relay(&mut node, close(3).as_slice(), 1300), forwarded);
        assert_eq!(relay(&mut node, traffic(3).as_slice(), 1400), forwarded);
        assert_eq!(relay(&mut node, request(32).as_slice(), 1500), refused);

        assert_eq!(relay(&mut node, close(7).as_slice(), 1600), forwarded);
        assert_eq!(relay(&mut node, request(32).as_slice(), 1700), forwarded);
        assert_eq!(relay(&mut node, request(33).as_slice(), 1800), refused);
        assert!(!node.links.contains_live(&id(7), 1900));
        for seed in (0..33u8).filter(|seed| *seed != 7) {
            assert!(node.links.contains_live(&id(seed), 1900), "link {seed}");
        }
    }

    #[test]
    fn link_packet_routes_via_link_table_from_initiator_side() {
        let announce = signed_announce([0x18; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();

        let request = link_request(announce.destination_hash, 0);
        let link_id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        assert_eq!(
            node.ingest(request.as_slice(), RxMeta::new(9), 1100)
                .unwrap(),
            IngestAction::ForwardedTransport
        );
        let _forwarded_request = node.take_queued().unwrap();

        let packet = link_packet(link_id, 0, PacketContext::Channel);
        assert_eq!(
            node.ingest(packet.as_slice(), RxMeta::new(9), 1200)
                .unwrap(),
            IngestAction::ForwardedTransport
        );

        let out = node.take_queued().unwrap();
        assert_eq!(out.interface_id, IFACE);
        assert_eq!(out.reason, OutboundReason::TransportForward);
        let view = PacketView::parse(out.packet.as_slice()).unwrap();
        assert_eq!(view.header.flags.destination_type, DestinationType::Link);
        assert_eq!(view.header.destination_hash, link_id);
        assert_eq!(view.header.context, PacketContext::Channel);
        assert_eq!(view.header.hops, 1);
    }

    #[test]
    fn resource_packet_routes_via_link_table_from_destination_side() {
        let announce = signed_announce([0x19; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();

        let request = link_request(announce.destination_hash, 0);
        let link_id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        node.ingest(request.as_slice(), RxMeta::new(9), 1100)
            .unwrap();
        let _forwarded_request = node.take_queued().unwrap();

        let packet = link_packet(link_id, 0, PacketContext::Resource);
        assert_eq!(
            node.ingest(packet.as_slice(), RxMeta::new(IFACE), 1200)
                .unwrap(),
            IngestAction::ForwardedTransport
        );

        let out = node.take_queued().unwrap();
        assert_eq!(out.interface_id, 9);
        assert_eq!(out.reason, OutboundReason::TransportForward);
        let view = PacketView::parse(out.packet.as_slice()).unwrap();
        assert_eq!(view.header.flags.destination_type, DestinationType::Link);
        assert_eq!(view.header.context, PacketContext::Resource);
        assert_eq!(view.payload, b"link payload");
    }

    #[test]
    fn link_packet_with_wrong_hops_is_claimed_and_not_forwarded() {
        let announce = signed_announce([0x1A; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();

        let request = link_request(announce.destination_hash, 0);
        let link_id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        node.ingest(request.as_slice(), RxMeta::new(9), 1100)
            .unwrap();
        let _forwarded_request = node.take_queued().unwrap();

        let packet = link_packet(link_id, 1, PacketContext::Channel);
        assert_eq!(
            node.ingest(packet.as_slice(), RxMeta::new(9), 1200)
                .unwrap(),
            IngestAction::ForwardedTransport
        );
        assert!(node.take_queued().is_none());
    }

    #[test]
    fn own_forwarded_link_packet_is_claimed_before_duplicate_check() {
        let announce = signed_announce([0x20; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();

        let request = link_request(announce.destination_hash, 0);
        let link_id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        node.ingest(request.as_slice(), RxMeta::new(9), 1100)
            .unwrap();
        let _forwarded_request = node.take_queued().unwrap();

        let packet = link_packet(link_id, 0, PacketContext::None);
        assert_eq!(
            node.ingest(packet.as_slice(), RxMeta::new(9), 1200)
                .unwrap(),
            IngestAction::ForwardedTransport
        );
        let forwarded = node.take_queued().unwrap();
        assert_eq!(forwarded.interface_id, IFACE);

        assert_eq!(
            node.ingest(forwarded.packet.as_slice(), RxMeta::new(IFACE), 1300)
                .unwrap(),
            IngestAction::ForwardedTransport
        );
        assert!(node.take_queued().is_none());
        assert_eq!(node.stats().duplicates, 0);
    }

    #[test]
    fn resource_request_replays_are_not_deduplicated() {
        let announce = signed_announce([0x1B; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();

        let request = link_request(announce.destination_hash, 0);
        let link_id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        node.ingest(request.as_slice(), RxMeta::new(9), 1100)
            .unwrap();
        let _forwarded_request = node.take_queued().unwrap();

        let packet = link_packet(link_id, 0, PacketContext::ResourceReq);
        assert_eq!(
            node.ingest(packet.as_slice(), RxMeta::new(IFACE), 1200)
                .unwrap(),
            IngestAction::ForwardedTransport
        );
        assert!(node.take_queued().is_some());
        assert_eq!(
            node.ingest(packet.as_slice(), RxMeta::new(IFACE), 1300)
                .unwrap(),
            IngestAction::ForwardedTransport
        );
        assert!(node.take_queued().is_some());
    }

    #[test]
    fn link_proof_routes_via_link_table() {
        let announce = signed_announce([0x1C; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();

        let request = link_request(announce.destination_hash, 0);
        let link_id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        node.ingest(request.as_slice(), RxMeta::new(9), 1100)
            .unwrap();
        let _forwarded_request = node.take_queued().unwrap();

        let proof = link_proof(link_id, 0, PacketContext::LinkProof);
        assert_eq!(
            node.ingest(proof.as_slice(), RxMeta::new(IFACE), 1200)
                .unwrap(),
            IngestAction::ForwardedProof
        );

        let out = node.take_queued().unwrap();
        assert_eq!(out.interface_id, 9);
        assert_eq!(out.reason, OutboundReason::ProofReturn);
        let view = PacketView::parse(out.packet.as_slice()).unwrap();
        assert_eq!(view.header.flags.packet_type, PacketType::Proof);
        assert_eq!(view.header.flags.destination_type, DestinationType::Link);
        assert_eq!(view.header.context, PacketContext::LinkProof);
    }

    #[test]
    fn transit_lrproof_must_validate_before_extending_link_lifetime() {
        let announce = signed_announce([0x21; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();

        let request = link_request(announce.destination_hash, 0);
        let link_id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        node.ingest(request.as_slice(), RxMeta::new(9), 1100)
            .unwrap();
        let _forwarded_request = node.take_queued().unwrap();

        let proof = lrproof(link_id, 0, announce.signing_seed);
        assert_eq!(
            node.ingest(proof.as_slice(), RxMeta::new(IFACE), 1200)
                .unwrap(),
            IngestAction::ForwardedProof
        );
        let out = node.take_queued().unwrap();
        assert_eq!(out.interface_id, 9);
        assert_eq!(out.reason, OutboundReason::ProofReturn);

        let packet = link_packet(link_id, 0, PacketContext::None);
        assert_eq!(
            node.ingest(packet.as_slice(), RxMeta::new(9), 62_000)
                .unwrap(),
            IngestAction::ForwardedTransport
        );
        assert_eq!(node.take_queued().unwrap().interface_id, IFACE);
    }

    #[test]
    fn invalid_transit_lrproof_does_not_establish_link() {
        let announce = signed_announce([0x22; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();

        let request = link_request(announce.destination_hash, 0);
        let link_id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        node.ingest(request.as_slice(), RxMeta::new(9), 1100)
            .unwrap();
        let _forwarded_request = node.take_queued().unwrap();

        let proof = lrproof(link_id, 0, [0xE1; 32]);
        assert_eq!(
            node.ingest(proof.as_slice(), RxMeta::new(IFACE), 1200)
                .unwrap(),
            IngestAction::Dropped
        );
        assert!(node.take_queued().is_none());

        let packet = link_packet(link_id, 0, PacketContext::None);
        assert_eq!(
            node.ingest(packet.as_slice(), RxMeta::new(9), 62_000)
                .unwrap(),
            IngestAction::Dropped
        );
        assert!(node.take_queued().is_none());
    }

    #[test]
    fn transit_lrproof_failing_strict_gate_is_dropped_not_forwarded() {
        // Regression for the fall-through security gap: an LRPROOF that does not match the
        // validated link-table gate (here it arrives on the wrong interface) must be DROPPED,
        // never forwarded unvalidated through the generic link router.
        let announce = signed_announce([0x2A; 32], "lxmf.delivery", b"node");
        let mut node = node();
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let _rebroadcast = node.take_queued();

        let request = link_request(announce.destination_hash, 0);
        let link_id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        node.ingest(request.as_slice(), RxMeta::new(9), 1100)
            .unwrap();
        let _forwarded_request = node.take_queued().unwrap();

        // Correctly-signed proof, but arriving on the wrong interface (not the link's outbound
        // interface) fails the strict gate. Before the fix this fell through to the generic router
        // and was forwarded unvalidated; now it must be dropped with no outbound frame.
        let proof = lrproof(link_id, 0, announce.signing_seed);
        assert_eq!(
            node.ingest(proof.as_slice(), RxMeta::new(7), 1200).unwrap(),
            IngestAction::Dropped
        );
        assert!(node.take_queued().is_none());
    }

    #[test]
    fn table_profile_sizes_fit_budget() {
        // Cardputer budget (no PSRAM, ~55 KB free heap): the MICRO node must stay <= 32 KB so
        // cap drift can't silently blow the internal-heap allocation.
        let micro = core::mem::size_of::<MicroNode>();
        // Two compact policy arrays add 224 bytes, a one-job path-request stamper 112.
        assert_eq!(micro, 33_744, "MicroNode layout changed unexpectedly");
        assert!(micro <= 33 * 1024, "MicroNode grew to {micro} B (> 33 KB)");
        std::println!(
            "MicroNode={micro} SmallNode={} Esp32PsramNode={} OutboundFrame={} OutboundLifetime={} token={}",
            core::mem::size_of::<SmallNode>(),
            core::mem::size_of::<Esp32PsramNode>(),
            core::mem::size_of::<OutboundFrame>(),
            core::mem::size_of::<OutboundLifetime>(),
            OutboundLifetime::TOKEN_BYTES
        );
        // Profile caps must construct within their node type's const-generic capacities.
        assert!(MicroNode::new(LiteConfig::ESP32_LORA_TRANSPORT_MICRO, TRANSPORT_ID).is_ok());
        assert!(SmallNode::new(LiteConfig::ESP32_LORA_TRANSPORT_SMALL, TRANSPORT_ID).is_ok());
    }

    #[test]
    fn micro_node_stamps_one_path_request_at_a_time() {
        let mut node =
            MicroNode::new(LiteConfig::ESP32_LORA_TRANSPORT_MICRO, TRANSPORT_ID).unwrap();
        assert_eq!(
            node.request_path(&[0x71; 16], &[1; 16], IFACE, 1000),
            Ok(PathRequestOutcome::AwaitingStamp)
        );
        assert_eq!(
            node.request_path(&[0x72; 16], &[2; 16], IFACE, 1000),
            Err(TransportError::StampQueueFull)
        );
    }

    #[test]
    fn hashed_path_request_stamps_are_rechecked_and_a_mismatch_keeps_the_job() {
        use sha2::{Digest, Sha256};
        let mut node =
            MicroNode::new(LiteConfig::ESP32_LORA_TRANSPORT_MICRO, TRANSPORT_ID).unwrap();
        let (destination, tag) = ([0x71; 16], [1; 16]);
        assert_eq!(
            node.request_path(&destination, &tag, IFACE, 1000),
            Ok(PathRequestOutcome::AwaitingStamp)
        );
        let mut counter = 0u64;
        let mut fill = |candidate: &mut [u8; NETWORK_STAMP_SIZE]| {
            counter += 1;
            candidate[..8].copy_from_slice(&counter.to_le_bytes());
        };
        assert_eq!(
            node.step_path_request_stamp_hashed(1000, 64, &mut fill, |_| [0; 32]),
            Err(TransportError::StampHashMismatch)
        );
        assert!(node.path_request_stamp_pending());
        while node.path_request_stamp_pending() {
            let step = node.step_path_request_stamp_hashed(1000, 4096, &mut fill, |message| {
                Sha256::digest(message).into()
            });
            assert!(matches!(
                step,
                Ok(StamperStep::Searching { .. } | StamperStep::Ready { .. })
            ));
        }
        let stamp = node.cached_path_request_stamp(&destination, &tag).unwrap();
        let cost = node.stamp_policy().pr_cost_fp;
        assert_eq!(
            crate::stamps::stamp_valid_fp(
                &stamp,
                cost,
                &crate::pr_stamper::pr_stamp_material(&destination, &tag)
            ),
            Ok(true)
        );
    }

    #[test]
    fn validate_config_matches_new_checks() {
        // The extracted pre-construction check must agree with new() on both outcomes.
        assert_eq!(
            MicroNode::validate_config(&LiteConfig::ESP32_LORA_TRANSPORT_MICRO),
            Ok(())
        );
        // SMALL caps exceed the MICRO const-generic capacities -> CapacityTooSmall, both paths.
        let oversized = LiteConfig::ESP32_LORA_TRANSPORT_SMALL;
        assert_eq!(
            MicroNode::validate_config(&oversized),
            Err(TransportError::CapacityTooSmall)
        );
        assert_eq!(
            MicroNode::new(oversized, TRANSPORT_ID).unwrap_err(),
            TransportError::CapacityTooSmall
        );
    }

    #[test]
    fn multihop_path_forwards_header2_to_learned_next_transport() {
        let announce = signed_announce([0x2B; 32], "lxmf.delivery", b"node");
        let announce_view = PacketView::parse(announce.raw.as_slice()).unwrap();
        let next_transport = [0x44; 16];
        let transported_announce = build_packet(
            PacketHeader {
                flags: PacketFlags {
                    header_type: HeaderType::Header2,
                    context_flag: false,
                    transport_type: TransportType::Transport,
                    destination_type: DestinationType::Single,
                    packet_type: PacketType::Announce,
                },
                hops: 1,
                transport_id: Some(next_transport),
                destination_hash: announce.destination_hash,
                context: PacketContext::None,
            },
            announce_view.payload,
        )
        .unwrap();

        let mut node = node();
        assert_eq!(
            node.ingest(transported_announce.as_slice(), RxMeta::new(IFACE), 1_000,)
                .unwrap(),
            IngestAction::ScheduledAnnounce
        );
        let path = node
            .paths
            .get_live(&announce.destination_hash, 1_000)
            .unwrap();
        assert_eq!(path.hops, 2);
        assert_eq!(path.next_hop, Some(next_transport));

        let data = h2_data(announce.destination_hash, b"two-hop payload");
        assert_eq!(
            node.ingest(data.as_slice(), RxMeta::new(9), 1_100).unwrap(),
            IngestAction::ForwardedTransport
        );
        let out = node.take_queued().unwrap();
        let view = PacketView::parse(out.packet.as_slice()).unwrap();
        assert_eq!(view.header.flags.header_type, HeaderType::Header2);
        assert_eq!(view.header.flags.transport_type, TransportType::Transport);
        assert_eq!(view.header.transport_id, Some(next_transport));
        assert_eq!(view.header.hops, 1);
        assert_eq!(view.payload, b"two-hop payload");
    }

    #[test]
    fn enqueue_wraps_max_ifac_at_exact_wire_budget() {
        // A proven wide host interface can use all564 wire bytes; the radio
        // default remains508 and is tested separately below.
        let mut config = SMALL;
        config.ifac = Some(crate::config::IfacConfig {
            key: [0x11; 64],
            size: 64,
        });
        let mut node = SmallNode::new(config, TRANSPORT_ID).unwrap();

        assert!(node.update_interface(1, 1, InterfaceMode::Full, 0, true, false));
        assert!(node.update_interface_packet_capacity(1, 1, 500));
        let full = PacketBuffer::from_slice(&[0x5A; crate::constants::MTU]).unwrap();
        assert!(node.enqueue(1, full, OutboundReason::TransportForward));
        assert_eq!(node.outbound_len(), 1);
        let frame = node.take_queued().unwrap();
        assert_eq!(frame.packet.len(), crate::constants::WIRE_MTU_MAX);
        assert_eq!(node.stats.outbound_dropped, 0);
    }
    #[test]
    fn queued_and_held_requests_have_immutable_wait_deadline() {
        let mut node = node();
        node.request_path(&[0x21; 16], &[0x31; 16], IFACE, 1000)
            .unwrap();
        let held = node.take_queued().unwrap();
        assert!(node.outbound_lifetime_is_live(IFACE, held.lifetime, 120_999));
        assert!(!node.outbound_lifetime_is_live(IFACE, held.lifetime, 121_000));
        node.request_path(&[0x22; 16], &[0x32; 16], IFACE, 1000)
            .unwrap();
        assert_eq!(node.outbound_oldest_age_ms(2000), 1000);
        node.tick(121_000);
        assert_eq!(node.outbound_len(), 0);
        assert_eq!(node.stats().outbound_expired, 1);
    }

    #[test]
    fn consumed_reverse_proof_owns_original_deadline() {
        let mut node = node();
        let announce = signed_announce([0x73; 32], "lxmf.delivery", b"proof-owner");
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let data = h2_data(announce.destination_hash, b"return path");
        let hash = truncated_packet_hash(data.as_slice(), HeaderType::Header2);
        node.ingest(data.as_slice(), RxMeta::new(9), 1100).unwrap();
        node.take_queued().unwrap();
        // A nearly expired reverse entry makes ownership transfer observable.
        let mut reverse = node.reverse.get(&hash, 1100).copied().unwrap();
        reverse.expires_ms = 2000;
        node.reverse.insert(reverse, 1100);
        let valid = proof(hash);
        assert_eq!(
            node.ingest(valid.as_slice(), RxMeta::new(IFACE), 1500)
                .unwrap(),
            IngestAction::ForwardedProof
        );
        assert!(node.reverse.get(&hash, 1500).is_none());
        let held = node.take_queued().unwrap();
        assert_eq!(held.lifetime.expires_ms, 2000);
        assert!(node.outbound_lifetime_is_live(9, held.lifetime, 1999));
        assert!(!node.outbound_lifetime_is_live(9, held.lifetime, 2000));
    }

    #[test]
    fn incarnation_held_data_does_not_revive_after_reverse_reinsert() {
        let mut node = node();
        let announce = signed_announce([0x75; 32], "lxmf.delivery", b"route");
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let data = h2_data(announce.destination_hash, b"payload");
        let hash = truncated_packet_hash(data.as_slice(), HeaderType::Header2);
        node.ingest(data.as_slice(), RxMeta::new(9), 1100).unwrap();
        let held = node.take_queued().unwrap();
        assert!(node.outbound_lifetime_is_live(IFACE, held.lifetime, 1200));
        let reverse = node.reverse.remove(&hash, 1200).unwrap();
        assert!(!node.outbound_lifetime_is_live(IFACE, held.lifetime, 1200));
        node.reverse.insert(reverse, 1200);
        assert!(!node.outbound_lifetime_is_live(IFACE, held.lifetime, 1200));
        let newer = signed_announce_rh([0x75; 32], "lxmf.delivery", b"route", [0xBD; 10]);
        node.ingest(newer.raw.as_slice(), RxMeta::new(2), 1300)
            .unwrap();
        assert!(!node.outbound_lifetime_is_live(IFACE, held.lifetime, 1300));
    }

    #[test]
    fn incarnation_path_relearn_from_identical_announce_does_not_revive() {
        for replacement_interface in [IFACE, 2] {
            let mut node = node();
            let announce = signed_announce([0x79; 32], "lxmf.delivery", b"same announce");
            node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap();
            let data = h2_data(announce.destination_hash, b"local pending");
            let held = node.local_outbound_lifetime(data.as_slice(), 1100).unwrap();
            assert!(node.outbound_lifetime_is_live(IFACE, held, 1100));
            assert!(node.drop_path(&announce.destination_hash));
            assert!(!node.outbound_lifetime_is_live(IFACE, held, 1100));
            node.ingest(
                announce.raw.as_slice(),
                RxMeta::new(replacement_interface),
                1200,
            )
            .unwrap();
            assert_eq!(
                node.path(&announce.destination_hash, 1200)
                    .unwrap()
                    .interface_id,
                replacement_interface
            );
            assert!(!node.outbound_lifetime_is_live(IFACE, held, 1200));
        }
    }

    #[test]
    fn incarnation_link_same_key_replacement_does_not_revive() {
        let mut node = node();
        let announce = signed_announce([0x7A; 32], "lxmf.delivery", b"same link");
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let request = link_request(announce.destination_hash, 0);
        node.ingest(request.as_slice(), RxMeta::new(9), 1100)
            .unwrap();
        let held = node.take_queued().unwrap();
        assert!(node.outbound_lifetime_is_live(IFACE, held.lifetime, 1200));
        let id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        let same_entry = *node.links.get(&id, 1200).unwrap();
        node.links.insert(same_entry, 1200);
        assert!(!node.outbound_lifetime_is_live(IFACE, held.lifetime, 1200));
    }

    #[test]
    fn pending_link_queue_never_extends_six_second_establishment_window() {
        let mut node = node();
        let announce = signed_announce([0x76; 32], "lxmf.delivery", b"link");
        node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        let request = link_request(announce.destination_hash, 0);
        node.ingest(request.as_slice(), RxMeta::new(9), 1100)
            .unwrap();
        let held = node.take_queued().unwrap();
        assert_eq!(held.lifetime.expires_ms, 7100);
        assert!(node.outbound_lifetime_is_live(IFACE, held.lifetime, 7099));
        assert!(!node.outbound_lifetime_is_live(IFACE, held.lifetime, 7100));
        let id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        node.links = LinkTable::new();
        assert!(!node.outbound_lifetime_is_live(IFACE, held.lifetime, 1200));
        assert!(node.links.get(&id, 1200).is_none());
    }
    #[test]
    fn sixteen_routes_keep_signed_cache_coverage_with_four_scheduled_announces() {
        type CapacityNode = LiteNode<16, 64, 16, 8, 4, 16, 8, KNOWN_DESTINATIONS_SMALL, 4>;
        let mut config = SMALL;
        config.table_caps = crate::config::TableCaps {
            path_entries: 16,
            announce_entries: 16,
            reverse_entries: 8,
            link_entries: 4,
            packet_hashes: 64,
            path_request_tags: 16,
            queued_announces_per_interface: 4,
            tx_queue_depth: 8,
            ..crate::config::TableCaps::ESP32_LORA_TRANSPORT_SMALL
        };
        let mut node = CapacityNode::new(config, TRANSPORT_ID).unwrap();
        let mut destinations = [[0u8; 16]; 16];
        for (index, destination) in destinations.iter_mut().enumerate() {
            let announce = signed_announce([index as u8 + 1; 32], "lxmf.delivery", b"sixteen");
            *destination = announce.destination_hash;
            node.ingest(
                announce.raw.as_slice(),
                RxMeta::new(IFACE),
                1000 + index as u64,
            )
            .unwrap();
        }
        node.tick(2000);
        assert_eq!(
            node.outbound_len(),
            4,
            "schedule bound is independent of cache coverage"
        );
        while node.take_queued().is_some() {}
        for (index, destination) in destinations.into_iter().enumerate() {
            assert!(node.has_path(&destination, 3000));
            let request = path_request(destination, [index as u8 + 1; 16]);
            assert_eq!(
                node.ingest(request.as_slice(), RxMeta::new(IFACE), 3000)
                    .unwrap(),
                IngestAction::AnsweredPathRequest
            );
            node.tick(3000 + PATH_REQUEST_GRACE_MS);
            assert_eq!(
                node.take_queued().unwrap().reason,
                OutboundReason::PathResponse
            );
        }
        // Churn evicts the matching cache slot even when mode-dependent route
        // deadlines differ; every still-retained route remains answerable.
        let extra = signed_announce([77; 32], "lxmf.delivery", b"seventeenth");
        node.ingest(extra.raw.as_slice(), RxMeta::new(IFACE), 3100)
            .unwrap();
        assert!(!node.has_path(&destinations[0], 3100));
        assert!(node.announce_cache.get(&destinations[0], 3100).is_none());
        for destination in destinations
            .into_iter()
            .skip(1)
            .chain([extra.destination_hash])
        {
            assert!(node.announce_cache.get(&destination, 3100).is_some());
        }
        std::println!(
            "node bytes={}, queue frame bytes={}",
            core::mem::size_of::<CapacityNode>(),
            core::mem::size_of::<OutboundFrame>()
        );
    }
    #[test]
    fn validated_link_activity_renews_queued_and_held_deadline() {
        for is_proof in [false, true] {
            let mut node = node();
            let announce = signed_announce([0x7B; 32], "lxmf.delivery", b"active-link");
            node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap();
            node.tick(1500);
            while node.take_queued().is_some() {}
            let request = link_request(announce.destination_hash, 0);
            let id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
            node.ingest(request.as_slice(), RxMeta::new(9), 1600)
                .unwrap();
            node.take_queued().unwrap();
            node.links.mark_validated(&id, 2000, 1700);

            // Ordinary traffic arrives one millisecond before the previous idle
            // deadline. Successful admission renews the validated session.
            let packet = if is_proof {
                link_proof(id, 0, PacketContext::None)
            } else {
                link_packet(id, 0, PacketContext::Channel)
            };
            assert_eq!(
                node.ingest(packet.as_slice(), RxMeta::new(9), 1999)
                    .unwrap(),
                if is_proof {
                    IngestAction::ForwardedProof
                } else {
                    IngestAction::ForwardedTransport
                }
            );
            assert_eq!(node.links.get(&id, 1999).unwrap().expires_ms, 901_999);
            node.tick(2001);
            assert_eq!(
                node.outbound_len(),
                1,
                "renewed activity survives the previous idle deadline while queued"
            );
            let held = node.take_queued().unwrap();
            assert_eq!(
                held.lifetime.expires_ms, 121_999,
                "renewal retains the independent 120-second queue bound"
            );
            // The runtime checks the estimated entire burst end before it
            // acquires the radio; that end can be past the old idle deadline.
            let estimated_burst_end_ms = 2001 + 8000;
            assert!(node.outbound_lifetime_is_live(IFACE, held.lifetime, estimated_burst_end_ms));
            assert!(!node.outbound_lifetime_is_live(IFACE, held.lifetime, 121_999));
        }
    }

    #[test]
    fn incarnation_forward_generation_exhaustion_drops_before_enqueue() {
        for is_link in [false, true] {
            let mut node = node();
            let announce = signed_announce([0x7C; 32], "lxmf.delivery", b"exhausted");
            node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap();
            node.tick(1500);
            while node.take_queued().is_some() {}
            let packet = if is_link {
                node.links.last_generation = u64::MAX;
                link_request(announce.destination_hash, 0)
            } else {
                node.reverse.last_generation = u64::MAX;
                h2_data(announce.destination_hash, b"cannot retain")
            };
            let queued = node.stats.queued_outbound;
            assert_eq!(
                node.ingest(packet.as_slice(), RxMeta::new(9), 1600)
                    .unwrap(),
                IngestAction::Dropped
            );
            assert_eq!(node.stats.queued_outbound, queued);
            assert_eq!(node.outbound_len(), 0);
            assert!(node.reverse.entries.iter().all(Option::is_none));
            assert!(node.links.entries.iter().all(Option::is_none));
        }
    }

    #[test]
    fn retained_identity_exhaustion_rejects_forward_before_return_state() {
        for is_link in [false, true] {
            let mut node = node();
            let announce = signed_announce([0x7C; 32], "lxmf.delivery", b"exhausted");
            node.ingest(announce.raw.as_slice(), RxMeta::new(IFACE), 1000)
                .unwrap();
            node.tick(1500);
            while node.take_queued().is_some() {}
            node.last_delivery_identity = u64::MAX;
            let packet = if is_link {
                link_request(announce.destination_hash, 0)
            } else {
                h2_data(announce.destination_hash, b"cannot retain")
            };
            let queued = node.stats.queued_outbound;
            assert_eq!(
                node.ingest(packet.as_slice(), RxMeta::new(9), 1600)
                    .unwrap(),
                IngestAction::Dropped
            );
            assert_eq!(node.stats.queued_outbound, queued);
            assert_eq!(node.outbound_len(), 0);
            assert!(node.reverse.entries.iter().all(Option::is_none));
            assert!(node.links.entries.iter().all(Option::is_none));
        }
    }

    #[test]
    fn incarnation_token_v2_is_fixed_and_rejects_noncanonical_bytes() {
        assert_eq!(OutboundLifetime::TOKEN_BYTES, 88);
        for path in [0, 1, u64::MAX] {
            for state in [
                OutboundState::Independent,
                OutboundState::Reverse(1),
                OutboundState::Link(u64::MAX),
                OutboundState::Discovery(u64::MAX),
            ] {
                let lifetime = OutboundLifetime {
                    enqueued_ms: 10,
                    expires_ms: 20,
                    path,
                    state,
                };
                let token = lifetime.to_token();
                assert_eq!(OutboundLifetime::from_token(&token), Some(lifetime));
                for idx in (6..8).chain(40..88) {
                    let mut invalid = token;
                    invalid[idx] = 1;
                    assert!(
                        OutboundLifetime::from_token(&invalid).is_none(),
                        "reserved byte {idx}"
                    );
                }
            }
        }
        let good = OutboundLifetime {
            enqueued_ms: 10,
            expires_ms: 20,
            path: 1,
            state: OutboundState::Reverse(1),
        }
        .to_token();
        for (idx, value) in [(3, 1), (4, 2), (4, 0), (5, 4), (5, 0)] {
            let mut invalid = good;
            invalid[idx] = value;
            assert!(OutboundLifetime::from_token(&invalid).is_none());
        }
        for field in [24..32, 32..40] {
            let mut invalid = good;
            invalid[field].fill(0);
            assert!(OutboundLifetime::from_token(&invalid).is_none());
        }
        for expiry in [9u64, 120_011] {
            let mut invalid = good;
            invalid[16..24].copy_from_slice(&expiry.to_le_bytes());
            assert!(OutboundLifetime::from_token(&invalid).is_none());
        }
    }
    #[test]
    fn general_link_radio_ifac_boundary_preserves_fitting_non_link_traffic() {
        for size in 0..=64 {
            let mut config = SMALL;
            if size > 0 {
                config.ifac = Some(crate::config::IfacConfig {
                    key: [0x11; 64],
                    size,
                });
            }
            let mut n = SmallNode::new(config, TRANSPORT_ID).unwrap();
            let tag = usize::from(size);
            let clear = 500usize.min(508 - tag);
            assert_eq!(n.require_link_capacity(IFACE).is_ok(), size <= 8);
            let data = h2_data([0x55; 16], b"fitting non-Link packet");
            assert!(n.enqueue(IFACE, data, OutboundReason::TransportForward));
            let frame = n.take_queued().unwrap();
            assert_eq!(frame.packet.len(), data.len() + tag);
            let request = link_request([0x66; 16], 0);
            let mut wire = WireBuffer::new();
            if size > 0 {
                ifac_sign_into(request.as_slice(), &[0x11; 64], size, &mut wire).unwrap();
            } else {
                wire.extend_from_slice(request.as_slice()).unwrap();
            }
            let hashes = n.packet_hashes;
            let result = n.ingest(wire.as_slice(), RxMeta::new(IFACE), 1000);
            if size > 8 {
                assert_eq!(
                    result,
                    Err(TransportError::LinkCapacityUnavailable {
                        interface_id: IFACE,
                        clear_mtu: clear,
                        required: 500
                    })
                );
                assert_eq!(n.packet_hashes, hashes);
                assert_eq!(n.outbound_len(), 0);
            } else {
                assert!(result.is_ok());
            }
        }
    }
    #[test]
    fn capacity_revisions_retire_links_and_reject_stale_host_updates() {
        let mut n = node();
        assert!(n.update_interface(IFACE, 7, InterfaceMode::Full, 1000, true, false));
        let ann = signed_announce([0x71; 32], "lxmf.delivery", b"receiver");
        n.ingest(ann.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        while n.take_queued().is_some() {}
        let request = link_request(ann.destination_hash, 0);
        let id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        n.ingest(request.as_slice(), RxMeta::new(9), 1100).unwrap();
        assert!(n.links.get(&id, 1100).is_some());
        assert!(!n.update_interface_packet_capacity(IFACE, 6, 499));
        assert!(n.links.get(&id, 1100).is_some());
        assert!(n.update_interface_packet_capacity(IFACE, 7, 499));
        assert!(n.links.get(&id, 1100).is_none());
        assert!(n.take_queued().is_none());
        assert!(n.update_interface_packet_capacity(IFACE, 7, 500));
        n.ingest(request.as_slice(), RxMeta::new(9), 1200).unwrap();
        assert!(n.links.get(&id, 1200).is_some());
        // A reconnect keeps the Link (trusted keeps the owner); stale host updates still fail.
        assert!(n.update_interface(IFACE, 8, InterfaceMode::Full, 1000, true, false));
        assert!(n.links.get(&id, 1200).is_some());
        assert!(!n.update_interface_packet_capacity(IFACE, 7, 444));
        assert_eq!(n.interface_clear_mtu(IFACE), 500);
    }

    #[test]
    fn reconnect_keeps_routes_and_replacement_drops_them() {
        let learn = |n: &mut SmallNode, now: u64| {
            assert!(n.update_interface(IFACE, 7, InterfaceMode::Full, 1000, true, false));
            assert!(n.update_interface_packet_capacity(IFACE, 7, 500));
            let ann = signed_announce([0x71; 32], "lxmf.delivery", b"receiver");
            n.ingest(ann.raw.as_slice(), RxMeta::new(IFACE), now)
                .unwrap();
            while n.take_queued().is_some() {}
            let request = link_request(ann.destination_hash, 0);
            let link = link_id_from_raw(request.as_slice(), HeaderType::Header2);
            n.ingest(request.as_slice(), RxMeta::new(9), now).unwrap();
            n.reverse.insert(
                ReverseEntry {
                    proof_hash: [0x55; 16],
                    receiving_interface: 9,
                    outbound_interface: IFACE,
                    expires_ms: now + 60_000,
                },
                now,
            );
            let request = path_request([0x66; 16], [0x67; 16]);
            assert_eq!(
                n.ingest(request.as_slice(), RxMeta::new(IFACE), now)
                    .unwrap(),
                IngestAction::ForwardedPathRequest
            );
            while n.take_queued().is_some() {}
            (ann.destination_hash, link)
        };
        let routes = |n: &SmallNode, destination: &Hash16, link: &Hash16, now: u64| {
            [
                n.path(destination, now).is_some(),
                n.links.get(link, now).is_some(),
                n.reverse.get(&[0x55; 16], now).is_some(),
                n.discoveries
                    .entries
                    .iter()
                    .any(|entry| entry.requesters != 0),
            ]
        };

        let mut n = node();
        let (destination, link) = learn(&mut n, 1000);
        assert_eq!(routes(&n, &destination, &link, 1100), [true; 4]);
        assert!(n.update_interface(IFACE, 7, InterfaceMode::Full, 1000, false, false));
        assert!(n.update_interface(IFACE, 8, InterfaceMode::Full, 1000, true, false));
        assert_eq!(routes(&n, &destination, &link, 1100), [true; 4]);

        n.retire_replaced_interface(IFACE);
        assert_eq!(routes(&n, &destination, &link, 1100), [false; 4]);
        assert!(n.interface_slot(IFACE).is_none());

        let mut n = node();
        let (destination, link) = learn(&mut n, 1000);
        assert!(n.update_interface(IFACE, 7, InterfaceMode::Roaming, 1000, true, false));
        assert_eq!(routes(&n, &destination, &link, 1100), [false; 4]);
    }

    #[test]
    fn checked_transit_clamps_only_default_requests_without_changing_link_id() {
        for mode in 0..=7 {
            for mtu in [0, 499, 500, 501, 0x1fffff] {
                let mut n = node();
                let ann = signed_announce([0x71; 32], "lxmf.delivery", b"receiver");
                n.ingest(ann.raw.as_slice(), RxMeta::new(IFACE), 1000)
                    .unwrap();
                while n.take_queued().is_some() {}
                let mut request = link_request(ann.destination_hash, 0);
                request
                    .extend_from_slice(&crate::link::SignallingData::new(mode, mtu).pack())
                    .unwrap();
                let id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
                let before = n.packet_hashes;
                let result = n.ingest(request.as_slice(), RxMeta::new(9), 1100);
                if mode != 1 && mtu > 500 {
                    assert!(result.is_err());
                    assert!(n.links.get(&id, 1100).is_none());
                    assert_eq!(n.outbound_len(), 0);
                    assert_eq!(n.packet_hashes, before);
                } else {
                    assert_eq!(result, Ok(IngestAction::ForwardedTransport));
                    let forwarded = n.take_queued().unwrap();
                    let view = PacketView::parse(forwarded.packet.as_slice()).unwrap();
                    assert_eq!(
                        link_id_from_raw(
                            forwarded.packet.as_slice(),
                            view.header.flags.header_type
                        ),
                        id
                    );
                    assert_eq!(view.payload.len(), if mode == 1 { 64 } else { 67 });
                    if mode != 1 {
                        assert_eq!(
                            &view.payload[64..],
                            &request.as_slice()[request.len() - 3..]
                        );
                    }
                    let pending = *n.links.get(&id, 1100).unwrap();
                    assert_eq!(pending.requested_mode, mode);
                    assert_eq!(pending.accepted_mtu_ceiling, 500);
                    // Same ID with a different suffix cannot replace ownership/deadline.
                    let _ = n.ingest(request.as_slice(), RxMeta::new(9), 1200);
                    assert_eq!(*n.links.get(&id, 1200).unwrap(), pending);
                    assert!(n.take_queued().is_none());
                }
            }
        }
    }

    #[test]
    fn signed_transit_proof_mode_and_mtu_gate_preserves_pending_owner() {
        let mut n = node();
        let seed = [0x71; 32];
        let ann = signed_announce(seed, "lxmf.delivery", b"receiver");
        n.ingest(ann.raw.as_slice(), RxMeta::new(IFACE), 1000)
            .unwrap();
        while n.take_queued().is_some() {}
        let request = link_request(ann.destination_hash, 0);
        let id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        n.ingest(request.as_slice(), RxMeta::new(9), 1100).unwrap();
        while n.take_queued().is_some() {}
        let pending = *n.links.get(&id, 1100).unwrap();
        for (mode, mtu) in [(0, 500), (7, 500), (1, 501)] {
            let mut proof = lrproof(id, 0, seed);
            let offset = PacketView::parse(proof.as_slice()).unwrap().header.size();
            let trailer = crate::link::SignallingData::new(mode, mtu).pack();
            proof.as_mut_slice()[offset + 96..offset + 99].copy_from_slice(&trailer);
            let signer = SigningKey::from_bytes(&seed);
            let mut signed = Vec::new();
            signed.extend_from_slice(&id);
            signed.extend_from_slice(&proof.as_slice()[offset + 64..offset + 96]);
            signed.extend_from_slice(signer.verifying_key().as_bytes());
            signed.extend_from_slice(&trailer);
            proof.as_mut_slice()[offset..offset + 64]
                .copy_from_slice(&signer.sign(&signed).to_bytes());
            assert_eq!(
                n.ingest(proof.as_slice(), RxMeta::new(IFACE), 1200)
                    .unwrap(),
                IngestAction::Dropped
            );
            assert_eq!(*n.links.get(&id, 1200).unwrap(), pending);
            assert!(n.take_queued().is_none());
        }
        let valid = lrproof(id, 0, seed);
        assert_eq!(
            n.ingest(valid.as_slice(), RxMeta::new(IFACE), 1300)
                .unwrap(),
            IngestAction::ForwardedProof
        );
        assert!(n.links.get(&id, 1300).unwrap().validated);
    }

    type TestRouter = LiteNode<8, 32, 8, 8, 4, 8, 8, 0, 8, Router>;

    fn router(interfaces: &[InterfaceConfig]) -> TestRouter {
        let mut config = MICRO;
        config.table_caps.path_entries = 8;
        config.table_caps.packet_hashes = 32;
        config.table_caps.tx_queue_depth = 8;
        let mut registry = InterfaceRegistry::new();
        for interface in interfaces {
            registry.register(*interface).unwrap();
        }
        TestRouter::new_router(config, TRANSPORT_ID, registry, None).unwrap()
    }

    fn plain(destination_hash: Hash16, payload: &[u8]) -> PacketBuffer {
        build_packet(
            PacketHeader {
                flags: PacketFlags {
                    header_type: HeaderType::Header1,
                    context_flag: false,
                    transport_type: TransportType::Broadcast,
                    destination_type: DestinationType::Plain,
                    packet_type: PacketType::Data,
                },
                hops: 0,
                transport_id: None,
                destination_hash,
                context: PacketContext::None,
            },
            payload,
        )
        .unwrap()
    }

    #[test]
    fn router_local_link_packets_have_no_transit_dependency_and_retire_on_reset() {
        let mut n = router(&[InterfaceConfig::lora_repeater(1, 1000, 4)]);
        let link_id = [0x55; 16];
        assert!(n.register_local_link(link_id));
        assert!(n.send_local(1, lrproof(link_id, 0, [0x71; 32])));
        let held = n
            .poll_tx_for_interface(1)
            .expect("local LRPROOF survives without transit row");
        assert_eq!(held.lifetime.state, OutboundState::Independent);
        assert!(n.router_outbound_is_live(1, held.lifetime, held.target_generation, 1));
        let delivery_identity = n.last_delivery_identity;
        n.reset_in_place(n.config, TRANSPORT_ID).unwrap();
        assert_eq!(n.last_delivery_identity, delivery_identity);
        assert!(!n.router_outbound_is_live(1, held.lifetime, held.target_generation, 1));
        assert!(n.send_local(1, link_packet(link_id, 0, PacketContext::None)));
        assert!(n.poll_tx_for_interface(1).is_some());
        assert!(n.last_delivery_identity > delivery_identity);
    }

    #[test]
    fn transit_lrproof_retains_the_admitted_key_after_path_eviction() {
        let mut n = router(&[
            InterfaceConfig::lora_repeater(1, 1000, 4),
            InterfaceConfig::backbone(2, 100000, 4),
        ]);
        let ann = signed_announce([0x71; 32], "lxmf.delivery", b"receiver");
        n.ingest(ann.raw.as_slice(), RxMeta::new(1), 1000).unwrap();
        assert_eq!(n.known_destination_count(), 0);
        let request = link_request(ann.destination_hash, 0);
        let id = link_id_from_raw(request.as_slice(), HeaderType::Header2);
        assert_eq!(
            n.ingest(request.as_slice(), RxMeta::new(2), 1100),
            Ok(IngestAction::ForwardedTransport)
        );
        let forwarded = n.poll_tx_for_interface(1).unwrap();
        assert_eq!(forwarded.reason, OutboundReason::TransportForward);
        let key = n.links.get(&id, 1100).unwrap().destination_ed25519;
        assert_eq!(
            key,
            Some(
                SigningKey::from_bytes(&ann.signing_seed)
                    .verifying_key()
                    .to_bytes()
            )
        );
        // The bounded path cache can churn during the handshake. No cached path or
        // known-destination row is needed to authenticate the already admitted Link.
        n.paths.clear();
        assert_eq!(
            n.ingest(lrproof(id, 0, [0x72; 32]).as_slice(), RxMeta::new(1), 1200),
            Ok(IngestAction::Dropped)
        );
        assert!(!n.links.get(&id, 1200).unwrap().validated);
        assert!(n.poll_tx_for_interface(2).is_none());
        assert_eq!(
            n.ingest(
                lrproof(id, 0, ann.signing_seed).as_slice(),
                RxMeta::new(1),
                1300
            ),
            Ok(IngestAction::ForwardedProof)
        );
        assert!(n.links.get(&id, 1300).unwrap().validated);
        assert_eq!(
            n.poll_tx_for_interface(2).unwrap().reason,
            OutboundReason::ProofReturn
        );
    }

    #[test]
    fn same_route_reannounce_keeps_held_data_live_but_relearn_does_not() {
        let mut n = router(&[
            InterfaceConfig::lora_repeater(1, 1000, 4),
            InterfaceConfig::backbone(2, 100000, 4),
        ]);
        let ann = signed_announce_rh([0x71; 32], "lxmf.delivery", b"old", [1; 10]);
        n.ingest(ann.raw.as_slice(), RxMeta::new(1), 1000).unwrap();
        assert_eq!(
            n.ingest(
                h2_data(ann.destination_hash, b"held").as_slice(),
                RxMeta::new(2),
                1100
            ),
            Ok(IngestAction::ForwardedTransport)
        );
        let held = n.poll_tx_for_interface(1).unwrap();
        let generation = n.paths.generation(&ann.destination_hash, 1100).unwrap();
        let renewed = signed_announce_rh([0x71; 32], "lxmf.delivery", b"new", [2; 10]);
        n.ingest(renewed.raw.as_slice(), RxMeta::new(1), 1200)
            .unwrap();
        assert_eq!(
            n.paths.generation(&ann.destination_hash, 1200),
            Some(generation)
        );
        assert!(n.router_outbound_is_live(1, held.lifetime, held.target_generation, 1200));
        n.paths.clear();
        n.ingest(renewed.raw.as_slice(), RxMeta::new(1), 1300)
            .unwrap();
        assert_ne!(
            n.paths.generation(&ann.destination_hash, 1300),
            Some(generation)
        );
        assert!(!n.router_outbound_is_live(1, held.lifetime, held.target_generation, 1300));
    }

    #[test]
    fn forwarding_never_renews_the_path() {
        let mut n = router(&[
            InterfaceConfig::lora_repeater(1, 1000, 4),
            InterfaceConfig::backbone(2, 100000, 4),
        ]);
        let ann = signed_announce([0x71; 32], "lxmf.delivery", b"receiver");
        n.ingest(ann.raw.as_slice(), RxMeta::new(1), 1000).unwrap();
        let original = *n.path(&ann.destination_hash, 1000).unwrap();
        n.last_delivery_identity = u64::MAX;
        assert_eq!(
            n.ingest(
                h2_data(ann.destination_hash, b"refused").as_slice(),
                RxMeta::new(2),
                1100
            ),
            Ok(IngestAction::Dropped)
        );
        assert_eq!(*n.path(&ann.destination_hash, 1100).unwrap(), original);
        // Counter exhaustion above is terminal in production. A fresh node is used
        // for successful admission rather than resetting a monotonic counter.
        let mut n = router(&[
            InterfaceConfig::lora_repeater(1, 1000, 4),
            InterfaceConfig::backbone(2, 100000, 4),
        ]);
        n.ingest(ann.raw.as_slice(), RxMeta::new(1), 1000).unwrap();
        assert_eq!(
            n.ingest(
                h2_data(ann.destination_hash, b"admitted").as_slice(),
                RxMeta::new(2),
                1100
            ),
            Ok(IngestAction::ForwardedTransport)
        );
        // Transport.py: forwarding marks use only; it never renews the path.
        assert_eq!(*n.path(&ann.destination_hash, 1100).unwrap(), original);
    }

    #[test]
    fn failed_delivery_proof_admission_restores_original_reverse_generation() {
        let mut n = router(&[
            InterfaceConfig::lora_repeater(1, 1000, 4),
            InterfaceConfig::backbone(2, 100000, 4),
        ]);
        let ann = signed_announce([0x71; 32], "lxmf.delivery", b"receiver");
        n.ingest(ann.raw.as_slice(), RxMeta::new(1), 1000).unwrap();
        let data = h2_data(ann.destination_hash, b"proof undo");
        n.ingest(data.as_slice(), RxMeta::new(2), 1100).unwrap();
        let held = n.poll_tx_for_interface(1).unwrap();
        let hash = truncated_packet_hash(data.as_slice(), HeaderType::Header2);
        let generation = n.reverse.generation(&hash, 1100).unwrap();
        let reverse = *n.reverse.get(&hash, 1100).unwrap();
        n.last_delivery_identity = u64::MAX;
        assert_eq!(
            n.ingest(proof(hash).as_slice(), RxMeta::new(1), 1200),
            Ok(IngestAction::Dropped)
        );
        assert_eq!(n.reverse.generation(&hash, 1200), Some(generation));
        assert_eq!(*n.reverse.get(&hash, 1200).unwrap(), reverse);
        assert!(n.router_outbound_is_live(1, held.lifetime, held.target_generation, 1200));
    }

    #[test]
    fn router_plain_sink_captures_ifac_payload_without_accounting_or_bridge() {
        let key = [0x63; 64];
        let mut radio = InterfaceConfig::lora_repeater(1, 1000, 4);
        radio.ifac = Some(IfacConfig { key, size: 8 });
        let mut n = router(&[radio, InterfaceConfig::local_client(2, 100000, 4)]);
        n.config.transport_enabled = false;
        let destination = [0x51; 16];
        n.set_local_plain_sink(Some(destination));
        let packet = plain(destination, b"opaque local payload");
        let mut wire = WireBuffer::new();
        ifac_sign_into(packet.as_slice(), &key, 8, &mut wire).unwrap();
        let mut capture = PacketBuffer::new();
        for _ in 0..2 {
            assert_eq!(
                n.ingest_endpoint(wire.as_slice(), RxMeta::new(1), 1000, &mut capture),
                Ok(IngestAction::LocalPlain)
            );
            assert_eq!(capture.as_slice(), b"opaque local payload");
        }
        assert_eq!(n.stats(), TransportStats::default());
        assert_eq!(n.packet_hashes, PacketHashTable::new());
        assert_eq!(n.outbound_len(), 0);
        assert_eq!(
            n.ingest(wire.as_slice(), RxMeta::new(1), 1000),
            Ok(IngestAction::Dropped)
        );
        assert_eq!(n.stats(), TransportStats::default());
        let mut relayed = packet;
        relayed.as_mut_slice()[1] = 1;
        ifac_sign_into(relayed.as_slice(), &key, 8, &mut wire).unwrap();
        assert_eq!(
            n.ingest_endpoint(wire.as_slice(), RxMeta::new(1), 1100, &mut capture),
            Ok(IngestAction::Dropped)
        );
        assert_eq!(
            n.outbound_len(),
            0,
            "a relayed sink packet cannot bridge to local clients"
        );
    }

    #[test]
    fn router_local_capture_preserves_hops_and_path_request_dedup() {
        let mut n = router(&[InterfaceConfig::lora_repeater(1, 1000, 4)]);
        let own = [0x51; 16];
        assert!(n.register_local_destination(own));
        let mut capture = PacketBuffer::new();
        let request = link_request(own, 1);
        assert_eq!(
            n.ingest_endpoint(request.as_slice(), RxMeta::new(1), 1000, &mut capture),
            Ok(IngestAction::LocalEndpoint)
        );
        assert_eq!(
            PacketView::parse(capture.as_slice()).unwrap().header.hops,
            2
        );
        let invalid_destination_type = retyped(request, DestinationType::Plain, 0);
        assert_ne!(
            n.ingest_endpoint(
                invalid_destination_type.as_slice(),
                RxMeta::new(1),
                1050,
                &mut capture
            ),
            Ok(IngestAction::LocalEndpoint)
        );
        let request = path_request(own, [0x52; 16]);
        assert_eq!(
            n.ingest_endpoint(request.as_slice(), RxMeta::new(1), 1100, &mut capture),
            Ok(IngestAction::LocalEndpoint)
        );
        assert_eq!(
            n.ingest_endpoint(request.as_slice(), RxMeta::new(1), 1200, &mut capture),
            Ok(IngestAction::Duplicate)
        );
        assert_eq!(n.outbound_len(), 0);
    }

    #[test]
    fn router_single_radio_discovery_and_ifac_fanout_are_explicit() {
        let mut repeater = InterfaceConfig::lora_repeater(1, 1000, 4);
        repeater.ifac = Some(IfacConfig {
            key: [0x11; 64],
            size: 8,
        });
        let mut peer = InterfaceConfig::backbone(2, 100000, 4);
        peer.ifac = Some(IfacConfig {
            key: [0x22; 64],
            size: 16,
        });
        let mut n = router(&[repeater, peer]);
        let request = path_request([0x61; 16], [0x62; 16]);
        let mut input = WireBuffer::new();
        ifac_sign_into(request.as_slice(), &[0x11; 64], 8, &mut input).unwrap();
        assert_eq!(
            n.ingest(input.as_slice(), RxMeta::new(1), 1000),
            Ok(IngestAction::ForwardedPathRequest)
        );
        let mut clear = PacketBuffer::new();
        for (id, key, size) in [(1, [0x11; 64], 8), (2, [0x22; 64], 16)] {
            let frame = n.poll_tx_for_interface(id).unwrap();
            assert_eq!(frame.reason, OutboundReason::PathRequestForward);
            assert_eq!(frame.lifetime.expires_ms, 16000);
            ifac_verify_into(frame.packet.as_slice(), &key, size, &mut clear).unwrap();
            assert_eq!(
                PacketView::parse(clear.as_slice())
                    .unwrap()
                    .header
                    .destination_hash,
                path_request_destination()
            );
        }
        let mut n = router(&[InterfaceConfig::lora(1, 1000, 4)]);
        assert_eq!(
            n.ingest(request.as_slice(), RxMeta::new(1), 1000),
            Ok(IngestAction::Dropped)
        );
        assert_eq!(n.outbound_len(), 0);
        assert_eq!(
            n.request_path(&[0x71; 16], &[0x72; 16], 9, 1000),
            Err(TransportError::UnknownInterface)
        );
    }

    #[test]
    fn router_queue_is_per_interface_and_prefers_ungated_traffic() {
        let mut n = router(&[
            InterfaceConfig::lora_repeater(1, 1000, 2),
            InterfaceConfig::backbone(2, 100000, 2),
        ]);
        let packet = plain([0x51; 16], b"queue");
        assert!(n.enqueue(1, packet, OutboundReason::AnnounceRebroadcast));
        assert!(n.send_local(1, packet));
        assert_eq!(
            n.poll_tx_for_interface(1).unwrap().reason,
            OutboundReason::Local
        );
        assert!(n.send_local(1, packet));
        assert!(n.send_local(1, packet));
        assert_eq!(n.outbound_len_for_interface(1), 2);
        assert!(!n.enqueue(1, packet, OutboundReason::AnnounceRebroadcast));
        assert!(n.send_local(2, packet));
        n.last_delivery_identity = u64::MAX;
        let queue_before = n.outbound;
        assert!(!n.send_local(1, packet));
        assert_eq!(
            n.outbound, queue_before,
            "counter exhaustion cannot evict a queued row"
        );
        let held = n.poll_tx_for_interface(2).unwrap();
        n.set_interface_online(2, false).unwrap();
        n.set_interface_online(2, true).unwrap();
        assert!(!n.router_outbound_is_live(2, held.lifetime, held.target_generation, 1));
    }

    #[test]
    fn router_header_growth_checks_each_ifac_wire_budget() {
        let mut radio = InterfaceConfig::lora_repeater(1, 1000, 4);
        radio.ifac = Some(IfacConfig {
            key: [0x73; 64],
            size: 64,
        });
        let mut n = router(&[radio, InterfaceConfig::backbone(2, 100000, 4)]);
        let ann = signed_announce([0x71; 32], "lxmf.delivery", &[0x51; 262]);
        assert_eq!(ann.raw.len(), 429);
        n.ingest(ann.raw.as_slice(), RxMeta::new(2), 1000).unwrap();
        n.tick(2000);
        assert!(n.poll_tx_for_interface(1).is_none());
        assert_eq!(n.router_stats().mtu_dropped, 1);
        assert_eq!(n.stats().outbound_dropped, 1);
    }

    #[test]
    fn endpoint_local_pool_and_announce_actions_are_unchanged() {
        assert_eq!(core::mem::size_of::<<Endpoint as Model>::Local>(), 68);
        let mut node = SmallNode::new(SMALL, TRANSPORT_ID).unwrap();
        // The four shared slots still take Links alone; there is no separate Link cap.
        for i in 0..ENDPOINT_LOCAL_SLOTS as u8 {
            assert!(node.register_local_link([i; 16]));
        }
        assert!(!node.register_local_link([0xEE; 16]));
        assert!(!node.register_local_destination([0xDD; 16]));
        node.clear_local();
        assert!(node.register_own_destination([0x01; 16]));
        assert!(node.register_own_destination([0x02; 16]));
        assert_eq!(node.own_destinations().count(), 2);
        // No watch list exists on an endpoint: announces keep their ordinary actions.
        let ann = signed_announce([0x31u8; 32], "lxmf.delivery", b"peer");
        let mut endpoint = PacketBuffer::new();
        let action = node
            .ingest_endpoint(ann.raw.as_slice(), RxMeta::new(IFACE), 1000, &mut endpoint)
            .unwrap();
        assert!(matches!(
            action,
            IngestAction::LearnedAnnounce | IngestAction::ScheduledAnnounce
        ));
        assert!(endpoint.as_slice().is_empty());
    }

    #[test]
    fn endpoint_layout_and_transit_key_storage_remain_bounded() {
        assert_eq!(core::mem::size_of::<MicroNode>(), 33744);
        assert_eq!(core::mem::size_of::<SmallNode>(), 220440);
        assert_eq!(core::mem::size_of::<LinkEntry>(), 88);
        type ConstrainedRouter = LiteNode<16, 64, 16, 8, 4, 16, 8, 0, 4, Router>;
        type PsramRouter = LiteNode<128, 512, 32, 32, 16, 64, 16, 0, 16, Router>;
        if cfg!(target_pointer_width = "64") {
            assert_eq!(core::mem::size_of::<ConstrainedRouter>(), 39968);
            assert_eq!(core::mem::size_of::<PsramRouter>(), 106968);
        } else if cfg!(target_pointer_width = "32") {
            assert_eq!(core::mem::size_of::<ConstrainedRouter>(), 39592);
            assert_eq!(core::mem::size_of::<PsramRouter>(), 106304);
        }
    }

    #[test]
    fn router_interface_generation_exhaustion_is_transactional() {
        let mut n = router(&[InterfaceConfig::lora_repeater(1, 1000, 4)]);
        assert!(n.send_local(1, plain([0x51; 16], b"queued")));
        n.interfaces.last_generation = u64::MAX;
        let before = n.clone();
        assert_eq!(
            n.register_interface(InterfaceConfig::backbone(2, 100000, 4)),
            Err(ConfigError::InterfaceGenerationExhausted)
        );
        assert_eq!(n, before);
        assert_eq!(
            n.reset_in_place(n.config, [0x77; 16]),
            Err(TransportError::InvalidConfig)
        );
        assert_eq!(n, before);
        let mut invalid = n.config;
        invalid.table_caps.path_entries = 0;
        assert_eq!(
            n.reset_in_place(invalid, [0x77; 16]),
            Err(TransportError::InvalidConfig)
        );
        assert_eq!(n, before);
    }

    #[test]
    fn internal_mode_recursively_discovers_unknown_paths() {
        // Trusted actor/mod.rs mode_discovers_unknown_paths includes Internal.
        let mut source = InterfaceConfig::network_peer(1, 100000, 4);
        source.mode = InterfaceMode::Internal;
        let mut n = router(&[source, InterfaceConfig::lora_repeater(2, 1000, 4)]);
        assert_eq!(
            n.ingest(
                path_request([0x61; 16], [0x62; 16]).as_slice(),
                RxMeta::new(1),
                1000
            ),
            Ok(IngestAction::ForwardedPathRequest)
        );
        assert_eq!(
            n.poll_tx_for_interface(2).unwrap().reason,
            OutboundReason::PathRequestForward
        );
    }

    #[test]
    fn a_found_path_answers_a_roaming_requester_on_the_arrival_interface() {
        // Transport.py answers every waiting requester, roaming radios included.
        let mut radio = InterfaceConfig::lora_repeater(1, 1000, 4);
        radio.mode = InterfaceMode::Roaming;
        let mut n = router(&[radio, InterfaceConfig::network_peer(2, 100000, 4)]);
        let announce = signed_announce([0x63; 32], "lxmf.delivery", b"roam");
        assert_eq!(
            n.ingest(
                path_request(announce.destination_hash, [0x64; 16]).as_slice(),
                RxMeta::with_mode(1, InterfaceMode::Roaming),
                1000
            ),
            Ok(IngestAction::ForwardedPathRequest)
        );
        while n.poll_tx_for_interface(2).is_some() {}
        n.ingest(
            announce.raw.as_slice(),
            RxMeta::with_mode(1, InterfaceMode::Roaming),
            1100,
        )
        .unwrap();
        assert!(
            core::iter::from_fn(|| n.poll_tx_for_interface(1))
                .any(|out| out.reason == OutboundReason::PathResponse)
        );
    }
}

#[cfg(test)]
mod retained_queue_tests {
    use super::*;
    type Node = LiteNode<4, 8, 2, 2, 2, 2, 4>;
    fn node() -> Node {
        Node::new_const(LiteConfig::ESP32_LORA_TRANSPORT_SMALL, [0; 16])
    }
    fn enqueue(node: &mut Node, marker: u8, reason: OutboundReason, interface: u8) -> u64 {
        assert!(node.enqueue(
            interface,
            PacketBuffer::from_slice(&[marker]).unwrap(),
            reason
        ));
        node.last_delivery_identity
    }
    const GENERATIONS: [u32; 7] = [11, 12, 13, 14, 15, 16, 17];

    #[test]
    fn every_reason_keeps_existing_fanout_selection() {
        for (reason, interface, mask) in [
            (OutboundReason::PathRequest, 2, 0x7f),
            (OutboundReason::PathRequestForward, 2, 0x7b),
            (OutboundReason::AnnounceRebroadcast, 2, 0x7b),
            (OutboundReason::PathResponse, 2, 0x04),
            (OutboundReason::TransportForward, 2, 0x04),
            (OutboundReason::ProofReturn, 2, 0x04),
            (OutboundReason::ProofReturn, 255, 0),
        ] {
            let mut n = node();
            enqueue(&mut n, 42, reason, interface);
            let selected = n.retained_outbound_select(0, 0, GENERATIONS);
            assert_eq!(selected.map_or(0, |q| q.delivery.pending_targets), mask);
        }
    }

    #[test]
    fn healthy_target_advances_without_losing_refused_copy_or_renewing_birth() {
        let mut n = node();
        n.clock_ms = 100;
        let first = enqueue(&mut n, 1, OutboundReason::PathRequest, 0);
        n.clock_ms = 101;
        let second = enqueue(&mut n, 2, OutboundReason::PathRequest, 0);
        let a = *n
            .retained_outbound_select(0, 0, [11, 12, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(a.delivery.identity, first);
        assert!(n.retained_outbound_ack(first, 2));
        let b = *n
            .retained_outbound_select(0, 1, [11, 12, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(b.delivery.identity, second);
        assert!(n.retained_outbound_ack(second, 2));
        assert_eq!(n.outbound_len(), 2);
        assert!(
            n.retained_outbound_select(0, 1, [11, 12, 0, 0, 0, 0, 0])
                .is_none()
        );
        n.clock_ms = 500;
        let remaining = *n
            .retained_outbound_select(0, 0, [11, 12, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(remaining.frame, a.frame);
        assert_eq!(remaining.delivery.pending_targets, 1);
        assert_eq!(
            remaining.delivery.interface_generations,
            a.delivery.interface_generations
        );
        assert!(n.retained_outbound_take(first)); // transfer metadata, not fresh fanout
        assert!(!n.retained_outbound_ack(first, 1));
        assert_eq!(n.outbound_len(), 1);
    }

    #[test]
    fn retirement_before_first_peek_cannot_bind_replacement_interface() {
        let mut n = node();
        let old = enqueue(&mut n, 1, OutboundReason::PathRequest, 0);
        n.retained_outbound_retire_interface(1);
        let new = enqueue(&mut n, 2, OutboundReason::PathRequest, 0);
        let a = *n
            .retained_outbound_select(0, 0, [11, 99, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(a.delivery.identity, old);
        assert_eq!(a.delivery.pending_targets, 1);
        let b = *n
            .retained_outbound_select(old, 0, [11, 99, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(b.delivery.identity, new);
        assert_eq!(b.delivery.pending_targets, 3);
        n.retained_outbound_retire_interface(0);
        let b = *n
            .retained_outbound_select(0, 0, [44, 99, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(b.delivery.identity, new);
        assert_eq!(b.delivery.pending_targets, 2);
        // A generation change detected at select also retires rather than rebinds.
        assert!(
            n.retained_outbound_select(0, 0, [44, 100, 0, 0, 0, 0, 0])
                .is_none()
        );
    }

    #[test]
    fn overflow_and_compaction_cannot_acknowledge_a_reused_slot() {
        let mut n = node();
        let first = enqueue(&mut n, 1, OutboundReason::PathRequest, 0);
        let old = *n.retained_outbound_select(0, 0, GENERATIONS).unwrap();
        assert_eq!(first, old.delivery.identity);
        for marker in 2..=5 {
            enqueue(&mut n, marker, OutboundReason::PathRequest, 0);
        }
        assert_eq!(n.outbound_len(), 4);
        assert_eq!(n.stats.outbound_dropped, 1);
        assert!(!n.retained_outbound_ack(first, 0x7f));
        let second = n
            .retained_outbound_select(0, 0, GENERATIONS)
            .unwrap()
            .delivery
            .identity;
        assert!(second > first);
        assert!(n.retained_outbound_ack(second, 0x7f));
        assert!(!n.retained_outbound_ack(second, 0x7f));
        assert_eq!(n.outbound_len(), 3);
        let third = n
            .retained_outbound_select(0, 0, GENERATIONS)
            .unwrap()
            .delivery
            .identity;
        assert!(third > second);
    }

    #[test]
    fn terminal_target_retirement_is_counted_once_but_acknowledgment_is_not() {
        let mut n = node();
        enqueue(&mut n, 1, OutboundReason::PathRequest, 0);
        assert!(n.retained_outbound_select(0, 0, [0; 7]).is_none());
        assert_eq!(n.stats.outbound_dropped, 1);
        assert!(n.retained_outbound_select(0, 0, [0; 7]).is_none());
        assert_eq!(n.stats.outbound_dropped, 1);

        enqueue(&mut n, 2, OutboundReason::PathRequest, 0);
        n.retained_outbound_select(0, 0, [11, 0, 0, 0, 0, 0, 0]);
        n.retained_outbound_retire_interface(0);
        assert!(n.retained_outbound_select(0, 0, GENERATIONS).is_none());
        assert_eq!(n.stats.outbound_dropped, 2);

        let sent = enqueue(&mut n, 3, OutboundReason::PathRequest, 0);
        n.retained_outbound_select(0, 0, GENERATIONS);
        assert!(n.retained_outbound_ack(sent, 0x7f));
        assert!(n.retained_outbound_select(0, 0, GENERATIONS).is_none());
        assert_eq!(n.stats.outbound_dropped, 2);

        enqueue(&mut n, 4, OutboundReason::PathRequest, 0);
        n.retained_outbound_select(0, 0, [11, 0, 0, 0, 0, 0, 0]);
        assert!(
            n.retained_outbound_select(0, 0, [12, 0, 0, 0, 0, 0, 0])
                .is_none()
        );
        assert_eq!(n.stats.outbound_dropped, 3);
    }

    #[test]
    fn exclusive_expiry_prunes_all_rows_even_behind_blocked_work() {
        let mut n = node();
        n.clock_ms = 100;
        enqueue(&mut n, 1, OutboundReason::PathRequest, 0);
        n.clock_ms = 101;
        enqueue(&mut n, 2, OutboundReason::PathRequest, 0);
        n.retained_outbound_select(0, 0, GENERATIONS);
        n.clock_ms = 120100;
        let q = n.retained_outbound_select(0, 0, GENERATIONS).unwrap();
        assert_eq!(q.frame.packet.as_slice(), &[2]);
        assert_eq!(q.frame.lifetime.enqueued_ms, 101);
        n.clock_ms = 120101;
        assert!(n.retained_outbound_select(0, 0x7f, GENERATIONS).is_none());
        assert_eq!(n.outbound_len(), 0);
        assert_eq!(n.stats.outbound_expired, 2);
    }

    #[test]
    fn checked_identity_exhaustion_never_restarts_after_emptying() {
        let mut n = node();
        n.last_delivery_identity = u64::MAX - 1;
        let last = enqueue(&mut n, 1, OutboundReason::PathRequest, 0);
        assert_eq!(last, u64::MAX);
        n.retained_outbound_select(0, 0, GENERATIONS);
        assert!(n.retained_outbound_ack(last, 0x7f));
        assert!(!n.enqueue(
            0,
            PacketBuffer::from_slice(&[2]).unwrap(),
            OutboundReason::PathRequest
        ));
        assert_eq!(n.outbound_len(), 0);
        assert_eq!(n.stats.queued_outbound, 1);
        assert_eq!(n.last_delivery_identity, u64::MAX);
    }

    #[test]
    #[allow(deprecated)] // Explicit compatibility contract until the Rust method is removed.
    fn legacy_poll_is_unchanged_until_exclusive_retained_mode() {
        let mut n = node();
        enqueue(&mut n, 1, OutboundReason::PathRequest, 0);
        let frame: OutboundFrame = n.poll_tx().unwrap();
        assert_eq!(frame.packet.as_slice(), &[1]);
        let identity = enqueue(&mut n, 2, OutboundReason::PathRequest, 0);
        n.retained_outbound_select(0, 0, GENERATIONS);
        assert!(n.retained_outbound_ack(identity, 1));
        assert!(n.poll_tx().is_none());
        assert!(n.outbound_peek_len().is_none());
        assert_eq!(n.outbound_len(), 1);
    }
}
