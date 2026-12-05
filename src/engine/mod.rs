pub mod enrich;
pub mod icmp_unix;
pub mod icmp_win;
pub mod probe;

use crate::engine::enrich::enrich_host;
use crate::engine::probe::{hybrid_probe, icmp_only_probe, icmp_mode_label, read_arp_table, tcp_rtt_probe};
use crate::model::{CompiledProfile, EngineSnapshot, HostStatus, HostTelemetry, ProbeMethod};
use crate::oui::lookup_vendor;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

/// Lowest accepted live-pulse interval; smaller config values (including 0) are raised to this.
const MIN_LIVE_INTERVAL_MS: u64 = 250;
/// Turbo pulse interval for the host currently inspected in the UI.
const TURBO_INTERVAL: Duration = Duration::from_millis(250);
/// Upper bound for the backed-off live interval of Down hosts.
const MAX_LIVE_BACKOFF: Duration = Duration::from_secs(30);
/// Safety net: a live/turbo probe whose outcome never arrived (e.g. a worker panicked) stops
/// blocking its host after this long.
const IN_FLIGHT_EXPIRY: Duration = Duration::from_secs(60);
/// Reachable hosts are re-enriched (hostname, open ports) once their last enrichment is older
/// than this, so names and services do not stay frozen at first discovery.
const RE_ENRICH_AFTER: Duration = Duration::from_secs(30 * 60);
/// How often the OS ARP table is re-read for MAC / vendor discovery.
const ARP_REFRESH_EVERY: Duration = Duration::from_secs(4);

/// Runtime-adjustable engine settings (mirrors the corresponding `AppConfig` fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineSettings {
    pub live_interval_ms: u64,
    /// Period of the background discovery sweep; 0 disables it.
    pub background_sweep_secs: u64,
    /// Probe signature TCP ports during enrichment.
    pub service_scan: bool,
    /// Phase B of a sweep: TCP connect fallback on addresses that did not answer ICMP.
    pub tcp_sweep_fallback: bool,
}

impl EngineSettings {
    pub fn from_config(cfg: &crate::model::AppConfig) -> Self {
        Self {
            live_interval_ms: cfg.live_interval_ms,
            background_sweep_secs: cfg.background_sweep_secs,
            service_scan: cfg.service_scan,
            tcp_sweep_fallback: cfg.tcp_sweep_fallback,
        }
    }
}

#[derive(Debug)]
pub enum EngineCommand {
    LoadProfile(CompiledProfile),
    TriggerSweep,
    SetPaused(bool),
    SetFocusedHost(Option<IpAddr>),
    UpdateSettings(EngineSettings),
    Shutdown,
}

pub struct EngineHandle {
    tx: mpsc::Sender<EngineCommand>,
    pub snapshot: Arc<RwLock<EngineSnapshot>>,
    alive: Arc<AtomicBool>,
}

impl EngineHandle {
    /// Start the coordinator thread with the given profile and settings.
    pub fn spawn(initial: CompiledProfile, settings: EngineSettings) -> Self {
        let (tx, rx) = mpsc::channel::<EngineCommand>();
        let alive = Arc::new(AtomicBool::new(true));
        let mut initial_snap = build_snapshot_from_compiled(&initial);
        initial_snap.icmp_mode_label = icmp_mode_label();
        initial_snap.service_scan = settings.service_scan;
        let snapshot = Arc::new(RwLock::new(initial_snap));

        let snap_clone = Arc::clone(&snapshot);
        let alive_clone = Arc::clone(&alive);

        thread::Builder::new()
            .name("sling-coordinator".into())
            .spawn(move || {
                run_coordinator(rx, snap_clone, alive_clone, initial, settings);
            })
            .expect("failed to spawn coordinator thread");

        Self {
            tx,
            snapshot,
            alive,
        }
    }

    pub fn send(&self, cmd: EngineCommand) {
        let _ = self.tx.send(cmd);
    }

    pub fn shutdown(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let _ = self.tx.send(EngineCommand::Shutdown);
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn effective_live_interval_ms(configured: u64) -> u64 {
    configured.max(MIN_LIVE_INTERVAL_MS)
}

fn build_snapshot_from_compiled(compiled: &CompiledProfile) -> EngineSnapshot {
    let mut hosts = HashMap::with_capacity(compiled.targets.len());
    let mut host_order = Vec::with_capacity(compiled.targets.len());
    for entry in &compiled.targets {
        hosts.insert(entry.ip, HostTelemetry::from_entry(entry));
        host_order.push(entry.ip);
    }
    EngineSnapshot {
        profile_id: compiled.profile_id.clone(),
        total_targets: compiled.targets.len(),
        alive_count: 0,
        degraded_count: 0,
        down_count: 0,
        median_rtt_ms: None,
        sweep_in_progress: false,
        sweep_progress: 0.0,
        probes_per_sec: 0.0,
        paused: false,
        icmp_mode_label: icmp_mode_label(),
        hosts,
        host_order,
        wafers: compiled.wafers.clone(),
        endpoint_groups: compiled.endpoint_groups.clone(),
        group_meta: compiled.group_meta.clone(),
        service_scan: true, // set from the engine config by the caller
    }
}

#[derive(Debug, Clone)]
struct ProbeJob {
    generation: u64,
    ip: IpAddr,
    kind: JobKind,
    /// Sweep this job belongs to (sweep kinds only; 0 otherwise).
    sweep_id: u64,
    /// In-flight ticket issued by `LiveScheduler` (live/turbo kinds only; 0 otherwise).
    ticket: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobKind {
    /// Phase A fast blitz during CIDR sweep: ICMP only (220ms) for instant radar pop-in
    SweepIcmpBlitz,
    /// Phase B sweep fallback on silent IPs: quick TCP connect on 443/80/22/445
    SweepTcpFallback,
    /// Tier 1 continuous live ping on active hosts & explicit endpoints
    LivePulse,
    /// High-frequency turbo ping for the currently inspected host
    FocusedTurbo,
}

impl JobKind {
    fn is_sweep(self) -> bool {
        matches!(self, JobKind::SweepIcmpBlitz | JobKind::SweepTcpFallback)
    }
}

/// Storage behind a `WorkQueue`: decides the order in which queued jobs are handed out.
trait Backlog: Default {
    type Item;
    fn next(&mut self) -> Option<Self::Item>;
    fn clear(&mut self);
}

/// Plain FIFO (enrichment jobs).
impl<T> Backlog for VecDeque<T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        self.pop_front()
    }
    fn clear(&mut self) {
        VecDeque::clear(self)
    }
}

/// Probe jobs in three lanes so one kind of work cannot starve another:
///
/// - `urgent`: the inspected host's turbo pulse and the first pulse of explicit endpoints;
///   always served first (at most a handful of jobs at a time).
/// - `live` and `sweep`: served alternately while both have work, so a large profile's live
///   pulses (which can each hold a worker for over a second on a down host) never stall a
///   discovery sweep, and a sweep never stalls live monitoring.
#[derive(Debug, Default)]
struct ProbeLanes {
    urgent: VecDeque<ProbeJob>,
    live: VecDeque<ProbeJob>,
    sweep: VecDeque<ProbeJob>,
    sweep_turn: bool,
}

impl ProbeLanes {
    fn lane_mut(&mut self, lane: Lane) -> &mut VecDeque<ProbeJob> {
        match lane {
            Lane::Urgent => &mut self.urgent,
            Lane::Live => &mut self.live,
            Lane::Sweep => &mut self.sweep,
        }
    }
}

impl Backlog for ProbeLanes {
    type Item = ProbeJob;
    fn next(&mut self) -> Option<ProbeJob> {
        if let Some(job) = self.urgent.pop_front() {
            return Some(job);
        }
        let take_sweep = !self.sweep.is_empty() && (self.sweep_turn || self.live.is_empty());
        let job = if take_sweep {
            self.sweep.pop_front()
        } else {
            self.live.pop_front()
        };
        if job.is_some() {
            self.sweep_turn = !take_sweep;
        }
        job
    }
    fn clear(&mut self) {
        self.urgent.clear();
        self.live.clear();
        self.sweep.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    Urgent,
    Live,
    Sweep,
}

/// Job queue shared by worker threads (zero tokio overhead).
struct WorkQueue<B> {
    backlog: Mutex<B>,
    cv: Condvar,
    closed: AtomicBool,
}

impl<B: Backlog> WorkQueue<B> {
    fn new() -> Self {
        Self {
            backlog: Mutex::new(B::default()),
            cv: Condvar::new(),
            closed: AtomicBool::new(false),
        }
    }

    /// Runs `f` on the backlog (to add or drop jobs) and wakes idle workers.
    fn update<R>(&self, f: impl FnOnce(&mut B) -> R) -> Option<R> {
        let mut q = self.backlog.lock().ok()?;
        let r = f(&mut q);
        self.cv.notify_all();
        Some(r)
    }

    fn clear(&self) {
        self.update(|q| q.clear());
    }

    fn pop(&self) -> Option<B::Item> {
        let mut q = self.backlog.lock().ok()?;
        loop {
            if let Some(item) = q.next() {
                return Some(item);
            }
            if self.closed.load(Ordering::Relaxed) {
                return None;
            }
            q = self.cv.wait(q).ok()?;
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.cv.notify_all();
    }
}

impl<T> WorkQueue<VecDeque<T>> {
    fn push(&self, item: T) {
        self.update(|q| q.push_back(item));
    }
}

impl WorkQueue<ProbeLanes> {
    fn push(&self, lane: Lane, job: ProbeJob) {
        self.update(|q| q.lane_mut(lane).push_back(job));
    }

    fn push_all(&self, lane: Lane, jobs: impl IntoIterator<Item = ProbeJob>) {
        self.update(|q| q.lane_mut(lane).extend(jobs));
    }
}

type ProbeQueue = WorkQueue<ProbeLanes>;
type EnrichQueue = WorkQueue<VecDeque<EnrichJob>>;

#[derive(Debug)]
struct EnrichJob {
    generation: u64,
    ip: IpAddr,
    /// The host's `identity_epoch` when the job was queued.
    epoch: u32,
}

struct ProbeOutcome {
    generation: u64,
    ip: IpAddr,
    kind: JobKind,
    sweep_id: u64,
    ticket: u64,
    rtt_ms: Option<f32>,
    method: ProbeMethod,
    when: Instant,
}

/// Bookkeeping for one two-phase CIDR sweep (Phase A ICMP blitz, Phase B TCP fallback).
///
/// Every sweep gets a fresh id; outcomes carrying an older id are "stale": they never count
/// toward progress or Phase B, and only a successful stale probe is recorded into telemetry.
#[derive(Debug)]
struct SweepTracker {
    id: u64,
    active: bool,
    total_a: usize,
    done_a: usize,
    phase_b_pending: Vec<IpAddr>,
    phase_b_started: bool,
    total_b: usize,
    done_b: usize,
    started_at: Option<Instant>,
}

impl SweepTracker {
    fn new() -> Self {
        Self {
            id: 0,
            active: false,
            total_a: 0,
            done_a: 0,
            phase_b_pending: Vec::new(),
            phase_b_started: false,
            total_b: 0,
            done_b: 0,
            started_at: None,
        }
    }

    /// Starts a new sweep over `phase_a_total` CIDR hosts and returns its id.
    fn begin(&mut self, phase_a_total: usize, now: Instant) -> u64 {
        self.id += 1;
        self.active = phase_a_total > 0;
        self.total_a = phase_a_total;
        self.done_a = 0;
        self.phase_b_pending.clear();
        self.phase_b_started = false;
        self.total_b = 0;
        self.done_b = 0;
        self.started_at = Some(now);
        self.id
    }

    /// Abandons the running sweep (e.g. on pause); its outcomes become stale.
    fn cancel(&mut self) {
        self.active = false;
        self.phase_b_pending.clear();
    }

    fn id(&self) -> u64 {
        self.id
    }

    fn is_active(&self) -> bool {
        self.active
    }

    fn is_current(&self, sweep_id: u64) -> bool {
        self.active && sweep_id == self.id
    }

    /// True when no sweep is running and at least `period` has passed since the last one began.
    fn due_for_background(&self, now: Instant, period: Duration) -> bool {
        !self.active
            && self
                .started_at
                .is_none_or(|t| now.saturating_duration_since(t) >= period)
    }

    /// Counts a sweep outcome. Returns whether the probe result should be recorded into the
    /// host's telemetry.
    ///
    /// - A failed ICMP blitz is never recorded: the host always gets the Phase B TCP fallback,
    ///   whose result (success or failure) is the one recorded.
    /// - Stale outcomes (older sweep id, or cancelled sweep) are recorded only on success.
    fn on_outcome(&mut self, sweep_id: u64, kind: JobKind, ip: IpAddr, success: bool) -> bool {
        let current = self.is_current(sweep_id);
        match kind {
            JobKind::SweepIcmpBlitz => {
                if current && !self.phase_b_started {
                    self.done_a += 1;
                    if !success {
                        self.phase_b_pending.push(ip);
                    }
                }
                success
            }
            JobKind::SweepTcpFallback => {
                if current && self.phase_b_started {
                    self.done_b += 1;
                    true
                } else {
                    success
                }
            }
            JobKind::LivePulse | JobKind::FocusedTurbo => true,
        }
    }

    /// Advances the phase state machine. Returns the Phase B TCP fallback list exactly once,
    /// when Phase A has just completed and there are silent hosts left to check.
    fn advance(&mut self, can_start_phase_b: bool) -> Option<Vec<IpAddr>> {
        if !self.active {
            return None;
        }
        if !self.phase_b_started {
            if self.done_a < self.total_a {
                return None;
            }
            if self.phase_b_pending.is_empty() || !can_start_phase_b {
                self.cancel();
                return None;
            }
            self.phase_b_started = true;
            self.total_b = self.phase_b_pending.len();
            return Some(std::mem::take(&mut self.phase_b_pending));
        }
        if self.done_b >= self.total_b {
            self.active = false;
        }
        None
    }

    /// Sweep progress (Phase A = 60%, Phase B = 40%); 1.0 when idle.
    fn progress(&self) -> f32 {
        if !self.active {
            return 1.0;
        }
        let pa = if self.total_a > 0 {
            (self.done_a as f32 / self.total_a as f32).min(1.0)
        } else {
            1.0
        };
        let pb = if self.total_b > 0 {
            (self.done_b as f32 / self.total_b as f32).min(1.0)
        } else {
            0.0
        };
        pa * 0.6 + pb * 0.4
    }
}

#[derive(Debug, Clone, Copy)]
struct InFlight {
    ticket: u64,
    /// When a worker began running the probe; `None` while the job is still queued.
    started: Option<Instant>,
}

/// Decides when a host may get another live/turbo probe.
///
/// - In-flight guard: at most one live/turbo probe per host is queued or running. Each dispatch
///   gets a unique ticket and only the outcome carrying that ticket releases the host, so outcomes
///   of jobs dispatched before a `clear()` can neither release nor double-book a host. A booking
///   holds for as long as its job is queued, however deep the backlog; only once a worker has
///   started the probe does `IN_FLIGHT_EXPIRY` begin to run, so a lost outcome cannot pin a host
///   forever and a slow queue cannot cause a second probe to be enqueued.
/// - Backoff: Down hosts are probed less often as `consecutive_losses` grows.
#[derive(Debug)]
struct LiveScheduler {
    base: Duration,
    max_backoff: Duration,
    expiry: Duration,
    next_ticket: u64,
    in_flight: HashMap<IpAddr, InFlight>,
    last_dispatch: HashMap<IpAddr, Instant>,
}

impl LiveScheduler {
    fn new(base: Duration) -> Self {
        Self {
            base,
            max_backoff: MAX_LIVE_BACKOFF,
            expiry: IN_FLIGHT_EXPIRY,
            next_ticket: 0,
            in_flight: HashMap::new(),
            last_dispatch: HashMap::new(),
        }
    }

    fn base(&self) -> Duration {
        self.base
    }

    fn set_base(&mut self, base: Duration) {
        self.base = base;
    }

    /// Live interval for a host: the base interval unless the host is Down, in which case it
    /// doubles per consecutive loss beyond the second, capped at `max_backoff` (or the base
    /// interval, if that is larger).
    fn interval_for(&self, status: HostStatus, consecutive_losses: u32) -> Duration {
        if status != HostStatus::Down {
            return self.base;
        }
        let cap = self.max_backoff.max(self.base);
        let exp = consecutive_losses.saturating_sub(2).min(16);
        self.base.saturating_mul(1u32 << exp).min(cap)
    }

    fn is_in_flight(&self, ip: &IpAddr, now: Instant) -> bool {
        self.in_flight
            .get(ip)
            .is_some_and(|f| match f.started {
                None => true,
                Some(t) => now.saturating_duration_since(t) < self.expiry,
            })
    }

    /// Books a probe for `ip` if none is in flight and at least `min_interval` has passed since
    /// the previous dispatch. Returns the ticket the job must carry.
    fn try_dispatch(&mut self, ip: IpAddr, now: Instant, min_interval: Duration) -> Option<u64> {
        if self.is_in_flight(&ip, now) {
            return None;
        }
        if let Some(&last) = self.last_dispatch.get(&ip) {
            if now.saturating_duration_since(last) < min_interval {
                return None;
            }
        }
        self.next_ticket += 1;
        let ticket = self.next_ticket;
        self.in_flight.insert(ip, InFlight { ticket, started: None });
        self.last_dispatch.insert(ip, now);
        Some(ticket)
    }

    /// Records that a worker began running the probe booked under `ticket`, which starts the
    /// lost-outcome expiry clock. Ignored if `ticket` is no longer the current booking.
    fn mark_started(&mut self, ip: IpAddr, ticket: u64, when: Instant) {
        if let Some(f) = self.in_flight.get_mut(&ip) {
            if f.ticket == ticket && f.started.is_none() {
                f.started = Some(when);
            }
        }
    }

    /// Releases `ip` if `ticket` is the one currently in flight. Returns whether it was released.
    fn complete(&mut self, ip: IpAddr, ticket: u64) -> bool {
        if self.in_flight.get(&ip).map(|f| f.ticket) == Some(ticket) {
            self.in_flight.remove(&ip);
            true
        } else {
            false
        }
    }

    /// Forgets all in-flight bookings and dispatch times (call whenever the queue is cleared).
    fn clear(&mut self) {
        self.in_flight.clear();
        self.last_dispatch.clear();
    }
}

/// Applies one current-generation probe outcome to sweep / live bookkeeping and host telemetry.
/// Returns an enrichment job when the host should be (re-)enriched: on first discovery, when
/// a host comes back after being Down (it may be a different device now), and once its last
/// enrichment is older than `RE_ENRICH_AFTER`.
fn apply_outcome(
    outcome: &ProbeOutcome,
    sweep: &mut SweepTracker,
    live: &mut LiveScheduler,
    hosts: &mut HashMap<IpAddr, HostTelemetry>,
) -> Option<EnrichJob> {
    let success = outcome.rtt_ms.is_some();
    let record = match outcome.kind {
        JobKind::SweepIcmpBlitz | JobKind::SweepTcpFallback => {
            sweep.on_outcome(outcome.sweep_id, outcome.kind, outcome.ip, success)
        }
        JobKind::LivePulse | JobKind::FocusedTurbo => {
            live.complete(outcome.ip, outcome.ticket);
            true
        }
    };
    if !record {
        return None;
    }
    let host = hosts.get_mut(&outcome.ip)?;
    let was_down = host.status == HostStatus::Down;
    let became_seen = host.record_probe(outcome.rtt_ms, outcome.method, outcome.when);
    let reachable = host.status.is_reachable();
    let recovered = was_down && reachable;
    let stale = host
        .enriched_at
        .is_some_and(|t| outcome.when.saturating_duration_since(t) >= RE_ENRICH_AFTER);
    let wanted = became_seen
        || (host.ever_seen && !host.enriched)
        || (host.enriched && reachable && (recovered || stale));
    if wanted && !host.enriching {
        host.enriching = true;
        return Some(EnrichJob {
            generation: outcome.generation,
            ip: host.ip,
            epoch: host.identity_epoch,
        });
    }
    None
}

/// Applies a finished enrichment to its host. `epoch` is the host's `identity_epoch` when the
/// job was queued: if another device has taken the address since, the result describes the
/// old device and is dropped (the host stays un-enriched, so its next reply queues a fresh job).
fn apply_enrichment(
    res: enrich::EnrichmentResult,
    epoch: u32,
    hosts: &mut HashMap<IpAddr, HostTelemetry>,
    now: Instant,
) {
    let Some(host) = hosts.get_mut(&res.ip) else {
        return;
    };
    if epoch != host.identity_epoch {
        host.enriching = false;
        return;
    }
    // Keep a previously discovered name when this round's lookups came back empty (mDNS and
    // NetBIOS are best-effort and often miss a reply), unless the address now belongs to a
    // different device: the old name is not this device's.
    let device_changed = matches!((&host.mac, &res.mac), (Some(old), Some(new)) if old != new);
    if res.hostname.is_some() || device_changed {
        host.hostname = res.hostname;
    }
    if res.mac.is_some() {
        host.mac = res.mac;
        host.vendor = res.vendor;
    }
    host.open_ports = res.open_ports;
    host.enriched = true;
    host.enriching = false;
    host.enriched_at = Some(now);
    host.refresh_device_kind();
}

/// Copies fresh ARP entries onto discovered hosts. The first hosts to answer a sweep are
/// enriched before the OS has resolved their MAC, so without this their MAC and vendor would
/// stay blank. A MAC that changed (the address now belongs to another device) also marks the
/// host for re-enrichment.
fn apply_arp(arp: &HashMap<Ipv4Addr, String>, hosts: &mut HashMap<IpAddr, HostTelemetry>) {
    for host in hosts.values_mut() {
        let IpAddr::V4(v4) = host.ip else {
            continue;
        };
        if !host.ever_seen {
            continue;
        }
        let Some(mac) = arp.get(&v4) else {
            continue;
        };
        if host.mac.as_deref() == Some(mac.as_str()) {
            continue;
        }
        let replaced = host.mac.is_some();
        host.mac = Some(mac.clone());
        host.vendor = lookup_vendor(mac).map(str::to_string);
        if replaced {
            // Different device: the old device's name and services no longer apply, and this
            // one's are unknown until it is re-enriched.
            host.hostname = None;
            host.open_ports.clear();
            host.enriched = false;
            host.identity_epoch = host.identity_epoch.wrapping_add(1);
            host.refresh_device_kind();
        } else if host.enriched {
            host.refresh_device_kind();
        }
    }
}

/// Kicks off a full CIDR sweep (Phase A ICMP blitz + immediate live pulse on explicit endpoints).
/// Still-queued jobs of a previous sweep are dropped; queued live/turbo jobs are kept.
fn start_sweep(
    snapshot: &RwLock<EngineSnapshot>,
    queue: &ProbeQueue,
    sweep: &mut SweepTracker,
    live: &mut LiveScheduler,
    generation: u64,
    now: Instant,
) {
    queue.update(|q| q.sweep.clear());

    let targets: Vec<(IpAddr, bool)> = if let Ok(guard) = snapshot.read() {
        guard
            .host_order
            .iter()
            .filter_map(|ip| guard.hosts.get(ip).map(|h| (*ip, h.is_explicit_endpoint)))
            .collect()
    } else {
        Vec::new()
    };

    // Explicit endpoints always run full hybrid LivePulse immediately so WAN beacons never wait
    // (unless one is already queued or running for them).
    let mut cidr_ips = Vec::new();
    let mut endpoint_jobs = Vec::new();
    for (ip, is_explicit) in targets {
        if is_explicit {
            if let Some(ticket) = live.try_dispatch(ip, now, Duration::ZERO) {
                endpoint_jobs.push(ProbeJob {
                    generation,
                    ip,
                    kind: JobKind::LivePulse,
                    sweep_id: 0,
                    ticket,
                });
            }
        } else {
            cidr_ips.push(ip);
        }
    }
    queue.push_all(Lane::Urgent, endpoint_jobs);

    let sweep_id = sweep.begin(cidr_ips.len(), now);
    queue.push_all(
        Lane::Sweep,
        cidr_ips.into_iter().map(|ip| ProbeJob {
            generation,
            ip,
            kind: JobKind::SweepIcmpBlitz,
            sweep_id,
            ticket: 0,
        }),
    );
    if let Ok(mut guard) = snapshot.write() {
        guard.sweep_in_progress = sweep.is_active();
        guard.sweep_progress = 0.0;
    }
}

/// Runs one probe job on the calling worker thread.
fn run_probe(job: &ProbeJob) -> (Option<f32>, ProbeMethod) {
    match job.kind {
        JobKind::SweepIcmpBlitz => match icmp_only_probe(job.ip, Duration::from_millis(240)) {
            Some(rtt) => (Some(rtt), ProbeMethod::Icmp),
            None => (None, ProbeMethod::None),
        },
        JobKind::SweepTcpFallback => {
            match tcp_rtt_probe(job.ip, &[443, 80, 22, 445], Duration::from_millis(120)) {
                Some((rtt, m)) => (Some(rtt), m),
                None => (None, ProbeMethod::None),
            }
        }
        JobKind::LivePulse => hybrid_probe(
            job.ip,
            Duration::from_millis(450),
            &[443, 80, 22, 445, 3389],
            Duration::from_millis(160),
        ),
        JobKind::FocusedTurbo => hybrid_probe(
            job.ip,
            Duration::from_millis(220),
            &[443, 80, 22, 445],
            Duration::from_millis(120),
        ),
    }
}

fn refresh_arp_cache(arp_cache: &RwLock<HashMap<Ipv4Addr, String>>) -> HashMap<Ipv4Addr, String> {
    let fresh = read_arp_table();
    if let Ok(mut cache) = arp_cache.write() {
        *cache = fresh.clone();
    }
    fresh
}

fn run_coordinator(
    rx: mpsc::Receiver<EngineCommand>,
    snapshot: Arc<RwLock<EngineSnapshot>>,
    alive: Arc<AtomicBool>,
    initial: CompiledProfile,
    mut settings: EngineSettings,
) {
    let generation = Arc::new(AtomicU64::new(1));
    let probe_queue = Arc::new(ProbeQueue::new());
    let enrich_queue = Arc::new(EnrichQueue::new());
    let service_scan = Arc::new(AtomicBool::new(settings.service_scan));
    let (outcome_tx, outcome_rx) = mpsc::channel::<ProbeOutcome>();
    // Workers report when they begin a live/turbo probe so the in-flight expiry clock runs from
    // the start of the probe, not from when it was queued.
    let (started_tx, started_rx) = mpsc::channel::<(IpAddr, u64, Instant)>();
    let (enrich_tx, enrich_rx) = mpsc::channel::<(u64, u32, enrich::EnrichmentResult)>();
    let arp_cache = Arc::new(RwLock::new(read_arp_table()));

    // Spawn 64 lightweight probe workers for blazing parallel sweeps + continuous pings
    const PROBE_WORKERS: usize = 64;
    let mut worker_handles = Vec::with_capacity(PROBE_WORKERS + 8);
    for idx in 0..PROBE_WORKERS {
        let pq = Arc::clone(&probe_queue);
        let gen = Arc::clone(&generation);
        let otx = outcome_tx.clone();
        let stx = started_tx.clone();
        if let Ok(h) = thread::Builder::new()
            .name(format!("sling-probe-{}", idx))
            .spawn(move || {
                while let Some(job) = pq.pop() {
                    if job.generation != gen.load(Ordering::Relaxed) {
                        continue;
                    }
                    if !job.kind.is_sweep() {
                        let _ = stx.send((job.ip, job.ticket, Instant::now()));
                    }
                    let (rtt_ms, method) = run_probe(&job);
                    let _ = otx.send(ProbeOutcome {
                        generation: job.generation,
                        ip: job.ip,
                        kind: job.kind,
                        sweep_id: job.sweep_id,
                        ticket: job.ticket,
                        rtt_ms,
                        method,
                        when: Instant::now(),
                    });
                }
            })
        {
            worker_handles.push(h);
        }
    }

    // Spawn 8 enrichment workers (rDNS / mDNS / NetBIOS / 15-port scan)
    for idx in 0..8 {
        let eq = Arc::clone(&enrich_queue);
        let gen = Arc::clone(&generation);
        let etx = enrich_tx.clone();
        let arp = Arc::clone(&arp_cache);
        let scan = Arc::clone(&service_scan);
        if let Ok(h) = thread::Builder::new()
            .name(format!("sling-enrich-{}", idx))
            .spawn(move || {
                while let Some(job) = eq.pop() {
                    if job.generation != gen.load(Ordering::Relaxed) {
                        continue;
                    }
                    let mac = match job.ip {
                        IpAddr::V4(v4) => arp.read().ok().and_then(|t| t.get(&v4).cloned()),
                        IpAddr::V6(_) => None,
                    };
                    let res = enrich_host(job.ip, mac, scan.load(Ordering::Relaxed));
                    let _ = etx.send((job.generation, job.epoch, res));
                }
            })
        {
            worker_handles.push(h);
        }
    }

    let mut paused = false;
    let mut focused_host: Option<IpAddr> = None;
    let mut current_gen = 1u64;

    let mut sweep = SweepTracker::new();
    let mut live = LiveScheduler::new(Duration::from_millis(effective_live_interval_ms(settings.live_interval_ms)));
    let mut last_live_tick = Instant::now() - Duration::from_secs(10);
    let mut last_arp_refresh = Instant::now();
    let mut probes_completed_window: VecDeque<Instant> = VecDeque::new();

    // Kick off initial instant sweep right on startup!
    if !initial.targets.is_empty() {
        start_sweep(&snapshot, &probe_queue, &mut sweep, &mut live, current_gen, Instant::now());
    }

    while alive.load(Ordering::Relaxed) {
        // 1. Drain UI commands
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                EngineCommand::LoadProfile(compiled) => {
                    current_gen = generation.fetch_add(1, Ordering::SeqCst) + 1;
                    probe_queue.clear();
                    enrich_queue.clear();
                    live.clear();
                    sweep.cancel();
                    let mut new_snap = build_snapshot_from_compiled(&compiled);
                    new_snap.paused = paused;
                    new_snap.service_scan = settings.service_scan;
                    if let Ok(mut guard) = snapshot.write() {
                        *guard = new_snap;
                    }
                    focused_host = None;
                    if !paused {
                        start_sweep(&snapshot, &probe_queue, &mut sweep, &mut live, current_gen, Instant::now());
                    }
                }
                EngineCommand::TriggerSweep => {
                    if !paused {
                        start_sweep(&snapshot, &probe_queue, &mut sweep, &mut live, current_gen, Instant::now());
                    }
                }
                EngineCommand::SetPaused(p) => {
                    paused = p;
                    if let Ok(mut guard) = snapshot.write() {
                        guard.paused = paused;
                        if paused {
                            guard.sweep_in_progress = false;
                        }
                    }
                    if paused {
                        probe_queue.clear();
                        live.clear();
                        sweep.cancel();
                    }
                }
                EngineCommand::SetFocusedHost(ip) => {
                    focused_host = ip;
                }
                EngineCommand::UpdateSettings(next) => {
                    settings = next;
                    live.set_base(Duration::from_millis(effective_live_interval_ms(settings.live_interval_ms)));
                    service_scan.store(settings.service_scan, Ordering::Relaxed);
                    if let Ok(mut guard) = snapshot.write() {
                        guard.service_scan = settings.service_scan;
                    }
                }
                EngineCommand::Shutdown => {
                    alive.store(false, Ordering::SeqCst);
                    break;
                }
            }
        }

        if !alive.load(Ordering::Relaxed) {
            break;
        }

        // 2. Periodically refresh the OS ARP table for MAC/vendor discovery.
        let now = Instant::now();
        let mut fresh_arp = None;
        if now.duration_since(last_arp_refresh) >= ARP_REFRESH_EVERY {
            last_arp_refresh = now;
            fresh_arp = Some(refresh_arp_cache(&arp_cache));
        }

        // 3. Apply incoming probe outcomes in a single batched write lock.
        // Start notices are drained first: a worker always sends its start notice before its
        // outcome, and a notice for a booking that has already completed is ignored.
        while let Ok((ip, ticket, when)) = started_rx.try_recv() {
            live.mark_started(ip, ticket, when);
        }
        let mut batched_outcomes = Vec::new();
        while let Ok(o) = outcome_rx.try_recv() {
            if o.generation == current_gen {
                batched_outcomes.push(o);
            }
        }

        let mut batched_enrich = Vec::new();
        while let Ok((g, epoch, e)) = enrich_rx.try_recv() {
            if g == current_gen {
                batched_enrich.push((epoch, e));
            }
        }

        if !batched_outcomes.is_empty() || !batched_enrich.is_empty() || fresh_arp.is_some() {
            let mut newly_discovered_for_enrich: Vec<EnrichJob> = Vec::new();
            let mut phase_b_list: Option<Vec<IpAddr>> = None;

            if let Ok(mut snap) = snapshot.write() {
                if let Some(arp) = &fresh_arp {
                    apply_arp(arp, &mut snap.hosts);
                }

                for outcome in &batched_outcomes {
                    probes_completed_window.push_back(outcome.when);
                    if let Some(job) = apply_outcome(outcome, &mut sweep, &mut live, &mut snap.hosts) {
                        newly_discovered_for_enrich.push(job);
                    }
                }

                // Transition from Phase A -> Phase B TCP fallback once Phase A completes
                phase_b_list = sweep.advance(!paused && settings.tcp_sweep_fallback);

                let enriched_now = Instant::now();
                for (epoch, res) in batched_enrich {
                    apply_enrichment(res, epoch, &mut snap.hosts, enriched_now);
                }

                recompute_aggregates(&mut snap);
                snap.sweep_in_progress = sweep.is_active();
                snap.sweep_progress = sweep.progress();

                // Rolling 3-second probes/sec metric
                let cutoff = Instant::now() - Duration::from_secs(3);
                while let Some(&front) = probes_completed_window.front() {
                    if front < cutoff {
                        probes_completed_window.pop_front();
                    } else {
                        break;
                    }
                }
                snap.probes_per_sec = probes_completed_window.len() as f32 / 3.0;
            }

            if let Some(list) = phase_b_list {
                // Refresh ARP table right after Phase A blitz so LAN MACs are hot!
                let arp = refresh_arp_cache(&arp_cache);
                last_arp_refresh = Instant::now();
                if let Ok(mut snap) = snapshot.write() {
                    apply_arp(&arp, &mut snap.hosts);
                }
                let sweep_id = sweep.id();
                probe_queue.push_all(
                    Lane::Sweep,
                    list.into_iter().map(|ip| ProbeJob {
                        generation: current_gen,
                        ip,
                        kind: JobKind::SweepTcpFallback,
                        sweep_id,
                        ticket: 0,
                    }),
                );
            }

            // Enqueue enrichment jobs outside snapshot lock
            for job in newly_discovered_for_enrich {
                enrich_queue.push(job);
            }
        }

        // 4. Adaptive Two-Tier "Smart Pulse" scheduling
        if !paused {
            let now = Instant::now();

            // Turbo 250ms pulse on currently inspected host (one in flight at a time)
            if let Some(fip) = focused_host {
                if let Some(ticket) = live.try_dispatch(fip, now, TURBO_INTERVAL) {
                    probe_queue.push(
                        Lane::Urgent,
                        ProbeJob {
                            generation: current_gen,
                            ip: fip,
                            kind: JobKind::FocusedTurbo,
                            sweep_id: 0,
                            ticket,
                        },
                    );
                }
            }

            // Tier 1: continuous pulse for all discovered hosts & explicit endpoints, skipping
            // hosts whose previous probe is still pending and backing off Down hosts
            if now.duration_since(last_live_tick) >= live.base() {
                last_live_tick = now;
                let candidates: Vec<(IpAddr, HostStatus, u32)> = if let Ok(snap) = snapshot.read() {
                    snap.host_order
                        .iter()
                        .filter_map(|ip| snap.hosts.get(ip))
                        .filter(|h| (h.ever_seen || h.is_explicit_endpoint) && Some(h.ip) != focused_host)
                        .map(|h| (h.ip, h.status, h.consecutive_losses))
                        .collect()
                } else {
                    Vec::new()
                };
                let mut jobs = Vec::new();
                for (ip, status, losses) in candidates {
                    let interval = live.interval_for(status, losses);
                    if let Some(ticket) = live.try_dispatch(ip, now, interval) {
                        jobs.push(ProbeJob {
                            generation: current_gen,
                            ip,
                            kind: JobKind::LivePulse,
                            sweep_id: 0,
                            ticket,
                        });
                    }
                }
                probe_queue.push_all(Lane::Live, jobs);
            }

            // Tier 2: Gentle periodic CIDR background sweep to catch newly connected hosts
            if settings.background_sweep_secs > 0
                && sweep.due_for_background(now, Duration::from_secs(settings.background_sweep_secs))
            {
                start_sweep(&snapshot, &probe_queue, &mut sweep, &mut live, current_gen, now);
            }
        }

        thread::sleep(Duration::from_millis(20));
    }

    probe_queue.close();
    enrich_queue.close();
    for h in worker_handles {
        let _ = h.join();
    }
}

/// Recomputes the snapshot's status counters and median RTT.
fn recompute_aggregates(snap: &mut EngineSnapshot) {
    let mut alive_c = 0usize;
    let mut deg_c = 0usize;
    let mut down_c = 0usize;
    let mut rtts = Vec::new();
    for h in snap.hosts.values() {
        match h.status {
            HostStatus::Alive => alive_c += 1,
            HostStatus::Degraded => deg_c += 1,
            HostStatus::Down => down_c += 1,
            HostStatus::Unknown => {}
        }
        if h.status.is_reachable() {
            if let Some(r) = h.last_rtt_ms {
                rtts.push(r);
            }
        }
    }
    rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    snap.alive_count = alive_c;
    snap.degraded_count = deg_c;
    snap.down_count = down_c;
    snap.median_rtt_ms = if rtts.is_empty() { None } else { Some(rtts[rtts.len() / 2]) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{GroupAccent, TargetEntry};

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    fn host(addr: IpAddr, explicit: bool) -> HostTelemetry {
        HostTelemetry::from_entry(&TargetEntry {
            ip: addr,
            group_name: "lan".into(),
            group_index: 0,
            group_accent: GroupAccent::Cyan,
            is_explicit_endpoint: explicit,
            input_label: None,
            sector_slot: 0.0,
        })
    }

    /// A non-explicit host that has already answered once (so it is `ever_seen`).
    fn seen_host(addr: IpAddr) -> HostTelemetry {
        let mut h = host(addr, false);
        h.record_probe(Some(2.0), ProbeMethod::TcpSyn, Instant::now());
        h.enriching = true; // keep enrichment out of the picture
        h
    }

    fn outcome(kind: JobKind, addr: IpAddr, sweep_id: u64, ticket: u64, rtt: Option<f32>) -> ProbeOutcome {
        ProbeOutcome {
            generation: 1,
            ip: addr,
            kind,
            sweep_id,
            ticket,
            rtt_ms: rtt,
            method: if rtt.is_some() { ProbeMethod::TcpSyn } else { ProbeMethod::None },
            when: Instant::now(),
        }
    }

    fn snapshot_with(hosts: Vec<HostTelemetry>) -> RwLock<EngineSnapshot> {
        let mut snap = EngineSnapshot::default();
        for h in hosts {
            snap.host_order.push(h.ip);
            snap.hosts.insert(h.ip, h);
        }
        RwLock::new(snap)
    }

    /// Takes every queued job, in the order workers would get them.
    fn drain(queue: &ProbeQueue) -> Vec<ProbeJob> {
        queue.update(|q| std::iter::from_fn(|| q.next()).collect()).unwrap()
    }

    #[test]
    fn tcp_only_seen_host_gets_no_loss_across_sweep() {
        let a = ip(5);
        let mut hosts = HashMap::new();
        hosts.insert(a, seen_host(a));
        let (sent_before, recv_before) = (hosts[&a].sent_count, hosts[&a].recv_count);

        let mut sweep = SweepTracker::new();
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let id = sweep.begin(1, Instant::now());

        // Phase A: ICMP blocked
        let o = outcome(JobKind::SweepIcmpBlitz, a, id, 0, None);
        apply_outcome(&o, &mut sweep, &mut live, &mut hosts);
        assert_eq!(hosts[&a].consecutive_losses, 0);
        assert_eq!(hosts[&a].sent_count, sent_before, "failed blitz must not be recorded");

        // Already-seen host still goes to the Phase B TCP fallback
        assert_eq!(sweep.advance(true), Some(vec![a]));

        // Phase B: TCP answers
        let o = outcome(JobKind::SweepTcpFallback, a, id, 0, Some(3.0));
        apply_outcome(&o, &mut sweep, &mut live, &mut hosts);
        let h = &hosts[&a];
        assert_eq!(h.consecutive_losses, 0);
        assert_eq!(h.sent_count, sent_before + 1);
        assert_eq!(h.recv_count, recv_before + 1);
        assert!(h.history.iter().all(|s| s.rtt_ms.is_some()), "no loss sample may be recorded");

        assert_eq!(sweep.advance(true), None);
        assert!(!sweep.is_active());
        assert_eq!(sweep.progress(), 1.0);
    }

    #[test]
    fn host_silent_on_both_phases_gets_exactly_one_loss() {
        let a = ip(6);
        let mut hosts = HashMap::new();
        hosts.insert(a, seen_host(a));
        let sent_before = hosts[&a].sent_count;

        let mut sweep = SweepTracker::new();
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let id = sweep.begin(1, Instant::now());

        apply_outcome(&outcome(JobKind::SweepIcmpBlitz, a, id, 0, None), &mut sweep, &mut live, &mut hosts);
        assert_eq!(sweep.advance(true), Some(vec![a]));
        apply_outcome(&outcome(JobKind::SweepTcpFallback, a, id, 0, None), &mut sweep, &mut live, &mut hosts);

        assert_eq!(hosts[&a].consecutive_losses, 1);
        assert_eq!(hosts[&a].sent_count, sent_before + 1);
        sweep.advance(true);
        assert!(!sweep.is_active());
    }

    #[test]
    fn successful_blitz_is_recorded_and_skips_phase_b() {
        let a = ip(7);
        let mut hosts = HashMap::new();
        hosts.insert(a, host(a, false));
        let mut sweep = SweepTracker::new();
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let id = sweep.begin(1, Instant::now());

        let enrich = apply_outcome(&outcome(JobKind::SweepIcmpBlitz, a, id, 0, Some(1.0)), &mut sweep, &mut live, &mut hosts);
        assert!(enrich.is_some(), "newly seen host should be enriched");
        assert!(hosts[&a].ever_seen);
        assert_eq!(sweep.advance(true), None);
        assert!(!sweep.is_active());
    }

    #[test]
    fn retrigger_mid_sweep_ignores_old_outcomes() {
        let (a, b) = (ip(1), ip(2));
        let snapshot = snapshot_with(vec![seen_host(a), seen_host(b)]);
        let queue = ProbeQueue::new();
        let mut sweep = SweepTracker::new();
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let now = Instant::now();

        start_sweep(&snapshot, &queue, &mut sweep, &mut live, 1, now);
        let old_id = sweep.id();
        // A worker picks up one blitz job; the other stays queued. A live job is queued too.
        let running = queue.pop().unwrap();
        assert_eq!(running.kind, JobKind::SweepIcmpBlitz);
        let ticket = live.try_dispatch(a, now, Duration::ZERO).unwrap();
        queue.push(Lane::Live, ProbeJob { generation: 1, ip: a, kind: JobKind::LivePulse, sweep_id: 0, ticket });

        // Re-trigger while the first sweep is running
        start_sweep(&snapshot, &queue, &mut sweep, &mut live, 1, now);
        let new_id = sweep.id();
        assert_ne!(old_id, new_id);
        let jobs = drain(&queue);
        assert_eq!(jobs.iter().filter(|j| j.kind == JobKind::LivePulse).count(), 1, "live job kept");
        let blitz: Vec<_> = jobs.iter().filter(|j| j.kind == JobKind::SweepIcmpBlitz).collect();
        assert_eq!(blitz.len(), 2, "old queued sweep job removed, new ones queued");
        assert!(blitz.iter().all(|j| j.sweep_id == new_id));

        // The old running job reports a failure: must not count toward the new sweep
        let mut hosts = snapshot.write().unwrap().hosts.clone();
        apply_outcome(&outcome(JobKind::SweepIcmpBlitz, running.ip, old_id, 0, None), &mut sweep, &mut live, &mut hosts);
        assert_eq!(sweep.advance(true), None, "phase B must not start early");
        assert!(sweep.is_active());
        assert_eq!(sweep.progress(), 0.0);

        // A stale successful probe still updates telemetry
        let before = hosts[&b].recv_count;
        apply_outcome(&outcome(JobKind::SweepIcmpBlitz, b, old_id, 0, Some(1.0)), &mut sweep, &mut live, &mut hosts);
        assert_eq!(hosts[&b].recv_count, before + 1);
        assert_eq!(sweep.progress(), 0.0);

        // A stale failed TCP fallback is not recorded as a loss
        apply_outcome(&outcome(JobKind::SweepTcpFallback, a, old_id, 0, None), &mut sweep, &mut live, &mut hosts);
        assert_eq!(hosts[&a].consecutive_losses, 0);

        // New-sweep outcomes drive the transition
        apply_outcome(&outcome(JobKind::SweepIcmpBlitz, a, new_id, 0, None), &mut sweep, &mut live, &mut hosts);
        assert_eq!(sweep.advance(true), None);
        apply_outcome(&outcome(JobKind::SweepIcmpBlitz, b, new_id, 0, None), &mut sweep, &mut live, &mut hosts);
        let mut phase_b = sweep.advance(true).expect("phase B after both new blitz outcomes");
        phase_b.sort();
        assert_eq!(phase_b, vec![a, b]);
    }

    #[test]
    fn explicit_endpoint_respects_in_flight_guard_on_sweep() {
        let e = ip(9);
        let snapshot = snapshot_with(vec![host(e, true)]);
        let queue = ProbeQueue::new();
        let mut sweep = SweepTracker::new();
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let now = Instant::now();
        start_sweep(&snapshot, &queue, &mut sweep, &mut live, 1, now);
        start_sweep(&snapshot, &queue, &mut sweep, &mut live, 1, now);
        let jobs = drain(&queue);
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].kind, JobKind::LivePulse);
        assert!(!sweep.is_active(), "no CIDR hosts, no sweep");
    }

    #[test]
    fn in_flight_guard_prevents_double_scheduling_and_releases_on_outcome() {
        let a = ip(3);
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let t0 = Instant::now();
        let ticket = live.try_dispatch(a, t0, Duration::ZERO).expect("first dispatch");
        assert_eq!(live.try_dispatch(a, t0 + Duration::from_secs(5), Duration::ZERO), None);
        assert_eq!(live.try_dispatch(a, t0 + Duration::from_secs(5), TURBO_INTERVAL), None);

        // A different host is unaffected
        assert!(live.try_dispatch(ip(4), t0, Duration::ZERO).is_some());

        // Wrong ticket does not release
        assert!(!live.complete(a, ticket + 100));
        assert_eq!(live.try_dispatch(a, t0 + Duration::from_secs(6), Duration::ZERO), None);

        // The real outcome releases it (through apply_outcome, as the coordinator does)
        let mut hosts = HashMap::new();
        hosts.insert(a, seen_host(a));
        let mut sweep = SweepTracker::new();
        apply_outcome(&outcome(JobKind::LivePulse, a, 0, ticket, Some(1.0)), &mut sweep, &mut live, &mut hosts);
        let t1 = t0 + Duration::from_secs(6);
        assert!(live.try_dispatch(a, t1, Duration::from_millis(1000)).is_some());
    }

    #[test]
    fn in_flight_guard_respects_interval_and_clear() {
        let a = ip(3);
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let t0 = Instant::now();
        let first = live.try_dispatch(a, t0, Duration::ZERO).unwrap();
        assert!(live.complete(a, first));
        // Completed, but interval since last dispatch not elapsed
        assert_eq!(live.try_dispatch(a, t0 + Duration::from_millis(500), Duration::from_millis(1000)), None);
        assert!(live.try_dispatch(a, t0 + Duration::from_millis(1000), Duration::from_millis(1000)).is_some());

        // Queue cleared (pause / profile load): host is free immediately; a late outcome of the
        // dropped job cannot release the newer booking
        live.clear();
        let stale_ticket = first + 1;
        let newer = live.try_dispatch(a, t0 + Duration::from_millis(1100), Duration::ZERO).unwrap();
        assert_ne!(newer, stale_ticket);
        assert!(!live.complete(a, stale_ticket));
        assert_eq!(live.try_dispatch(a, t0 + Duration::from_millis(1200), Duration::ZERO), None);
    }

    #[test]
    fn lost_outcome_does_not_pin_host_forever() {
        let a = ip(3);
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let t0 = Instant::now();
        let ticket = live.try_dispatch(a, t0, Duration::ZERO).unwrap();
        let started = t0 + Duration::from_secs(5);
        live.mark_started(a, ticket, started);
        assert_eq!(live.try_dispatch(a, started + IN_FLIGHT_EXPIRY - Duration::from_millis(1), Duration::ZERO), None);
        assert!(live.try_dispatch(a, started + IN_FLIGHT_EXPIRY, Duration::ZERO).is_some());
    }

    #[test]
    fn queued_probe_keeps_its_booking_however_long_the_backlog() {
        let a = ip(4);
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let t0 = Instant::now();
        let ticket = live.try_dispatch(a, t0, Duration::ZERO).unwrap();

        // Still queued long after the expiry window: no second probe may be booked.
        let late = t0 + IN_FLIGHT_EXPIRY * 10;
        assert_eq!(live.try_dispatch(a, late, Duration::ZERO), None);

        // A start notice for a stale ticket does not start the clock.
        live.mark_started(a, ticket + 1000, late);
        assert_eq!(live.try_dispatch(a, late + IN_FLIGHT_EXPIRY * 2, Duration::ZERO), None);

        // Once a worker starts it, the expiry runs from the start time, and the first start
        // notice wins.
        live.mark_started(a, ticket, late);
        live.mark_started(a, ticket, late + Duration::from_secs(30));
        assert_eq!(live.try_dispatch(a, late + IN_FLIGHT_EXPIRY - Duration::from_millis(1), Duration::ZERO), None);

        // The outcome releases it normally.
        assert!(live.complete(a, ticket));
        assert!(live.try_dispatch(a, late + IN_FLIGHT_EXPIRY, Duration::ZERO).is_some());
    }

    #[test]
    fn backoff_grows_for_down_hosts_and_is_capped() {
        let base = Duration::from_millis(1000);
        let live = LiveScheduler::new(base);
        assert_eq!(live.interval_for(HostStatus::Alive, 0), base);
        assert_eq!(live.interval_for(HostStatus::Degraded, 2), base);
        assert_eq!(live.interval_for(HostStatus::Unknown, 7), base);

        let mut prev = Duration::ZERO;
        for losses in 3..12 {
            let iv = live.interval_for(HostStatus::Down, losses);
            assert!(iv >= prev, "interval must not shrink as losses grow");
            assert!(iv <= MAX_LIVE_BACKOFF);
            prev = iv;
        }
        assert_eq!(live.interval_for(HostStatus::Down, 3), base * 2);
        assert_eq!(live.interval_for(HostStatus::Down, 4), base * 4);
        assert_eq!(live.interval_for(HostStatus::Down, 7), base * 30);
        assert_eq!(live.interval_for(HostStatus::Down, 200), MAX_LIVE_BACKOFF);
        assert_eq!(live.interval_for(HostStatus::Down, u32::MAX), MAX_LIVE_BACKOFF);

        // A base above the cap is never shortened
        let slow = LiveScheduler::new(Duration::from_secs(60));
        assert_eq!(slow.interval_for(HostStatus::Down, 50), Duration::from_secs(60));
    }

    #[test]
    fn cancelled_sweep_ignores_late_outcomes() {
        let a = ip(8);
        let mut hosts = HashMap::new();
        hosts.insert(a, seen_host(a));
        let mut sweep = SweepTracker::new();
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let id = sweep.begin(2, Instant::now());
        sweep.cancel();
        apply_outcome(&outcome(JobKind::SweepIcmpBlitz, a, id, 0, None), &mut sweep, &mut live, &mut hosts);
        assert_eq!(sweep.advance(true), None);
        assert!(!sweep.is_active());
        assert_eq!(hosts[&a].consecutive_losses, 0);
    }

    #[test]
    fn phase_b_skipped_when_paused() {
        let a = ip(8);
        let mut sweep = SweepTracker::new();
        let id = sweep.begin(1, Instant::now());
        assert!(!sweep.on_outcome(id, JobKind::SweepIcmpBlitz, a, false));
        assert_eq!(sweep.advance(false), None);
        assert!(!sweep.is_active());
    }

    #[test]
    fn background_sweep_due_only_when_idle_and_period_elapsed() {
        let mut sweep = SweepTracker::new();
        let t0 = Instant::now();
        let period = Duration::from_secs(45);
        assert!(sweep.due_for_background(t0, period));
        sweep.begin(3, t0);
        assert!(!sweep.due_for_background(t0 + period * 2, period), "running sweep");
        sweep.cancel();
        assert!(!sweep.due_for_background(t0 + Duration::from_secs(10), period));
        assert!(sweep.due_for_background(t0 + period, period));
    }

    #[test]
    fn live_interval_is_clamped() {
        assert_eq!(effective_live_interval_ms(0), MIN_LIVE_INTERVAL_MS);
        assert_eq!(effective_live_interval_ms(100), MIN_LIVE_INTERVAL_MS);
        assert_eq!(effective_live_interval_ms(1000), 1000);
    }

    fn job(kind: JobKind, last: u8) -> ProbeJob {
        ProbeJob { generation: 1, ip: ip(last), kind, sweep_id: 0, ticket: 0 }
    }

    #[test]
    fn lanes_serve_urgent_first_then_alternate_live_and_sweep() {
        let q = ProbeQueue::new();
        q.push_all(Lane::Sweep, (1..=4).map(|i| job(JobKind::SweepIcmpBlitz, i)));
        q.push_all(Lane::Live, (11..=12).map(|i| job(JobKind::LivePulse, i)));
        q.push(Lane::Urgent, job(JobKind::FocusedTurbo, 99));
        let order: Vec<u8> = drain(&q)
            .iter()
            .map(|j| match j.ip {
                IpAddr::V4(v4) => v4.octets()[3],
                IpAddr::V6(_) => 0,
            })
            .collect();
        // Urgent first; live and sweep interleave while both have work; then the rest.
        assert_eq!(order, vec![99, 11, 1, 12, 2, 3, 4]);
    }

    #[test]
    fn a_deep_live_backlog_cannot_starve_a_sweep() {
        let q = ProbeQueue::new();
        q.push_all(Lane::Live, (0..200).map(|i| job(JobKind::LivePulse, i as u8)));
        q.push_all(Lane::Sweep, (0..10).map(|i| job(JobKind::SweepIcmpBlitz, i as u8)));
        let first_20 = drain(&q).into_iter().take(20).filter(|j| j.kind.is_sweep()).count();
        assert_eq!(first_20, 10, "every sweep job is served within the first 20 pops");
    }

    #[test]
    fn retrigger_only_drops_queued_sweep_jobs() {
        let snapshot = snapshot_with(vec![seen_host(ip(1)), seen_host(ip(2))]);
        let q = ProbeQueue::new();
        let mut sweep = SweepTracker::new();
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let now = Instant::now();
        start_sweep(&snapshot, &q, &mut sweep, &mut live, 1, now);
        q.push(Lane::Live, job(JobKind::LivePulse, 7));
        q.push(Lane::Urgent, job(JobKind::FocusedTurbo, 8));
        start_sweep(&snapshot, &q, &mut sweep, &mut live, 1, now);
        let jobs = drain(&q);
        assert_eq!(jobs.len(), 4);
        assert_eq!(jobs.iter().filter(|j| j.kind.is_sweep()).count(), 2);
        assert!(jobs.iter().filter(|j| j.kind.is_sweep()).all(|j| j.sweep_id == sweep.id()));
    }

    #[test]
    fn arp_refresh_fills_missing_mac_and_vendor_on_seen_hosts() {
        let (seen, unseen) = (ip(20), ip(21));
        let mut hosts = HashMap::new();
        let mut h = seen_host(seen);
        h.enriching = false;
        h.enriched = true;
        hosts.insert(seen, h);
        hosts.insert(unseen, host(unseen, false));

        let mut arp = HashMap::new();
        // A Synology prefix: vendor is filled in and the device is re-classified.
        arp.insert(Ipv4Addr::new(10, 0, 0, 20), "00:11:32:AA:BB:CC".to_string());
        arp.insert(Ipv4Addr::new(10, 0, 0, 21), "00:11:32:AA:BB:CD".to_string());
        apply_arp(&arp, &mut hosts);

        let h = &hosts[&seen];
        assert_eq!(h.mac.as_deref(), Some("00:11:32:AA:BB:CC"));
        assert_eq!(h.vendor.as_deref(), Some("Synology"));
        assert_eq!(h.device_kind, crate::model::DeviceKind::Nas);
        assert!(h.enriched, "first MAC sighting needs no re-enrichment");
        assert_eq!(hosts[&unseen].mac, None, "undiscovered addresses are left alone");
    }

    #[test]
    fn changed_mac_marks_host_for_re_enrichment() {
        let a = ip(22);
        let mut hosts = HashMap::new();
        let mut h = seen_host(a);
        h.enriching = false;
        h.enriched = true;
        h.mac = Some("00:11:32:AA:BB:CC".into());
        h.vendor = Some("Synology".into());
        h.hostname = Some("nas-01".into());
        h.open_ports = vec![445, 5000];
        h.refresh_device_kind();
        assert_eq!(h.device_kind, crate::model::DeviceKind::Nas);
        hosts.insert(a, h);
        let mut arp = HashMap::new();
        arp.insert(Ipv4Addr::new(10, 0, 0, 22), "00:0C:29:00:00:01".to_string());
        apply_arp(&arp, &mut hosts);
        let h = &hosts[&a];
        assert_eq!(h.vendor.as_deref(), Some("VMware"));
        assert!(!h.enriched);
        assert_eq!(h.hostname, None, "the old device's name is dropped");
        assert!(h.open_ports.is_empty());
        assert_ne!(h.device_kind, crate::model::DeviceKind::Nas);

        // The next reply schedules enrichment.
        let mut sweep = SweepTracker::new();
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let job = apply_outcome(&outcome(JobKind::LivePulse, a, 0, 0, Some(1.0)), &mut sweep, &mut live, &mut hosts);
        assert!(job.is_some());
    }

    #[test]
    fn enriched_hosts_are_re_enriched_on_recovery_and_when_stale() {
        let a = ip(23);
        let mut hosts = HashMap::new();
        let mut h = seen_host(a);
        h.enriching = false;
        h.enriched = true;
        h.enriched_at = Some(Instant::now());
        hosts.insert(a, h);
        let mut sweep = SweepTracker::new();
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        let mut apply = |rtt: Option<f32>, when: Instant, hosts: &mut HashMap<IpAddr, HostTelemetry>| {
            let mut o = outcome(JobKind::LivePulse, a, 0, 0, rtt);
            o.when = when;
            apply_outcome(&o, &mut sweep, &mut live, hosts)
        };
        let now = Instant::now();

        // Fresh and steady: nothing to do.
        assert!(apply(Some(1.0), now, &mut hosts).is_none());

        // Goes Down, then comes back: re-enrich once.
        for _ in 0..3 {
            assert!(apply(None, now, &mut hosts).is_none());
        }
        assert_eq!(hosts[&a].status, HostStatus::Down);
        assert!(apply(Some(1.0), now, &mut hosts).is_some());
        assert!(apply(Some(1.0), now, &mut hosts).is_none(), "already enriching");

        // Result arrives; much later the data is stale and is refreshed again.
        apply_enrichment(
            enrich::EnrichmentResult {
                ip: a,
                hostname: None,
                mac: None,
                vendor: None,
                open_ports: vec![22],
            },
            0,
            &mut hosts,
            now,
        );
        assert!(!hosts[&a].enriching);
        assert!(apply(Some(1.0), now + RE_ENRICH_AFTER - Duration::from_secs(1), &mut hosts).is_none());
        assert!(apply(Some(1.0), now + RE_ENRICH_AFTER, &mut hosts).is_some());
    }

    #[test]
    fn enrichment_keeps_known_name_and_mac_when_lookups_come_back_empty() {
        let a = ip(24);
        let mut hosts = HashMap::new();
        let mut h = seen_host(a);
        h.hostname = Some("nas-01".into());
        h.mac = Some("00:11:32:AA:BB:CC".into());
        h.vendor = Some("Synology".into());
        hosts.insert(a, h);
        let now = Instant::now();
        apply_enrichment(
            enrich::EnrichmentResult {
                ip: a,
                hostname: None,
                mac: None,
                vendor: None,
                open_ports: vec![],
            },
            0,
            &mut hosts,
            now,
        );
        let h = &hosts[&a];
        assert_eq!(h.hostname.as_deref(), Some("nas-01"));
        assert_eq!(h.vendor.as_deref(), Some("Synology"));
        assert_eq!(h.device_kind, crate::model::DeviceKind::Nas);
        assert_eq!(h.enriched_at, Some(now));
    }

    #[test]
    fn enrichment_drops_old_name_when_the_mac_changed() {
        let a = ip(25);
        let mut hosts = HashMap::new();
        let mut h = seen_host(a);
        h.hostname = Some("nas-01".into());
        h.mac = Some("00:11:32:AA:BB:CC".into());
        h.vendor = Some("Synology".into());
        hosts.insert(a, h);
        apply_enrichment(
            enrich::EnrichmentResult {
                ip: a,
                hostname: None,
                mac: Some("00:0C:29:00:00:01".into()),
                vendor: Some("VMware".into()),
                open_ports: vec![],
            },
            0,
            &mut hosts,
            Instant::now(),
        );
        let h = &hosts[&a];
        assert_eq!(h.hostname, None);
        assert_eq!(h.vendor.as_deref(), Some("VMware"));
        assert_ne!(h.device_kind, crate::model::DeviceKind::Nas);
    }

    #[test]
    fn enrichment_started_before_a_device_swap_is_discarded() {
        let a = ip(26);
        let mut hosts = HashMap::new();
        let mut h = seen_host(a);
        h.mac = Some("00:11:32:AA:BB:CC".into());
        h.vendor = Some("Synology".into());
        h.hostname = Some("nas-01".into());
        hosts.insert(a, h);

        // A lookup for the NAS is queued...
        let mut sweep = SweepTracker::new();
        let mut live = LiveScheduler::new(Duration::from_millis(1000));
        hosts.get_mut(&a).unwrap().enriched = false;
        hosts.get_mut(&a).unwrap().enriching = false;
        let job = apply_outcome(&outcome(JobKind::LivePulse, a, 0, 0, Some(1.0)), &mut sweep, &mut live, &mut hosts)
            .expect("enrichment queued");

        // ...then ARP shows another device on the address before the result comes back.
        let mut arp = HashMap::new();
        arp.insert(Ipv4Addr::new(10, 0, 0, 26), "00:0C:29:00:00:01".to_string());
        apply_arp(&arp, &mut hosts);

        apply_enrichment(
            enrich::EnrichmentResult {
                ip: a,
                hostname: Some("nas-01".into()),
                mac: Some("00:11:32:AA:BB:CC".into()),
                vendor: Some("Synology".into()),
                open_ports: vec![445, 5000],
            },
            job.epoch,
            &mut hosts,
            Instant::now(),
        );
        let h = &hosts[&a];
        assert_eq!(h.mac.as_deref(), Some("00:0C:29:00:00:01"));
        assert_eq!(h.vendor.as_deref(), Some("VMware"));
        assert_eq!(h.hostname, None);
        assert!(h.open_ports.is_empty());
        assert!(!h.enriched && !h.enriching);

        // The new device is enriched on its next reply, with the new epoch.
        let next = apply_outcome(&outcome(JobKind::LivePulse, a, 0, 0, Some(1.0)), &mut sweep, &mut live, &mut hosts)
            .expect("re-enrichment queued");
        assert_eq!(next.epoch, hosts[&a].identity_epoch);
        assert_ne!(next.epoch, job.epoch);
    }

    /// End-to-end check of the real engine against loopback: hosts come up, settings reach the
    /// snapshot, pause stops probing, and a new profile replaces the targets. Live probes fall
    /// back to TCP (a refused connection counts as up), so this also passes where ICMP sockets
    /// are not allowed.
    #[test]
    fn engine_probes_loopback_and_follows_commands() {
        use crate::cidr::compile_profile;
        use crate::model::{NetworkGroup, Profile};

        fn profile(id: &str, targets: &[&str]) -> Profile {
            Profile {
                id: id.to_string(),
                name: id.to_string(),
                description: String::new(),
                groups: vec![NetworkGroup {
                    id: format!("{id}-g"),
                    name: "Loopback".to_string(),
                    accent: GroupAccent::default(),
                    enabled: true,
                    targets: targets.iter().map(|t| t.to_string()).collect(),
                }],
            }
        }
        fn wait_for(engine: &EngineHandle, what: &str, cond: impl Fn(&EngineSnapshot) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < deadline {
                if cond(&engine.snapshot.read().unwrap()) {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
            panic!("timed out waiting for: {what}");
        }
        let sent = |engine: &EngineHandle, ip: IpAddr| engine.snapshot.read().unwrap().hosts[&ip].sent_count;

        let one = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let two = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let settings = EngineSettings {
            live_interval_ms: 250,
            background_sweep_secs: 0,
            service_scan: false,
            tcp_sweep_fallback: false,
        };
        let engine = EngineHandle::spawn(compile_profile(&profile("first", &["127.0.0.1 # lo"]), false), settings);

        wait_for(&engine, "127.0.0.1 up", |s| s.hosts[&one].status.is_reachable());

        engine.send(EngineCommand::UpdateSettings(EngineSettings { service_scan: true, ..settings }));
        wait_for(&engine, "service scan on in the snapshot", |s| s.service_scan);

        engine.send(EngineCommand::SetPaused(true));
        wait_for(&engine, "paused", |s| s.paused);
        // Let a probe that was already running finish, then nothing new may be sent.
        thread::sleep(Duration::from_millis(1500));
        let before = sent(&engine, one);
        thread::sleep(Duration::from_millis(1200));
        assert_eq!(sent(&engine, one), before, "probes kept going while paused");

        engine.send(EngineCommand::SetPaused(false));
        wait_for(&engine, "probing resumed", |s| s.hosts[&one].sent_count > before);

        engine.send(EngineCommand::LoadProfile(compile_profile(
            &profile("second", &["127.0.0.2 # two"]),
            false,
        )));
        wait_for(&engine, "second profile loaded", |s| {
            s.profile_id == "second" && s.hosts.contains_key(&two) && !s.hosts.contains_key(&one)
        });
        wait_for(&engine, "127.0.0.2 up", |s| s.hosts[&two].status.is_reachable());
        engine.shutdown();
    }
}
