pub mod enrich;
pub mod icmp_unix;
pub mod icmp_win;
pub mod probe;

use crate::engine::enrich::enrich_host;
use crate::engine::probe::{hybrid_probe, icmp_only_probe, icmp_mode_label, read_arp_table, tcp_rtt_probe};
use crate::model::{CompiledProfile, EngineSnapshot, HostStatus, HostTelemetry, ProbeMethod};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum EngineCommand {
    LoadProfile(CompiledProfile),
    TriggerSweep,
    SetPaused(bool),
    SetFocusedHost(Option<IpAddr>),
    Shutdown,
}

pub struct EngineHandle {
    tx: mpsc::Sender<EngineCommand>,
    pub snapshot: Arc<RwLock<EngineSnapshot>>,
    alive: Arc<AtomicBool>,
}

impl EngineHandle {
    pub fn spawn(initial: CompiledProfile, live_interval_ms: u64, background_sweep_secs: u64) -> Self {
        let (tx, rx) = mpsc::channel::<EngineCommand>();
        let alive = Arc::new(AtomicBool::new(true));
        let mut initial_snap = build_snapshot_from_compiled(&initial);
        initial_snap.icmp_mode_label = icmp_mode_label();
        let snapshot = Arc::new(RwLock::new(initial_snap));

        let snap_clone = Arc::clone(&snapshot);
        let alive_clone = Arc::clone(&alive);

        thread::Builder::new()
            .name("sling-coordinator".into())
            .spawn(move || {
                run_coordinator(
                    rx,
                    snap_clone,
                    alive_clone,
                    initial,
                    live_interval_ms,
                    background_sweep_secs,
                );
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
    }
}

#[derive(Debug, Clone)]
struct ProbeJob {
    generation: u64,
    ip: IpAddr,
    kind: JobKind,
}

#[derive(Debug, Clone, Copy)]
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

/// Lightweight bounded job queue shared by worker threads (zero tokio overhead).
struct WorkQueue<T> {
    queue: Mutex<VecDeque<T>>,
    cv: Condvar,
    closed: AtomicBool,
}

impl<T> WorkQueue<T> {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
            closed: AtomicBool::new(false),
        }
    }

    fn push(&self, item: T) {
        if let Ok(mut q) = self.queue.lock() {
            q.push_back(item);
            self.cv.notify_one();
        }
    }

    fn push_front(&self, item: T) {
        if let Ok(mut q) = self.queue.lock() {
            q.push_front(item);
            self.cv.notify_one();
        }
    }

    fn clear(&self) {
        if let Ok(mut q) = self.queue.lock() {
            q.clear();
        }
    }

    fn pop(&self) -> Option<T> {
        let mut q = self.queue.lock().ok()?;
        loop {
            if let Some(item) = q.pop_front() {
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

#[derive(Debug)]
struct EnrichJob {
    generation: u64,
    ip: IpAddr,
    is_explicit: bool,
    existing_label: Option<String>,
}

struct ProbeOutcome {
    generation: u64,
    ip: IpAddr,
    kind: JobKind,
    rtt_ms: Option<f32>,
    method: ProbeMethod,
    when: Instant,
}

fn run_coordinator(
    rx: mpsc::Receiver<EngineCommand>,
    snapshot: Arc<RwLock<EngineSnapshot>>,
    alive: Arc<AtomicBool>,
    initial: CompiledProfile,
    live_interval_ms: u64,
    background_sweep_secs: u64,
) {
    let generation = Arc::new(AtomicU64::new(1));
    let probe_queue = Arc::new(WorkQueue::<ProbeJob>::new());
    let enrich_queue = Arc::new(WorkQueue::<EnrichJob>::new());
    let (outcome_tx, outcome_rx) = mpsc::channel::<ProbeOutcome>();
    let (enrich_tx, enrich_rx) = mpsc::channel::<(u64, enrich::EnrichmentResult)>();
    let arp_cache = Arc::new(RwLock::new(read_arp_table()));

    // Spawn 64 lightweight probe workers for blazing parallel sweeps + continuous pings
    const PROBE_WORKERS: usize = 64;
    let mut worker_handles = Vec::with_capacity(PROBE_WORKERS + 8);
    for idx in 0..PROBE_WORKERS {
        let pq = Arc::clone(&probe_queue);
        let gen = Arc::clone(&generation);
        let otx = outcome_tx.clone();
        if let Ok(h) = thread::Builder::new()
            .name(format!("sling-probe-{}", idx))
            .spawn(move || {
                while let Some(job) = pq.pop() {
                    if job.generation != gen.load(Ordering::Relaxed) {
                        continue;
                    }
                    let (rtt_ms, method) = match job.kind {
                        JobKind::SweepIcmpBlitz => {
                            if let Some(rtt) = icmp_only_probe(job.ip, Duration::from_millis(240)) {
                                (Some(rtt), ProbeMethod::Icmp)
                            } else {
                                (None, ProbeMethod::None)
                            }
                        }
                        JobKind::SweepTcpFallback => {
                            if let Some((rtt, m)) =
                                tcp_rtt_probe(job.ip, &[443, 80, 22, 445], Duration::from_millis(120))
                            {
                                (Some(rtt), m)
                            } else {
                                (None, ProbeMethod::None)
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
                    };
                    let _ = otx.send(ProbeOutcome {
                        generation: job.generation,
                        ip: job.ip,
                        kind: job.kind,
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
        if let Ok(h) = thread::Builder::new()
            .name(format!("sling-enrich-{}", idx))
            .spawn(move || {
                while let Some(job) = eq.pop() {
                    if job.generation != gen.load(Ordering::Relaxed) {
                        continue;
                    }
                    let table: HashMap<Ipv4Addr, String> = arp
                        .read()
                        .map(|g| g.clone())
                        .unwrap_or_default();
                    let res = enrich_host(
                        job.ip,
                        job.is_explicit,
                        job.existing_label.as_deref(),
                        &table,
                    );
                    let _ = etx.send((job.generation, res));
                }
            })
        {
            worker_handles.push(h);
        }
    }

    let mut paused = false;
    let mut focused_host: Option<IpAddr> = None;
    let mut current_gen = 1u64;

    // Sweep state tracking
    let mut sweep_total_phase_a = 0usize;
    let mut sweep_done_phase_a = 0usize;
    let mut sweep_phase_b_pending: Vec<IpAddr> = Vec::new();
    let mut sweep_total_phase_b = 0usize;
    let mut sweep_done_phase_b = 0usize;
    let mut sweep_active = false;
    let mut last_sweep_started = Instant::now() - Duration::from_secs(600);
    let mut last_live_tick = Instant::now() - Duration::from_secs(10);
    let mut last_turbo_tick = Instant::now();
    let mut last_arp_refresh = Instant::now();
    let mut probes_completed_window: VecDeque<Instant> = VecDeque::new();

    // Helper closure to kick off a full CIDR sweep (Phase A ICMP blitz + explicit endpoints)
    let start_sweep = |snap: &Arc<RwLock<EngineSnapshot>>,
                       pq: &Arc<WorkQueue<ProbeJob>>,
                       gen_id: u64,
                       sweep_total_a: &mut usize,
                       sweep_done_a: &mut usize,
                       phase_b_list: &mut Vec<IpAddr>,
                       sweep_total_b: &mut usize,
                       sweep_done_b: &mut usize,
                       active: &mut bool,
                       started_at: &mut Instant| {
        phase_b_list.clear();
        *sweep_done_a = 0;
        *sweep_done_b = 0;
        *sweep_total_b = 0;
        *started_at = Instant::now();

        let targets: Vec<(IpAddr, bool)> = if let Ok(guard) = snap.read() {
            guard
                .host_order
                .iter()
                .filter_map(|ip| guard.hosts.get(ip).map(|h| (*ip, h.is_explicit_endpoint)))
                .collect()
        } else {
            Vec::new()
        };

        // Explicit endpoints always run full hybrid LivePulse immediately so WAN beacons never wait
        let mut cidr_ips = Vec::new();
        for (ip, is_explicit) in targets {
            if is_explicit {
                pq.push_front(ProbeJob {
                    generation: gen_id,
                    ip,
                    kind: JobKind::LivePulse,
                });
            } else {
                cidr_ips.push(ip);
            }
        }

        *sweep_total_a = cidr_ips.len();
        *active = !cidr_ips.is_empty();
        for ip in cidr_ips {
            pq.push(ProbeJob {
                generation: gen_id,
                ip,
                kind: JobKind::SweepIcmpBlitz,
            });
        }
        if let Ok(mut guard) = snap.write() {
            guard.sweep_in_progress = *active;
            guard.sweep_progress = 0.0;
        }
    };

    // Kick off initial instant sweep right on startup!
    if !initial.targets.is_empty() {
        start_sweep(
            &snapshot,
            &probe_queue,
            current_gen,
            &mut sweep_total_phase_a,
            &mut sweep_done_phase_a,
            &mut sweep_phase_b_pending,
            &mut sweep_total_phase_b,
            &mut sweep_done_phase_b,
            &mut sweep_active,
            &mut last_sweep_started,
        );
    }

    while alive.load(Ordering::Relaxed) {
        // 1. Drain UI commands
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                EngineCommand::LoadProfile(compiled) => {
                    current_gen = generation.fetch_add(1, Ordering::SeqCst) + 1;
                    probe_queue.clear();
                    enrich_queue.clear();
                    let mut new_snap = build_snapshot_from_compiled(&compiled);
                    new_snap.paused = paused;
                    if let Ok(mut guard) = snapshot.write() {
                        *guard = new_snap;
                    }
                    focused_host = None;
                    if !paused {
                        start_sweep(
                            &snapshot,
                            &probe_queue,
                            current_gen,
                            &mut sweep_total_phase_a,
                            &mut sweep_done_phase_a,
                            &mut sweep_phase_b_pending,
                            &mut sweep_total_phase_b,
                            &mut sweep_done_phase_b,
                            &mut sweep_active,
                            &mut last_sweep_started,
                        );
                    }
                }
                EngineCommand::TriggerSweep => {
                    if !paused {
                        start_sweep(
                            &snapshot,
                            &probe_queue,
                            current_gen,
                            &mut sweep_total_phase_a,
                            &mut sweep_done_phase_a,
                            &mut sweep_phase_b_pending,
                            &mut sweep_total_phase_b,
                            &mut sweep_done_phase_b,
                            &mut sweep_active,
                            &mut last_sweep_started,
                        );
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
                        sweep_active = false;
                    }
                }
                EngineCommand::SetFocusedHost(ip) => {
                    focused_host = ip;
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

        // 2. Periodically refresh OS ARP table (every 4s) for MAC/vendor discovery
        let now = Instant::now();
        if now.duration_since(last_arp_refresh) >= Duration::from_secs(4) {
            last_arp_refresh = now;
            let fresh = read_arp_table();
            if let Ok(mut cache) = arp_cache.write() {
                *cache = fresh;
            }
        }

        // 3. Apply incoming probe outcomes in a single batched write lock
        let mut batched_outcomes = Vec::new();
        while let Ok(o) = outcome_rx.try_recv() {
            if o.generation == current_gen {
                batched_outcomes.push(o);
            }
        }

        let mut batched_enrich = Vec::new();
        while let Ok((g, e)) = enrich_rx.try_recv() {
            if g == current_gen {
                batched_enrich.push(e);
            }
        }

        if !batched_outcomes.is_empty() || !batched_enrich.is_empty() {
            let mut newly_discovered_for_enrich: Vec<EnrichJob> = Vec::new();

            if let Ok(mut snap) = snapshot.write() {
                for outcome in batched_outcomes {
                    probes_completed_window.push_back(outcome.when);

                    match outcome.kind {
                        JobKind::SweepIcmpBlitz => {
                            sweep_done_phase_a += 1;
                            if outcome.rtt_ms.is_none() {
                                // Only queue TCP fallback if this IP wasn't already known alive
                                let already_alive = snap
                                    .hosts
                                    .get(&outcome.ip)
                                    .map(|h| h.ever_seen)
                                    .unwrap_or(false);
                                if !already_alive {
                                    sweep_phase_b_pending.push(outcome.ip);
                                }
                            }
                        }
                        JobKind::SweepTcpFallback => {
                            sweep_done_phase_b += 1;
                        }
                        _ => {}
                    }

                    if let Some(host) = snap.hosts.get_mut(&outcome.ip) {
                        // During Phase A blitz, don't record a loss for silent unknown IPs until Phase B TCP fallback finishes
                        let record_it = match outcome.kind {
                            JobKind::SweepIcmpBlitz => outcome.rtt_ms.is_some() || host.ever_seen,
                            _ => true,
                        };
                        if record_it {
                            let became_seen =
                                host.record_probe(outcome.rtt_ms, outcome.method, outcome.when);
                            if (became_seen || (host.ever_seen && !host.enriched && !host.enriching))
                                && !host.enriching
                            {
                                host.enriching = true;
                                newly_discovered_for_enrich.push(EnrichJob {
                                    generation: current_gen,
                                    ip: host.ip,
                                    is_explicit: host.is_explicit_endpoint,
                                    existing_label: host.input_label.clone(),
                                });
                            }
                        }
                    }
                }

                // Transition from Phase A -> Phase B TCP fallback once Phase A completes
                if sweep_active
                    && sweep_total_phase_a > 0
                    && sweep_done_phase_a >= sweep_total_phase_a
                    && sweep_total_phase_b == 0
                {
                    if !sweep_phase_b_pending.is_empty() && !paused {
                        // Refresh ARP table right after Phase A blitz so LAN MACs are hot!
                        let fresh_arp = read_arp_table();
                        if let Ok(mut cache) = arp_cache.write() {
                            *cache = fresh_arp;
                        }
                        sweep_total_phase_b = sweep_phase_b_pending.len();
                        for ip in sweep_phase_b_pending.drain(..) {
                            probe_queue.push(ProbeJob {
                                generation: current_gen,
                                ip,
                                kind: JobKind::SweepTcpFallback,
                            });
                        }
                    } else {
                        sweep_active = false;
                    }
                }

                if sweep_active
                    && sweep_total_phase_b > 0
                    && sweep_done_phase_b >= sweep_total_phase_b
                {
                    sweep_active = false;
                }

                // Apply enrichment results
                for res in batched_enrich {
                    if let Some(host) = snap.hosts.get_mut(&res.ip) {
                        if res.hostname.is_some() {
                            host.hostname = res.hostname;
                        }
                        if res.mac.is_some() {
                            host.mac = res.mac;
                        }
                        if res.vendor.is_some() {
                            host.vendor = res.vendor;
                        }
                        host.open_ports = res.open_ports;
                        host.device_kind = res.device_kind;
                        host.enriched = true;
                        host.enriching = false;
                    }
                }

                // Recompute aggregate counters & median RTT
                let mut alive_c = 0usize;
                let mut deg_c = 0usize;
                let mut down_c = 0usize;
                let mut rtts = Vec::new();
                for h in snap.hosts.values() {
                    match h.status {
                        HostStatus::Alive => {
                            alive_c += 1;
                            if let Some(r) = h.last_rtt_ms {
                                rtts.push(r);
                            }
                        }
                        HostStatus::Degraded => {
                            deg_c += 1;
                            if let Some(r) = h.last_rtt_ms {
                                rtts.push(r);
                            }
                        }
                        HostStatus::Down => down_c += 1,
                        HostStatus::Unknown => {}
                    }
                }
                rtts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
                snap.alive_count = alive_c;
                snap.degraded_count = deg_c;
                snap.down_count = down_c;
                snap.median_rtt_ms = if rtts.is_empty() {
                    None
                } else {
                    Some(rtts[rtts.len() / 2])
                };

                // Sweep progress calculation (Phase A = 60%, Phase B = 40%)
                snap.sweep_in_progress = sweep_active;
                snap.sweep_progress = if !sweep_active {
                    1.0
                } else {
                    let pa = if sweep_total_phase_a > 0 {
                        (sweep_done_phase_a as f32 / sweep_total_phase_a as f32).min(1.0)
                    } else {
                        1.0
                    };
                    let pb = if sweep_total_phase_b > 0 {
                        (sweep_done_phase_b as f32 / sweep_total_phase_b as f32).min(1.0)
                    } else {
                        0.0
                    };
                    pa * 0.6 + pb * 0.4
                };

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

            // Enqueue enrichment jobs outside snapshot lock
            for job in newly_discovered_for_enrich {
                enrich_queue.push(job);
            }
        }

        // 4. Adaptive Two-Tier "Smart Pulse" scheduling
        if !paused {
            let now = Instant::now();

            // Turbo 250ms pulse on currently inspected host!
            if let Some(fip) = focused_host {
                if now.duration_since(last_turbo_tick) >= Duration::from_millis(250) {
                    last_turbo_tick = now;
                    probe_queue.push_front(ProbeJob {
                        generation: current_gen,
                        ip: fip,
                        kind: JobKind::FocusedTurbo,
                    });
                }
            }

            // Tier 1: Continuous 1s pulse for all discovered hosts & explicit endpoints
            if now.duration_since(last_live_tick) >= Duration::from_millis(live_interval_ms) {
                last_live_tick = now;
                let live_ips: Vec<IpAddr> = if let Ok(snap) = snapshot.read() {
                    snap.hosts
                        .values()
                        .filter(|h| (h.ever_seen || h.is_explicit_endpoint) && Some(h.ip) != focused_host)
                        .map(|h| h.ip)
                        .collect()
                } else {
                    Vec::new()
                };
                for ip in live_ips {
                    probe_queue.push_front(ProbeJob {
                        generation: current_gen,
                        ip,
                        kind: JobKind::LivePulse,
                    });
                }
            }

            // Tier 2: Gentle periodic CIDR background sweep to catch newly connected hosts
            if !sweep_active
                && background_sweep_secs > 0
                && now.duration_since(last_sweep_started) >= Duration::from_secs(background_sweep_secs)
            {
                start_sweep(
                    &snapshot,
                    &probe_queue,
                    current_gen,
                    &mut sweep_total_phase_a,
                    &mut sweep_done_phase_a,
                    &mut sweep_phase_b_pending,
                    &mut sweep_total_phase_b,
                    &mut sweep_done_phase_b,
                    &mut sweep_active,
                    &mut last_sweep_started,
                );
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
