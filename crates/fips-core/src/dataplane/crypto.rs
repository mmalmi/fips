use std::cell::UnsafeCell;
use std::sync::{Condvar, LazyLock, Mutex, Weak};
use std::sync::atomic::{
    AtomicBool, AtomicUsize, Ordering::Acquire, Ordering::Relaxed, Ordering::Release,
};

const DATAPLANE_AEAD_WORKER_FAIRNESS_PACKETS: usize = 8;
const DATAPLANE_AEAD_JOB_PACKETS: usize =
    crate::node::FIPS_ENDPOINT_DIRECT_PACKET_RUN_MAX_PACKETS;
const DATAPLANE_AEAD_IDLE_WORKER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) struct PreparedCryptoRun {
    run: CryptoOwnerRun,
    cipher: AeadKey,
}

impl PreparedCryptoRun {
    fn open(work: CryptoWork, cipher: AeadKey, capacity: usize) -> Self {
        Self {
            run: CryptoOwnerRun::new(
                CryptoOwnerRunItem::open(work),
                capacity.clamp(1, DATAPLANE_AEAD_JOB_PACKETS),
            ),
            cipher,
        }
    }

    fn seal(work: OutboundCryptoWork, cipher: AeadKey, capacity: usize) -> Self {
        Self {
            run: CryptoOwnerRun::new(
                CryptoOwnerRunItem::seal(work),
                capacity.clamp(1, DATAPLANE_AEAD_JOB_PACKETS),
            ),
            cipher,
        }
    }

    // Returning the owned work item avoids a clone when a prepared run is full
    // or belongs to a different key epoch.
    #[allow(clippy::result_large_err)]
    fn try_push_open(&mut self, work: CryptoWork) -> Result<(), CryptoWork> {
        if self.run.len() >= DATAPLANE_AEAD_JOB_PACKETS
            || !self.run.matches(
                &work.reservation,
                true,
                work.is_open_fsp_session_payload(),
            )
        {
            return Err(work);
        }
        self.run.push(CryptoOwnerRunItem::open(work));
        Ok(())
    }

    // As above, the large error value intentionally returns packet ownership.
    #[allow(clippy::result_large_err)]
    fn try_push_seal(&mut self, work: OutboundCryptoWork) -> Result<(), OutboundCryptoWork> {
        if self.run.len() >= DATAPLANE_AEAD_JOB_PACKETS
            || !self.run.matches(&work.reservation, false, false)
        {
            return Err(work);
        }
        self.run.push(CryptoOwnerRunItem::seal(work));
        Ok(())
    }

    #[cfg(test)]
    fn lane(&self) -> Lane {
        self.run
            .first_reservation()
            .expect("prepared crypto owner run contains work")
            .lane
    }

    fn into_parts(self) -> (CryptoOwnerRun, AeadKey) {
        (self.run, self.cipher)
    }
}

#[derive(Clone, Debug)]
struct DataplaneAeadWorkerCounters {
    in_flight: Arc<AtomicUsize>,
    bulk_in_flight: Arc<AtomicUsize>,
    background_in_flight: Arc<AtomicUsize>,
    ready: Arc<AtomicUsize>,
}

impl DataplaneAeadWorkerCounters {
    fn new() -> Self {
        Self {
            in_flight: Arc::new(AtomicUsize::new(0)),
            bulk_in_flight: Arc::new(AtomicUsize::new(0)),
            background_in_flight: Arc::new(AtomicUsize::new(0)),
            ready: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn add(&self, count: usize, lane: Lane) {
        self.in_flight.fetch_add(count, Relaxed);
        if lane != Lane::Priority {
            self.bulk_in_flight.fetch_add(count, Relaxed);
        }
        if lane == Lane::Background {
            self.background_in_flight.fetch_add(count, Relaxed);
        }
    }

    fn mark_ready(&self, count: usize) {
        self.ready.fetch_add(count, Relaxed);
    }

    fn retire(&self, count: usize, lane: Lane) {
        self.in_flight.fetch_sub(count, Relaxed);
        self.ready.fetch_sub(count, Relaxed);
        if lane != Lane::Priority {
            self.bulk_in_flight.fetch_sub(count, Relaxed);
        }
        if lane == Lane::Background {
            self.background_in_flight.fetch_sub(count, Relaxed);
        }
    }
}

#[derive(Debug)]
pub(crate) struct CryptoReadySlot {
    owner_shard: usize,
    owner: OwnerId,
    generation: u64,
    lane: Lane,
    first_order: OrderToken,
    len: usize,
    open_fsp_session_payload: AtomicBool,
    ready: AtomicBool,
    items: CryptoReadyItems,
    counters: Option<DataplaneAeadWorkerCounters>,
}

#[derive(Debug)]
struct CryptoReadyItems(UnsafeCell<Option<Vec<CryptoOwnerRunItem>>>);

// One crypto worker owns the whole item vector until it publishes the ready flag.
unsafe impl Sync for CryptoReadyItems {}

impl CryptoReadyItems {
    fn new(items: Vec<CryptoOwnerRunItem>) -> Self {
        Self(UnsafeCell::new(Some(items)))
    }

    /// # Safety
    /// This may run once, and `take` must not run until it publishes readiness.
    unsafe fn execute(&self, cipher: &AeadKey, is_open: bool) -> bool {
        let items = unsafe {
            (*self.0.get())
                .as_ref()
                .expect("AEAD owner run items already retired")
        };
        execute_crypto_owner_run(items, cipher, is_open)
    }

    /// # Safety
    /// All subruns must be finished, and this method may be called only once.
    unsafe fn take(&self) -> Vec<CryptoOwnerRunItem> {
        unsafe {
            (*self.0.get())
                .take()
                .expect("ready AEAD results already taken")
        }
    }
}

impl CryptoReadySlot {
    fn new(run: CryptoOwnerRun, counters: DataplaneAeadWorkerCounters) -> Self {
        let reservation = run
            .first_reservation()
            .expect("crypto owner run contains work");
        let owner_shard = reservation.owner_shard();
        let owner = reservation.owner;
        let generation = reservation.generation;
        let lane = reservation.lane;
        let first_order = reservation.order;
        let len = run.len();
        let open_fsp_session_payload = run.is_open_fsp_session_payload_run();
        Self {
            owner_shard,
            owner,
            generation,
            lane,
            first_order,
            len,
            open_fsp_session_payload: AtomicBool::new(open_fsp_session_payload),
            ready: AtomicBool::new(false),
            items: CryptoReadyItems::new(run.items),
            counters: Some(counters),
        }
    }

    pub(crate) fn completed(completion: CryptoCompletion) -> Arc<Self> {
        Self::from_completed_items(vec![CryptoOwnerRunItem::completed(completion)])
    }

    #[cfg(test)]
    fn completed_run(completions: Vec<CryptoCompletion>) -> Arc<Self> {
        Self::from_completed_items(
            completions
                .into_iter()
                .map(CryptoOwnerRunItem::completed)
                .collect(),
        )
    }

    fn from_completed_items(items: Vec<CryptoOwnerRunItem>) -> Arc<Self> {
        let reservation = &items
            .first()
            .expect("completed owner slot contains a result")
            .reservation;
        debug_assert!(items.iter().enumerate().all(|(index, item)| {
            item.reservation.owner_shard() == reservation.owner_shard()
                && item.reservation.owner == reservation.owner
                && item.reservation.generation == reservation.generation
                && item.reservation.lane == reservation.lane
                && item.reservation.order.0
                    == reservation.order.0.wrapping_add(index as u64)
        }));
        Arc::new(Self {
            owner_shard: reservation.owner_shard(),
            owner: reservation.owner,
            generation: reservation.generation,
            lane: reservation.lane,
            first_order: reservation.order,
            len: items.len(),
            open_fsp_session_payload: AtomicBool::new(false),
            ready: AtomicBool::new(true),
            items: CryptoReadyItems::new(items),
            counters: None,
        })
    }

    fn complete(&self) {
        if let Some(counters) = &self.counters {
            counters.mark_ready(self.len());
        }
        crate::perf_profile::record_dataplane_aead_ready_slot(self.len());
        self.ready.store(true, Release);
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.ready.load(Acquire)
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    fn take_results(&self) -> Vec<CryptoOwnerRunItem> {
        assert!(self.is_ready(), "owner retired an unready AEAD slot");
        // Ready is published only after every subrun finishes; owner retirement is single-threaded.
        unsafe { self.items.take() }
    }

    fn retire(&self, count: usize) {
        if let Some(counters) = &self.counters {
            counters.retire(count, self.lane);
        }
    }

    fn may_be_open_fsp_session_payload_run(&self) -> bool {
        self.open_fsp_session_payload.load(Relaxed)
    }

    pub(crate) fn owner_shard(&self) -> usize {
        self.owner_shard
    }

    pub(crate) fn owner(&self) -> OwnerId {
        self.owner
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn lane(&self) -> Lane {
        self.lane
    }

    pub(crate) fn first_order(&self) -> OrderToken {
        self.first_order
    }
}

#[derive(Debug)]
struct PreparedCryptoOwnerRun {
    slot: Arc<CryptoReadySlot>,
    cipher: AeadKey,
    is_open: bool,
    readiness_notify: Arc<tokio::sync::Notify>,
    queued_at: Option<crate::perf_profile::TraceStamp>,
}

#[derive(Debug, Default)]
struct CryptoOwnerRunQueue {
    priority: VecDeque<PreparedCryptoOwnerRun>,
    bulk: VecDeque<PreparedCryptoOwnerRun>,
    background: VecDeque<PreparedCryptoOwnerRun>,
    priority_packets_with_bulk_waiting: usize,
    sleeping_waiters: usize,
    active_workers: usize,
    max_workers: usize,
    closed: bool,
}

impl CryptoOwnerRunQueue {
    fn queued_len(&self) -> usize {
        self.priority.len() + self.bulk.len() + self.background.len()
    }
}

#[derive(Debug)]
struct CryptoWorkerQueue {
    runs: Mutex<CryptoOwnerRunQueue>,
    available: Condvar,
}

impl CryptoWorkerQueue {
    #[cfg(test)]
    fn new() -> Self {
        Self::new_with_max_workers(1)
    }

    fn new_with_max_workers(max_workers: usize) -> Self {
        Self {
            runs: Mutex::new(CryptoOwnerRunQueue {
                max_workers: max_workers.max(1),
                ..CryptoOwnerRunQueue::default()
            }),
            available: Condvar::new(),
        }
    }

    fn reserve_initial_worker(&self) {
        let mut runs = self.runs.lock().expect("AEAD worker queue poisoned");
        runs.active_workers = runs.active_workers.saturating_add(1);
    }

    fn release_unspawned_workers(&self, count: usize) {
        if count == 0 {
            return;
        }
        let mut runs = self.runs.lock().expect("AEAD worker queue poisoned");
        runs.active_workers = runs.active_workers.saturating_sub(count);
    }

    #[cfg(test)]
    fn active_workers(&self) -> usize {
        self.runs
            .lock()
            .expect("AEAD worker queue poisoned")
            .active_workers
    }

    #[cfg(test)]
    fn push(&self, run: PreparedCryptoOwnerRun) {
        let _ = self.push_batch(&mut vec![run]);
    }

    fn push_batch(&self, batch: &mut Vec<PreparedCryptoOwnerRun>) -> usize {
        let count = batch.len();
        if count == 0 {
            return 0;
        }
        let (waiters, spawn_count) = {
            let mut runs = self.runs.lock().expect("AEAD worker queue poisoned");
            assert!(!runs.closed, "AEAD worker queue closed");
            for run in batch.drain(..) {
                match run.slot.lane() {
                    Lane::Priority => runs.priority.push_back(run),
                    Lane::Bulk => runs.bulk.push_back(run),
                    Lane::Background => runs.background.push_back(run),
                }
            }
            let waiters = runs.sleeping_waiters;
            let deficit = runs.queued_len().saturating_sub(waiters);
            let spawn_count = if runs.active_workers == 0 {
                deficit.max(1).min(runs.max_workers)
            } else {
                deficit.min(runs.max_workers.saturating_sub(runs.active_workers))
            };
            runs.active_workers = runs.active_workers.saturating_add(spawn_count);
            (waiters, spawn_count)
        };
        let wake = count.min(waiters);
        if wake > 0 {
            if wake >= waiters && waiters > 1 {
                self.available.notify_all();
            } else {
                for _ in 0..wake {
                    self.available.notify_one();
                }
            }
        }
        spawn_count
    }

    fn pop_locked(runs: &mut CryptoOwnerRunQueue) -> Option<PreparedCryptoOwnerRun> {
        let run = if runs.bulk.is_empty() {
            runs.priority_packets_with_bulk_waiting = 0;
            runs.priority.pop_front()
        } else if runs.priority.is_empty()
            || runs.priority_packets_with_bulk_waiting >= DATAPLANE_AEAD_WORKER_FAIRNESS_PACKETS
        {
            runs.priority_packets_with_bulk_waiting = 0;
            runs.bulk.pop_front()
        } else {
            let run = runs.priority.pop_front();
            if let Some(run) = &run {
                runs.priority_packets_with_bulk_waiting = runs
                    .priority_packets_with_bulk_waiting
                    .saturating_add(run.slot.len());
            }
            run
        }
        .or_else(|| runs.background.pop_front())?;
        // Retirement is ordered per owner. Finish the one earlier free
        // dependency before higher-class work, even under sustained load.
        if run.slot.lane() != Lane::Background
            && let Some(index) = runs.background.iter().position(|earlier| {
                earlier.slot.owner() == run.slot.owner()
                    && earlier.slot.generation() == run.slot.generation()
                    && earlier.slot.first_order().0 < run.slot.first_order().0
            })
        {
            let dependency = runs.background.remove(index);
            match run.slot.lane() {
                Lane::Priority => runs.priority.push_front(run),
                Lane::Bulk => runs.bulk.push_front(run),
                Lane::Background => unreachable!(),
            }
            return dependency;
        }
        Some(run)
    }

    #[cfg(test)]
    fn pop(&self) -> Option<PreparedCryptoOwnerRun> {
        self.pop_with_timeout(None)
    }

    fn pop_with_timeout(
        &self,
        idle_timeout: Option<std::time::Duration>,
    ) -> Option<PreparedCryptoOwnerRun> {
        let mut runs = self.runs.lock().expect("AEAD worker queue poisoned");
        loop {
            if let Some(run) = Self::pop_locked(&mut runs) {
                return Some(run);
            }
            if runs.closed {
                runs.active_workers = runs.active_workers.saturating_sub(1);
                return None;
            }
            runs.sleeping_waiters = runs.sleeping_waiters.saturating_add(1);
            let timed_out = match idle_timeout {
                Some(timeout) => {
                    let (guard, wait_result) = self
                        .available
                        .wait_timeout(runs, timeout)
                        .expect("AEAD worker queue poisoned");
                    runs = guard;
                    wait_result.timed_out()
                }
                None => {
                    runs = self
                        .available
                        .wait(runs)
                        .expect("AEAD worker queue poisoned");
                    false
                }
            };
            runs.sleeping_waiters = runs.sleeping_waiters.saturating_sub(1);
            if timed_out && runs.queued_len() == 0 && !runs.closed && runs.active_workers > 1 {
                runs.active_workers -= 1;
                return None;
            }
        }
    }

    fn close(&self) {
        let mut runs = self.runs.lock().expect("AEAD worker queue poisoned");
        runs.closed = true;
        drop(runs);
        self.available.notify_all();
    }
}

#[derive(Debug, Default)]
struct NativeWorkerHandles {
    next_id: u64,
    handles: Vec<(u64, std::thread::JoinHandle<()>)>,
}

#[derive(Debug)]
struct NativeExecutor {
    worker_queue: Arc<CryptoWorkerQueue>,
    workers: Mutex<NativeWorkerHandles>,
    finished_ids: Arc<Mutex<Vec<u64>>>,
    idle_timeout: std::time::Duration,
}

impl NativeExecutor {
    fn try_new() -> std::io::Result<Self> {
        Self::try_new_with_config(
            dataplane_aead_worker_count(),
            DATAPLANE_AEAD_IDLE_WORKER_TIMEOUT,
        )
    }

    fn try_new_with_config(
        max_workers: usize,
        idle_timeout: std::time::Duration,
    ) -> std::io::Result<Self> {
        let worker_queue = Arc::new(CryptoWorkerQueue::new_with_max_workers(max_workers));
        let finished_ids = Arc::new(Mutex::new(Vec::new()));
        // Start with one core worker so idle/lightweight clients do not spawn
        // available_parallelism()-1 OS threads upfront; overflow workers scale
        // up on demand up to max_workers and exit after idle_timeout.
        worker_queue.reserve_initial_worker();
        let core_worker = match Self::spawn_worker_thread(
            0,
            Arc::clone(&worker_queue),
            None,
            Arc::clone(&finished_ids),
        ) {
            Ok(worker) => worker,
            Err(error) => {
                worker_queue.release_unspawned_workers(1);
                return Err(error);
            }
        };

        Ok(Self {
            worker_queue,
            workers: Mutex::new(NativeWorkerHandles {
                next_id: 1,
                handles: vec![(0, core_worker)],
            }),
            finished_ids,
            idle_timeout,
        })
    }

    fn spawn_worker_thread(
        worker_id: u64,
        queue: Arc<CryptoWorkerQueue>,
        idle_timeout: Option<std::time::Duration>,
        finished_ids: Arc<Mutex<Vec<u64>>>,
    ) -> std::io::Result<std::thread::JoinHandle<()>> {
        std::thread::Builder::new()
            .name(format!("fips-aead-{worker_id}"))
            .spawn(move || {
                // A popped ordered run cannot be reconstructed after a panic.
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_crypto_worker(queue, idle_timeout)
                }))
                .is_err()
                {
                    std::process::abort();
                }
                if let Ok(mut finished) = finished_ids.lock() {
                    finished.push(worker_id);
                }
            })
    }

    fn reap_finished_workers(&self) {
        let finished = {
            let mut ids = self
                .finished_ids
                .lock()
                .expect("AEAD finished worker list poisoned");
            if ids.is_empty() {
                return;
            }
            std::mem::take(&mut *ids)
        };
        let to_join: Vec<_> = {
            let mut workers = self.workers.lock().expect("AEAD worker handles poisoned");
            let mut extracted = Vec::with_capacity(finished.len());
            let mut i = 0;
            while i < workers.handles.len() {
                if finished.contains(&workers.handles[i].0) {
                    extracted.push(workers.handles.swap_remove(i).1);
                } else {
                    i += 1;
                }
            }
            extracted
        };
        for handle in to_join {
            let _ = handle.join();
        }
    }

    fn spawn_overflow_workers(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.reap_finished_workers();
        let mut spawned = 0usize;
        let mut new_handles = Vec::with_capacity(count);
        let first_id = {
            let mut workers = self.workers.lock().expect("AEAD worker handles poisoned");
            let id = workers.next_id;
            workers.next_id = workers.next_id.wrapping_add(count as u64);
            id
        };
        for offset in 0..count {
            let worker_id = first_id.wrapping_add(offset as u64);
            match Self::spawn_worker_thread(
                worker_id,
                Arc::clone(&self.worker_queue),
                Some(self.idle_timeout),
                Arc::clone(&self.finished_ids),
            ) {
                Ok(handle) => {
                    new_handles.push((worker_id, handle));
                    spawned += 1;
                }
                Err(_) => break,
            }
        }
        if !new_handles.is_empty() {
            let mut workers = self.workers.lock().expect("AEAD worker handles poisoned");
            workers.handles.extend(new_handles);
        }
        if spawned < count {
            self.worker_queue.release_unspawned_workers(count - spawned);
        }
    }

    fn push_batch(&self, batch: &mut Vec<PreparedCryptoOwnerRun>) {
        let spawn_count = self.worker_queue.push_batch(batch);
        if spawn_count > 0 {
            self.spawn_overflow_workers(spawn_count);
        }
    }
}

static NATIVE_EXECUTOR: LazyLock<(Mutex<Option<Weak<NativeExecutor>>>, Condvar)> =
    LazyLock::new(|| (Mutex::new(None), Condvar::new()));

fn acquire_native_executor() -> Arc<NativeExecutor> {
    let (registry, released) = &*NATIVE_EXECUTOR;
    let mut registered = registry.lock().expect("native AEAD registry poisoned");
    loop {
        match registered.as_ref() {
            Some(executor) => match executor.upgrade() {
                Some(executor) => return executor,
                None => {
                    registered = released
                        .wait(registered)
                        .expect("native AEAD registry poisoned");
                }
            },
            None => {
                let executor = match NativeExecutor::try_new() {
                    Ok(executor) => Arc::new(executor),
                    Err(error) => {
                        drop(registered);
                        panic!("failed to spawn dataplane AEAD workers: {error}");
                    }
                };
                *registered = Some(Arc::downgrade(&executor));
                return executor;
            }
        }
    }
}

impl Drop for NativeExecutor {
    fn drop(&mut self) {
        let (registry, released) = &*NATIVE_EXECUTOR;
        let mut registered = registry.lock().expect("native AEAD registry poisoned");
        let is_global = registered
            .as_ref()
            .is_some_and(|executor| std::ptr::eq(executor.as_ptr(), self));
        if !is_global {
            drop(registered);
            self.worker_queue.close();
            let handles = {
                let mut workers = self.workers.lock().expect("AEAD worker handles poisoned");
                std::mem::take(&mut workers.handles)
            };
            let mut worker_failed = false;
            for (_, worker) in handles {
                worker_failed |= worker.join().is_err();
            }
            if worker_failed && !std::thread::panicking() {
                panic!("dataplane AEAD worker failed");
            }
            return;
        }
        self.worker_queue.close();
        let handles = {
            let mut workers = self.workers.lock().expect("AEAD worker handles poisoned");
            std::mem::take(&mut workers.handles)
        };
        let mut worker_failed = false;
        for (_, worker) in handles {
            worker_failed |= worker.join().is_err();
        }
        *registered = None;
        released.notify_all();
        drop(registered);
        if worker_failed && !std::thread::panicking() {
            panic!("dataplane AEAD worker failed");
        }
    }
}

#[derive(Debug)]
pub(crate) struct DataplaneAeadWorkerPool {
    readiness_notify: Arc<tokio::sync::Notify>,
    native_executor: Option<Arc<NativeExecutor>>,
    counters: DataplaneAeadWorkerCounters,
    max_in_flight: usize,
    inline_packet_remaining: usize,
    #[cfg(test)]
    force_worker: bool,
    pending_offload: Vec<PreparedCryptoOwnerRun>,
    #[cfg(test)]
    held_submissions: Option<Vec<PreparedCryptoOwnerRun>>,
}

impl DataplaneAeadWorkerPool {
    // Small isolated packets complete in ~1.5us inline, avoiding the ~10-20us
    // worker queue hop + Notify + timer churn for single-packet control/MMP/ping
    // traffic. Keep mobile at 1 packet per live turn and allow up to 8 isolated
    // small packets per desktop/server live turn (covering batched multi-peer
    // small datagrams and 2-stage FSP->FMP seal/open chains without a worker
    // hop), while multi-packet runs and packets > 512B continue offloading to
    // the AEAD worker pool.
    fn begin_live_turn(&mut self) {
        #[cfg(test)]
        if self.force_worker {
            self.inline_packet_remaining = 0;
            return;
        }
        self.inline_packet_remaining = if cfg!(any(target_os = "android", target_os = "ios")) {
            1
        } else {
            8
        };
    }

    pub(crate) fn new(max_in_flight: usize) -> Self {
        Self {
            readiness_notify: Arc::new(tokio::sync::Notify::new()),
            native_executor: None,
            counters: DataplaneAeadWorkerCounters::new(),
            max_in_flight: max_in_flight.max(1),
            inline_packet_remaining: 0,
            #[cfg(test)]
            force_worker: false,
            pending_offload: Vec::new(),
            #[cfg(test)]
            held_submissions: None,
        }
    }

    pub(crate) fn readiness_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.readiness_notify)
    }

    #[cfg(test)]
    pub(crate) fn has_in_flight_work(&self) -> bool {
        self.counters.in_flight.load(Relaxed) > 0
    }

    pub(crate) fn record_perf_depths(&self) {
        if !crate::perf_profile::enabled() {
            return;
        }
        crate::perf_profile::record_event_count(
            crate::perf_profile::Event::DataplaneAeadInFlight,
            self.counters.in_flight.load(Relaxed) as u64,
        );
        let completion_depth = self.counters.ready.load(Relaxed);
        crate::perf_profile::record_event_count(
            crate::perf_profile::Event::DataplaneAeadReadyPackets,
            completion_depth as u64,
        );
    }

    fn available_capacity(&self) -> usize {
        self.max_in_flight.saturating_sub(
            self.counters.in_flight.load(Relaxed),
        )
    }

    fn available_capacity_for_lane(&self, lane: Lane) -> usize {
        let total_available = self.available_capacity();
        if lane == Lane::Priority {
            return total_available;
        }
        let bulk_limit =
            self.max_in_flight
                .saturating_sub(dataplane_aead_worker_priority_reserve(
                    self.max_in_flight,
                ));
        let bulk_in_flight = self
            .counters
            .bulk_in_flight
            .load(Relaxed);
        let available = bulk_limit.saturating_sub(bulk_in_flight).min(total_available);
        if lane == Lane::Background {
            // Keep at most four free packets ahead of newly arriving paid work.
            // Tiny configurations still make idle progress, one packet at a time.
            available.min(bulk_limit.div_ceil(2).min(4).saturating_sub(
                self.counters.background_in_flight.load(Relaxed),
            ))
        } else {
            available
        }
    }

    fn prepare_owner_run(
        &self,
        run: CryptoOwnerRun,
        cipher: AeadKey,
    ) -> PreparedCryptoOwnerRun {
        let len = run.len();
        let lane = run.first_reservation().expect("nonempty crypto run").lane;
        let is_open = run.is_open();
        self.counters.add(len, lane);
        let slot = Arc::new(CryptoReadySlot::new(run, self.counters.clone()));
        PreparedCryptoOwnerRun {
            slot,
            cipher,
            is_open,
            readiness_notify: Arc::clone(&self.readiness_notify),
            queued_at: crate::perf_profile::stamp(),
        }
    }

    fn flush_offload_runs(&mut self) {
        if self.pending_offload.is_empty() {
            return;
        }
        #[cfg(test)]
        if let Some(held) = &mut self.held_submissions {
            held.append(&mut self.pending_offload);
            return;
        }
        for run in &self.pending_offload {
            crate::perf_profile::record_dataplane_aead_prepared_job(run.slot.len());
        }
        self.native_executor
            .get_or_insert_with(acquire_native_executor)
            .push_batch(&mut self.pending_offload);
    }

    #[cfg(test)]
    fn hold_submissions(&mut self) {
        assert!(self.held_submissions.replace(Vec::new()).is_none());
    }

    #[cfg(test)]
    fn release_submissions(&mut self) {
        let held = self.held_submissions.take().expect("submissions held");
        self.pending_offload.extend(held);
        self.flush_offload_runs();
    }

    fn submit_prepared_chunk(
        &mut self,
        prepared: &mut Vec<PreparedCryptoRun>,
        mut stage: impl FnMut(Arc<CryptoReadySlot>),
    ) -> bool {
        // Ready but unretired work still occupies this pool. Check idleness
        // once on entry so multiple isolated small packets in the same idle
        // chunk can each complete inline without bouncing to a worker thread,
        // while any offloaded run immediately stops further inline execution.
        let mut pool_idle = self.counters.in_flight.load(Relaxed) == 0;
        let mut completed_inline = false;
        self.pending_offload.clear();
        for prepared in prepared.drain(..) {
            let (mut run, cipher) = prepared.into_parts();
            let inline = pool_idle && self.inline_packet_remaining != 0 && run.is_small_packet();
            let run = self.prepare_owner_run(run, cipher);
            stage(Arc::clone(&run.slot));
            if inline {
                self.inline_packet_remaining -= 1;
                completed_inline = true;
                // A partially executed ordered slot cannot safely be replayed
                // after a panic. Preserve the native worker's failure policy.
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    complete_crypto_owner_run(run, false);
                }))
                .is_err()
                {
                    std::process::abort();
                }
                crate::perf_profile::record_dataplane_aead_prepared_job(1);
            } else {
                pool_idle = false;
                self.pending_offload.push(run);
            }
        }
        self.flush_offload_runs();
        completed_inline
    }
}

fn run_crypto_worker(
    queue: Arc<CryptoWorkerQueue>,
    idle_timeout: Option<std::time::Duration>,
) {
    while let Some(prepared) = queue.pop_with_timeout(idle_timeout) {
        crate::perf_profile::record_since(
            crate::perf_profile::Stage::DataplaneAeadWorkerQueueWait,
            prepared.queued_at,
        );
        complete_crypto_owner_run(prepared, true);
    }
}

fn complete_crypto_owner_run(prepared: PreparedCryptoOwnerRun, notify: bool) {
    // Exactly one executor owns this run; inline runs never enter the queue.
    let crypto_succeeded = unsafe {
        prepared.slot.items.execute(&prepared.cipher, prepared.is_open)
    };
    if !crypto_succeeded {
        prepared.slot.open_fsp_session_payload.store(false, Relaxed);
    }
    prepared.slot.complete();
    if notify {
        prepared.readiness_notify.notify_one();
    }
}

fn execute_crypto_owner_run(
    items: &[CryptoOwnerRunItem],
    cipher: &AeadKey,
    is_open: bool,
) -> bool {
    let _open_timer = is_open.then(|| {
        crate::perf_profile::Timer::start(crate::perf_profile::Stage::DataplaneAeadOpen)
    });
    let failed = if is_open {
        CryptoFailureKind::Open
    } else {
        CryptoFailureKind::Seal
    };
    let mut succeeded = true;
    for item in items {
        // The caller owns a unique subrun range, so this worker is the item's sole writer.
        let state = unsafe { item.begin_crypto(failed) };
        let result = match state {
            CryptoOwnerRunItemState::Open(packet) => {
                execute_open_crypto_work(packet, &item.reservation, cipher)
            }
            CryptoOwnerRunItemState::Seal(packet) => {
                execute_seal_crypto_work(packet, &item.reservation, cipher)
            }
            CryptoOwnerRunItemState::Completed(_) => panic!("crypto owner run executed twice"),
        };
        succeeded &= !matches!(&result, CryptoResult::Failed(_));
        // Paired with begin_crypto by the same sole writer.
        unsafe { item.complete_crypto(result) };
    }
    succeeded
}

fn dataplane_aead_worker_count() -> usize {
    let parallelism = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get);
    #[cfg(test)]
    {
        // A libtest process can host hundreds of synthetic nodes at once.
        // Give their shared executor enough lanes that a production-sized
        // per-send deadline is not consumed waiting behind unrelated tests.
        parallelism.saturating_mul(4).max(4)
    }
    #[cfg(not(test))]
    {
        parallelism.saturating_sub(1).max(1)
    }
}

fn dataplane_aead_worker_priority_reserve(max_in_flight: usize) -> usize {
    max_in_flight
        .saturating_sub(DATAPLANE_AEAD_WORKER_FAIRNESS_PACKETS)
        .min(DATAPLANE_AEAD_WORKER_FAIRNESS_PACKETS)
}

impl std::fmt::Debug for PreparedCryptoRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedCryptoRun")
            .field("len", &self.run.len())
            .finish_non_exhaustive()
    }
}

fn failed_crypto_completion(
    reservation: OwnerReservation,
    kind: CryptoFailureKind,
) -> CryptoCompletion {
    CryptoCompletion {
        reservation,
        result: CryptoResult::Failed(kind),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AeadHeader {
    Fmp([u8; FMP_ESTABLISHED_HEADER_SIZE]),
    Fsp([u8; FSP_HEADER_SIZE]),
}

impl AeadHeader {
    fn as_aad(&self) -> &[u8] {
        match self {
            Self::Fmp(header) => header,
            Self::Fsp(header) => header,
        }
    }
}

fn execute_open_crypto_work(
    mut packet: SocketPacket,
    reservation: &OwnerReservation,
    cipher: &LessSafeKey,
) -> CryptoResult {
    let aad_len = match packet.owner.protocol {
        PacketProtocol::Fmp => FMP_ESTABLISHED_HEADER_SIZE,
        PacketProtocol::Fsp => FSP_HEADER_SIZE,
    };
    let ciphertext_offset = usize::from(packet.ciphertext_offset);
    let wire_flags = packet.wire_flags;

    let target = packet.output;
    let source_wire_len = packet.payload.len();
    let plaintext_len = {
        if aad_len > ciphertext_offset || ciphertext_offset > packet.payload.len() {
            return CryptoResult::Failed(CryptoFailureKind::Open);
        }
        let (prefix, ciphertext) = packet.payload.as_mut_slice().split_at_mut(ciphertext_offset);
        let Some(aad) = prefix.get(..aad_len) else {
            return CryptoResult::Failed(CryptoFailureKind::Open);
        };
        let Ok(plaintext_len) =
            crate::noise::open_in_place(Some(cipher), reservation.counter, aad, ciphertext)
        else {
            return CryptoResult::Failed(CryptoFailureKind::Open);
        };
        plaintext_len
    };
    packet.payload.truncate(ciphertext_offset + plaintext_len);
    CryptoResult::Opened(PacketOutput {
        originated_observation: None,
        service_carrier: None,
        owner: reservation.owner,
        counter: reservation.counter,
        ingress_seq: reservation.ingress_seq,
        lane: reservation.lane,
        target,
        source_path: reservation.source_path.clone(),
        previous_hop: reservation.previous_hop,
        ce_flag: reservation.ce_flag,
        path_mtu: reservation.path_mtu,
        wire_flags,
        opened_payload_offset: packet.ciphertext_offset,
        source_peer: reservation.source_peer,
        path: reservation.output_path.clone(),
        activity_tick: reservation.activity_tick,
        fmp_timestamp_ms: reservation.fmp_timestamp_ms,
        source_wire_len: Some(source_wire_len),
        fsp_send_receipt: None,
        send_token: reservation.send_token,
        payload: packet.payload,
    })
}

fn execute_seal_crypto_work(
    mut packet: OutboundPacket,
    reservation: &OwnerReservation,
    cipher: &LessSafeKey,
) -> CryptoResult {
    let _timer = crate::perf_profile::Timer::start(crate::perf_profile::Stage::DataplaneAeadSeal);
    let inner_prefix = match packet.crypto_plaintext_prefix(
        reservation.fmp_timestamp_ms,
        reservation.fsp_timestamp_ms,
    ) {
        Ok(prefix) => prefix,
        Err(_) => return CryptoResult::Failed(CryptoFailureKind::Seal),
    };
    let Ok(payload_len) = u16::try_from(inner_prefix.len().saturating_add(packet.payload.len()))
    else {
        return CryptoResult::Failed(CryptoFailureKind::Seal);
    };
    let (header, coord_prefix, ciphertext_offset) = match (packet.owner.protocol, packet.wire) {
            (
                PacketProtocol::Fmp,
                OutboundWire::Fmp {
                    receiver_idx,
                    flags,
                },
            ) => (
                AeadHeader::Fmp(build_fmp_established_header(
                    receiver_idx,
                    reservation.counter,
                    flags,
                    payload_len,
                )),
                Vec::new(),
                FMP_ESTABLISHED_HEADER_SIZE,
            ),
            (PacketProtocol::Fsp, OutboundWire::Fsp { flags }) => {
                let coord_prefix = std::mem::take(&mut packet.fsp_cleartext_prefix);
                if validate_fsp_cleartext_prefix(flags, &coord_prefix).is_err() {
                    return CryptoResult::Failed(CryptoFailureKind::Seal);
                }
                let ciphertext_offset = FSP_HEADER_SIZE + coord_prefix.len();
                let Ok(header) = build_fsp_established_header(
                    reservation.counter,
                    flags,
                    payload_len,
                ) else {
                    return CryptoResult::Failed(CryptoFailureKind::Seal);
                };
                (
                    AeadHeader::Fsp(header),
                    coord_prefix,
                    ciphertext_offset,
                )
            }
            _ => return CryptoResult::Failed(CryptoFailureKind::Seal),
        };

    let aad = header.as_aad();
    let aad_len = aad.len();
    if packet.payload.try_prepend_slices(
        &[aad, coord_prefix.as_slice(), inner_prefix.as_slice()],
        AEAD_TAG_SIZE,
    ) {
        crate::perf_profile::record_event(crate::perf_profile::Event::DataplaneSealInPlace);
    } else {
        crate::perf_profile::record_event(crate::perf_profile::Event::DataplaneSealAllocated);
        let plaintext = std::mem::take(&mut packet.payload);
        let (headroom, tailroom) = match packet.post_seal {
            OutboundPostSeal::FmpWrap(_) => (
                crate::protocol::SESSION_DATAGRAM_HEADER_SIZE + FMP_WRAP_OUTER_HEADROOM,
                AEAD_TAG_SIZE * 2,
            ),
            OutboundPostSeal::Transport => (0, AEAD_TAG_SIZE),
        };
        packet.payload = PacketBuffer::from_headroom_slices(
            headroom,
            &[
                aad,
                coord_prefix.as_slice(),
                inner_prefix.as_slice(),
                plaintext.as_slice(),
            ],
            tailroom,
        );
    }

    if aad_len > ciphertext_offset || ciphertext_offset > packet.payload.len() {
        return CryptoResult::Failed(CryptoFailureKind::Seal);
    }
    let nonce = aead_nonce(reservation.counter);
    let (prefix, plaintext) = packet
        .payload
        .as_mut_slice()
        .split_at_mut(ciphertext_offset);
    let Some(aad) = prefix.get(..aad_len) else {
        return CryptoResult::Failed(CryptoFailureKind::Seal);
    };
    let Ok(tag) = cipher.seal_in_place_separate_tag(nonce, Aad::from(aad), plaintext) else {
        return CryptoResult::Failed(CryptoFailureKind::Seal);
    };
    packet.payload.extend_from_slice(tag.as_ref());

    match packet.post_seal {
        OutboundPostSeal::Transport => CryptoResult::Sealed(PacketOutput {
            originated_observation: packet.originated_observation,
            service_carrier: packet.service_carrier,
            owner: reservation.owner,
            counter: reservation.counter,
            ingress_seq: reservation.ingress_seq,
            lane: reservation.lane,
            target: OutputTarget::Transport,
            source_path: reservation.source_path.clone(),
            previous_hop: reservation.previous_hop,
            ce_flag: reservation.ce_flag,
            path_mtu: reservation.path_mtu,
            wire_flags: reservation.wire_flags,
            opened_payload_offset: 0,
            source_peer: reservation.source_peer,
            path: reservation.output_path.clone(),
            activity_tick: reservation.activity_tick,
            fmp_timestamp_ms: reservation.fmp_timestamp_ms,
            source_wire_len: None,
            fsp_send_receipt: packet.fsp_send_receipt,
            send_token: reservation.send_token,
            payload: packet.payload,
        }),
        OutboundPostSeal::FmpWrap(route) => {
            let mut output = route
                .into_fmp_outbound(packet.class, packet.payload)
                .with_fsp_send_receipt(DataplaneFspSendReceipt {
                    owner: reservation.owner,
                    counter: reservation.counter,
                });
            output.originated_observation = packet.originated_observation;
            output.service_carrier = packet.service_carrier;
            output.originated_prepared = packet.originated_prepared;
            if let Some(send_token) = packet.send_token {
                output = output.with_send_token(send_token);
            }
            if let Some(tick) = reservation.activity_tick {
                output = output.with_activity_tick(tick);
            }
            CryptoResult::Outbound(output)
        }
    }
}

fn validate_fsp_cleartext_prefix(flags: u8, prefix: &[u8]) -> Result<(), WireBuildError> {
    if flags & crate::node::session_wire::FSP_FLAG_CP == 0 {
        return if prefix.is_empty() {
            Ok(())
        } else {
            Err(WireBuildError::BadFspCoords)
        };
    }

    crate::node::session_wire::parse_encrypted_coords(prefix)
        .map(|_| ())
        .map_err(|_| WireBuildError::BadFspCoords)
}

fn aead_nonce(counter: u64) -> Nonce {
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(nonce_bytes)
}
