//! First-class simulation objects (`Probe`, `Buggify`, `Assertion`, `Signal`,
//! `ObsKey`, `ResponseSite`) and compile-time gathered macro slots
//! (`StaticSymbolSlot`) backed by lazy single-batch registration against
//! `POST http://falsim/symbols`.
//!
//! Macro call sites (`probe!`, `probe_max!`, `probe_min!`, `buggify!`,
//! `always!`, `sometimes!`, `unreachable!`) enqueue their `StaticSymbolSlot`
//! before `main()` via `.init_array` / `__DATA,__mod_init_func`, and
//! constructed objects queue their `SymbolSlot` on creation. Before the first
//! hit, activation, assertion, or control call, all outstanding symbols are
//! registered in one batch `POST http://falsim/symbols` call and bound
//! atomically, so user code needs no registration call, symbol table, or
//! numeric IDs.

use std::collections::HashMap;
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::Value;

use crate::cov::{self, SymbolDef};
use crate::sim::SimClient;

const UNREGISTERED: u32 = u32::MAX;

/// Kind of simulation symbol, used to catch cross-kind collisions early.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    Probe,
    ProbeMax,
    Buggify,
    Assertion,
    Signal,
    ObsKey,
    ResponseSite,
}

/// Compile-time static slot embedded at each `probe!`, `buggify!`, `always!`,
/// `sometimes!`, and `unreachable!` macro call site and gathered into
/// `STATIC_HEAD` before `main()`.
#[derive(Debug)]
pub struct StaticSymbolSlot {
    name: &'static str,
    kind: SymbolKind,
    id: AtomicU32,
    queued: AtomicBool,
    next: AtomicPtr<StaticSymbolSlot>,
}

// SAFETY: `next` is written only by the single thread that wins `queued.swap(true)`
// before publishing into `STATIC_HEAD`, and read only after the drainer
// detaches the list via `STATIC_HEAD.swap(null)` under `registry()`'s lock.
unsafe impl Sync for StaticSymbolSlot {}

static STATIC_HEAD: AtomicPtr<StaticSymbolSlot> = AtomicPtr::new(ptr::null_mut());

impl StaticSymbolSlot {
    /// Creates an unbound compile-time slot for `name` of `kind`.
    pub const fn new(name: &'static str, kind: SymbolKind) -> Self {
        Self {
            name,
            kind,
            id: AtomicU32::new(UNREGISTERED),
            queued: AtomicBool::new(false),
            next: AtomicPtr::new(ptr::null_mut()),
        }
    }

    /// Canonical string name of this slot.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Lock-free, init-safe enqueue into the global compile-time symbol list.
    /// Idempotent: calling more than once is a no-op.
    pub fn enqueue(&'static self) {
        if self.queued.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut head = STATIC_HEAD.load(Ordering::Acquire);
        loop {
            self.next.store(head, Ordering::Relaxed);
            match STATIC_HEAD.compare_exchange_weak(
                head,
                (self as *const StaticSymbolSlot).cast_mut(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    HAS_PENDING.store(true, Ordering::Release);
                    return;
                }
                Err(actual) => head = actual,
            }
        }
    }

    /// Host-assigned dense numeric ID once bound, or `None`.
    pub fn id(&self) -> Option<u32> {
        let raw = self.id.load(Ordering::Acquire);
        (raw != UNREGISTERED).then_some(raw)
    }

    /// Returns the bound ID on the hot path (one atomic load), or flushes all
    /// outstanding symbols in one batch `POST http://falsim/symbols` call on
    /// the first hit.
    pub fn id_or_register(&'static self) -> Option<u32> {
        if let Some(id) = self.id() {
            return Some(id);
        }
        self.enqueue();
        ensure_registered_sync();
        self.id()
    }
}

/// Shared atomic slot backing one canonical symbol name within the process.
#[derive(Debug)]
pub struct SymbolSlot {
    name: &'static str,
    kind: SymbolKind,
    id: AtomicU32,
}

impl SymbolSlot {
    /// Canonical string name of this symbol.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Host-assigned dense numeric ID once registered, or `None` if not yet
    /// registered.
    pub fn id(&self) -> Option<u32> {
        let raw = self.id.load(Ordering::Acquire);
        (raw != UNREGISTERED).then_some(raw)
    }

    /// Stores the host-assigned ID into this slot.
    pub fn bind(&self, id: u32) {
        self.id.store(id, Ordering::Release);
    }
}

#[derive(Default)]
struct Registry {
    by_name: HashMap<&'static str, Arc<SymbolSlot>>,
    pending: Vec<Arc<SymbolSlot>>,
    static_mirrors: HashMap<&'static str, Vec<&'static StaticSymbolSlot>>,
}

static HAS_PENDING: AtomicBool = AtomicBool::new(false);
static SYNC_UNAVAILABLE: AtomicBool = AtomicBool::new(false);

fn sync_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(test)]
fn test_control_addr() -> &'static Mutex<Option<String>> {
    static ADDR: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    ADDR.get_or_init(|| Mutex::new(None))
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Registry::default()))
}

/// Lock-free check for whether any simulation symbols are awaiting
/// `POST http://falsim/symbols`.
#[doc(hidden)]
pub fn has_pending_symbols() -> bool {
    HAS_PENDING.load(Ordering::Acquire) || !STATIC_HEAD.load(Ordering::Acquire).is_null()
}

fn drain_static_slots(reg: &mut Registry) {
    let head = STATIC_HEAD.swap(ptr::null_mut(), Ordering::AcqRel);
    if head.is_null() {
        return;
    }
    let mut collected = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: Every pointer in `STATIC_HEAD` came from a `'static`
        // `StaticSymbolSlot` pushed by `StaticSymbolSlot::enqueue`, and this
        // drainer owns the detached list exclusively.
        let slot: &'static StaticSymbolSlot = unsafe { &*cur };
        cur = slot.next.load(Ordering::Relaxed);
        collected.push(slot);
    }
    // Reverse so order matches enqueue order.
    collected.reverse();
    for static_slot in collected {
        if let Some(existing) = reg.by_name.get(static_slot.name).cloned() {
            assert_eq!(
                existing.kind, static_slot.kind,
                "duplicate symbol {:?} registered with conflicting kinds ({:?} vs {:?})",
                static_slot.name, existing.kind, static_slot.kind
            );
            if let Some(id) = existing.id() {
                static_slot.id.store(id, Ordering::Release);
            } else {
                reg.static_mirrors
                    .entry(existing.name())
                    .or_default()
                    .push(static_slot);
            }
            continue;
        }
        let slot = Arc::new(SymbolSlot {
            name: static_slot.name,
            kind: static_slot.kind,
            id: AtomicU32::new(UNREGISTERED),
        });
        reg.by_name.insert(static_slot.name, Arc::clone(&slot));
        reg.pending.push(slot);
        reg.static_mirrors
            .entry(static_slot.name)
            .or_default()
            .push(static_slot);
    }
}

fn intern_slot(name: impl Into<String>, kind: SymbolKind) -> Arc<SymbolSlot> {
    let owned = name.into();
    assert!(
        !owned.is_empty() && !owned.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r'),
        "symbol name {:?} must be non-empty without NUL, CR, or LF",
        owned
    );
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    drain_static_slots(&mut reg);
    if let Some(existing) = reg.by_name.get(owned.as_str()) {
        panic!(
            "duplicate symbol {:?} (already registered as {:?}, attempted {:?}); reuse the existing handle instead",
            owned, existing.kind, kind
        );
    }
    let leaked: &'static str = Box::leak(owned.into_boxed_str());
    let slot = Arc::new(SymbolSlot {
        name: leaked,
        kind,
        id: AtomicU32::new(UNREGISTERED),
    });
    reg.by_name.insert(leaked, Arc::clone(&slot));
    reg.pending.push(Arc::clone(&slot));
    HAS_PENDING.store(true, Ordering::Release);
    slot
}

/// Returns a snapshot of all currently unregistered symbol slots queued for
/// `POST http://falsim/symbols` (both compile-time macro slots and dynamically
/// constructed objects).
#[doc(hidden)]
pub fn pending_symbol_slots() -> Vec<Arc<SymbolSlot>> {
    if !has_pending_symbols() {
        return Vec::new();
    }
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    drain_static_slots(&mut reg);
    reg.pending.clone()
}

/// Atomically binds `slots` (and any matching compile-time `StaticSymbolSlot`
/// mirrors) to their host-assigned `ids` and removes them from the pending
/// queue.
#[doc(hidden)]
pub fn commit_symbol_slots(slots: &[Arc<SymbolSlot>], ids: &[u32]) {
    assert_eq!(
        slots.len(),
        ids.len(),
        "commit_symbol_slots length mismatch"
    );
    let mut reg = registry().lock().unwrap_or_else(|e| e.into_inner());
    for (slot, &id) in slots.iter().zip(ids.iter()) {
        slot.bind(id);
        if let Some(mirrors) = reg.static_mirrors.remove(slot.name()) {
            for mirror in mirrors {
                mirror.id.store(id, Ordering::Release);
            }
        }
    }
    reg.pending.retain(|s| s.id().is_none());
    HAS_PENDING.store(!reg.pending.is_empty(), Ordering::Release);
    SYNC_UNAVAILABLE.store(false, Ordering::Release);
}

fn flush_pending_with(client: &SimClient) -> io::Result<usize> {
    let batch = pending_symbol_slots();
    if batch.is_empty() {
        return Ok(0);
    }
    let names: Vec<&str> = batch.iter().map(|s| s.name()).collect();
    let ids = client.register_symbols(&names)?;
    commit_symbol_slots(&batch, &ids);
    Ok(batch.len())
}

/// Registers all outstanding simulation symbols in one batch
/// `POST http://falsim/symbols` call before the first hit, activation, or
/// assertion. Outside Falsim, or when `http://falsim` is unreachable
/// (standalone `falsim check`), this is a fast no-op and sites fall back to
/// their string names.
pub(crate) fn ensure_registered_sync() {
    if !has_pending_symbols() || SYNC_UNAVAILABLE.load(Ordering::Acquire) {
        return;
    }
    #[cfg(test)]
    let override_addr = test_control_addr()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    #[cfg(not(test))]
    let override_addr: Option<String> = None;

    if override_addr.is_none() && !cov::is_active() && !crate::is_mark_active() {
        return;
    }
    let _guard = sync_lock().lock().unwrap_or_else(|e| e.into_inner());
    if !has_pending_symbols() || SYNC_UNAVAILABLE.load(Ordering::Acquire) {
        return;
    }
    let client = match override_addr {
        Some(addr) => SimClient::new(addr),
        None => SimClient::default(),
    };
    if flush_pending_with(&client).is_err() {
        SYNC_UNAVAILABLE.store(true, Ordering::Release);
    }
}

/// First-class coverage probe object (`hit()`, `max(v)`, `min(v)`).
#[derive(Clone, Debug)]
pub struct Probe {
    slot: Arc<SymbolSlot>,
}

impl Probe {
    /// Creates (or reuses) a coverage probe object that registers itself with
    /// all other outstanding symbols in one batch before its first hit.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            slot: intern_slot(name, SymbolKind::Probe),
        }
    }

    pub fn name(&self) -> &'static str {
        self.slot.name()
    }

    pub fn id(&self) -> Option<u32> {
        self.slot.id()
    }

    /// Counts one hit of this probe (zero VM exits once registered).
    pub fn hit(&self) {
        if self.slot.id().is_none() {
            ensure_registered_sync();
        }
        if let Some(id) = self.slot.id() {
            cov::probe_id(SymbolDef::new(id, self.slot.name()));
        } else {
            cov::probe_name(self.slot.name());
        }
    }

    /// Tracks the maximum `u64` value reached at this probe (zero VM exits once registered).
    pub fn max(&self, value: u64) {
        if self.slot.id().is_none() {
            ensure_registered_sync();
        }
        if let Some(id) = self.slot.id() {
            cov::probe_max_id(SymbolDef::new(id, self.slot.name()), value);
        } else {
            cov::probe_max_name(self.slot.name(), value);
        }
    }

    /// Tracks the minimum `u64` value reached at this probe (zero VM exits once registered).
    pub fn min(&self, value: u64) {
        self.max(u64::MAX - value);
    }
}

/// First-class deterministic BUGGIFY fault-injection site object.
#[derive(Clone, Debug)]
pub struct Buggify {
    slot: Arc<SymbolSlot>,
    default_ppm: Option<u32>,
}

impl Buggify {
    /// Creates a BUGGIFY site using the host's default firing probability.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            slot: intern_slot(name, SymbolKind::Buggify),
            default_ppm: None,
        }
    }

    /// Creates a BUGGIFY site with a default firing probability (`0.0..=1.0`).
    pub fn with_prob(name: impl Into<String>, p: f64) -> Self {
        Self {
            slot: intern_slot(name, SymbolKind::Buggify),
            default_ppm: cov::chance_ppm(p),
        }
    }

    /// Creates a BUGGIFY site with a default firing probability in parts per
    /// million (`0..=1_000_000`).
    pub fn with_ppm(name: impl Into<String>, ppm: u32) -> Self {
        Self {
            slot: intern_slot(name, SymbolKind::Buggify),
            default_ppm: Some(ppm.min(1_000_000)),
        }
    }

    pub fn name(&self) -> &'static str {
        self.slot.name()
    }

    pub fn id(&self) -> Option<u32> {
        self.slot.id()
    }

    /// Returns whether this BUGGIFY site fires here (zero VM exits once registered).
    pub fn fire(&self) -> bool {
        self.fire_opt_ppm(self.default_ppm)
    }

    /// Returns whether this BUGGIFY site fires here with probability `ppm`
    /// parts per million (zero VM exits once registered).
    pub fn fire_with_ppm(&self, ppm: u32) -> bool {
        self.fire_opt_ppm(Some(ppm.min(1_000_000)))
    }

    /// Returns whether this BUGGIFY site fires here with probability `p`
    /// (`0.0..=1.0`, zero VM exits once registered).
    pub fn fire_with_prob(&self, p: f64) -> bool {
        self.fire_opt_ppm(cov::chance_ppm(p))
    }

    fn fire_opt_ppm(&self, ppm: Option<u32>) -> bool {
        if self.slot.id().is_none() {
            ensure_registered_sync();
        }
        if let Some(id) = self.slot.id() {
            cov::buggify_id(SymbolDef::new(id, self.slot.name()), ppm)
        } else {
            cov::buggify_name(self.slot.name(), ppm)
        }
    }
}

/// First-class assertion mark object (`always`, `sometimes`, `unreachable`).
#[derive(Clone, Debug)]
pub struct Assertion {
    slot: Arc<SymbolSlot>,
}

impl Assertion {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            slot: intern_slot(name, SymbolKind::Assertion),
        }
    }

    pub fn name(&self) -> &'static str {
        self.slot.name()
    }

    pub fn id(&self) -> Option<u32> {
        self.slot.id()
    }

    pub fn always(&self, cond: bool) -> bool {
        self.always_msg(cond, String::new)
    }

    pub fn always_msg(&self, cond: bool, message: impl FnOnce() -> String) -> bool {
        if self.slot.id().is_none() {
            ensure_registered_sync();
        }
        if let Some(id) = self.slot.id() {
            crate::always_id(cond, SymbolDef::new(id, self.slot.name()), message)
        } else {
            crate::always(cond, self.slot.name(), message)
        }
    }

    pub fn sometimes(&self, cond: bool) -> bool {
        if self.slot.id().is_none() {
            ensure_registered_sync();
        }
        if let Some(id) = self.slot.id() {
            crate::sometimes_id(cond, SymbolDef::new(id, self.slot.name()))
        } else {
            crate::sometimes(cond, self.slot.name())
        }
    }

    pub fn unreachable(&self, message: impl FnOnce() -> String) {
        if self.slot.id().is_none() {
            ensure_registered_sync();
        }
        if let Some(id) = self.slot.id() {
            crate::unreachable_id(SymbolDef::new(id, self.slot.name()), message);
        } else {
            crate::unreachable(self.slot.name(), message);
        }
    }
}

/// First-class guest signal object (`send` via `POST /signal/id/<id>`).
#[derive(Clone, Debug)]
pub struct Signal {
    slot: Arc<SymbolSlot>,
}

impl Signal {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            slot: intern_slot(name, SymbolKind::Signal),
        }
    }

    pub fn name(&self) -> &'static str {
        self.slot.name()
    }

    pub fn id(&self) -> Option<u32> {
        self.slot.id()
    }

    pub fn send(&self, payload: Option<Value>) -> io::Result<Value> {
        self.send_with(&SimClient::default(), payload)
    }

    pub fn send_with(&self, client: &SimClient, payload: Option<Value>) -> io::Result<Value> {
        if self.slot.id().is_none() {
            let _ = flush_pending_with(client)?;
        }
        let id = self
            .slot
            .id()
            .ok_or_else(|| io::Error::other("signal symbol was not bound after registration"))?;
        client.signal_id(SymbolDef::new(id, self.slot.name()), payload)
    }
}

/// First-class LTL observation key object (`POST /sim/observe` with `key_id`).
#[derive(Clone, Debug)]
pub struct ObsKey {
    slot: Arc<SymbolSlot>,
}

impl ObsKey {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            slot: intern_slot(name, SymbolKind::ObsKey),
        }
    }

    pub fn name(&self) -> &'static str {
        self.slot.name()
    }

    pub fn id(&self) -> Option<u32> {
        self.slot.id()
    }
}

/// First-class response-intervention site object (`POST /sim/intervention`
/// with `site_id`).
#[derive(Clone, Debug)]
pub struct ResponseSite {
    slot: Arc<SymbolSlot>,
}

impl ResponseSite {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            slot: intern_slot(name, SymbolKind::ResponseSite),
        }
    }

    pub fn name(&self) -> &'static str {
        self.slot.name()
    }

    pub fn id(&self) -> Option<u32> {
        self.slot.id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    // Serialize unit tests that mutate the process-wide symbol registry.
    fn test_serial() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    #[test]
    fn first_hit_batches_compile_time_macros_and_objects_in_one_http_call() {
        let _serial = test_serial().lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let addr = listener.local_addr().expect("local addr").to_string();

        let server = thread::spawn(move || {
            for expected_path in ["/symbols", "/signal/id/103"] {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).expect("read");
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    req.starts_with(&format!("POST {expected_path} HTTP/1.1")),
                    "unexpected request: {req}"
                );
                let body = if expected_path == "/symbols" {
                    let json_start = req.find("\r\n\r\n").expect("http body") + 4;
                    let parsed: Value =
                        serde_json::from_str(&req[json_start..]).expect("parse /symbols body");
                    let names: Vec<String> = parsed["symbols"]
                        .as_array()
                        .expect("symbols array")
                        .iter()
                        .map(|v| v.as_str().expect("string").to_owned())
                        .collect();
                    assert!(names.contains(&"auto_bare_probe".to_string()), "{names:?}");
                    assert!(
                        names.contains(&"auto_bare_buggify".to_string()),
                        "{names:?}"
                    );
                    assert!(names.contains(&"auto_bare_always".to_string()), "{names:?}");
                    assert!(names.contains(&"obj_sig".to_string()), "{names:?}");
                    // Assign deterministic IDs, with obj_sig pinned to 103 for /signal/id check.
                    let ids: Vec<u32> = names
                        .iter()
                        .enumerate()
                        .map(|(i, n)| if n == "obj_sig" { 103 } else { 200 + i as u32 })
                        .collect();
                    serde_json::json!({ "ok": true, "ids": ids }).to_string()
                } else {
                    r#"{"ok":true,"seq":1,"symbol_id":103,"name":"obj_sig","ns":10}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).expect("write");
            }
        });

        *test_control_addr().lock().unwrap() = Some(addr.clone());

        let s = Signal::new("obj_sig");

        // Bare-identifier macros are gathered at compile time via .init_array
        // and registered with `s` in one batch before the very first hit.
        crate::probe!(auto_bare_probe);
        assert!(!crate::buggify!(auto_bare_buggify, 0.5));
        assert!(crate::always!(true, auto_bare_always));
        assert_eq!(s.id(), Some(103));
        assert!(!has_pending_symbols());

        // Signal uses its already-bound ID without another /symbols call.
        let client = SimClient::new(addr);
        let sig_resp = s
            .send_with(&client, Some(serde_json::json!({"ok": true})))
            .expect("send signal");
        assert_eq!(sig_resp["symbol_id"], 103);

        *test_control_addr().lock().unwrap() = None;
        server.join().expect("server thread");
    }

    #[test]
    #[should_panic(expected = "duplicate symbol")]
    fn duplicate_object_construction_panics_immediately() {
        let _serial = test_serial().lock().unwrap_or_else(|e| e.into_inner());
        let _a = Probe::new("dup_rust_object");
        let _b = Buggify::new("dup_rust_object");
    }
}
