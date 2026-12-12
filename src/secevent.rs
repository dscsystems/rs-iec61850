//! Structured security observations: the event channel of the Go library's
//! `secevent` package.
//!
//! The MMS server reports its connection, TLS and association lifecycle. An
//! application reports its own observations (a control it refused, a GOOSE
//! anomaly) on the same [`Dispatcher`], with any [`Kind`] of the catalogue.
//!
//! The dispatcher uses a bounded queue and a separate worker. A slow or
//! panicking sink cannot block an association task.

use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};

/// How grave an event is, in the order of RFC 5424 severities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Notice,
    Warning,
    Alert,
    Critical,
}

impl Severity {
    pub fn code(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Alert => "alert",
            Self::Critical => "critical",
        }
    }
}

macro_rules! kinds {
    ($($variant:ident => $code:literal, $category:literal, $severity:ident, $technique:literal, $always:literal;)*) => {
        /// Stable event codes, shared with the Go library. A kind is never
        /// renamed or removed.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Kind { $($variant,)* }

        impl Kind {
            /// Every kind of the catalogue.
            pub const ALL: &'static [Kind] = &[$(Self::$variant,)*];
            pub fn code(self) -> &'static str {
                match self { $(Self::$variant => $code,)* }
            }
            pub fn category(self) -> &'static str {
                match self { $(Self::$variant => $category,)* }
            }
            /// The kind's severity.
            pub fn level(self) -> Severity {
                match self { $(Self::$variant => Severity::$severity,)* }
            }
            /// The name of [`Kind::level`].
            pub fn severity(self) -> &'static str {
                self.level().code()
            }
            /// The MITRE ATT&CK for ICS technique, a routing hint only.
            pub fn technique(self) -> Option<&'static str> {
                let technique: &'static str = match self { $(Self::$variant => $technique,)* };
                (!technique.is_empty()).then_some(technique)
            }
            /// The IEC 62351-14 event identifier. None is mapped to the
            /// standard, so these are the Go library's extension
            /// identifiers, the same for both implementations.
            pub fn std62351(self) -> &'static str {
                match self { $(Self::$variant => concat!("x-go-iec61850.", $code),)* }
            }
            /// Whether every occurrence is delivered, never aggregated.
            pub fn always(self) -> bool {
                match self { $(Self::$variant => $always,)* }
            }
        }
    };
}

include!("secevent_kinds.rs");

/// What was done about what was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Reported, nothing else done.
    Observed,
    /// The PDU or frame was dropped.
    Ignored,
    /// The request was refused with a protocol answer.
    Rejected,
    /// Refused because of a rate limit.
    Throttled,
    /// The connection or association was ended.
    Disconnected,
    /// Refused by an access policy before any exchange.
    Blocked,
}

impl Action {
    pub fn code(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Ignored => "ignored",
            Self::Rejected => "rejected",
            Self::Throttled => "throttled",
            Self::Disconnected => "disconnected",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TlsPeer {
    pub version: Option<u16>,
    pub cipher_suite: Option<u16>,
    pub server_name: Option<String>,
    /// The subject of the certificate the peer presented (RFC 2253).
    pub subject: Option<String>,
    pub issuer: Option<String>,
    /// The serial number in lower-case hex.
    pub serial: Option<String>,
    pub not_after: Option<SystemTime>,
    pub fingerprint_sha256: Option<String>,
    /// Whether the certificate was verified.
    pub verified: bool,
}

#[derive(Debug, Clone)]
pub struct AcsePeer {
    pub calling: crate::mms::AcseIdentity,
    pub called: crate::mms::AcseIdentity,
    pub password_presented: bool,
    pub a_profile_common_name: Option<String>,
    pub a_profile_sha256: Option<String>,
    pub e2e_peer_ae: Option<String>,
    pub e2e_association_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PeerInfo {
    /// `"tcp"` or `"udp"`.
    pub network: &'static str,
    pub remote_addr: Option<SocketAddr>,
    pub local_addr: Option<SocketAddr>,
    /// The peer's MAC address, when the application knows it.
    pub mac: Option<[u8; 6]>,
    /// Where `mac` came from: `"neighbor"`, `"gateway"`, `"static"`,
    /// `"custom"` or `"frame"`.
    pub mac_source: Option<&'static str>,
    pub on_link: bool,
    pub interface: Option<String>,
    pub connected_at: SystemTime,
    pub tls: Option<TlsPeer>,
    pub acse: Option<AcsePeer>,
}

impl PeerInfo {
    /// A TCP peer connected now, with nothing else known about it.
    pub fn new(remote_addr: Option<SocketAddr>, local_addr: Option<SocketAddr>) -> Self {
        Self {
            network: "tcp",
            remote_addr,
            local_addr,
            mac: None,
            mac_source: None,
            on_link: false,
            interface: None,
            connected_at: SystemTime::now(),
            tls: None,
            acse: None,
        }
    }
}

impl PeerInfo {
    /// Null members are left for [`Event::json`] to drop.
    fn json(&self) -> Value {
        let mut value = json!({
            "network": self.network,
            "mac": self.mac.map(mac_string),
            "mac_source": self.mac_source,
            "on_link": self.on_link.then_some(true),
            "interface": self.interface,
            "remote": self.remote_addr.map(|a| a.to_string()),
            "local": self.local_addr.map(|a| a.to_string()),
            "connected_at": crate::time_util::format_system_time(self.connected_at),
        });
        if let Some(t) = &self.tls {
            value["tls"] = json!({
                "version": t.version,
                "cipher_suite": t.cipher_suite,
                "server_name": t.server_name,
                "subject": t.subject,
                "issuer": t.issuer,
                "serial": t.serial,
                "not_after": t.not_after.map(crate::time_util::format_system_time),
                "sha256": t.fingerprint_sha256,
                "verified": t.verified,
            });
        }
        if let Some(a) = &self.acse {
            value["acse"] = json!({
                "calling_ap_title": a.calling.ap_title.as_ref().map(ToString::to_string),
                "calling_ae_qualifier": a.calling.ae_qualifier,
                "called_ap_title": a.called.ap_title.as_ref().map(ToString::to_string),
                "called_ae_qualifier": a.called.ae_qualifier,
                "password_presented": a.password_presented,
                "aprofile_subject": a.a_profile_common_name,
                "aprofile_sha256": a.a_profile_sha256,
                "e2e": a.e2e_association_id.is_some().then_some(true),
                "e2e_peer_ae": a.e2e_peer_ae,
                "e2e_asso_id": a.e2e_association_id,
            });
        }
        value
    }
}

/// A GOOSE or SV stream.
#[derive(Debug, Clone, Default)]
pub struct StreamInfo {
    /// `"goose"` or `"sv"`.
    pub kind: &'static str,
    pub app_id: u16,
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,
    /// The VLAN identifier and priority of a tagged frame.
    pub vlan: Option<(u16, u8)>,
    /// goCbRef or svID.
    pub control_ref: String,
    pub data_set: String,
    pub go_id: String,
    pub simulation: bool,
    /// `"l2"`, or the R-session sender's address.
    pub via: String,
}

#[derive(Debug, Clone)]
pub struct SessionSummary {
    pub reason: &'static str,
    pub duration: Duration,
    pub requests: u64,
    pub octets_in: u64,
    pub octets_out: u64,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub time: SystemTime,
    pub kind: Kind,
    pub action: Action,
    pub protocol: &'static str,
    pub session_id: Option<u64>,
    pub peer: Option<PeerInfo>,
    pub stage: Option<&'static str>,
    pub summary: Option<SessionSummary>,
    pub detail: Option<String>,
    pub error: Option<String>,
    pub count: u64,
    pub first_seen: Option<SystemTime>,
    /// Overrides the kind's severity.
    pub severity: Option<Severity>,
    /// `"server"`, `"client"`, `"publisher"`, `"subscriber"`,
    /// `"keyserver"` or `"member"`.
    pub role: &'static str,
    pub stream: Option<StreamInfo>,
    /// The local address or interface name.
    pub local: Option<String>,
    // Protocol context, set by whoever reports the event.
    /// The MMS confirmed service tag.
    pub service: Option<u32>,
    pub invoke_id: Option<u32>,
    /// An ACSI reference, or an MMS domain/item.
    pub object_ref: Option<String>,
    pub fc: Option<String>,
    /// The MMS DataAccessError.
    pub access_error: Option<i32>,
    /// The IEC 61850-7-2 AddCause of a control.
    pub add_cause: Option<i32>,
    pub ctl_num: Option<u8>,
    /// The orCat and orIdent the client claimed. The dispatcher keeps at
    /// most 64 octets of the identifier.
    pub origin: Option<(i32, String)>,
    pub test: Option<bool>,
    pub st_num: Option<u32>,
    pub sq_num: Option<u32>,
    pub smp_cnt: Option<u16>,
    pub conf_rev: Option<u32>,
    /// A human-readable value, bounded by the reporter.
    pub value: Option<String>,
    /// The offending PDU or frame, truncated to [`Options::max_raw`].
    pub raw: Vec<u8>,
}

impl Event {
    pub fn new(kind: Kind, action: Action) -> Self {
        Self {
            time: SystemTime::now(),
            kind,
            action,
            protocol: "mms",
            session_id: None,
            peer: None,
            stage: None,
            summary: None,
            detail: None,
            error: None,
            count: 1,
            first_seen: None,
            severity: None,
            role: "server",
            stream: None,
            local: None,
            service: None,
            invoke_id: None,
            object_ref: None,
            fc: None,
            access_error: None,
            add_cause: None,
            ctl_num: None,
            origin: None,
            test: None,
            st_num: None,
            sq_num: None,
            smp_cnt: None,
            conf_rev: None,
            value: None,
            raw: Vec::new(),
        }
    }

    /// The event's severity: its own, else its kind's.
    pub fn level(&self) -> Severity {
        self.severity.unwrap_or_else(|| self.kind.level())
    }

    /// Encodes the event for structured logging, using the Go event field
    /// names for the fields both libraries report.
    pub fn json(&self) -> Value {
        let mut value = json!({
            "time": crate::time_util::format_system_time(self.time),
            "kind": self.kind.code(),
            "category": self.kind.category(),
            "severity": self.level().code(),
            "action": self.action.code(),
            "protocol": self.protocol,
            "role": self.role,
            "local": self.local,
            "service": self.service,
            "invoke_id": self.invoke_id,
            "ref": self.object_ref,
            "fc": self.fc,
            "access_error": self.access_error,
            "add_cause": self.add_cause,
            "ctl_num": self.ctl_num,
            "or_cat": self.origin.as_ref().map(|o| o.0),
            "or_ident": self.origin.as_ref().map(|o| o.1.as_str()),
            "test": self.test,
            "st_num": self.st_num,
            "sq_num": self.sq_num,
            "smp_cnt": self.smp_cnt,
            "conf_rev": self.conf_rev,
            "value": self.value,
            "raw": (!self.raw.is_empty()).then(|| hex(&self.raw)),
            "technique": self.kind.technique(),
            "iec62351_14": self.kind.std62351(),
            "session": self.session_id,
            "stage": self.stage,
            "detail": self.detail,
            "error": self.error,
            "count": self.count,
            "first_seen": self.first_seen.map(crate::time_util::format_system_time),
        });
        if let Some(s) = &self.summary {
            value["session_summary"] = json!({
                "reason": s.reason,
                "duration_ms": u64::try_from(s.duration.as_millis()).unwrap_or(u64::MAX),
                "requests": s.requests,
                "octets_in": s.octets_in,
                "octets_out": s.octets_out,
            });
        }
        if let Some(p) = &self.peer {
            value["peer"] = p.json();
        }
        if let Some(s) = &self.stream {
            value["stream"] = json!({
                "kind": s.kind,
                "appid": s.app_id,
                "src_mac": s.src_mac.map(mac_string),
                "dst_mac": s.dst_mac.map(mac_string),
                "vlan_id": s.vlan.map(|v| v.0),
                "vlan_priority": s.vlan.map(|v| v.1),
                "control_ref": (!s.control_ref.is_empty()).then_some(&s.control_ref),
                "dat_set": (!s.data_set.is_empty()).then_some(&s.data_set),
                "go_id": (!s.go_id.is_empty()).then_some(&s.go_id),
                "simulation": s.simulation.then_some(true),
                "via": (!s.via.is_empty()).then_some(&s.via),
            });
        }
        fn omit_nulls(value: &mut Value) {
            if let Value::Object(fields) = value {
                fields.retain(|_, value| !value.is_null());
                fields.values_mut().for_each(omit_nulls);
            }
        }
        omit_nulls(&mut value);
        value
    }
}

/// A security event consumer. Callbacks run on the dispatcher's worker.
pub type Sink = Arc<dyn Fn(Event) + Send + Sync>;

/// Writes one JSON object per line from the dispatcher's worker.
pub fn json_lines(writer: impl Write + Send + 'static) -> Sink {
    let writer = Mutex::new(writer);
    Arc::new(move |event| {
        let mut writer = writer.lock().unwrap();
        if let Err(error) = writeln!(writer, "{}", event.json()) {
            tracing::warn!(%error, "could not write security event");
        }
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn mac_string(mac: [u8; 6]) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

/// The SHA-256 of a DER certificate, in lower-case hex.
pub fn fingerprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(der))
}

/// Delivers every event to each of `sinks` in turn.
pub fn multi_sink(sinks: Vec<Sink>) -> Sink {
    Arc::new(move |event: Event| {
        for sink in &sinks {
            sink(event.clone());
        }
    })
}

/// Passes on the events of at least severity `min` and, when `categories`
/// is not empty, of one of them.
pub fn filter_sink(min: Severity, sink: Sink, categories: &[&'static str]) -> Sink {
    let categories = categories.to_vec();
    Arc::new(move |event: Event| {
        if event.level() >= min
            && (categories.is_empty() || categories.contains(&event.kind.category()))
        {
            sink(event);
        }
    })
}

/// Sends events to a channel without blocking, returning the sink and a
/// count of the events that did not fit.
pub fn channel_sink(channel: mpsc::SyncSender<Event>) -> (Sink, Arc<AtomicU64>) {
    let dropped = Arc::new(AtomicU64::new(0));
    let count = dropped.clone();
    let sink: Sink = Arc::new(move |event| {
        if channel.try_send(event).is_err() {
            count.fetch_add(1, Relaxed);
        }
    });
    (sink, dropped)
}

/// Logs each event through `tracing`, target `iec61850::security`: alert and
/// critical as errors, warning as a warning, the rest as information. The
/// event field is its JSON form.
pub fn tracing_sink() -> Sink {
    Arc::new(|event: Event| {
        let (kind, json) = (event.kind.code(), event.json());
        match event.level() {
            Severity::Critical | Severity::Alert => {
                tracing::error!(target: "iec61850::security", event = %json, "cyber: {kind}");
            }
            Severity::Warning => {
                tracing::warn!(target: "iec61850::security", event = %json, "cyber: {kind}");
            }
            Severity::Notice | Severity::Info => {
                tracing::info!(target: "iec61850::security", event = %json, "cyber: {kind}");
            }
        }
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub reported: u64,
    pub delivered: u64,
    pub aggregated: u64,
    /// Events discarded because the queue was full or its worker had stopped.
    pub dropped: u64,
    pub sink_panics: u64,
    pub by_kind: HashMap<Kind, u64>,
    pub by_category: HashMap<&'static str, u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Maximum queued events. Zero is treated as one.
    pub queue_size: usize,
    /// Repeats within this window produce a summary. Zero delivers each event.
    pub aggregate_window: Duration,
    /// Maximum number of distinct events tracked for aggregation.
    pub max_aggregate_keys: usize,
    /// Octets of [`Event::raw`] kept. Zero keeps none.
    pub max_raw: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            queue_size: 1024,
            aggregate_window: Duration::from_secs(1),
            max_aggregate_keys: 4096,
            max_raw: 64,
        }
    }
}

#[derive(Debug)]
struct Counters {
    by_kind: [AtomicU64; Kind::ALL.len()],
    delivered: AtomicU64,
    aggregated: AtomicU64,
    dropped: AtomicU64,
    sink_panics: AtomicU64,
}

// `Default` is not implemented for arrays this long.
impl Default for Counters {
    fn default() -> Self {
        Self {
            by_kind: std::array::from_fn(|_| AtomicU64::new(0)),
            delivered: AtomicU64::new(0),
            aggregated: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            sink_panics: AtomicU64::new(0),
        }
    }
}

/// A bounded FIFO that can be shared across servers. Dropping its last
/// handle closes the queue and the worker drains any pending events.
#[derive(Debug, Clone)]
pub struct Dispatcher {
    tx: mpsc::SyncSender<Event>,
    counters: Arc<Counters>,
    max_raw: usize,
}

impl Dispatcher {
    /// Starts a worker with the given capacity and default aggregation.
    pub fn new(capacity: usize, sink: Sink) -> std::io::Result<Self> {
        Self::with_options(
            Options {
                queue_size: capacity,
                ..Options::default()
            },
            sink,
        )
    }

    pub fn with_options(options: Options, sink: Sink) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel(options.queue_size.max(1));
        let counters = Arc::new(Counters::default());
        let stats = counters.clone();
        std::thread::Builder::new()
            .name("iec61850-security".into())
            .spawn(move || {
                Worker {
                    stats,
                    sink,
                    options,
                    seen: HashMap::new(),
                    drops_seen: 0,
                }
                .run(rx);
            })?;
        Ok(Self {
            tx,
            counters,
            max_raw: options.max_raw,
        })
    }

    /// Queues an event without waiting. Returns false if it was dropped.
    pub fn report(&self, mut event: Event) -> bool {
        event.raw.truncate(self.max_raw);
        if let Some((_, ident)) = &mut event.origin {
            let mut end = ident.len().min(64);
            while !ident.is_char_boundary(end) {
                end -= 1;
            }
            ident.truncate(end);
        }
        self.counters.by_kind[event.kind as usize].fetch_add(1, Relaxed);
        if self.tx.try_send(event).is_err() {
            self.counters.dropped.fetch_add(1, Relaxed);
            return false;
        }
        true
    }

    pub fn stats(&self) -> Stats {
        let mut stats = Stats {
            delivered: self.counters.delivered.load(Relaxed),
            aggregated: self.counters.aggregated.load(Relaxed),
            dropped: self.counters.dropped.load(Relaxed),
            sink_panics: self.counters.sink_panics.load(Relaxed),
            ..Stats::default()
        };
        for &kind in Kind::ALL {
            let count = self.counters.by_kind[kind as usize].load(Relaxed);
            if count > 0 {
                stats.reported += count;
                stats.by_kind.insert(kind, count);
                *stats.by_category.entry(kind.category()).or_default() += count;
            }
        }
        stats
    }
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct Key {
    kind: Kind,
    session: Option<u64>,
    /// The peer, for an event outside any session.
    peer: Option<IpAddr>,
    stage: Option<&'static str>,
    object_ref: Option<String>,
    service: Option<u32>,
    stream: Option<(String, u16, Option<[u8; 6]>)>,
}

impl Key {
    fn of(event: &Event) -> Self {
        Self {
            kind: event.kind,
            session: event.session_id,
            peer: event
                .peer
                .as_ref()
                .filter(|_| event.session_id.is_none())
                .and_then(|p| p.remote_addr)
                .map(|a| a.ip()),
            stage: event.stage,
            object_ref: event.object_ref.clone(),
            service: event.service,
            stream: event
                .stream
                .as_ref()
                .map(|s| (s.control_ref.clone(), s.app_id, s.src_mac)),
        }
    }
}

struct Aggregate {
    until: Instant,
    first: SystemTime,
    repeats: Option<Event>,
}

struct Worker {
    stats: Arc<Counters>,
    sink: Sink,
    options: Options,
    seen: HashMap<Key, Aggregate>,
    drops_seen: u64,
}

impl Worker {
    fn run(mut self, rx: mpsc::Receiver<Event>) {
        let interval = (self.options.aggregate_window / 2)
            .clamp(Duration::from_millis(10), Duration::from_secs(1));
        let mut sweep = Instant::now() + interval;
        loop {
            match rx.recv_timeout(sweep.saturating_duration_since(Instant::now())) {
                Ok(event) => self.handle(event, Instant::now()),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            self.report_drops();
            let now = Instant::now();
            if now >= sweep {
                self.flush(Some(now));
                sweep = now + interval;
            }
        }
        self.report_drops();
        self.flush(None);
    }

    fn handle(&mut self, mut event: Event, now: Instant) {
        if self.options.aggregate_window.is_zero() || event.kind.always() || event.count > 1 {
            self.deliver(event);
            return;
        }
        let key = Key::of(&event);
        if let Some(entry) = self.seen.get_mut(&key) {
            if now < entry.until {
                event.count += entry.repeats.as_ref().map_or(0, |e| e.count);
                event.first_seen = Some(entry.first);
                entry.repeats = Some(event);
                self.stats.aggregated.fetch_add(1, Relaxed);
                return;
            }
        }
        if let Some(repeat) = self.seen.remove(&key).and_then(|e| e.repeats) {
            self.deliver(repeat);
        }
        if self.seen.len() >= self.options.max_aggregate_keys.max(1) {
            self.flush(None);
        }
        if let Some(until) = now.checked_add(self.options.aggregate_window) {
            self.seen.insert(
                key,
                Aggregate {
                    until,
                    first: event.time,
                    repeats: None,
                },
            );
        }
        self.deliver(event);
    }

    fn flush(&mut self, now: Option<Instant>) {
        let mut due = Vec::new();
        self.seen.retain(|_, entry| {
            if now.is_some_and(|now| entry.until > now) {
                return true;
            }
            due.extend(entry.repeats.take());
            false
        });
        for event in due {
            self.deliver(event);
        }
    }

    fn report_drops(&mut self) {
        let dropped = self.stats.dropped.load(Relaxed);
        if dropped != self.drops_seen {
            let mut event = Event::new(Kind::EventsDropped, Action::Observed);
            event.count = dropped - self.drops_seen;
            self.drops_seen = dropped;
            self.deliver(event);
        }
    }

    fn deliver(&self, event: Event) {
        self.stats.delivered.fetch_add(1, Relaxed);
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.sink)(event))).is_err()
            && self.stats.sink_panics.fetch_add(1, Relaxed) == 0
        {
            let event = Event::new(Kind::SinkPanic, Action::Observed);
            self.stats.delivered.fetch_add(1, Relaxed);
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.sink)(event)))
                .is_err()
            {
                self.stats.sink_panics.fetch_add(1, Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_are_aggregated_and_pending_counts_drain() {
        let (output, results) = mpsc::channel();
        let dispatcher = Dispatcher::new(4, Arc::new(move |e| output.send(e).unwrap())).unwrap();
        for _ in 0..3 {
            let event = Event::new(Kind::ConnAcceptError, Action::Observed);
            assert!(dispatcher.report(event));
        }
        let first = results.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(first.count, 1);
        drop(dispatcher);
        let repeats = results.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(repeats.kind, first.kind);
        assert_eq!(repeats.count, 2);
        assert_eq!(repeats.first_seen, Some(first.time));
    }

    #[test]
    fn a_blocked_sink_drops_overflow_without_blocking_submitters() {
        let (output, results) = mpsc::channel();
        let (unblock, wait) = mpsc::channel();
        let wait = Mutex::new(wait);
        let dispatcher = Dispatcher::with_options(
            Options {
                queue_size: 1,
                aggregate_window: Duration::ZERO,
                ..Options::default()
            },
            Arc::new(move |e| {
                let first = e.kind == Kind::ConnAccepted;
                output.send(e).unwrap();
                if first {
                    wait.lock().unwrap().recv().unwrap();
                }
            }),
        )
        .unwrap();
        let submit = |kind| dispatcher.report(Event::new(kind, Action::Observed));
        assert!(submit(Kind::ConnAccepted));
        assert_eq!(
            results.recv_timeout(Duration::from_secs(2)).unwrap().kind,
            Kind::ConnAccepted
        );
        assert!(submit(Kind::ConnClosed));
        assert!(!submit(Kind::ConnClosed));
        assert_eq!(dispatcher.stats().dropped, 1);
        assert_eq!(dispatcher.stats().by_kind[&Kind::ConnClosed], 2);
        unblock.send(()).unwrap();
        let output: Vec<_> = (0..2)
            .map(|_| results.recv_timeout(Duration::from_secs(2)).unwrap())
            .collect();
        assert!(output
            .iter()
            .any(|e| e.kind == Kind::EventsDropped && e.count == 1));
        assert!(output.iter().any(|e| e.kind == Kind::ConnClosed));
    }
}
