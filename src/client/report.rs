use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::mms::{self, DataAccessError, HandlerId, InformationReport, VarRef, Value};
use crate::model::{self, Fc, ObjectReference, OptFlds, ReasonCode, TrgOps};

use super::{Client, Error, Result};

/// The configuration of a report control block.
///
/// Fields read from the server are populated by [`Client::get_rcb`]; fields set
/// before [`Client::enable_reporting`] are written to the server.
#[derive(Debug, Clone, Default)]
pub struct Rcb {
    /// `LD/LN.RP.name` for an unbuffered block, `LD/LN.BR.name` for a buffered
    /// one.
    pub reference: ObjectReference,
    pub buffered: bool,

    pub rpt_id: String,
    /// The dataset in MMS notation, for example `LD/LN$DataSet`.
    pub data_set: String,
    pub conf_rev: u32,
    pub opt_flds: OptFlds,
    pub trg_ops: TrgOps,
    /// The buffer time in milliseconds.
    pub buf_tm: u32,
    /// The integrity period.
    pub intg_pd: Duration,

    /// When set on a buffered block before enabling, requests delivery of the
    /// buffered reports after this entry, so a subscriber resumes gap-free
    /// after a disconnect.
    pub resync_entry_id: Option<Vec<u8>>,

    /// A buffered block's reservation time in seconds (IEC 61850-7-2 Ed2):
    /// how long the server keeps the block, and the reports it buffers, for
    /// this client's address after the association is lost. `-1` as read
    /// means the configuration reserves the block. Before enabling a buffered
    /// block, [`Client::enable_reporting`] writes this value, or
    /// [`DEFAULT_RESV_TMS`] when it is zero. A negative value is not written,
    /// nor is `ResvTms` on a block where [`Client::get_rcb`] could not read
    /// it: servers without `ResvTms` (Ed1) are enabled without a reservation.
    pub resv_tms: i16,

    /// The address of the client holding the block (four octets for IPv4,
    /// sixteen for IPv6), as [`Client::get_rcb`] read it. Empty when the
    /// block is free or the server does not report it.
    pub owner: Vec<u8>,

    /// Set when `get_rcb` could read `ResvTms`. Only then is it written: an
    /// Ed1 server has none, and may answer the write with an error that would
    /// fail the whole enable.
    has_resv_tms: bool,

    domain: String,
    /// `LN$RP$name`.
    item: String,
}

/// The reservation time, in seconds, [`Client::enable_reporting`] writes to a
/// buffered block whose [`Rcb::resv_tms`] is zero.
pub const DEFAULT_RESV_TMS: i16 = 60;

impl Rcb {
    /// Returns the RptID the block's reports carry: its RptID attribute, or
    /// when that is empty the block's own reference in MMS form, which a
    /// server substitutes (IEC 61850-7-2).
    pub fn report_id(&self) -> String {
        if self.rpt_id.is_empty() {
            format!("{}/{}", self.domain, self.item)
        } else {
            self.rpt_id.clone()
        }
    }
}

/// Converts `LD/LN.RP.name` to the domain `LD` and item `LN$RP$name`.
fn rcb_ref_to_mms(reference: &ObjectReference) -> (String, String) {
    (reference.ld().to_string(), reference.path().join("$"))
}

/// One decoded report delivered to a subscriber.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub rpt_id: String,
    pub seq_num: u32,
    pub data_set: String,
    pub conf_rev: u32,
    pub entry_id: Vec<u8>,
    pub buf_ovfl: bool,
    pub sub_seq_num: u32,
    pub more_follows: bool,
    pub time_of_entry: Option<SystemTime>,
    pub entries: Vec<ReportEntry>,
}

/// One included dataset member in a report.
#[derive(Debug, Clone)]
pub struct ReportEntry {
    /// The member's position in the dataset.
    pub index: usize,
    /// Resolved from the dataset definition, when known.
    pub reference: ObjectReference,
    pub fc: Fc,
    pub reason: ReasonCode,
    pub value: Value,
}

/// An active report subscription.
///
/// Several may be live on one connection at a time; each holds its own report
/// handler, released by [`disable`](ReportSubscription::disable).
#[derive(Debug)]
pub struct ReportSubscription {
    conn: Arc<mms::Conn>,
    handler: HandlerId,
    domain: String,
    item: String,
    buffered: bool,
    closed: AtomicBool,
    disable_state: tokio::sync::Mutex<DisableState>,
}

#[derive(Debug)]
struct DisableState {
    disabled: bool,
    released: bool,
}

impl ReportSubscription {
    /// Stops local report delivery, writes RptEna false and releases the
    /// reservation [`Client::enable_reporting`] took (Resv false, or ResvTms 0
    /// so the server does not keep a buffered block for this client). The
    /// release is sent only once the block is off, as a server refuses it
    /// while enabled. A subsequent call retries any write that did not
    /// succeed.
    pub async fn disable(&self) -> Result<()> {
        let mut state = self.disable_state.lock().await;
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.conn.remove_handler(self.handler);
        }
        let mut result = Ok(());
        if !state.disabled {
            result = self.write("RptEna", Value::boolean(false)).await;
            state.disabled = result.is_ok();
        }
        if state.disabled && !state.released {
            result = if self.buffered {
                self.write("ResvTms", Value::int16(0)).await
            } else {
                self.write("Resv", Value::boolean(false)).await
            };
            state.released = result.is_ok();
        }
        result
    }

    async fn write(&self, attr: &str, value: Value) -> Result<()> {
        let item = format!("{}${attr}", self.item);
        match self.conn.write(&self.domain, &[&item], &[value]).await?.as_slice() {
            [Ok(())] => Ok(()),
            [Err(code)] => Err(Error::client(format!("RCB write {attr}: {code}"))),
            _ => Err(Error::client(format!("RCB write {attr}: invalid result count"))),
        }
    }
}

impl Drop for ReportSubscription {
    fn drop(&mut self) {
        // The handler holds an Arc to the callback; dropping the subscription
        // without disabling must at least stop the delivery.
        if !self.closed.load(Ordering::SeqCst) {
            self.conn.remove_handler(self.handler);
        }
    }
}

impl Client {
    /// Reads a report control block's current configuration.
    ///
    /// Attributes the server does not expose are left at their default rather
    /// than failing the call, since which optional attributes a block carries
    /// varies by device.
    pub async fn get_rcb(&self, reference: impl Into<ObjectReference>) -> Result<Rcb> {
        let reference = reference.into();
        let (domain, item) = rcb_ref_to_mms(&reference);
        let mut rcb = Rcb {
            buffered: item.contains("$BR$"),
            reference,
            domain,
            item,
            ..Default::default()
        };

        // All attributes are read in one request: a block costs one round
        // trip, and an attribute the server lacks (ResvTms and Owner on Ed1)
        // comes back as a per-item access error. A server that refuses the
        // multi-item read, or answers it with the wrong number of results, is
        // read one attribute at a time instead.
        let mut attrs = vec![
            "RptID", "DatSet", "ConfRev", "OptFlds", "TrgOps", "IntgPd", "BufTm", "Owner",
        ];
        if rcb.buffered {
            attrs.push("ResvTms");
        }
        let items: Vec<String> = attrs.iter().map(|a| format!("{}${a}", rcb.item)).collect();
        let items: Vec<&str> = items.iter().map(String::as_str).collect();
        let all: HashMap<&str, Value> = match self.mms().read(&rcb.domain, &items).await {
            Ok(vals) if vals.len() == attrs.len() => attrs.into_iter().zip(vals).collect(),
            _ => HashMap::new(),
        };
        let read = async |attr: &str| match all.get(attr) {
            Some(v) => match v.as_access_error() {
                Some(code) => Err(Error::from(code)),
                None => Ok(v.clone()),
            },
            None => self.read_rcb_attr(&rcb, attr).await,
        };

        let rpt_id = read("RptID").await?.text();
        let data_set = read("DatSet").await.map(|v| v.text()).unwrap_or_default();
        let conf_rev = read("ConfRev").await.map(|v| v.as_u32()).unwrap_or_default();
        let opt_flds = read("OptFlds").await.map(|v| OptFlds::from_value(&v)).unwrap_or_default();
        let trg_ops = read("TrgOps").await.map(|v| TrgOps::from_value(&v)).unwrap_or_default();
        let buf_tm = read("BufTm").await.map(|v| v.as_u32()).unwrap_or_default();
        let intg_pd = read("IntgPd").await.map(|v| v.as_u64()).unwrap_or_default();
        let resv_tms = match rcb.buffered {
            true => read("ResvTms").await.ok().map(|v| v.as_i64() as i16),
            false => None,
        };
        let owner = read("Owner").await.map(|v| v.bytes().to_vec()).unwrap_or_default();

        rcb.rpt_id = rpt_id;
        rcb.data_set = data_set;
        rcb.conf_rev = conf_rev;
        rcb.opt_flds = opt_flds;
        rcb.trg_ops = trg_ops;
        rcb.buf_tm = buf_tm;
        rcb.intg_pd = Duration::from_millis(intg_pd);
        rcb.has_resv_tms = resv_tms.is_some();
        rcb.resv_tms = resv_tms.unwrap_or_default();
        rcb.owner = owner;
        Ok(rcb)
    }

    async fn read_rcb_attr(&self, rcb: &Rcb, attr: &str) -> Result<Value> {
        let item = format!("{}${attr}", rcb.item);
        let vals = self.mms().read(&rcb.domain, &[&item]).await?;
        let Some(v) = vals.into_iter().next() else {
            return Err(Error::client(format!("RCB attribute {attr} missing")));
        };
        if let Some(code) = v.as_access_error() {
            return Err(code.into());
        }
        Ok(v)
    }

    async fn write_rcb(&self, rcb: &Rcb, attr: &str, v: Value) -> Result<()> {
        self.try_write_rcb(rcb, attr, v)
            .await?
            .map_err(|code| Error::client(format!("RCB write {attr}: {code}")))
    }

    /// Writes one attribute, keeping the server's refusal apart from a failed
    /// exchange.
    async fn try_write_rcb(
        &self,
        rcb: &Rcb,
        attr: &str,
        v: Value,
    ) -> Result<std::result::Result<(), DataAccessError>> {
        let item = format!("{}${attr}", rcb.item);
        let results = self.mms().write(&rcb.domain, &[&item], &[v]).await?;
        Ok(results.into_iter().next().unwrap_or(Ok(())))
    }

    /// Reserves the block, returning whether there is a reservation to give
    /// up later.
    async fn reserve_rcb(&self, rcb: &Rcb) -> Result<bool> {
        if !rcb.buffered {
            self.write_rcb(rcb, "Resv", Value::boolean(true)).await?;
            return Ok(true);
        }
        let tms = match rcb.resv_tms {
            t if t < 0 || !rcb.has_resv_tms => return Ok(false),
            0 => DEFAULT_RESV_TMS,
            t => t,
        };
        match self.try_write_rcb(rcb, "ResvTms", Value::int16(tms)).await? {
            Ok(()) => Ok(true),
            // No writable ResvTms: one the configuration fixes. Report
            // without a reservation. The type errors are for iec61850-rust,
            // which serves ResvTms as an integer and then refuses one.
            Err(
                DataAccessError::TypeInconsistent
                | DataAccessError::TypeUnsupported
                | DataAccessError::ObjectNonExistent
                | DataAccessError::ObjectUndefined
                | DataAccessError::InvalidAddress
                | DataAccessError::ObjectAccessUnsupported
                | DataAccessError::ObjectAccessDenied,
            ) => Ok(false),
            Err(code) => Err(Error::client(format!("RCB write ResvTms: {code}"))),
        }
    }

    /// Gives up the reservation after a failed enable, as best it can.
    async fn release_rcb(&self, rcb: &Rcb) {
        let _ = if rcb.buffered {
            self.write_rcb(rcb, "ResvTms", Value::int16(0)).await
        } else {
            self.write_rcb(rcb, "Resv", Value::boolean(false)).await
        };
    }

    /// Configures and enables the report control block, then delivers decoded
    /// reports to `callback` until the subscription is disabled.
    ///
    /// The block's `opt_flds` and `trg_ops` are written to the server when
    /// non-zero, and its `intg_pd` always: zero is a meaningful integrity
    /// period (none at all), so it cannot also mean "leave it alone".
    /// [`get_rcb`](Client::get_rcb) fills the field in from the server, so a
    /// caller that does not touch it writes the value back unchanged.
    ///
    /// Several report control blocks may be enabled concurrently on one
    /// connection; each subscription keeps its own callback and receives only
    /// the reports whose `RptID` matches its block. A report carries no other
    /// identification, so blocks configured with the same `RptID` (which the
    /// standard permits) cannot be told apart, and both callbacks see both
    /// streams. Populate the block with [`get_rcb`](Client::get_rcb) so its
    /// `RptID` is known.
    ///
    /// The callback runs on the connection's reader task and **must not
    /// block**; hand heavy work to your own task.
    pub async fn enable_reporting(
        &self,
        rcb: &Rcb,
        callback: impl Fn(&Report) + Send + Sync + 'static,
    ) -> Result<ReportSubscription> {
        // Learn the dataset members so report entries can be labelled. A
        // server that will not describe its own dataset still reports; the
        // entries just carry no reference.
        let members = self.dataset_members_for_rcb(rcb).await.unwrap_or_default();

        // Reserve the block before configuring it, so another client cannot
        // take it between the writes, or (for a buffered one) during a short
        // reconnect.
        let reserved = self.reserve_rcb(rcb).await?;
        let result = async {
        self.write_rcb(rcb, "BufTm", Value::uint32(rcb.buf_tm)).await?;
        if rcb.opt_flds != OptFlds::default() {
            self.write_rcb(rcb, "OptFlds", rcb.opt_flds.value()).await?;
        }
        if rcb.trg_ops != TrgOps::default() {
            self.write_rcb(rcb, "TrgOps", rcb.trg_ops.value()).await?;
        }
        // The integrity period is written whatever its value: zero means "no
        // integrity reports", which a caller has to be able to ask for, so it
        // cannot double as "leave the server's setting alone".
        let ms = rcb.intg_pd.as_millis().min(u128::from(u32::MAX)) as u32;
        self.write_rcb(rcb, "IntgPd", Value::uint32(ms)).await?;
        // On a buffered block a resync entry id requests redelivery of the
        // buffered reports after that point, and must be written before
        // enabling.
        if rcb.buffered {
            if let Some(id) = &rcb.resync_entry_id {
                if !id.is_empty() {
                    self.write_rcb(rcb, "EntryID", Value::octet_string(id.clone()))
                        .await?;
                }
            }
        }

        // Register the handler before enabling, or the first report races the
        // registration. The registration is additive, so other subscriptions
        // on this connection keep theirs; each filters on its own RptID.
        let want_rpt_id = rcb.report_id();
        let members = Arc::new(members);
        let handler = self.mms().on_information_report(move |ir| {
            if let Some(rep) = decode_report(ir, &members) {
                if rep.rpt_id == want_rpt_id {
                    callback(&rep);
                }
            }
        });

        let sub = ReportSubscription {
            conn: Arc::clone(self.mms()),
            handler,
            domain: rcb.domain.clone(),
            item: rcb.item.clone(),
            buffered: rcb.buffered,
            closed: AtomicBool::new(false),
            disable_state: tokio::sync::Mutex::new(DisableState { disabled: false, released: !reserved }),
        };

        if let Err(e) = self.write_rcb(rcb, "RptEna", Value::boolean(true)).await {
            // Dropping the subscription unregisters the handler.
            drop(sub);
            return Err(e);
        }
        Ok(sub)
        }.await;
        if result.is_err() && reserved {
            self.release_rcb(rcb).await;
        }
        result
    }

    /// Requests a general interrogation: the server sends a report containing
    /// every dataset member.
    pub async fn trigger_gi(&self, rcb: &Rcb) -> Result<()> {
        self.write_rcb(rcb, "GI", Value::boolean(true)).await
    }

    async fn dataset_members_for_rcb(&self, rcb: &Rcb) -> Result<Vec<VarRef>> {
        let mut ds = rcb.data_set.clone();
        if ds.is_empty() {
            if let Ok(v) = self.read_rcb_attr(rcb, "DatSet").await {
                ds = v.text();
            }
        }
        // DatSet is "LD/LN$Name", and may name another logical device.
        let Some((domain, list)) = ds.split_once('/') else {
            return Err(Error::client(format!("RCB dataset reference {ds:?}")));
        };
        Ok(self
            .mms()
            .get_named_variable_list_attributes(domain, list)
            .await?)
    }
}

/// Interprets a flat InformationReport value list per the IEC 61850-8-1 report
/// format, driven by the `OptFlds` present in the report itself.
///
/// The layout is: RptID, OptFlds, then exactly the optional fields those flags
/// name, then the inclusion bit string, then one value per included member,
/// then one reason per included member. Reading a field the flags did not
/// select shifts everything after it, so the order here is the whole
/// correctness of report decoding.
pub(crate) fn decode_report(ir: &InformationReport, members: &[VarRef]) -> Option<Report> {
    let v = &ir.values;
    if v.len() < 3 {
        return None;
    }
    let mut i = 0usize;
    let mut next = || {
        let out = v.get(i);
        i += 1;
        out
    };

    let mut rep = Report {
        rpt_id: next()?.text(),
        ..Default::default()
    };
    let opt = OptFlds::from_value(next()?);

    if opt.has(OptFlds::SEQ_NUM) {
        rep.seq_num = next()?.as_u32();
    }
    if opt.has(OptFlds::TIME_OF_ENTRY) {
        rep.time_of_entry = next()?.time();
    }
    if opt.has(OptFlds::DATA_SET_NAME) {
        rep.data_set = next()?.text();
    }
    if opt.has(OptFlds::BUF_OVFL) {
        rep.buf_ovfl = next()?.as_bool();
    }
    if opt.has(OptFlds::ENTRY_ID) {
        rep.entry_id = next()?.bytes().to_vec();
    }
    if opt.has(OptFlds::CONF_REV) {
        rep.conf_rev = next()?.as_u32();
    }
    if opt.has(OptFlds::SEGMENTATION) {
        rep.sub_seq_num = next()?.as_u32();
        rep.more_follows = next()?.as_bool();
    }

    let inclusion = next()?;
    let included: Vec<usize> = (0..inclusion.bit_len())
        .filter(|b| inclusion.bit(*b))
        .collect();

    // Optional data-reference strings precede the values, one per included
    // member. They label an entry when the dataset could not be read.
    let mut data_refs = Vec::new();
    if opt.has(OptFlds::DATA_REF) {
        for _ in &included {
            data_refs.push(next().map(Value::text).unwrap_or_default());
        }
    }

    let mut entries = Vec::with_capacity(included.len());
    for (k, idx) in included.iter().enumerate() {
        let value = next().cloned().unwrap_or(Value::None);
        let (reference, fc) = match (members.get(*idx), data_refs.get(k)) {
            (Some(m), _) => model::from_mms(&m.domain, &m.item),
            (None, Some(r)) if r.contains('/') => {
                let (domain, item) = r.split_once('/').expect("checked");
                model::from_mms(domain, item)
            }
            _ => (ObjectReference::default(), Fc::None),
        };
        entries.push(ReportEntry {
            index: *idx,
            reference,
            fc,
            reason: ReasonCode::default(),
            value,
        });
    }
    if opt.has(OptFlds::REASON_CODE) {
        for e in &mut entries {
            if let Some(v) = next() {
                e.reason = ReasonCode::from_value(v);
            }
        }
    }
    rep.entries = entries;
    Some(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mms::TimeQuality;

    /// Builds an InformationReport whose values are the flat field list a
    /// server sends for the given optional fields.
    fn report_values(opt: OptFlds, included: &[usize], values: Vec<Value>) -> InformationReport {
        let mut v = vec![Value::visible_string("EventsRCB01"), opt.value()];
        if opt.has(OptFlds::SEQ_NUM) {
            v.push(Value::uint32(7));
        }
        if opt.has(OptFlds::TIME_OF_ENTRY) {
            v.push(Value::utc_time_parts(
                1_786_838_400,
                0,
                TimeQuality::accuracy(10),
            ));
        }
        if opt.has(OptFlds::DATA_SET_NAME) {
            v.push(Value::visible_string("ied1LD0/LLN0$Events"));
        }
        if opt.has(OptFlds::BUF_OVFL) {
            v.push(Value::boolean(true));
        }
        if opt.has(OptFlds::ENTRY_ID) {
            v.push(Value::octet_string(vec![0xde, 0xad, 0xbe, 0xef]));
        }
        if opt.has(OptFlds::CONF_REV) {
            v.push(Value::uint32(3));
        }
        if opt.has(OptFlds::SEGMENTATION) {
            v.push(Value::uint32(1));
            v.push(Value::boolean(true));
        }
        // The inclusion bit string covers the whole dataset.
        let mut inclusion = Value::bit_string(4);
        for i in included {
            inclusion.set_bit(*i, true);
        }
        v.push(inclusion);
        if opt.has(OptFlds::DATA_REF) {
            for i in included {
                v.push(Value::visible_string(format!("ref{i}")));
            }
        }
        v.extend(values);
        if opt.has(OptFlds::REASON_CODE) {
            for _ in included {
                v.push(ReasonCode::DATA_CHANGE.value());
            }
        }
        InformationReport {
            values: v,
            ..Default::default()
        }
    }

    fn members() -> Vec<VarRef> {
        vec![
            VarRef::new("ied1LD0", "GGIO1$ST$Ind1$stVal"),
            VarRef::new("ied1LD0", "GGIO1$ST$Ind2$stVal"),
            VarRef::new("ied1LD0", "GGIO1$MX$AnIn1$mag$f"),
            VarRef::new("ied1LD0", "GGIO1$MX$AnIn2$mag$f"),
        ]
    }

    #[test]
    fn a_report_with_the_default_fields_decodes() {
        let opt = OptFlds::DEFAULT;
        let ir = report_values(
            opt,
            &[0, 2],
            vec![Value::boolean(true), Value::float32(230.4)],
        );
        let rep = decode_report(&ir, &members()).expect("decodes");

        assert_eq!(rep.rpt_id, "EventsRCB01");
        assert_eq!(rep.seq_num, 7);
        assert_eq!(rep.data_set, "ied1LD0/LLN0$Events");
        assert_eq!(rep.conf_rev, 3);
        assert!(rep.time_of_entry.is_some());

        assert_eq!(rep.entries.len(), 2);
        assert_eq!(rep.entries[0].index, 0);
        assert_eq!(
            rep.entries[0].reference.as_str(),
            "ied1LD0/GGIO1.Ind1.stVal"
        );
        assert_eq!(rep.entries[0].fc, Fc::St);
        assert!(rep.entries[0].value.as_bool());
        assert_eq!(rep.entries[0].reason, ReasonCode::DATA_CHANGE);

        assert_eq!(rep.entries[1].index, 2, "the second included member is #2");
        assert_eq!(
            rep.entries[1].reference.as_str(),
            "ied1LD0/GGIO1.AnIn1.mag.f"
        );
        assert_eq!(rep.entries[1].fc, Fc::Mx);
        assert_eq!(rep.entries[1].value.as_f32(), 230.4);
    }

    /// Every optional field shifts the ones after it, so a decoder that reads
    /// a field the flags did not select misattributes the whole rest of the
    /// report. Each combination has to line up.
    #[test]
    fn the_field_layout_follows_the_optional_fields_bit_string() {
        let combinations = [
            OptFlds::default(),
            OptFlds::SEQ_NUM,
            OptFlds::SEQ_NUM | OptFlds::CONF_REV,
            OptFlds::DEFAULT,
            OptFlds::DEFAULT | OptFlds::ENTRY_ID | OptFlds::BUF_OVFL,
            OptFlds::DEFAULT | OptFlds::DATA_REF,
            OptFlds::DEFAULT | OptFlds::SEGMENTATION | OptFlds::ENTRY_ID,
        ];
        for opt in combinations {
            let ir = report_values(opt, &[1, 3], vec![Value::boolean(true), Value::float32(1.5)]);
            let rep = decode_report(&ir, &members())
                .unwrap_or_else(|| panic!("failed to decode with {opt}"));

            assert_eq!(rep.rpt_id, "EventsRCB01", "with {opt}");
            assert_eq!(rep.entries.len(), 2, "with {opt}");
            // The values must still land on the right members whatever the
            // preceding fields were.
            assert!(rep.entries[0].value.as_bool(), "with {opt}");
            assert_eq!(rep.entries[1].value.as_f32(), 1.5, "with {opt}");
            assert_eq!(
                rep.entries[1].reference.as_str(),
                "ied1LD0/GGIO1.AnIn2.mag.f",
                "with {opt}"
            );

            assert_eq!(rep.seq_num, if opt.has(OptFlds::SEQ_NUM) { 7 } else { 0 });
            assert_eq!(rep.conf_rev, if opt.has(OptFlds::CONF_REV) { 3 } else { 0 });
            assert_eq!(rep.buf_ovfl, opt.has(OptFlds::BUF_OVFL));
            assert_eq!(rep.more_follows, opt.has(OptFlds::SEGMENTATION));
            if opt.has(OptFlds::ENTRY_ID) {
                assert_eq!(rep.entry_id, [0xde, 0xad, 0xbe, 0xef], "with {opt}");
            } else {
                assert!(rep.entry_id.is_empty(), "with {opt}");
            }
            if opt.has(OptFlds::REASON_CODE) {
                assert_eq!(rep.entries[0].reason, ReasonCode::DATA_CHANGE);
            } else {
                assert_eq!(rep.entries[0].reason, ReasonCode::default());
            }
        }
    }

    #[test]
    fn a_general_interrogation_report_includes_every_member() {
        let ir = report_values(
            OptFlds::DEFAULT,
            &[0, 1, 2, 3],
            vec![
                Value::boolean(true),
                Value::boolean(false),
                Value::float32(1.0),
                Value::float32(2.0),
            ],
        );
        let rep = decode_report(&ir, &members()).unwrap();
        assert_eq!(rep.entries.len(), 4);
        assert_eq!(
            rep.entries.iter().map(|e| e.index).collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
    }

    /// A server may report a dataset the client could not describe; the values
    /// must still arrive, just unlabelled.
    #[test]
    fn entries_beyond_the_known_members_carry_no_reference() {
        let ir = report_values(OptFlds::DEFAULT, &[0, 3], vec![Value::boolean(true), Value::int32(9)]);
        let rep = decode_report(&ir, &[]).unwrap();
        assert_eq!(rep.entries.len(), 2);
        assert_eq!(rep.entries[0].index, 0);
        assert!(rep.entries[0].reference.as_str().is_empty());
        assert_eq!(rep.entries[0].fc, Fc::None);
        assert!(rep.entries[0].value.as_bool());
        assert_eq!(rep.entries[1].value.as_i32(), 9);
    }

    #[test]
    fn a_report_with_no_included_members_is_still_a_report() {
        let ir = report_values(OptFlds::DEFAULT, &[], vec![]);
        let rep = decode_report(&ir, &members()).unwrap();
        assert_eq!(rep.rpt_id, "EventsRCB01");
        assert!(rep.entries.is_empty());
    }

    #[test]
    fn a_truncated_report_is_rejected_rather_than_misread() {
        // Fewer than the mandatory RptID, OptFlds and inclusion fields.
        let ir = InformationReport {
            values: vec![Value::visible_string("x"), OptFlds::DEFAULT.value()],
            ..Default::default()
        };
        assert!(decode_report(&ir, &members()).is_none());

        // The flags promise a sequence number that is not there.
        let ir = InformationReport {
            values: vec![
                Value::visible_string("x"),
                OptFlds::DEFAULT.value(),
                Value::uint32(1),
            ],
            ..Default::default()
        };
        assert!(decode_report(&ir, &members()).is_none());
    }

    #[test]
    fn rcb_references_convert_to_the_mms_item_form() {
        let (domain, item) = rcb_ref_to_mms(&"ied1LD0/LLN0.RP.urcb01".into());
        assert_eq!(domain, "ied1LD0");
        assert_eq!(item, "LLN0$RP$urcb01");
        assert!(!item.contains("$BR$"), "this one is unbuffered");

        let (_, item) = rcb_ref_to_mms(&"ied1LD0/LLN0.BR.brcb01".into());
        assert_eq!(item, "LLN0$BR$brcb01");
        assert!(item.contains("$BR$"), "buffered blocks are detected by name");
    }
}
