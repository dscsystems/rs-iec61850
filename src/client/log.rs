use std::time::SystemTime;

use crate::model::{Fc, ObjectReference};

use super::{AcsiClass, Client, LogEntry, Result};

/// Converts `LD/LN.LogName` to the domain and MMS journal name `LN$LogName`.
fn log_ref_to_mms(reference: &ObjectReference) -> (String, String) {
    (reference.ld().to_string(), reference.path().join("$"))
}

impl Client {
    /// Returns the references of the logs of a logical device, ready for
    /// [`query_log_by_time`](Client::query_log_by_time): the ones its log
    /// control blocks write, by their `LogRef` attributes, and any others the
    /// server lists for the device. `LogRef` may name a log outside the
    /// device's MMS domain, `/LogName`, which [`browse`](Client::browse) does
    /// not find.
    pub async fn logs(&self, ld: &str) -> Result<Vec<ObjectReference>> {
        let blocks = self.browse(ld, &[AcsiClass::Lcb]).await?;
        let mut refs: Vec<ObjectReference> = Vec::new();
        let mut add = |r: ObjectReference| {
            if !r.as_str().is_empty() && !refs.contains(&r) {
                refs.push(r);
            }
        };
        for block in blocks {
            // The path is LN, LG, block.
            let path = block.reference.path();
            let [ln, _, name] = path[..] else { continue };
            let attr = ObjectReference::new(format!("{ld}/{ln}.{name}.LogRef"));
            // A block without a log, or one this client may not read.
            let Ok(v) = self.read(attr, Fc::Lg).await else {
                continue;
            };
            add(ObjectReference::new(v.text().replace('$', ".")));
        }
        // Servers without logs may refuse the journal list.
        if let Ok(logs) = self.browse(ld, &[AcsiClass::Log]).await {
            logs.into_iter().for_each(|e| add(e.reference));
        }
        Ok(refs)
    }

    /// Returns log entries in the inclusive time range from the log referenced
    /// as `LD/LN.LogName`, or `/LogName` for one outside any logical device;
    /// see [`logs`](Client::logs). The log control block, `LD/LN.LG.LCBName`,
    /// is a different object.
    pub async fn query_log_by_time(
        &self,
        log_ref: impl Into<ObjectReference>,
        start: SystemTime,
        end: SystemTime,
    ) -> Result<Vec<LogEntry>> {
        let (domain, item) = log_ref_to_mms(&log_ref.into());
        Ok(self
            .mms()
            .read_journal_by_time(&domain, &item, start, end)
            .await?)
    }

    /// Returns log entries after the given time and entry id, for gap-free
    /// continuation of a previous query.
    pub async fn query_log_after(
        &self,
        log_ref: impl Into<ObjectReference>,
        after: SystemTime,
        entry_id: &[u8],
    ) -> Result<Vec<LogEntry>> {
        let (domain, item) = log_ref_to_mms(&log_ref.into());
        Ok(self
            .mms()
            .read_journal_after(&domain, &item, after, entry_id)
            .await?)
    }

    /// Returns how many entries a log (`LD/LN.LogName`) holds, and whether
    /// the server lets clients delete them (MMS ReportJournalStatus).
    pub async fn log_status(&self, log_ref: impl Into<ObjectReference>) -> Result<crate::mms::JournalStatus> {
        let (domain, item) = log_ref_to_mms(&log_ref.into());
        Ok(self.mms().report_journal_status(&domain, &item).await?)
    }

    /// Deletes log entries (MMS InitializeJournal): all of them when `until` is
    /// `None`, else those up to and including `until` and, when `entry_id` is
    /// not empty, no further than that entry. It returns how many went.
    pub async fn clear_log(
        &self,
        log_ref: impl Into<ObjectReference>,
        until: Option<SystemTime>,
        entry_id: &[u8],
    ) -> Result<u32> {
        let (domain, item) = log_ref_to_mms(&log_ref.into());
        Ok(self
            .mms()
            .initialize_journal(&domain, &item, until, entry_id)
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_references_convert_to_the_mms_item_form() {
        let (domain, item) = log_ref_to_mms(&"ied1LD0/LLN0.EventLog".into());
        assert_eq!(domain, "ied1LD0");
        assert_eq!(item, "LLN0$EventLog");
    }
}
