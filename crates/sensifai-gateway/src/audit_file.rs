//! Append-only JSON-lines audit ledger. Each record is written and fsynced before the call
//! that produced it continues; on start-up the existing chain is verified and the gateway
//! refuses to start on a broken chain.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sensifai_application::{AppError, AuditPort};
use sensifai_domain::AuditRecord;

pub struct JsonlAuditLedger {
    path: PathBuf,
    state: Mutex<(File, Vec<AuditRecord>)>,
}

impl JsonlAuditLedger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AppError> {
        let path = path.as_ref().to_path_buf();
        let fail = |e: std::io::Error| AppError::AuditFailure(format!("{}: {e}", path.display()));
        let mut records = Vec::new();
        if path.exists() {
            for (n, line) in BufReader::new(File::open(&path).map_err(fail)?)
                .lines()
                .enumerate()
            {
                let line = line.map_err(fail)?;
                if line.trim().is_empty() {
                    continue;
                }
                let rec: AuditRecord = serde_json::from_str(&line)
                    .map_err(|e| AppError::AuditFailure(format!("line {}: {e}", n + 1)))?;
                records.push(rec);
            }
        }
        verify_chain(&records)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(fail)?;
        Ok(Self {
            path,
            state: Mutex::new((file, records)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Verifies sequence numbers, hash links and each record's own hash.
pub fn verify_chain(records: &[AuditRecord]) -> Result<(), AppError> {
    let mut prev = AuditRecord::GENESIS_HASH.to_string();
    for (i, r) in records.iter().enumerate() {
        let resealed = AuditRecord::seal(
            r.tenant_id.clone(),
            r.seq_no,
            r.prev_sha256.clone(),
            r.timestamp_ns,
            r.caller_sub.clone(),
            r.tool_name.clone(),
            r.risk_tier,
            r.target_assets.clone(),
            r.policy_bundle_version.clone(),
            r.outcome,
            &r.detail_redacted,
        );
        if r.seq_no != i as u64 + 1
            || r.prev_sha256 != prev
            || resealed.record_sha256 != r.record_sha256
        {
            return Err(AppError::AuditFailure(format!(
                "audit chain broken at record {}",
                i + 1
            )));
        }
        prev = r.record_sha256.clone();
    }
    Ok(())
}

impl AuditPort for JsonlAuditLedger {
    fn append(&self, record: AuditRecord) -> Result<(), AppError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| AppError::AuditFailure("lock poisoned".into()))?;
        let (file, records) = &mut *guard;
        let expected_prev = records
            .last()
            .map(|r| r.record_sha256.clone())
            .unwrap_or_else(|| AuditRecord::GENESIS_HASH.to_string());
        if record.seq_no != records.len() as u64 + 1 || record.prev_sha256 != expected_prev {
            return Err(AppError::AuditFailure(
                "record does not extend the chain".into(),
            ));
        }
        let mut line =
            serde_json::to_vec(&record).map_err(|e| AppError::AuditFailure(e.to_string()))?;
        line.push(b'\n');
        file.write_all(&line)
            .and_then(|_| file.sync_data())
            .map_err(|e| AppError::AuditFailure(e.to_string()))?;
        records.push(record);
        Ok(())
    }

    fn records(&self) -> Result<Vec<AuditRecord>, AppError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| AppError::AuditFailure("lock poisoned".into()))?;
        Ok(guard.1.clone())
    }
}
