//! Where issued certificates and revocations live.
//!
//! MVP ships an in-memory store; the Postgres-backed one (via lacrymira) is
//! the server's concern and plugs into the same trait.

use std::collections::HashSet;
use std::sync::Mutex;

/// A persistent record of one issued certificate.
#[derive(Clone, Debug)]
pub struct Record {
    pub serial_hex: String,
    pub subject: String,
    pub der: Vec<u8>,
    pub not_after_unix: u64,
}

/// Storage abstraction. Sync on purpose: the MVP's only consumer is the CLI.
pub trait CertificateStore: Send + Sync {
    fn put(&self, rec: Record) -> Result<(), String>;
    fn get(&self, serial_hex: &str) -> Option<Record>;
    fn revoke(&self, serial_hex: &str) -> Result<(), String>;
    fn is_revoked(&self, serial_hex: &str) -> bool;
    fn revoked(&self) -> Vec<String>;
    fn all(&self) -> Vec<Record>;
}

/// In-memory store; single replica, tests, and the CLI.
#[derive(Default)]
pub struct MemoryStore {
    records: Mutex<Vec<Record>>,
    revoked: Mutex<HashSet<String>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CertificateStore for MemoryStore {
    fn put(&self, rec: Record) -> Result<(), String> {
        self.records.lock().expect("store lock").push(rec);
        Ok(())
    }
    fn get(&self, serial_hex: &str) -> Option<Record> {
        self.records
            .lock()
            .expect("store lock")
            .iter()
            .find(|r| r.serial_hex == serial_hex)
            .cloned()
    }
    fn revoke(&self, serial_hex: &str) -> Result<(), String> {
        if self.get(serial_hex).is_none() {
            return Err(format!("unknown serial {serial_hex}"));
        }
        self.revoked
            .lock()
            .expect("store lock")
            .insert(serial_hex.to_string());
        Ok(())
    }
    fn is_revoked(&self, serial_hex: &str) -> bool {
        self.revoked
            .lock()
            .expect("store lock")
            .contains(serial_hex)
    }
    fn revoked(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .revoked
            .lock()
            .expect("store lock")
            .iter()
            .cloned()
            .collect();
        v.sort();
        v
    }
    fn all(&self) -> Vec<Record> {
        self.records.lock().expect("store lock").clone()
    }
}
