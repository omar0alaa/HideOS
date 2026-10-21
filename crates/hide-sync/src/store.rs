//! How sync reads and writes a vault. The app implements [`SyncStore`] over
//! its own unlocked vault (the desktop app goes through the same session
//! lock and save path as every other change); tests use [`MemoryStore`].

use std::sync::{Mutex, MutexGuard};

use hide_core::{Replica, Vault};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct StoreError(pub String);

impl StoreError {
    pub fn new(message: impl std::fmt::Display) -> Self {
        Self(message.to_string())
    }
}

impl From<hide_core::Error> for StoreError {
    fn from(e: hide_core::Error) -> Self {
        Self::new(e)
    }
}

pub trait SyncStore {
    /// What the vault holds now, re-read from disk if it changed there.
    /// `Ok(None)` if it's locked. The PC's copy must have a `vault_id`.
    fn snapshot(&self) -> Result<Option<Replica>, StoreError>;

    /// Atomically reads the current contents, hands them to `f` and saves
    /// what it returns; returns what was saved. `Ok(None)` if it's locked.
    fn update(&self, f: &mut dyn FnMut(&Replica) -> Replica)
    -> Result<Option<Replica>, StoreError>;
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A vault held in memory. A phone pairs into one of these, then creates its
/// real vault from [`MemoryStore::contents`] once the user picks a password.
#[derive(Debug, Default)]
pub struct MemoryStore {
    replica: Mutex<Replica>,
    locked: Mutex<bool>,
    saves: Mutex<usize>,
}

impl MemoryStore {
    pub fn new(replica: Replica) -> Self {
        Self {
            replica: Mutex::new(replica),
            ..Self::default()
        }
    }

    pub fn contents(&self) -> Replica {
        guard(&self.replica).clone()
    }

    pub fn set_contents(&self, replica: Replica) {
        *guard(&self.replica) = replica;
    }

    pub fn set_locked(&self, locked: bool) {
        *guard(&self.locked) = locked;
    }

    /// How many times `update` changed the contents.
    pub fn saves(&self) -> usize {
        *guard(&self.saves)
    }
}

impl SyncStore for MemoryStore {
    fn snapshot(&self) -> Result<Option<Replica>, StoreError> {
        if *guard(&self.locked) {
            return Ok(None);
        }
        Ok(Some(self.contents()))
    }

    fn update(
        &self,
        f: &mut dyn FnMut(&Replica) -> Replica,
    ) -> Result<Option<Replica>, StoreError> {
        if *guard(&self.locked) {
            return Ok(None);
        }
        let mut current = guard(&self.replica);
        let next = f(&current);
        if next != *current {
            *current = next.clone();
            *guard(&self.saves) += 1;
        }
        Ok(Some(next))
    }
}

/// An unlocked vault file, for a phone (or a test) that holds one directly.
/// `None` means locked.
#[derive(Debug, Default)]
pub struct VaultStore {
    vault: Mutex<Option<Vault>>,
}

impl VaultStore {
    pub fn new(vault: Vault) -> Self {
        Self {
            vault: Mutex::new(Some(vault)),
        }
    }

    pub fn lock(&self) -> Option<Vault> {
        guard(&self.vault).take()
    }

    pub fn unlock(&self, vault: Vault) {
        *guard(&self.vault) = Some(vault);
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut Vault) -> T) -> Option<T> {
        guard(&self.vault).as_mut().map(f)
    }
}

impl SyncStore for VaultStore {
    fn snapshot(&self) -> Result<Option<Replica>, StoreError> {
        let mut vault = guard(&self.vault);
        let Some(v) = vault.as_mut() else {
            return Ok(None);
        };
        v.refresh()?;
        Ok(Some(v.replica()))
    }

    fn update(
        &self,
        f: &mut dyn FnMut(&Replica) -> Replica,
    ) -> Result<Option<Replica>, StoreError> {
        let mut vault = guard(&self.vault);
        let Some(v) = vault.as_mut() else {
            return Ok(None);
        };
        v.refresh()?;
        let next = f(&v.replica());
        v.apply_replica(next.clone());
        if let Err(e) = v.save() {
            let _ = v.revert();
            return Err(e.into());
        }
        Ok(Some(v.replica()))
    }
}
