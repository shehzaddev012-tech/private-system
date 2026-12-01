//! Which public key owns which id. Persisted as `hosts.txt`, one `id pubkey-hex` per line.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use harbor_crypto::random;
use harbor_link::proto::{ID_MAX, ID_MIN};

/// Result of looking a key up.
pub enum Lookup {
    /// The key already has this id.
    Known(u32),
    /// A new id was assigned and saved.
    Created(u32),
    /// The registry is full.
    Full,
}

pub struct Registry {
    path: PathBuf,
    by_key: HashMap<[u8; 32], u32>,
    ids: HashMap<u32, [u8; 32]>,
    max: usize,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

impl Registry {
    pub fn open(dir: &Path, max: usize) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        let path = dir.join("hosts.txt");
        let mut registry = Self {
            path,
            by_key: HashMap::new(),
            ids: HashMap::new(),
            max,
        };
        if let Ok(text) = fs::read_to_string(&registry.path) {
            for line in text.lines() {
                let (id, key) = line.split_once(' ').context("corrupt hosts.txt")?;
                let id: u32 = id.parse().context("corrupt hosts.txt")?;
                let key = unhex(key.trim()).context("corrupt hosts.txt")?;
                registry.by_key.insert(key, id);
                registry.ids.insert(id, key);
            }
        }
        Ok(registry)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Find the id for `key`, assigning one if `may_create`.
    pub fn lookup(&mut self, key: [u8; 32], may_create: bool) -> Result<Lookup> {
        if let Some(id) = self.by_key.get(&key) {
            return Ok(Lookup::Known(*id));
        }
        if !may_create || self.ids.len() >= self.max {
            return Ok(Lookup::Full);
        }
        let id = loop {
            let r = u32::from_be_bytes(random::bytes::<4>());
            let id = ID_MIN + r % (ID_MAX - ID_MIN + 1);
            if !self.ids.contains_key(&id) {
                break id;
            }
        };
        self.by_key.insert(key, id);
        self.ids.insert(id, key);
        if let Err(error) = self.save() {
            self.by_key.remove(&key);
            self.ids.remove(&id);
            return Err(error);
        }
        Ok(Lookup::Created(id))
    }

    fn save(&self) -> Result<()> {
        let mut lines: Vec<_> = self.ids.iter().collect();
        lines.sort();
        let text: String = lines
            .iter()
            .map(|(id, key)| format!("{id} {}\n", hex(&key[..])))
            .collect();
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, text)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_stable_unique_and_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Registry::open(dir.path(), 10).unwrap();
        let Lookup::Created(a) = r.lookup([1; 32], true).unwrap() else {
            panic!()
        };
        assert!((ID_MIN..=ID_MAX).contains(&a));
        assert!(matches!(r.lookup([1; 32], true).unwrap(), Lookup::Known(x) if x == a));
        let Lookup::Created(b) = r.lookup([2; 32], true).unwrap() else {
            panic!()
        };
        assert_ne!(a, b);
        let mut again = Registry::open(dir.path(), 10).unwrap();
        assert_eq!(again.len(), 2);
        assert!(matches!(again.lookup([2; 32], false).unwrap(), Lookup::Known(x) if x == b));
    }

    #[test]
    fn full_or_not_allowed_means_no_new_id() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Registry::open(dir.path(), 1).unwrap();
        assert!(matches!(r.lookup([1; 32], false).unwrap(), Lookup::Full));
        assert!(matches!(
            r.lookup([1; 32], true).unwrap(),
            Lookup::Created(_)
        ));
        assert!(matches!(r.lookup([2; 32], true).unwrap(), Lookup::Full));
    }
}
