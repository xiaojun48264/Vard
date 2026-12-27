//! Encrypted sync of Vault entities. Device settings, credentials for the backend and
//! local merge ancestry are deliberately outside the wire format. Run on a worker.
use crate::{
    Argon2Params, HostGroup, SecretString, SnippetRecord, TunnelRecord, VaultData, VaultHostEntry,
    crypto,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

mod folder;
pub use folder::FolderTransport;

pub const MAX_SYNC_BYTES: usize = 16 * 1024 * 1024;
const INVALID: &str = "同步数据格式不受支持或已损坏";
const CHANGED: &str = "同步目标已发生变化，请重新同步";

pub struct RemoteBlob {
    pub bytes: Vec<u8>,
    pub revision: String,
}

/// `None` means the object does not exist. Errors (including authentication errors)
/// must never be folded into `None`. Writes are conditional on the observed revision.
pub trait SyncTransport {
    fn pull(&mut self) -> Result<Option<RemoteBlob>, String>;
    fn push(&mut self, expected: Option<&str>, encrypted: &[u8]) -> Result<(), String>;
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncState {
    pub last_synced: Option<u64>,
    base: BTreeMap<String, Version>,
    salt: Option<[u8; 16]>,
    #[serde(default)]
    edits: BTreeMap<String, u64>,
}

impl SyncState {
    /// Track local edit time separately from the last common version, including deletes.
    pub fn edited(&mut self, kind: &str, id: u64, now: u64) {
        self.edits.insert(format!("{kind}/{id}"), now);
    }

    /// Once paired, peers allocate independently, including while offline.
    pub fn allocate(&self, sequential: u64) -> u64 {
        if self.last_synced.is_none() {
            return sequential;
        }
        use rand::Rng;
        rand::thread_rng().gen_range(1..(1u64 << 62))
    }
}

impl std::fmt::Debug for SyncState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncState")
            .field("last_synced", &self.last_synced)
            .field("entities", &self.base.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Version {
    updated_at: u64,
    // An absent digest is an explicit tombstone. Only the encrypted local Vault stores digests.
    digest: Option<[u8; 32]>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Entity {
    Group(HostGroup),
    Host(Box<VaultHostEntry>),
    Snippet(SnippetRecord),
    Tunnel(TunnelRecord),
}

impl Drop for Entity {
    fn drop(&mut self) {
        if let Self::Snippet(s) = self {
            s.body.zeroize();
        }
    }
}

impl Entity {
    fn key(&self) -> String {
        match self {
            Self::Group(g) => format!("group/{}", g.id.0),
            Self::Host(h) => format!("host/{}", h.id.0),
            Self::Snippet(s) => format!("snippet/{}", s.id.0),
            Self::Tunnel(t) => format!("tunnel/{}", t.id.0),
        }
    }
    fn label(&self) -> String {
        match self {
            Self::Group(g) => format!("分组 · {}", g.name),
            Self::Host(h) => format!("主机 · {} · {}", h.alias, h.hostname),
            Self::Snippet(s) => format!("片段 · {}", s.name),
            Self::Tunnel(t) => format!("转发 · {}", t.name),
        }
    }
    fn digest(&self) -> Result<[u8; 32], String> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| INVALID)?);
        Ok(Sha256::digest(&*bytes).into())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    updated_at: u64,
    entity: Option<Entity>,
}

impl Record {
    fn version(&self) -> Result<Version, String> {
        Ok(Version {
            updated_at: self.updated_at,
            digest: self.entity.as_ref().map(Entity::digest).transpose()?,
        })
    }
    fn label(&self) -> String {
        self.entity
            .as_ref()
            .map(Entity::label)
            .unwrap_or_else(|| "已删除".into())
    }
}

#[derive(Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SyncSnapshot(BTreeMap<String, Record>);

impl SyncSnapshot {
    pub fn capture(data: &VaultData, now: u64) -> Result<Self, String> {
        let mut rows = BTreeMap::new();
        let entities = data
            .groups
            .iter()
            .cloned()
            .map(Entity::Group)
            .chain(
                data.hosts
                    .iter()
                    .cloned()
                    .map(|h| Entity::Host(Box::new(h))),
            )
            .chain(data.snippets.iter().cloned().map(Entity::Snippet))
            .chain(data.tunnels.iter().cloned().map(Entity::Tunnel));
        for entity in entities {
            let key = entity.key();
            let digest = entity.digest()?;
            let now = data.sync.edits.get(&key).copied().unwrap_or(now);
            let updated_at = match data.sync.base.get(&key) {
                Some(base) if base.digest == Some(digest) => base.updated_at,
                Some(base) => now.max(base.updated_at.saturating_add(1)),
                None => now,
            };
            if rows
                .insert(
                    key,
                    Record {
                        updated_at,
                        entity: Some(entity),
                    },
                )
                .is_some()
            {
                return Err(INVALID.into());
            }
        }
        for (key, base) in &data.sync.base {
            let now = data.sync.edits.get(key).copied().unwrap_or(now);
            rows.entry(key.clone()).or_insert_with(|| Record {
                updated_at: if base.digest.is_some() {
                    now.max(base.updated_at.saturating_add(1))
                } else {
                    base.updated_at
                },
                entity: None,
            });
        }
        Ok(Self(rows))
    }

    fn apply(&self, data: &mut VaultData, now: u64) -> Result<(), String> {
        let mut result = VaultData::default();
        for (key, row) in &self.0 {
            result.sync.base.insert(key.clone(), row.version()?);
            match row.entity.as_ref() {
                Some(Entity::Group(g)) => result.groups.push(g.clone()),
                Some(Entity::Host(h)) => result.hosts.push((**h).clone()),
                Some(Entity::Snippet(s)) => result.snippets.push(s.clone()),
                Some(Entity::Tunnel(t)) => result.tunnels.push(t.clone()),
                None => (),
            }
        }
        // Keep the local display order. Append new entities in deterministic key order.
        macro_rules! preserve_order {
            ($field:ident) => {{
                let positions: BTreeMap<_, _> = data
                    .$field
                    .iter()
                    .enumerate()
                    .map(|(i, row)| (row.id.0, i))
                    .collect();
                result
                    .$field
                    .sort_by_key(|row| positions.get(&row.id.0).copied().unwrap_or(usize::MAX));
            }};
        }
        preserve_order!(groups);
        preserve_order!(hosts);
        preserve_order!(snippets);
        preserve_order!(tunnels);
        result.sync.last_synced = Some(now);
        std::mem::swap(&mut result.groups, &mut data.groups);
        std::mem::swap(&mut result.hosts, &mut data.hosts);
        std::mem::swap(&mut result.snippets, &mut data.snippets);
        std::mem::swap(&mut result.tunnels, &mut data.tunnels);
        std::mem::swap(&mut result.sync, &mut data.sync);
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Conflict {
    pub key: String,
    pub local: String,
    pub remote: String,
    pub local_updated_at: u64,
    pub remote_updated_at: u64,
    pair: [u8; 32],
}

#[derive(Clone)]
pub struct Resolution {
    pair: [u8; 32],
    remote: bool,
}

impl Conflict {
    pub fn resolve(&self, remote: bool) -> Resolution {
        Resolution {
            pair: self.pair,
            remote,
        }
    }
}

pub fn merge_sync_snapshot(
    state: &SyncState,
    local: &SyncSnapshot,
    remote: &SyncSnapshot,
    choices: &[Resolution],
) -> Result<(SyncSnapshot, Vec<Conflict>), String> {
    let mut merged = local.clone();
    let mut conflicts = Vec::new();
    for (key, right) in &remote.0 {
        if let Some(base) = state.base.get(key)
            && (right.updated_at < base.updated_at
                || (right.updated_at == base.updated_at && right.version()? != *base))
        {
            return Err(CHANGED.into());
        }
        let (kind, id) = key.split_once('/').ok_or(INVALID)?;
        if !matches!(kind, "host" | "group" | "tunnel" | "snippet")
            || id.parse::<u64>().is_err()
            || right.entity.as_ref().is_some_and(|e| e.key() != *key)
        {
            return Err(INVALID.into());
        }
        let Some(left) = local.0.get(key) else {
            merged.0.insert(key.clone(), right.clone());
            continue;
        };
        let use_right = if left.entity == right.entity {
            right.updated_at > left.updated_at
        } else if state.base.get(key) == Some(&left.version()?) {
            true
        } else if state.base.get(key) == Some(&right.version()?) {
            false
        } else {
            // Authorization is bound to this exact pair of versions, including hidden secrets.
            let encoded = Zeroizing::new(
                serde_json::to_vec(&(key, &left.entity, &right.entity, right.updated_at))
                    .map_err(|_| INVALID)?,
            );
            let pair: [u8; 32] = Sha256::digest(&*encoded).into();
            match choices.iter().find(|c| c.pair == pair) {
                Some(choice) if !choice.remote => {
                    let mut resolved = left.clone();
                    resolved.updated_at = left
                        .updated_at
                        .max(right.updated_at)
                        .checked_add(1)
                        .ok_or(INVALID)?;
                    merged.0.insert(key.clone(), resolved);
                    continue;
                }
                Some(_) => true,
                None => {
                    conflicts.push(Conflict {
                        key: key.clone(),
                        local: left.label(),
                        remote: right.label(),
                        local_updated_at: left.updated_at,
                        remote_updated_at: right.updated_at,
                        pair,
                    });
                    continue;
                }
            }
        };
        if use_right {
            merged.0.insert(key.clone(), right.clone());
        }
    }
    Ok((merged, conflicts))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u8,
    salt: [u8; 16],
    nonce: String,
    ciphertext: String,
}

fn derive(password: &SecretString, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut domain = b"vard-sync-v1".to_vec();
    domain.extend_from_slice(salt);
    crypto::derive_argon2id_kek(password.expose(), &domain, Argon2Params::default())
}

/// Commit ancestry and local changes only after an authenticated pull and successful conditional write.
pub fn synchronize(
    data: &mut VaultData,
    password: &SecretString,
    transport: &mut dyn SyncTransport,
    now: u64,
    choices: &[Resolution],
) -> Result<Vec<Conflict>, String> {
    if password.is_empty() {
        return Err("请输入同步口令".into());
    }
    let local = SyncSnapshot::capture(data, now)?;
    let blob = transport.pull()?;
    let (remote, salt, key) = if let Some(blob) = &blob {
        if blob.bytes.len() > MAX_SYNC_BYTES {
            return Err(INVALID.into());
        }
        let envelope: Envelope = serde_json::from_slice(&blob.bytes).map_err(|_| INVALID)?;
        if envelope.version != 1 {
            return Err(INVALID.into());
        }
        if data.sync.salt.is_some_and(|s| s != envelope.salt) {
            return Err(CHANGED.into());
        }
        let key = derive(password, &envelope.salt)?;
        let plain = crypto::decrypt_payload(&key, &envelope.nonce, &envelope.ciphertext)
            .map_err(|_| "同步口令错误或数据已损坏")?;
        let snapshot: SyncSnapshot = serde_json::from_slice(&plain).map_err(|_| INVALID)?;
        if !data.sync.base.keys().all(|k| snapshot.0.contains_key(k)) {
            return Err(CHANGED.into());
        }
        (snapshot, envelope.salt, key)
    } else {
        if data.sync.last_synced.is_some() {
            return Err(CHANGED.into());
        }
        let salt = crypto::random_salt();
        (SyncSnapshot::default(), salt, derive(password, &salt)?)
    };
    let (merged, conflicts) = merge_sync_snapshot(&data.sync, &local, &remote, choices)?;
    if !conflicts.is_empty() {
        return Ok(conflicts);
    }
    if blob.is_none() || merged != remote {
        let plain = Zeroizing::new(serde_json::to_vec(&merged).map_err(|_| INVALID)?);
        let (nonce, ciphertext) = crypto::encrypt_payload(&key, &plain)?;
        let bytes = serde_json::to_vec(&Envelope {
            version: 1,
            salt,
            nonce,
            ciphertext,
        })
        .map_err(|_| INVALID)?;
        if bytes.len() > MAX_SYNC_BYTES {
            return Err("同步文件超出大小限制".into());
        }
        transport.push(blob.as_ref().map(|b| b.revision.as_str()), &bytes)?;
    }
    merged.apply(data, now)?;
    data.sync.salt = Some(salt);
    Ok(Vec::new())
}
