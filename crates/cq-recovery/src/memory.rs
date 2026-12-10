//! In-memory implementations of the DeRec SDK's store and transport traits.
//!
//! Each store keeps its rows behind `Arc<Mutex<…>>`, so a clone is a handle
//! to the same rows: the protocol owns one clone, the application keeps
//! another (to link a recovery channel, or to read what a helper holds).
//! The app persists the same rows in its encrypted local database; these are
//! for tests and the in-process demo. Modeled on the SDK's own test doubles.

use std::collections::{HashMap, VecDeque};
use std::future;
use std::sync::{Arc, Mutex};

use derec_library::protocol::types::{HelperFilter, ReplicaFilter};
use derec_library::protocol::{
    ChannelQuery, ChannelRecord, ChannelStoreFuture, DeRecChannelStore, DeRecSecretStore, DeRecShareStore, DeRecStateStore,
    DeRecTransport, DeRecUserSecretStore, HelperChannel, MissingPolicy, ReplicaMember, SecretKind, SecretStoreError,
    SecretStoreFuture, SecretValue, Share, ShareStoreFuture, StateItem, StateKey, StateKind, StateStoreFuture, TransportFuture,
    UserSecrets,
};
use derec_library::types::ChannelId;
use derec_proto::TransportProtocol;

fn ready<T: Send + 'static, E: Send + 'static>(
    v: T,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, E>> + Send + 'static>> {
    Box::pin(future::ready(Ok(v)))
}

type Rows<K, V> = Arc<Mutex<HashMap<K, V>>>;

/// A queued message: its destination URI and its bytes.
pub type Message = (String, Vec<u8>);

/// Helper channels, replica members, and the links a helper draws from a
/// recovery channel to the channel the owner used before.
#[derive(Clone, Default)]
pub struct MemoryChannels {
    helpers: Rows<(u64, u64), HelperChannel>,
    members: Rows<(u64, u64), ReplicaMember>,
    links: Rows<(u64, u64), Vec<u64>>,
}

impl MemoryChannels {
    fn insert(&self, sid: u64, record: ChannelRecord) {
        match record {
            ChannelRecord::Helper(h) => {
                self.helpers.lock().unwrap().insert((sid, h.channel_id.0), h);
            }
            ChannelRecord::Replica(r) => {
                self.members.lock().unwrap().insert((sid, r.replica_id.0), r);
            }
        }
    }

    /// The helper channels stored under `sid`.
    pub fn helper_channels(&self, sid: u64) -> Vec<HelperChannel> {
        self.helpers.lock().unwrap().iter().filter(|((s, _), _)| *s == sid).map(|(_, c)| c.clone()).collect()
    }
}

impl DeRecChannelStore for MemoryChannels {
    fn load(&self, sid: u64, query: ChannelQuery) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
        let found = match query {
            ChannelQuery::Helper { channel_id } => {
                self.helpers.lock().unwrap().get(&(sid, channel_id.0)).cloned().map(ChannelRecord::Helper)
            }
            ChannelQuery::Replica { replica_id, .. } => {
                self.members.lock().unwrap().get(&(sid, replica_id.0)).cloned().map(ChannelRecord::Replica)
            }
        };
        ready(found)
    }

    fn save(&mut self, sid: u64, record: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
        self.insert(sid, record);
        ready(())
    }

    fn save_many(&mut self, sid: u64, records: Vec<ChannelRecord>) -> ChannelStoreFuture<'_, ()> {
        for r in records {
            self.insert(sid, r);
        }
        ready(())
    }

    fn remove(&mut self, sid: u64, query: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
        let removed = match query {
            ChannelQuery::Helper { channel_id } => self.helpers.lock().unwrap().remove(&(sid, channel_id.0)).is_some(),
            ChannelQuery::Replica { replica_id, .. } => self.members.lock().unwrap().remove(&(sid, replica_id.0)).is_some(),
        };
        ready(removed)
    }

    fn remove_many(&mut self, sid: u64, queries: &[ChannelQuery]) -> ChannelStoreFuture<'_, ()> {
        let mut helpers = self.helpers.lock().unwrap();
        let mut members = self.members.lock().unwrap();
        for q in queries {
            match *q {
                ChannelQuery::Helper { channel_id } => {
                    helpers.remove(&(sid, channel_id.0));
                }
                ChannelQuery::Replica { replica_id, .. } => {
                    members.remove(&(sid, replica_id.0));
                }
            }
        }
        ready(())
    }

    fn helpers(&self, sid: u64, filter: HelperFilter) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
        let v = self.helper_channels(sid).into_iter().filter(|c| filter.matches(&c.channel_id, c.status, &c.peer_role)).collect();
        ready(v)
    }

    fn replicas(&self, sid: u64, filter: ReplicaFilter) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
        let v = self
            .members
            .lock()
            .unwrap()
            .iter()
            .filter(|((s, _), m)| *s == sid && filter.matches(&m.replica_id, m.status, &m.role))
            .map(|(_, m)| m.clone())
            .collect();
        ready(v)
    }

    fn link_channel(&mut self, sid: u64, a: ChannelId, b: ChannelId) -> ChannelStoreFuture<'_, ()> {
        let mut links = self.links.lock().unwrap();
        for (from, to) in [(a.0, b.0), (b.0, a.0)] {
            let edges = links.entry((sid, from)).or_default();
            if !edges.contains(&to) {
                edges.push(to);
            }
        }
        ready(())
    }

    /// Every channel reachable from `cid` through links, `cid` included.
    fn linked_channels(&self, sid: u64, cid: ChannelId) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
        let links = self.links.lock().unwrap();
        let mut seen = vec![cid.0];
        let mut queue = vec![cid.0];
        while let Some(node) = queue.pop() {
            for next in links.get(&(sid, node)).into_iter().flatten() {
                if !seen.contains(next) {
                    seen.push(*next);
                    queue.push(*next);
                }
            }
        }
        ready(seen.into_iter().map(ChannelId).collect())
    }
}

/// Per-channel key material: keychain-grade in a real deployment.
#[derive(Clone, Default)]
pub struct MemorySecrets {
    rows: Rows<(u64, u64, u8), SecretValue>,
}

fn kind_of(v: &SecretValue) -> SecretKind {
    match v {
        SecretValue::SharedKey(_) => SecretKind::SharedKey,
        SecretValue::PairingSecret(_) => SecretKind::PairingSecret,
        SecretValue::PairingContact(_) => SecretKind::PairingContact,
        SecretValue::KeyRing(_) => SecretKind::KeyRing,
    }
}

impl DeRecSecretStore for MemorySecrets {
    fn load(&self, sid: u64, cid: ChannelId, kind: SecretKind) -> SecretStoreFuture<'_, Option<SecretValue>> {
        ready(self.rows.lock().unwrap().get(&(sid, cid.0, kind as u8)).cloned())
    }

    fn load_many(
        &self,
        sid: u64,
        cids: &[ChannelId],
        kind: SecretKind,
        missing_policy: MissingPolicy,
    ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
        let rows = self.rows.lock().unwrap();
        let mut out = Vec::new();
        let mut missing = Vec::new();
        for c in cids {
            match rows.get(&(sid, c.0, kind as u8)) {
                Some(v) => out.push((*c, v.clone())),
                None => missing.push(c.0),
            }
        }
        if missing_policy == MissingPolicy::Fail && !missing.is_empty() {
            return Box::pin(future::ready(Err(SecretStoreError::MissingEntries { kind, channel_ids: missing })));
        }
        ready(out)
    }

    fn save(&mut self, sid: u64, cid: ChannelId, value: SecretValue) -> SecretStoreFuture<'_, ()> {
        self.rows.lock().unwrap().insert((sid, cid.0, kind_of(&value) as u8), value);
        ready(())
    }

    fn save_many(&mut self, sid: u64, entries: Vec<(ChannelId, SecretValue)>) -> SecretStoreFuture<'_, ()> {
        let mut rows = self.rows.lock().unwrap();
        for (cid, value) in entries {
            rows.insert((sid, cid.0, kind_of(&value) as u8), value);
        }
        ready(())
    }

    fn remove(&mut self, sid: u64, cid: ChannelId, kind: SecretKind) -> SecretStoreFuture<'_, ()> {
        self.rows.lock().unwrap().remove(&(sid, cid.0, kind as u8));
        ready(())
    }

    fn remove_many(&mut self, sid: u64, entries: &[(ChannelId, SecretKind)]) -> SecretStoreFuture<'_, ()> {
        let mut rows = self.rows.lock().unwrap();
        for &(cid, kind) in entries {
            rows.remove(&(sid, cid.0, kind as u8));
        }
        ready(())
    }
}

/// Shares: on a helper, the shares it holds; on an owner, its proofs of
/// what each helper holds. Also remembers which versions reached their
/// threshold, which is what `keep_version` must answer from.
#[derive(Clone, Default)]
pub struct MemoryShares {
    rows: Rows<(u64, u64, u32), Share>,
    committed: Arc<Mutex<HashMap<u64, u32>>>,
}

impl MemoryShares {
    fn select(&self, sid: u64, cids: &[ChannelId], versions: &[u32]) -> Vec<(ChannelId, Share)> {
        let rows = self.rows.lock().unwrap();
        let mut out: Vec<(ChannelId, Share)> = rows
            .iter()
            .filter(|((s, c, v), _)| *s == sid && cids.iter().any(|x| x.0 == *c) && (versions.is_empty() || versions.contains(v)))
            .map(|((_, c, _), share)| (ChannelId(*c), share.clone()))
            .collect();
        out.sort_by_key(|(c, share)| (share.version, c.0));
        out
    }

    /// Record that `version` of `sid` reached its threshold (from a
    /// `SharingComplete` event with `threshold_met`).
    pub fn committed(&self, sid: u64, version: u32) {
        let mut c = self.committed.lock().unwrap();
        let v = c.entry(sid).or_default();
        *v = (*v).max(version);
    }

    /// Every share stored under `sid`, on any channel.
    pub fn all(&self, sid: u64) -> Vec<Share> {
        self.rows.lock().unwrap().iter().filter(|((s, _, _), _)| *s == sid).map(|(_, v)| v.clone()).collect()
    }
}

impl DeRecShareStore for MemoryShares {
    fn load(&self, sid: u64, cid: ChannelId, versions: &[u32]) -> ShareStoreFuture<'_, Vec<Share>> {
        ready(self.select(sid, &[cid], versions).into_iter().map(|(_, s)| s).collect())
    }

    fn load_many(&self, sid: u64, cids: &[ChannelId], versions: &[u32]) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
        ready(self.select(sid, cids, versions))
    }

    fn load_all(&self, sid: u64, cids: &[ChannelId]) -> ShareStoreFuture<'_, Vec<Share>> {
        ready(self.select(sid, cids, &[]).into_iter().map(|(_, s)| s).collect())
    }

    fn latest_version(&self, sid: u64) -> ShareStoreFuture<'_, Option<u32>> {
        let rows = self.rows.lock().unwrap();
        ready(rows.keys().filter(|(s, _, _)| *s == sid).map(|&(_, _, v)| v).max())
    }

    fn save(&mut self, sid: u64, cid: ChannelId, share: Share) -> ShareStoreFuture<'_, ()> {
        self.rows.lock().unwrap().insert((sid, cid.0, share.version), share);
        ready(())
    }

    fn save_many(&mut self, sid: u64, entries: Vec<(ChannelId, Share)>) -> ShareStoreFuture<'_, ()> {
        let mut rows = self.rows.lock().unwrap();
        for (cid, share) in entries {
            rows.insert((sid, cid.0, share.version), share);
        }
        ready(())
    }

    fn remove_channel(&mut self, sid: u64, cid: ChannelId) -> ShareStoreFuture<'_, ()> {
        self.rows.lock().unwrap().retain(|(s, c, _), _| !(*s == sid && *c == cid.0));
        ready(())
    }

    fn remove_versions(&mut self, sid: u64, cid: ChannelId, versions: &[u32]) -> ShareStoreFuture<'_, ()> {
        self.rows.lock().unwrap().retain(|(s, c, v), _| !(*s == sid && *c == cid.0 && versions.contains(v)));
        ready(())
    }

    fn remove_versions_many(&mut self, sid: u64, entries: &[(ChannelId, Vec<u32>)]) -> ShareStoreFuture<'_, ()> {
        self.rows
            .lock()
            .unwrap()
            .retain(|(s, c, v), _| !(*s == sid && entries.iter().any(|(cid, vs)| *c == cid.0 && vs.contains(v))));
        ready(())
    }

    /// The newest version below `version` that reached its threshold, or 0.
    fn keep_version(&self, sid: u64, version: u32) -> ShareStoreFuture<'_, u32> {
        let committed = self.committed.lock().unwrap().get(&sid).copied().unwrap_or(0);
        ready(if committed < version { committed } else { version.saturating_sub(1) })
    }
}

/// The owner's latest snapshot of what it protects.
#[derive(Clone, Default)]
pub struct MemoryUserSecrets {
    rows: Rows<u64, UserSecrets>,
}

impl DeRecUserSecretStore for MemoryUserSecrets {
    fn load_latest(&self, sid: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
        ready(self.rows.lock().unwrap().get(&sid).cloned())
    }

    fn save_latest(&mut self, sid: u64, value: UserSecrets) -> ShareStoreFuture<'_, ()> {
        self.rows.lock().unwrap().insert(sid, value);
        ready(())
    }

    fn remove(&mut self, sid: u64) -> ShareStoreFuture<'_, ()> {
        self.rows.lock().unwrap().remove(&sid);
        ready(())
    }
}

/// In-flight protocol state (challenges, recovery accumulators, pending acks).
#[derive(Clone, Default)]
pub struct MemoryState {
    rows: Rows<(u64, StateKey), StateItem>,
}

impl DeRecStateStore for MemoryState {
    fn save(&mut self, sid: u64, item: StateItem) -> StateStoreFuture<'_, ()> {
        self.rows.lock().unwrap().insert((sid, item.key()), item);
        ready(())
    }

    fn save_many(&mut self, sid: u64, items: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
        let mut rows = self.rows.lock().unwrap();
        for item in items {
            rows.insert((sid, item.key()), item);
        }
        ready(())
    }

    fn load(&self, sid: u64, key: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
        ready(self.rows.lock().unwrap().get(&(sid, key)).cloned())
    }

    fn remove(&mut self, sid: u64, key: StateKey) -> StateStoreFuture<'_, bool> {
        ready(self.rows.lock().unwrap().remove(&(sid, key)).is_some())
    }

    fn remove_many(&mut self, sid: u64, keys: &[StateKey]) -> StateStoreFuture<'_, ()> {
        let mut rows = self.rows.lock().unwrap();
        for k in keys {
            rows.remove(&(sid, k.clone()));
        }
        ready(())
    }

    fn load_all(&self, sid: u64, kind: StateKind) -> StateStoreFuture<'_, Vec<StateItem>> {
        let rows = self.rows.lock().unwrap();
        ready(rows.iter().filter(|((s, k), _)| *s == sid && k.kind() == kind).map(|(_, i)| i.clone()).collect())
    }
}

/// Outbound messages, queued for whoever carries them: the post-quantum
/// messenger in the app, a function call in tests.
#[derive(Clone, Default)]
pub struct Outbox {
    queue: Arc<Mutex<VecDeque<Message>>>,
}

impl Outbox {
    /// Take every queued message: `(destination URI, bytes)`.
    pub fn drain(&self) -> Vec<Message> {
        self.queue.lock().unwrap().drain(..).collect()
    }
}

impl DeRecTransport for Outbox {
    fn send(&self, endpoints: &[TransportProtocol], message: Vec<u8>) -> TransportFuture<'_> {
        if let Some(to) = endpoints.first() {
            self.queue.lock().unwrap().push_back((to.uri.clone(), message));
        }
        Box::pin(future::ready(Ok(())))
    }
}
