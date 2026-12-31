//! Where cached objects are kept: memory in front of disk.
//!
//! A response fetched from the origin goes to memory, and to disk the first
//! time it is asked for again: what is asked for once, such as addresses made
//! up to bust the cache, never costs a file. One too large for memory goes to
//! disk at once. An object found on disk only (after a restart, or pushed out
//! of memory) is copied back into memory when it is read.
//!
//! Both tiers have a size limit and make room with the clock algorithm: an
//! object asked for since the hand last passed it gets another round, the
//! first one that was not goes. That is close to "least recently used" without
//! taking a lock shared by all requests on every hit.
//!
//! On disk an object is two files under a folder named by the first two hex
//! digits of its key: `<key>.meta` (what it is: its address, and the response
//! head) and `<key>.body`. Both are written under another name first and then
//! renamed, so a crash never leaves half an object behind. What is on disk is
//! found again at start.
//!
//! Every object knows its address and the tags its origin gave it
//! (`Cache-Tag`), so it can be purged by address, prefix, host or tag.

use async_trait::async_trait;
use bytes::Bytes;
use pingora_cache::key::{CacheHashKey, HashBinary};
use pingora_cache::storage::{HandleHit, HandleMiss, HitHandler, MissFinishType, MissHandler, PurgeOutcome, PurgeTarget, PurgeType, Storage};
use pingora_cache::trace::SpanHandle;
use pingora_cache::{CacheEntryKey, CacheKey, CacheMeta};
use pingora_error::{Error, ErrorType, OrErr, Result};
use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

/// Sizes and places.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    pub memory_bytes: usize,
    /// Larger objects are not kept in memory.
    pub max_memory_object: usize,
    /// The disk tier's folder; none for memory only.
    pub disk: Option<PathBuf>,
    pub disk_bytes: u64,
    /// Larger objects are not kept at all.
    pub max_disk_object: u64,
}

impl StoreConfig {
    /// The largest object either tier keeps.
    pub fn max_object(&self) -> usize {
        match self.disk {
            Some(_) => usize::try_from(self.max_disk_object).unwrap_or(usize::MAX),
            None => self.max_memory_object,
        }
    }
}

type Hash = HashBinary;
/// A response head as Pingora serializes it: its own part, and the HTTP head.
type Meta = (Vec<u8>, Vec<u8>);

/// What an object is kept for: what purging goes by.
struct Kept {
    /// The key's primary part: the address without its variance.
    primary: Hash,
    url: Box<str>,
    /// Lowercase.
    tags: Box<[Box<str>]>,
}

impl Kept {
    fn new(primary: Hash, url: &str, meta: &CacheMeta) -> Self {
        Self { primary, url: url.into(), tags: crate::policy::cache_tags(meta.headers()).into() }
    }

    /// As `new`, from a head as stored; no tags if it does not read.
    fn of_stored(primary: Hash, url: &str, meta: &Meta) -> Self {
        match CacheMeta::deserialize(&meta.0, &meta.1) {
            Ok(meta) => Self::new(primary, url, &meta),
            Err(_) => Self { primary, url: url.into(), tags: Box::default() },
        }
    }

    /// The same object under a new head (after revalidation): its tags may
    /// have changed.
    fn with_meta(&self, meta: &Meta) -> Self {
        Self::of_stored(self.primary, &self.url, meta)
    }

    fn weight(&self) -> usize {
        self.url.len() + self.tags.iter().map(|t| t.len() + 16).sum::<usize>()
    }
}

/// Which objects a purge takes.
pub enum Purge<'a> {
    /// Every variant kept under a key's primary part.
    Url(&'a str),
    Prefix(&'a str),
    /// Hosts, lowercase.
    Hosts(&'a [String]),
    /// Tags, lowercase; within the hosts given, when some are.
    Tags { tags: &'a [String], hosts: &'a [String] },
    Everything,
}

impl Purge<'_> {
    fn matcher(&self) -> impl Fn(&Kept) -> bool + '_ {
        let primary = match self {
            Purge::Url(url) => Some(CacheKey::new(*url, "").primary_bin()),
            _ => None,
        };
        move |kept: &Kept| match self {
            Purge::Url(_) => Some(kept.primary) == primary,
            Purge::Prefix(prefix) => kept.url.starts_with(prefix),
            Purge::Hosts(hosts) => in_hosts(hosts, &kept.url),
            Purge::Tags { tags, hosts } => (hosts.is_empty() || in_hosts(hosts, &kept.url)) && kept.tags.iter().any(|t| tags.iter().any(|w| **t == **w)),
            Purge::Everything => true,
        }
    }
}

fn in_hosts(hosts: &[String], url: &str) -> bool {
    let host = crate::policy::key_host(url);
    hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
}

/// Pieces a body is read from disk in.
const READ_PIECE: usize = 64 * 1024;
/// What an object costs besides its body and head: the entry, its address.
const OVERHEAD: usize = 256;
const SHARDS: usize = 32;
const MAGIC: &[u8; 5] = b"WAFC1";

/// The memory tier and the disk tier.
pub struct Store {
    memory: Memory,
    disk: Option<Disk>,
}

impl Store {
    /// Opens the store, finding again what is on disk. Leak it to get the
    /// `&'static` Pingora wants.
    pub fn open(config: &StoreConfig) -> std::result::Result<Self, String> {
        let disk = match &config.disk {
            Some(root) => Some(Disk::open(root, config.disk_bytes, config.max_disk_object)?),
            None => None,
        };
        Ok(Self { memory: Memory::new(config.memory_bytes, config.max_memory_object), disk })
    }

    /// Objects and bytes held: in memory, on disk.
    pub fn usage(&self) -> ((usize, usize), (usize, u64)) {
        let disk = self.disk.as_ref().map_or((0, 0), |disk| {
            let index = disk.index.lock().unwrap_or_else(|e| e.into_inner());
            (index.entries.len(), index.size)
        });
        ((self.memory.count(), self.memory.size.load(Ordering::Relaxed)), disk)
    }

    /// Removes what `purge` names (an address as `policy::key_url` gives
    /// it). Returns how many objects went.
    pub async fn purge_by(&self, purge: &Purge<'_>) -> usize {
        let matches = purge.matcher();
        let mut purged = self.memory.remove_where(&matches);
        if let Some(disk) = &self.disk {
            purged += disk.remove_where(&matches).await;
        }
        purged
    }
}

#[async_trait]
impl Storage for Store {
    async fn lookup(&'static self, key: &CacheKey, _trace: &SpanHandle) -> Result<Option<(CacheMeta, HitHandler)>> {
        let hash = key.combined_bin();
        if let Some(object) = self.memory.get(&hash) {
            if let Some(disk) = &self.disk {
                if !object.on_disk.swap(true, Ordering::Relaxed) {
                    self.keep_on_disk(disk, hash, &object).await;
                }
            }
            let meta = CacheMeta::deserialize(&object.meta.0, &object.meta.1)?;
            let end = object.body.len();
            return Ok(Some((meta, Box::new(MemoryHit { body: object.body.clone(), start: 0, end, done: false }))));
        }
        let Some(disk) = &self.disk else {
            return Ok(None);
        };
        let Some((entry, meta, mut file)) = disk.open_object(&hash).await else {
            return Ok(None);
        };
        // A small object is copied into memory at once: a lookup that only wants
        // its head (Pingora's first lookup of a varied object, which then finds
        // another variant) would otherwise open its files again every time.
        if entry.size as usize <= READ_PIECE {
            let mut body = Vec::with_capacity(entry.size as usize);
            file.read_to_end(&mut body).await.or_err(ErrorType::InternalError, "reading a cache file")?;
            let body = Bytes::from(body);
            if disk.current(&hash, entry.id) {
                self.memory.insert(hash, entry.kept.clone(), meta.clone(), body.clone(), true);
            }
            let end = body.len();
            return Ok(Some((CacheMeta::deserialize(&meta.0, &meta.1)?, Box::new(MemoryHit { body, start: 0, end, done: false }))));
        }
        let promote = (entry.size as usize <= self.memory.max_object).then(|| Vec::with_capacity(entry.size as usize));
        let hit = DiskHit { store: self, hash, entry, meta: meta.clone(), file, pos: 0, end: None, seek_to: None, promote };
        Ok(Some((CacheMeta::deserialize(&meta.0, &meta.1)?, Box::new(hit))))
    }

    async fn get_miss_handler(&'static self, key: &CacheKey, meta: &CacheMeta, _trace: &SpanHandle) -> Result<MissHandler> {
        Ok(Box::new(Miss {
            store: self,
            hash: key.combined_bin(),
            kept: Arc::new(Kept::new(key.primary_bin(), &String::from_utf8_lossy(key.primary_key()), meta)),
            meta: meta.serialize()?,
            buffer: Some(Vec::new()),
            temp: None,
            written: 0,
        }))
    }

    async fn purge(&'static self, target: PurgeTarget<'_>, _purge_type: PurgeType, _trace: &SpanHandle) -> Result<PurgeOutcome> {
        // objects are only kept under their key, not under entry identities
        if matches!(target, PurgeTarget::Exact(CacheEntryKey::Identified { .. })) {
            return Ok(PurgeOutcome::NotFound);
        }
        let hash = target.key().combined_bin();
        let mut found = self.memory.remove(&hash);
        if let Some(disk) = &self.disk {
            found |= disk.remove(&hash).await;
        }
        Ok(if found { PurgeOutcome::Purged(None) } else { PurgeOutcome::NotFound })
    }

    async fn update_meta(&'static self, key: &CacheKey, meta: &CacheMeta, _trace: &SpanHandle) -> Result<bool> {
        let hash = key.combined_bin();
        let meta = meta.serialize()?;
        let mut found = self.memory.replace_meta(&hash, &meta);
        if let Some(disk) = &self.disk {
            found |= disk.replace_meta(&hash, &meta).await?;
        }
        Ok(found)
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync + 'static) {
        self
    }
}

impl Store {
    /// Writes an object so far kept in memory only to disk, now that it was
    /// asked for again.
    async fn keep_on_disk(&self, disk: &Disk, hash: Hash, object: &MemObject) {
        let Ok((mut file, path)) = disk.temp_file().await else { return };
        let written = file.write_all(&object.body).await.is_ok() && file.flush().await.is_ok();
        drop(file);
        let entry = DiskEntry { id: 0, size: (object.body.len() + object.meta.0.len() + object.meta.1.len()) as u64, kept: object.kept.clone() };
        if !written || disk.insert(hash, entry, &object.meta, &path).await.is_err() {
            let _ = tokio::fs::remove_file(&path).await;
            return;
        }
        // a newer version came while this one was written
        if self.memory.id(&hash).is_some_and(|id| id != object.id) {
            disk.remove(&hash).await;
        }
    }
}

// ---------------------------------------------------------------- memory

struct MemObject {
    id: u64,
    meta: Meta,
    body: Bytes,
    kept: Arc<Kept>,
    weight: usize,
    /// Asked for since the clock hand last passed.
    used: AtomicBool,
    /// On disk too, or being written there.
    on_disk: AtomicBool,
}

#[derive(Default)]
struct MemShard {
    objects: HashMap<Hash, Arc<MemObject>>,
    /// Keys in the order the hand reaches them, with the id of the object
    /// they were queued for: a key replaced since is skipped.
    clock: VecDeque<(Hash, u64)>,
}

struct Memory {
    shards: Vec<Mutex<MemShard>>,
    size: AtomicUsize,
    capacity: usize,
    max_object: usize,
    next_id: AtomicU64,
    hand: AtomicUsize,
}

impl Memory {
    fn new(capacity: usize, max_object: usize) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            size: AtomicUsize::new(0),
            capacity,
            max_object: max_object.min(capacity),
            next_id: AtomicU64::new(1),
            hand: AtomicUsize::new(0),
        }
    }

    fn shard(&self, hash: &Hash) -> std::sync::MutexGuard<'_, MemShard> {
        self.shards[usize::from(hash[0]) % SHARDS].lock().unwrap_or_else(|e| e.into_inner())
    }

    fn count(&self) -> usize {
        self.shards.iter().map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).objects.len()).sum()
    }

    fn get(&self, hash: &Hash) -> Option<Arc<MemObject>> {
        let object = self.shard(hash).objects.get(hash).cloned()?;
        object.used.store(true, Ordering::Relaxed);
        Some(object)
    }

    fn id(&self, hash: &Hash) -> Option<u64> {
        self.shard(hash).objects.get(hash).map(|object| object.id)
    }

    fn insert(&self, hash: Hash, kept: Arc<Kept>, meta: Meta, body: Bytes, on_disk: bool) {
        let weight = body.len() + meta.0.len() + meta.1.len() + kept.weight() + OVERHEAD;
        if weight > self.max_object {
            return;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let object = Arc::new(MemObject { id, meta, body, kept, weight, used: AtomicBool::new(false), on_disk: AtomicBool::new(on_disk) });
        {
            let mut shard = self.shard(&hash);
            if let Some(old) = shard.objects.insert(hash, object) {
                self.size.fetch_sub(old.weight, Ordering::Relaxed);
            }
            let MemShard { objects, clock } = &mut *shard;
            queue(clock, (hash, id), objects.len(), |hash, id| objects.get(hash).is_some_and(|o| o.id == id));
        }
        self.size.fetch_add(weight, Ordering::Relaxed);
        self.make_room();
    }

    /// Evicts until the tier is within its size. The hand goes round the
    /// shards in turn and takes at most one object from each visit; within a
    /// visit it passes each queued object once, so an object given another
    /// round is not taken on the same visit.
    fn make_room(&self) {
        // two full rounds clear every mark, so a victim turns up within three
        // unless the tier is empty
        let mut idle = 0;
        while idle < SHARDS * 3 {
            if self.size.load(Ordering::Relaxed) <= self.capacity {
                return;
            }
            idle += 1;
            let mut shard = self.shards[self.hand.fetch_add(1, Ordering::Relaxed) % SHARDS].lock().unwrap_or_else(|e| e.into_inner());
            for _ in 0..shard.clock.len() {
                let Some((hash, id)) = shard.clock.pop_front() else { break };
                let Some(object) = shard.objects.get(&hash).filter(|o| o.id == id) else { continue };
                if object.used.swap(false, Ordering::Relaxed) {
                    shard.clock.push_back((hash, id));
                    continue;
                }
                let weight = object.weight;
                shard.objects.remove(&hash);
                self.size.fetch_sub(weight, Ordering::Relaxed);
                idle = 0;
                break;
            }
        }
    }

    fn remove(&self, hash: &Hash) -> bool {
        let removed = self.shard(hash).objects.remove(hash);
        removed.map(|object| self.size.fetch_sub(object.weight, Ordering::Relaxed)).is_some()
    }

    fn remove_where(&self, matches: &impl Fn(&Kept) -> bool) -> usize {
        let mut removed = 0;
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            shard.objects.retain(|_, object| {
                let keep = !matches(&object.kept);
                if !keep {
                    removed += 1;
                    self.size.fetch_sub(object.weight, Ordering::Relaxed);
                }
                keep
            });
        }
        removed
    }

    fn replace_meta(&self, hash: &Hash, meta: &Meta) -> bool {
        let mut shard = self.shard(hash);
        let Some(old) = shard.objects.get(hash).cloned() else { return false };
        let kept = Arc::new(old.kept.with_meta(meta));
        let weight = old.weight - old.meta.0.len() - old.meta.1.len() - old.kept.weight() + meta.0.len() + meta.1.len() + kept.weight();
        let object = MemObject {
            id: old.id,
            meta: meta.clone(),
            body: old.body.clone(),
            kept,
            weight,
            used: AtomicBool::new(true),
            on_disk: AtomicBool::new(old.on_disk.load(Ordering::Relaxed)),
        };
        shard.objects.insert(*hash, Arc::new(object));
        self.size.fetch_add(weight, Ordering::Relaxed);
        self.size.fetch_sub(old.weight, Ordering::Relaxed);
        true
    }
}

struct MemoryHit {
    body: Bytes,
    start: usize,
    end: usize,
    done: bool,
}

#[async_trait]
impl HandleHit for MemoryHit {
    async fn read_body(&mut self) -> Result<Option<Bytes>> {
        if self.done {
            return Ok(None);
        }
        self.done = true;
        Ok(Some(self.body.slice(self.start..self.end)))
    }

    async fn finish(self: Box<Self>, _storage: &'static (dyn Storage + Sync), _key: &CacheKey, _trace: &SpanHandle) -> Result<()> {
        Ok(())
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn seek(&mut self, start: usize, end: Option<usize>) -> Result<()> {
        if start >= self.body.len() {
            return Error::e_explain(ErrorType::InternalError, format!("seek past the end: {start} >= {}", self.body.len()));
        }
        self.start = start;
        self.end = end.map_or(self.body.len(), |end| end.min(self.body.len()));
        self.done = false;
        Ok(())
    }

    fn get_eviction_weight(&self) -> usize {
        self.body.len()
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

// ---------------------------------------------------------------- disk

#[derive(Clone)]
struct DiskEntry {
    id: u64,
    /// Body and head, bytes.
    size: u64,
    kept: Arc<Kept>,
}

#[derive(Default)]
struct DiskIndex {
    entries: HashMap<Hash, (DiskEntry, bool)>,
    clock: VecDeque<(Hash, u64)>,
    size: u64,
}

struct Disk {
    root: PathBuf,
    capacity: u64,
    max_object: u64,
    index: Mutex<DiskIndex>,
    next_id: AtomicU64,
}

/// Whether the process `pid` still runs.
fn running(pid: i32) -> bool {
    // Safety: signal 0 only asks whether the process exists.
    pid > 0 && (unsafe { libc::kill(pid, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

impl Disk {
    fn open(root: &Path, capacity: u64, max_object: u64) -> std::result::Result<Self, String> {
        let temp = root.join("tmp");
        // What a stopped process was writing is no object. A reload starts
        // this one while the one before still writes here: its files stay.
        for entry in std::fs::read_dir(&temp).into_iter().flatten().flatten() {
            let writer = entry.file_name().to_str().and_then(|name| name.split('-').next()?.parse::<i32>().ok());
            if !writer.is_some_and(running) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        std::fs::create_dir_all(&temp).map_err(|e| format!("cache folder {}: {e}", temp.display()))?;
        let disk = Self { root: root.to_path_buf(), capacity, max_object, index: Mutex::default(), next_id: AtomicU64::new(1) };
        disk.load()?;
        Ok(disk)
    }

    /// Finds again the objects on disk, oldest first in the clock.
    fn load(&self) -> std::result::Result<(), String> {
        let mut found = Vec::new();
        for folder in std::fs::read_dir(&self.root).map_err(|e| format!("cache folder {}: {e}", self.root.display()))?.flatten() {
            if folder.file_name().len() != 2 {
                continue;
            }
            for file in std::fs::read_dir(folder.path()).into_iter().flatten().flatten() {
                let path = file.path();
                if path.extension().is_none_or(|e| e != "meta") {
                    continue;
                }
                let parsed = std::fs::read(&path).ok().and_then(|bytes| parse_meta_file(&bytes).map(|(primary, url, meta)| (Kept::of_stored(primary, &url, &meta), meta.0.len() + meta.1.len())));
                let body = path.with_extension("body");
                let (Some((kept, meta_len)), Ok(body_meta)) = (parsed, std::fs::metadata(&body)) else {
                    let _ = std::fs::remove_file(&path);
                    let _ = std::fs::remove_file(&body);
                    continue;
                };
                let Some(hash) = path.file_stem().and_then(|s| s.to_str()).and_then(from_hex) else { continue };
                let modified = file.metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
                found.push((modified, hash, DiskEntry { id: 0, size: body_meta.len() + meta_len as u64, kept: Arc::new(kept) }));
            }
        }
        found.sort_by_key(|(modified, ..)| *modified);
        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        for (_, hash, mut entry) in found {
            entry.id = self.next_id.fetch_add(1, Ordering::Relaxed);
            index.size += entry.size;
            index.clock.push_back((hash, entry.id));
            index.entries.insert(hash, (entry, false));
        }
        let victims = self.evict(&mut index);
        drop(index);
        for hash in victims {
            let (meta, body) = self.paths(&hash);
            let _ = std::fs::remove_file(meta);
            let _ = std::fs::remove_file(body);
        }
        Ok(())
    }

    /// Whether `id` is still the version of the object kept under `hash`.
    fn current(&self, hash: &Hash, id: u64) -> bool {
        self.index.lock().unwrap_or_else(|e| e.into_inner()).entries.get(hash).is_some_and(|(entry, _)| entry.id == id)
    }

    fn paths(&self, hash: &Hash) -> (PathBuf, PathBuf) {
        let name = to_hex(hash);
        let folder = self.root.join(&name[..2]);
        (folder.join(format!("{name}.meta")), folder.join(format!("{name}.body")))
    }

    async fn temp_file(&self) -> Result<(tokio::fs::File, PathBuf)> {
        let path = self.root.join("tmp").join(format!("{}-{}.part", std::process::id(), self.next_id.fetch_add(1, Ordering::Relaxed)));
        let file = tokio::fs::File::create(&path).await.or_err(ErrorType::InternalError, "creating a cache file")?;
        Ok((file, path))
    }

    /// The entry, head and open body of an object, if it is there.
    async fn open_object(&self, hash: &Hash) -> Option<(DiskEntry, Meta, tokio::fs::File)> {
        let entry = {
            let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
            let (entry, used) = index.entries.get_mut(hash)?;
            *used = true;
            entry.clone()
        };
        let (meta_path, body_path) = self.paths(hash);
        let opened = async {
            let bytes = tokio::fs::read(&meta_path).await.ok()?;
            let (_, _, meta) = parse_meta_file(&bytes)?;
            let file = tokio::fs::File::open(&body_path).await.ok()?;
            Some((meta, file))
        };
        match opened.await {
            Some((meta, file)) => Some((entry, meta, file)),
            None => {
                // gone from under us: forget it
                self.remove(hash).await;
                None
            }
        }
    }

    /// Makes a written body an object: its head next to it, both under their
    /// own names, and the index told.
    async fn insert(&self, hash: Hash, entry: DiskEntry, meta: &Meta, body_temp: &Path) -> Result<()> {
        let (meta_path, body_path) = self.paths(&hash);
        if let Some(folder) = meta_path.parent() {
            tokio::fs::create_dir_all(folder).await.or_err(ErrorType::InternalError, "creating a cache folder")?;
        }
        let meta_temp = body_temp.with_extension("meta");
        tokio::fs::write(&meta_temp, meta_file(&entry.kept.primary, &entry.kept.url, meta)).await.or_err(ErrorType::InternalError, "writing a cache file")?;
        tokio::fs::rename(body_temp, &body_path).await.or_err(ErrorType::InternalError, "placing a cache file")?;
        tokio::fs::rename(&meta_temp, &meta_path).await.or_err(ErrorType::InternalError, "placing a cache file")?;
        let victims = {
            let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let size = entry.size;
            if let Some((old, _)) = index.entries.insert(hash, (DiskEntry { id, ..entry }, false)) {
                index.size -= old.size;
            }
            index.size += size;
            let DiskIndex { entries, clock, .. } = &mut *index;
            queue(clock, (hash, id), entries.len(), |hash, id| entries.get(hash).is_some_and(|(e, _)| e.id == id));
            self.evict(&mut index)
        };
        for hash in victims {
            let (meta, body) = self.paths(&hash);
            let _ = tokio::fs::remove_file(meta).await;
            let _ = tokio::fs::remove_file(body).await;
        }
        Ok(())
    }

    /// Takes objects out of the index until it is within its size, and says
    /// which: their files are removed outside the lock.
    fn evict(&self, index: &mut DiskIndex) -> Vec<Hash> {
        let mut victims = Vec::new();
        let mut steps = 0;
        while index.size > self.capacity && steps < index.clock.len() * 2 + 16 {
            steps += 1;
            let Some((hash, id)) = index.clock.pop_front() else { break };
            let Some((entry, used)) = index.entries.get_mut(&hash).filter(|(e, _)| e.id == id) else { continue };
            if std::mem::replace(used, false) {
                index.clock.push_back((hash, id));
                continue;
            }
            let size = entry.size;
            index.entries.remove(&hash);
            index.size -= size;
            victims.push(hash);
        }
        victims
    }

    async fn remove(&self, hash: &Hash) -> bool {
        let removed = {
            let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
            let removed = index.entries.remove(hash);
            if let Some((entry, _)) = &removed {
                index.size -= entry.size;
            }
            removed.is_some()
        };
        if removed {
            let (meta, body) = self.paths(hash);
            let _ = tokio::fs::remove_file(meta).await;
            let _ = tokio::fs::remove_file(body).await;
        }
        removed
    }

    async fn remove_where(&self, matches: &impl Fn(&Kept) -> bool) -> usize {
        let victims: Vec<Hash> = {
            let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
            let victims: Vec<Hash> = index.entries.iter().filter(|(_, (entry, _))| matches(&entry.kept)).map(|(hash, _)| *hash).collect();
            for hash in &victims {
                if let Some((entry, _)) = index.entries.remove(hash) {
                    index.size -= entry.size;
                }
            }
            victims
        };
        for hash in &victims {
            let (meta, body) = self.paths(hash);
            let _ = tokio::fs::remove_file(meta).await;
            let _ = tokio::fs::remove_file(body).await;
        }
        victims.len()
    }

    async fn replace_meta(&self, hash: &Hash, meta: &Meta) -> Result<bool> {
        let entry = {
            let index = self.index.lock().unwrap_or_else(|e| e.into_inner());
            let Some((entry, _)) = index.entries.get(hash) else { return Ok(false) };
            entry.clone()
        };
        let (meta_path, _) = self.paths(hash);
        let temp = self.root.join("tmp").join(format!("{}-{}.meta", std::process::id(), self.next_id.fetch_add(1, Ordering::Relaxed)));
        tokio::fs::write(&temp, meta_file(&entry.kept.primary, &entry.kept.url, meta)).await.or_err(ErrorType::InternalError, "writing a cache file")?;
        tokio::fs::rename(&temp, &meta_path).await.or_err(ErrorType::InternalError, "placing a cache file")?;
        // its tags may have changed with its head
        let kept = Arc::new(entry.kept.with_meta(meta));
        let mut index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((current, _)) = index.entries.get_mut(hash).filter(|(current, _)| current.id == entry.id) {
            current.kept = kept;
        }
        Ok(true)
    }
}

/// The `.meta` file: what the object is kept for and its response head.
/// Queues a key for the hand. Keys replaced or removed since they were queued
/// stay until the hand passes, which it only does when the tier is full: when
/// they outnumber the live ones, they are dropped.
fn queue(clock: &mut VecDeque<(Hash, u64)>, queued: (Hash, u64), live: usize, current: impl Fn(&Hash, u64) -> bool) {
    clock.push_back(queued);
    if clock.len() > live * 2 + 64 {
        clock.retain(|(hash, id)| current(hash, *id));
    }
}

fn meta_file(primary: &Hash, url: &str, meta: &Meta) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAGIC.len() + 16 + 12 + url.len() + meta.0.len() + meta.1.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(primary);
    for part in [url.as_bytes(), &meta.0, &meta.1] {
        out.extend_from_slice(&(part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn parse_meta_file(bytes: &[u8]) -> Option<(Hash, String, Meta)> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let primary: Hash = rest.get(..16)?.try_into().ok()?;
    let mut rest = &rest[16..];
    let mut part = || {
        let len = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let value = rest.get(4..4 + len)?.to_vec();
        rest = &rest[4 + len..];
        Some(value)
    };
    let url = String::from_utf8(part()?).ok()?;
    let meta = (part()?, part()?);
    Some((primary, url, meta))
}

fn to_hex(hash: &Hash) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Hash> {
    if text.len() != 32 {
        return None;
    }
    let mut hash = [0u8; 16];
    for (i, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(hash)
}

struct DiskHit {
    store: &'static Store,
    hash: Hash,
    entry: DiskEntry,
    meta: Meta,
    file: tokio::fs::File,
    pos: u64,
    end: Option<u64>,
    seek_to: Option<u64>,
    /// The body as read so far, to be copied into memory once read whole.
    promote: Option<Vec<u8>>,
}

#[async_trait]
impl HandleHit for DiskHit {
    async fn read_body(&mut self) -> Result<Option<Bytes>> {
        if let Some(start) = self.seek_to.take() {
            self.file.seek(std::io::SeekFrom::Start(start)).await.or_err(ErrorType::InternalError, "seeking in a cache file")?;
            self.pos = start;
            // only a body read from its start to its end is copied into memory
            self.promote = None;
        }
        let limit = self.end.map_or(READ_PIECE as u64, |end| end.saturating_sub(self.pos).min(READ_PIECE as u64)) as usize;
        if limit == 0 {
            return Ok(None);
        }
        let mut piece = vec![0; limit];
        let read = self.file.read(&mut piece).await.or_err(ErrorType::InternalError, "reading a cache file")?;
        if read == 0 {
            // unless a newer version was written while this one was read
            let current = self.store.disk.as_ref().is_some_and(|disk| disk.current(&self.hash, self.entry.id));
            if let Some(body) = self.promote.take().filter(|_| current) {
                self.store.memory.insert(self.hash, self.entry.kept.clone(), std::mem::take(&mut self.meta), Bytes::from(body), true);
            }
            return Ok(None);
        }
        piece.truncate(read);
        self.pos += read as u64;
        if let Some(body) = &mut self.promote {
            body.extend_from_slice(&piece);
        }
        Ok(Some(Bytes::from(piece)))
    }

    async fn finish(self: Box<Self>, _storage: &'static (dyn Storage + Sync), _key: &CacheKey, _trace: &SpanHandle) -> Result<()> {
        Ok(())
    }

    fn can_seek(&self) -> bool {
        true
    }

    fn seek(&mut self, start: usize, end: Option<usize>) -> Result<()> {
        self.seek_to = Some(start as u64);
        self.end = end.map(|end| end as u64);
        Ok(())
    }

    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + Send + Sync) {
        self
    }
}

// ---------------------------------------------------------------- writing

struct Miss {
    store: &'static Store,
    hash: Hash,
    kept: Arc<Kept>,
    meta: Meta,
    /// The body, while it fits in memory.
    buffer: Option<Vec<u8>>,
    /// The body's file, once it is too large for memory.
    temp: Option<(tokio::fs::File, PathBuf)>,
    written: u64,
}

#[async_trait]
impl HandleMiss for Miss {
    async fn write_body(&mut self, data: Bytes, _eof: bool) -> Result<()> {
        self.written += data.len() as u64;
        if let Some(buffer) = &mut self.buffer {
            let room = self.store.memory.max_object.saturating_sub(self.meta.0.len() + self.meta.1.len() + self.kept.weight() + OVERHEAD);
            if buffer.len() + data.len() <= room {
                buffer.extend_from_slice(&data);
                return Ok(());
            }
            let Some(disk) = &self.store.disk else {
                self.buffer = None;
                return Error::e_explain(ErrorType::InternalError, "object too large for the cache");
            };
            let (mut file, path) = disk.temp_file().await?;
            let written = file.write_all(buffer).await;
            self.buffer = None;
            self.temp = Some((file, path));
            written.or_err(ErrorType::InternalError, "writing a cache file")?;
        }
        if let Some((file, _)) = &mut self.temp {
            if self.store.disk.as_ref().is_some_and(|disk| self.written > disk.max_object) {
                return Error::e_explain(ErrorType::InternalError, "object too large for the cache");
            }
            file.write_all(&data).await.or_err(ErrorType::InternalError, "writing a cache file")?;
        }
        Ok(())
    }

    async fn finish(mut self: Box<Self>) -> Result<MissFinishType> {
        let size = self.written as usize;
        if let Some((mut file, path)) = self.temp.take() {
            file.flush().await.or_err(ErrorType::InternalError, "writing a cache file")?;
            drop(file);
            let disk = self.store.disk.as_ref().expect("a temporary file means a disk tier");
            let entry = DiskEntry { id: 0, size: self.written + (self.meta.0.len() + self.meta.1.len()) as u64, kept: self.kept.clone() };
            let placed = disk.insert(self.hash, entry, &self.meta, &path).await;
            if placed.is_err() {
                let _ = tokio::fs::remove_file(&path).await;
            }
            placed?;
            // a copy read into memory earlier is the old object now
            self.store.memory.remove(&self.hash);
        }
        if let Some(body) = self.buffer.take() {
            // an older version on disk would come back once this one left memory
            if let Some(disk) = &self.store.disk {
                disk.remove(&self.hash).await;
            }
            self.store.memory.insert(self.hash, self.kept.clone(), std::mem::take(&mut self.meta), Bytes::from(body), false);
        }
        Ok(MissFinishType::Created(size))
    }
}

impl Drop for Miss {
    fn drop(&mut self) {
        // a body that was not finished is no object
        if let Some((_, path)) = self.temp.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingora_http::ResponseHeader;
    use std::time::{Duration, SystemTime};

    fn span() -> SpanHandle {
        pingora_cache::trace::Span::inactive().handle()
    }

    fn meta() -> CacheMeta {
        let now = SystemTime::now();
        CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, ResponseHeader::build(200, None).unwrap())
    }

    fn leak(config: StoreConfig) -> &'static Store {
        Box::leak(Box::new(Store::open(&config).unwrap()))
    }

    async fn put(store: &'static Store, url: &str, body: &[u8]) {
        let key = CacheKey::new(url, "");
        let mut miss = store.get_miss_handler(&key, &meta(), &span()).await.unwrap();
        miss.write_body(Bytes::copy_from_slice(body), true).await.unwrap();
        miss.finish().await.unwrap();
    }

    async fn get(store: &'static Store, url: &str) -> Option<Vec<u8>> {
        let (_, mut hit) = store.lookup(&CacheKey::new(url, ""), &span()).await.unwrap()?;
        let mut body = Vec::new();
        while let Some(piece) = hit.read_body().await.unwrap() {
            body.extend_from_slice(&piece);
        }
        Some(body)
    }

    fn folder(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("waf-cache-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    #[tokio::test]
    async fn memory_keeps_and_evicts() {
        let store = leak(StoreConfig { memory_bytes: 64 * 1024, max_memory_object: 16 * 1024, disk: None, disk_bytes: 0, max_disk_object: 0 });
        put(store, "https://a/1", b"one").await;
        assert_eq!(get(store, "https://a/1").await.as_deref(), Some(&b"one"[..]));
        assert_eq!(get(store, "https://a/2").await, None);
        // too large for memory: not kept
        let mut miss = store.get_miss_handler(&CacheKey::new("https://a/big", ""), &meta(), &span()).await.unwrap();
        assert!(miss.write_body(Bytes::from(vec![0; 32 * 1024]), true).await.is_err());
        // more than fits: the tier stays within its size, and what was used survives
        for i in 0..40 {
            put(store, &format!("https://a/fill/{i}"), &[7; 4000]).await;
            get(store, "https://a/1").await;
        }
        let ((_, bytes), _) = store.usage();
        assert!(bytes <= 64 * 1024, "{bytes}");
        assert!(get(store, "https://a/1").await.is_some());
        assert!(get(store, "https://a/fill/0").await.is_none());
    }

    #[test]
    fn opening_keeps_what_a_running_process_writes() {
        let root = folder("temp");
        let temp = root.join("tmp");
        std::fs::create_dir_all(&temp).unwrap();
        let (ours, stopped) = (temp.join(format!("{}-1.part", std::process::id())), temp.join(format!("{}-1.part", i32::MAX)));
        for file in [&ours, &stopped] {
            std::fs::write(file, b"half").unwrap();
        }
        Disk::open(&root, 1 << 20, 1 << 19).unwrap();
        assert!(ours.exists(), "the instance a reload replaces is still writing it");
        assert!(!stopped.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn disk_keeps_promotes_and_comes_back() {
        let root = folder("disk");
        let config = StoreConfig { memory_bytes: 1 << 20, max_memory_object: 1 << 16, disk: Some(root.clone()), disk_bytes: 1 << 20, max_disk_object: 1 << 19 };
        let store = leak(config.clone());
        put(store, "https://a/x.css", b"body { color: red }").await;
        // first kept in memory only
        assert_eq!(store.usage().0 .0, 1);
        assert_eq!(store.usage().1 .0, 0);
        assert_eq!(get(store, "https://a/x.css").await.as_deref(), Some(&b"body { color: red }"[..]));
        // asked for again: now on disk too
        assert_eq!(store.usage().1 .0, 1);
        // a new version replaces both copies
        put(store, "https://a/x.css", b"body { color: blue }").await;
        assert_eq!(store.usage().1 .0, 0);
        assert_eq!(get(store, "https://a/x.css").await.as_deref(), Some(&b"body { color: blue }"[..]));
        // a new process finds it again
        let again = leak(config);
        assert_eq!(get(again, "https://a/x.css").await.as_deref(), Some(&b"body { color: blue }"[..]));
        // purging by address, by prefix and everything
        put(again, "https://a/y.css", b"y").await;
        put(again, "https://b/z.css", b"z").await;
        assert_eq!(again.purge_by(&Purge::Url("https://a/x.css")).await, 2);
        assert_eq!(again.purge_by(&Purge::Prefix("https://a/")).await, 1);
        assert_eq!(get(again, "https://b/z.css").await.as_deref(), Some(&b"z"[..]));
        again.purge_by(&Purge::Everything).await;
        assert_eq!(get(again, "https://b/z.css").await, None);
        assert_eq!(again.usage().1, (0, 0));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn too_large_for_memory_goes_to_disk_at_once() {
        let root = folder("large");
        let store = leak(StoreConfig { memory_bytes: 1 << 20, max_memory_object: 1 << 16, disk: Some(root.clone()), disk_bytes: 1 << 20, max_disk_object: 1 << 19 });
        let body = vec![7; 100_000];
        put(store, "https://a/big.js", &body).await;
        assert_eq!(store.usage().0 .0, 0);
        assert_eq!(store.usage().1 .0, 1);
        assert_eq!(get(store, "https://a/big.js").await, Some(body));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn a_small_object_looked_up_for_its_head_goes_to_memory() {
        let root = folder("head");
        let config = StoreConfig { memory_bytes: 1 << 20, max_memory_object: 1 << 16, disk: Some(root.clone()), disk_bytes: 1 << 20, max_disk_object: 1 << 19 };
        let first = leak(config.clone());
        put(first, "https://a/x.css", b"body { color: red }").await;
        get(first, "https://a/x.css").await;
        // on disk only; the body is never read, as when another variant is wanted
        let store = leak(config);
        assert_eq!(store.usage().0 .0, 0);
        assert!(store.lookup(&CacheKey::new("https://a/x.css", ""), &span()).await.unwrap().is_some());
        assert_eq!(store.usage().0 .0, 1);
        assert_eq!(get(store, "https://a/x.css").await.as_deref(), Some(&b"body { color: red }"[..]));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn rewriting_one_page_does_not_grow_the_queues() {
        let root = folder("rewrite");
        let store = leak(StoreConfig { memory_bytes: 1 << 20, max_memory_object: 1 << 16, disk: Some(root.clone()), disk_bytes: 1 << 20, max_disk_object: 1 << 19 });
        for i in 0..2000 {
            put(store, "https://a/x.css", format!("v{i}").as_bytes()).await;
            get(store, "https://a/x.css").await;
            store.memory.remove(&CacheKey::new("https://a/x.css", "").combined_bin());
        }
        let queued = store.memory.shards.iter().map(|s| s.lock().unwrap().clock.len()).max();
        assert!(queued <= Some(66), "{queued:?}");
        assert!(store.disk.as_ref().unwrap().index.lock().unwrap().clock.len() <= 66);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn disk_stays_within_its_size_and_ranges_are_read() {
        let root = folder("size");
        let store = leak(StoreConfig { memory_bytes: 1 << 20, max_memory_object: 1 << 10, disk: Some(root.clone()), disk_bytes: 100 * 1024, max_disk_object: 64 * 1024 });
        for i in 0..20 {
            put(store, &format!("https://a/{i}.bin"), &[i as u8; 10 * 1024]).await;
        }
        let (_, (objects, bytes)) = store.usage();
        assert!(bytes <= 100 * 1024 && objects < 20, "{objects} {bytes}");
        // the files of what was evicted are gone too
        let files = walk(&root);
        assert_eq!(files, objects * 2);
        // a range of a body on disk
        let (_, mut hit) = store.lookup(&CacheKey::new("https://a/19.bin", ""), &span()).await.unwrap().unwrap();
        hit.seek(100, Some(110)).unwrap();
        let mut body = Vec::new();
        while let Some(piece) = hit.read_body().await.unwrap() {
            body.extend_from_slice(&piece);
        }
        assert_eq!(body, vec![19u8; 10]);
        let _ = std::fs::remove_dir_all(root);
    }

    fn tagged(tags: &str) -> CacheMeta {
        let now = SystemTime::now();
        let mut head = ResponseHeader::build(200, None).unwrap();
        head.insert_header("Cache-Tag", tags).unwrap();
        CacheMeta::new(now + Duration::from_secs(60), now, 0, 0, head)
    }

    async fn put_tagged(store: &'static Store, url: &str, tags: &str) {
        let key = CacheKey::new(url, "");
        let mut miss = store.get_miss_handler(&key, &tagged(tags), &span()).await.unwrap();
        miss.write_body(Bytes::from_static(b"x"), true).await.unwrap();
        miss.finish().await.unwrap();
    }

    #[tokio::test]
    async fn purged_by_host_and_by_tag_in_both_tiers() {
        let root = folder("tags");
        let config = StoreConfig { memory_bytes: 1 << 20, max_memory_object: 1 << 16, disk: Some(root.clone()), disk_bytes: 1 << 20, max_disk_object: 1 << 19 };
        let store = leak(config.clone());
        put_tagged(store, "https://shop.example/p/42", "Product-42, catalog").await;
        put_tagged(store, "https://shop.example/p/43", "product-43, catalog").await;
        put_tagged(store, "https://blog.example/post", "catalog").await;
        put_tagged(store, "http://shop.example/a.css", "").await;
        // each asked for again, so on disk too
        for url in ["https://shop.example/p/42", "https://shop.example/p/43", "https://blog.example/post", "http://shop.example/a.css"] {
            get(store, url).await;
        }
        assert_eq!(store.usage().1 .0, 4);

        // tags come back with what is on disk
        let store = leak(config.clone());
        get(store, "https://shop.example/p/42").await;
        let tag = |t: &str| vec![t.to_string()];
        assert_eq!(store.purge_by(&Purge::Tags { tags: &tag("product-42"), hosts: &[] }).await, 2, "memory and disk");
        assert!(get(store, "https://shop.example/p/42").await.is_none());
        // within a host
        assert_eq!(store.purge_by(&Purge::Tags { tags: &tag("catalog"), hosts: &tag("blog.example") }).await, 1);
        assert!(get(store, "https://shop.example/p/43").await.is_some());
        // a host, both schemes
        assert_eq!(store.purge_by(&Purge::Hosts(&tag("SHOP.example"))).await, 3);
        assert_eq!(store.usage().1 .0, 0);

        // a revalidated head brings its tags
        put_tagged(store, "https://shop.example/p/44", "old").await;
        let key = CacheKey::new("https://shop.example/p/44", "");
        store.update_meta(&key, &tagged("new"), &span()).await.unwrap();
        assert_eq!(store.purge_by(&Purge::Tags { tags: &tag("old"), hosts: &[] }).await, 0);
        assert_eq!(store.purge_by(&Purge::Tags { tags: &tag("new"), hosts: &[] }).await, 1);
        let _ = std::fs::remove_dir_all(root);
    }

    fn walk(root: &Path) -> usize {
        std::fs::read_dir(root).unwrap().flatten().filter(|d| d.file_name().len() == 2).map(|d| std::fs::read_dir(d.path()).unwrap().count()).sum()
    }
}
