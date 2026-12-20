//! Raft's log and the state it builds, on disk. Both are small, so each is a
//! file rewritten whole, in one step, and flushed before Raft is told so.

use crate::state::{Outcome, State};
use crate::TypeConfig;
use futures_util::{Stream, TryStreamExt};
use openraft::type_config::alias::{EntryOf, LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf, VoteOf};
use openraft::entry::RaftEntry;
use openraft::storage::{EntryResponder, IOFlushed, RaftLogStorage, RaftStateMachine};
use openraft::{EntryPayload, LogState, OptionalSend, RaftLogReader, RaftSnapshotBuilder};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::fs;
use std::io::{self, Cursor, Write};
use std::ops::RangeBounds;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{watch, Mutex};

type Entry = EntryOf<TypeConfig>;

pub fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let fresh = path.with_extension("new");
    let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&fresh)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&fresh, path)?;
    fs::File::open(path.parent().unwrap_or(Path::new("."))).and_then(|dir| dir.sync_all())
}

fn read_json<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn write_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    write_file(path, &serde_json::to_vec(value).map_err(io::Error::other)?)
}

#[derive(Serialize, Deserialize, Default)]
struct Log {
    vote: Option<VoteOf<TypeConfig>>,
    committed: Option<LogIdOf<TypeConfig>>,
    purged: Option<LogIdOf<TypeConfig>>,
    entries: BTreeMap<u64, Entry>,
}

struct LogFile {
    path: PathBuf,
    log: Log,
}

impl LogFile {
    fn save(&self) -> io::Result<()> {
        write_json(&self.path, &self.log)
    }
}

#[derive(Clone)]
pub struct LogStore(Arc<Mutex<LogFile>>);

impl LogStore {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let path = dir.join("log.json");
        let log = read_json(&path)?.unwrap_or_default();
        Ok(Self(Arc::new(Mutex::new(LogFile { path, log }))))
    }
}

impl RaftLogReader<TypeConfig> for LogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(&mut self, range: RB) -> io::Result<Vec<Entry>> {
        Ok(self.0.lock().await.log.entries.range(range).map(|(_, entry)| entry.clone()).collect())
    }

    async fn read_vote(&mut self) -> io::Result<Option<VoteOf<TypeConfig>>> {
        Ok(self.0.lock().await.log.vote)
    }
}

impl RaftLogStorage<TypeConfig> for LogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> io::Result<LogState<TypeConfig>> {
        let file = self.0.lock().await;
        let last = file.log.entries.values().next_back().map(|entry| entry.log_id()).or(file.log.purged);
        Ok(LogState { last_purged_log_id: file.log.purged, last_log_id: last })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &VoteOf<TypeConfig>) -> io::Result<()> {
        let mut file = self.0.lock().await;
        file.log.vote = Some(*vote);
        file.save()
    }

    async fn save_committed(&mut self, committed: Option<LogIdOf<TypeConfig>>) -> io::Result<()> {
        let mut file = self.0.lock().await;
        file.log.committed = committed;
        file.save()
    }

    async fn read_committed(&mut self) -> io::Result<Option<LogIdOf<TypeConfig>>> {
        Ok(self.0.lock().await.log.committed)
    }

    async fn append<I>(&mut self, entries: I, callback: IOFlushed<TypeConfig>) -> io::Result<()>
    where
        I: IntoIterator<Item = Entry> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut file = self.0.lock().await;
        for entry in entries {
            file.log.entries.insert(entry.index(), entry);
        }
        let saved = file.save();
        callback.io_completed(saved.as_ref().map(|_| ()).map_err(|e| io::Error::new(e.kind(), e.to_string())));
        saved
    }

    async fn truncate_after(&mut self, last: Option<LogIdOf<TypeConfig>>) -> io::Result<()> {
        let mut file = self.0.lock().await;
        let from = last.map_or(0, |id| id.index() + 1);
        file.log.entries.retain(|index, _| *index < from);
        file.save()
    }

    async fn purge(&mut self, upto: LogIdOf<TypeConfig>) -> io::Result<()> {
        let mut file = self.0.lock().await;
        file.log.entries.retain(|index, _| *index > upto.index());
        file.log.purged = Some(upto);
        file.save()
    }
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    meta: SnapshotMetaOf<TypeConfig>,
    state: State,
}

struct Machine {
    path: PathBuf,
    applied: Option<LogIdOf<TypeConfig>>,
    membership: StoredMembershipOf<TypeConfig>,
    state: State,
    snapshot: Option<Snapshot>,
}

/// The state built from the log. Whoever holds `watch` sees each new state.
#[derive(Clone)]
pub struct StateMachine {
    machine: Arc<Mutex<Machine>>,
    changed: Arc<watch::Sender<State>>,
}

impl StateMachine {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let path = dir.join("snapshot.json");
        let snapshot: Option<Snapshot> = read_json(&path)?;
        let state = snapshot.as_ref().map(|s| s.state.clone()).unwrap_or_default();
        let machine = Machine {
            path,
            applied: snapshot.as_ref().and_then(|s| s.meta.last_log_id),
            membership: snapshot.as_ref().map(|s| s.meta.last_membership.clone()).unwrap_or_default(),
            state: state.clone(),
            snapshot,
        };
        Ok(Self { machine: Arc::new(Mutex::new(machine)), changed: Arc::new(watch::Sender::new(state)) })
    }

    pub fn watch(&self) -> watch::Receiver<State> {
        self.changed.subscribe()
    }

    pub fn state(&self) -> State {
        self.changed.borrow().clone()
    }
}

impl RaftSnapshotBuilder<TypeConfig> for StateMachine {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn build_snapshot(&mut self) -> io::Result<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>> {
        let mut machine = self.machine.lock().await;
        let snapshot = Snapshot {
            meta: SnapshotMetaOf::<TypeConfig> { last_log_id: machine.applied, last_membership: machine.membership.clone() },
            state: machine.state.clone(),
        };
        write_json(&machine.path, &snapshot)?;
        let data = serde_json::to_vec(&snapshot.state).map_err(io::Error::other)?;
        let meta = snapshot.meta.clone();
        machine.snapshot = Some(snapshot);
        Ok(SnapshotOf::<TypeConfig, _> { meta, snapshot: Cursor::new(data) })
    }
}

impl RaftStateMachine<TypeConfig> for StateMachine {
    type SnapshotData = Cursor<Vec<u8>>;
    type SnapshotBuilder = Self;

    async fn applied_state(&mut self) -> io::Result<(Option<LogIdOf<TypeConfig>>, StoredMembershipOf<TypeConfig>)> {
        let machine = self.machine.lock().await;
        Ok((machine.applied, machine.membership.clone()))
    }

    async fn apply<S>(&mut self, mut entries: S) -> io::Result<()>
    where
        S: Stream<Item = io::Result<EntryResponder<TypeConfig>>> + Unpin + OptionalSend,
    {
        let mut machine = self.machine.lock().await;
        let mut changed = false;
        // answered once what they wrote can be read
        let mut answers = Vec::new();
        while let Some((entry, responder)) = entries.try_next().await? {
            machine.applied = Some(entry.log_id);
            let outcome = match &entry.payload {
                EntryPayload::Normal(command) => {
                    changed = true;
                    machine.state.run(command)
                }
                EntryPayload::Membership(membership) => {
                    machine.membership = StoredMembershipOf::<TypeConfig>::new(Some(entry.log_id), membership.clone());
                    Outcome::None
                }
                EntryPayload::Blank => Outcome::None,
            };
            answers.extend(responder.map(|responder| (responder, outcome)));
        }
        if changed {
            self.changed.send_replace(machine.state.clone());
        }
        for (responder, outcome) in answers {
            responder.send(outcome);
        }
        Ok(())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn install_snapshot(&mut self, meta: &SnapshotMetaOf<TypeConfig>, data: Cursor<Vec<u8>>) -> io::Result<()> {
        let state: State = serde_json::from_slice(data.get_ref()).map_err(io::Error::other)?;
        let mut machine = self.machine.lock().await;
        let snapshot = Snapshot { meta: meta.clone(), state: state.clone() };
        write_json(&machine.path, &snapshot)?;
        machine.applied = meta.last_log_id;
        machine.membership = meta.last_membership.clone();
        machine.state = state.clone();
        machine.snapshot = Some(snapshot);
        self.changed.send_replace(state);
        Ok(())
    }

    async fn get_current_snapshot(&mut self) -> io::Result<Option<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>>> {
        let machine = self.machine.lock().await;
        let Some(snapshot) = &machine.snapshot else { return Ok(None) };
        let data = serde_json::to_vec(&snapshot.state).map_err(io::Error::other)?;
        Ok(Some(SnapshotOf::<TypeConfig, _> { meta: snapshot.meta.clone(), snapshot: Cursor::new(data) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openraft::testing::log::{StoreBuilder, Suite};
    use openraft::type_config::TypeConfigExt;
    use openraft::StorageError;
    use tempfile::TempDir;

    struct Builder;

    impl StoreBuilder<TypeConfig, LogStore, StateMachine, TempDir> for Builder {
        async fn build(&self) -> Result<(TempDir, LogStore, StateMachine), StorageError<TypeConfig>> {
            let dir = TempDir::new().expect("a temporary folder");
            let log = LogStore::open(dir.path()).expect("a log");
            let machine = StateMachine::open(dir.path()).expect("a state machine");
            Ok((dir, log, machine))
        }
    }

    #[test]
    fn storage_keeps_raft_s_contracts() {
        TypeConfig::run(async { Suite::test_all(Builder).await.unwrap() });
    }

    #[test]
    fn the_log_and_the_vote_survive_a_restart() {
        TypeConfig::run(async {
            let dir = TempDir::new().unwrap();
            let mut log = LogStore::open(dir.path()).unwrap();
            let vote = VoteOf::<TypeConfig>::new(3, 1);
            log.save_vote(&vote).await.unwrap();
            let id = openraft::testing::log_id::<TypeConfig>(3, 1, 1);
            log.0.lock().await.log.entries.insert(1, Entry::new_blank(id));
            log.0.lock().await.save().unwrap();
            let mut again = LogStore::open(dir.path()).unwrap();
            assert_eq!(again.read_vote().await.unwrap(), Some(vote));
            assert_eq!(again.get_log_state().await.unwrap().last_log_id, Some(id));
        });
    }
}
