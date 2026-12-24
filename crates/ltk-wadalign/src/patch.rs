//! Transactional on-disk WAD patching and crash-safe restoration.
//!
//! Original bytes of every modified slot are flushed to disk before any byte in a game WAD
//! changes. Hosts (`Global.wad.client` and map archives) are written first and champion WADs
//! last, and restored in reverse order so a partial failure never leaves a champion archive
//! referencing restored host slots.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use filetime::{FileTime, set_file_times};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::wad::{content_digest, head_and_toc_of, read_head_and_toc, toc_sha256};

const STATE_VERSION: u32 = 2;
const STATE_JSON: &str = "applied.json";
const STATE_BIN: &str = "applied.bin";
const STATE_PACK: &str = "originals.pack";
const PACK_LIMIT: u64 = 512 * 1024 * 1024;
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(250);

/// One aligned slot to write into a game WAD.
#[derive(Debug, Clone)]
pub struct PatchSlot {
    pub off: u32,
    pub csz: u32,
    pub data: Vec<u8>,
    pub orig: Option<Vec<u8>>,
    pub orig_digest: String,
    pub new_digest: String,
}

/// All aligned slots targeting one game WAD archive.
#[derive(Debug, Clone)]
pub struct PatchedWad {
    pub game_path: PathBuf,
    pub size: u64,
    pub toc_sha256: String,
    pub slots: Vec<PatchSlot>,
}

/// Complete patch ready to write to disk.
#[derive(Debug, Clone)]
pub struct Patch {
    pub final_dir: PathBuf,
    pub labels: Vec<String>,
    pub wads: Vec<PatchedWad>,
}

impl Patch {
    /// Total number of slot bytes across all patched WADs.
    pub fn total_bytes(&self) -> usize {
        self.wads
            .iter()
            .flat_map(|w| w.slots.iter())
            .map(|s| s.data.len())
            .sum()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecordState {
    version: u32,
    bin_digest: String,
    skins: Vec<String>,
    final_dir: String,
    applied_at: f64,
    wads: Vec<RecordWad>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecordWad {
    game: String,
    size: u64,
    toc_sha256: String,
    times_ns: Option<[i64; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rel: Option<String>,
    slots: Vec<RecordSlot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecordSlot {
    off: u32,
    csz: u32,
    orig_digest: String,
    new_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    packed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    orig_at: Option<usize>,
}

/// Append-only store of original WAD slot bytes keyed by `content_digest`.
///
/// Each entry has the binary layout `[magic: 4][digest: 16][size: u64 LE][bytes]`.
/// Half-written trailing entries from a crash are ignored on scan and overwritten on append.
pub struct OriginalsPack {
    path: PathBuf,
    inner: Mutex<PackInner>,
}

#[derive(Default)]
struct PackInner {
    index: Option<HashMap<String, (u64, u64)>>,
    end: u64,
    size: u64,
    checked: HashSet<String>,
}

impl OriginalsPack {
    const MAGIC: &'static [u8; 4] = b"RWO1";
    const HEAD_LEN: u64 = 4 + 16 + 8;

    /// Creates a handle for the pack file at `path`.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            inner: Mutex::new(PackInner::default()),
        }
    }

    /// Returns the file size on disk, or `0` if missing.
    pub fn size(&self) -> u64 {
        std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0)
    }

    fn scan_locked(&self, state: &mut PackInner) {
        let mut index = HashMap::new();
        let mut end = 0u64;
        let size = self.size();

        if let Ok(mut f) = std::fs::File::open(&self.path) {
            let mut head = [0u8; 28];
            while end + Self::HEAD_LEN <= size {
                if f.seek(SeekFrom::Start(end)).is_err() || f.read_exact(&mut head).is_err() {
                    break;
                }
                if &head[..4] != Self::MAGIC {
                    break;
                }
                let n = u64::from_le_bytes(head[20..28].try_into().unwrap());
                if n > size - end - Self::HEAD_LEN {
                    break;
                }
                let digest = hex_encode(&head[4..20]);
                index.insert(digest, (end + Self::HEAD_LEN, n));
                end += Self::HEAD_LEN + n;
            }
        }

        state.index = Some(index);
        state.end = end;
        state.size = size;
        state.checked.clear();
    }

    fn refresh_locked(&self, state: &mut PackInner) {
        if state.index.is_none() || self.size() != state.size {
            self.scan_locked(state);
        }
    }

    fn read_raw(&self, state: &PackInner, digest: &str) -> Option<Vec<u8>> {
        let &(off, len) = state.index.as_ref()?.get(digest)?;
        let mut f = std::fs::File::open(&self.path).ok()?;
        f.seek(SeekFrom::Start(off)).ok()?;
        let mut data = vec![0u8; len as usize];
        f.read_exact(&mut data).ok()?;
        (content_digest(&data) == digest).then_some(data)
    }

    /// Returns `true` if `digest` was verified on disk during this process lifetime.
    pub fn has(&self, digest: &str) -> bool {
        self.inner.lock().checked.contains(digest)
    }

    /// Appends each `(digest, bytes)` pair not yet verified on disk and flushes the file.
    pub fn add(&self, items: &[(&str, &[u8])]) -> Result<()> {
        let mut state = self.inner.lock();
        self.refresh_locked(&mut state);

        let mut to_write: Vec<(&str, &[u8])> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for &(digest, data) in items {
            if state.checked.contains(digest) || !seen.insert(digest) {
                continue;
            }
            if content_digest(data) != digest {
                continue;
            }
            let in_index = state
                .index
                .as_ref()
                .is_some_and(|idx| idx.contains_key(digest));
            if in_index && self.read_raw(&state, digest).is_some() {
                state.checked.insert(digest.to_string());
                continue;
            }
            to_write.push((digest, data));
        }

        if to_write.is_empty() {
            return Ok(());
        }

        if let Some(parent) = self.path.parent() {
            fs_err::create_dir_all(parent)?;
        }

        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&self.path)?;
        file.set_len(state.end)?;
        file.seek(SeekFrom::Start(state.end))?;

        let mut at = state.end;
        let mut added = Vec::with_capacity(to_write.len());
        for (digest, data) in to_write {
            let Some(digest_bytes) = hex_decode_16(digest) else {
                continue;
            };
            file.write_all(Self::MAGIC)?;
            file.write_all(&digest_bytes)?;
            file.write_all(&(data.len() as u64).to_le_bytes())?;
            file.write_all(data)?;
            added.push((digest.to_string(), at + Self::HEAD_LEN, data.len() as u64));
            at += Self::HEAD_LEN + data.len() as u64;
        }
        file.flush()?;
        file.sync_all()?;

        let PackInner { index, checked, .. } = &mut *state;
        let index = index.get_or_insert_with(HashMap::new);
        for (digest, off, len) in added {
            index.insert(digest.clone(), (off, len));
            checked.insert(digest);
        }

        state.end = at;
        state.size = at;

        Ok(())
    }

    /// Reads and verifies the original bytes stored under `digest`.
    pub fn read(&self, digest: &str) -> Option<Vec<u8>> {
        let mut state = self.inner.lock();
        self.refresh_locked(&mut state);
        let mut data = self.read_raw(&state, digest);
        if data.is_none() {
            self.scan_locked(&mut state);
            data = self.read_raw(&state, digest);
        }
        if data.is_some() {
            state.checked.insert(digest.to_string());
        }
        data
    }

    /// Removes the pack file and clears the in-memory index.
    pub fn start_over(&self) {
        let mut state = self.inner.lock();
        if let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!(error = %e, "Could not clear originals pack");
            return;
        }
        state.index = Some(HashMap::new());
        state.end = 0;
        state.size = 0;
        state.checked.clear();
    }
}

/// Manages the applied-patch record and original bytes under `state_dir`.
pub struct PatchStore {
    state_dir: PathBuf,
    json_path: PathBuf,
    bin_path: PathBuf,
    pub pack: OriginalsPack,
    lock: Mutex<()>,
}

impl PatchStore {
    /// Creates a store rooted at `state_dir`.
    pub fn new(state_dir: PathBuf) -> Self {
        let json_path = state_dir.join(STATE_JSON);
        let bin_path = state_dir.join(STATE_BIN);
        let pack = OriginalsPack::new(state_dir.join(STATE_PACK));
        Self {
            state_dir,
            json_path,
            bin_path,
            pack,
            lock: Mutex::new(()),
        }
    }

    /// Returns `true` if `applied.json` is present on disk.
    pub fn is_applied(&self) -> bool {
        self.json_path.exists()
    }

    /// Returns the labels recorded in `applied.json`, or an empty list if none is applied.
    pub fn applied_labels(&self) -> Vec<String> {
        std::fs::read_to_string(&self.json_path)
            .ok()
            .and_then(|s| serde_json::from_str::<RecordState>(&s).ok())
            .map(|r| r.skins)
            .unwrap_or_default()
    }

    /// Persists a patch's original slot bytes into `originals.pack` ahead of apply.
    pub fn keep_originals(&self, patch: &mut Patch) {
        let _guard = self.lock.lock();
        if !self.is_applied() && self.pack.size() > PACK_LIMIT {
            self.pack.start_over();
        }
        let items: Vec<(&str, &[u8])> = patch
            .wads
            .iter()
            .flat_map(|w| w.slots.iter())
            .filter_map(|s| s.orig.as_deref().map(|o| (s.orig_digest.as_str(), o)))
            .collect();
        if let Err(e) = self.pack.add(&items) {
            tracing::debug!(error = %e, "Could not pre-save original bytes into pack");
        }
        for w in &mut patch.wads {
            for s in &mut w.slots {
                s.orig = None;
            }
        }
    }

    /// Writes `patch` into the game's WADs after durably saving all original slot bytes.
    ///
    /// Rolls back every written WAD if a write fails or `cancelled()` returns `true`.
    pub fn apply(
        &self,
        patch: &Patch,
        lock_timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        let _guard = self.lock.lock();
        if self.is_applied() {
            return Err(Error::Patch(
                "a patch is already applied; restore it first".to_string(),
            ));
        }

        let mut files: Vec<std::fs::File> = Vec::with_capacity(patch.wads.len());
        let mut state_wads: Vec<RecordWad> = Vec::with_capacity(patch.wads.len());
        let mut originals: Vec<u8> = Vec::new();

        for w in &patch.wads {
            let mut f = open_rw(&w.game_path, lock_timeout, cancelled)?;
            let meta = f.metadata()?;
            let (head, toc) = head_and_toc_of(&mut f, &w.game_path)?;
            if meta.len() != w.size || toc_sha256(&head, &toc) != w.toc_sha256 {
                return Err(Error::Patch(format!(
                    "{} changed since the patch was built (did the game update?)",
                    w.game_path.display()
                )));
            }

            let mut rows = Vec::with_capacity(w.slots.len());
            for s in &w.slots {
                if s.data.len() != s.csz as usize || content_digest(&s.data) != s.new_digest {
                    return Err(Error::Patch(format!(
                        "{}: aligned slot at {} is corrupted",
                        w.game_path.display(),
                        s.off
                    )));
                }
                f.seek(SeekFrom::Start(u64::from(s.off)))?;
                let mut cur = vec![0u8; s.csz as usize];
                f.read_exact(&mut cur)?;
                if content_digest(&cur) != s.orig_digest {
                    return Err(Error::Patch(format!(
                        "{}: slot at {} no longer holds original bytes",
                        w.game_path.display(),
                        s.off
                    )));
                }

                let (packed, orig_at) = if self.pack.has(&s.orig_digest) {
                    (Some(true), None)
                } else {
                    let at = originals.len();
                    originals.extend_from_slice(&cur);
                    (None, Some(at))
                };

                rows.push(RecordSlot {
                    off: s.off,
                    csz: s.csz,
                    orig_digest: s.orig_digest.clone(),
                    new_digest: s.new_digest.clone(),
                    packed,
                    orig_at,
                });
            }

            let rel = w
                .game_path
                .strip_prefix(&patch.final_dir)
                .ok()
                .map(|r| r.to_string_lossy().replace('\\', "/"));

            state_wads.push(RecordWad {
                game: w.game_path.to_string_lossy().into_owned(),
                size: w.size,
                toc_sha256: w.toc_sha256.clone(),
                times_ns: read_times_ns(&meta),
                rel,
                slots: rows,
            });
            files.push(f);
        }

        fs_err::create_dir_all(&self.state_dir)?;
        let record = RecordState {
            version: STATE_VERSION,
            bin_digest: content_digest(&originals),
            skins: patch.labels.clone(),
            final_dir: patch.final_dir.to_string_lossy().into_owned(),
            applied_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0),
            wads: state_wads.clone(),
        };
        let json_bytes = serde_json::to_vec_pretty(&record)
            .map_err(|e| Error::Patch(format!("failed to serialize applied.json: {e}")))?;

        if let Err(e) = write_durably(&self.bin_path, &originals)
            .and_then(|()| write_durably(&self.json_path, &json_bytes))
        {
            self.discard();
            return Err(Error::Patch(format!("cannot save original WAD bytes: {e}")));
        }

        let write_result: Result<()> = (|| {
            for ((w, sw), mut f) in patch.wads.iter().zip(state_wads.iter()).zip(files) {
                if cancelled() {
                    return Err(Error::Cancelled);
                }
                for s in &w.slots {
                    f.seek(SeekFrom::Start(u64::from(s.off)))?;
                    f.write_all(&s.data)?;
                }
                drop(f);
                restore_times_ns(&w.game_path, sw.times_ns);
            }
            Ok(())
        })();

        if let Err(err) = write_result {
            tracing::warn!(error = %err, "Writing patch failed; restoring modified WADs");
            let _ = self.restore_unlocked(
                lock_timeout.max(Duration::from_secs(10)),
                &|| false,
                Some(&patch.final_dir),
            );
            return Err(err);
        }

        Ok(())
    }

    /// Restores every slot of an applied patch back to its original bytes.
    ///
    /// Returns `Ok(true)` when no patched bytes remain on disk, or `Ok(false)` if a WAD was
    /// locked or its parent directory was unavailable (the remaining WADs stay recorded for a
    /// subsequent retry). Fails with [`Error::PatchRecordLost`] if the saved originals are
    /// missing or corrupted.
    pub fn restore(
        &self,
        lock_timeout: Duration,
        cancelled: &dyn Fn() -> bool,
        final_dir: Option<&Path>,
    ) -> Result<bool> {
        let _guard = self.lock.lock();
        self.restore_unlocked(lock_timeout, cancelled, final_dir)
    }

    fn restore_unlocked(
        &self,
        lock_timeout: Duration,
        cancelled: &dyn Fn() -> bool,
        final_dir: Option<&Path>,
    ) -> Result<bool> {
        if !self.is_applied() {
            return Ok(true);
        }

        let json_text = match std::fs::read_to_string(&self.json_path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
            Err(e) => {
                tracing::warn!(error = %e, "Could not read applied.json right now");
                return Ok(false);
            }
        };

        let mut state: RecordState = serde_json::from_str(&json_text)
            .map_err(|e| Error::PatchRecordLost(format!("cannot parse applied.json: {e}")))?;

        let originals = std::fs::read(&self.bin_path)
            .map_err(|e| Error::PatchRecordLost(format!("saved original bytes missing: {e}")))?;

        if content_digest(&originals) != state.bin_digest {
            return Err(Error::PatchRecordLost(
                "saved original bytes digest mismatch".to_string(),
            ));
        }

        let mut packed_map: HashMap<String, Vec<u8>> = HashMap::new();
        for w in &state.wads {
            for s in &w.slots {
                if s.packed == Some(true) && !packed_map.contains_key(&s.orig_digest) {
                    let bytes = self.pack.read(&s.orig_digest).ok_or_else(|| {
                        Error::PatchRecordLost(
                            "original bytes in originals.pack are missing or corrupted".to_string(),
                        )
                    })?;
                    packed_map.insert(s.orig_digest.clone(), bytes);
                }
            }
        }

        let wads = state.wads.clone();
        for i in (0..wads.len()).rev() {
            let w = &wads[i];
            let step: Result<()> = (|| {
                let Some(game_path) = locate_wad(w, &state, final_dir) else {
                    return Err(Error::Patch(format!(
                        "directory for {} is unavailable",
                        w.game
                    )));
                };

                if !game_path.exists() {
                    tracing::info!(wad = %game_path.display(), "WAD removed by game update; skipping restore");
                    return Ok(());
                }

                let meta = std::fs::metadata(&game_path)?;
                let (head, toc) = read_head_and_toc(&game_path)?;
                if meta.len() != w.size || toc_sha256(&head, &toc) != w.toc_sha256 {
                    tracing::info!(wad = %game_path.display(), "WAD updated or repaired by game; skipping restore");
                    return Ok(());
                }

                let mut f = open_rw(&game_path, lock_timeout, cancelled)?;
                let mut buf = Vec::new();
                for s in &w.slots {
                    let orig_bytes: &[u8] = if s.packed == Some(true) {
                        &packed_map[&s.orig_digest]
                    } else {
                        let at = s.orig_at.ok_or_else(|| {
                            Error::PatchRecordLost("slot record missing orig_at".to_string())
                        })?;
                        originals
                            .get(at..)
                            .and_then(|bytes| bytes.get(..s.csz as usize))
                            .ok_or_else(|| {
                                Error::PatchRecordLost("invalid original slot range".to_string())
                            })?
                    };

                    if orig_bytes.len() != s.csz as usize
                        || content_digest(orig_bytes) != s.orig_digest
                    {
                        return Err(Error::PatchRecordLost(
                            "saved slot bytes do not match the record".to_string(),
                        ));
                    }

                    buf.resize(s.csz as usize, 0);
                    f.seek(SeekFrom::Start(u64::from(s.off)))?;
                    f.read_exact(&mut buf)?;
                    if content_digest(&buf) == s.orig_digest {
                        continue;
                    }

                    f.seek(SeekFrom::Start(u64::from(s.off)))?;
                    f.write_all(orig_bytes)?;
                }
                f.flush()?;
                f.sync_all()?;

                for s in &w.slots {
                    buf.resize(s.csz as usize, 0);
                    f.seek(SeekFrom::Start(u64::from(s.off)))?;
                    f.read_exact(&mut buf)?;
                    if content_digest(&buf) != s.orig_digest {
                        return Err(Error::Patch(format!(
                            "{}: slot at {} did not verify after restore",
                            game_path.display(),
                            s.off
                        )));
                    }
                }
                drop(f);
                restore_times_ns(&game_path, w.times_ns);
                Ok(())
            })();

            if let Err(e @ Error::PatchRecordLost(_)) = step {
                return Err(e);
            }

            if let Err(e) = step {
                tracing::warn!(wad = %w.game, error = %e, "Could not restore WAD yet");
                state.wads = wads[..=i].to_vec();
                if let Ok(updated) = serde_json::to_vec_pretty(&state) {
                    let _ = write_durably(&self.json_path, &updated);
                }
                return Ok(false);
            }
        }

        self.discard();
        Ok(true)
    }

    /// Removes `applied.json` and `applied.bin`.
    pub fn discard(&self) {
        let _ = std::fs::remove_file(&self.json_path);
        let _ = std::fs::remove_file(&self.bin_path);
    }
}

fn locate_wad(w: &RecordWad, state: &RecordState, final_dir: Option<&Path>) -> Option<PathBuf> {
    let recorded = PathBuf::from(&w.game);
    if recorded.is_file() {
        return Some(recorded);
    }
    if let (Some(dir), Some(rel)) = (final_dir, &w.rel) {
        let candidate = dir.join(rel);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if recorded.parent().is_some_and(Path::is_dir) {
        return Some(recorded);
    }
    let _ = state;
    None
}

fn open_rw(path: &Path, timeout: Duration, cancelled: &dyn Fn() -> bool) -> Result<std::fs::File> {
    let deadline = Instant::now() + timeout;
    loop {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
        {
            Ok(f) => return Ok(f),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                if Instant::now() >= deadline || cancelled() {
                    return Err(Error::WadLocked(path.to_path_buf()));
                }
                thread::sleep(LOCK_RETRY_INTERVAL);
            }
            Err(e) => return Err(Error::Io(e)),
        }
    }
}

fn write_durably(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_file_name(format!(
        "{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state")
    ));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.flush()?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

fn read_times_ns(meta: &std::fs::Metadata) -> Option<[i64; 2]> {
    let atime = FileTime::from_last_access_time(meta);
    let mtime = FileTime::from_last_modification_time(meta);
    Some([
        atime.unix_seconds() * 1_000_000_000 + i64::from(atime.nanoseconds()),
        mtime.unix_seconds() * 1_000_000_000 + i64::from(mtime.nanoseconds()),
    ])
}

fn restore_times_ns(path: &Path, times_ns: Option<[i64; 2]>) {
    let Some([atime_ns, mtime_ns]) = times_ns else {
        return;
    };
    let to_ft = |ns: i64| {
        FileTime::from_unix_time(
            ns.div_euclid(1_000_000_000),
            ns.rem_euclid(1_000_000_000) as u32,
        )
    };
    let _ = set_file_times(path, to_ft(atime_ns), to_ft(mtime_ns));
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode_16(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wad::{ENTRY_SIZE, HEADER_SIZE};

    mod recovery;

    fn make_fake_wad(path: &Path, slot_bytes: &[u8]) -> (u64, String) {
        let mut head = vec![0u8; HEADER_SIZE];
        head[0..2].copy_from_slice(b"RW");
        head[268..272].copy_from_slice(&1u32.to_le_bytes());

        let mut toc = vec![0u8; ENTRY_SIZE];
        let off = (HEADER_SIZE + ENTRY_SIZE) as u32;
        toc[8..12].copy_from_slice(&off.to_le_bytes());
        toc[12..16].copy_from_slice(&(slot_bytes.len() as u32).to_le_bytes());
        toc[16..20].copy_from_slice(&(slot_bytes.len() as u32).to_le_bytes());

        let mut raw = Vec::new();
        raw.extend_from_slice(&head);
        raw.extend_from_slice(&toc);
        raw.extend_from_slice(slot_bytes);
        std::fs::write(path, &raw).unwrap();

        (raw.len() as u64, toc_sha256(&head, &toc))
    }

    #[test]
    fn patch_store_apply_and_restore_round_trips_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let final_dir = dir.path().join("FINAL");
        std::fs::create_dir_all(&final_dir).unwrap();
        let wad_path = final_dir.join("Global.wad.client");

        let orig = vec![0x11u8; 512];
        let patched = vec![0x22u8; 512];
        let (size, toc_hash) = make_fake_wad(&wad_path, &orig);

        let store = PatchStore::new(dir.path().join("state"));
        let patch = Patch {
            final_dir: final_dir.clone(),
            labels: vec!["test-mod".to_string()],
            wads: vec![PatchedWad {
                game_path: wad_path.clone(),
                size,
                toc_sha256: toc_hash,
                slots: vec![PatchSlot {
                    off: (HEADER_SIZE + ENTRY_SIZE) as u32,
                    csz: 512,
                    data: patched.clone(),
                    orig: Some(orig.clone()),
                    orig_digest: content_digest(&orig),
                    new_digest: content_digest(&patched),
                }],
            }],
        };

        store
            .apply(&patch, Duration::from_secs(1), &|| false)
            .unwrap();
        assert!(store.is_applied());
        assert_eq!(store.applied_labels(), vec!["test-mod"]);

        let on_disk = std::fs::read(&wad_path).unwrap();
        assert_eq!(&on_disk[HEADER_SIZE + ENTRY_SIZE..], &patched[..]);

        assert!(
            store
                .restore(Duration::from_secs(1), &|| false, Some(&final_dir))
                .unwrap()
        );
        assert!(!store.is_applied());

        let restored = std::fs::read(&wad_path).unwrap();
        assert_eq!(&restored[HEADER_SIZE + ENTRY_SIZE..], &orig[..]);
    }
}
