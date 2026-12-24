//! WAD v3 archive helpers, Zstd skippable-frame alignment and overlay diffing.

use std::collections::HashMap;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use fs_err::File;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;
use xxhash_rust::xxh3::{xxh3_64, xxh3_128_with_seed};
use xxhash_rust::xxh64::xxh64;

use crate::error::{Error, Result};
use crate::xxh3_align::{solve_xxh3_64_suffix, tail_plan};

/// Size of a WAD v3 header in bytes.
pub const HEADER_SIZE: usize = 272;

/// Size of a WAD v3 table-of-contents entry in bytes.
pub const ENTRY_SIZE: usize = 32;

/// Zstd skippable-frame magic carrying alignment padding.
pub const SKIP_MAGIC: u32 = 0x184D_2A50;

const DIGEST_SEED: u64 = 0x526F_7365;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Single entry in a WAD v3 table of contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TocEntry {
    pub idx: usize,
    pub path_hash: u64,
    pub off: u32,
    pub csz: u32,
    pub usz: u32,
    pub ck: u64,
    pub kind: u8,
    pub dup: u8,
}

/// WAD table of contents keyed by `XXH64` path hash.
pub type Toc = HashMap<u64, TocEntry>;

/// One changed or added file extracted from an overlay or mod package.
#[derive(Debug, Clone)]
pub struct ModFile {
    /// Target WAD filename (for example `Ahri.wad.client` or `Global.wad.client`).
    pub wad_name: String,
    /// `XXH64` hash of the lowercased game path.
    pub path_hash: u64,
    /// Uncompressed file payload.
    pub data: Vec<u8>,
}

/// Computes unseeded `XXH3_64` over `data`.
#[inline]
pub fn xx3(data: &[u8]) -> u64 {
    xxh3_64(data)
}

/// Computes the seeded `XXH3_128` hex digest used to distinguish original and aligned bytes.
///
/// Original and aligned slots intentionally share the same `XXH3_64` checksum.
pub fn content_digest(data: &[u8]) -> String {
    format!("{:032x}", xxh3_128_with_seed(data, DIGEST_SEED))
}

/// Computes the WAD archive key (`XXH64` of the lowercased path).
pub fn path_hash(path: &str) -> u64 {
    xxh64(path.to_ascii_lowercase().as_bytes(), 0)
}

/// Computes the lowercase hex SHA-256 of a WAD header and raw table of contents.
pub fn toc_sha256(head: &[u8], toc: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(head);
    hasher.update(toc);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Decompresses a Zstd stream across concatenated frames (skipping skippable frames).
pub fn decompress_zstd(buf: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = zstd::stream::Decoder::new(Cursor::new(buf))?;
    let mut out = Vec::new();
    decoder.read_to_end(&mut out)?;
    Ok(out)
}

/// Returns the byte offset where the first Zstd frame in `chunk` ends, or `None` if invalid.
///
/// Parses RFC 8878 frame and block headers without decompressing.
pub fn zstd_frame_end(chunk: &[u8]) -> Option<usize> {
    let n = chunk.len();
    if n < 6 || chunk[..4] != ZSTD_MAGIC {
        return None;
    }

    let descriptor = chunk[4];
    if descriptor & 0x08 != 0 {
        return None;
    }

    let single_segment = descriptor & 0x20 != 0;
    let dict_bytes = [0usize, 1, 2, 4][(descriptor & 3) as usize];
    let fcs_bytes = [if single_segment { 1 } else { 0 }, 2, 4, 8][(descriptor >> 6) as usize];
    let mut at = 5 + usize::from(!single_segment) + dict_bytes + fcs_bytes;

    loop {
        if at + 3 > n {
            return None;
        }
        let header = (chunk[at] as usize)
            | ((chunk[at + 1] as usize) << 8)
            | ((chunk[at + 2] as usize) << 16);
        let kind = (header >> 1) & 3;
        if kind == 3 {
            return None;
        }
        let block_size = if kind == 1 { 1 } else { header >> 3 };
        at = at.checked_add(3)?.checked_add(block_size)?;
        if header & 1 != 0 {
            break;
        }
    }

    if descriptor & 0x04 != 0 {
        at = at.checked_add(4)?;
    }

    (at <= n).then_some(at)
}

/// Returns `true` if `chunk` starts with a Zstd frame followed by a skippable frame.
pub fn holds_patch(chunk: &[u8]) -> bool {
    let Some(end) = zstd_frame_end(chunk) else {
        return false;
    };
    if chunk.len() - end < 8 {
        return false;
    }
    let magic = u32::from_le_bytes(chunk[end..end + 4].try_into().unwrap());
    (0x184D_2A50..=0x184D_2A5F).contains(&magic)
}

/// Compresses `data` into a single Zstd frame with content size and without checksum.
pub fn make_frame(data: &[u8], level: i32) -> Result<Vec<u8>> {
    let mut encoder = zstd::stream::Encoder::new(Vec::new(), level)?;
    encoder.include_contentsize(true)?;
    encoder.include_checksum(false)?;
    encoder.set_pledged_src_size(Some(data.len() as u64))?;
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

/// Generates `n` deterministic filler bytes from a SHA-256 counter stream seeded by `key`.
pub fn det_filler(key: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut i = 0u64;
    while out.len() < n {
        let mut hasher = Sha256::new();
        hasher.update(format!("{key}|{i}").as_bytes());
        out.extend_from_slice(&hasher.finalize());
        i += 1;
    }
    out.truncate(n);
    out
}

/// Returns the longest prefix (Zstd frame + 8-byte skippable header) that the solver accepts.
pub fn prefix_budget(csz: usize) -> usize {
    if csz <= 240 {
        return 0;
    }

    let nb_blocks = (csz - 1) / 1024;
    let last_start = nb_blocks * 1024;

    let mut tail = 0usize;
    if tail_plan(csz, last_start, 1).is_some() {
        let mut lo = 1usize;
        let mut hi = csz;
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if tail_plan(csz, last_start, mid).is_some() {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        tail = lo;
    }

    let mut block = 0usize;
    if nb_blocks >= 1 {
        let base = (nb_blocks - 1) * 1024;
        if csz >= base + 80 + 64 {
            let mut s0 = 14usize.min((csz - base - 80) / 64 - 1);
            s0 -= s0 % 2;
            block = base + s0 * 64;
        }
    }

    let last32 = if (csz - 1) % 64 >= 31 { csz - 32 } else { 0 };
    tail.max(block).max(last32)
}

/// Compresses `payload` and aligns it to `slot`'s exact compressed size and `XXH3_64` checksum.
///
/// Returns `Ok(None)` if no tested Zstd compression level fits within `prefix_budget(slot.csz)`.
pub fn align_zstd_chunk(
    payload: &[u8],
    slot: &TocEntry,
    filler_key: &str,
    levels: &[i32],
) -> Result<Option<Vec<u8>>> {
    let csz = slot.csz as usize;
    let budget = prefix_budget(csz);
    if budget < 8 {
        return Ok(None);
    }

    let max_frame = budget - 8;
    let mut chosen_frame: Option<Vec<u8>> = None;
    for &level in levels {
        let frame = make_frame(payload, level)?;
        if frame.len() <= max_frame {
            chosen_frame = Some(frame);
            break;
        }
    }

    let Some(frame) = chosen_frame else {
        return Ok(None);
    };

    let skip_payload_len = csz - frame.len() - 8;
    let mut prefix = Vec::with_capacity(frame.len() + 8);
    prefix.extend_from_slice(&frame);
    prefix.extend_from_slice(&SKIP_MAGIC.to_le_bytes());
    prefix.extend_from_slice(&(skip_payload_len as u32).to_le_bytes());

    let filler = det_filler(filler_key, skip_payload_len);
    let aligned = solve_xxh3_64_suffix(&prefix, csz, slot.ck, Some(&filler))?;
    debug_assert_eq!(xx3(&aligned), slot.ck);
    Ok(Some(aligned))
}

fn parse_toc(toc: &[u8], count: usize) -> Toc {
    let mut entries = HashMap::with_capacity(count);
    for idx in 0..count {
        let o = idx * ENTRY_SIZE;
        let path_hash = u64::from_le_bytes(toc[o..o + 8].try_into().unwrap());
        let off = u32::from_le_bytes(toc[o + 8..o + 12].try_into().unwrap());
        let csz = u32::from_le_bytes(toc[o + 12..o + 16].try_into().unwrap());
        let usz = u32::from_le_bytes(toc[o + 16..o + 20].try_into().unwrap());
        let kind = toc[o + 20] & 0x0F;
        let dup = toc[o + 21];
        let ck = u64::from_le_bytes(toc[o + 24..o + 32].try_into().unwrap());
        entries.insert(
            path_hash,
            TocEntry {
                idx,
                path_hash,
                off,
                csz,
                usz,
                ck,
                kind,
                dup,
            },
        );
    }
    entries
}

/// Reads the 272-byte header and raw table of contents from an open WAD file.
pub fn head_and_toc_of(file: &mut std::fs::File, path: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    file.seek(SeekFrom::Start(0))?;
    let mut head = vec![0u8; HEADER_SIZE];
    file.read_exact(&mut head).map_err(|_| Error::InvalidWad {
        path: path.to_path_buf(),
        reason: "truncated header".to_string(),
    })?;
    if &head[..2] != b"RW" {
        return Err(Error::InvalidWad {
            path: path.to_path_buf(),
            reason: "missing RW magic".to_string(),
        });
    }

    let count = u32::from_le_bytes(head[268..272].try_into().unwrap()) as usize;
    let available = file.metadata()?.len().saturating_sub(HEADER_SIZE as u64);
    if count as u64 > available / ENTRY_SIZE as u64 {
        return Err(Error::InvalidWad {
            path: path.to_path_buf(),
            reason: "truncated table of contents".to_string(),
        });
    }

    let mut toc = vec![0u8; count * ENTRY_SIZE];
    file.read_exact(&mut toc).map_err(|_| Error::InvalidWad {
        path: path.to_path_buf(),
        reason: "truncated table of contents".to_string(),
    })?;
    Ok((head, toc))
}

/// Reads the 272-byte header and raw table of contents of a WAD archive on disk.
pub fn read_head_and_toc(path: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut file = File::open(path)?;
    head_and_toc_of(file.file_mut(), path)
}

/// Parses the header and table of contents of a WAD archive on disk.
pub fn wad_toc_file(path: &Path) -> Result<(Vec<u8>, Toc)> {
    let (head, raw_toc) = read_head_and_toc(path)?;
    let count = u32::from_le_bytes(head[268..272].try_into().unwrap()) as usize;
    Ok((head, parse_toc(&raw_toc, count)))
}

/// Parses the table of contents of a WAD archive held in memory.
pub fn wad_toc_data(data: &[u8], path: &Path) -> Result<Toc> {
    if data.len() < HEADER_SIZE || &data[..2] != b"RW" {
        return Err(Error::InvalidWad {
            path: path.to_path_buf(),
            reason: "not a RW archive".to_string(),
        });
    }
    let count = u32::from_le_bytes(data[268..272].try_into().unwrap()) as usize;
    let end = HEADER_SIZE + count * ENTRY_SIZE;
    if data.len() < end {
        return Err(Error::InvalidWad {
            path: path.to_path_buf(),
            reason: "truncated table of contents".to_string(),
        });
    }
    Ok(parse_toc(&data[HEADER_SIZE..end], count))
}

/// Reads and decompresses a single chunk from an open WAD file.
pub fn read_chunk_decompressed(
    file: &mut std::fs::File,
    entry: &TocEntry,
) -> Result<Option<Vec<u8>>> {
    file.seek(SeekFrom::Start(u64::from(entry.off)))?;
    let mut raw = vec![0u8; entry.csz as usize];
    file.read_exact(&mut raw)?;

    match entry.kind {
        0 => Ok(Some(raw)),
        1 => {
            let mut dec = GzDecoder::new(Cursor::new(raw));
            let mut out = Vec::with_capacity(entry.usz as usize);
            dec.read_to_end(&mut out)?;
            Ok(Some(out))
        }
        3 => Ok(Some(decompress_zstd(&raw)?)),
        4 => match decompress_zstd(&raw) {
            Ok(out) => Ok(Some(out)),
            Err(_) => Ok(None),
        },
        _ => Ok(None),
    }
}

/// Locates `DATA/FINAL` inside an `ltk-manager` overlay directory, case-insensitively.
fn find_overlay_final_dir(overlay_dir: &Path) -> PathBuf {
    for candidate in [
        overlay_dir.join("DATA").join("FINAL"),
        overlay_dir.join("data").join("final"),
    ] {
        if candidate.is_dir() {
            return candidate;
        }
    }
    if let Ok(entries) = std::fs::read_dir(overlay_dir) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("data")
                && entry.path().is_dir()
                && let Ok(sub_entries) = std::fs::read_dir(entry.path())
            {
                for sub in sub_entries.flatten() {
                    if sub
                        .file_name()
                        .to_string_lossy()
                        .eq_ignore_ascii_case("final")
                        && sub.path().is_dir()
                    {
                        return sub.path();
                    }
                }
            }
        }
    }
    overlay_dir.to_path_buf()
}

/// Diffs an `ltk-manager` overlay directory against `final_dir` (`Game/DATA/FINAL`).
///
/// Returns only chunks that are added or whose checksum or uncompressed size differs from
/// the game's archive.
pub fn diff_overlay_wads(overlay_dir: &Path, final_dir: &Path) -> Result<Vec<ModFile>> {
    let overlay_final = find_overlay_final_dir(overlay_dir);
    if !overlay_final.is_dir() {
        return Err(Error::Patch(format!(
            "overlay directory does not exist: {}",
            overlay_dir.display()
        )));
    }

    let mut game_by_rel: HashMap<String, PathBuf> = HashMap::new();
    let mut game_by_name: HashMap<String, PathBuf> = HashMap::new();
    for entry in WalkDir::new(final_dir)
        .into_iter()
        .filter_map(std::result::Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !name.to_ascii_lowercase().ends_with(".wad.client") {
            continue;
        }
        if let Ok(rel) = path.strip_prefix(final_dir) {
            let rel_key = rel
                .to_string_lossy()
                .replace('\\', "/")
                .to_ascii_lowercase();
            game_by_rel.insert(rel_key, path.to_path_buf());
        }
        game_by_name.insert(name.to_ascii_lowercase(), path.to_path_buf());
    }

    let mut out = Vec::new();
    for entry in WalkDir::new(&overlay_final)
        .into_iter()
        .filter_map(std::result::Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let overlay_wad = entry.path();
        let name = overlay_wad
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if !name.to_ascii_lowercase().ends_with(".wad.client") {
            continue;
        }

        let rel_key = overlay_wad
            .strip_prefix(&overlay_final)
            .map(|r| r.to_string_lossy().replace('\\', "/").to_ascii_lowercase())
            .unwrap_or_default();

        let Some(game_wad) = game_by_rel
            .get(&rel_key)
            .or_else(|| game_by_name.get(&name.to_ascii_lowercase()))
        else {
            tracing::warn!(wad = %rel_key, "No matching game WAD for overlay archive; skipping");
            continue;
        };

        let (_, overlay_toc) = wad_toc_file(overlay_wad)?;
        let (_, game_toc) = wad_toc_file(game_wad)?;

        let mut diffs: Vec<TocEntry> = overlay_toc
            .values()
            .filter(|ent| match game_toc.get(&ent.path_hash) {
                None => true,
                Some(g) => ent.ck != g.ck || ent.usz != g.usz,
            })
            .copied()
            .collect();

        if diffs.is_empty() {
            continue;
        }

        diffs.sort_by_key(|e| e.off);
        let wad_name = game_wad
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(name)
            .to_string();

        let mut f = File::open(overlay_wad)?;
        for ent in diffs {
            match read_chunk_decompressed(f.file_mut(), &ent)? {
                Some(data) => out.push(ModFile {
                    wad_name: wad_name.clone(),
                    path_hash: ent.path_hash,
                    data,
                }),
                None => tracing::warn!(
                    wad = %wad_name,
                    hash = format!("{:016x}", ent.path_hash),
                    kind = ent.kind,
                    "Skipping unsupported WAD chunk compression type"
                ),
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_head_and_toc_rejects_count_beyond_file_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("truncated.wad.client");
        let mut header = [0; HEADER_SIZE];
        header[..2].copy_from_slice(b"RW");
        header[268..].copy_from_slice(&u32::MAX.to_le_bytes());
        fs_err::write(&path, header).unwrap();

        assert!(matches!(
            read_head_and_toc(&path),
            Err(Error::InvalidWad { .. })
        ));
    }

    #[test]
    fn align_zstd_chunk_round_trips_and_matches_checksum() {
        let original = vec![0xABu8; 4096];
        let orig_frame = make_frame(&original, 3).unwrap();
        let target_csz = (orig_frame.len() + 512).max(1024);
        let mut fake_orig = vec![0x55u8; target_csz];
        fake_orig[..orig_frame.len()].copy_from_slice(&orig_frame);
        let target_ck = xx3(&fake_orig);

        let slot = TocEntry {
            idx: 0,
            path_hash: path_hash("data/test.bin"),
            off: HEADER_SIZE as u32,
            csz: target_csz as u32,
            usz: 4096,
            ck: target_ck,
            kind: 3,
            dup: 0,
        };

        let replacement = vec![0xCDu8; 4096];
        let aligned = align_zstd_chunk(&replacement, &slot, "test_key", &[3, 9])
            .unwrap()
            .expect("chunk fits slot");

        assert_eq!(aligned.len(), target_csz);
        assert_eq!(xx3(&aligned), target_ck);
        assert!(holds_patch(&aligned));
        assert_eq!(decompress_zstd(&aligned).unwrap(), replacement);
    }
}
