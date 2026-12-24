//! Mod-file placement, donor-slot borrowing, BIN splitting and patch assembly.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use fs_err::File;
use serde::Deserialize;
use walkdir::WalkDir;

use crate::error::{Error, Result};
use crate::patch::{Patch, PatchSlot, PatchedWad};
use crate::propbin::{
    PropBin, pad_prop_exact, rewrite_paths_in_bin_with_hashes, split_prop,
};
use crate::textures::{bgra_tex_as_dxt5, smaller_textures, tex_as_dds, TEX_MAGIC};
use crate::wad::{
    align_zstd_chunk, content_digest, holds_patch, make_frame, path_hash, prefix_budget,
    read_chunk_decompressed, read_head_and_toc, toc_sha256, wad_toc_file, xx3, ModFile, Toc,
    TocEntry,
};
use crate::xxh3_align::{solve_xxh3_64_at_block, solve_xxh3_64_suffix};

const HOST_SLOTS_JSON: &str = include_str!("host_slots.json");

const GLOBAL_BORROW_SLOTS: &[&str] = &[
    "ASSETS/UX/TFT/Mograph/Playbooks/Champions/Legend_FullScreen_AurelionSol_2048.tex",
    "ASSETS/UX/TFT/Mograph/Playbooks/Champions/Legend_FullScreen_TwistedFate_2048.tex",
    "ASSETS/UX/TFT/Mograph/Playbooks/Champions/Legend_FullScreen_TahmKench_2048.tex",
    "ASSETS/UX/TFT/Mograph/Playbooks/Champions/Legend_FullScreen_LeeSin_2048.tex",
    "ASSETS/UX/TFT/Mograph/Playbooks/Champions/Legend_FullScreen_Caitlyn_2048.tex",
    "ASSETS/Maps/Particles/TFT/Booms/UnboundLeblanc_Coven/PetStyleTwoLeblanc_Coven_Boom_AlterEgo.skn",
    "ASSETS/Maps/Particles/TFT/Booms/Chibi_Leesin_DragonFist/PetChibiLeeSin_DragonFist_Boom_ANM2.skn",
    "ASSETS/Maps/Particles/TFT/Zooms/Portal2_Worlds2025/TFT_Portal2_Worlds2025_Yunara_Ani_ZoomArrive.skn",
    "ASSETS/Loot/Companions/Ghosty/Loot_Ghosty_Sentinel_Sentinel1_Tier1.tex",
    "ASSETS/Loot/Companions/Buglet/Loot_Buglet_Sentinel_Sentinel1_Tier1.tex",
    "ASSETS/Loot/Companions/Gargoyle/Loot_Gargoyle_Sentinel_Sentinel1_Tier1.tex",
    "ASSETS/Loot/Companions/SGPig/Loot_SGPig_Lovestruck_Tier3.tex",
    "ASSETS/Loot/Companions/SGPig/Loot_SGPig_Firecracker_Tier3.tex",
    "ASSETS/Loot/Companions/SGPig/Loot_SGPig_Fuwa_Tier3.tex",
];

const KNOWN_GAME_FONTS: &[&str] = &[
    "ASSETS/UX/Fonts/UttumDotum.ttf",
    "ASSETS/UX/Fonts/BeaufortforLOL-Bold.ttf",
    "ASSETS/UX/Fonts/BeaufortforLOL-Regular.ttf",
    "ASSETS/UX/Fonts/Spiegel_TT_Regular.ttf",
    "ASSETS/UX/Fonts/Spiegel_TT_Bold.ttf",
];

const FAST_LEVELS: &[i32] = &[3, 9];
const ALL_LEVELS: &[i32] = &[3, 9, 15, 19];
const FAST_ONLY_ABOVE: usize = 256 * 1024;
const RAW_ROOM: usize = 2048;

#[derive(Deserialize)]
struct HostSlotsFile {
    slots: Vec<String>,
}

/// Summary of a placement run.
#[derive(Debug, Default, Clone)]
pub struct PlacementReport {
    pub placed_own_slot: usize,
    pub placed_borrowed: usize,
    pub split_bins: usize,
    pub unplaced: Vec<String>,
}

#[derive(Debug, Clone)]
struct DonorSlot {
    path: String,
    path_hash: u64,
    entry: TocEntry,
}

/// Pads a Wwise `.bnk` to `target_size` by extending its `BKHD` header chunk with zero bytes.
pub fn pad_bnk_exact(raw_bnk: &[u8], target_size: usize) -> Result<Vec<u8>> {
    if raw_bnk.len() == target_size {
        return Ok(raw_bnk.to_vec());
    }
    if raw_bnk.len() > target_size {
        return Err(Error::Patch(format!(
            "BNK ({} B) exceeds target size ({target_size} B)",
            raw_bnk.len()
        )));
    }
    if raw_bnk.len() < 8 || &raw_bnk[..4] != b"BKHD" {
        return Err(Error::Patch("invalid Wwise .bnk header (expected BKHD)".to_string()));
    }

    let bkhd_size = u32::from_le_bytes(raw_bnk[4..8].try_into().unwrap()) as usize;
    let bkhd_end = 8 + bkhd_size;
    if bkhd_end > raw_bnk.len() {
        return Err(Error::Patch("truncated BKHD chunk".to_string()));
    }

    let need = target_size - raw_bnk.len();
    let mut out = Vec::with_capacity(target_size);
    out.extend_from_slice(b"BKHD");
    out.extend_from_slice(&((bkhd_size + need) as u32).to_le_bytes());
    out.extend_from_slice(&raw_bnk[8..bkhd_end]);
    out.resize(out.len() + need, 0);
    out.extend_from_slice(&raw_bnk[bkhd_end..]);
    Ok(out)
}

/// Pads `data` to `usz` bytes using a format-appropriate padding method.
pub fn pad_payload(data: &[u8], usz: usize, dummy_index: u32) -> Result<Vec<u8>> {
    if data.len() == usz {
        return Ok(data.to_vec());
    }
    if data.len() > usz {
        return Err(Error::Patch(format!(
            "payload ({} B) exceeds slot uncompressed size ({usz} B)",
            data.len()
        )));
    }
    if data.starts_with(b"PROP") {
        return pad_prop_exact(data, usz, dummy_index);
    }
    if data.starts_with(b"BKHD") {
        return pad_bnk_exact(data, usz);
    }
    let mut out = Vec::with_capacity(usz);
    out.extend_from_slice(data);
    out.resize(usz, 0);
    Ok(out)
}

fn is_raw_safe(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let magic = &data[..4];
    magic != b"PROP" && magic != b"PTCH" && magic != b"BKHD" && magic != TEX_MAGIC && magic != b"DDS "
}

/// Aligns `data` into an uncompressed (`kind == 0`) WAD slot.
fn align_raw_slot(data: &[u8], slot: &TocEntry) -> Result<Option<Vec<u8>>> {
    let usz = slot.usz as usize;
    let csz = slot.csz as usize;
    if usz != csz || csz <= 240 {
        return Ok(None);
    }

    if data.starts_with(b"BKHD") && data.len() >= 8 {
        let bkhd_size = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
        let bkhd_end = 8 + bkhd_size;
        if bkhd_end <= data.len() && data.len() < usz {
            let need = usz - data.len();
            // Find a full 1024-byte block inside the zero-padded BKHD region.
            let first_block = bkhd_end.div_ceil(1024);
            let pad_end = bkhd_end + need;
            if (first_block + 1) * 1024 <= pad_end {
                let padded = pad_bnk_exact(data, usz)?;
                let aligned = solve_xxh3_64_at_block(&padded, slot.ck, first_block)?;
                debug_assert_eq!(xx3(&aligned), slot.ck);
                return Ok(Some(aligned));
            }
        }
        return Ok(None);
    }

    if is_raw_safe(data) && data.len() + RAW_ROOM <= usz {
        if let Ok(aligned) = solve_xxh3_64_suffix(data, csz, slot.ck, None) {
            debug_assert_eq!(xx3(&aligned), slot.ck);
            return Ok(Some(aligned));
        }
    }

    Ok(None)
}

/// Aligns `data` into `slot` (compressed Zstd or uncompressed type 0).
fn try_align_slot(
    data: &[u8],
    slot: &TocEntry,
    filler_key: &str,
    dummy_index: u32,
) -> Result<Option<Vec<u8>>> {
    if slot.dup != 0 {
        return Ok(None);
    }
    if slot.kind == 0 {
        return align_raw_slot(data, slot);
    }
    if slot.kind != 3 {
        return Ok(None);
    }
    if data.len() > slot.usz as usize {
        return Ok(None);
    }

    let padded = match pad_payload(data, slot.usz as usize, dummy_index) {
        Ok(p) => p,
        Err(_) => return Ok(None),
    };
    let levels = if padded.len() > FAST_ONLY_ABOVE {
        FAST_LEVELS
    } else {
        ALL_LEVELS
    };
    align_zstd_chunk(&padded, slot, filler_key, levels)
}

fn is_ui_wad(wad_path: &Path) -> bool {
    wad_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.to_ascii_lowercase().starts_with("ui."))
}

fn wad_write_priority(wad_path: &Path) -> u8 {
    let name = wad_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name == "global.wad.client" {
        0
    } else if name.starts_with("map") || name == "common.wad.client" {
        1
    } else {
        2
    }
}

/// Builds an aligned [`Patch`] from a set of modified files against `final_dir` (`Game/DATA/FINAL`).
pub fn build_patch_from_files(
    final_dir: &Path,
    files: Vec<ModFile>,
    labels: Vec<String>,
) -> Result<(Patch, PlacementReport)> {
    let global_wad = final_dir.join("Global.wad.client");
    if !global_wad.is_file() {
        return Err(Error::Patch(format!(
            "Global.wad.client not found under {}",
            final_dir.display()
        )));
    }

    // Index game WADs by lowercased basename.
    let mut game_wads: HashMap<String, PathBuf> = HashMap::new();
    for entry in WalkDir::new(final_dir).into_iter().filter_map(std::result::Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if let Some(name) = p.file_name().and_then(|n| n.to_str())
            && name.to_ascii_lowercase().ends_with(".wad.client")
        {
            game_wads.insert(name.to_ascii_lowercase(), p.to_path_buf());
        }
    }

    let mut toc_cache: HashMap<PathBuf, Toc> = HashMap::new();
    let (_, global_toc) = wad_toc_file(&global_wad)?;
    let donors = load_global_donors(&global_toc);
    toc_cache.insert(global_wad.clone(), global_toc);

    let mut used_slots: HashSet<(PathBuf, u64)> = HashSet::new();
    let mut pending: HashMap<PathBuf, Vec<(TocEntry, Vec<u8>)>> = HashMap::new();
    let mut report = PlacementReport::default();

    // Split inputs into non-BIN assets first, then BINs (which may reference borrowed assets).
    let mut assets = Vec::new();
    let mut bins = Vec::new();
    for f in files {
        if f.data.starts_with(b"PROP") {
            bins.push(f);
        } else {
            assets.push(f);
        }
    }

    // Tracks assets relocated into Global donor slots (or pointed to existing game files):
    // orig_path_hash -> target_path_hash (for PROP type 18 file-hash fields)
    // orig_path_hash -> target_path_string (for PROP type 16 string fields)
    let mut file_redirects: HashMap<u64, u64> = HashMap::new();
    let mut string_hash_redirects: HashMap<u64, String> = HashMap::new();
    // Deduplicates borrowed/pointed payloads by content_digest -> (target_path, target_hash).
    let mut borrowed_by_digest: HashMap<String, (String, u64)> = HashMap::new();

    // Pass 1: place assets in own slot, falling back to existing game files or Global donor slots.
    for asset in assets {
        let Some(wad_path) = game_wads.get(&asset.wad_name.to_ascii_lowercase()).cloned() else {
            report.unplaced.push(format!("{}:{:016x} (WAD not found)", asset.wad_name, asset.path_hash));
            continue;
        };
        let toc = get_toc(&mut toc_cache, &wad_path)?;

        let mut placed = false;
        if let Some(&slot) = toc.get(&asset.path_hash)
            && !used_slots.contains(&(wad_path.clone(), slot.path_hash))
        {
            if let Some(aligned) = try_align_asset(&asset.data, &slot, &wad_path)? {
                used_slots.insert((wad_path.clone(), slot.path_hash));
                pending.entry(wad_path.clone()).or_default().push((slot, aligned));
                report.placed_own_slot += 1;
                placed = true;
            }
        }

        if placed {
            continue;
        }

        // Convert TEX to DDS before borrowing a donor slot (padded TEX is misread).
        let borrow_data = if asset.data.starts_with(TEX_MAGIC) {
            tex_as_dds(&asset.data).unwrap_or(asset.data)
        } else {
            asset.data
        };
        let digest = content_digest(&borrow_data);
        if let Some((donor_path, donor_hash)) = borrowed_by_digest.get(&digest) {
            file_redirects.insert(asset.path_hash, *donor_hash);
            string_hash_redirects.insert(asset.path_hash, donor_path.clone());
            report.placed_borrowed += 1;
            continue;
        }

        if let Some((game_path_str, game_hash)) =
            match_existing_game_font(&global_wad, &toc_cache[&global_wad], &borrow_data, &digest)?
        {
            borrowed_by_digest.insert(digest, (game_path_str.clone(), game_hash));
            file_redirects.insert(asset.path_hash, game_hash);
            string_hash_redirects.insert(asset.path_hash, game_path_str);
            report.placed_borrowed += 1;
            continue;
        }

        if let Some((donor, aligned)) =
            allocate_donor(&donors, &global_wad, &used_slots, &borrow_data, 100)?
        {
            used_slots.insert((global_wad.clone(), donor.path_hash));
            pending
                .entry(global_wad.clone())
                .or_default()
                .push((donor.entry, aligned));
            borrowed_by_digest.insert(digest, (donor.path.clone(), donor.path_hash));
            file_redirects.insert(asset.path_hash, donor.path_hash);
            string_hash_redirects.insert(asset.path_hash, donor.path);
            report.placed_borrowed += 1;
        } else {
            report.unplaced.push(format!(
                "{}:{:016x} ({} B, no fitting slot)",
                asset.wad_name,
                asset.path_hash,
                borrow_data.len()
            ));
        }
    }

    // Pass 2: repoint and place BINs (in own slot, or split across Global donor slots).
    let empty_strings: HashMap<String, String> = HashMap::new();
    let mut dummy_cursor = 100u32;

    for mut bin_file in bins {
        let Some(wad_path) = game_wads.get(&bin_file.wad_name.to_ascii_lowercase()).cloned() else {
            report.unplaced.push(format!("{}:{:016x} (WAD not found)", bin_file.wad_name, bin_file.path_hash));
            continue;
        };

        if (!file_redirects.is_empty() || !string_hash_redirects.is_empty())
            && let Ok(Some(repointed)) = rewrite_paths_in_bin_with_hashes(
                &bin_file.data,
                &empty_strings,
                &string_hash_redirects,
                &file_redirects,
            )
        {
            bin_file.data = repointed;
        }

        let toc = get_toc(&mut toc_cache, &wad_path)?;
        let Some(&slot) = toc.get(&bin_file.path_hash) else {
            report.unplaced.push(format!("{}:{:016x} (BIN slot not in WAD)", bin_file.wad_name, bin_file.path_hash));
            continue;
        };

        if !used_slots.contains(&(wad_path.clone(), slot.path_hash))
            && let Some(aligned) = try_align_slot(
                &bin_file.data,
                &slot,
                &format!("{:016x}", slot.path_hash),
                dummy_cursor,
            )?
        {
            dummy_cursor += 32;
            used_slots.insert((wad_path.clone(), slot.path_hash));
            pending.entry(wad_path.clone()).or_default().push((slot, aligned));
            report.placed_own_slot += 1;
            continue;
        }

        // UI BINs cannot be split into borrowed slots (the client crashes on load).
        if is_ui_wad(&wad_path) {
            report.unplaced.push(format!("{}:{:016x} (UI BIN exceeds own slot)", bin_file.wad_name, bin_file.path_hash));
            continue;
        }

        if let Some((stub_aligned, donor_writes)) = try_split_bin(
            &bin_file.data,
            &slot,
            &donors,
            &global_wad,
            &mut used_slots,
            &mut dummy_cursor,
        )? {
            used_slots.insert((wad_path.clone(), slot.path_hash));
            pending.entry(wad_path.clone()).or_default().push((slot, stub_aligned));
            let global_list = pending.entry(global_wad.clone()).or_default();
            global_list.extend(donor_writes);
            report.split_bins += 1;
        } else {
            report.unplaced.push(format!("{}:{:016x} (BIN could not be split into donors)", bin_file.wad_name, bin_file.path_hash));
        }
    }

    // Assemble PatchedWad records, verifying no target slot already holds an untracked patch.
    let mut wad_paths: Vec<PathBuf> = pending.keys().cloned().collect();
    wad_paths.sort_by(|a, b| wad_write_priority(a).cmp(&wad_write_priority(b)).then_with(|| a.cmp(b)));

    let mut patched_wads = Vec::with_capacity(wad_paths.len());
    for wad_path in wad_paths {
        let mut slot_pairs = pending.remove(&wad_path).unwrap();
        slot_pairs.sort_by_key(|(s, _)| s.off);

        let (head, raw_toc) = read_head_and_toc(&wad_path)?;
        let size = std::fs::metadata(&wad_path)?.len();
        let toc_hash = toc_sha256(&head, &raw_toc);

        let mut f = File::open(&wad_path)?;
        let mut patch_slots = Vec::with_capacity(slot_pairs.len());
        for (slot, new_bytes) in slot_pairs {
            f.seek(SeekFrom::Start(u64::from(slot.off)))?;
            let mut orig = vec![0u8; slot.csz as usize];
            f.read_exact(&mut orig)?;
            if slot.kind == 3 && holds_patch(&orig) {
                return Err(Error::GameFilesPatched(wad_path));
            }
            let orig_digest = content_digest(&orig);
            let new_digest = content_digest(&new_bytes);
            patch_slots.push(PatchSlot {
                off: slot.off,
                csz: slot.csz,
                data: new_bytes,
                orig: Some(orig),
                orig_digest,
                new_digest,
            });
        }

        patched_wads.push(PatchedWad {
            game_path: wad_path,
            size,
            toc_sha256: toc_hash,
            slots: patch_slots,
        });
    }

    let patch = Patch {
        final_dir: final_dir.to_path_buf(),
        labels,
        wads: patched_wads,
    };
    Ok((patch, report))
}

fn try_align_asset(data: &[u8], slot: &TocEntry, wad_path: &Path) -> Result<Option<Vec<u8>>> {
    let key = format!("{}:{:016x}", wad_path.display(), slot.path_hash);

    if data.starts_with(TEX_MAGIC) {
        if data.len() == slot.usz as usize
            && let Some(aligned) = try_align_slot(data, slot, &key, 100)?
        {
            return Ok(Some(aligned));
        }
        if let Some(dxt5) = bgra_tex_as_dxt5(data, None)
            && dxt5.len() == slot.usz as usize
            && let Some(aligned) = try_align_slot(&dxt5, slot, &key, 100)?
        {
            return Ok(Some(aligned));
        }
        if let Some(dds) = tex_as_dds(data)
            && let Some(aligned) = try_align_slot(&dds, slot, &key, 100)?
        {
            return Ok(Some(aligned));
        }
        for (smaller, _, _) in smaller_textures(data) {
            if let Some(aligned) = try_align_slot(&smaller, slot, &key, 100)? {
                return Ok(Some(aligned));
            }
        }
        return Ok(None);
    }

    if let Some(aligned) = try_align_slot(data, slot, &key, 100)? {
        return Ok(Some(aligned));
    }

    if data.starts_with(b"DDS ") {
        for (smaller, _, _) in smaller_textures(data) {
            if let Some(aligned) = try_align_slot(&smaller, slot, &key, 100)? {
                return Ok(Some(aligned));
            }
        }
    }

    Ok(None)
}

fn try_split_bin(
    raw_bin: &[u8],
    own_slot: &TocEntry,
    donors: &[DonorSlot],
    global_wad: &Path,
    used_slots: &mut HashSet<(PathBuf, u64)>,
    dummy_cursor: &mut u32,
) -> Result<Option<(Vec<u8>, Vec<(TocEntry, Vec<u8>)>)>> {
    let pb = match PropBin::parse(raw_bin) {
        Ok(p) => p,
        Err(_) => return Ok(None),
    };
    let max_parts = pb.objects.len().min(8);

    for parts_count in 1..=max_parts {
        let parts = match split_prop(raw_bin, parts_count) {
            Ok(p) => p,
            Err(_) => continue,
        };

        let mut tentative_used = used_slots.clone();
        let mut donor_paths = Vec::with_capacity(parts_count);
        let mut donor_writes = Vec::with_capacity(parts_count);
        let mut all_fit = true;

        for (idx, part_bytes) in parts.iter().enumerate() {
            let dummy_start = *dummy_cursor + (idx as u32 + 1) * 32;
            match allocate_donor(donors, global_wad, &tentative_used, part_bytes, dummy_start)? {
                Some((donor, aligned)) => {
                    tentative_used.insert((global_wad.to_path_buf(), donor.path_hash));
                    donor_paths.push(donor.path);
                    donor_writes.push((donor.entry, aligned));
                }
                None => {
                    all_fit = false;
                    break;
                }
            }
        }

        if !all_fit {
            continue;
        }

        let mut stub = PropBin {
            version: pb.version,
            dependencies: Vec::with_capacity(donor_paths.len()),
            classes: Vec::new(),
            objects: Vec::new(),
        };
        for p in &donor_paths {
            stub.add_dependency(p)?;
        }
        let stub_bytes = stub.to_bytes()?;
        let key = format!("stub:{:016x}", own_slot.path_hash);

        if let Some(stub_aligned) = try_align_slot(&stub_bytes, own_slot, &key, *dummy_cursor)? {
            *used_slots = tentative_used;
            *dummy_cursor += (parts_count as u32 + 2) * 32;
            return Ok(Some((stub_aligned, donor_writes)));
        }
    }

    Ok(None)
}

fn allocate_donor(
    donors: &[DonorSlot],
    global_wad: &Path,
    used_slots: &HashSet<(PathBuf, u64)>,
    payload: &[u8],
    dummy_index: u32,
) -> Result<Option<(DonorSlot, Vec<u8>)>> {
    let probe_frame_len = make_frame(payload, 3)?.len();
    for donor in donors {
        if (donor.entry.usz as usize) < payload.len() {
            continue;
        }
        if prefix_budget(donor.entry.csz as usize) < probe_frame_len + 8 {
            continue;
        }
        if used_slots.contains(&(global_wad.to_path_buf(), donor.path_hash)) {
            continue;
        }
        let key = format!("donor:{}", donor.path);
        if let Some(aligned) = try_align_slot(payload, &donor.entry, &key, dummy_index)? {
            return Ok(Some((donor.clone(), aligned)));
        }
    }
    Ok(None)
}

fn load_global_donors(global_toc: &Toc) -> Vec<DonorSlot> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    let mut push_path = |p: &str| {
        let ph = path_hash(p);
        if !seen.insert(ph) {
            return;
        }
        if let Some(&entry) = global_toc.get(&ph)
            && entry.kind == 3
            && entry.dup == 0
            && entry.csz > 240
        {
            out.push(DonorSlot {
                path: p.to_string(),
                path_hash: ph,
                entry,
            });
        }
    };

    for &p in GLOBAL_BORROW_SLOTS {
        push_path(p);
    }
    if let Ok(parsed) = serde_json::from_str::<HostSlotsFile>(HOST_SLOTS_JSON) {
        for p in parsed.slots {
            push_path(&p);
        }
    }

    out.sort_by_key(|d| (d.entry.usz, d.entry.csz));
    out
}

fn match_existing_game_font(
    global_wad: &Path,
    global_toc: &Toc,
    data: &[u8],
    digest: &str,
) -> Result<Option<(String, u64)>> {
    let target_len = u32::try_from(data.len()).ok();
    let Some(target_len) = target_len else {
        return Ok(None);
    };
    for &font_path in KNOWN_GAME_FONTS {
        let ph = path_hash(font_path);
        let Some(&entry) = global_toc.get(&ph) else {
            continue;
        };
        if entry.usz != target_len {
            continue;
        }
        let mut f = File::open(global_wad)?;
        if let Some(existing) = read_chunk_decompressed(f.file_mut(), &entry)?
            && content_digest(&existing) == digest
        {
            tracing::info!(
                font = font_path,
                bytes = data.len(),
                "Matched overlay asset to existing game font; pointing there"
            );
            return Ok(Some((font_path.to_string(), ph)));
        }
    }
    Ok(None)
}

fn get_toc<'a>(cache: &'a mut HashMap<PathBuf, Toc>, wad_path: &Path) -> Result<&'a Toc> {
    if !cache.contains_key(wad_path) {
        let (_, toc) = wad_toc_file(wad_path)?;
        cache.insert(wad_path.to_path_buf(), toc);
    }
    Ok(cache.get(wad_path).unwrap())
}
