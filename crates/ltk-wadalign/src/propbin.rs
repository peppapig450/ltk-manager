//! PROP v3 property-bin reader, writer, exact-size padder, splitter and path rewriter.

use std::collections::HashMap;

use crate::error::{Error, Result};
use crate::wad::path_hash;

const PROP_MAGIC: &[u8; 4] = b"PROP";
const PROP_VERSION: u32 = 3;

const STRING_TYPE: u8 = 16;
const FILE_HASH_TYPE: u8 = 18;
const DUMMY_CLASS_HASH: u32 = 0x45CD_899F;
const DUMMY_FIELD_HASH: u32 = 0xECF1_C6BC;
const DUMMY_PATH_BASE: u32 = 0x7F9A_0001;
const DUMMY_BYTE: u8 = b'a';
const DUMMY_STRING_MAX: usize = 65_500;
const STRING_MAX: usize = 65_535;

/// Parsed PROP v3 binary keeping raw object blobs intact.
#[derive(Debug, Clone)]
pub struct PropBin {
    pub version: u32,
    pub dependencies: Vec<Vec<u8>>,
    pub classes: Vec<u32>,
    /// Each entry is `path_hash (u32) + prop_count (u16) + raw property bytes`.
    pub objects: Vec<Vec<u8>>,
}

impl PropBin {
    /// Parses a PROP v3 binary buffer.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 12 || &data[..4] != PROP_MAGIC {
            return Err(Error::InvalidProp("not a PROP file".to_string()));
        }

        let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
        let dep_count = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
        if version != PROP_VERSION {
            return Err(Error::InvalidProp(format!(
                "unsupported PROP version {version}"
            )));
        }

        let mut pos = 12usize;
        let mut dependencies = Vec::new();
        for _ in 0..dep_count {
            if pos + 2 > data.len() {
                return Err(Error::InvalidProp(
                    "truncated dependency length".to_string(),
                ));
            }
            let n = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;
            if pos + n > data.len() {
                return Err(Error::InvalidProp(
                    "truncated dependency string".to_string(),
                ));
            }
            dependencies.push(data[pos..pos + n].to_vec());
            pos += n;
        }

        if pos + 4 > data.len() {
            return Err(Error::InvalidProp("truncated object count".to_string()));
        }
        let object_count = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if object_count > 100_000 {
            return Err(Error::InvalidProp(format!(
                "implausible object count {object_count}"
            )));
        }

        if pos + 4 * object_count > data.len() {
            return Err(Error::InvalidProp("truncated class hash table".to_string()));
        }
        let mut classes = Vec::with_capacity(object_count);
        for _ in 0..object_count {
            classes.push(u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()));
            pos += 4;
        }

        let mut objects = Vec::with_capacity(object_count);
        for index in 0..object_count {
            if pos + 4 > data.len() {
                return Err(Error::InvalidProp(format!("truncated object {index} size")));
            }
            let size = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if size < 6 || pos + size > data.len() {
                return Err(Error::InvalidProp(format!(
                    "object {index} size {size} out of bounds"
                )));
            }
            let blob = &data[pos..pos + size];
            let prop_count = u16::from_le_bytes(blob[4..6].try_into().unwrap());
            if prop_count > 10_000 {
                return Err(Error::InvalidProp(format!(
                    "object {index} has implausible prop count"
                )));
            }
            objects.push(blob.to_vec());
            pos += size;
        }

        if pos != data.len() {
            return Err(Error::InvalidProp(format!(
                "{} trailing bytes after last object",
                data.len() - pos
            )));
        }

        Ok(Self {
            version,
            dependencies,
            classes,
            objects,
        })
    }

    /// Serializes this PROP binary back to bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.classes.len() != self.objects.len() {
            return Err(Error::InvalidProp(
                "class/object count mismatch".to_string(),
            ));
        }

        let mut out = Vec::new();
        out.extend_from_slice(PROP_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&(self.dependencies.len() as u32).to_le_bytes());
        for dep in &self.dependencies {
            out.extend_from_slice(&(dep.len() as u16).to_le_bytes());
            out.extend_from_slice(dep);
        }
        out.extend_from_slice(&(self.classes.len() as u32).to_le_bytes());
        for &cls in &self.classes {
            out.extend_from_slice(&cls.to_le_bytes());
        }
        for blob in &self.objects {
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            out.extend_from_slice(blob);
        }
        Ok(out)
    }

    /// Returns the 32-bit FNV-1a path hash of the object at `index`.
    pub fn object_path(&self, index: usize) -> u32 {
        u32::from_le_bytes(self.objects[index][0..4].try_into().unwrap())
    }

    /// Appends a linked dependency path if it is not already present.
    pub fn add_dependency(&mut self, path: &str) -> Result<bool> {
        let dep = path.as_bytes();
        if dep.len() > STRING_MAX {
            return Err(Error::InvalidProp(
                "dependency path exceeds u16 limit".to_string(),
            ));
        }
        if self.dependencies.iter().any(|d| d.as_slice() == dep) {
            return Ok(false);
        }
        self.dependencies.push(dep.to_vec());
        Ok(true)
    }

    /// Appends one synthetic dummy object carrying a `string_len`-byte ASCII string.
    pub fn append_dummy(&mut self, string_len: usize, path_index: u32) -> Result<()> {
        if string_len > DUMMY_STRING_MAX {
            return Err(Error::InvalidProp(format!(
                "dummy string length {string_len} exceeds {DUMMY_STRING_MAX}"
            )));
        }
        let path_hash = DUMMY_PATH_BASE.wrapping_add(path_index);
        if (0..self.objects.len()).any(|i| self.object_path(i) == path_hash) {
            return Err(Error::InvalidProp(format!(
                "dummy path hash {path_hash:#010x} already exists"
            )));
        }

        let mut blob = Vec::with_capacity(6 + 7 + string_len);
        blob.extend_from_slice(&path_hash.to_le_bytes());
        blob.extend_from_slice(&1u16.to_le_bytes());
        blob.extend_from_slice(&DUMMY_FIELD_HASH.to_le_bytes());
        blob.push(STRING_TYPE);
        blob.extend_from_slice(&(string_len as u16).to_le_bytes());
        blob.resize(blob.len() + string_len, DUMMY_BYTE);

        self.objects.push(blob);
        self.classes.push(DUMMY_CLASS_HASH);
        Ok(())
    }
}

/// Computes Riot's lowercased 32-bit FNV-1a hash.
pub fn fnv1a_32(text: &str) -> u32 {
    let mut h = 0x811C_9DC5u32;
    for &b in text.to_ascii_lowercase().as_bytes() {
        h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    h
}

/// Returns the total serialized byte overhead added by one dummy object with `string_len` bytes.
pub const fn dummy_entry_cost(string_len: usize) -> usize {
    4 + 4 + 4 + 2 + 5 + 2 + string_len
}

/// Pads a PROP v3 binary to `target_size` bytes using valid dummy PROP objects.
///
/// Dummy path hashes start at `DUMMY_PATH_BASE + dummy_index` so linked BINs loaded together
/// do not collide on object path hashes.
pub fn pad_prop_exact(raw_bin: &[u8], target_size: usize, dummy_index: u32) -> Result<Vec<u8>> {
    if raw_bin.len() == target_size {
        return Ok(raw_bin.to_vec());
    }
    if raw_bin.len() > target_size {
        return Err(Error::InvalidProp(format!(
            "PROP bin ({} B) exceeds target size ({target_size} B)",
            raw_bin.len()
        )));
    }

    let mut pb = PropBin::parse(raw_bin)?;
    let base_len = pb.to_bytes()?.len();
    let need = target_size.saturating_sub(base_len);
    let overhead = dummy_entry_cost(0);
    if need < overhead {
        return Err(Error::InvalidProp(format!(
            "PROP bin needs {need} B pad (minimum dummy object is {overhead} B)"
        )));
    }

    let max_per = overhead + DUMMY_STRING_MAX;
    let k = need.div_ceil(max_per);
    let mut rem = need - overhead * k;
    for i in 0..k {
        let slen = DUMMY_STRING_MAX.min(rem);
        rem -= slen;
        pb.append_dummy(slen, dummy_index + i as u32)?;
    }

    let out = pb.to_bytes()?;
    if out.len() != target_size {
        return Err(Error::InvalidProp(format!(
            "padded PROP is {} B, expected {target_size} B",
            out.len()
        )));
    }
    Ok(out)
}

/// Splits a PROP v3 binary into `parts` size-balanced PROP binaries keeping object order.
///
/// The first part retains `dependencies`.
pub fn split_prop(raw_bin: &[u8], parts: usize) -> Result<Vec<Vec<u8>>> {
    if parts <= 1 {
        return Ok(vec![raw_bin.to_vec()]);
    }
    let pb = PropBin::parse(raw_bin)?;
    if pb.objects.len() < parts {
        return Err(Error::InvalidProp(format!(
            "{} objects cannot be split into {parts} parts",
            pb.objects.len()
        )));
    }

    let sizes: Vec<usize> = pb.objects.iter().map(|o| o.len() + 8).collect();
    let total: usize = sizes.iter().sum();

    let mut cuts = vec![0usize];
    let mut run = 0usize;
    for (i, &s) in sizes.iter().enumerate() {
        let remaining = parts - cuts.len();
        if remaining > 0 && (run * parts >= total * cuts.len() || sizes.len() - i == remaining) {
            cuts.push(i);
        }

        run += s;
    }

    cuts.push(pb.objects.len());

    let mut out = Vec::with_capacity(parts);
    for (idx, win) in cuts.windows(2).enumerate() {
        let (a, b) = (win[0], win[1]);
        let part = PropBin {
            version: pb.version,
            dependencies: if idx == 0 {
                pb.dependencies.clone()
            } else {
                Vec::new()
            },
            classes: pb.classes[a..b].to_vec(),
            objects: pb.objects[a..b].to_vec(),
        };
        out.push(part.to_bytes()?);
    }
    Ok(out)
}

fn simple_type_size(kind: u8) -> Option<usize> {
    match kind {
        0 => Some(0),
        1 | 2 | 3 => Some(1),
        4 | 5 => Some(2),
        6 | 7 | 10 | 15 | 17 | 132 => Some(4),
        8 | 9 | 11 | 18 => Some(8),
        12 => Some(12),
        13 => Some(16),
        14 => Some(64),
        135 => Some(1),
        _ => None,
    }
}

/// Rewrites string paths (type 16) and `XXH64` file hashes (type 18) inside a PROP v3 binary.
///
/// `strings` maps lowercased original paths to replacement paths. `files` maps original 64-bit
/// path hashes to replacement path hashes. Returns `Ok(None)` if no value matched.
pub fn rewrite_paths_in_bin(
    raw_bin: &[u8],
    strings: &HashMap<String, String>,
    files: &HashMap<u64, u64>,
) -> Result<Option<Vec<u8>>> {
    let empty_hash_strings = HashMap::new();
    rewrite_paths_in_bin_with_hashes(raw_bin, strings, &empty_hash_strings, files)
}

/// Rewrites string paths (type 16) and `XXH64` file hashes (type 18) inside a PROP v3 binary,
/// also matching string paths by their `XXH64` path hash via `hash_strings`.
///
/// `hash_strings` maps original 64-bit path hashes to replacement path strings (checking both
/// the exact lowercased string hash and `.dds` / `.tex` extension equivalents).
pub fn rewrite_paths_in_bin_with_hashes(
    raw_bin: &[u8],
    strings: &HashMap<String, String>,
    hash_strings: &HashMap<u64, String>,
    files: &HashMap<u64, u64>,
) -> Result<Option<Vec<u8>>> {
    if strings.is_empty() && hash_strings.is_empty() && files.is_empty() {
        return Ok(None);
    }

    let mut pb = PropBin::parse(raw_bin)?;
    let mut changed = false;

    for blob in &mut pb.objects {
        if let Some(new_blob) = rewrite_object_blob(blob, strings, hash_strings, files)? {
            *blob = new_blob;
            changed = true;
        }
    }

    if !changed {
        return Ok(None);
    }
    Ok(Some(pb.to_bytes()?))
}

fn lookup_string_replacement<'a>(
    s: &str,
    strings: &'a HashMap<String, String>,
    hash_strings: &'a HashMap<u64, String>,
) -> Option<&'a str> {
    let lower = s.to_ascii_lowercase();
    if let Some(repl) = strings.get(&lower) {
        return Some(repl.as_str());
    }
    if hash_strings.is_empty() {
        return None;
    }
    if let Some(repl) = hash_strings.get(&path_hash(&lower)) {
        return Some(repl.as_str());
    }
    if let Some(stem) = lower.strip_suffix(".dds") {
        let tex = format!("{stem}.tex");
        if let Some(repl) = hash_strings.get(&path_hash(&tex)) {
            return Some(repl.as_str());
        }
    } else if let Some(stem) = lower.strip_suffix(".tex") {
        let dds = format!("{stem}.dds");
        if let Some(repl) = hash_strings.get(&path_hash(&dds)) {
            return Some(repl.as_str());
        }
    }
    None
}

fn rewrite_object_blob(
    blob: &[u8],
    strings: &HashMap<String, String>,
    hash_strings: &HashMap<u64, String>,
    files: &HashMap<u64, u64>,
) -> Result<Option<Vec<u8>>> {
    if blob.len() < 6 {
        return Err(Error::InvalidProp("truncated object blob".to_string()));
    }
    let prop_count = u16::from_le_bytes(blob[4..6].try_into().unwrap()) as usize;
    let mut out = Vec::with_capacity(blob.len());
    out.extend_from_slice(&blob[..6]);

    let mut pos = 6usize;
    let mut changed = false;
    for _ in 0..prop_count {
        if pos + 5 > blob.len() {
            return Err(Error::InvalidProp("truncated property header".to_string()));
        }
        out.extend_from_slice(&blob[pos..pos + 5]);
        let kind = blob[pos + 4];
        pos += 5;
        let (next, hit) = rewrite_value(blob, pos, kind, &mut out, strings, hash_strings, files)?;
        pos = next;
        changed |= hit;
    }

    if pos != blob.len() {
        return Err(Error::InvalidProp(
            "object blob length mismatch".to_string(),
        ));
    }
    Ok(changed.then_some(out))
}

fn rewrite_value(
    buf: &[u8],
    off: usize,
    kind: u8,
    out: &mut Vec<u8>,
    strings: &HashMap<String, String>,
    hash_strings: &HashMap<u64, String>,
    files: &HashMap<u64, u64>,
) -> Result<(usize, bool)> {
    if kind == STRING_TYPE {
        if off + 2 > buf.len() {
            return Err(Error::InvalidProp("truncated string length".to_string()));
        }
        let len = u16::from_le_bytes(buf[off..off + 2].try_into().unwrap()) as usize;
        let end = off + 2 + len;
        if end > buf.len() {
            return Err(Error::InvalidProp("truncated string body".to_string()));
        }
        let raw_str = &buf[off + 2..end];
        if let Ok(s) = std::str::from_utf8(raw_str)
            && let Some(repl) = lookup_string_replacement(s, strings, hash_strings)
        {
            out.extend_from_slice(&(repl.len() as u16).to_le_bytes());
            out.extend_from_slice(repl.as_bytes());
            return Ok((end, true));
        }
        out.extend_from_slice(&buf[off..end]);
        return Ok((end, false));
    }

    if kind == FILE_HASH_TYPE {
        if off + 8 > buf.len() {
            return Err(Error::InvalidProp("truncated file hash".to_string()));
        }
        let h = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        if let Some(&repl) = files.get(&h) {
            out.extend_from_slice(&repl.to_le_bytes());
            return Ok((off + 8, true));
        }
        out.extend_from_slice(&buf[off..off + 8]);
        return Ok((off + 8, false));
    }

    if let Some(sz) = simple_type_size(kind) {
        if off + sz > buf.len() {
            return Err(Error::InvalidProp("truncated scalar value".to_string()));
        }
        out.extend_from_slice(&buf[off..off + sz]);
        return Ok((off + sz, false));
    }

    match kind {
        // Container (128) and UnorderedContainer (129)
        128 | 129 => {
            if off + 9 > buf.len() {
                return Err(Error::InvalidProp("truncated container header".to_string()));
            }
            let elem_kind = buf[off];
            let declared_size =
                u32::from_le_bytes(buf[off + 1..off + 5].try_into().unwrap()) as usize;
            let count = u32::from_le_bytes(buf[off + 5..off + 9].try_into().unwrap()) as usize;
            let body_end = off + 5 + declared_size;
            if body_end > buf.len() {
                return Err(Error::InvalidProp("container overruns buffer".to_string()));
            }

            let size_pos = out.len() + 1;
            out.push(elem_kind);
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(count as u32).to_le_bytes());

            let mut pos = off + 9;
            let mut changed = false;
            for _ in 0..count {
                let (next, hit) =
                    rewrite_value(buf, pos, elem_kind, out, strings, hash_strings, files)?;
                pos = next;
                changed |= hit;
            }
            let new_size = (out.len() - (size_pos + 4)) as u32;
            out[size_pos..size_pos + 4].copy_from_slice(&new_size.to_le_bytes());
            Ok((pos.max(body_end), changed))
        }
        // Struct (130) and Embedded (131)
        130 | 131 => {
            if off + 4 > buf.len() {
                return Err(Error::InvalidProp(
                    "truncated struct class hash".to_string(),
                ));
            }
            let class_hash = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            out.extend_from_slice(&class_hash.to_le_bytes());
            if class_hash == 0 {
                return Ok((off + 4, false));
            }
            if off + 10 > buf.len() {
                return Err(Error::InvalidProp("truncated struct header".to_string()));
            }
            let declared_size =
                u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap()) as usize;
            let field_count =
                u16::from_le_bytes(buf[off + 8..off + 10].try_into().unwrap()) as usize;
            let body_end = off + 8 + declared_size;
            if body_end > buf.len() {
                return Err(Error::InvalidProp("struct overruns buffer".to_string()));
            }

            let size_pos = out.len();
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(field_count as u16).to_le_bytes());

            let mut pos = off + 10;
            let mut changed = false;
            for _ in 0..field_count {
                if pos + 5 > buf.len() {
                    return Err(Error::InvalidProp("truncated struct field".to_string()));
                }
                out.extend_from_slice(&buf[pos..pos + 5]);
                let fkind = buf[pos + 4];
                pos += 5;
                let (next, hit) =
                    rewrite_value(buf, pos, fkind, out, strings, hash_strings, files)?;
                pos = next;
                changed |= hit;
            }
            let new_size = (out.len() - (size_pos + 4)) as u32;
            out[size_pos..size_pos + 4].copy_from_slice(&new_size.to_le_bytes());
            Ok((pos.max(body_end), changed))
        }
        // Option (133)
        133 => {
            if off + 2 > buf.len() {
                return Err(Error::InvalidProp("truncated option header".to_string()));
            }
            let elem_kind = buf[off];
            let present = buf[off + 1];
            out.push(elem_kind);
            out.push(present);
            if present == 0 {
                return Ok((off + 2, false));
            }
            rewrite_value(buf, off + 2, elem_kind, out, strings, hash_strings, files)
        }
        // Map (134)
        134 => {
            if off + 10 > buf.len() {
                return Err(Error::InvalidProp("truncated map header".to_string()));
            }
            let key_kind = buf[off];
            let val_kind = buf[off + 1];
            let declared_size =
                u32::from_le_bytes(buf[off + 2..off + 6].try_into().unwrap()) as usize;
            let count = u32::from_le_bytes(buf[off + 6..off + 10].try_into().unwrap()) as usize;
            let body_end = off + 6 + declared_size;
            if body_end > buf.len() {
                return Err(Error::InvalidProp("map overruns buffer".to_string()));
            }

            let size_pos = out.len() + 2;
            out.push(key_kind);
            out.push(val_kind);
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(count as u32).to_le_bytes());

            let mut pos = off + 10;
            let mut changed = false;
            for _ in 0..count {
                let (next_k, hit_k) =
                    rewrite_value(buf, pos, key_kind, out, strings, hash_strings, files)?;
                let (next_v, hit_v) =
                    rewrite_value(buf, next_k, val_kind, out, strings, hash_strings, files)?;
                pos = next_v;
                changed |= hit_k | hit_v;
            }
            let new_size = (out.len() - (size_pos + 4)) as u32;
            out[size_pos..size_pos + 4].copy_from_slice(&new_size.to_le_bytes());
            Ok((pos.max(body_end), changed))
        }
        _ => Err(Error::InvalidProp(format!(
            "unsupported PROP value kind {kind}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_prop_bin() -> Vec<u8> {
        let mut pb = PropBin {
            version: 3,
            dependencies: vec![b"DATA/Base.bin".to_vec()],
            classes: Vec::new(),
            objects: Vec::new(),
        };
        pb.append_dummy(16, 0).unwrap();
        pb.to_bytes().unwrap()
    }

    #[test]
    fn pad_prop_exact_reaches_target_size_and_stays_parseable() {
        let raw = sample_prop_bin();
        let target = raw.len() + 200;
        let padded = pad_prop_exact(&raw, target, 100).unwrap();
        assert_eq!(padded.len(), target);
        let parsed = PropBin::parse(&padded).unwrap();
        assert_eq!(parsed.objects.len(), 2);
    }

    #[test]
    fn split_prop_keeps_each_part_nonempty_if_object_sizes_vary() {
        let mut pb = PropBin::parse(&sample_prop_bin()).unwrap();
        pb.append_dummy(16, 1).unwrap();
        pb.append_dummy(512, 2).unwrap();
        pb.append_dummy(16, 3).unwrap();

        let parts = split_prop(&pb.to_bytes().unwrap(), 4).unwrap();
        for part in parts {
            assert_eq!(PropBin::parse(&part).unwrap().objects.len(), 1);
        }
    }

    #[test]
    fn split_prop_preserves_all_objects_and_dependencies() {
        let mut pb = PropBin {
            version: 3,
            dependencies: vec![b"DATA/Dep.bin".to_vec()],
            classes: Vec::new(),
            objects: Vec::new(),
        };
        for i in 0..4 {
            pb.append_dummy(20, i).unwrap();
        }
        let raw = pb.to_bytes().unwrap();
        let parts = split_prop(&raw, 2).unwrap();
        assert_eq!(parts.len(), 2);
        let p0 = PropBin::parse(&parts[0]).unwrap();
        let p1 = PropBin::parse(&parts[1]).unwrap();
        assert_eq!(p0.dependencies.len(), 1);
        assert!(p1.dependencies.is_empty());
        assert_eq!(p0.objects.len() + p1.objects.len(), 4);
    }

    #[test]
    fn rewrite_paths_in_bin_with_hashes_rewrites_strings_and_dds_tex_equivalents() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&0x1234_5678u32.to_le_bytes());
        blob.extend_from_slice(&1u16.to_le_bytes());
        blob.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        blob.push(STRING_TYPE);
        let orig = "ASSETS/Custom/Skin_TX_CM.dds";
        blob.extend_from_slice(&(orig.len() as u16).to_le_bytes());
        blob.extend_from_slice(orig.as_bytes());

        let pb = PropBin {
            version: 3,
            dependencies: Vec::new(),
            classes: vec![0x1111_2222],
            objects: vec![blob],
        };
        let raw = pb.to_bytes().unwrap();

        let donor = "ASSETS/UX/TFT/Donor.tex";
        let mut hash_strings = HashMap::new();
        hash_strings.insert(path_hash("ASSETS/Custom/Skin_TX_CM.tex"), donor.to_string());

        let rewritten = rewrite_paths_in_bin_with_hashes(
            &raw,
            &HashMap::new(),
            &hash_strings,
            &HashMap::new(),
        )
        .unwrap()
        .expect("should rewrite .dds string via .tex path hash");

        let parsed = PropBin::parse(&rewritten).unwrap();
        assert_eq!(parsed.objects.len(), 1);
        let s_len = u16::from_le_bytes(parsed.objects[0][11..13].try_into().unwrap()) as usize;
        let s = std::str::from_utf8(&parsed.objects[0][13..13 + s_len]).unwrap();
        assert_eq!(s, donor);
    }
}
