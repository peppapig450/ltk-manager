//! TEX and DDS texture helpers for fitting modded textures into fixed-size WAD slots.

/// Magic bytes of a League `.tex` file.
pub const TEX_MAGIC: &[u8; 4] = b"TEX\x00";
/// Length of a `.tex` header in bytes.
pub const TEX_HEADER_LEN: usize = 12;
/// TEX format code for DXT1 (BC1).
pub const TEX_DXT1: u8 = 10;
/// TEX format code for DXT5 (BC3).
pub const TEX_DXT5: u8 = 12;
/// TEX format code for uncompressed BGRA8.
pub const TEX_BGRA8: u8 = 20;

/// Parsed header fields of a `.tex` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TexInfo {
    pub width: u16,
    pub height: u16,
    pub format: u8,
    pub has_mipmaps: bool,
}

/// Parses the 12-byte header of a `.tex` file, returning `None` if `tex` is not a valid TEX.
pub fn tex_info(tex: &[u8]) -> Option<TexInfo> {
    if tex.len() < TEX_HEADER_LEN || &tex[..4] != TEX_MAGIC {
        return None;
    }
    let width = u16::from_le_bytes(tex[4..6].try_into().unwrap());
    let height = u16::from_le_bytes(tex[6..8].try_into().unwrap());
    let format = tex[9];
    let flags = tex[11];
    Some(TexInfo {
        width,
        height,
        format,
        has_mipmaps: (flags & 1) != 0,
    })
}

#[inline]
fn rgb_to_565(r: i32, g: i32, b: i32) -> u16 {
    let r5 = ((r * 31 + 127) / 255).clamp(0, 31) as u16;
    let g6 = ((g * 63 + 127) / 255).clamp(0, 63) as u16;
    let b5 = ((b * 31 + 127) / 255).clamp(0, 31) as u16;
    (r5 << 11) | (g6 << 5) | b5
}

#[inline]
fn rgb_from_565(v: u16) -> [i32; 3] {
    let r = i32::from((v >> 11) & 31);
    let g = i32::from((v >> 5) & 63);
    let b = i32::from(v & 31);
    [(r * 255 + 15) / 31, (g * 255 + 31) / 63, (b * 255 + 15) / 31]
}

/// Encodes a `width * height * 4` BGRA8 image into DXT5 (BC3) 4x4 blocks.
///
/// `width` and `height` must be positive multiples of 4.
pub fn encode_dxt5(bgra: &[u8], width: usize, height: usize) -> Vec<u8> {
    let blocks_x = width / 4;
    let blocks_y = height / 4;
    let mut out = vec![0u8; blocks_x * blocks_y * 16];

    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            let mut rgb = [[0i32; 3]; 16];
            let mut alpha = [0i32; 16];
            let mut a_min = 255i32;
            let mut a_max = 0i32;
            let mut hi = [-1i32; 3];
            let mut lo = [256i32; 3];
            let mut any_shown = false;

            for py in 0..4 {
                let row_off = ((by * 4 + py) * width + bx * 4) * 4;
                for px in 0..4 {
                    let idx = py * 4 + px;
                    let off = row_off + px * 4;
                    let b = i32::from(bgra[off]);
                    let g = i32::from(bgra[off + 1]);
                    let r = i32::from(bgra[off + 2]);
                    let a = i32::from(bgra[off + 3]);

                    rgb[idx] = [r, g, b];
                    alpha[idx] = a;
                    a_min = a_min.min(a);
                    a_max = a_max.max(a);

                    if a > 0 {
                        any_shown = true;
                        for c in 0..3 {
                            hi[c] = hi[c].max(rgb[idx][c]);
                            lo[c] = lo[c].min(rgb[idx][c]);
                        }
                    }
                }
            }

            let span = (a_max - a_min).max(1);
            let mut a_bits = 0u64;
            if a_max != a_min {
                for (i, &a) in alpha.iter().enumerate() {
                    let level = ((a_max - a) * 14 + span) / (2 * span);
                    let code: u64 = match level {
                        0 => 0,
                        7 => 1,
                        l => (l + 1) as u64,
                    };
                    a_bits |= code << (3 * i);
                }
            }

            if !any_shown {
                hi = [0, 0, 0];
                lo = [0, 0, 0];
            }
            let mut c0 = rgb_to_565(hi[0], hi[1], hi[2]);
            let mut c1 = rgb_to_565(lo[0], lo[1], lo[2]);
            if c0 < c1 {
                std::mem::swap(&mut c0, &mut c1);
            }

            let e0 = rgb_from_565(c0);
            let e1 = rgb_from_565(c1);
            let axis = [e0[0] - e1[0], e0[1] - e1[1], e0[2] - e1[2]];
            let length = (axis[0] * axis[0] + axis[1] * axis[1] + axis[2] * axis[2]).max(1);

            let mut c_bits = 0u32;
            if c0 != c1 {
                const STEP_CODE: [u32; 4] = [1, 3, 2, 0];
                for (i, p) in rgb.iter().enumerate() {
                    let along = (p[0] - e1[0]) * axis[0]
                        + (p[1] - e1[1]) * axis[1]
                        + (p[2] - e1[2]) * axis[2];
                    let step = ((along * 6 + length) / (2 * length)).clamp(0, 3) as usize;
                    c_bits |= STEP_CODE[step] << (2 * i);
                }
            }

            let dst = (by * blocks_x + bx) * 16;
            out[dst] = a_max as u8;
            out[dst + 1] = a_min as u8;
            for k in 0..6 {
                out[dst + 2 + k] = ((a_bits >> (8 * k)) & 0xFF) as u8;
            }
            out[dst + 8..dst + 10].copy_from_slice(&c0.to_le_bytes());
            out[dst + 10..dst + 12].copy_from_slice(&c1.to_le_bytes());
            out[dst + 12..dst + 16].copy_from_slice(&c_bits.to_le_bytes());
        }
    }

    out
}

/// Converts an uncompressed BGRA8 `.tex` without mipmaps into a DXT5 `.tex`.
///
/// Uses `header` (the game's original 12-byte TEX header) if provided.
pub fn bgra_tex_as_dxt5(tex: &[u8], header: Option<&[u8]>) -> Option<Vec<u8>> {
    let info = tex_info(tex)?;
    let w = usize::from(info.width);
    let h = usize::from(info.height);
    if info.format != TEX_BGRA8
        || info.has_mipmaps
        || w == 0
        || h == 0
        || w % 4 != 0
        || h % 4 != 0
        || tex.len() != TEX_HEADER_LEN + w * h * 4
    {
        return None;
    }

    let mut hdr = [0u8; TEX_HEADER_LEN];
    match header {
        Some(h_bytes) if h_bytes.len() >= TEX_HEADER_LEN => {
            hdr.copy_from_slice(&h_bytes[..TEX_HEADER_LEN]);
        }
        _ => {
            hdr.copy_from_slice(&tex[..TEX_HEADER_LEN]);
            hdr[9] = TEX_DXT5;
        }
    }

    let blocks = encode_dxt5(&tex[TEX_HEADER_LEN..], w, h);
    let mut out = Vec::with_capacity(TEX_HEADER_LEN + blocks.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&blocks);
    Some(out)
}

/// Converts a `.tex` file (DXT1, DXT5 or BGRA8) into a `.dds` file.
///
/// The game misreads trailing padding after `.tex` data, whereas a `.dds` header explicitly
/// encodes mipmap dimensions and loads cleanly wherever the game expects a `.tex`.
pub fn tex_as_dds(tex: &[u8]) -> Option<Vec<u8>> {
    let info = tex_info(tex)?;
    let flags = tex[11];
    if info.width == 0 || info.height == 0 || (flags & !1) != 0 {
        return None;
    }

    let (fourcc, block_bytes): (Option<&[u8; 4]>, usize) = match info.format {
        TEX_DXT1 => (Some(b"DXT1"), 8),
        TEX_DXT5 => (Some(b"DXT5"), 16),
        TEX_BGRA8 => (None, 0),
        _ => return None,
    };

    let level_size = |mw: usize, mh: usize| -> usize {
        if fourcc.is_some() {
            mw.div_ceil(4).max(1) * mh.div_ceil(4).max(1) * block_bytes
        } else {
            mw * mh * 4
        }
    };

    let mut sizes = Vec::new();
    let mut mw = usize::from(info.width);
    let mut mh = usize::from(info.height);
    loop {
        sizes.push(level_size(mw, mh));
        if !info.has_mipmaps || (mw == 1 && mh == 1) {
            break;
        }
        mw = (mw / 2).max(1);
        mh = (mh / 2).max(1);
    }

    let body = &tex[TEX_HEADER_LEN..];
    let total: usize = sizes.iter().sum();
    if total > body.len() {
        return None;
    }

    // TEX stores mipmaps smallest-first; DDS stores them largest-first.
    let mut mips: Vec<&[u8]> = Vec::with_capacity(sizes.len());
    let mut pos = 0usize;
    for &n in sizes.iter().rev() {
        mips.push(&body[pos..pos + n]);
        pos += n;
    }
    mips.reverse();

    let count = mips.len() as u32;
    let dds_flags: u32 = 0x1
        | 0x2
        | 0x4
        | 0x1000
        | if count > 1 { 0x20000 } else { 0 }
        | if fourcc.is_some() { 0x80000 } else { 0x8 };
    let caps: u32 = 0x1000 | if count > 1 { 0x400008 } else { 0 };

    let mut out = Vec::with_capacity(128 + total);
    out.extend_from_slice(b"DDS ");
    out.extend_from_slice(&124u32.to_le_bytes());
    out.extend_from_slice(&dds_flags.to_le_bytes());
    out.extend_from_slice(&u32::from(info.height).to_le_bytes());
    out.extend_from_slice(&u32::from(info.width).to_le_bytes());
    out.extend_from_slice(&(mips[0].len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.resize(out.len() + 44, 0);

    // Pixel format (32 bytes)
    out.extend_from_slice(&32u32.to_le_bytes());
    if let Some(fcc) = fourcc {
        out.extend_from_slice(&0x4u32.to_le_bytes());
        out.extend_from_slice(fcc);
        out.resize(out.len() + 20, 0);
    } else {
        out.extend_from_slice(&0x41u32.to_le_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&32u32.to_le_bytes());
        out.extend_from_slice(&0x00FF_0000u32.to_le_bytes());
        out.extend_from_slice(&0x0000_FF00u32.to_le_bytes());
        out.extend_from_slice(&0x0000_00FFu32.to_le_bytes());
        out.extend_from_slice(&0xFF00_0000u32.to_le_bytes());
    }

    out.extend_from_slice(&caps.to_le_bytes());
    out.resize(out.len() + 16, 0);
    debug_assert_eq!(out.len(), 128);

    for mip in mips {
        out.extend_from_slice(mip);
    }
    Some(out)
}

fn dds_block_bytes(fourcc: &[u8; 4]) -> Option<usize> {
    match fourcc {
        b"DXT1" | b"ATI1" | b"BC4U" => Some(8),
        b"DXT3" | b"DXT5" | b"ATI2" | b"BC5U" => Some(16),
        _ => None,
    }
}

/// Returns progressively downscaled DDS variants by dropping top mipmap levels.
pub fn smaller_textures(data: &[u8]) -> Vec<(Vec<u8>, u32, u32)> {
    let converted;
    let dds: &[u8] = if data.starts_with(TEX_MAGIC) {
        match tex_as_dds(data) {
            Some(v) => {
                converted = v;
                &converted
            }
            None => return Vec::new(),
        }
    } else {
        data
    };

    if dds.len() < 128 || &dds[..4] != b"DDS " {
        return Vec::new();
    }

    let mut h = u32::from_le_bytes(dds[12..16].try_into().unwrap());
    let mut w = u32::from_le_bytes(dds[16..20].try_into().unwrap());
    let mut mips = u32::from_le_bytes(dds[28..32].try_into().unwrap());
    let pf_flags = u32::from_le_bytes(dds[80..84].try_into().unwrap());
    let fourcc: [u8; 4] = dds[84..88].try_into().unwrap();
    let bits = u32::from_le_bytes(dds[88..92].try_into().unwrap());

    let compressed = (pf_flags & 0x4) != 0;
    if &fourcc == b"DX10" || (compressed && dds_block_bytes(&fourcc).is_none()) || (!compressed && bits == 0) {
        return Vec::new();
    }

    let level_size = |lw: u32, lh: u32| -> usize {
        if compressed {
            let block = dds_block_bytes(&fourcc).unwrap();
            (lw as usize).div_ceil(4).max(1) * (lh as usize).div_ceil(4).max(1) * block
        } else {
            (lw as usize) * (lh as usize) * (bits as usize) / 8
        }
    };

    let mut header = dds[..128].to_vec();
    let mut body = &dds[128..];
    let mut variants = Vec::new();

    while mips > 1 && w > 1 && h > 1 {
        let top = level_size(w, h);
        if top > body.len() {
            break;
        }
        body = &body[top..];
        w = (w / 2).max(1);
        h = (h / 2).max(1);
        mips -= 1;

        header[12..16].copy_from_slice(&h.to_le_bytes());
        header[16..20].copy_from_slice(&w.to_le_bytes());
        let pitch = if compressed {
            level_size(w, h) as u32
        } else {
            w * bits / 8
        };
        header[20..24].copy_from_slice(&pitch.to_le_bytes());
        header[28..32].copy_from_slice(&mips.to_le_bytes());
        if mips == 1 {
            let flags = u32::from_le_bytes(header[8..12].try_into().unwrap()) & !0x20000;
            header[8..12].copy_from_slice(&flags.to_le_bytes());
        }

        let mut variant = Vec::with_capacity(128 + body.len());
        variant.extend_from_slice(&header);
        variant.extend_from_slice(body);
        variants.push((variant, w, h));
    }

    variants
}
