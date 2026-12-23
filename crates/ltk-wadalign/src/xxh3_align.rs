//! Closed-form O(1) suffix and interior-block solver for unseeded `XXH3_64`.
//!
//! Given a byte prefix, a target total length (> 240 bytes) and a target 64-bit
//! `XXH3_64` digest, computes 32 bytes inside a padding region (such as a Zstd
//! skippable frame or Wwise `BKHD` padding) so that
//! `xxh3_64(result) == target_hash`.

use crate::error::{Error, Result};

const PRIME32_1: u64 = 0x9E37_79B1;
const PRIME32_2: u64 = 0x85EB_CA77;
const PRIME32_3: u64 = 0xC2B2_AE3D;
const PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

const AVALANCHE_PRIME: u64 = 0x1656_6791_9E37_79F9;

/// Modular multiplicative inverse of `AVALANCHE_PRIME` mod 2^64.
const INV_AVALANCHE_PRIME: u64 = mod_inv_u64(AVALANCHE_PRIME);
/// Modular multiplicative inverse of `PRIME32_1` mod 2^64.
const INV_PRIME32_1: u64 = mod_inv_u64(PRIME32_1);

const XXH3_K_SECRET: [u8; 192] = [
    0xB8, 0xFE, 0x6C, 0x39, 0x23, 0xA4, 0x4B, 0xBE, 0x7C, 0x01, 0x81, 0x2C, 0xF7, 0x21, 0xAD, 0x1C,
    0xDE, 0xD4, 0x6D, 0xE9, 0x83, 0x90, 0x97, 0xDB, 0x72, 0x40, 0xA4, 0xA4, 0xB7, 0xB3, 0x67, 0x1F,
    0xCB, 0x79, 0xE6, 0x4E, 0xCC, 0xC0, 0xE5, 0x78, 0x82, 0x5A, 0xD0, 0x7D, 0xCC, 0xFF, 0x72, 0x21,
    0xB8, 0x08, 0x46, 0x74, 0xF7, 0x43, 0x24, 0x8E, 0xE0, 0x35, 0x90, 0xE6, 0x81, 0x3A, 0x26, 0x4C,
    0x3C, 0x28, 0x52, 0xBB, 0x91, 0xC3, 0x00, 0xCB, 0x88, 0xD0, 0x65, 0x8B, 0x1B, 0x53, 0x2E, 0xA3,
    0x71, 0x64, 0x48, 0x97, 0xA2, 0x0D, 0xF9, 0x4E, 0x38, 0x19, 0xEF, 0x46, 0xA9, 0xDE, 0xAC, 0xD8,
    0xA8, 0xFA, 0x76, 0x3F, 0xE3, 0x9C, 0x34, 0x3F, 0xF9, 0xDC, 0xBB, 0xC7, 0xC7, 0x0B, 0x4F, 0x1D,
    0x8A, 0x51, 0xE0, 0x4B, 0xCD, 0xB4, 0x59, 0x31, 0xC8, 0x9F, 0x7E, 0xC9, 0xD9, 0x78, 0x73, 0x64,
    0xEA, 0xC5, 0xAC, 0x83, 0x34, 0xD3, 0xEB, 0xC3, 0xC5, 0x81, 0xA0, 0xFF, 0xFA, 0x13, 0x63, 0xEB,
    0x17, 0x0D, 0xDD, 0x51, 0xB7, 0xF0, 0xDA, 0x49, 0xD3, 0x16, 0x55, 0x26, 0x29, 0xD4, 0x68, 0x9E,
    0x2B, 0x16, 0xBE, 0x58, 0x7D, 0x47, 0xA1, 0xFC, 0x8F, 0xF8, 0xB8, 0xD1, 0x7A, 0xD0, 0x31, 0xCE,
    0x45, 0xCB, 0x3A, 0x8F, 0x95, 0x16, 0x04, 0x28, 0xAF, 0xD7, 0xFB, 0xCA, 0xBB, 0x4B, 0x40, 0x7E,
];

/// Solver strategy selected for a given `(prefix_len, total_len)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Construction {
    /// Solves lanes 0..1 across two stripes in the final partial block.
    Tail,
    /// Solves lanes 0..1 in the last full 1024-byte block and inverts its scramble.
    Block,
    /// Solves the final 32 bytes (lanes 4..7 of the overlapping end stripe).
    Last32,
}

/// Computes the modular inverse of an odd `u64` modulo 2^64 via Newton-Raphson.
const fn mod_inv_u64(a: u64) -> u64 {
    let mut x = a;
    let mut i = 0;
    while i < 6 {
        x = x.wrapping_mul(2u64.wrapping_sub(a.wrapping_mul(x)));
        i += 1;
    }
    x
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

#[inline]
fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn acc_init() -> [u64; 8] {
    [
        PRIME32_3, PRIME64_1, PRIME64_2, PRIME64_3,
        PRIME64_4, PRIME32_2, PRIME64_5, PRIME32_1,
    ]
}

#[inline]
fn acc_512(acc: &mut [u64; 8], data: &[u8], sec: &[u8], start_lane: usize) {
    for i in start_lane..8 {
        let dv = read_u64_le(data, i * 8);
        let sk = read_u64_le(sec, i * 8);
        let dk = dv ^ sk;
        acc[i ^ 1] = acc[i ^ 1].wrapping_add(dv);
        acc[i] = acc[i].wrapping_add((dk & 0xFFFF_FFFF).wrapping_mul(dk >> 32));
    }
}

#[inline]
fn scramble(acc: &mut [u64; 8], sec: &[u8]) {
    for i in 0..8 {
        let sk = read_u64_le(sec, i * 8);
        acc[i] ^= acc[i] >> 47;
        acc[i] ^= sk;
        acc[i] = acc[i].wrapping_mul(PRIME32_1);
    }
}

#[inline]
fn scramble_lane(mut x: u64, sk: u64) -> u64 {
    x ^= x >> 47;
    x ^= sk;
    x.wrapping_mul(PRIME32_1)
}

#[inline]
fn inv_scramble_lane(mut x: u64, sk: u64) -> u64 {
    x = x.wrapping_mul(INV_PRIME32_1);
    x ^= sk;
    x ^ (x >> 47)
}

#[inline]
fn inv_avalanche(out: u64) -> u64 {
    let h2 = out ^ (out >> 32);
    let h1 = h2.wrapping_mul(INV_AVALANCHE_PRIME);
    h1 ^ (h1 >> 37)
}

#[inline]
fn mul128_fold64(a: u64, b: u64) -> u64 {
    let p = u128::from(a) * u128::from(b);
    (p as u64) ^ ((p >> 64) as u64)
}

/// Accumulates full 1024-byte blocks `[first, last)` into `acc`.
fn accumulate_blocks(acc: &mut [u64; 8], buf: &[u8], first: usize, last: usize) {
    let scramble_sec = &XXH3_K_SECRET[128..192];
    for block_idx in first..last {
        let base = block_idx * 1024;
        for s in 0..16 {
            acc_512(
                acc,
                &buf[base + s * 64..base + (s + 1) * 64],
                &XXH3_K_SECRET[s * 8..s * 8 + 64],
                0,
            );
        }
        scramble(acc, scramble_sec);
    }
}

/// Computes the merge value that `(acc[0], acc[1])` must produce given lanes 2..7.
fn target_mix(target_hash: u64, total_len: usize, acc: &[u64; 8]) -> u64 {
    let target_res = inv_avalanche(target_hash);
    let mut other_mix = (total_len as u64).wrapping_mul(PRIME64_1);
    for i in 1..4 {
        let s0 = read_u64_le(&XXH3_K_SECRET, 11 + i * 16);
        let s1 = read_u64_le(&XXH3_K_SECRET, 11 + i * 16 + 8);
        other_mix = other_mix.wrapping_add(mul128_fold64(acc[2 * i] ^ s0, acc[2 * i + 1] ^ s1));
    }
    target_res.wrapping_sub(other_mix)
}

/// Writes four lane words across two stripes to add `delta0` to `acc[0]` and `delta1` to `acc[1]`.
#[allow(clippy::too_many_arguments)]
fn write_window(
    buf: &mut [u8],
    off_a: usize,
    off_b: usize,
    delta0: u64,
    delta1: u64,
    k0_a: u64,
    k1_a: u64,
    k0_b: u64,
    k1_b: u64,
) {
    let t0 = delta0
        .wrapping_sub(k1_a & 0xFFFF_FFFF)
        .wrapping_sub((k1_b >> 32) << 32);
    let d1_a = ((t0 >> 32) << 32) | (k1_a & 0xFFFF_FFFF);
    let d1_b = (k1_b & 0xFFFF_FFFF_0000_0000) | (t0 & 0xFFFF_FFFF);

    let t1 = delta1
        .wrapping_sub(k0_a & 0xFFFF_FFFF)
        .wrapping_sub((k0_b >> 32) << 32);
    let d0_a = ((t1 >> 32) << 32) | (k0_a & 0xFFFF_FFFF);
    let d0_b = (k0_b & 0xFFFF_FFFF_0000_0000) | (t1 & 0xFFFF_FFFF);

    write_u64_le(buf, off_a, d0_a);
    write_u64_le(buf, off_a + 8, d1_a);
    write_u64_le(buf, off_b, d0_b);
    write_u64_le(buf, off_b + 8, d1_b);
}

/// Picks two consecutive stripes in the last partial block after `prefix_len`.
pub(crate) fn tail_plan(
    total_len: usize,
    last_start: usize,
    prefix_len: usize,
) -> Option<(usize, usize)> {
    let nb_stripes = (total_len - 1 - last_start) / 64;
    let s0 = if prefix_len <= last_start {
        0
    } else {
        (prefix_len - last_start).div_ceil(64)
    };
    let s1 = s0 + 1;
    if s1 >= nb_stripes {
        return None;
    }
    if last_start + s1 * 64 + 16 > total_len - 64 {
        return None;
    }
    Some((s0, s1))
}

fn last32_ok(total_len: usize, prefix_len: usize) -> bool {
    (total_len - 1) % 64 >= 31 && prefix_len <= total_len - 32
}

fn block_ok(total_len: usize, nb_blocks: usize, prefix_len: usize) -> bool {
    if nb_blocks < 1 {
        return false;
    }
    let base = (nb_blocks - 1) * 1024;
    let mut s0 = 0usize;
    while base + s0 * 64 < prefix_len {
        s0 += 2;
    }
    s0 + 1 < 16 && base + (s0 + 1) * 64 + 16 <= total_len - 64
}

/// Selects the closed-form construction for a `(prefix_len, total_len)` pair.
///
/// Returns `None` if `total_len <= 240` or if `prefix_len` leaves no valid 32-byte window.
pub fn choose_construction(prefix_len: usize, total_len: usize) -> Option<Construction> {
    if total_len <= 240 {
        return None;
    }
    let nb_blocks = (total_len - 1) / 1024;
    let last_start = nb_blocks * 1024;

    if tail_plan(total_len, last_start, prefix_len).is_some() {
        return Some(Construction::Tail);
    }
    if block_ok(total_len, nb_blocks, prefix_len) {
        return Some(Construction::Block);
    }
    if last32_ok(total_len, prefix_len) {
        return Some(Construction::Last32);
    }
    None
}

fn solve_tail(
    acc: &mut [u64; 8],
    buf: &mut [u8],
    total_len: usize,
    target_hash: u64,
    nb_blocks: usize,
    last_start: usize,
    plan: (usize, usize),
) {
    let (s0, s1) = plan;
    accumulate_blocks(acc, buf, 0, nb_blocks);

    let nb_stripes = (total_len - 1 - last_start) / 64;
    for s in 0..nb_stripes {
        let start_lane = if s == s0 || s == s1 { 2 } else { 0 };
        acc_512(
            acc,
            &buf[last_start + s * 64..last_start + (s + 1) * 64],
            &XXH3_K_SECRET[s * 8..s * 8 + 64],
            start_lane,
        );
    }
    acc_512(acc, &buf[total_len - 64..total_len], &XXH3_K_SECRET[121..185], 0);

    let target_mix0 = target_mix(target_hash, total_len, acc);
    let k0 = read_u64_le(&XXH3_K_SECRET, 11);
    let k1 = read_u64_le(&XXH3_K_SECRET, 19);
    let want_acc0 = target_mix0 ^ k0;
    let want_acc1 = 1 ^ k1;
    let want_d0 = want_acc0.wrapping_sub(acc[0]);
    let want_d1 = want_acc1.wrapping_sub(acc[1]);

    let k0_a = read_u64_le(&XXH3_K_SECRET, 8 * s0);
    let k1_a = read_u64_le(&XXH3_K_SECRET, 8 * s0 + 8);
    let k0_b = read_u64_le(&XXH3_K_SECRET, 8 * s1);
    let k1_b = read_u64_le(&XXH3_K_SECRET, 8 * s1 + 8);

    write_window(
        buf,
        last_start + s0 * 64,
        last_start + s1 * 64,
        want_d0,
        want_d1,
        k0_a,
        k1_a,
        k0_b,
        k1_b,
    );
}

fn solve_block(
    acc: &mut [u64; 8],
    buf: &mut [u8],
    total_len: usize,
    target_hash: u64,
    nb_blocks: usize,
    last_start: usize,
    prefix_len: usize,
) -> Result<()> {
    let base = (nb_blocks - 1) * 1024;
    let mut s0 = 0usize;
    while base + s0 * 64 < prefix_len {
        s0 += 2;
    }
    if s0 + 1 >= 16 {
        return Err(Error::Alignment(
            "prefix reaches too far into the last full block to solve".to_string(),
        ));
    }
    let s1 = s0 + 1;

    accumulate_blocks(acc, buf, 0, nb_blocks - 1);

    for s in 0..16 {
        let start_lane = if s == s0 || s == s1 { 2 } else { 0 };
        acc_512(
            acc,
            &buf[base + s * 64..base + (s + 1) * 64],
            &XXH3_K_SECRET[s * 8..s * 8 + 64],
            start_lane,
        );
    }
    let pre = *acc;
    scramble(acc, &XXH3_K_SECRET[128..192]);

    let nb_stripes = (total_len - 1 - last_start) / 64;
    for s in 0..nb_stripes {
        acc_512(
            acc,
            &buf[last_start + s * 64..last_start + (s + 1) * 64],
            &XXH3_K_SECRET[s * 8..s * 8 + 64],
            0,
        );
    }
    acc_512(acc, &buf[total_len - 64..total_len], &XXH3_K_SECRET[121..185], 0);

    let target_mix0 = target_mix(target_hash, total_len, acc);
    let k0 = read_u64_le(&XXH3_K_SECRET, 11);
    let k1 = read_u64_le(&XXH3_K_SECRET, 19);
    let want_acc0 = target_mix0 ^ k0;
    let want_acc1 = 1 ^ k1;

    let sk0 = read_u64_le(&XXH3_K_SECRET, 128);
    let sk1 = read_u64_le(&XXH3_K_SECRET, 136);
    let d0 = want_acc0.wrapping_sub(acc[0]);
    let d1 = want_acc1.wrapping_sub(acc[1]);
    let pre0 = inv_scramble_lane(scramble_lane(pre[0], sk0).wrapping_add(d0), sk0);
    let pre1 = inv_scramble_lane(scramble_lane(pre[1], sk1).wrapping_add(d1), sk1);
    let delta0 = pre0.wrapping_sub(pre[0]);
    let delta1 = pre1.wrapping_sub(pre[1]);

    let k0_a = read_u64_le(&XXH3_K_SECRET, 8 * s0);
    let k1_a = read_u64_le(&XXH3_K_SECRET, 8 * s0 + 8);
    let k0_b = read_u64_le(&XXH3_K_SECRET, 8 * s1);
    let k1_b = read_u64_le(&XXH3_K_SECRET, 8 * s1 + 8);

    write_window(
        buf,
        base + s0 * 64,
        base + s1 * 64,
        delta0,
        delta1,
        k0_a,
        k1_a,
        k0_b,
        k1_b,
    );
    Ok(())
}

fn solve_last32(
    acc: &mut [u64; 8],
    buf: &mut [u8],
    total_len: usize,
    target_hash: u64,
    nb_blocks: usize,
    last_start: usize,
) {
    accumulate_blocks(acc, buf, 0, nb_blocks);

    let nb_stripes = (total_len - 1 - last_start) / 64;
    for s in 0..nb_stripes {
        acc_512(
            acc,
            &buf[last_start + s * 64..last_start + (s + 1) * 64],
            &XXH3_K_SECRET[s * 8..s * 8 + 64],
            0,
        );
    }

    let off = total_len - 64;
    let sec = &XXH3_K_SECRET[121..185];
    for i in 0..4 {
        let dv = read_u64_le(buf, off + i * 8);
        let sk = read_u64_le(sec, i * 8);
        let dk = dv ^ sk;
        acc[i ^ 1] = acc[i ^ 1].wrapping_add(dv);
        acc[i] = acc[i].wrapping_add((dk & 0xFFFF_FFFF).wrapping_mul(dk >> 32));
    }

    let k0 = read_u64_le(&XXH3_K_SECRET, 11);
    let k1 = read_u64_le(&XXH3_K_SECRET, 19);
    let k2 = read_u64_le(&XXH3_K_SECRET, 27);
    let k3 = read_u64_le(&XXH3_K_SECRET, 35);
    let k4 = read_u64_le(&XXH3_K_SECRET, 43);
    let k5 = read_u64_le(&XXH3_K_SECRET, 51);
    let k6 = read_u64_le(&XXH3_K_SECRET, 59);
    let k7 = read_u64_le(&XXH3_K_SECRET, 67);

    let head_mix = mul128_fold64(acc[0] ^ k0, acc[1] ^ k1)
        .wrapping_add(mul128_fold64(acc[2] ^ k2, acc[3] ^ k3));
    let want_sum = inv_avalanche(target_hash).wrapping_sub((total_len as u64).wrapping_mul(PRIME64_1));
    let want_45_67 = want_sum.wrapping_sub(head_mix);

    let sk4 = read_u64_le(sec, 32);
    let sk5 = read_u64_le(sec, 40);
    let sk6 = read_u64_le(sec, 48);
    let sk7 = read_u64_le(sec, 56);

    let dv4 = (1 ^ k5).wrapping_sub(acc[5]);
    let dv6 = ((1u64 << 32) ^ k7).wrapping_sub(acc[7]);

    let d4 = dv4 ^ sk4;
    let d6 = dv6 ^ sk6;
    let sk5_lo = sk5 & 0xFFFF_FFFF;
    let sk7_lo = sk7 & 0xFFFF_FFFF;
    let acc4_base = acc[4]
        .wrapping_add(sk5_lo)
        .wrapping_add((d4 & 0xFFFF_FFFF).wrapping_mul(d4 >> 32));
    let acc6_base = acc[6]
        .wrapping_add(sk7_lo)
        .wrapping_add((d6 & 0xFFFF_FFFF).wrapping_mul(d6 >> 32));

    let x6_lo = (acc6_base ^ k6) & 0xFFFF_FFFF;
    let m45_lo = (acc4_base ^ k4) & 0xFFFF_FFFF;
    let want_m67_lo = want_45_67.wrapping_sub(m45_lo) & 0xFFFF_FFFF;
    let dv7_hi = (want_m67_lo ^ (k6 >> 32)).wrapping_sub(acc6_base >> 32) & 0xFFFF_FFFF;
    let mix67 = (x6_lo << 32) | want_m67_lo;

    let want_m45 = want_45_67.wrapping_sub(mix67);
    let want_acc4_hi = (want_m45 ^ k4) >> 32;
    let dv5_hi = want_acc4_hi.wrapping_sub(acc4_base >> 32) & 0xFFFF_FFFF;

    let dv5 = (dv5_hi << 32) | sk5_lo;
    let dv7 = (dv7_hi << 32) | sk7_lo;

    write_u64_le(buf, off + 32, dv4);
    write_u64_le(buf, off + 40, dv5);
    write_u64_le(buf, off + 48, dv6);
    write_u64_le(buf, off + 56, dv7);
}

/// Solves 32 bytes at stripes `(0, 1)` of an interior full 1024-byte block `solve_block`.
///
/// Walks backwards through every subsequent full block's scramble so the 32 solved bytes
/// can sit inside an interior padding region (such as Wwise `BKHD` header padding).
/// Fails if `solve_block >= (buf.len() - 1) / 1024`.
pub fn solve_xxh3_64_at_block(
    buf: &[u8],
    target_hash: u64,
    solve_block: usize,
) -> Result<Vec<u8>> {
    let mut out = buf.to_vec();
    let total_len = out.len();
    if total_len <= 240 {
        return Err(Error::Alignment("buffer length must exceed 240 bytes".to_string()));
    }
    let nb_blocks = (total_len - 1) / 1024;
    let last_start = nb_blocks * 1024;
    if solve_block >= nb_blocks {
        return Err(Error::Alignment(format!(
            "solve_block {solve_block} out of range (nb_blocks={nb_blocks})"
        )));
    }

    let mut acc = acc_init();
    accumulate_blocks(&mut acc, &out, 0, solve_block);

    let base = solve_block * 1024;
    for s in 0..16 {
        let start_lane = if s == 0 || s == 1 { 2 } else { 0 };
        acc_512(
            &mut acc,
            &out[base + s * 64..base + (s + 1) * 64],
            &XXH3_K_SECRET[s * 8..s * 8 + 64],
            start_lane,
        );
    }
    let pre_solve = acc;
    scramble(&mut acc, &XXH3_K_SECRET[128..192]);

    let mut block_deltas: Vec<(u64, u64)> = Vec::with_capacity(nb_blocks - solve_block - 1);
    for blk in (solve_block + 1)..nb_blocks {
        let mut d = [0u64; 8];
        let blk_base = blk * 1024;
        for s in 0..16 {
            acc_512(
                &mut d,
                &out[blk_base + s * 64..blk_base + (s + 1) * 64],
                &XXH3_K_SECRET[s * 8..s * 8 + 64],
                0,
            );
        }
        for i in 0..8 {
            acc[i] = acc[i].wrapping_add(d[i]);
        }
        block_deltas.push((d[0], d[1]));
        scramble(&mut acc, &XXH3_K_SECRET[128..192]);
    }

    let mut tail_d = [0u64; 8];
    let nb_stripes = (total_len - 1 - last_start) / 64;
    for s in 0..nb_stripes {
        acc_512(
            &mut tail_d,
            &out[last_start + s * 64..last_start + (s + 1) * 64],
            &XXH3_K_SECRET[s * 8..s * 8 + 64],
            0,
        );
    }
    acc_512(&mut tail_d, &out[total_len - 64..total_len], &XXH3_K_SECRET[121..185], 0);
    for i in 0..8 {
        acc[i] = acc[i].wrapping_add(tail_d[i]);
    }

    let target_mix0 = target_mix(target_hash, total_len, &acc);
    let k0 = read_u64_le(&XXH3_K_SECRET, 11);
    let k1 = read_u64_le(&XXH3_K_SECRET, 19);
    let mut w0 = (target_mix0 ^ k0).wrapping_sub(tail_d[0]);
    let mut w1 = (1 ^ k1).wrapping_sub(tail_d[1]);

    let sk0 = read_u64_le(&XXH3_K_SECRET, 128);
    let sk1 = read_u64_le(&XXH3_K_SECRET, 136);
    for (d0, d1) in block_deltas.into_iter().rev() {
        w0 = inv_scramble_lane(w0, sk0).wrapping_sub(d0);
        w1 = inv_scramble_lane(w1, sk1).wrapping_sub(d1);
    }
    w0 = inv_scramble_lane(w0, sk0);
    w1 = inv_scramble_lane(w1, sk1);

    let delta0 = w0.wrapping_sub(pre_solve[0]);
    let delta1 = w1.wrapping_sub(pre_solve[1]);
    let k0_a = read_u64_le(&XXH3_K_SECRET, 0);
    let k1_a = read_u64_le(&XXH3_K_SECRET, 8);
    let k0_b = read_u64_le(&XXH3_K_SECRET, 8);
    let k1_b = read_u64_le(&XXH3_K_SECRET, 16);

    write_window(&mut out, base, base + 64, delta0, delta1, k0_a, k1_a, k0_b, k1_b);
    Ok(out)
}

/// Returns a `total_len`-byte buffer starting with `prefix` whose `XXH3_64` equals `target_hash`.
///
/// Uses `filler` for bytes after `prefix` when provided, or zero bytes otherwise.
/// Fails if `total_len <= 240`, if `filler` has the wrong length, or if `prefix` leaves no
/// valid solver window.
pub fn solve_xxh3_64_suffix(
    prefix: &[u8],
    total_len: usize,
    target_hash: u64,
    filler: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if total_len <= 240 {
        return Err(Error::Alignment("total_len must exceed 240 bytes".to_string()));
    }
    if prefix.len() > total_len {
        return Err(Error::Alignment("prefix exceeds total_len".to_string()));
    }

    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(prefix);
    match filler {
        Some(f) => {
            if prefix.len() + f.len() != total_len {
                return Err(Error::Alignment(
                    "prefix.len() + filler.len() must equal total_len".to_string(),
                ));
            }
            buf.extend_from_slice(f);
        }
        None => buf.resize(total_len, 0),
    }

    let nb_blocks = (total_len - 1) / 1024;
    let last_start = nb_blocks * 1024;
    let mut acc = acc_init();

    match choose_construction(prefix.len(), total_len) {
        Some(Construction::Tail) => {
            let plan = tail_plan(total_len, last_start, prefix.len()).expect("tail plan validated");
            solve_tail(&mut acc, &mut buf, total_len, target_hash, nb_blocks, last_start, plan);
        }
        Some(Construction::Block) => {
            solve_block(&mut acc, &mut buf, total_len, target_hash, nb_blocks, last_start, prefix.len())?;
        }
        Some(Construction::Last32) => {
            solve_last32(&mut acc, &mut buf, total_len, target_hash, nb_blocks, last_start);
        }
        None => {
            return Err(Error::Alignment(format!(
                "no closed-form window fits a {total_len}-byte chunk with a {}-byte prefix",
                prefix.len()
            )));
        }
    }

    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xxhash_rust::xxh3::xxh3_64;

    #[test]
    fn solve_suffix_matches_target_hash_tail_construction() {
        let prefix = b"hello world prefix bytes";
        let total_len = 512;
        let target = 0xDEAD_BEEF_CAFE_BABEu64;
        assert_eq!(choose_construction(prefix.len(), total_len), Some(Construction::Tail));

        let out = solve_xxh3_64_suffix(prefix, total_len, target, None).unwrap();
        assert_eq!(out.len(), total_len);
        assert!(out.starts_with(prefix));
        assert_eq!(xxh3_64(&out), target);
    }

    #[test]
    fn solve_suffix_matches_target_hash_block_construction() {
        let total_len = 1100;
        let prefix = vec![0x42u8; 500];
        let target = 0x1234_5678_9ABC_DEF0u64;
        assert_eq!(choose_construction(prefix.len(), total_len), Some(Construction::Block));

        let out = solve_xxh3_64_suffix(&prefix, total_len, target, None).unwrap();
        assert_eq!(out.len(), total_len);
        assert!(out.starts_with(&prefix));
        assert_eq!(xxh3_64(&out), target);
    }

    #[test]
    fn solve_suffix_matches_target_hash_last32_construction() {
        let total_len = 300;
        let prefix = vec![0x77u8; 260];
        let target = 0xFEDC_BA98_7654_3210u64;
        assert_eq!(choose_construction(prefix.len(), total_len), Some(Construction::Last32));

        let out = solve_xxh3_64_suffix(&prefix, total_len, target, None).unwrap();
        assert_eq!(out.len(), total_len);
        assert!(out.starts_with(&prefix));
        assert_eq!(xxh3_64(&out), target);
    }

    #[test]
    fn solve_at_block_matches_target_hash_with_interior_window() {
        let buf = vec![0x33u8; 4500];
        let target = 0x0102_0304_0506_0708u64;

        let out = solve_xxh3_64_at_block(&buf, target, 1).unwrap();
        assert_eq!(out.len(), buf.len());
        assert_eq!(&out[..1024], &buf[..1024]);
        assert_eq!(&out[2048..], &buf[2048..]);
        assert_eq!(xxh3_64(&out), target);
    }
}
