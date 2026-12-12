//! Git binary delta encoder using suffix-array longest-match search with a
//! 16-byte hash-index fallback for oversized bases.

use std::collections::HashMap;

/// Minimum match length for the hash-chain fallback delta encoder.
const MATCH_WINDOW: usize = 16;

/// Largest base for which a suffix array is built; larger bases fall back to the
/// hash matcher (bounding O(n log n) index construction memory/time).
pub(super) const SUFFIX_ARRAY_MAX_BASE: usize = 16 << 20;

/// Encode a git binary delta that reconstructs `target` from `base`.
///
/// Output: base size varint, target size varint, then copy (from base) and
/// insert (literal) instructions. When `sa` is the base's suffix array the
/// encoder finds the optimal longest match at every position (smallest deltas);
/// otherwise (oversized base) it falls back to a 16-byte hash-index matcher.
pub(super) fn encode_delta(base: &[u8], target: &[u8], sa: Option<&[u32]>) -> Vec<u8> {
    let mut out = Vec::new();
    write_size_varint(&mut out, base.len());
    write_size_varint(&mut out, target.len());
    match sa {
        Some(sa) => emit_with_suffix_array(&mut out, base, target, sa),
        None => emit_with_hash(&mut out, base, target),
    }
    out
}

/// Build the suffix array of `base` (rank-doubling, O(n log^2 n)).
pub(super) fn build_suffix_array(base: &[u8]) -> Vec<u32> {
    let n = base.len();
    let mut sa: Vec<u32> = (0..n as u32).collect();
    if n <= 1 {
        return sa;
    }
    let mut rank: Vec<i32> = base.iter().map(|&b| b as i32).collect();
    let mut next = vec![0i32; n];
    let mut k = 1usize;
    loop {
        let key = |i: usize| -> (i32, i32) { (rank[i], if i + k < n { rank[i + k] } else { -1 }) };
        sa.sort_unstable_by_key(|&a| key(a as usize));
        next[sa[0] as usize] = 0;
        for w in 1..n {
            let prev = sa[w - 1] as usize;
            let cur = sa[w] as usize;
            next[cur] = next[prev] + i32::from(key(prev) != key(cur));
        }
        rank.copy_from_slice(&next);
        if rank[sa[n - 1] as usize] as usize == n - 1 {
            break;
        }
        k <<= 1;
    }
    sa
}

/// Emit copy/insert instructions using the base's suffix array for an optimal
/// longest match at each target position.
fn emit_with_suffix_array(out: &mut Vec<u8>, base: &[u8], target: &[u8], sa: &[u32]) {
    let mut pending: Vec<u8> = Vec::new();
    let mut j = 0;
    while j < target.len() {
        let (off, len) = suffix_longest_match(sa, base, &target[j..]);
        // Take the copy only when it encodes smaller than the literals it
        // replaces (short matches with a wide offset are not worth it).
        if len >= 4 && copy_encoded_len(off, len) < len {
            flush_inserts(out, &mut pending);
            emit_copy(out, off, len);
            j += len;
        } else {
            pending.push(target[j]);
            j += 1;
        }
    }
    flush_inserts(out, &mut pending);
}

/// Emit copy/insert instructions using a 16-byte hash index of the base (the
/// fallback when no suffix array was built).
fn emit_with_hash(out: &mut Vec<u8>, base: &[u8], target: &[u8]) {
    let mut index: HashMap<&[u8], Vec<usize>> = HashMap::new();
    if base.len() >= MATCH_WINDOW {
        for i in 0..=base.len() - MATCH_WINDOW {
            index.entry(&base[i..i + MATCH_WINDOW]).or_default().push(i);
        }
    }
    let mut pending: Vec<u8> = Vec::new();
    let mut j = 0;
    while j < target.len() {
        let mut best_off = 0;
        let mut best_len = 0;
        if j + MATCH_WINDOW <= target.len()
            && let Some(offsets) = index.get(&target[j..j + MATCH_WINDOW])
        {
            for &off in offsets {
                let mut len = MATCH_WINDOW;
                while off + len < base.len()
                    && j + len < target.len()
                    && base[off + len] == target[j + len]
                {
                    len += 1;
                }
                if len > best_len {
                    best_len = len;
                    best_off = off;
                }
            }
        }
        if best_len >= MATCH_WINDOW {
            flush_inserts(out, &mut pending);
            emit_copy(out, best_off, best_len);
            j += best_len;
        } else {
            pending.push(target[j]);
            j += 1;
        }
    }
    flush_inserts(out, &mut pending);
}

/// Longest substring of `base` that is a prefix of `target`, returned as
/// `(offset, len)`. The maximal match is at one of the two suffix-array
/// neighbours of `target`'s insertion point.
fn suffix_longest_match(sa: &[u32], base: &[u8], target: &[u8]) -> (usize, usize) {
    let mut lo = 0usize;
    let mut hi = sa.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        if base[sa[mid] as usize..] < *target {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let mut best = (0usize, 0usize);
    for cand in [lo.wrapping_sub(1), lo] {
        if cand < sa.len() {
            let off = sa[cand] as usize;
            let len = common_prefix_len(&base[off..], target);
            if len > best.1 {
                best = (off, len);
            }
        }
    }
    best
}

/// Length of the common prefix of `a` and `b`.
fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    let max = a.len().min(b.len());
    let mut i = 0;
    while i < max && a[i] == b[i] {
        i += 1;
    }
    i
}

/// Encoded byte length of a copy instruction for `(offset, len)` (opcode plus
/// the nonzero offset and size bytes), used to reject copies smaller wins.
fn copy_encoded_len(offset: usize, len: usize) -> usize {
    let mut bytes = 1; // opcode
    let mut o = offset as u32;
    while o > 0 {
        bytes += 1;
        o >>= 8;
    }
    let mut s = (len as u32) & 0x00ff_ffff;
    while s > 0 {
        bytes += 1;
        s >>= 8;
    }
    bytes
}

/// Write a base-128 varint (LSB first) for a delta size header.
fn write_size_varint(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Emit pending literal bytes as insert instructions (chunks of <= 127 bytes).
fn flush_inserts(out: &mut Vec<u8>, pending: &mut Vec<u8>) {
    for chunk in pending.chunks(127) {
        out.push(chunk.len() as u8); // opcode 1..=127, high bit clear = insert
        out.extend_from_slice(chunk);
    }
    pending.clear();
}

/// Emit copy instructions for `len` bytes from base `off`, splitting on the
/// 24-bit copy-size limit.
fn emit_copy(out: &mut Vec<u8>, mut off: usize, mut len: usize) {
    while len > 0 {
        let chunk = len.min(0x00ff_ffff);
        let mut opcode: u8 = 0x80;
        let mut operands = Vec::new();
        let o = off as u32;
        for b in 0..4 {
            let byte = ((o >> (8 * b)) & 0xff) as u8;
            if byte != 0 {
                opcode |= 1 << b;
                operands.push(byte);
            }
        }
        let s = chunk as u32;
        for b in 0..3 {
            let byte = ((s >> (8 * b)) & 0xff) as u8;
            if byte != 0 {
                opcode |= 1 << (4 + b);
                operands.push(byte);
            }
        }
        out.push(opcode);
        out.extend_from_slice(&operands);
        off += chunk;
        len -= chunk;
    }
}
