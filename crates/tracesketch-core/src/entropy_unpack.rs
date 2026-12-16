use crate::schema::{
    round3, EntropyUnpackReport, BINTROPY_MAX_BLOCK_THRESHOLD, BINTROPY_MEAN_THRESHOLD,
    MAX_UNPACKED_BYTES,
};
use flate2::read::ZlibDecoder;
use std::collections::BTreeMap;
use std::io::Read;

/// PyInstaller CArchive cookie: `MEI\014\013\012\013\016`
pub const PYINSTALLER_COOKIE: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

/// Output of the entropy gate and in-memory unpacker/carver.
#[derive(Debug, Clone)]
pub struct UnpackOutcome {
    pub report: EntropyUnpackReport,
    /// Unpacked payload bytes (e.g., UPX-decompressed image) if unpacking succeeded.
    pub unpacked_payload: Option<Vec<u8>>,
    /// Carved `.pyc` modules from PyInstaller CArchive/PYZ: `(module_name, pyc_bytes)`.
    pub carved_pyc_blobs: Vec<(String, Vec<u8>)>,
}

/// Compute Shannon entropy (0.0..=8.0) of a byte slice.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

/// Analyze Bintropy-calibrated 256-byte block entropy, attempt pure-Rust UPX header repair
/// and in-memory NRV2B/NRV2D/NRV2E/zlib decompression, and carve PyInstaller CArchive/PYZ payloads.
pub fn analyze_entropy_and_unpack(
    data: &[u8],
    section_slices: &[(String, &[u8])],
) -> UnpackOutcome {
    let mut report = EntropyUnpackReport::default();

    // 1. Bintropy 256-byte block entropy gate
    if !data.is_empty() {
        let mut block_entropies = Vec::with_capacity((data.len() / 256).min(16384) + 1);
        let mut max_blk = 0.0f64;
        let mut sum_blk = 0.0f64;
        let mut total_blocks = 0usize;

        for chunk in data.chunks(256) {
            let e = shannon_entropy(chunk);
            if e > max_blk {
                max_blk = e;
            }
            sum_blk += e;
            total_blocks += 1;
            if block_entropies.len() < 16384 {
                block_entropies.push(e);
            }
        }

        let mean = if total_blocks == 0 {
            0.0
        } else {
            sum_blk / (total_blocks as f64)
        };

        report.mean_entropy = round3(mean);
        report.max_block_256b = round3(max_blk);
        report.bintropy_flagged =
            mean > BINTROPY_MEAN_THRESHOLD || max_blk > BINTROPY_MAX_BLOCK_THRESHOLD;

        let target_pts = 32usize.min(block_entropies.len());
        if target_pts > 0 {
            let step = block_entropies.len() as f64 / target_pts as f64;
            for i in 0..target_pts {
                let idx = (((i as f64) * step) as usize).min(block_entropies.len() - 1);
                report.block_sparkline.push(round3(block_entropies[idx]));
            }
        }
    }

    // Per-section max entropy
    let mut sec_map = BTreeMap::new();
    for (name, slice) in section_slices {
        if !slice.is_empty() {
            let mut sec_max = 0.0f64;
            for chunk in slice.chunks(256) {
                let e = shannon_entropy(chunk);
                if e > sec_max {
                    sec_max = e;
                }
            }
            sec_map.insert(name.clone(), round3(sec_max));
        }
    }
    report.section_max_entropy = sec_map;

    // 2. Detect known VM/custom protectors by section names or markers
    for (name, _) in section_slices {
        let lower = name.to_ascii_lowercase();
        if lower.contains("vmp0") || lower.contains("vmp1") || lower.contains("vmprotect") {
            report.packer_detected = Some("VMProtect".to_string());
        } else if lower.contains("themida") || lower.contains("winlice") {
            report.packer_detected = Some("Themida/WinLicense".to_string());
        } else if lower.contains(".enigma") {
            report.packer_detected = Some("EnigmaProtector".to_string());
        } else if lower.contains(".aspack") || lower.contains(".adata") {
            report.packer_detected = Some("ASPack".to_string());
        }
    }
    if report.packer_detected.is_none() {
        if find_subslice(data, b"VMProtect").is_some() {
            report.packer_detected = Some("VMProtect".to_string());
        } else if find_subslice(data, b"Themida").is_some() {
            report.packer_detected = Some("Themida".to_string());
        }
    }

    // 3. Pure-Rust in-memory UPX header repair & decompressor (NRV2B / NRV2D / NRV2E / zlib)
    let mut unpacked_payload = None;
    if let Some((repaired, method_name, decompressed)) = try_upx_repair_and_unpack(data) {
        report.packer_detected = Some("UPX".to_string());
        report.upx_method = method_name;
        report.upx_header_repaired = repaired;
        if let Some(buf) = decompressed {
            report.unpacked_in_memory = true;
            report.unpacked_size_bytes = Some(buf.len());
            unpacked_payload = Some(buf);
        }
    } else if count_occurrences(data, b"UPX!") > 0 {
        report.packer_detected = Some("UPX".to_string());
    }

    // 4. Static PyInstaller CArchive + PYZ zlib .pyc carver
    let (pyi_detected, trailer_fallback, carved_blobs) = carve_pyinstaller_carchive(data);
    if pyi_detected {
        report.pyinstaller_carchive_detected = true;
        report.pyinstaller_trailer_fallback = trailer_fallback;
        if report.packer_detected.is_none() {
            report.packer_detected = Some("PyInstaller-CArchive".to_string());
        }
        report.carved_pyc_modules = carved_blobs.iter().map(|(n, _)| n.clone()).collect();
    }

    UnpackOutcome {
        report,
        unpacked_payload,
        carved_pyc_blobs: carved_blobs,
    }
}

/// Locate UPX! magic markers, repair mangled `p_filesize` / `p_blocksize` footer past the 3rd `UPX!`
/// magic (or PackHeader), and decompress NRV2B / NRV2D / NRV2E / zlib payload in memory.
pub fn try_upx_repair_and_unpack(
    data: &[u8],
) -> Option<(bool, Option<String>, Option<Vec<u8>>)> {
    let mut upx_offsets = Vec::new();
    let mut pos = 0;
    while let Some(rel) = find_subslice(&data[pos..], b"UPX!") {
        upx_offsets.push(pos + rel);
        pos += rel + 4;
        if upx_offsets.len() >= 16 {
            break;
        }
    }

    if upx_offsets.is_empty() {
        return None;
    }

    let mut working = data.to_vec();
    let mut repaired = false;

    let header_idx = if upx_offsets.len() >= 3 {
        upx_offsets[2]
    } else {
        *upx_offsets.last().unwrap()
    };

    let mut method_name: Option<String> = None;

    if header_idx + 32 <= working.len() {
        let method = working[header_idx + 6];
        method_name = Some(match method {
            2..=4 => "NRV2B".to_string(),
            5..=7 => "NRV2D".to_string(),
            8..=10 => "NRV2E".to_string(),
            14 => "LZMA".to_string(),
            0x7a => "ZLIB".to_string(),
            m => format!("METHOD_{m}"),
        });

        let u_len = u32::from_le_bytes(working[header_idx + 16..header_idx + 20].try_into().ok()?);
        let c_len = u32::from_le_bytes(working[header_idx + 20..header_idx + 24].try_into().ok()?);
        let p_filesize =
            u32::from_le_bytes(working[header_idx + 24..header_idx + 28].try_into().ok()?);

        if p_filesize == 0
            || p_filesize == 0xDEAD_BEEF
            || p_filesize == 0xFFFF_FFFF
            || p_filesize < u_len
        {
            let restored = u_len.max(working.len() as u32);
            working[header_idx + 24..header_idx + 28].copy_from_slice(&restored.to_le_bytes());
            repaired = true;
        }

        if working.len() >= header_idx + 36 {
            let n = working.len();
            let tail_val = u32::from_le_bytes(working[n - 4..n].try_into().ok()?);
            if tail_val == 0 || tail_val == 0xDEAD_BEEF {
                let len_u32 = n as u32;
                working[n - 4..n].copy_from_slice(&len_u32.to_le_bytes());
                repaired = true;
            }
        }

        let c_len_usize = c_len as usize;
        let u_len_usize = (u_len as usize).min(MAX_UNPACKED_BYTES);
        if c_len_usize > 0 && u_len_usize > 0 {
            let candidate_slice = if header_idx + 32 + c_len_usize <= working.len() {
                Some(&working[header_idx + 32..header_idx + 32 + c_len_usize])
            } else if header_idx >= c_len_usize {
                Some(&working[header_idx - c_len_usize..header_idx])
            } else {
                None
            };

            if let Some(comp) = candidate_slice {
                let decompressed = match method {
                    2..=4 => decompress_nrv2b(comp, u_len_usize).ok(),
                    5..=7 => decompress_nrv2d(comp, u_len_usize).ok(),
                    8..=10 => decompress_nrv2e(comp, u_len_usize).ok(),
                    0x7a => decompress_zlib_bounded(comp, MAX_UNPACKED_BYTES).ok(),
                    _ => decompress_nrv2b(comp, u_len_usize)
                        .ok()
                        .or_else(|| decompress_nrv2d(comp, u_len_usize).ok())
                        .or_else(|| decompress_nrv2e(comp, u_len_usize).ok())
                        .or_else(|| decompress_zlib_bounded(comp, MAX_UNPACKED_BYTES).ok()),
                };
                if let Some(buf) = decompressed {
                    if !buf.is_empty() {
                        return Some((repaired, method_name, Some(buf)));
                    }
                }
            }
        }
    }

    for &off in &upx_offsets {
        if off + 4 < working.len() {
            if let Some(zpos) = find_zlib_header(&working[off + 4..]) {
                if let Ok(buf) = decompress_zlib_bounded(&working[off + 4 + zpos..], MAX_UNPACKED_BYTES) {
                    if buf.len() >= 64 {
                        return Some((repaired, Some("ZLIB-EMBEDDED".to_string()), Some(buf)));
                    }
                }
            }
        }
    }

    Some((repaired, method_name, None))
}

#[inline]
fn next_bit_le32(src: &[u8], ip: &mut usize, bb: &mut u32, bc: &mut u32) -> Result<u32, &'static str> {
    if *bc == 0 {
        if *ip + 4 > src.len() {
            return Err("nrv: unexpected eof reading bitbuffer");
        }
        *bb = u32::from_le_bytes([src[*ip], src[*ip + 1], src[*ip + 2], src[*ip + 3]]);
        *ip += 4;
        *bc = 32;
    }
    *bc -= 1;
    let bit = (*bb >> 31) & 1;
    *bb <<= 1;
    Ok(bit)
}

/// Pure-Rust NRV2B decompressor (UPX le32 bit-stream, bounded against decompression bombs).
pub fn decompress_nrv2b(src: &[u8], expected_len: usize) -> Result<Vec<u8>, &'static str> {
    let max_out = expected_len.saturating_add(4096).min(MAX_UNPACKED_BYTES);
    let mut dst = Vec::with_capacity(expected_len.min(4 * 1024 * 1024));
    let (mut ip, mut bb, mut bc, mut last_m_off) = (0usize, 0u32, 0u32, 1u32);

    loop {
        while next_bit_le32(src, &mut ip, &mut bb, &mut bc)? == 1 {
            if ip >= src.len() {
                return Err("nrv2b: unexpected eof reading literal");
            }
            dst.push(src[ip]);
            ip += 1;
            if dst.len() > max_out {
                return Err("nrv2b: output cap exceeded");
            }
        }

        let mut m_off: u32 = 1;
        loop {
            m_off = (m_off << 1) + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
            if next_bit_le32(src, &mut ip, &mut bb, &mut bc)? == 1 {
                break;
            }
            if m_off > 0x00ff_ffff {
                return Err("nrv2b: offset overflow");
            }
        }

        if m_off == 2 {
            m_off = last_m_off;
        } else {
            if ip >= src.len() {
                return Err("nrv2b: unexpected eof reading offset byte");
            }
            m_off = ((m_off - 3) << 8) + (src[ip] as u32);
            ip += 1;
            if m_off == 0xffff_ffff {
                break;
            }
            m_off += 1;
            last_m_off = m_off;
        }

        let mut m_len = next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
        m_len = (m_len << 1) + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
        if m_len == 0 {
            m_len = 1;
            loop {
                m_len = (m_len << 1) + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
                if next_bit_le32(src, &mut ip, &mut bb, &mut bc)? == 1 {
                    break;
                }
                if m_len > 0x00ff_ffff {
                    return Err("nrv2b: length overflow");
                }
            }
            m_len += 2;
        }
        if m_off > 0xd00 {
            m_len += 1;
        }
        m_len += 1;

        copy_backref(&mut dst, m_off as usize, m_len as usize, max_out)?;
    }

    Ok(dst)
}

/// Pure-Rust NRV2D decompressor (UPX le32 bit-stream).
pub fn decompress_nrv2d(src: &[u8], expected_len: usize) -> Result<Vec<u8>, &'static str> {
    let max_out = expected_len.saturating_add(4096).min(MAX_UNPACKED_BYTES);
    let mut dst = Vec::with_capacity(expected_len.min(4 * 1024 * 1024));
    let (mut ip, mut bb, mut bc, mut last_m_off) = (0usize, 0u32, 0u32, 1u32);

    loop {
        while next_bit_le32(src, &mut ip, &mut bb, &mut bc)? == 1 {
            if ip >= src.len() {
                return Err("nrv2d: unexpected eof reading literal");
            }
            dst.push(src[ip]);
            ip += 1;
            if dst.len() > max_out {
                return Err("nrv2d: output cap exceeded");
            }
        }

        let mut m_off: u32 = 1;
        loop {
            m_off = (m_off << 1) + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
            if next_bit_le32(src, &mut ip, &mut bb, &mut bc)? == 1 {
                break;
            }
            m_off = ((m_off - 1) << 1) + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
            if m_off > 0x00ff_ffff {
                return Err("nrv2d: offset overflow");
            }
        }

        let mut m_len: u32;
        if m_off == 2 {
            m_off = last_m_off;
            m_len = next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
        } else {
            if ip >= src.len() {
                return Err("nrv2d: unexpected eof reading offset byte");
            }
            m_off = ((m_off - 3) << 8) + (src[ip] as u32);
            ip += 1;
            if m_off == 0xffff_ffff {
                break;
            }
            m_len = (m_off ^ 1) & 1;
            m_off >>= 1;
            m_off += 1;
            last_m_off = m_off;
        }

        m_len = (m_len << 1) + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
        if m_len == 0 {
            m_len = 1;
            loop {
                m_len = (m_len << 1) + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
                if next_bit_le32(src, &mut ip, &mut bb, &mut bc)? == 1 {
                    break;
                }
                if m_len > 0x00ff_ffff {
                    return Err("nrv2d: length overflow");
                }
            }
            m_len += 2;
        }
        if m_off > 0x500 {
            m_len += 1;
        }
        m_len += 1;

        copy_backref(&mut dst, m_off as usize, m_len as usize, max_out)?;
    }

    Ok(dst)
}

/// Pure-Rust NRV2E decompressor (UPX le32 bit-stream).
pub fn decompress_nrv2e(src: &[u8], expected_len: usize) -> Result<Vec<u8>, &'static str> {
    let max_out = expected_len.saturating_add(4096).min(MAX_UNPACKED_BYTES);
    let mut dst = Vec::with_capacity(expected_len.min(4 * 1024 * 1024));
    let (mut ip, mut bb, mut bc, mut last_m_off) = (0usize, 0u32, 0u32, 1u32);

    loop {
        while next_bit_le32(src, &mut ip, &mut bb, &mut bc)? == 1 {
            if ip >= src.len() {
                return Err("nrv2e: unexpected eof reading literal");
            }
            dst.push(src[ip]);
            ip += 1;
            if dst.len() > max_out {
                return Err("nrv2e: output cap exceeded");
            }
        }

        let mut m_off: u32 = 1;
        loop {
            m_off = (m_off << 1) + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
            if next_bit_le32(src, &mut ip, &mut bb, &mut bc)? == 1 {
                break;
            }
            m_off = ((m_off - 1) << 1) + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
            if m_off > 0x00ff_ffff {
                return Err("nrv2e: offset overflow");
            }
        }

        let mut m_len: u32;
        if m_off == 2 {
            m_off = last_m_off;
            m_len = next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
        } else {
            if ip >= src.len() {
                return Err("nrv2e: unexpected eof reading offset byte");
            }
            m_off = ((m_off - 3) << 8) + (src[ip] as u32);
            ip += 1;
            if m_off == 0xffff_ffff {
                break;
            }
            m_len = (m_off ^ 1) & 1;
            m_off >>= 1;
            m_off += 1;
            last_m_off = m_off;
        }

        if m_len != 0 {
            m_len = 1 + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
        } else if next_bit_le32(src, &mut ip, &mut bb, &mut bc)? == 1 {
            m_len = 3 + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
        } else {
            m_len = 1;
            loop {
                m_len = (m_len << 1) + next_bit_le32(src, &mut ip, &mut bb, &mut bc)?;
                if next_bit_le32(src, &mut ip, &mut bb, &mut bc)? == 1 {
                    break;
                }
                if m_len > 0x00ff_ffff {
                    return Err("nrv2e: length overflow");
                }
            }
            m_len += 3;
        }
        if m_off > 0x500 {
            m_len += 1;
        }
        m_len += 1;

        copy_backref(&mut dst, m_off as usize, m_len as usize, max_out)?;
    }

    Ok(dst)
}

#[inline]
fn copy_backref(
    dst: &mut Vec<u8>,
    off: usize,
    len: usize,
    max_out: usize,
) -> Result<(), &'static str> {
    if off == 0 || off > dst.len() {
        return Err("nrv: invalid back-reference");
    }
    if dst.len().saturating_add(len) > max_out {
        return Err("nrv: output cap exceeded");
    }
    for _ in 0..len {
        let b = dst[dst.len() - off];
        dst.push(b);
    }
    Ok(())
}

/// Pure-Rust NRV2B literal+EOF compressor (used in tests and sample generators).
pub fn compress_nrv2b_simple(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cur_word: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut word_pos_in_out: Option<usize> = None;

    let push_bit = |bit: u32,
                    out: &mut Vec<u8>,
                    cur_word: &mut u32,
                    bit_count: &mut u32,
                    word_pos: &mut Option<usize>| {
        if *bit_count == 0 {
            *word_pos = Some(out.len());
            out.extend_from_slice(&[0u8; 4]);
        }
        *cur_word = (*cur_word << 1) | (bit & 1);
        *bit_count += 1;
        if *bit_count == 32 {
            let pos = word_pos.unwrap();
            out[pos..pos + 4].copy_from_slice(&cur_word.to_le_bytes());
            *cur_word = 0;
            *bit_count = 0;
            *word_pos = None;
        }
    };

    for &b in input {
        push_bit(1, &mut out, &mut cur_word, &mut bit_count, &mut word_pos_in_out);
        out.push(b);
    }

    push_bit(0, &mut out, &mut cur_word, &mut bit_count, &mut word_pos_in_out);
    let target_m_off: u32 = 0x0100_0002;
    for shift in (0..24).rev() {
        let bit = (target_m_off >> shift) & 1;
        push_bit(bit, &mut out, &mut cur_word, &mut bit_count, &mut word_pos_in_out);
        let stop = if shift == 0 { 1 } else { 0 };
        push_bit(stop, &mut out, &mut cur_word, &mut bit_count, &mut word_pos_in_out);
    }
    out.push(0xff);

    if bit_count > 0 {
        let shifted = cur_word << (32 - bit_count);
        let pos = word_pos_in_out.unwrap();
        out[pos..pos + 4].copy_from_slice(&shifted.to_le_bytes());
    }
    out
}

/// Bounded zlib decompression protecting 32-bit WASM linear memory against zip/zlib bombs.
pub fn decompress_zlib_bounded(data: &[u8], max_bytes: usize) -> Result<Vec<u8>, std::io::Error> {
    let decoder = ZlibDecoder::new(data);
    let mut limited = decoder.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited.read_to_end(&mut out)?;
    if out.len() > max_bytes {
        out.truncate(max_bytes);
    }
    Ok(out)
}

/// Carve PyInstaller CArchive (`MEI\014\013\012\013\016` cookie or structural trailer fallback)
/// and extract zlib-compressed `.pyc` / `PYZ` modules.
pub fn carve_pyinstaller_carchive(data: &[u8]) -> (bool, bool, Vec<(String, Vec<u8>)>) {
    let mut carved = Vec::new();

    if let Some(cookie_pos) = rfind_subslice(data, PYINSTALLER_COOKIE) {
        if let Some(entries) = parse_carchive_from_cookie(data, cookie_pos) {
            carved.extend(entries);
            return (true, false, carved);
        }
        carved.extend(carve_pyz_streams(data));
        return (true, false, carved);
    }

    let has_pyz = find_subslice(data, b"PYZ\x00").is_some();
    let has_structural_trailer = detect_structural_carchive_trailer(data);
    if has_pyz || has_structural_trailer {
        carved.extend(carve_pyz_streams(data));
        return (true, true, carved);
    }

    (false, false, carved)
}

fn parse_carchive_from_cookie(data: &[u8], cookie_pos: usize) -> Option<Vec<(String, Vec<u8>)>> {
    if cookie_pos + 24 > data.len() {
        return None;
    }
    let pkg_len = u32::from_be_bytes(data[cookie_pos + 8..cookie_pos + 12].try_into().ok()?) as usize;
    let toc_offset = u32::from_be_bytes(data[cookie_pos + 12..cookie_pos + 16].try_into().ok()?) as usize;
    let toc_len = u32::from_be_bytes(data[cookie_pos + 16..cookie_pos + 20].try_into().ok()?) as usize;

    let cookie_size = if cookie_pos + 88 <= data.len() { 88 } else { 24 };
    let pkg_end = cookie_pos + cookie_size;
    if pkg_len == 0 || pkg_len > pkg_end || toc_offset + toc_len > pkg_len {
        return None;
    }
    let pkg_start = pkg_end - pkg_len;
    let toc_start = pkg_start + toc_offset;
    let toc_end = toc_start + toc_len;
    if toc_end > data.len() {
        return None;
    }

    let mut out = Vec::new();
    let mut cur = toc_start;
    while cur + 18 <= toc_end && out.len() < 128 {
        let entry_len = u32::from_be_bytes(data[cur..cur + 4].try_into().ok()?) as usize;
        if entry_len < 18 || cur + entry_len > toc_end {
            break;
        }
        let entry_pos = u32::from_be_bytes(data[cur + 4..cur + 8].try_into().ok()?) as usize;
        let comp_len = u32::from_be_bytes(data[cur + 8..cur + 12].try_into().ok()?) as usize;
        let comp_flag = data[cur + 16];
        let type_code = data[cur + 17];
        let raw_name = &data[cur + 18..cur + entry_len];
        let name = raw_name
            .split(|&b| b == 0)
            .next()
            .map(|s| String::from_utf8_lossy(s).to_string())
            .unwrap_or_else(|| "unnamed".to_string());

        let abs_pos = pkg_start + entry_pos;
        if abs_pos + comp_len <= data.len() {
            let raw_entry = &data[abs_pos..abs_pos + comp_len];
            let payload = if comp_flag != 0 {
                decompress_zlib_bounded(raw_entry, 4 * 1024 * 1024)
                    .unwrap_or_else(|_| raw_entry.to_vec())
            } else {
                raw_entry.to_vec()
            };
            if type_code == b'z' || payload.starts_with(b"PYZ\x00") {
                out.extend(carve_pyz_streams(&payload));
            } else if matches!(type_code, b's' | b'm' | b'M') {
                out.push((name, payload));
            }
        }
        cur += entry_len;
    }

    Some(out)
}

fn detect_structural_carchive_trailer(data: &[u8]) -> bool {
    if data.len() < 88 {
        return false;
    }
    let tail_start = data.len().saturating_sub(256);
    for off in tail_start..=data.len() - 24 {
        let pkg_len = u32::from_be_bytes([data[off + 8], data[off + 9], data[off + 10], data[off + 11]]) as usize;
        let toc_off = u32::from_be_bytes([data[off + 12], data[off + 13], data[off + 14], data[off + 15]]) as usize;
        let toc_len = u32::from_be_bytes([data[off + 16], data[off + 17], data[off + 18], data[off + 19]]) as usize;
        let pyvers = u32::from_be_bytes([data[off + 20], data[off + 21], data[off + 22], data[off + 23]]);
        if (306..=315).contains(&pyvers)
            && pkg_len >= 64
            && pkg_len <= data.len()
            && toc_len >= 18
            && toc_off + toc_len <= pkg_len
        {
            return true;
        }
    }
    false
}

fn carve_pyz_streams(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut results = Vec::new();
    let mut pos = 0;
    let mut idx = 0usize;
    while pos + 2 < data.len() && results.len() < 64 {
        if let Some(rel) = find_zlib_header(&data[pos..]) {
            let start = pos + rel;
            if let Ok(decompressed) = decompress_zlib_bounded(&data[start..], 2 * 1024 * 1024) {
                if decompressed.len() >= 16 {
                    let looks_pyc = decompressed.starts_with(b"\xe3\x00")
                        || decompressed.starts_with(b"c\x00")
                        || decompressed
                            .windows(6)
                            .any(|w| w == b"import" || w == b"<mod" || w == b"exec");
                    if looks_pyc {
                        idx += 1;
                        results.push((format!("pyz_module_{idx}.pyc"), decompressed));
                    }
                }
            }
            pos = start + 2;
        } else {
            break;
        }
    }
    results
}

fn find_zlib_header(data: &[u8]) -> Option<usize> {
    data.windows(2)
        .position(|w| w[0] == 0x78 && matches!(w[1], 0x01 | 0x5e | 0x9c | 0xda))
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || needle.len() > haystack.len() {
        return 0;
    }
    let mut count = 0;
    let mut pos = 0;
    while let Some(rel) = find_subslice(&haystack[pos..], needle) {
        count += 1;
        pos += rel + needle.len();
    }
    count
}
