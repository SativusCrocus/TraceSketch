use crate::entropy_unpack::find_subslice;
use crate::schema::{
    sanitize_pii_string, sha256_hex, BinaryDnaReport, BinaryHardening, PeRichHeader, PeRichItem,
};
use goblin::elf::Elf;
use goblin::mach::load_command::CommandVariant;
use goblin::mach::Mach;
use goblin::pe::PE;
use std::collections::BTreeSet;

fn is_macho_magic(data: &[u8]) -> bool {
    data.len() >= 4
        && matches!(
            &data[0..4],
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
        )
}

/// Extract raw section slices `(name, bytes)` from PE/ELF/Mach-O binaries for per-section entropy.
pub fn extract_section_slices(data: &[u8]) -> Vec<(String, &[u8])> {
    let mut out = Vec::new();
    if data.len() >= 2 && &data[0..2] == b"MZ" {
        if let Ok(pe) = PE::parse(data) {
            for sec in &pe.sections {
                let name = String::from_utf8_lossy(&sec.name)
                    .trim_end_matches('\0')
                    .to_string();
                let start = sec.pointer_to_raw_data as usize;
                let size = sec.size_of_raw_data as usize;
                if start < data.len() {
                    let end = (start + size).min(data.len());
                    out.push((name, &data[start..end]));
                }
            }
        }
    } else if data.len() >= 4 && &data[0..4] == b"\x7fELF" {
        if let Ok(elf) = Elf::parse(data) {
            for sh in &elf.section_headers {
                if sh.sh_size == 0 || sh.sh_type == goblin::elf::section_header::SHT_NOBITS {
                    continue;
                }
                let name = elf
                    .shdr_strtab
                    .get_at(sh.sh_name)
                    .unwrap_or("unnamed")
                    .to_string();
                let start = sh.sh_offset as usize;
                let size = sh.sh_size as usize;
                if start < data.len() {
                    let end = (start + size).min(data.len());
                    out.push((name, &data[start..end]));
                }
            }
        }
    } else if is_macho_magic(data) {
        if let Ok(Mach::Binary(macho)) = Mach::parse(data) {
            for seg in &macho.segments {
                if let Ok(sections) = seg.sections() {
                    for (sec, slice) in sections {
                        let name = sec.name().unwrap_or("unnamed").to_string();
                        out.push((name, slice));
                    }
                }
            }
        }
    }
    out
}

/// Parse PE, ELF, or Mach-O binary DNA, hardening posture, IOCs, Go `.gopclntab`, and Rust provenance.
pub fn analyze_binary_dna(data: &[u8], sanitize_pii: bool) -> BinaryDnaReport {
    let mut report = BinaryDnaReport::default();
    let mut imports_set = BTreeSet::new();
    let mut traits_set = BTreeSet::new();
    let mut parsed_known = false;

    if data.len() >= 2 && &data[0..2] == b"MZ" {
        if let Ok(pe) = PE::parse(data) {
            parsed_known = true;
            report.format = "PE".to_string();
            report.architecture = if pe.is_64 {
                "x86_64".to_string()
            } else {
                "x86".to_string()
            };
            report.section_count = pe.sections.len();
            report.pe_timestamp = Some(pe.header.coff_header.time_date_stamp);

            let mut imphash_tokens = Vec::new();
            for imp in &pe.imports {
                let dll_l = imp.dll.to_ascii_lowercase();
                let dll_stem = dll_l
                    .trim_end_matches(".dll")
                    .trim_end_matches(".sys")
                    .trim_end_matches(".ocx");
                imphash_tokens.push(format!("{dll_stem}.{}", imp.name.to_ascii_lowercase()));
                imports_set.insert(format!("{dll_l}!{}", imp.name));
            }
            if !imphash_tokens.is_empty() {
                let joined = imphash_tokens.join(",");
                report.import_table_sha256 = Some(sha256_hex(joined.as_bytes())[..16].to_string());
            }

            if let Some(opt) = pe.header.optional_header {
                let dc = opt.windows_fields.dll_characteristics;
                let aslr = (dc & 0x0040) != 0;
                let dep = (dc & 0x0100) != 0;
                let cfg = (dc & 0x4000) != 0;
                let signed = opt
                    .data_directories
                    .get_certificate_table()
                    .map(|d| d.size > 0)
                    .unwrap_or(false);
                report.hardening = BinaryHardening {
                    pie_or_aslr: Some(aslr),
                    nx_or_dep: Some(dep),
                    cfg_or_relro: Some(if cfg { "CFG" } else { "NO_CFG" }.to_string()),
                    code_signed: Some(signed),
                };
            }

            if let Some(debug) = &pe.debug_data {
                if let Some(cv) = &debug.codeview_pdb70_debug_info {
                    let raw_pdb = String::from_utf8_lossy(cv.filename)
                        .trim_end_matches('\0')
                        .to_string();
                    if !raw_pdb.is_empty() {
                        report.pe_pdb_path = Some(if sanitize_pii {
                            sanitize_pii_string(&raw_pdb)
                        } else {
                            raw_pdb
                        });
                    }
                }
            }

            if let Some(rich) = parse_pe_rich_header(data) {
                traits_set.insert(format!("pe_rich:{}", &rich.rich_hash_sha256[..16]));
                for item in &rich.proditems {
                    traits_set.insert(format!("msvc_prod:{}:{}", item.prod_id, item.build_number));
                }
                report.pe_rich_header = Some(rich);
            }
        }
    } else if data.len() >= 4 && &data[0..4] == b"\x7fELF" {
        if let Ok(elf) = Elf::parse(data) {
            parsed_known = true;
            report.format = "ELF".to_string();
            report.architecture = if elf.is_64 {
                "x86_64/arm64".to_string()
            } else {
                "32-bit".to_string()
            };
            report.section_count = elf.section_headers.len();
            report.elf_interpreter = elf.interpreter.map(|s| s.to_string());

            let is_pie = elf.header.e_type == goblin::elf::header::ET_DYN;
            let mut has_nx = None;
            let mut has_relro = false;
            for ph in &elf.program_headers {
                if ph.p_type == goblin::elf::program_header::PT_GNU_STACK {
                    has_nx = Some((ph.p_flags & goblin::elf::program_header::PF_X) == 0);
                } else if ph.p_type == goblin::elf::program_header::PT_GNU_RELRO {
                    has_relro = true;
                }
            }
            let bind_now = elf
                .dynamic
                .as_ref()
                .map(|d| (d.info.flags & goblin::elf::dynamic::DF_BIND_NOW) != 0)
                .unwrap_or(false);
            report.hardening = BinaryHardening {
                pie_or_aslr: Some(is_pie),
                nx_or_dep: has_nx,
                cfg_or_relro: Some(match (has_relro, bind_now) {
                    (true, true) => "FULL_RELRO".to_string(),
                    (true, false) => "PARTIAL_RELRO".to_string(),
                    _ => "NO_RELRO".to_string(),
                }),
                code_signed: None,
            };

            for sym in &elf.dynsyms {
                if sym.is_import() {
                    if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                        if !name.is_empty() {
                            imports_set.insert(name.to_string());
                        }
                    }
                }
            }
            for lib in &elf.libraries {
                imports_set.insert(format!("lib:{}", lib));
            }
            if !imports_set.is_empty() {
                let joined = imports_set.iter().cloned().collect::<Vec<_>>().join(",");
                report.import_table_sha256 = Some(sha256_hex(joined.as_bytes())[..16].to_string());
            }

            for sh in &elf.section_headers {
                let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("");
                let start = sh.sh_offset as usize;
                let end = (start + sh.sh_size as usize).min(data.len());
                if start >= data.len() {
                    continue;
                }
                let slice = &data[start..end];
                if name == ".note.gnu.build-id" {
                    if let Some(bid) = parse_elf_gnu_build_id(slice) {
                        traits_set.insert(format!("elf_build_id:{}", &bid[..bid.len().min(16)]));
                        report.elf_build_id = Some(bid);
                    }
                } else if name == ".comment" {
                    let comment = extract_ascii_joined(slice);
                    if !comment.is_empty() {
                        let clean = if sanitize_pii {
                            sanitize_pii_string(&comment)
                        } else {
                            comment
                        };
                        traits_set.insert(format!("elf_comment:{}", clean));
                        report.elf_comment = Some(clean);
                    }
                }
            }
            if report.elf_build_id.is_none() {
                if let Some(notes) = elf.iter_note_sections(data, Some(".note.gnu.build-id")) {
                    for note in notes.flatten() {
                        if note.n_type == goblin::elf::note::NT_GNU_BUILD_ID {
                            let hex = bytes_to_hex(note.desc);
                            traits_set.insert(format!("elf_build_id:{}", &hex[..hex.len().min(16)]));
                            report.elf_build_id = Some(hex);
                            break;
                        }
                    }
                }
            }
        }
    } else if is_macho_magic(data) {
        if let Ok(Mach::Binary(macho)) = Mach::parse(data) {
            parsed_known = true;
            report.format = "Mach-O".to_string();
            report.architecture = if macho.is_64 {
                "macho64".to_string()
            } else {
                "macho32".to_string()
            };
            let mut sec_count = 0usize;
            for seg in &macho.segments {
                sec_count += seg.nsects as usize;
            }
            report.section_count = sec_count;
            for lib in &macho.libs {
                if *lib != "SELF_LIBRARY" {
                    imports_set.insert(lib.to_string());
                }
            }
            if let Ok(imps) = macho.imports() {
                for imp in imps {
                    imports_set.insert(format!("{}!{}", imp.dylib, imp.name));
                }
            }
            if !imports_set.is_empty() {
                let joined = imports_set.iter().cloned().collect::<Vec<_>>().join(",");
                report.import_table_sha256 = Some(sha256_hex(joined.as_bytes())[..16].to_string());
            }

            let is_pie = (macho.header.flags & 0x0020_0000) != 0; // MH_PIE
            let mut has_codesig = false;
            for lc in &macho.load_commands {
                match &lc.command {
                    CommandVariant::Uuid(u) => {
                        let uuid_str = format_uuid(&u.uuid);
                        traits_set.insert(format!("macho_uuid:{}", &uuid_str[..18]));
                        report.macho_uuid = Some(uuid_str);
                    }
                    CommandVariant::BuildVersion(bv) => {
                        let plat = match bv.platform {
                            1 => "macOS",
                            2 => "iOS",
                            3 => "tvOS",
                            4 => "watchOS",
                            _ => "other",
                        };
                        let minos = format!(
                            "{}.{}.{}",
                            (bv.minos >> 16) & 0xffff,
                            (bv.minos >> 8) & 0xff,
                            bv.minos & 0xff
                        );
                        let sdk = format!(
                            "{}.{}.{}",
                            (bv.sdk >> 16) & 0xffff,
                            (bv.sdk >> 8) & 0xff,
                            bv.sdk & 0xff
                        );
                        let summary = format!("platform={plat} minos={minos} sdk={sdk}");
                        traits_set.insert(format!("macho_build:{plat}:{sdk}"));
                        report.macho_build_version = Some(summary);
                    }
                    CommandVariant::CodeSignature(_) => {
                        has_codesig = true;
                    }
                    _ => {}
                }
            }
            report.hardening = BinaryHardening {
                pie_or_aslr: Some(is_pie),
                nx_or_dep: Some(true),
                cfg_or_relro: None,
                code_signed: Some(has_codesig),
            };
        }
    }

    if !parsed_known {
        report.format = "RAW_BINARY".to_string();
        report.architecture = "unknown".to_string();
        if let Some(rich) = parse_pe_rich_header(data) {
            report.format = "PE_PARTIAL".to_string();
            traits_set.insert(format!("pe_rich:{}", &rich.rich_hash_sha256[..16]));
            report.pe_rich_header = Some(rich);
        }
    }

    // Stripped Go `.gopclntab` PC line-table recovery
    let go_info = recover_go_pclntab(data);
    if go_info.detected {
        report.go_pclntab_detected = true;
        report.go_version_hint = go_info.version_hint.clone();
        report.go_recovered_packages = go_info.packages.clone();
        report.go_recovered_functions = go_info.functions.clone();
        traits_set.insert(format!(
            "toolchain:go:{}",
            go_info.version_hint.unwrap_or_else(|| "unknown".to_string())
        ));
        for pkg in &go_info.packages {
            imports_set.insert(format!("go:{}", pkg));
        }
    }

    // Rust `$HOME/.cargo/registry/src/` panic path & `-Cmetadata` leak recovery
    let rust_info = extract_rust_provenance(data);
    if rust_info.detected {
        report.rust_detected = true;
        report.rust_crate_leaks = rust_info.crates.clone();
        report.rust_metadata_hashes = rust_info.metadata_hashes.clone();
        traits_set.insert("toolchain:rust".to_string());
        for c in &rust_info.crates {
            imports_set.insert(format!("crate:{}", c));
        }
    }

    // Single-pass PII-sanitized IOC extraction (URLs, persistence keys, raw IPv4s)
    report.extracted_iocs = extract_binary_iocs(data, sanitize_pii);
    report.imports = imports_set.into_iter().take(256).collect();
    report.toolchain_traits = traits_set.into_iter().collect();
    report
}

/// Parse Windows PE Rich Header (`DanS` .. `Rich` + 4-byte XOR key) and verify rotate-left XOR checksum.
pub fn parse_pe_rich_header(data: &[u8]) -> Option<PeRichHeader> {
    if data.len() < 0x88 || &data[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(data[0x3c..0x40].try_into().ok()?) as usize;
    let search_end = e_lfanew.min(data.len()).min(4096);
    if search_end <= 0x80 {
        return None;
    }
    let stub = &data[0x80..search_end];
    let rich_rel = find_subslice(stub, b"Rich")?;
    let rich_pos = 0x80 + rich_rel;
    if rich_pos + 8 > data.len() {
        return None;
    }
    let xor_key = u32::from_le_bytes(data[rich_pos + 4..rich_pos + 8].try_into().ok()?);

    let dans_magic = u32::from_le_bytes(*b"DanS");
    let mut dans_pos = None;
    let mut cur = rich_pos;
    while cur >= 0x84 {
        cur -= 4;
        let val = u32::from_le_bytes(data[cur..cur + 4].try_into().ok()?) ^ xor_key;
        if val == dans_magic {
            dans_pos = Some(cur);
            break;
        }
    }
    let dans_pos = dans_pos?;
    if rich_pos < dans_pos + 16 {
        return None;
    }

    let mut decrypted = Vec::with_capacity(rich_pos - dans_pos);
    for chunk in data[dans_pos..rich_pos].chunks_exact(4) {
        let word = u32::from_le_bytes(chunk.try_into().ok()?) ^ xor_key;
        decrypted.extend_from_slice(&word.to_le_bytes());
    }

    let mut proditems = Vec::new();
    for pair in decrypted[16..].chunks_exact(8) {
        let comp_id = u32::from_le_bytes(pair[0..4].try_into().ok()?);
        let count = u32::from_le_bytes(pair[4..8].try_into().ok()?);
        let build_number = (comp_id & 0xffff) as u16;
        let prod_id = ((comp_id >> 16) & 0xffff) as u16;
        if comp_id != 0 || count != 0 {
            proditems.push(PeRichItem {
                prod_id,
                build_number,
                count,
            });
        }
    }

    let mut checksum: u32 = dans_pos as u32;
    for (i, &b) in data[..dans_pos].iter().enumerate() {
        if (0x3c..0x40).contains(&i) {
            continue;
        }
        checksum = checksum.wrapping_add((b as u32).rotate_left((i & 31) as u32));
    }
    for item in &proditems {
        let comp_id = ((item.prod_id as u32) << 16) | (item.build_number as u32);
        checksum = checksum.wrapping_add(comp_id.rotate_left(item.count & 31));
    }

    Some(PeRichHeader {
        xor_key: format!("0x{:08x}", xor_key),
        checksum_valid: checksum == xor_key,
        rich_hash_sha256: sha256_hex(&decrypted),
        proditems,
    })
}

fn parse_elf_gnu_build_id(note_sec: &[u8]) -> Option<String> {
    if note_sec.len() < 16 {
        return None;
    }
    let namesz = u32::from_le_bytes(note_sec[0..4].try_into().ok()?) as usize;
    let descsz = u32::from_le_bytes(note_sec[4..8].try_into().ok()?) as usize;
    let n_type = u32::from_le_bytes(note_sec[8..12].try_into().ok()?);
    if n_type != 3 || descsz == 0 {
        return None;
    }
    let name_aligned = (namesz + 3) & !3;
    let desc_start = 12 + name_aligned;
    let desc_end = desc_start + descsz;
    if desc_end > note_sec.len() {
        return None;
    }
    Some(bytes_to_hex(&note_sec[desc_start..desc_end]))
}

#[derive(Default)]
struct GoPclntabInfo {
    detected: bool,
    version_hint: Option<String>,
    packages: Vec<String>,
    functions: Vec<String>,
}

fn recover_go_pclntab(data: &[u8]) -> GoPclntabInfo {
    let mut info = GoPclntabInfo::default();
    let magics: [([u8; 4], &str); 4] = [
        ([0xf1, 0xff, 0xff, 0xff], "go1.20+"),
        ([0xf0, 0xff, 0xff, 0xff], "go1.18-1.19"),
        ([0xfa, 0xff, 0xff, 0xff], "go1.16-1.17"),
        ([0xfb, 0xff, 0xff, 0xff], "go1.2-1.15"),
    ];

    let mut pcln_pos = None;
    for (magic, ver) in magics {
        if let Some(pos) = find_subslice(data, &magic) {
            if pos + 8 <= data.len() && data[pos + 4] == 0 && data[pos + 5] == 0 {
                let min_lc = data[pos + 6];
                let ptr_size = data[pos + 7];
                if matches!(min_lc, 1 | 2 | 4) && matches!(ptr_size, 4 | 8) {
                    pcln_pos = Some((pos, ver.to_string(), ptr_size as usize));
                    break;
                }
            }
        }
    }

    let mut funcs = BTreeSet::new();
    let mut pkgs = BTreeSet::new();

    if let Some((pos, ver, ptr_size)) = pcln_pos {
        info.detected = true;
        info.version_hint = Some(ver);

        if pos + 8 + 7 * ptr_size <= data.len() && ptr_size == 8 {
            let funcname_offset = u64::from_le_bytes(
                data[pos + 8 + 3 * 8..pos + 8 + 4 * 8]
                    .try_into()
                    .unwrap_or([0; 8]),
            ) as usize;
            if funcname_offset > 0 && pos + funcname_offset < data.len() {
                let name_tab =
                    &data[pos + funcname_offset..data.len().min(pos + funcname_offset + 65536)];
                for raw in name_tab.split(|&b| b == 0).take(256) {
                    if let Ok(s) = std::str::from_utf8(raw) {
                        if is_plausible_go_symbol(s) {
                            funcs.insert(s.to_string());
                            if let Some(pkg) = go_package_from_symbol(s) {
                                pkgs.insert(pkg);
                            }
                        }
                    }
                }
            }
        }

        let scan_end = (pos + 131072).min(data.len());
        for raw in data[pos..scan_end].split(|&b| b == 0) {
            if raw.len() >= 6 && raw.len() <= 160 {
                if let Ok(s) = std::str::from_utf8(raw) {
                    if is_plausible_go_symbol(s) {
                        funcs.insert(s.to_string());
                        if let Some(pkg) = go_package_from_symbol(s) {
                            pkgs.insert(pkg);
                        }
                    }
                }
            }
        }
    }

    if let Some(gpos) = find_subslice(data, b"go1.") {
        let slice = &data[gpos..(gpos + 12).min(data.len())];
        let ver: String = slice
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'.')
            .map(|&b| b as char)
            .collect();
        if ver.len() >= 5 {
            info.version_hint = Some(ver);
            info.detected = true;
        }
    }

    info.packages = pkgs.into_iter().take(64).collect();
    info.functions = funcs.into_iter().take(128).collect();
    info
}

fn is_plausible_go_symbol(s: &str) -> bool {
    if !s.contains('.') || s.contains(' ') || s.len() < 6 {
        return false;
    }
    let valid_chars = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/.()-_*[]".contains(&b));
    if !valid_chars {
        return false;
    }
    s.starts_with("main.")
        || s.starts_with("runtime.")
        || s.starts_with("net/")
        || s.starts_with("crypto/")
        || s.starts_with("os/")
        || s.starts_with("github.com/")
        || s.starts_with("golang.org/")
        || s.starts_with("internal/")
        || s.contains("/implant")
        || s.contains("/c2")
}

fn go_package_from_symbol(sym: &str) -> Option<String> {
    let idx = sym.rfind('.')?;
    let pkg = &sym[..idx];
    if pkg.is_empty() {
        None
    } else {
        Some(pkg.to_string())
    }
}

#[derive(Default)]
struct RustProvenanceInfo {
    detected: bool,
    crates: Vec<String>,
    metadata_hashes: Vec<String>,
}

fn extract_rust_provenance(data: &[u8]) -> RustProvenanceInfo {
    let mut info = RustProvenanceInfo::default();
    let mut crates = BTreeSet::new();
    let mut meta_hashes = BTreeSet::new();

    let mut i = 0;
    while i < data.len() {
        if data[i].is_ascii_graphic() || data[i] == b' ' {
            let start = i;
            while i < data.len() && (data[i].is_ascii_graphic() || data[i] == b' ') {
                i += 1;
            }
            if i - start >= 10 {
                if let Ok(s) = std::str::from_utf8(&data[start..i]) {
                    if let Some(pos) = s.find(".cargo/registry/src/") {
                        info.detected = true;
                        let after = &s[pos + ".cargo/registry/src/".len()..];
                        let parts: Vec<&str> = after.split(['/', '\\']).collect();
                        if parts.len() >= 2 && !parts[1].is_empty() {
                            crates.insert(parts[1].to_string());
                        }
                    }
                    if s.contains("rustc/") && s.contains("/library/") {
                        info.detected = true;
                    }
                    if let Some(mpos) = s.find("-Cmetadata=") {
                        info.detected = true;
                        let val: String = s[mpos + 11..]
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                            .collect();
                        if !val.is_empty() {
                            meta_hashes.insert(val);
                        }
                    }
                    if let Some(hpos) = s.find("::h") {
                        let candidate = &s[hpos + 3..];
                        if candidate.len() >= 16
                            && candidate[..16].bytes().all(|b| b.is_ascii_hexdigit())
                        {
                            info.detected = true;
                            meta_hashes.insert(candidate[..16].to_string());
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    info.crates = crates.into_iter().take(64).collect();
    info.metadata_hashes = meta_hashes.into_iter().take(64).collect();
    info
}

fn extract_binary_iocs(data: &[u8], sanitize_pii: bool) -> Vec<String> {
    let mut iocs = BTreeSet::new();
    let mut i = 0usize;
    let limit = data.len().min(2 * 1024 * 1024);
    while i < limit && iocs.len() < 32 {
        if data[i].is_ascii_graphic() {
            let start = i;
            while i < limit && data[i].is_ascii_graphic() {
                i += 1;
            }
            if i - start >= 8 && i - start <= 180 {
                if let Ok(s) = std::str::from_utf8(&data[start..i]) {
                    if s.starts_with("http://") || s.starts_with("https://") || s.starts_with("wss://") {
                        let clean = if sanitize_pii { sanitize_pii_string(s) } else { s.to_string() };
                        iocs.insert(format!("url:{clean}"));
                    } else if s.contains("CurrentVersion\\Run")
                        || s.contains("/etc/cron")
                        || s.contains("LaunchAgents")
                        || s.contains("systemd/system")
                    {
                        iocs.insert(format!("persist:{s}"));
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    iocs.into_iter().collect()
}

fn extract_ascii_joined(slice: &[u8]) -> String {
    slice
        .split(|&b| b == 0)
        .filter_map(|part| std::str::from_utf8(part).ok())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn format_uuid(u: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
}
