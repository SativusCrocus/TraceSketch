use crate::schema::{
    sanitize_pii_string, sha256_hex, ArtifactKind, GlasswormFinding, PackageDnaReport,
    MAX_ARCHIVE_FILES, MAX_ARCHIVE_FILE_BYTES,
};
use flate2::read::GzDecoder;
use oxc_allocator::Allocator;
use oxc_ast::ast::{ArrowFunctionBody, Declaration, ExportDefaultDeclarationKind, Expression, Statement};
use oxc_parser::Parser;
use oxc_span::SourceType;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

/// Single-pass UTF-8 detector & payload decoder for 2026 Glassworm zero-width Unicode
/// variation selectors (`U+FE00`–`U+FE0F` => `0x00`..`0x0F`, `U+E0100`–`U+E01EF` => `0x10`..`0xFF`),
/// BiDi overrides, and zero-width steganography.
pub fn scan_glassworm_utf8(text: &str) -> GlasswormFinding {
    let mut finding = GlasswormFinding::default();
    let mut decoded_bytes: Vec<u8> = Vec::new();

    for (byte_idx, ch) in text.char_indices() {
        let cp = ch as u32;
        if (0xFE00..=0xFE0F).contains(&cp) {
            finding.variation_selector_count += 1;
            if decoded_bytes.len() < 4096 {
                decoded_bytes.push((cp - 0xFE00) as u8);
            }
            if finding.first_offset.is_none() {
                finding.first_offset = Some(byte_idx);
            }
        } else if (0xE0100..=0xE01EF).contains(&cp) {
            finding.supplementary_selector_count += 1;
            if decoded_bytes.len() < 4096 {
                decoded_bytes.push((0x10 + (cp - 0xE0100)) as u8);
            }
            if finding.first_offset.is_none() {
                finding.first_offset = Some(byte_idx);
            }
        } else if matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F) {
            finding.bidi_override_count += 1;
            if finding.first_offset.is_none() {
                finding.first_offset = Some(byte_idx);
            }
        } else if matches!(cp, 0x200B..=0x200D) {
            finding.zero_width_count += 1;
            if finding.first_offset.is_none() {
                finding.first_offset = Some(byte_idx);
            }
        }
    }

    let selector_total = finding.variation_selector_count + finding.supplementary_selector_count;
    // FE0E and FE0F select text/emoji presentation. Keep counts but do
    // not interpret ordinary presentation choices as encoded payloads.
    if decoded_bytes.iter().all(|b| matches!(b, 14 | 15)) && finding.supplementary_selector_count == 0 {
        finding.flagged = finding.bidi_override_count > 0;
        return finding;
    }
    finding.hidden_payload_hint_bytes = selector_total;
    finding.flagged = selector_total >= 4 || finding.bidi_override_count > 0;

    if decoded_bytes.len() >= 4 {
        let printable_count = decoded_bytes
            .iter()
            .filter(|&&b| b.is_ascii_graphic() || b == b' ' || b == b'\n' || b == b'\t')
            .count();
        if printable_count * 100 / decoded_bytes.len() >= 70 {
            let preview_raw = String::from_utf8_lossy(&decoded_bytes[..decoded_bytes.len().min(160)]);
            finding.decoded_payload_preview = Some(sanitize_pii_string(&preview_raw));
        } else {
            let hex: String = decoded_bytes
                .iter()
                .take(24)
                .map(|b| format!("{:02x}", b))
                .collect();
            finding.decoded_payload_preview = Some(format!("hex:{hex}"));
        }
    }

    finding
}

fn merge_glassworm(dst: &mut GlasswormFinding, src: &GlasswormFinding, path: &str) {
    dst.variation_selector_count += src.variation_selector_count;
    dst.supplementary_selector_count += src.supplementary_selector_count;
    dst.bidi_override_count += src.bidi_override_count;
    dst.zero_width_count += src.zero_width_count;
    dst.hidden_payload_hint_bytes += src.hidden_payload_hint_bytes;
    if dst.first_offset.is_none() {
        dst.first_offset = src.first_offset;
    }
    if dst.decoded_payload_preview.is_none() && src.decoded_payload_preview.is_some() {
        dst.decoded_payload_preview = src.decoded_payload_preview.clone();
    }
    if src.flagged {
        dst.flagged = true;
        if dst.affected_files.len() < 16 {
            dst.affected_files.push(path.to_string());
        }
    }
}

/// Analyze npm, PyPI, Cargo packages (`.tgz`, `.tar.gz`, `.crate`, `.whl`, `.zip`)
/// or standalone JS/TS/Python files plus any carved PyInstaller `.pyc` blobs.
pub fn analyze_package_dna(
    data: &[u8],
    kind: ArtifactKind,
    filename: &str,
    carved_pyc_blobs: &[(String, Vec<u8>)],
) -> PackageDnaReport {
    let mut report = PackageDnaReport {
        ecosystem: match kind {
            ArtifactKind::NpmPackage | ArtifactKind::JavaScript => "npm/js".to_string(),
            ArtifactKind::PyPiPackage | ArtifactKind::Python => "pypi/python".to_string(),
            ArtifactKind::CargoCrate => "cargo/rust".to_string(),
            _ => "embedded-script".to_string(),
        },
        ..Default::default()
    };

    let mut files: Vec<(String, Vec<u8>)> = Vec::new();

    if is_gzip(data) {
        if let Some(tar_bytes) = gunzip_bounded(data, MAX_ARCHIVE_FILE_BYTES * 4) {
            files.extend(extract_ustar_entries(&tar_bytes));
        }
    } else if is_zip(data) {
        files.extend(extract_zip_entries(data));
    } else if matches!(kind, ArtifactKind::JavaScript | ArtifactKind::Python)
        || filename.ends_with(".js")
        || filename.ends_with(".ts")
        || filename.ends_with(".mjs")
        || filename.ends_with(".cjs")
        || filename.ends_with(".py")
        || filename.ends_with("package.json")
        || filename.ends_with("Cargo.toml")
    {
        files.push((filename.to_string(), data.to_vec()));
    }

    let mut pyc_versions = BTreeSet::new();
    for (name, blob) in carved_pyc_blobs {
        report.python_bytecode_modules.push(name.clone());
        if let Some(v) = detect_pyc_version(blob) {
            pyc_versions.insert(v);
        }
        inspect_python_bytecode(blob, &mut report);
    }

    let mut js_sinks = BTreeSet::new();
    let mut py_imports = BTreeSet::new();
    let mut py_sinks = BTreeSet::new();
    let mut deps = BTreeSet::new();
    let mut susp_hooks = BTreeSet::new();

    for (path, content) in &files {
        let lower = path.to_ascii_lowercase();

        if let Ok(text) = std::str::from_utf8(content) {
            if text.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}').is_empty()
                || text.contains('\0') {
                continue;
            }

            if lower.ends_with("package.json") {
                if !matches!(serde_json::from_str::<serde_json::Value>(text), Ok(serde_json::Value::Object(_))) {
                    continue;
                }
                report.ecosystem = "npm/js".to_string();
                inspect_package_json(text, &mut report, &mut deps, &mut susp_hooks);
            } else if lower.ends_with("cargo.toml") {
                report.ecosystem = "cargo/rust".to_string();
                inspect_cargo_toml(text, &mut report, &mut deps);
            } else if lower.ends_with("build.rs") {
                report.ecosystem = "cargo/rust".to_string();
                inspect_build_rs(text, &mut report.lifecycle_hooks, &mut susp_hooks);
            } else if lower.ends_with("setup.py") {
                report.ecosystem = "pypi/python".to_string();
                inspect_setup_py(text, &mut report.lifecycle_hooks, &mut susp_hooks);
                inspect_python_source(text, &mut py_imports, &mut py_sinks);
            } else if lower.ends_with("pyproject.toml") {
                report.ecosystem = "pypi/python".to_string();
                inspect_pyproject_toml(text, &mut report, &mut deps);
            } else if lower.ends_with(".js")
                || lower.ends_with(".mjs")
                || lower.ends_with(".cjs")
                || lower.ends_with(".ts")
                || lower.ends_with(".tsx")
            {
                let Some((cfg_hash, sinks)) = parse_js(text, path) else { continue; };
                report.js_cfg_topology_hashes.insert(path.clone(), cfg_hash);
                for s in sinks {
                    js_sinks.insert(s);
                }
            } else if lower.ends_with(".py") {
                inspect_python_source(text, &mut py_imports, &mut py_sinks);
            }
            report.files_inspected += 1;
            merge_glassworm(&mut report.glassworm, &scan_glassworm_utf8(text), path);
        } else if lower.ends_with(".pyc") && detect_pyc_version(content).is_some() {
            report.files_inspected += 1;
            report.python_bytecode_modules.push(path.clone());
            if let Some(v) = detect_pyc_version(content) {
                pyc_versions.insert(v);
            }
            inspect_python_bytecode(content, &mut report);
        }
    }

    report.python_bytecode_versions = pyc_versions.into_iter().collect();
    report.js_ast_sinks = js_sinks.into_iter().collect();
    for i in py_imports {
        if !report.python_ast_imports.contains(&i) {
            report.python_ast_imports.push(i);
        }
    }
    for s in py_sinks {
        if !report.python_ast_sinks.contains(&s) {
            report.python_ast_sinks.push(s);
        }
    }
    report.dependencies = deps.into_iter().collect();
    report.suspicious_hooks = susp_hooks.into_iter().collect();
    report
}

fn detect_pyc_version(blob: &[u8]) -> Option<String> {
    if blob.len() < 4 || blob[2] != 0x0d || blob[3] != 0x0a {
        return None;
    }
    let magic = u16::from_le_bytes([blob[0], blob[1]]);
    let ver = match magic {
        3413 => "Python 3.8",
        3425 => "Python 3.9",
        3439 => "Python 3.10",
        3495 => "Python 3.11",
        3531 => "Python 3.12",
        3571 => "Python 3.13",
        3600..=3650 => "Python 3.14",
        _ => return None,
    };
    Some(ver.to_string())
}

/// Parse JS/TS with `oxc_parser` and compute a deterministic Control Flow Graph (CFG)
/// topology hash + dangerous AST sink list.
pub fn compute_js_cfg_topology_oxc(source: &str, filename: &str) -> (String, Vec<String>) {
    parse_js(source, filename).unwrap_or_default()
}

fn parse_js(source: &str, filename: &str) -> Option<(String, Vec<String>)> {
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(filename).unwrap_or_else(|_| SourceType::mjs());
    let parsed = Parser::new(&allocator, source, source_type).parse();

    if parsed.fatal_error || !parsed.diagnostics.is_empty() {
        return None;
    }
    let mut cfg_tokens: Vec<&'static str> = Vec::new();
    let mut sinks = BTreeSet::new();

    for stmt in &parsed.program.body {
        walk_stmt_cfg(stmt, &mut cfg_tokens, &mut sinks);
    }

    let joined = cfg_tokens.join(">");
    let hash = sha256_hex(joined.as_bytes());
    Some((hash[..16].to_string(), sinks.into_iter().collect()))
}

fn walk_stmt_cfg(stmt: &Statement<'_>, tokens: &mut Vec<&'static str>, sinks: &mut BTreeSet<String>) {
    match stmt {
        Statement::BlockStatement(b) => {
            tokens.push("BLK");
            for s in &b.body {
                walk_stmt_cfg(s, tokens, sinks);
            }
            tokens.push("EBLK");
        }
        Statement::IfStatement(if_s) => {
            tokens.push("IF");
            walk_expr_cfg(&if_s.test, tokens, sinks);
            walk_stmt_cfg(&if_s.consequent, tokens, sinks);
            if let Some(alt) = &if_s.alternate {
                tokens.push("ELSE");
                walk_stmt_cfg(alt, tokens, sinks);
            }
        }
        Statement::ForStatement(f) => {
            tokens.push("FOR");
            walk_stmt_cfg(&f.body, tokens, sinks);
        }
        Statement::ForInStatement(f) => {
            tokens.push("FORIN");
            walk_stmt_cfg(&f.body, tokens, sinks);
        }
        Statement::ForOfStatement(f) => {
            tokens.push("FOROF");
            walk_stmt_cfg(&f.body, tokens, sinks);
        }
        Statement::WhileStatement(w) => {
            tokens.push("WHILE");
            walk_expr_cfg(&w.test, tokens, sinks);
            walk_stmt_cfg(&w.body, tokens, sinks);
        }
        Statement::TryStatement(t) => {
            tokens.push("TRY");
            for s in &t.block.body {
                walk_stmt_cfg(s, tokens, sinks);
            }
            if let Some(h) = &t.handler {
                tokens.push("CATCH");
                for s in &h.body.body {
                    walk_stmt_cfg(s, tokens, sinks);
                }
            }
            if let Some(f) = &t.finalizer {
                tokens.push("FIN");
                for s in &f.body {
                    walk_stmt_cfg(s, tokens, sinks);
                }
            }
        }
        Statement::SwitchStatement(sw) => {
            tokens.push("SWITCH");
            for c in &sw.cases {
                tokens.push("CASE");
                for s in &c.consequent {
                    walk_stmt_cfg(s, tokens, sinks);
                }
            }
        }
        Statement::ReturnStatement(r) => {
            tokens.push("RET");
            if let Some(arg) = &r.argument {
                walk_expr_cfg(arg, tokens, sinks);
            }
        }
        Statement::ThrowStatement(t) => {
            tokens.push("THROW");
            walk_expr_cfg(&t.argument, tokens, sinks);
        }
        Statement::ExpressionStatement(e) => {
            tokens.push("EXPR");
            walk_expr_cfg(&e.expression, tokens, sinks);
        }
        Statement::FunctionDeclaration(f) => {
            tokens.push(if f.r#async { "AFN" } else { "FN" });
            if let Some(body) = &f.body {
                for s in &body.statements {
                    walk_stmt_cfg(s, tokens, sinks);
                }
            }
        }
        Statement::VariableDeclaration(v) => {
            tokens.push("VAR");
            for d in &v.declarations {
                if let Some(init) = &d.init {
                    walk_expr_cfg(init, tokens, sinks);
                }
            }
        }
        Statement::ImportDeclaration(imp) => {
            tokens.push("IMP");
            if let Some(src) = imp.source.value.as_str() {
                if matches!(
                    src,
                    "child_process" | "node:child_process" | "vm" | "node:vm" | "net" | "http" | "https"
                ) {
                    sinks.insert(format!("import:{src}"));
                }
            }
        }
        Statement::ExportDeclaration(exp) => {
            tokens.push("EXP");
            match &exp.declaration {
                Declaration::FunctionDeclaration(f) => {
                    tokens.push(if f.r#async { "AFN" } else { "FN" });
                    if let Some(body) = &f.body {
                        for s in &body.statements {
                            walk_stmt_cfg(s, tokens, sinks);
                        }
                    }
                }
                Declaration::VariableDeclaration(v) => {
                    tokens.push("VAR");
                    for d in &v.declarations {
                        if let Some(init) = &d.init {
                            walk_expr_cfg(init, tokens, sinks);
                        }
                    }
                }
                _ => {}
            }
        }
        Statement::ExportDefaultDeclaration(exp) => {
            tokens.push("EXPD");
            match &exp.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    if let Some(body) = &f.body {
                        for s in &body.statements {
                            walk_stmt_cfg(s, tokens, sinks);
                        }
                    }
                }
                other => {
                    if let Some(expr) = other.as_expression() {
                        walk_expr_cfg(expr, tokens, sinks);
                    }
                }
            }
        }
        _ => {
            tokens.push("STMT");
        }
    }
}

fn walk_expr_cfg(expr: &Expression<'_>, tokens: &mut Vec<&'static str>, sinks: &mut BTreeSet<String>) {
    match expr {
        Expression::CallExpression(call) => {
            tokens.push("CALL");
            match &call.callee {
                Expression::Identifier(id) => {
                    let name = id.name.as_str();
                    if matches!(name, "eval" | "Function" | "require" | "fetch" | "exec" | "execSync" | "spawn") {
                        sinks.insert(format!("call:{name}"));
                    }
                }
                Expression::StaticMemberExpression(mem) => {
                    let prop = mem.property.name.as_str();
                    if matches!(
                        prop,
                        "exec" | "execSync" | "spawn" | "spawnSync" | "fromCodePoint" | "codePointAt" | "runInNewContext"
                    ) {
                        sinks.insert(format!("member:{prop}"));
                    }
                    walk_expr_cfg(&mem.object, tokens, sinks);
                }
                other => walk_expr_cfg(other, tokens, sinks),
            }
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression() {
                    walk_expr_cfg(e, tokens, sinks);
                }
            }
        }
        Expression::NewExpression(ne) => {
            tokens.push("NEW");
            if let Expression::Identifier(id) = &ne.callee {
                if id.name.as_str() == "Function" {
                    sinks.insert("new:Function".to_string());
                }
            }
        }
        Expression::ArrowFunctionExpression(af) => {
            tokens.push(if af.r#async { "AARROW" } else { "ARROW" });
            match &af.body {
                ArrowFunctionBody::FunctionBody(body) => {
                    for s in &body.statements {
                        walk_stmt_cfg(s, tokens, sinks);
                    }
                }
                other => {
                    if let Some(expr) = other.as_expression() {
                        walk_expr_cfg(expr, tokens, sinks);
                    }
                }
            }
        }
        Expression::FunctionExpression(f) => {
            tokens.push(if f.r#async { "AFNEX" } else { "FNEX" });
            if let Some(body) = &f.body {
                for s in &body.statements {
                    walk_stmt_cfg(s, tokens, sinks);
                }
            }
        }
        Expression::ConditionalExpression(c) => {
            tokens.push("TERN");
            walk_expr_cfg(&c.test, tokens, sinks);
            walk_expr_cfg(&c.consequent, tokens, sinks);
            walk_expr_cfg(&c.alternate, tokens, sinks);
        }
        Expression::AwaitExpression(a) => {
            tokens.push("AWAIT");
            walk_expr_cfg(&a.argument, tokens, sinks);
        }
        Expression::SequenceExpression(seq) => {
            for e in &seq.expressions {
                walk_expr_cfg(e, tokens, sinks);
            }
        }
        Expression::AssignmentExpression(a) => {
            walk_expr_cfg(&a.right, tokens, sinks);
        }
        Expression::BinaryExpression(b) => {
            walk_expr_cfg(&b.left, tokens, sinks);
            walk_expr_cfg(&b.right, tokens, sinks);
        }
        Expression::LogicalExpression(l) => {
            tokens.push("LOG");
            walk_expr_cfg(&l.left, tokens, sinks);
            walk_expr_cfg(&l.right, tokens, sinks);
        }
        Expression::StringLiteral(s) => {
            if let Some(val) = s.value.as_str() {
                if val == "child_process" || val == "node:child_process" {
                    sinks.insert("literal:child_process".to_string());
                }
            }
        }
        _ => {}
    }
}

fn inspect_package_json(
    text: &str,
    report: &mut PackageDnaReport,
    deps: &mut BTreeSet<String>,
    susp_hooks: &mut BTreeSet<String>,
) {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(name) = val.get("name").and_then(|v| v.as_str()) {
            report.package_name = Some(name.to_string());
        }
        if let Some(scripts) = val.get("scripts").and_then(|v| v.as_object()) {
            for hook in ["preinstall", "install", "postinstall", "prepare"] {
                if let Some(cmd) = scripts.get(hook).and_then(|v| v.as_str()) {
                    report.lifecycle_hooks.insert(hook.to_string(), cmd.to_string());
                    let lower = cmd.to_ascii_lowercase();
                    if lower.contains("curl")
                        || lower.contains("wget")
                        || lower.contains("node -e")
                        || lower.contains("powershell")
                        || lower.contains("base64")
                        || lower.contains("eval")
                        || lower.contains("bash")
                        || lower.contains("sh -c")
                        || lower.contains("index.js")
                    {
                        susp_hooks.insert(format!("npm:{hook}:{cmd}"));
                    }
                }
            }
        }
        for dep_key in ["dependencies", "devDependencies", "optionalDependencies"] {
            if let Some(obj) = val.get(dep_key).and_then(|v| v.as_object()) {
                for k in obj.keys() {
                    deps.insert(k.clone());
                }
            }
        }
    }
}

fn inspect_cargo_toml(text: &str, report: &mut PackageDnaReport, deps: &mut BTreeSet<String>) {
    let mut in_deps = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_deps = trimmed.contains("dependencies");
            continue;
        }
        if report.package_name.is_none() && trimmed.starts_with("name") {
            if let Some((_, rhs)) = trimmed.split_once('=') {
                report.package_name = Some(rhs.trim().trim_matches('"').to_string());
            }
        }
        if in_deps {
            if let Some((k, _)) = trimmed.split_once('=') {
                let dep = k.trim();
                if !dep.is_empty() && !dep.starts_with('#') {
                    deps.insert(dep.to_string());
                }
            }
        }
    }
}

fn inspect_build_rs(
    text: &str,
    hooks: &mut BTreeMap<String, String>,
    susp_hooks: &mut BTreeSet<String>,
) {
    hooks.insert("cargo:build.rs".to_string(), "present".to_string());
    for pattern in ["Command::new", "curl", "TcpStream", "std::process", "env::vars"] {
        if text.contains(pattern) {
            susp_hooks.insert(format!("cargo:build.rs:{pattern}"));
        }
    }
}

fn inspect_setup_py(
    text: &str,
    hooks: &mut BTreeMap<String, String>,
    susp_hooks: &mut BTreeSet<String>,
) {
    hooks.insert("pypi:setup.py".to_string(), "present".to_string());
    for pattern in ["cmdclass", "subprocess", "os.system", "urllib", "exec(", "eval(", "base64"] {
        if text.contains(pattern) {
            susp_hooks.insert(format!("pypi:setup.py:{pattern}"));
        }
    }
}

fn inspect_pyproject_toml(text: &str, report: &mut PackageDnaReport, deps: &mut BTreeSet<String>) {
    for line in text.lines() {
        let trimmed = line.trim();
        if report.package_name.is_none() && trimmed.starts_with("name") {
            if let Some((_, rhs)) = trimmed.split_once('=') {
                report.package_name = Some(rhs.trim().trim_matches('"').to_string());
            }
        }
        if trimmed.starts_with('"') && trimmed.contains(',') {
            let pkg = trimmed
                .trim_matches(|c| c == '"' || c == ',' || c == ' ')
                .split(['>', '<', '=', '~', '['])
                .next()
                .unwrap_or("");
            if !pkg.is_empty() {
                deps.insert(pkg.to_string());
            }
        }
    }
}

fn inspect_python_source(
    text: &str,
    imports: &mut BTreeSet<String>,
    sinks: &mut BTreeSet<String>,
) {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("import ") {
            for part in rest.split(',') {
                let mod_name = part.trim().split_whitespace().next().unwrap_or("");
                if !mod_name.is_empty() {
                    imports.insert(mod_name.to_string());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("from ") {
            let mod_name = rest.split_whitespace().next().unwrap_or("");
            if !mod_name.is_empty() {
                imports.insert(mod_name.to_string());
            }
        }
    }
    for sink in [
        "eval(",
        "exec(",
        "__import__(",
        "subprocess.",
        "os.system(",
        "ctypes.",
        "socket.",
        "urllib.request",
        "base64.b64decode",
        "marshal.loads",
    ] {
        if text.contains(sink) {
            sinks.insert(sink.trim_end_matches('(').to_string());
        }
    }
}

fn inspect_python_bytecode(blob: &[u8], report: &mut PackageDnaReport) {
    let text = String::from_utf8_lossy(blob);
    for token in [
        "subprocess",
        "ctypes",
        "urllib",
        "socket",
        "base64",
        "exec",
        "eval",
        "sqlite3",
        "keyring",
        "requests",
    ] {
        if text.contains(token) {
            if matches!(token, "exec" | "eval") {
                if !report.python_ast_sinks.contains(&token.to_string()) {
                    report.python_ast_sinks.push(token.to_string());
                }
            } else if !report.python_ast_imports.contains(&token.to_string()) {
                report.python_ast_imports.push(token.to_string());
            }
        }
    }
}

pub fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

pub fn is_zip(data: &[u8]) -> bool {
    data.len() >= 4 && &data[0..4] == b"PK\x03\x04"
}

fn gunzip_bounded(data: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let dec = GzDecoder::new(data);
    let mut limited = dec.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited.read_to_end(&mut out).ok()?;
    if out.len() > max_bytes {
        out.truncate(max_bytes);
    }
    Some(out)
}

/// Pure-Rust zero-syscall POSIX ustar + PAX extended header TAR extractor (bounded).
pub fn extract_ustar_entries(tar_bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut entries = Vec::new();
    let mut off = 0usize;
    let mut pax_path: Option<String> = None;

    while off + 512 <= tar_bytes.len() && entries.len() < MAX_ARCHIVE_FILES {
        let header = &tar_bytes[off..off + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = header[0..100].iter().position(|&b| b == 0).unwrap_or(100);
        let raw_name = String::from_utf8_lossy(&header[0..name_end]).to_string();
        let prefix_end = header[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        let prefix = String::from_utf8_lossy(&header[345..345 + prefix_end]).to_string();
        let full_name = if let Some(p) = pax_path.take() {
            p
        } else if !prefix.is_empty() {
            format!("{prefix}/{raw_name}")
        } else {
            raw_name
        };

        let size_str = String::from_utf8_lossy(&header[124..136])
            .trim_matches(|c: char| c == '\0' || c == ' ')
            .to_string();
        let size = usize::from_str_radix(&size_str, 8).unwrap_or(0);
        let typeflag = header[156];
        off += 512;
        if off + size > tar_bytes.len() {
            break;
        }
        if typeflag == b'x' {
            // PAX extended header: extract `path=...`
            if let Ok(pax_str) = std::str::from_utf8(&tar_bytes[off..off + size]) {
                for line in pax_str.lines() {
                    if let Some((_, rest)) = line.split_once(" path=") {
                        pax_path = Some(rest.trim().to_string());
                    }
                }
            }
        } else if (typeflag == 0 || typeflag == b'0')
            && !full_name.is_empty()
            && size > 0
            && size <= MAX_ARCHIVE_FILE_BYTES
        {
            entries.push((full_name, tar_bytes[off..off + size].to_vec()));
        }
        let padded = (size + 511) & !511;
        off += padded;
    }
    entries
}

/// Pure-Rust zero-syscall ZIP extractor using Central Directory (handles Data Descriptor / streamed wheels)
/// with local-header fallback, bounded against zip bombs.
pub fn extract_zip_entries(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    if let Some(cd_entries) = extract_zip_via_central_dir(data) {
        if !cd_entries.is_empty() {
            return cd_entries;
        }
    }
    // Fallback to sequential local file headers
    let mut entries = Vec::new();
    let mut off = 0usize;
    while off + 30 <= data.len() && entries.len() < MAX_ARCHIVE_FILES {
        if &data[off..off + 4] != b"PK\x03\x04" {
            break;
        }
        let method = u16::from_le_bytes([data[off + 8], data[off + 9]]);
        let comp_size =
            u32::from_le_bytes([data[off + 18], data[off + 19], data[off + 20], data[off + 21]]) as usize;
        let name_len = u16::from_le_bytes([data[off + 26], data[off + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[off + 28], data[off + 29]]) as usize;
        let name_start = off + 30;
        let data_start = name_start + name_len + extra_len;
        if data_start + comp_size > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[name_start..name_start + name_len]).to_string();
        let raw = &data[data_start..data_start + comp_size];
        if let Some(payload) = decompress_zip_entry(method, raw) {
            entries.push((name, payload));
        }
        off = data_start + comp_size;
    }
    entries
}

fn extract_zip_via_central_dir(data: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    if data.len() < 22 {
        return None;
    }
    let search_start = data.len().saturating_sub(65557);
    let eocd_pos = data[search_start..]
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .map(|rel| search_start + rel)?;
    if eocd_pos + 22 > data.len() {
        return None;
    }
    let cd_size = u32::from_le_bytes(data[eocd_pos + 12..eocd_pos + 16].try_into().ok()?) as usize;
    let cd_off = u32::from_le_bytes(data[eocd_pos + 16..eocd_pos + 20].try_into().ok()?) as usize;
    if cd_off + cd_size > data.len() {
        return None;
    }

    let mut entries = Vec::new();
    let mut cur = cd_off;
    let cd_end = cd_off + cd_size;
    while cur + 46 <= cd_end && entries.len() < MAX_ARCHIVE_FILES {
        if &data[cur..cur + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([data[cur + 10], data[cur + 11]]);
        let comp_size =
            u32::from_le_bytes([data[cur + 20], data[cur + 21], data[cur + 22], data[cur + 23]]) as usize;
        let name_len = u16::from_le_bytes([data[cur + 28], data[cur + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[cur + 30], data[cur + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[cur + 32], data[cur + 33]]) as usize;
        let local_off =
            u32::from_le_bytes([data[cur + 42], data[cur + 43], data[cur + 44], data[cur + 45]]) as usize;

        if cur + 46 + name_len <= cd_end && local_off + 30 <= data.len() && &data[local_off..local_off + 4] == b"PK\x03\x04" {
            let name = String::from_utf8_lossy(&data[cur + 46..cur + 46 + name_len]).to_string();
            let l_name_len = u16::from_le_bytes([data[local_off + 26], data[local_off + 27]]) as usize;
            let l_extra_len = u16::from_le_bytes([data[local_off + 28], data[local_off + 29]]) as usize;
            let d_start = local_off + 30 + l_name_len + l_extra_len;
            if d_start + comp_size <= data.len() && !name.ends_with('/') {
                if let Some(payload) = decompress_zip_entry(method, &data[d_start..d_start + comp_size]) {
                    entries.push((name, payload));
                }
            }
        }
        cur += 46 + name_len + extra_len + comment_len;
    }
    Some(entries)
}

fn decompress_zip_entry(method: u16, raw: &[u8]) -> Option<Vec<u8>> {
    if method == 0 && raw.len() <= MAX_ARCHIVE_FILE_BYTES {
        Some(raw.to_vec())
    } else if method == 8 {
        let dec = flate2::read::DeflateDecoder::new(raw);
        let mut limited = dec.take((MAX_ARCHIVE_FILE_BYTES as u64).saturating_add(1));
        let mut out = Vec::new();
        if limited.read_to_end(&mut out).is_ok() {
            if out.len() > MAX_ARCHIVE_FILE_BYTES {
                out.truncate(MAX_ARCHIVE_FILE_BYTES);
            }
            return Some(out);
        }
        None
    } else {
        None
    }
}
