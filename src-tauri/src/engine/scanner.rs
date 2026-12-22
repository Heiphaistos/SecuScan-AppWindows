//! Main scan orchestrator.
//! Walks directory tree, dispatches files to parsers, emits progress events.

use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use rayon::prelude::*;
use tauri::{AppHandle, Emitter};
use walkdir::{DirEntry, WalkDir};

use crate::models::{IntelCandidate, ScanConfig, ScanProgress, ScanResult, Vulnerability};
use crate::parsers::{binary, config, sast, script};

const MAX_CHUNK_BYTES: usize = 10 * 1024 * 1024; // 10 MB streaming chunks for large files

// ─── Skip rules ───────────────────────────────────────────────────────────────

fn should_skip(entry: &DirEntry, cfg: &ScanConfig) -> bool {
    let name = entry.file_name().to_string_lossy();
    if cfg.skip_git_dirs && (name == ".git" || name == ".svn") {
        return true;
    }
    if cfg.skip_node_modules && name == "node_modules" {
        return true;
    }
    // Always skip: build artifacts + IDE + dependency vendors
    if matches!(name.as_ref(), "target" | "dist" | "build" | ".idea" | ".vs" | "__pycache__" |
                               "vendor"  | ".cargo" | "Pods"  | "Carthage" | "Packages" |
                               ".gradle" | ".m2"    | "bower_components" | "jspm_packages") {
        return true;
    }
    false
}

fn file_extension(path: &Path) -> &str {
    path.extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
}

// ─── File reader with size guard ──────────────────────────────────────────────

fn read_file_capped(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    reader.by_ref().take(max_bytes as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

// ─── Max bytes fed to regex scanners (prevent hang on huge text files) ────────
/// 2 MB cap for any regex-based scanner. Secrets/vulns are almost always
/// in the first kilobytes of a file; capping avoids catastrophic backtracking
/// on multi-megabyte .txt, .log, .csv, etc.
const MAX_REGEX_BYTES: usize = 512 * 1024; // 512 KB — combined with per-line filter keeps regex fast

#[inline]
fn cap(data: &[u8]) -> &[u8] {
    if data.len() > MAX_REGEX_BYTES { &data[..MAX_REGEX_BYTES] } else { data }
}

// ─── Dispatch to appropriate parser ──────────────────────────────────────────

fn dispatch(path: &Path, data: &[u8], cfg: &ScanConfig) -> Vec<Vulnerability> {
    // Copie de l'original laissée par SecuScan avant un correctif IA : mêmes trouvailles que l'original, en double.
    if path.to_string_lossy().ends_with(".secuscan.bak") { return Vec::new(); }
    let ext = file_extension(path).to_lowercase();
    let ext = ext.as_str();

    if sast::handles_extension(ext) {
        return sast::scan_source(path, cap(data));
    }
    if script::handles_extension(ext) {
        return script::scan_script(path, cap(data));
    }
    if config::handles_extension(ext) {
        return config::scan_config(path, cap(data));
    }
    if cfg.scan_executables && binary::handles_extension(ext) {
        return binary::scan_binary(path, data); // binary scanner handles its own limits
    }

    // Fallback: secret scan on unknown text files, but:
    //   1. Skip .txt, .log, .csv, .md (too generic, low signal, high false-positive)
    //   2. Cap at 512 KB
    //   3. Only if < 5% null bytes (is text)
    let skip_fallback = matches!(ext, "txt" | "log" | "csv" | "md" | "rst" | "nfo" |
                                       "rtf" | "out" | "tmp" | "dat" | "cache" |
                                       "lock" | "sum" | "manifest");
    if !skip_fallback && data.iter().filter(|&&b| b == 0).count() < data.len() / 20 {
        const FALLBACK_CAP: usize = 512 * 1024;
        let slice = if data.len() > FALLBACK_CAP { &data[..FALLBACK_CAP] } else { data };
        return config::scan_config(path, slice);
    }

    vec![]
}

// ─── Dispatch with 10-second hard timeout ────────────────────────────────────
// If a parser hangs (regex catastrophic backtracking, YARA infinite loop, etc.)
// the file is skipped after 10 s so the overall scan can continue.
// The spawned thread may keep running until process exit — acceptable for a
// desktop tool where stuck threads are cleaned up on close.

fn dispatch_timed(path: PathBuf, data: Vec<u8>, cfg: ScanConfig) -> Vec<Vulnerability> {
    use std::sync::mpsc;
    use std::time::Duration;

    let affiche = path.display().to_string();
    let (tx, rx) = mpsc::channel::<Vec<Vulnerability>>();
    std::thread::spawn(move || {
        let result = dispatch(&path, &data, &cfg);
        let _ = tx.send(result);
    });

    match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(vulns) => vulns,
        // `Disconnected` = le fil est mort sans repondre, donc il a panique.
        // Le confondre avec un vrai timeout masquait une regex invalide qui
        // faisait paniquer la compilation des regles : le scanner rendait
        // « 0 vulnerabilite » sur tout, sans le moindre signe.
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            log::error!(
                "Analyseur en panique sur {affiche} — regles probablement \
                 invalides, aucun resultat pour ce fichier"
            );
            vec![]
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            log::warn!("File scan timed out — skipped: {affiche}");
            vec![]
        }
    }
}

// ─── Candidats à la réputation en ligne ──────────────────────────────────────

/// Exécutables et scripts : les seuls fichiers dont l'empreinte a un sens pour
/// les bases de malwares (un fichier source unique n'y figurera jamais).
fn intel_candidate(path: &Path, data: &[u8]) -> Option<IntelCandidate> {
    use sha2::{Digest, Sha256};
    let ext = file_extension(path).to_lowercase();
    let is_binary = binary::handles_extension(&ext)
        || matches!(ext.as_str(), "elf" | "so" | "bin" | "msi" | "jar" | "apk" | "dylib")
        || data.starts_with(b"MZ")
        || data.starts_with(b"\x7fELF");
    let is_script = script::handles_extension(&ext) || matches!(ext.as_str(), "js" | "vbs" | "hta" | "lnk");
    if !(is_binary || is_script) || data.is_empty() {
        return None;
    }
    Some(IntelCandidate {
        file_path: path.display().to_string(),
        sha256: hex::encode(Sha256::digest(data)),
        md5: format!("{:x}", md5::compute(data)),
        is_binary,
    })
}

// ─── Public entry ─────────────────────────────────────────────────────────────

pub async fn run_scan(
    target: String,
    cfg: ScanConfig,
    app: AppHandle,
    cancelled: Arc<AtomicBool>,
) -> Result<ScanResult, String> {
    let root = PathBuf::from(&target);

    // FIX VULN 4 — Valider que le chemin est absolu et existe en tant que dossier
    if !root.is_absolute() {
        return Err("Le chemin de scan doit être absolu".to_string());
    }
    if !root.exists() {
        return Err(format!("Le chemin n'existe pas : {target}"));
    }
    if !root.is_dir() {
        return Err(format!("Le chemin doit être un dossier: {target}"));
    }

    // Validation max_file_size_mb pour éviter les valeurs aberrantes
    if cfg.max_file_size_mb <= 0.0 || cfg.max_file_size_mb > 500.0 {
        return Err("max_file_size_mb doit être entre 1 et 500".to_string());
    }

    let emit = |p: ScanProgress| {
        // best-effort — ignore error if window closed
        let _ = app.emit("scan:progress", p);
    };
    let result = scan_tree(&root, &target, &cfg, &cancelled, &emit);

    // Emit completion
    let _ = app.emit("scan:complete", &result.stats);

    Ok(result)
}

/// Analyse l'arbre `root` (sans Tauri : testable). `progress` reçoit l'avancement.
pub fn scan_tree(
    root: &Path,
    target: &str,
    cfg: &ScanConfig,
    cancelled: &AtomicBool,
    progress: &(dyn Fn(ScanProgress) + Sync),
) -> ScanResult {
    // Collect file list first (for accurate progress)
    let entries: Vec<PathBuf> = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !should_skip(e, cfg))
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect();

    let total = entries.len();
    let mut result = ScanResult::new(target.to_string(), total);

    // Track scan position atomically for rayon parallel scan
    let counter    = AtomicUsize::new(0);
    let max_bytes  = (cfg.max_file_size_mb * 1024.0 * 1024.0) as usize;

    // Parallel scan with rayon
    let scan_results: Vec<(Vec<Vulnerability>, Option<String>, Option<IntelCandidate>)> = entries
        .par_iter()
        .map(|path| {
            if cancelled.load(Ordering::Relaxed) {
                return (vec![], None, None);
            }

            let cnt = counter.fetch_add(1, Ordering::Relaxed) + 1;
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();

            progress(ScanProgress {
                scanned:        cnt,
                total,
                current_file:   file_name,
                findings_count: 0, // updated in final aggregation
            });

            // Read file
            match read_file_capped(path, max_bytes) {
                Ok(data) => {
                    let candidate = intel_candidate(path, &data);
                    // dispatch_timed: 10 s hard timeout per file — skips stuck parsers
                    let vulns = dispatch_timed(path.clone(), data, cfg.clone());
                    (vulns, None, candidate)
                }
                Err(e) => {
                    let err_msg = format!("{}: {}", path.display(), e);
                    log::warn!("Scan IO error: {err_msg}");
                    if let Err(le) = log_scan_error(&err_msg) {
                        log::warn!("Journal d'erreurs de scan inaccessible : {le}");
                    }
                    (vec![], Some(format!("{}|{}", path.display(), e)), None)
                }
            }
        })
        .collect();

    // Aggregate results
    for (vulns, err, candidate) in scan_results {
        result.vulnerabilities.extend(vulns);
        result.intel_candidates.extend(candidate);
        result.scanned_files += 1;
        if let Some(e) = err {
            let parts: Vec<&str> = e.splitn(2, '|').collect();
            result.errors.push(crate::models::ScanError {
                file_path: parts.first().copied().unwrap_or("").to_string(),
                error:     parts.get(1).copied().unwrap_or("").to_string(),
            });
        }
    }

    // Sort by severity (Critical first)
    result.vulnerabilities.sort_by(|a, b| b.severity.score().cmp(&a.severity.score()));

    result.finalize();
    result
}

// ─── Append to log file ───────────────────────────────────────────────────────

fn log_scan_error(error: &str) -> std::io::Result<()> {
    use std::io::Write;
    // FIX VULN 8 — Écrire dans le dossier de configuration de l'app au lieu du
    // parent du target (évite d'écrire dans des dossiers système si target = C:\)
    let log_dir = crate::security::keystore::config_dir()?;
    std::fs::create_dir_all(&log_dir)?;
    let log_path = log_dir.join("scan_errors.log");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    let ts = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
    writeln!(f, "[{ts}] [ERROR] {error}")
}
