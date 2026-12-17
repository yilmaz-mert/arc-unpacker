//! One-step install of a FreeArc-based repack folder:
//!   1. find the installer (`setup.exe`) and the FreeArc archives (by magic, not by name);
//!   2. optionally verify the archives against the repack's MD5 list;
//!   3. prepare the codecs once per installer (extract, fix CLS.ini, import arc.ini) in a cache;
//!   4. classify archives: codec tools (contain programs arc.ini needs) go into the codec
//!      folder, installer scripts are set aside for review, everything else is the game;
//!   5. extract the game into the target folder.
//! Nothing from the installer's own install script is run.

use crate::config::Config;
use crate::events::{self, Event, Sink};
use crate::extract::{self, ExpectedMd5, Md5List, Options, Summary, human};
use crate::format::Archive;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Game files: extracted into the target folder.
    Game,
    /// Programs the codecs need (e.g. xtool folders): extracted into the codec folder first.
    CodecTools,
    /// Small archives of batch scripts the installer runs afterwards: set aside for review.
    Scripts,
}

impl Role {
    pub fn describe(self) -> &'static str {
        match self {
            Role::Game => "game files",
            Role::CodecTools => "codec tools",
            Role::Scripts => "installer scripts",
        }
    }
}

pub struct ScannedArchive {
    pub archive: Archive,
    pub role: Role,
    pub md5: Option<String>,
}

/// What's in a repack folder.
pub struct Scan {
    pub setup: Option<PathBuf>,
    pub archives: Vec<ScannedArchive>,
    pub md5_file: Option<PathBuf>,
    pub codec_dir: Option<PathBuf>,
}

impl Scan {
    pub fn game_bytes(&self) -> u64 {
        self.archives.iter().filter(|a| a.role == Role::Game).map(|a| unpacked_size(&a.archive)).sum()
    }
    pub fn compressed_bytes(&self) -> u64 {
        self.archives.iter().map(|a| a.archive.len).sum()
    }
}

pub struct InstallOptions {
    pub repack_dir: PathBuf,
    pub target_dir: PathBuf,
    /// Where prepared codecs and set-aside scripts are kept (default %LOCALAPPDATA%\arc-unpack).
    pub cache_dir: PathBuf,
    /// Use this codecs.toml instead of preparing codecs from setup.exe.
    pub config: Option<PathBuf>,
    pub verify_md5: bool,
    pub jobs: usize,
    pub heavy_jobs: usize,
    pub writers: usize,
    pub overwrite: bool,
    pub stall_timeout: u64,
    pub tune: bool,
    pub host_dir: PathBuf,
    pub cancel: Arc<AtomicBool>,
    /// Set while the archive check runs to skip the rest of it; the install continues.
    pub skip_verify: Arc<AtomicBool>,
    /// Scan, prepare codecs and check space, but extract nothing.
    pub dry_run: bool,
    /// Run the installer's own install script (falls back to plain extraction if it can't).
    pub script: bool,
    /// Components to install (None: default selection plus downloaded optional parts).
    pub components: Option<Vec<String>>,
    /// After the game: install the runtimes it needs that this PC is missing (DirectX, Visual
    /// C++, ...), downloaded from the links the installer uses. See `runtimes`.
    pub runtimes: bool,
    /// Keep RAM use to about this many bytes (see `memlimit`). Callers also set `heavy_jobs` to 1.
    pub memory_limit: Option<u64>,
    /// Make the uninstaller: `uninstall.exe` in the game folder and an entry in Windows' list of
    /// installed apps (see `uninstall`).
    pub uninstaller: bool,
    /// After a successful install, create the installer's desktop shortcuts and Start menu
    /// entries.
    pub desktop_shortcut: bool,
    pub start_menu: bool,
    /// Only extract these archives (matched by file name, e.g. `fg-03.bin`). Other extract
    /// steps are skipped, so a stopped install can finish without unpacking archives that
    /// already succeeded. `None` = every archive the script names.
    pub only_archives: Option<Vec<String>>,
}

#[derive(Default)]
pub struct InstallReport {
    pub summary: Summary,
    pub codec_dir: PathBuf,
    /// Batch scripts from installer-script archives, for the user to review.
    pub scripts: Vec<PathBuf>,
    pub scripts_dir: Option<PathBuf>,
    pub md5_checked: usize,
    /// Files the installer itself puts in the game folder (launcher stubs, `_Redist`, MD5 list).
    pub setup_files: usize,
    /// Installed files that matched the repack's own MD5 list.
    pub files_md5: usize,
    /// Steps the installer's own script took (0 when it wasn't used).
    pub script_steps: usize,
    /// Desktop shortcuts the original installer would create (not created yet: see
    /// `setup_script::create_shortcuts`).
    pub shortcuts: Vec<crate::setup_script::Shortcut>,
    /// The installer's Start menu entries for this selection (made if `start_menu` is set).
    pub start_menu: Vec<crate::setup_script::Shortcut>,
    /// The shortcuts made (desktop and Start menu).
    pub shortcuts_made: Vec<PathBuf>,
    /// The uninstaller put in the game folder.
    pub uninstaller: Option<PathBuf>,
    /// The game's name and Start menu folder, as the installer gives them.
    pub app: Option<crate::inno::AppInfo>,
    /// Only parts were added to a game that was already installed.
    pub added_parts: bool,
    /// What happened to each runtime installed after the game (one line each).
    pub runtimes: Vec<String>,
}

pub fn default_cache_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("arc-unpack")
}

fn has_prefix(path: &Path, magic: &[u8]) -> bool {
    let mut buf = vec![0u8; magic.len()];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut buf)).is_ok() && buf == magic
}

/// The repack's installer: `setup.exe`, or else the first Inno Setup program in the folder (older
/// repacks call it `setup-multi6.exe` and the like).
pub fn find_setup(repack_dir: &Path) -> Option<PathBuf> {
    let plain = repack_dir.join("setup.exe");
    if plain.is_file() {
        return Some(plain);
    }
    let mut exes: Vec<PathBuf> = std::fs::read_dir(repack_dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")))
        .collect();
    exes.sort();
    exes.into_iter().find(|p| is_inno_setup(p))
}

fn is_inno_setup(path: &Path) -> bool {
    // The offset-table magic sits in the loader's resources, well inside the first megabytes.
    std::fs::read(path).map(|b| b.windows(12).any(|w| w == b"rDlPtS\xcd\xe6\xd7{\x0b*")).unwrap_or(false)
}

/// Lowercased, '/'-separated relative program paths that the codec config runs from a
/// subfolder, e.g. `xtool3/xtool.exe` (those folders come from codec-tool archives).
fn referenced_tool_paths(cfg: &Config) -> HashSet<String> {
    let mut out = HashSet::new();
    for spec in cfg.methods.values() {
        if let Some(cmd) = &spec.cmd
            && let Some(prog) = crate::config::split_cmdline(cmd).into_iter().next()
        {
            let p = prog.replace('\\', "/").to_ascii_lowercase();
            if p.contains('/') && !Path::new(&prog).is_absolute() {
                out.insert(p.trim_start_matches("./").to_string());
            }
        }
    }
    out
}

fn classify(a: &Archive, tools: &HashSet<String>) -> Role {
    let files = || a.entries.iter().filter(|e| !e.is_dir);
    if files().any(|e| tools.contains(&e.path.replace('\\', "/").to_ascii_lowercase())) {
        return Role::CodecTools;
    }
    let scripts = files().any(|e| {
        let p = e.path.to_ascii_lowercase();
        p.ends_with(".bat") || p.ends_with(".cmd")
    });
    if scripts && a.total_size() < 64 << 20 {
        return Role::Scripts;
    }
    Role::Game
}

fn read_md5_list(path: &Path) -> BTreeMap<String, String> {
    let text = std::fs::read(path).map(|b| md5_list_text(&b)).unwrap_or_default();
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with(';') || l.len() < 34 {
                return None;
            }
            let (hash, rest) = l.split_at(32);
            let name = rest.trim().trim_start_matches('*').trim();
            let name = name.rsplit(['\\', '/']).next().unwrap_or(name);
            hash.chars().all(|c| c.is_ascii_hexdigit()).then(|| (name.to_ascii_lowercase(), hash.to_ascii_lowercase()))
        })
        .collect()
}

/// Looks at a repack folder without changing anything. `cfg` (if prepared already) refines
/// the codec-tool classification.
pub fn scan(repack_dir: &Path, cfg: Option<&Config>) -> Result<Scan> {
    let mut setup = None;
    let mut archives = Vec::new();
    let mut md5_file = None;
    let mut entries: Vec<PathBuf> = std::fs::read_dir(repack_dir)
        .with_context(|| format!("read {}", repack_dir.display()))?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in &entries {
        if p.is_dir() {
            if md5_file.is_none()
                && let Ok(rd) = std::fs::read_dir(p)
            {
                md5_file = rd.flatten().map(|e| e.path()).find(|f| f.extension().is_some_and(|x| x.eq_ignore_ascii_case("md5")));
            }
            continue;
        }
        let ext = p.extension().map(|x| x.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        if ext == "md5" && md5_file.is_none() {
            md5_file = Some(p.clone());
        } else if ext == "exe" && setup.is_none() && is_inno_setup(p) {
            setup = Some(p.clone());
        } else if has_prefix(p, b"ArC\x01") {
            archives.push(Archive::open(p)?);
        }
    }
    ensure!(!archives.is_empty(), "no FreeArc archives found in {}", repack_dir.display());
    let md5s = md5_file.as_deref().map(read_md5_list).unwrap_or_default();
    let tools = cfg.map(referenced_tool_paths).unwrap_or_default();
    let archives = archives
        .into_iter()
        .map(|a| {
            let role = classify(&a, &tools);
            let md5 = md5s.get(&a.name().to_ascii_lowercase()).cloned();
            ScannedArchive { archive: a, role, md5 }
        })
        .collect();
    Ok(Scan { setup, archives, md5_file, codec_dir: cfg.map(|c| c.codec_dir()) })
}

/// `scan` after preparing the codecs (cached, so cheap after the first time), so that
/// codec-tool archives are recognized. Falls back to a plain scan without an installer.
pub fn scan_prepared(repack_dir: &Path, cache_dir: &Path) -> Result<Scan> {
    let first = scan(repack_dir, None)?;
    let Some(setup) = first.setup.clone() else { return Ok(first) };
    let cfg = Config::load(&prepare_codecs(&setup, cache_dir, &events::null_sink())?)?;
    scan(repack_dir, Some(&cfg))
}

/// Extracts the installer's codecs into the cache (once per installer) and returns the
/// generated config path. A cache made before is used only as setup.exe made it
/// (`check_codec_cache`); otherwise it is made again.
pub fn prepare_codecs(setup: &Path, cache_dir: &Path, sink: &Sink) -> Result<PathBuf> {
    let bytes = std::fs::read(setup)?;
    let key = sha1_smol::Sha1::from(&bytes).digest().to_string()[..12].to_string();
    let root = cache_dir.join("codecs").join(&key);
    let config = root.join("codecs.toml");
    let (unpacked, originals, work) = (root.join("setup"), root.join("originals"), root.join("work"));
    let inno = crate::inno::Setup::parse(bytes).with_context(|| format!("read {}", setup.display()))?;
    let files = inno.extracted_files()?;
    let codec_dir = unpacked.join(codec_folder(&files));
    // Nothing on the way to what the cache holds may be a link: arc-unpack deletes, writes and
    // runs there as administrator (see `no_links_below`).
    for p in [&unpacked, &originals, &work, &config, &root.join(".ready")] {
        no_links_below(cache_dir, p)?;
    }
    let reuse = root.join(".ready").is_file()
        && config.is_file()
        && match check_codec_cache(&unpacked, &originals, &files) {
            Ok(()) => true,
            Err(e) => {
                events::info(sink, format!("the prepared codecs in {} are not setup.exe's ({e:#}): extracting them again", root.display()));
                false
            }
        };
    if reuse {
        events::info(sink, format!("using prepared codecs in {} (checked against setup.exe)", root.display()));
        remake_edited(&unpacked, &originals, &files, &work)?;
    } else {
        events::info(sink, format!("extracting codecs from {}", setup.display()));
        let _ = std::fs::remove_file(root.join(".ready"));
        // Into folders made just now: a file left there because it can't be deleted (any
        // program of the user's can make a file of its own so) would run beside the codecs.
        fresh_dir(cache_dir, &unpacked)?;
        fresh_dir(cache_dir, &originals)?;
        let extracted = inno.extract_all(&unpacked)?;
        events::info(sink, format!("{} installer files extracted (SHA-1 verified)", extracted.len()));
        // The files edited next, as unpacked: what the next run checks and remakes them from.
        for (rel, name) in edited(&files) {
            std::fs::create_dir_all(&originals)?;
            std::fs::copy(unpacked.join(rel), originals.join(name))?;
        }
        // CLS.ini carries "{app}" placeholders the installer fills in (temp folders for codecs).
        for name in ["CLS.ini", "cls.ini"] {
            let p = codec_dir.join(name);
            if let Ok(b) = std::fs::read(&p) {
                std::fs::write(&p, fill_app(&b, &work))?;
                break;
            }
        }
        let (_, physical) = crate::guard::memory();
        if let Some(note) = crate::memlimit::make_safe(&codec_dir, physical) {
            events::info(sink, note);
        }
    }
    std::fs::create_dir_all(&work)?;
    // Made again each time, as it names the programs the codecs run (and make_safe may have
    // changed arc.ini's commands, which it holds).
    let toml = if codec_dir.join("arc.ini").is_file() {
        crate::arcini::to_toml(&codec_dir.join("arc.ini"))?
    } else {
        let mut t = format!("codec_dir = '{}'\n", codec_dir.display());
        if codec_dir.join("unarc.dll").is_file() {
            t.push_str("unarc = 'unarc.dll'\n");
        }
        t
    };
    if std::fs::read_to_string(&config).ok().as_deref() != Some(toml.as_str()) {
        std::fs::write(&config, toml)?;
    }
    if !reuse {
        std::fs::write(root.join(".ready"), "")?;
    }
    Ok(config)
}

/// Errs when a folder or file on the way from `root` (not itself) to `path` is a link (a
/// junction or symbolic link; mklink /J needs no administrator rights). arc-unpack's own folder
/// is the user's, and arc-unpack deletes, writes and runs things there as administrator:
/// through a link, `codecs\<key>` (its key is the SHA-1 of the repack's setup.exe, which any
/// program can read) could lead to C:\Program Files\<Vendor>, whose `setup` folder would be
/// deleted and filled, and that link would stay for every later install.
///
/// Only what isn't there passes unread: a link can be made that can't be read (its permissions
/// and its folder's deny reading them, which they may for Everyone, administrators too) while a
/// path through it still leads on, so one that can't be checked is an error too.
fn no_links_below(root: &Path, path: &Path) -> Result<()> {
    for p in path.ancestors().take_while(|p| p.starts_with(root) && *p != root) {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_symlink() => {
                bail!("{} is a link to another place, which arc-unpack doesn't follow in its own folders: delete the link and try again", p.display())
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => bail!("{} can't be checked for a link to another place ({e}), so arc-unpack doesn't use it: delete it and try again", p.display()),
        }
    }
    Ok(())
}

/// Makes `dir` (in `cache_dir`, through no link) an empty folder made just now, or errs. What
/// was in it is removed; what can't be removed (a file any program of the user's can make
/// undeletable through its permissions, and keep there) is never used beside the files put
/// there next.
fn fresh_dir(cache_dir: &Path, dir: &Path) -> Result<()> {
    no_links_below(cache_dir, dir)?;
    if let Err(e) = std::fs::remove_dir_all(dir)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        bail!("{} holds files arc-unpack can't delete ({e}), so it isn't used: delete the folder and try again", dir.display());
    }
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    std::fs::create_dir(dir).with_context(|| format!("create {}", dir.display()))
}

/// A file the installer unpacks into the codec cache's `setup` folder: its path there, size and
/// SHA-1 (from setup.exe, `inno::Setup::extracted_files`).
type SetupFileSum = (PathBuf, u64, [u8; 20]);

/// The codec folder, relative to the cache's `setup` folder: Inno's {tmp}, where installers put
/// their codecs, or the folder itself for other layouts.
fn codec_folder(files: &[SetupFileSum]) -> PathBuf {
    let in_tmp = files.iter().any(|(rel, ..)| rel.components().next().is_some_and(|c| c.as_os_str().eq_ignore_ascii_case("tmp")));
    PathBuf::from(if in_tmp { "tmp" } else { "" })
}

/// The installer's files that `prepare_codecs` edits after unpacking them, CLS.ini (its {app}
/// placeholders, `memlimit::make_safe`) and arc.ini (`make_safe`) in the codec folder: their
/// paths, and the lowercased names their originals are kept under in the cache's `originals`.
fn edited(files: &[SetupFileSum]) -> Vec<(&Path, String)> {
    let folder = codec_folder(files);
    let mut out: Vec<(&Path, String)> = Vec::new();
    for (rel, ..) in files {
        let name = rel.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
        if rel.parent() == Some(folder.as_path()) && (name == "cls.ini" || name == "arc.ini") && !out.iter().any(|(_, n)| *n == name) {
            out.push((rel, name));
        }
    }
    out
}

/// CLS.ini with its "{app}" placeholders filled in with `work`, as the installer fills them in.
fn fill_app(cls_ini: &[u8], work: &Path) -> Vec<u8> {
    String::from_utf8_lossy(cls_ini).replace("{app}", &work.to_string_lossy()).into_bytes()
}

fn sha1_file(path: &Path) -> std::io::Result<[u8; 20]> {
    let mut f = std::fs::File::open(path)?;
    let mut h = sha1_smol::Sha1::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match f.read(&mut buf)? {
            0 => return Ok(h.digest().bytes()),
            n => h.update(&buf[..n]),
        }
    }
}

/// Errs, saying why, unless the codec cache's `setup` folder (`unpacked`) holds what
/// `prepare_codecs` made from the installer, `files`: each of them, of its size and SHA-1 (the
/// CLS.ini and arc.ini it edits, by their originals in `originals`), and nothing else (no links
/// either) but arc-unpack's own xtool plugin, which `helpers::place_xtool_timer` puts there.
///
/// The cache is in the user's own folder: any program the user runs can change it without
/// administrator rights, and arc-unpack runs the codecs there as administrator. A codec
/// swapped, an arc.ini command added or a DLL planted beside a codec (Windows looks in a
/// program's own folder first for the DLLs it needs, and a cls-*.dll in the codec folder is
/// taken as a codec) would otherwise stay there for every later install from the same
/// setup.exe, and a fresh download of the repack doesn't replace it. Checked when a run starts;
/// the codec tools a repack's archives unpack into the folder are taken out again when the
/// install ends (`CodecTools`).
fn check_codec_cache(unpacked: &Path, originals: &Path, files: &[SetupFileSum]) -> Result<()> {
    // By lowercased path, as Windows compares names; where several files go to one path, the
    // last one written is what is there.
    let key = |p: &Path| p.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>().join("\\");
    let mut want: HashMap<String, (u64, [u8; 20])> = HashMap::new();
    for (rel, size, sha1) in files {
        want.insert(key(rel), (*size, *sha1));
    }
    let edited = edited(files);
    let same = |path: &Path, &(size, sha1): &(u64, [u8; 20])| std::fs::metadata(path).is_ok_and(|m| m.len() == size) && sha1_file(path).is_ok_and(|s| s == sha1);
    let mut found = 0;
    let mut todo = vec![PathBuf::new()];
    while let Some(dir) = todo.pop() {
        for e in std::fs::read_dir(unpacked.join(&dir)).with_context(|| format!("read {}", unpacked.join(&dir).display()))? {
            let e = e?;
            let rel = dir.join(e.file_name());
            let path = unpacked.join(&rel);
            let kind = e.file_type()?;
            if kind.is_dir() {
                todo.push(rel);
                continue;
            }
            ensure!(kind.is_file(), "{} is a link", rel.display());
            let Some(sum) = want.get(&key(&rel)) else {
                if e.file_name().eq_ignore_ascii_case(crate::helpers::XTOOL_TIMER) {
                    // Put back from arc-unpack's own copy by `place_xtool_timer` before xtool
                    // runs, when arc-unpack tunes the codecs (otherwise left alone, and loaded
                    // by xtool): so arc-unpack's own copy stays, any other goes.
                    if !crate::helpers::is_embedded_copy(crate::helpers::XTOOL_TIMER, &path) {
                        std::fs::remove_file(&path).with_context(|| format!("{} is not arc-unpack's own", rel.display()))?;
                    }
                    continue;
                }
                bail!("{} is not one of setup.exe's files", rel.display());
            };
            found += 1;
            // (An edited file is checked through its original, below.)
            ensure!(edited.iter().any(|(r, _)| key(r) == key(&rel)) || same(&path, sum), "{} is not setup.exe's", rel.display());
        }
    }
    ensure!(found == want.len(), "{} of setup.exe's files are missing", want.len() - found);
    for (rel, name) in &edited {
        ensure!(same(&originals.join(name), &want[&key(rel)]), "the original of {} is not setup.exe's", rel.display());
    }
    Ok(())
}

/// Makes CLS.ini and arc.ini in a checked codec cache (`check_codec_cache`) what `prepare_codecs`
/// made of their originals: CLS.ini's {app} filled in with `work`, then `memlimit::make_safe`'s
/// edits. Each is written only when it differs, so another install using the cache meanwhile
/// never reads a half-edited one.
fn remake_edited(unpacked: &Path, originals: &Path, files: &[SetupFileSum], work: &Path) -> Result<()> {
    let codec_dir = unpacked.join(codec_folder(files));
    for (rel, name) in edited(files) {
        let original = std::fs::read(originals.join(&name))?;
        let filled = if name == "cls.ini" { fill_app(&original, work) } else { original };
        let want = crate::memlimit::safe_ini(&codec_dir, &name, &filled).unwrap_or(filled);
        let path = unpacked.join(rel);
        if std::fs::read(&path).ok().as_deref() != Some(want.as_slice()) {
            std::fs::write(&path, want)?;
        }
    }
    Ok(())
}

/// Checks the archives against the repack's MD5 list. Returns how many were fully checked
/// (fewer if the rest of the check was skipped through `skip`).
/// Checks the downloaded archives against the repack's MD5 list: all of them, or with `only`,
/// the ones the install uses (see `norm_path`).
fn verify_md5(scan: &Scan, only: Option<&HashSet<String>>, cancel: &AtomicBool, skip: &AtomicBool, sink: &Sink) -> Result<usize> {
    let todo: Vec<&ScannedArchive> =
        scan.archives.iter().filter(|a| a.md5.is_some() && only.is_none_or(|o| o.contains(&norm_path(&a.archive.path)))).collect();
    if todo.is_empty() {
        events::warn(sink, "no MD5 list found next to the archives; skipping verification");
        return Ok(0);
    }
    let total: u64 = todo.iter().map(|a| a.archive.len).sum();
    sink(Event::Plan { jobs: todo.len(), compressed: total, output: 0 });
    let results: Vec<Result<bool>> = std::thread::scope(|s| {
        let handles: Vec<_> = todo
            .iter()
            .map(|a| {
                let id = extract::next_job_id();
                s.spawn(move || -> Result<bool> {
                    let name = a.archive.name();
                    let label = format!("checking {name}");
                    sink(Event::JobStarted { id, label: label.clone(), method: "md5".into(), compressed: a.archive.len, output: 0 });
                    let started = std::time::Instant::now();
                    let mut f = std::fs::File::open(&a.archive.path)?;
                    let mut ctx = md5::Context::new();
                    let mut buf = vec![0u8; 8 << 20];
                    let mut done = 0u64;
                    loop {
                        if cancel.load(Ordering::Relaxed) {
                            bail!("cancelled");
                        }
                        if skip.load(Ordering::Relaxed) {
                            sink(Event::JobFinished {
                                id,
                                label: name.clone(),
                                files: 0,
                                output: 0,
                                secs: started.elapsed().as_secs_f64(),
                                codecs: Vec::new(),
                                error: None,
                            });
                            return Ok(false);
                        }
                        let n = f.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        ctx.consume(&buf[..n]);
                        done += n as u64;
                        sink(Event::JobProgress { id, done });
                    }
                    let got = format!("{:x}", ctx.finalize());
                    let ok = Some(&got) == a.md5.as_ref();
                    sink(Event::JobFinished {
                        id,
                        label: name.clone(),
                        files: 1,
                        output: 0,
                        secs: started.elapsed().as_secs_f64(),
                        codecs: Vec::new(),
                        error: (!ok).then(|| format!("MD5 mismatch: got {got}, expected {}", a.md5.as_deref().unwrap_or("?"))),
                    });
                    ensure!(ok, "{name} is damaged (MD5 mismatch); download it again");
                    Ok(true)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(anyhow::anyhow!("verify thread panicked")))).collect()
    });
    let mut checked = 0;
    for r in results {
        checked += r? as usize;
    }
    if checked < todo.len() {
        events::info(sink, "archive check skipped; installed files are still checked against the repack's MD5 list");
    }
    Ok(checked)
}

fn run_role(
    archives: &[&ScannedArchive],
    cfg: &Config,
    out: &Path,
    overwrite: bool,
    opts: &InstallOptions,
    done_dir: Option<PathBuf>,
    md5: Option<Arc<Md5List>>,
    sink: &Sink,
) -> Result<Summary> {
    if archives.is_empty() {
        return Ok(Summary::default());
    }
    let reopened: Vec<Archive> = archives.iter().map(|a| Archive::open(&a.archive.path)).collect::<Result<_>>()?;
    let eopts = Options {
        out_dir: Some(out.to_path_buf()),
        jobs: opts.jobs,
        writers: opts.writers,
        overwrite,
        skip_missing: false,
        tune: opts.tune,
        temp_dir: opts.cache_dir.join("tmp"),
        scratch_dir: None,
        host_dir: opts.host_dir.clone(),
        stall_timeout: opts.stall_timeout,
        cancel: opts.cancel.clone(),
        heavy_jobs: opts.heavy_jobs,
        done_dir,
        md5,
        md5_prefix: String::new(),
        first_job_started: None,
        publish: None,
    };
    std::fs::create_dir_all(&eopts.temp_dir)?;
    extract::run(reopened, cfg, &eopts, sink)
}

/// Installs a repack into `opts.target_dir` (see `install_game`), then makes the shortcuts and
/// the uninstaller.
pub fn install(opts: &InstallOptions, sink: &Sink) -> Result<InstallReport> {
    let target = std::path::absolute(&opts.target_dir).unwrap_or_else(|_| opts.target_dir.clone());
    // What the folder holds already: the uninstaller removes only what the install adds.
    let before = (opts.uninstaller && !opts.dry_run).then(|| crate::uninstall::before_install(&target, &opts.cache_dir));
    let mut report = install_game(opts, sink)?;
    if opts.dry_run || report.summary.cancelled {
        return Ok(report);
    }
    let app = report.app.clone().unwrap_or_default();
    let name = app.display_name().unwrap_or_else(|| target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "Game".into()));
    let mut made = Vec::new();
    let mut made_dirs = Vec::new();
    if report.summary.problems.is_empty() && !report.added_parts {
        if opts.desktop_shortcut && !report.shortcuts.is_empty() {
            match crate::setup_script::create_desktop_shortcuts(&report.shortcuts) {
                Ok(links) => made.extend(links),
                Err(e) => report.summary.problems.push(format!("the desktop shortcut: {e:#}")),
            }
        }
        if opts.start_menu && !report.start_menu.is_empty() {
            let group = Some(app.group.trim()).filter(|g| !g.is_empty() && !g.contains('{')).map_or_else(|| name.clone(), str::to_string);
            match crate::setup_script::create_start_menu_shortcuts(&group, &report.start_menu) {
                Ok((links, dirs)) => {
                    made.extend(links);
                    made_dirs = dirs;
                }
                Err(e) => report.summary.problems.push(format!("the Start menu entry: {e:#}")),
            }
        }
    }
    report.shortcuts_made = made.clone();
    // When parts are added to a game installed some other way (FitGirl's own installer), that
    // game's own uninstaller is left as it is.
    if let Some(before) = before
        && (!report.added_parts || target.join(crate::uninstall::LIST).is_file())
    {
        let icon = app
            .uninstall_icon
            .strip_prefix("{app}")
            .map(|rest| target.join(rest.trim_start_matches('\\')))
            .filter(|p| p.is_file())
            .or_else(|| report.shortcuts.iter().chain(&report.start_menu).map(|s| s.target.clone()).next());
        let details = crate::uninstall::Details { name, publisher: app.publisher.clone(), version: app.version.clone(), icon };
        let made_uninstaller = crate::helpers::find(&[crate::uninstall::PROGRAM], &opts.host_dir)
            .and_then(|program| crate::uninstall::create(&target, &before, &details, &made, &made_dirs, &program, true));
        match made_uninstaller {
            Ok(notes) => {
                report.summary.notes.extend(notes);
                report.uninstaller = Some(target.join(crate::uninstall::EXE));
                crate::uninstall::forget_before(&target, &opts.cache_dir);
            }
            Err(e) => report.summary.problems.push(format!("the uninstaller: {e:#}")),
        }
    }
    Ok(report)
}

/// The install itself.
fn install_game(opts: &InstallOptions, sink: &Sink) -> Result<InstallReport> {
    sink(Event::Phase { name: "Scanning".into() });
    let first = scan(&opts.repack_dir, None)?;
    // Preferred: run the installer's own install script (exact result, any post-processing).
    if opts.script
        && opts.config.is_none()
        && let Some(setup) = &first.setup
    {
        let usable = crate::inno::Setup::open(setup).and_then(|inno| {
            ensure!(!inno.code.is_empty(), "the installer has no install script");
            let script = crate::pascal::Script::load(&inno.code)?;
            ensure!(script.find("CURSTEPCHANGED").is_some(), "the installer's script has no install procedure");
            Ok((inno, script))
        });
        match usable {
            Ok((inno, script)) => return install_scripted(opts, &first, setup, &inno, &script, sink),
            Err(e) => events::warn(sink, format!("can't run the installer's own script ({e:#}); extracting the archives directly")),
        }
    }
    let config_path = match &opts.config {
        Some(c) => c.clone(),
        None => {
            sink(Event::Phase { name: "Preparing codecs".into() });
            let setup = first.setup.as_deref().context("no Inno Setup installer (setup.exe) found in the repack folder")?;
            prepare_codecs(setup, &opts.cache_dir, sink)?
        }
    };
    let cfg = Config::load(&config_path)?;
    let scan = scan(&opts.repack_dir, Some(&cfg))?;
    for a in &scan.archives {
        match &a.archive.unlisted {
            // (So it is taken for game files: its contents are known only once unarc.dll runs.)
            Some(why) => events::info(sink, format!("{}: {}, {why}; taken as {}", a.archive.name(), human(a.archive.len), a.role.describe())),
            None => events::info(
                sink,
                format!("{}: {} → {}, {}", a.archive.name(), human(a.archive.len), human(a.archive.total_size()), a.role.describe()),
            ),
        }
    }

    let only = opts.only_archives.as_deref();
    if let Some(names) = only {
        ensure!(
            scan.archives.iter().any(|a| archive_wanted(&a.archive.path, Some(names))),
            "none of --archives matched a repack archive: {}",
            names.join(", ")
        );
        events::info(
            sink,
            format!(
                "only unpacking {}: other game archives are skipped",
                names.iter().map(|n| n.as_str()).collect::<Vec<_>>().join(", ")
            ),
        );
    }
    let (need, _) = install_need(&scan, None, only, Some(&opts.target_dir));
    if let Some(free) = crate::guard::free_space(&opts.target_dir) {
        ensure!(
            free > need + (1 << 30),
            "not enough space on the target drive: need {}, {} free",
            human(need),
            human(free)
        );
    }

    if opts.dry_run {
        events::info(sink, format!("would install {} of game files into {}", human(need), opts.target_dir.display()));
        return Ok(InstallReport {
            summary: Summary::default(),
            codec_dir: cfg.codec_dir(),
            scripts: Vec::new(),
            scripts_dir: None,
            md5_checked: 0,
            setup_files: 0,
            files_md5: 0,
            script_steps: 0,
            shortcuts: Vec::new(),
            ..Default::default()
        });
    }

    let mut md5_checked = 0;
    if opts.verify_md5 {
        sink(Event::Phase { name: "Verifying archives".into() });
        md5_checked = verify_md5(&scan, None, &opts.cancel, &opts.skip_verify, sink)?;
    }

    let by_role = |r: Role| scan.archives.iter().filter(|a| a.role == r).collect::<Vec<_>>();
    let codec_dir = cfg.codec_dir();

    let tools = by_role(Role::CodecTools);
    // (Taken out of the codec cache again when the install ends, whichever way it ends.)
    let _tools_in_cache = opts.config.is_none().then(|| CodecTools::new(&opts.cache_dir, &codec_dir, &tools));
    if !tools.is_empty() {
        sink(Event::Phase { name: "Extracting codec tools".into() });
        let s = run_role(&tools, &cfg, &codec_dir, true, opts, None, None, sink)?;
        ensure!(s.problems.is_empty() && !s.cancelled, "codec tools failed: {}", s.problems.join("; "));
    }

    let mut scripts = Vec::new();
    let mut scripts_dir = None;
    let script_archives = by_role(Role::Scripts);
    if !script_archives.is_empty() {
        sink(Event::Phase { name: "Setting aside installer scripts".into() });
        let dir = opts.cache_dir.join("scripts").join(opts.repack_dir.file_name().unwrap_or_default());
        let s = run_role(&script_archives, &cfg, &dir, true, opts, None, None, sink)?;
        if !s.problems.is_empty() {
            events::warn(sink, format!("installer scripts: {}", s.problems.join("; ")));
        }
        for a in &script_archives {
            for e in a.archive.entries.iter().filter(|e| !e.is_dir) {
                let p = e.path.to_ascii_lowercase();
                if p.ends_with(".bat") || p.ends_with(".cmd") {
                    scripts.push(dir.join(&e.path));
                }
            }
        }
        scripts_dir = Some(dir);
    }

    sink(Event::Phase { name: "Installing game files".into() });
    std::fs::create_dir_all(&opts.target_dir)?;
    // Resume: finished archives leave a marker per target folder; a retry skips them and
    // overwrites whatever the failed one left half-written.
    let target_key = sha1_smol::Sha1::from(opts.target_dir.to_string_lossy().to_lowercase()).digest().to_string();
    let done_dir = opts.cache_dir.join("progress").join(&target_key[..12]);
    let resuming = std::fs::read_dir(&done_dir).map(|mut d| d.next().is_some()).unwrap_or(false);
    if resuming {
        events::info(sink, "resuming an earlier install into this folder: finished archives are skipped");
    }
    let overwrite = opts.overwrite || resuming;

    // setup.exe carries a few files of its own for the game folder, and usually the repack's
    // list of installed-file MD5s: with it, every listed file is checked while it is written,
    // which replaces the installer's separate "verify files" pass.
    let inno = first.setup.as_ref().and_then(|s| match crate::inno::Setup::open(s) {
        Ok(i) => Some(i),
        Err(e) => {
            events::warn(sink, format!("can't read {}: {e:#}", s.display()));
            None
        }
    });
    let md5 = inno
        .as_ref()
        .and_then(|i| match md5_list_from_setup(i, None) {
            Ok(l) => l,
            Err(e) => {
                events::warn(sink, format!("installed-file MD5 list: {e:#}"));
                None
            }
        })
        .map(Arc::new);
    if let Some(l) = &md5 {
        events::info(sink, format!("{} files will be checked against the repack's MD5 list as they are written", l.len()));
    }

    let game: Vec<&ScannedArchive> = by_role(Role::Game)
        .into_iter()
        .filter(|a| archive_wanted(&a.archive.path, opts.only_archives.as_deref()))
        .collect();
    let mut summary = run_role(&game, &cfg, &opts.target_dir, overwrite, opts, Some(done_dir), md5.clone(), sink)?;
    let mut setup_files = 0;
    if !summary.cancelled
        && let Some(inno) = &inno
    {
        match install_setup_files(inno, &opts.target_dir, sink, None, false) {
            Ok(n) => setup_files = n,
            Err(e) => summary.problems.push(format!("files from setup.exe: {e:#}")),
        }
    }
    let mut files_md5 = 0;
    if !summary.cancelled
        && let Some(list) = &md5
    {
        sink(Event::Phase { name: "Checking files".into() });
        let in_archives = files_in_archives(&game);
        let entries: Vec<(&String, &ExpectedMd5)> = list.iter().collect();
        let check = check_md5_list(&entries, &opts.target_dir, in_archives.as_ref(), None, &opts.cancel);
        if check.after > 0 {
            events::info(sink, format!("{} files written by unarc.dll or an earlier run were hashed afterwards", check.after));
        }
        files_md5 = check.ok;
        summary.problems.extend(check.problems);
        summary.notes.extend(check.notes);
    }
    sink(Event::Phase { name: if summary.cancelled { "Cancelled".into() } else { "Done".into() } });
    Ok(InstallReport {
        summary,
        codec_dir,
        scripts,
        scripts_dir,
        md5_checked,
        setup_files,
        files_md5,
        script_steps: 0,
        app: inno.as_ref().map(|i| i.app.clone()),
        ..Default::default()
    })
}

/// The files codec-tool archives (`Role::CodecTools`) put in the codec cache, removed again
/// when this is dropped, at the end of the install. They come from the repack's archives on
/// every install, so nothing is lost; left there, they would be files that aren't setup.exe's
/// to the next install's check of the cache (`check_codec_cache`), which would extract the
/// installer again every time, not only the first time.
struct CodecTools {
    /// arc-unpack's cache folder (`--cache-dir`), which holds the codec folder `dir`.
    cache_dir: PathBuf,
    dir: PathBuf,
    files: Vec<PathBuf>,
}

impl CodecTools {
    fn new(cache_dir: &Path, dir: &Path, archives: &[&ScannedArchive]) -> CodecTools {
        let entries = archives.iter().flat_map(|a| a.archive.entries.iter().filter(|e| !e.is_dir));
        let files = entries.filter_map(|e| extract::safe_join(dir, &e.path).ok()).collect();
        CodecTools { cache_dir: cache_dir.to_path_buf(), dir: dir.to_path_buf(), files }
    }
}

impl Drop for CodecTools {
    fn drop(&mut self) {
        let mut dirs = BTreeSet::new();
        for f in &self.files {
            // Never through a link a program of the user's made in the cache meanwhile, on the
            // way to the codec folder too: once the install's last codec has exited, nothing
            // holds codecs\<key> open, and a junction put in its place (or in `setup`'s) would
            // lead these deletes, as administrator, to the files of the same names elsewhere.
            if f.starts_with(&self.cache_dir) && no_links_below(&self.cache_dir, f).is_ok() {
                let _ = std::fs::remove_file(f);
                dirs.extend(f.ancestors().skip(1).take_while(|d| d.starts_with(&self.dir) && *d != self.dir).map(Path::to_path_buf));
            }
        }
        // The folders they made, deepest first, when nothing else is left in them.
        let mut dirs: Vec<PathBuf> = dirs.into_iter().collect();
        dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for d in dirs {
            let _ = std::fs::remove_dir(d);
        }
    }
}

/// The files (MD5-list keys) the game archives hold, so that a listed file that's missing
/// because its part wasn't downloaded isn't taken for a problem (`check_md5_list`). None when
/// an archive's file list couldn't be read (`Archive::unlisted`): any listed file may be one of
/// its, so every missing one is a problem.
fn files_in_archives(game: &[&ScannedArchive]) -> Option<HashSet<String>> {
    if game.iter().any(|a| a.archive.unlisted.is_some()) {
        return None;
    }
    Some(game.iter().flat_map(|a| a.archive.entries.iter().filter(|e| !e.is_dir).map(|e| extract::md5_key(&e.path))).collect())
}

/// Installs by running the installer's own install script (see `setup_script`): every archive
/// extraction goes through arc-unpack's engine, the repack's own post-processing runs as the
/// script says, and the result is checked against the repack's MD5 list.
fn install_scripted(
    opts: &InstallOptions,
    scan: &Scan,
    setup_exe: &Path,
    inno: &crate::inno::Setup,
    script: &crate::pascal::Script,
    sink: &Sink,
) -> Result<InstallReport> {
    use crate::setup_script as ss;
    let abs = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let target = abs(&opts.target_dir);
    let selected: std::collections::BTreeSet<String> = match &opts.components {
        Some(list) => ss::with_exclusive_choices(inno, list.iter().map(|c| c.trim().to_ascii_lowercase()).filter(|c| !c.is_empty()).collect()),
        None => ss::apply_wizard_checks(
            inno,
            ss::default_components(inno, &ss::repack_files(&opts.repack_dir)),
            &ss::wizard_checks(inno, script, setup_exe, &opts.repack_dir),
        ),
    };
    events::info(sink, format!("running the installer's own install script; components: {}", selected.iter().cloned().collect::<Vec<_>>().join(", ")));
    // Optional parts the selection leaves out, and whether this only adds parts to a game that
    // is already installed (no base-game component selected).
    let parts = ss::parts_for(inno, &ss::repack_files(&opts.repack_dir), &selected);
    if parts.only_optional {
        let game = find_installed(inno, &target)?;
        events::info(sink, format!("adding parts to the game installed in {} ({} files)", target.display(), game.files));
    }
    if !parts.skip.is_empty() {
        events::info(sink, format!("not installing (unticked): {}", parts.skip.iter().cloned().collect::<Vec<_>>().join(", ")));
    }

    // What the script will do with this selection: which repack archives it needs (all must be
    // here), how much space they take, and what can be extracted early.
    let plan = match ss::plan_with(inno, script, setup_exe, &opts.repack_dir, &target, Some(selected.clone())) {
        Ok(p) => Some(p),
        Err(e) => {
            events::warn(sink, format!("couldn't plan the install ahead: {e:#}"));
            None
        }
    };
    if parts.only_optional
        && let Some(p) = &plan
    {
        ensure!(
            p.steps.iter().any(|s| matches!(s, ss::Step::Extract { .. })),
            "nothing to add: the selected parts' archives aren't in the repack folder"
        );
    }
    let needed = plan.as_ref().map(|p| ss::preflight(p, &opts.repack_dir));
    if let Some(pf) = &needed {
        ensure!(
            pf.missing.is_empty(),
            "the selected parts need {} which {} not in the repack folder: download {}, or don't select the parts that need {}",
            pf.missing.join(", "),
            if pf.missing.len() == 1 { "is" } else { "are" },
            if pf.missing.len() == 1 { "it" } else { "them" },
            if pf.missing.len() == 1 { "it" } else { "them" }
        );
    }
    let only = opts.only_archives.as_deref();
    if let Some(names) = only {
        ensure!(
            scan.archives.iter().any(|a| archive_wanted(&a.archive.path, Some(names))),
            "none of --archives matched a repack archive: {}",
            names.join(", ")
        );
        events::info(
            sink,
            format!(
                "only unpacking {}: other extract steps are skipped",
                names.iter().map(|n| n.as_str()).collect::<Vec<_>>().join(", ")
            ),
        );
    }
    let (need, packed) = install_need(scan, needed.as_ref(), only, Some(&target));
    if let Some(free) = crate::guard::free_space(&target) {
        ensure!(free > need + (1 << 30), "not enough space on the target drive: need {}, {} free", human(need), human(free));
    }
    if opts.dry_run {
        let plan = plan.context("the install script couldn't be planned")?;
        for (i, s) in plan.steps.iter().enumerate() {
            events::info(sink, format!("step {}: {s}", i + 1));
        }
        if let Some(e) = plan.error {
            events::warn(sink, format!("the script would stop: {e}"));
        }
        events::info(sink, format!("would install up to {} into {}", human(need), target.display()));
        let mut report = empty_report(PathBuf::new());
        report.script_steps = plan.steps.len();
        return Ok(report);
    }

    // The downloaded archives are checked against the repack's MD5 list while the install runs
    // (the same bytes are being read anyway). A damaged archive stops the install.
    sink(Event::Phase { name: "Installing".into() });
    sink(Event::Total { compressed: packed, output: need });
    let damaged: Mutex<Option<String>> = Mutex::new(None);
    // Only the archives this install uses are checked (not left-out parts, nor the base game's
    // archives when adding parts). With `--archives`, only those names.
    let uses: Option<HashSet<String>> = {
        let from_plan: Option<HashSet<String>> = needed.as_ref().map(|pf| pf.needed.iter().map(|p| norm_path(p)).collect());
        match (from_plan, only) {
            (plan, Some(names)) => Some(
                scan.archives
                    .iter()
                    .filter(|a| archive_wanted(&a.archive.path, Some(names)))
                    .map(|a| norm_path(&a.archive.path))
                    .filter(|p| plan.as_ref().is_none_or(|n| n.contains(p)))
                    .collect(),
            ),
            (plan, None) => plan,
        }
    };
    std::thread::scope(|threads| {
        let check = opts.verify_md5.then(|| {
            threads.spawn(|| match verify_md5(scan, uses.as_ref(), &opts.cancel, &opts.skip_verify, sink) {
                Ok(n) => n,
                Err(e) => {
                    if !opts.cancel.load(Ordering::Relaxed) {
                        *damaged.lock().unwrap() = Some(format!("{e:#}"));
                        opts.cancel.store(true, Ordering::Relaxed);
                    }
                    0
                }
            })
        });
        let report = run_scripted(opts, setup_exe, inno, script, sink, &target, selected, &parts, plan.as_ref());
        let md5_checked = check.map(|c| c.join().unwrap_or(0)).unwrap_or(0);
        let damaged = damaged.lock().unwrap().take();
        match (report, damaged) {
            // The archive differs from the list, yet every installed file was verified.
            (Ok(mut r), Some(why)) if r.files_md5 > 0 && r.summary.problems.is_empty() && !r.summary.cancelled => {
                // (Files RTPatch couldn't find are explained in their own note.)
                let explained = r.summary.notes.iter().any(|n| n.contains("left unpatched by the repack's own patch step"));
                let or = if explained { ", or is explained above" } else { "" };
                r.summary.notes.push(format!("{why} (every installed file still matched the repack's MD5 list{or})"));
                r.md5_checked = md5_checked;
                Ok(r)
            }
            (_, Some(why)) => bail!("{why}. The install was stopped; the partly installed game folder can be deleted."),
            (report, None) => report.map(|mut r| {
                r.md5_checked = md5_checked;
                r
            }),
        }
    })
    .map(|mut r| {
        // Runtimes the game needs, once the game itself is in place.
        if opts.runtimes && r.summary.problems.is_empty() && !r.summary.cancelled {
            let list = crate::runtimes::of_repack(inno, Some(script), &ss::repack_files(&opts.repack_dir));
            let missing = crate::runtimes::missing(&list);
            if missing.is_empty() {
                r.runtimes.push("All the runtimes this game needs are already installed".into());
            } else {
                sink(Event::Phase { name: "Installing runtimes".into() });
                let (done, problems) = crate::runtimes::install(inno, &missing, &opts.cache_dir.join("runtimes"), sink);
                r.runtimes = done;
                r.summary.problems.extend(problems.into_iter().map(|p| format!("runtime {p}")));
                sink(Event::Phase { name: "Done".into() });
            }
        }
        r
    })
}

/// The install itself: the script's steps, the installer's own files, the final file check.
#[allow(clippy::too_many_arguments)]
fn run_scripted(
    opts: &InstallOptions,
    setup_exe: &Path,
    inno: &crate::inno::Setup,
    script: &crate::pascal::Script,
    sink: &Sink,
    target: &Path,
    selected: std::collections::BTreeSet<String>,
    parts: &crate::setup_script::Parts,
    plan: Option<&crate::setup_script::Plan>,
) -> Result<InstallReport> {
    use crate::setup_script::{self as ss, Folders, InnoHost};
    let abs = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let target = target.to_path_buf();
    let md5_checked = 0;

    // A fresh copy of the installer's temporary files per run: the script edits some of them.
    let run_dir = fresh_run_dir(&opts.cache_dir, &target)?;
    let tmp = run_dir.join("tmp");
    ss::prepare_tmp(inno, &tmp).context("unpacking the installer's temporary files")?;
    // CLS.ini carries "{app}" placeholders (codecs' temp folders) the installer fills in.
    for name in ["CLS.ini", "cls.ini"] {
        let p = tmp.join(name);
        if let Ok(b) = std::fs::read(&p) {
            let text = String::from_utf8_lossy(&b);
            if text.contains("{app}") {
                std::fs::write(&p, text.replace("{app}", &target.to_string_lossy()))?;
            }
            break;
        }
    }
    crate::memlimit::set(opts.memory_limit);
    let (free, physical) = crate::guard::memory();
    if let Some(note) = crate::memlimit::make_safe(&tmp, physical) {
        events::info(sink, note);
    }
    if let Some(limit) = opts.memory_limit {
        events::info(sink, crate::memlimit::apply(&tmp, limit, physical));
    } else if let Some(note) = crate::memlimit::size_fogg(&tmp, free) {
        events::info(sink, note);
    }
    std::fs::create_dir_all(&target)?;

    let md5 = match md5_list_from_setup(inno, Some(&selected)) {
        Ok(l) => l.map(Arc::new),
        Err(e) => {
            events::warn(sink, format!("installed-file MD5 list: {e:#}"));
            None
        }
    };

    // Repack archives the script extracts later start early, into a staging folder next to the
    // game folder, while earlier steps run; at their step they are moved into place.
    let staging = staging_dir(&target);
    let _ = std::fs::remove_dir_all(&staging);
    // (Not when adding parts: their archives replace game files one at a time, with backups.)
    // Skip prefetch for `--archives`: a selective retry must not stage a second full copy of a
    // large bin next to the game (often not enough free space), and elevation does not keep
    // ARC_UNPACK_NO_PREFETCH.
    let prefetch = match plan {
        Some(p)
            if !parts.only_optional
                && opts.only_archives.is_none()
                && std::env::var_os("ARC_UNPACK_NO_PREFETCH").is_none() =>
        {
            plan_prefetches(p, &abs(&opts.repack_dir), &target, &staging)
        }
        _ => Vec::new(),
    };

    let mut runner = ScriptRunner {
        opts,
        sink,
        md5: md5.clone(),
        app: target.clone(),
        tmp: tmp.clone(),
        summary: Summary::default(),
        configs: Vec::new(),
        n: 0,
        prefetch,
        changes: HashMap::new(),
        steps_total: plan.map(|p| p.steps.len()).unwrap_or(0),
        backup: parts.only_optional.then(|| target.join(BACKUP_DIR)),
        background: Vec::new(),
        tuned: HashSet::new(),
        standins: (std::env::var_os("ARC_UNPACK_NO_TOOL_STANDINS").is_none())
            .then(|| crate::helpers::find(&[crate::tools::PROGRAM], &opts.host_dir).ok())
            .flatten()
            .map(|p| (p, run_dir.join(crate::tools::MAP_FILE), run_dir.join("tool-originals"))),
        overlapped: Vec::new(),
        safe_tools: HashMap::new(),
        spinning: HashMap::new(),
        volumes: HashMap::new(),
        unpatched: Default::default(),
    };
    let folders = Folders { app: target.clone(), tmp: tmp.clone(), src: abs(&opts.repack_dir), setup_exe: abs(setup_exe) };
    let mut host = InnoHost::new(folders, inno, selected.clone(), &mut runner);
    host.parts = parts.clone();
    let mut vm = crate::pascal::Vm::new(script);
    let mut script_error = None;
    let mut setup_files = 0;
    // Inno's order: ssInstall, then its [Files], then ssPostInstall (where repacks unpack), ssDone.
    for step in [ss::SS_INSTALL, ss::SS_POST_INSTALL, ss::SS_DONE] {
        if step == ss::SS_POST_INSTALL {
            match install_setup_files(inno, &target, sink, Some(&selected), parts.only_optional) {
                Ok(n) => setup_files = n,
                Err(e) => script_error = Some(format!("files from setup.exe: {e:#}")),
            }
        }
        if script_error.is_some() {
            break;
        }
        if let Err(e) = ss::run_step(script, &mut vm, &mut host, step) {
            script_error = Some(format!("{e:#}"));
        }
    }
    let messages = std::mem::take(&mut host.messages);
    let script_steps = host.steps.len();
    drop(host);
    runner.finish_background(script_error.is_some());
    runner.report_standins();
    runner.discard_prefetches();
    let _ = std::fs::remove_dir_all(&staging);
    let mut summary = runner.summary;
    let unpatched = runner.unpatched;
    summary.notes.extend(messages);
    if opts.cancel.load(Ordering::Relaxed) {
        summary.cancelled = true;
    } else if let Some(e) = script_error {
        summary.problems.push(format!("the installer's script stopped: {e}"));
    }

    // Adding parts: the merge of the parts' file lists into the game's was left out with the
    // base game's archives; done here. Only the parts' files are checked then.
    let mut part_keys = None;
    if parts.only_optional && !summary.cancelled && summary.problems.is_empty() {
        match merge_part_lists(inno, &target, &selected) {
            Ok(k) => part_keys = Some(k),
            Err(e) => summary.problems.push(format!("adding the parts' files to the game's file list: {e:#}")),
        }
    }
    let mut files_md5 = 0;
    if !summary.cancelled
        && let Some(list) = &md5
    {
        sink(Event::Phase { name: "Checking files".into() });
        // Check what the installed list (after the script merged optional parts) names.
        let wanted = match part_keys {
            Some(k) => Some(k),
            None => md5_keys_on_disk(inno, &target),
        };
        let entries: Vec<(&String, &ExpectedMd5)> = list.iter().filter(|(k, _)| wanted.as_ref().is_none_or(|w| w.contains(*k))).collect();
        let check = check_md5_list(&entries, &target, None, Some(&unpatched), &opts.cancel);
        files_md5 = check.ok;
        summary.problems.extend(check.problems);
        summary.notes.extend(check.notes);
    }
    let _ = std::fs::remove_dir_all(&run_dir);
    let shortcuts = ss::desktop_shortcuts(inno, &selected, &target).into_iter().filter(|s| s.target.is_file()).collect();
    let start_menu = ss::start_menu_shortcuts(inno, &selected, &target).into_iter().filter(|s| s.target.is_file()).collect();
    sink(Event::Phase { name: if summary.cancelled { "Cancelled".into() } else { "Done".into() } });
    Ok(InstallReport {
        summary,
        codec_dir: tmp,
        scripts: Vec::new(),
        scripts_dir: None,
        md5_checked,
        setup_files,
        files_md5,
        script_steps,
        shortcuts,
        start_menu,
        app: Some(inno.app.clone()),
        added_parts: parts.only_optional,
        ..Default::default()
    })
}

/// The install's own folder for the installer's temporary files, `run\<key>` in the cache (by
/// the game folder `target`), empty and made just now (`fresh_dir`). Its codecs and tools run
/// as administrator, and its key is easy to tell (the SHA-1 of the game folder's path, which
/// the game's Settings → Apps entry gives when it is reinstalled or parts are added): a DLL a
/// program of the user's left there, made undeletable, would run beside them.
fn fresh_run_dir(cache_dir: &Path, target: &Path) -> Result<PathBuf> {
    let target_key = sha1_smol::Sha1::from(target.to_string_lossy().to_lowercase()).digest().to_string();
    let run_dir = cache_dir.join("run").join(&target_key[..12]);
    fresh_dir(cache_dir, &run_dir).context("the install's temporary folder")?;
    Ok(run_dir)
}

/// Space the install needs (everything the needed archives hold; inner archives are extracted
/// and deleted again) and the compressed bytes it reads. Without a plan: every archive.
pub fn needed_size(scan: &Scan, needed: Option<&crate::setup_script::Preflight>) -> (u64, u64) {
    install_need(scan, needed, None, None)
}

/// Like [`needed_size`], optionally limited to `--archives` and reduced by files already in
/// `target` (a retry that overwrites a full-size file needs no more room for it).
pub fn install_need(scan: &Scan, needed: Option<&crate::setup_script::Preflight>, only: Option<&[String]>, target: Option<&Path>) -> (u64, u64) {
    // Script paths can carry doubled separators ("R:\\fg-01.bin" from "{src}\\..." with
    // {src} = "R:\\"): compare normalized, case-insensitively.
    let needed: Option<Vec<String>> = needed.map(|n| n.needed.iter().map(|x| norm_path(x)).collect());
    let archives = scan.archives.iter().filter(|a| {
        needed.as_ref().is_none_or(|n| n.contains(&norm_path(&a.archive.path))) && archive_wanted(&a.archive.path, only)
    });
    let packed = archives.clone().map(|a| a.archive.len).sum();
    let bytes = archives.map(|a| match target {
        Some(dir) if dir.as_os_str().len() > 0 => remaining_for_archive(&a.archive, dir),
        _ => unpacked_size(&a.archive),
    }).sum();
    (bytes, packed)
}

/// File names from a comma/semicolon list (`fg-03.bin, fg-04.bin`), for `--archives` / the window.
pub fn parse_archive_names(s: &str) -> Option<Vec<String>> {
    let names: Vec<String> = s
        .split(|c| c == ',' || c == ';')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(|x| Path::new(x).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| x.to_string()))
        .collect();
    (!names.is_empty()).then_some(names)
}

/// Whether this archive is one `--archives` asked to unpack (`None` = every archive).
pub fn archive_wanted(archive: &Path, only: Option<&[String]>) -> bool {
    let Some(only) = only else { return true };
    let name = archive.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    only.iter().any(|n| {
        let n = Path::new(n).file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_else(|| n.clone());
        n.eq_ignore_ascii_case(&name)
    })
}

/// Bytes still needed for `archive`'s files under `target`: each file's size less what is
/// already there (same path under `target` or `target\game`, which is where FitGirl scripts put them).
fn remaining_for_archive(a: &Archive, target: &Path) -> u64 {
    if a.unlisted.is_some() {
        return a.len;
    }
    a.entries.iter().filter(|e| !e.is_dir).map(|e| {
        let have = existing_entry_bytes(target, &e.path).min(e.size);
        e.size.saturating_sub(have)
    }).sum()
}

fn existing_entry_bytes(target: &Path, rel: &str) -> u64 {
    let rel = rel.replace('/', "\\");
    for p in [target.join(&rel), target.join("game").join(&rel)] {
        if let Ok(m) = std::fs::metadata(p) {
            return m.len();
        }
    }
    0
}

/// What an archive unpacks to, for the space check. One whose directory arc-unpack can't read
/// (`Archive::unlisted`) counts its own size: a guess, nothing more is known before unarc.dll
/// reads it.
fn unpacked_size(a: &Archive) -> u64 {
    if a.unlisted.is_some() { a.len } else { a.total_size() }
}

/// A path for comparing: absolute, normalized (script paths can carry doubled separators) and
/// lower case.
fn norm_path(p: &Path) -> String {
    let p = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    p.components().collect::<PathBuf>().to_string_lossy().to_lowercase()
}

fn empty_report(codec_dir: PathBuf) -> InstallReport {
    InstallReport {
        summary: Summary::default(),
        codec_dir,
        scripts: Vec::new(),
        scripts_dir: None,
        md5_checked: 0,
        setup_files: 0,
        files_md5: 0,
        script_steps: 0,
        ..Default::default()
    }
}

/// Keys of the MD5 lists as they are in the game folder after the script ran (it may have
/// merged optional parts' lists into the main one), or None if there are none.
fn md5_keys_on_disk(inno: &crate::inno::Setup, target: &Path) -> Option<HashSet<String>> {
    let mut list = Md5List::new();
    for f in &inno.files {
        let Some(rel) = f.app_relative() else { continue };
        if !rel.to_ascii_lowercase().ends_with(".md5") {
            continue;
        }
        let Ok(text) = std::fs::read(target.join(rel)) else { continue };
        let mut base: Vec<&str> = rel.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        base.pop();
        parse_installed_md5(&md5_list_text(&text), &base, &mut list);
    }
    (!list.is_empty()).then(|| list.into_keys().collect())
}

/// Adding parts: where game files a part replaces are kept (inside the game folder).
pub const BACKUP_DIR: &str = "_arc-unpack-backup";

/// Carries out the script's steps with arc-unpack's engine.
struct ScriptRunner<'a> {
    opts: &'a InstallOptions,
    sink: &'a Sink,
    md5: Option<Arc<Md5List>>,
    app: PathBuf,
    summary: Summary,
    /// Codec configs imported from the script's arc.ini, by (path, content hash).
    configs: Vec<(PathBuf, String, Config)>,
    n: usize,
    tmp: PathBuf,
    prefetch: Vec<Prefetch>,
    /// Changes the script has made so far to each codec config, by lowercase file name.
    changes: HashMap<String, usize>,
    /// Steps in the plan (0 if unknown).
    steps_total: usize,
    /// Adding parts: game files an archive replaces are moved under here first.
    backup: Option<PathBuf>,
    /// Programs the script started without waiting for them, by name.
    background: Vec<(String, std::process::Child)>,
    /// Processes already tuned (see `exec`).
    tuned: HashSet<u32>,
    /// Stand-ins for repack tools we know exactly (src/tools.rs): the stand-in program, the
    /// list of stand-ins and where the originals go. None: disabled or not found.
    standins: Option<(PathBuf, PathBuf, PathBuf)>,
    /// Tool steps running beside the next steps (see `step_touches`), and which programs
    /// qualify, by path, size and time.
    overlapped: Vec<Overlapped>,
    safe_tools: HashMap<ToolFile, Option<ToolKind>>,
    /// Whether the disk under each volume a step ran on spins (`guard::seek_penalty`), by
    /// `guard::volume_of`'s name, asked once per volume (see `spins`).
    spinning: HashMap<String, bool>,
    /// Each folder's volume (`guard::volume_of`), asked once per folder (see `volume`).
    volumes: HashMap<PathBuf, Option<String>>,
    /// Game files RTPatch steps couldn't find on this PC, as they were before (see
    /// `note_unpatchable`).
    unpatched: crate::rtpatch::Unpatched,
}

/// A program file as told apart for `ScriptRunner::safe_tools`: its path, size and time.
type ToolFile = (PathBuf, (u64, Option<std::time::SystemTime>));

/// A step running beside the next steps: a tool, or the extraction of an archive an earlier step
/// made (see `overlap_extract`).
struct Overlapped {
    n: usize,
    /// The tool and its arguments, or the archive (and no arguments).
    program: PathBuf,
    args: String,
    job: Job,
    cpu: Option<crate::perf::CpuJob>,
    started: std::time::Instant,
    /// The files and folders it touches (see `step_touches`).
    touches: Touches,
    /// What it may take in memory (`step_need`; u64::MAX if that isn't told).
    need: u64,
    /// What it may write (`disk_bytes`; u64::MAX if that isn't told), and on which volume: its
    /// working folder's (`guard::volume_of`; None if that isn't told).
    disk: u64,
    volume: Option<String>,
    /// Whether it reads or writes big files on a spinning disk (see `seek_room`).
    heavy: bool,
}

/// What runs for a step in flight.
enum Job {
    Process(std::process::Child),
    /// `extract::run` on a thread of its own, stopped through `cancel`.
    Extract { handle: Option<std::thread::JoinHandle<Result<Summary>>>, cancel: Arc<AtomicBool> },
}

/// How long programs the script started without waiting may run on after the script ended.
const BACKGROUND_GRACE: std::time::Duration = std::time::Duration::from_secs(300);

/// A repack archive the script will extract later, extracted early into a staging folder.
struct Prefetch {
    archive: PathBuf,
    out: PathBuf,
    base: Option<String>,
    /// The codec config it uses, relative to `{tmp}`, and its lowercase file name.
    cfg_rel: PathBuf,
    cfg_name: String,
    /// How many changes the script makes to that config before this step: the early
    /// extraction starts once the real run has made them all, so it uses the same config.
    changes_before: usize,
    stage: PathBuf,
    cancel: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<Result<Summary>>>,
    used: bool,
    /// The programs its codecs run (worked out once its config is final).
    programs: Option<Vec<PathBuf>>,
    /// The first of them still missing when it was last tried (unpacked by a later step).
    missing: Option<PathBuf>,
    /// Moves its files in, in the archive's order, while a program started without waiting
    /// runs (see `take_prefetch`).
    publish: Option<Arc<crate::publish::Publisher>>,
    /// What it unpacks to (`unpacked_size`): recorded when it starts, or looked at once before
    /// (see `ScriptRunner::early_bytes`).
    bytes: Option<u64>,
}

/// The codec programs an archive's blocks run, given by a path (`xt\xtool.exe`, or absolute).
/// Scripts often unpack these into their temp folder in an early step; an early extraction
/// waits until they are there. (Bare names may be found on PATH, so they aren't waited for.)
fn codec_programs(cfg: &Config, archive: &Path) -> Vec<PathBuf> {
    let Ok(a) = Archive::open(archive) else { return Vec::new() };
    let mut out: Vec<PathBuf> = Vec::new();
    for b in &a.blocks {
        let Ok(stages) = cfg.resolve(&b.method) else { continue }; // unarc.dll's job, not ours
        for s in Config::flatten(&stages) {
            if let crate::config::Codec::External(e) = &s.codec {
                // (A program that isn't there yet keeps its relative path: inside codec_dir.)
                let p = PathBuf::from(&e.argv[0]);
                let p = if p.is_absolute() {
                    p
                } else if p.components().count() > 1 {
                    cfg.codec_dir().join(p)
                } else {
                    continue;
                };
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// Staging folder for early extractions: next to the game folder (same drive, so moving the
/// files in is a rename) and outside it (the script never sees it).
fn staging_dir(target: &Path) -> PathBuf {
    let name = target.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "game".into());
    target.with_file_name(format!("{name}.arc-unpack-staging"))
}

fn is_batch(p: &Path) -> bool {
    p.extension().is_some_and(|e| e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd"))
}

/// Exit codes that don't mean failure:
/// - fart.exe (FART 1.99b, FitGirl's find-and-replace) returns how many replacements it made;
///   only -1 to -4 are errors;
/// - FitGirl's buildNN.bat files end by deleting themselves, so cmd then fails to read the next
///   line and returns 1.
fn benign_exit(program: &Path, code: i32) -> bool {
    let fart = program.file_name().is_some_and(|n| n.eq_ignore_ascii_case("fart.exe"));
    (fart && code >= 0) || (is_batch(program) && code == 1 && !program.exists())
}

/// Can the batch file `bat` (run in `dir`) change what an early extraction with codec config
/// `cfg_name` depends on: the config itself, or anything else in the temp folder `tmp` (codec
/// programs, CLS.ini)? Read with the run.exe lists it passes on. FitGirl's buildNN.bat files
/// only use `{tmp}\work\` (their tools and lists) and the game folder. Anything unclear counts
/// as yes: an unreadable file, another batch file, the config's name as a word, a path into
/// `{tmp}` outside `work\`, or running in `{tmp}` itself.
fn batch_touches(bat: &Path, dir: &Path, cfg_name: &str, tmp: &Path) -> bool {
    let lower = |p: &Path| p.to_string_lossy().to_lowercase().trim_end_matches('\\').to_string();
    let tmp_l = format!("{}\\", lower(tmp));
    let work = format!("{tmp_l}work\\");
    let dir_l = format!("{}\\", lower(dir));
    if dir_l.starts_with(&tmp_l) && !dir_l.starts_with(&work) {
        return true;
    }
    let read = |p: &Path| std::fs::read(p).ok().map(|b| b.iter().map(|&c| (c as char).to_ascii_lowercase()).collect::<String>());
    let Some(text) = read(bat) else { return true };
    let mut texts = vec![text.clone()];
    for line in text.lines().filter(|l| l.contains("run.exe")) {
        // "<tmp>\work\run.exe" " " <url> "<tmp>\work\fitgirl01.txt" 0: the list is the third
        // word after run.exe.
        let words = cmd_words(line);
        let Some(list) = words.iter().position(|w| w.ends_with("run.exe")).and_then(|i| words.get(i + 3)) else { return true };
        let list = Path::new(list);
        let list = if list.is_absolute() { list.to_path_buf() } else { dir.join(list) };
        match read(&list) {
            Some(t) => texts.push(t),
            None => return true,
        }
    }
    let own = bat.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    texts.iter().any(|t| {
        has_word(t, cfg_name)
            || t.match_indices(&tmp_l).any(|(i, _)| !t[i + tmp_l.len()..].starts_with("work\\"))
            || t.split(|c: char| c.is_whitespace() || "\"&|<>()".contains(c)).any(|w| {
                let name = w.rsplit(['\\', '/']).next().unwrap_or("");
                (name.ends_with(".bat") || name.ends_with(".cmd")) && name != own
            })
    })
}

/// The program an Exec step of the script starts for `program`, and its command line. As Inno's
/// Exec does, a batch file runs through cmd.exe: Windows' own, not the environment's ComSpec,
/// which a program of the user's can set (see `sysdirs`).
///
/// Every cmd.exe starts with /D: without it, cmd first runs the AutoRun commands in
/// HKCU\Software\Microsoft\Command Processor (`cmd /?`), which any program of the user's can
/// write without administrator rights. Set once, AutoRun would run as administrator in nearly
/// every install (the batch steps, and the script's `{cmd} /C` lines), also of a freshly
/// downloaded arc-unpack. /D turns off AutoRun only, and cmd treats the rest of the line as before
/// (its quotes too): what the step does is the same. The cmd.exe a repack's own programs or
/// batch files start themselves are theirs.
fn exec_line(program: &Path, args: &str) -> (PathBuf, String) {
    if is_batch(program) {
        return (crate::sysdirs::cmd(), format!("/D /C \"\"{}\"{args}\"", program.display()));
    }
    let args = args.trim_start();
    // (`runnable` lets the script start no cmd.exe but Windows' own, by its {cmd} path; a
    // repack's own program by that name is no cmd.exe to give /D.)
    let line = if !crate::sysdirs::is_cmd(program) {
        args.to_string()
    } else if args.is_empty() {
        "/D".to_string()
    } else {
        format!("/D {args}")
    };
    (program.to_path_buf(), line)
}

/// The command that starts an Exec step's `program` (`exec_line`), with Windows' cmd.exe as
/// its ComSpec (`sysdirs::comspec`): the cmd.exe of a batch step or a `{cmd} /C` line starts
/// ComSpec's program for a FOR /F command and each side of a pipe, which one set in the user's
/// environment would make theirs, run as administrator. (`main` gives arc-unpack's own process
/// that value too; this holds also where arc-unpack is used as a library, as in its tests.)
fn step_command(program: &Path, args: &str) -> std::process::Command {
    let (exe, line) = exec_line(program, args);
    let mut cmd = std::process::Command::new(exe);
    raw_arg(&mut cmd, &line);
    cmd.env("ComSpec", crate::sysdirs::comspec());
    cmd
}

/// What a step's program is told about the stand-ins (`tools::substitute`): their list (`map`,
/// None without stand-ins) and arc-unpack's program (`cli`, for the FreeArc ones,
/// `tools::freearc_extract`), each only from here. The stand-in runs the program named in
/// ARC_UNPACK_SELF as administrator: one inherited from the user's environment (HKCU\Environment,
/// which any program of the user's can set) would run on every later install of a repack with
/// FreeArc's unarc as a tool, also from a freshly downloaded arc-unpack.
fn standin_env(cmd: &mut std::process::Command, map: Option<&Path>, cli: Option<PathBuf>) {
    cmd.env_remove(crate::tools::MAP_ENV).env_remove(crate::tools::SELF_ENV);
    if let Some(map) = map {
        cmd.env(crate::tools::MAP_ENV, map);
        if let Some(cli) = cli {
            cmd.env(crate::tools::SELF_ENV, cli);
        }
    }
}

/// arc-unpack's program for the FreeArc stand-ins: this one, arc-unpack.exe, the window or
/// arc-unpack-vanta.exe, which take the stand-in's `extract` command line themselves
/// (`tools::extract_main`). Never one found
/// elsewhere: an arc-unpack.exe next to the window in Downloads came from somewhere else, and,
/// planted once, would run as administrator on every later install.
fn cli_exe() -> Option<PathBuf> {
    cli_exe_for(std::env::current_exe().ok()?)
}

/// `cli_exe` for the program `me`: itself when it is arc-unpack.exe or the window (the
/// programs that take the stand-in's command line), else none; never a file next to it.
fn cli_exe_for(me: PathBuf) -> Option<PathBuf> {
    let name = me.file_name()?.to_string_lossy().to_ascii_lowercase();
    ["arc-unpack.exe", "arc-unpack-gui.exe", "arc-unpack-vanta.exe"].contains(&name.as_str()).then_some(me)
}

/// A cmd command line's `&&`-chained commands (quotes respected); None if it uses `&` alone.
fn split_and_and(line: &str) -> Option<Vec<&str>> {
    let (mut out, mut start, mut quoted) = (Vec::new(), 0, false);
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => quoted = !quoted,
            b'&' if !quoted => {
                if b.get(i + 1) != Some(&b'&') {
                    return None;
                }
                out.push(line[start..i].trim());
                i += 2;
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(line[start..].trim());
    (!quoted && out.iter().all(|s| !s.is_empty())).then_some(out)
}

/// `word` as a path, relative to `dir` unless absolute.
fn resolve_in(dir: &Path, word: &str) -> PathBuf {
    let p = Path::new(word);
    if p.is_absolute() { p.to_path_buf() } else { dir.join(p) }
}

/// A path for comparing: absolute, `.`/`..` resolved, lowercase, no trailing separator, and no
/// trailing spaces or dots in a name: Windows drops them from the last (SE3's builder maps name
/// `143\FAAN_chunk\.101.dat ` for `.101.dat`), and dropping them everywhere can only make more
/// paths compare equal. Lowercase after uppercase: NTFS compares names in capitals, where ſ is
/// S (lowercase alone would keep ſ and s apart).
fn path_key(p: &Path) -> Option<String> {
    let out = plain_path(p)?;
    Some(out.to_string_lossy().to_uppercase().to_lowercase().replace('/', "\\").trim_end_matches('\\').to_string())
}

/// `p` as `path_key` reads it, in its own case: `.`/`..` resolved, no trailing spaces or dots
/// in a name.
fn plain_path(p: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            std::path::Component::CurDir => {}
            std::path::Component::Normal(n) => {
                let n = n.to_string_lossy();
                let n = n.trim_end_matches([' ', '.']);
                if n.is_empty() {
                    return None;
                }
                out.push(n);
            }
            c => out.push(c),
        }
    }
    Some(out)
}

/// `path_key` of `p` with its short (8.3) names spelled out (`spelled_out`), when it has a ~ and
/// they can be, and the key of the file or folder spelled out last (whose name was read for
/// that). Otherwise its own key, ~ and all. On GitHub's runners %TEMP% is
/// C:\Users\RUNNER~1\AppData\Local\Temp: a cache, game or repack folder given through a short
/// name puts a ~ in every path of its steps (before, every one of them ran alone for it:
/// `touch_key`).
fn long_key(p: &Path) -> Option<(String, Option<String>)> {
    let key = path_key(p)?;
    if key.contains('~')
        && let Some((long, last)) = plain_path(p).as_deref().and_then(spelled_out)
        && let (Some(k), Some(l)) = (path_key(&long), path_key(&last))
    {
        return Some((k, Some(l)));
    }
    Some((key, None))
}

/// `p` (`plain_path`) as Windows will find it: GetLongPathNameW (which looks a short name up in
/// its folder, and leaves other names as they are) on its part up to its last name with a ~, and
/// the rest after it as it is; with that part, spelled out. None for no ~, or when that part
/// isn't there (a short name of nothing yet) or Windows doesn't say.
fn spelled_out(p: &Path) -> Option<(PathBuf, PathBuf)> {
    let parts: Vec<_> = p.components().collect();
    let last = parts.iter().rposition(|c| c.as_os_str().to_string_lossy().contains('~'))?;
    let head = long_path_name(&parts[..=last].iter().collect::<PathBuf>())?;
    let mut long = head.clone();
    long.extend(&parts[last + 1..]);
    Some((long, head))
}

#[cfg(windows)]
fn long_path_name(p: &Path) -> Option<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;
    let wide: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
    let mut buf = vec![0u16; 512];
    // (Twice at most: the second time as long as the first one asked for.)
    for _ in 0..2 {
        // SAFETY: `wide` ends with a zero, and the buffer holds `buf.len()` characters.
        let n = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        match n {
            0 => return None,
            // Too small: `n` is the size it needs, with the terminating zero.
            n if n >= buf.len() => buf.resize(n, 0),
            n => return Some(PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]))),
        }
    }
    None
}

#[cfg(not(windows))]
fn long_path_name(_: &Path) -> Option<PathBuf> {
    None
}

/// What extracting `archive` (with its config `arc_ini` and codec programs `programs`) into `out`
/// touches: it reads those and writes each of the archive's `entries` there (with its folders).
/// Err when a path can't be compared, or holds a short (8.3) name, which may be another name of
/// a file another step names.
fn extract_touches<'a>(archive: &Path, arc_ini: &Path, programs: &[PathBuf], out: &Path, entries: impl Iterator<Item = &'a str>) -> Result<Touches, String> {
    let key = |p: &Path| -> Result<String, String> {
        let k = path_key(p).ok_or_else(|| format!("{} can't be compared", p.display()))?;
        if k.contains('~') {
            return Err(format!("{} may be a short (8.3) name", p.display()));
        }
        Ok(k)
    };
    let mut t = Touches::default();
    for p in [archive, arc_ini].into_iter().chain(programs.iter().map(PathBuf::as_path)) {
        t.reads.push(key(p)?);
    }
    for e in entries {
        let path = extract::safe_join(out, e).map_err(|e| format!("{e:#}"))?;
        t.writes.push(key(&path)?);
    }
    Ok(t)
}

/// Whether two `path_key`s meet: the same file, or one inside the other's folder.
fn meets(x: &str, y: &str) -> bool {
    let inside = |a: &str, b: &str| a.len() > b.len() && a.starts_with(b) && a.as_bytes()[b.len()] == b'\\';
    x == y || inside(x, y) || inside(y, x)
}

/// What a step running beside others touches (see `step_touches`), as `path_key`s.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Touches {
    /// Files and folders it may create, change or delete (or only read: its command line
    /// doesn't say which).
    writes: Vec<String>,
    /// Files it only reads: its program, builder.exe's inputs. Steps that only read the same
    /// file run at once (SE3's builder maps share files across folders).
    reads: Vec<String>,
    /// Files read now to tell the rest (builder.exe's map): no step in flight may change them.
    settled: Vec<String>,
    /// Files and folders a short (8.3) name in its paths was spelled out to (`long_key`): that
    /// name is theirs only while they are there, so no step in flight may delete or rename them
    /// (`may_rename`), and nothing before it in its line.
    named: Vec<String>,
    /// del/copy wildcards `<folder>\<prefix>*` (see `glob_of`), as (folder, lowercase prefix):
    /// every file in the folder whose name may match, now or once another step made it. Files
    /// it changes (del) or reads (copy).
    globs: Vec<(String, String)>,
    /// What its tools may take in memory, one by one (see `step_need`).
    memory: Vec<Need>,
    /// What its commands may write, together (see `disk_bytes`).
    disk: Vec<Disk>,
}

impl Touches {
    /// Adds what another command of the same step touches, after this one's.
    fn absorb(&mut self, other: Touches) {
        self.writes.extend(other.writes);
        self.reads.extend(other.reads);
        self.settled.extend(other.settled);
        self.named.extend(other.named);
        self.globs.extend(other.globs);
        self.memory.extend(other.memory);
        self.disk.extend(other.disk);
    }

    /// Whether this step may create, change or delete the file or folder `path`.
    fn may_change(&self, path: &str) -> bool {
        self.writes.iter().any(|w| meets(w, path)) || self.globs.iter().any(|g| glob_meets(g, path))
    }

    /// Whether this step may delete, rename or replace the file or folder `entry` itself: a
    /// write of it or of a folder it is in, or a wildcard that may find it or a folder it is in.
    /// Not what it writes inside it (`may_change`): a file made in a folder leaves the folder's
    /// names, its short one too, as they are (on GitHub's runners every step writes inside
    /// C:\Users\RUNNER~1).
    fn may_rename(&self, entry: &str) -> bool {
        let finds = |(folder, prefix): &(String, String)| {
            entry.strip_prefix(folder.as_str()).and_then(|r| r.strip_prefix('\\')).is_some_and(|r| may_match(r.split('\\').next().unwrap_or_default(), prefix))
        };
        self.writes.iter().any(|w| meets(w, entry) && w.len() <= entry.len()) || self.globs.iter().any(finds)
    }

    /// What keeps this step and `other` from running at the same time, if anything: a file or
    /// folder one of them changes and the other touches.
    fn conflict(&self, other: &Touches) -> Option<String> {
        let changed = |a: &Touches, b: &Touches| -> Option<String> {
            for x in &a.writes {
                if let Some(y) = b.writes.iter().chain(&b.reads).find(|y| meets(x, y)) {
                    return Some(if x.len() >= y.len() { x.clone() } else { y.clone() });
                }
                if b.globs.iter().any(|g| glob_meets(g, x)) {
                    return Some(x.clone());
                }
            }
            for g in &a.globs {
                if let Some(y) = b.reads.iter().find(|y| glob_meets(g, y)) {
                    return Some(y.clone());
                }
                if b.globs.iter().any(|h| globs_meet(g, h)) {
                    return Some(format!("{}\\{}*", g.0, g.1));
                }
            }
            None
        };
        changed(self, other).or_else(|| changed(other, self))
    }
}

/// Whether a file named `name` (lowercase, one part of a path) may be one that `<prefix>*`
/// finds. Windows matches a wildcard against the long name and against the 8.3 short name,
/// which is the long name in capitals without its spaces and dots (but the one before the
/// extension), other characters made '_' or taken from the code page, cut to six characters and
/// ~N; or, once a few names share those six, its first two, four hex digits of a hash and ~N
/// (FS17's 000000C3.hif9 beside 000000C4.hif9 may be 00A3F2~1.HIF). So: yes when the name
/// without spaces and dots starts with the prefix (ASCII letters, digits and -, which a short
/// name keeps as they are), or starts with its first two when the rest of it (up to six) may
/// be hash digits (`hashed_form`), and for any name with a character that isn't ASCII (whose
/// short form can't be told here).
fn may_match(name: &str, prefix: &str) -> bool {
    let plain = || name.chars().filter(|c| !matches!(c, ' ' | '.'));
    !name.is_ascii() || plain().take(prefix.len()).eq(prefix.chars()) || (hashed_form(prefix) && plain().take(2).eq(prefix.chars().take(2)))
}

/// Whether a wildcard prefix (lowercase) may match a hashed short name (see `may_match`): two
/// characters, then up to four hex digits; nothing longer (the seventh is ~, no prefix's).
fn hashed_form(prefix: &str) -> bool {
    (3..=6).contains(&prefix.chars().count()) && prefix.chars().skip(2).all(|c| c.is_ascii_hexdigit())
}

/// Whether the path `p` meets the wildcard `<folder>\<prefix>*`: the folder itself or one it is
/// in, or something in it whose name (its first part below the folder) may match.
fn glob_meets((folder, prefix): &(String, String), p: &str) -> bool {
    match p.strip_prefix(folder.as_str()) {
        Some("") => true,
        Some(rest) if rest.starts_with('\\') => may_match(rest[1..].split('\\').next().unwrap_or_default(), prefix),
        _ => folder.starts_with(p) && folder.as_bytes().get(p.len()) == Some(&b'\\'),
    }
}

/// Whether two wildcards may find the same file: in one folder, when one prefix starts the
/// other (a file's long name and its plain short name start with the same characters), or both
/// start with the same two and one may match a hashed short name (`may_match`: 0000* finds
/// 000000C3.hif9 by its long name, 00a3* by 00A3F2~1.HIF); when one's folder is in the
/// other's, when its first part below the other's folder may match the other.
fn globs_meet(g: &(String, String), h: &(String, String)) -> bool {
    if g.0 == h.0 {
        let hashed = (hashed_form(&g.1) || hashed_form(&h.1)) && g.1.chars().take(2).eq(h.1.chars().take(2));
        return g.1.starts_with(&h.1) || h.1.starts_with(&g.1) || hashed;
    }
    let inside = |a: &(String, String), b: &(String, String)| {
        a.0.strip_prefix(b.0.as_str()).and_then(|r| r.strip_prefix('\\')).is_some_and(|r| may_match(r.split('\\').next().unwrap_or_default(), &b.1))
    };
    inside(g, h) || inside(h, g)
}

/// A del/copy wildcard as `Touches::globs` holds it: only `<folder>\<prefix>*` with a prefix of
/// ASCII letters, digits and - (The Sims 3's 214 `copy /b nul+037-* 037.fgp&&del 037-*`
/// lines). It stays a wildcard: cmd lists the files when it runs, so a file another step makes
/// or deletes meanwhile, before or after this step in the script, would change what it finds;
/// any step that may touch such a name meets it instead. Other wildcards (?, a * elsewhere)
/// are Err. (`named`: see `touch_key`.)
fn glob_of(dir: &Path, word: &str, named: &mut Vec<String>) -> Result<(String, String), String> {
    let other = || format!("a wildcard other than name* ({word})");
    let (folder, name) = match word.rfind('\\') {
        Some(0) => return Err(other()),
        Some(i) => (resolve_in(dir, &word[..i]), &word[i + 1..]),
        None => (dir.to_path_buf(), word),
    };
    let prefix = name.strip_suffix('*').filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')).ok_or_else(other)?;
    if word[..word.len() - name.len()].contains(['*', '?']) {
        return Err(other());
    }
    Ok((touch_key(&folder, named)?, prefix.to_ascii_lowercase()))
}

/// How a program touches files, for running its steps beside others (see `step_touches`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolKind {
    /// Only the files its command line names, after this many leading mode words (raw2hif's
    /// `d9`; see `tools::named_files_tool`), and what it may take in memory.
    Named(usize, crate::tools::Memory),
    /// FitGirl's builder.exe (`tools::map_listed_tool`): `builder X` writes X from X.map, X.sml
    /// and the files X.map lists.
    MapListed,
    /// MGSV's fgpack2.exe (`tools::inf_listed_tool`): `fgpack2 X.inf` writes X.dat from the
    /// files X.inf lists.
    InfListed,
}

/// Step numbers for the log: "step 86", "steps 85, 86".
fn steps_list(ns: &[usize]) -> String {
    let list = ns.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
    format!("step{} {list}", if ns.len() == 1 { "" } else { "s" })
}

/// A file's size and time, to tell whether it is still the same file.
fn file_stamp(p: &Path) -> Option<(u64, Option<std::time::SystemTime>)> {
    std::fs::metadata(p).ok().map(|m| (m.len(), m.modified().ok()))
}

/// How the program at `tool` touches files, if it is one we know (see `ToolKind`).
/// `stand_in`: arc-unpack's tool program and its list of stand-ins (`tools::substitute`): a path
/// listed there counts as a stand-in only while its file is still a copy of that program (same
/// size and time): an archive may have put another program there since.
fn tool_kind(tool: &Path, stand_in: Option<(&Path, &Path)>) -> Option<ToolKind> {
    let map = stand_in.filter(|(program, _)| file_stamp(program).is_some() && file_stamp(program) == file_stamp(tool)).map(|s| s.1);
    let named = crate::tools::overlap_tool(tool, map).map(|(skip, memory)| ToolKind::Named(skip, memory));
    named
        .or_else(|| crate::tools::map_listed_tool(tool).then_some(ToolKind::MapListed))
        .or_else(|| crate::tools::inf_listed_tool(tool).then_some(ToolKind::InfListed))
}

const MIB: u64 = 1 << 20;
/// What any step beside others may take besides its tools' own needs: cmd.exe, the program
/// itself, its buffers (builder.exe streams: 5 MB at most on SE3's 805 MB job).
const STEP_FLOOR: u64 = 64 * MIB;
/// A tool with no memory option, besides its files (`Need::Bytes`).
const TOOL_FLOOR: u64 = 256 * MIB;

/// What one tool of a step may take in memory at most (see `ScriptRunner::start_overlapped`),
/// from its command line (`tools::Memory`); the files it names are looked at when the step
/// starts, once no step in flight touches them.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Need {
    /// This many bytes, and twice the size of each of these files (a tool that may hold the
    /// files it is given whole, and its output as big again).
    Bytes(u64, Vec<PathBuf>),
    /// hpatchz: its cache, or with -m the old file's size (`old`), if its diff isn't compressed;
    /// what a compressed one's decompressors take isn't told here.
    Hpatchz { cache: u64, old: Option<PathBuf>, diff: PathBuf },
    /// xdelta3: this many bytes, if its delta's header says its decoder takes nothing more
    /// (`vcdiff_told`).
    Xdelta3 { bytes: u64, delta: PathBuf },
    /// Not told: the step starts only with no step in flight, and none starts beside it.
    Unknown,
}

/// `Need` of a tool (`memory`) run with `args`, after `skip` mode words, in `dir`. Anything
/// its command line leaves unclear is `Need::Unknown`.
fn tool_need(memory: crate::tools::Memory, args: &[String], skip: usize, dir: &Path) -> Need {
    use crate::tools::Memory;
    let files = || args.get(skip..).unwrap_or_default().iter().filter(|w| !w.starts_with('-') && !w.eq_ignore_ascii_case("nul"));
    match memory {
        Memory::Files => Need::Bytes(TOOL_FLOOR, files().map(|w| resolve_in(dir, w)).collect()),
        Memory::Hpatchz => {
            // hpatchz's sizes: digits and k, m or g (KiB, MiB, GiB).
            let size = |s: &str| {
                let (n, unit) = match s.char_indices().last()? {
                    (i, 'k' | 'K') => (&s[..i], 10),
                    (i, 'm' | 'M') => (&s[..i], 20),
                    (i, 'g' | 'G') => (&s[..i], 30),
                    _ => (s, 0),
                };
                n.parse::<u64>().ok()?.checked_mul(1 << unit)
            };
            let (mut cache, mut whole) = (128 * MIB, false);
            for w in args.iter().filter(|w| w.starts_with('-')) {
                match w.as_str() {
                    "-m" => whole = true,
                    "-s" => {}
                    _ => match w.strip_prefix("-s-").and_then(size) {
                        Some(n) => cache = n,
                        None => return Need::Unknown,
                    },
                }
            }
            let [old, diff, _] = files().collect::<Vec<_>>()[..] else { return Need::Unknown };
            let old = resolve_in(dir, old);
            if whole {
                Need::Hpatchz { cache: 0, old: Some(old), diff: resolve_in(dir, diff) }
            } else {
                Need::Hpatchz { cache, old: None, diff: resolve_in(dir, diff) }
            }
        }
        Memory::Xdelta3 => {
            let mut window = 64 * MIB;
            let mut delta: Option<PathBuf> = None;
            let mut words = args.iter();
            while let Some(w) = words.next() {
                match w.as_str() {
                    "-d" | "-f" | "-v" | "-q" => {}
                    // -s names its source, the next word.
                    "-s" => match words.next() {
                        Some(s) if !s.starts_with('-') => {}
                        _ => return Need::Unknown,
                    },
                    "-B" => match words.next().and_then(|n| n.parse().ok()) {
                        Some(n) => window = n,
                        None => return Need::Unknown,
                    },
                    _ if w.starts_with("-B") => match w[2..].parse() {
                        Ok(n) => window = n,
                        Err(_) => return Need::Unknown,
                    },
                    _ if w.starts_with('-') => return Need::Unknown,
                    // Its input (the delta) comes first, then its output.
                    _ => {
                        if delta.is_none() {
                            delta = Some(resolve_in(dir, w));
                        }
                    }
                }
            }
            // xdelta3 rounds -B up to a power of two (main_set_source): `-B 600000000` takes
            // 1 GiB, not 572 MiB.
            let (Some(window), Some(delta)) = (window.checked_next_power_of_two(), delta) else { return Need::Unknown };
            Need::Xdelta3 { bytes: window.saturating_add(4 * 16 * MIB), delta }
        }
        Memory::Lzma => {
            if args.first().map(String::as_str) != Some("e") {
                return Need::Unknown;
            }
            // Its switches as its parser reads them (7-Zip's CParser: a word that starts with -,
            // matched in any case, so `-D27` is `-d27`, a 128 MiB dictionary; its table holds
            // "...F86.SO..SI..EOS.MT..MF..PB..L..." in capitals). Only those whose memory is known
            // count: -d sets the dictionary, which 12 times it covers with any of -mf's match
            // finders (bt4 takes about 11.5 times it, the others less); -a, -fb, -mc, -lc, -lp,
            // -pb, -mt and -eos take no more than `STEP_FLOOR` holds. Any other isn't told:
            // -f86 reads the whole input into memory and puts its output there too ("File is
            // too big", "Can not allocate memory" in its strings), -si and -so stream.
            let mut dict = 1u64 << 24;
            for w in args.iter().skip(1) {
                let Some(s) = w.strip_prefix('-') else { continue };
                let s = s.to_ascii_lowercase();
                if let Some(n) = s.strip_prefix('d') {
                    match n.parse::<u32>() {
                        Ok(n @ 12..=30) => dict = 1 << n,
                        _ => return Need::Unknown,
                    }
                } else if let Some(mf) = s.strip_prefix("mf") {
                    if !matches!(mf, "bt2" | "bt3" | "bt4" | "hc4") {
                        return Need::Unknown;
                    }
                } else if !(s == "eos" || ["a", "fb", "mc", "lc", "lp", "pb", "mt"].iter().any(|k| s.starts_with(*k))) {
                    return Need::Unknown;
                }
            }
            Need::Bytes(12 * dict, Vec::new())
        }
        Memory::Unknown => Need::Unknown,
    }
}

/// What a `Need` comes to in bytes, its files looked at now; None when not told.
fn need_bytes(need: &Need) -> Option<u64> {
    let size = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
    match need {
        Need::Bytes(n, files) => Some(files.iter().fold(*n, |a, f| a.saturating_add(size(f).saturating_mul(2)))),
        Need::Hpatchz { cache, old, diff } => {
            let mut head = [0u8; 9];
            let plain = std::fs::File::open(diff).and_then(|mut f| f.read_exact(&mut head)).is_ok() && &head == b"HDIFF13&\0";
            plain.then(|| cache.saturating_add(old.as_deref().map_or(0, size)))
        }
        Need::Xdelta3 { bytes, delta } => vcdiff_told(&read_head(delta, 6)).then_some(*bytes),
        Need::Unknown => None,
    }
}

/// Whether an xdelta3 delta's first bytes say its decoder takes nothing besides its windows
/// (`tools::Memory::Xdelta3`): a VCDIFF file (D6 C3 C4 00, then hdr_indicator) with no secondary
/// compressor (hdr_indicator's bit 0, VCD_SECONDARY, clear), or one of the two the help of
/// xdelta3 offers (`-S djw|fgk`, ids 1 and 16: small Huffman tables). Not its LZMA one (id 2):
/// the shipped 3.0.8 x.exe decodes that too (its strings: "lzma stream init failed",
/// "XD3_SEC_LZMA"), with a liblzma stream decoder for each of a window's data, inst and addr
/// sections, each with the dictionary the encoder chose: 64 MiB at xdelta3's -9, but a delta
/// made by another build may name more, and only the xz streams inside the windows say, not
/// this header. So such a step runs alone, as steps of one tool did before b53fdfb, rather than
/// beside others with 3 × 64 MiB + 3 × 16 MiB counted that nothing here can check: slower,
/// never short of memory. (No bench log's delta is known to use it; AC4's headers weren't
/// looked at.) A file too short to tell, one that can't be read or isn't VCDIFF isn't told
/// either.
fn vcdiff_told(head: &[u8]) -> bool {
    if head.len() < 5 || !head.starts_with(&[0xD6, 0xC3, 0xC4, 0x00]) {
        return false;
    }
    (head[4] & 1) == 0 || matches!(head.get(5).copied(), Some(1 | 16))
}

/// What a step may take in memory at most: `STEP_FLOOR` and the most any of its tools may (a
/// chain's commands run one after another). None when that isn't told.
fn step_need(needs: &[Need]) -> Option<u64> {
    needs.iter().try_fold(0, |most, n| need_bytes(n).map(|b| b.max(most))).map(|b| b.saturating_add(STEP_FLOOR))
}

/// Whether a step that may take `need` bytes may start beside steps in flight that may take
/// `in_flight` together, with `free` bytes of RAM free, `commit` more that Windows can commit,
/// of `total` RAM: only while, once all of them took that, 2 GB and an eighth of RAM stay free
/// in both (early extractions use it too). Short of RAM they page; short of commit one fails
/// to allocate (hpatchz stops with "insufficient memory", and its && chain leaves the old
/// file). What steps in flight took already counts twice: free memory can't tell what a step
/// just started has yet to take. Beast of Reincarnation's 12 `x5.exe -s-2g` steps (2 GB caches)
/// would all start within a second else: about 24 GB with 19.7 GB free.
fn fits(free: u64, commit: u64, total: u64, need: u64, in_flight: u64) -> bool {
    let want = (2u64 << 30).max(total / 8).saturating_add(need).saturating_add(in_flight);
    free >= want && commit >= want
}

/// What one command of a step may write at most (see `ScriptRunner::start_overlapped`), from its
/// command line; its files are looked at when the step starts, once no step in flight touches
/// them (`disk_bytes`). A chain's commands add up: what one writes is still there while the next
/// runs (Batman: Arkham City's `x.exe -f -d -s X.mpg X.usm.x X.usm&&del X.mpg&&del X.usm.x`
/// holds X.usm beside its inputs until the dels).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Disk {
    /// As much as these files hold together (a folder: the files right in it): a tool's named
    /// files (`tool_disk`), copy's sources.
    Files(Vec<PathBuf>),
    /// builder.exe's X: the largest offset its map gives (`end`), the biggest of the files
    /// listed there (`last`) and X.sml (`builder_touches`). The map's files lie at their offsets
    /// with X.sml's bytes between them (12 of Sniper Elite 3's maps rebuilt so byte for byte),
    /// so the one at the largest offset ends last and what follows it is part of X.sml. This
    /// reads two sizes when the step starts, not every listed file's: SE3's 403 maps list
    /// 106,617 files, a metadata call each (10-30 us) on the thread that starts the steps.
    Built { end: u64, last: Vec<PathBuf>, sml: PathBuf },
    /// As much as the files a `<prefix>*` wildcard may find in a folder hold (as
    /// `Touches::globs` has it: The Sims 3's `copy /b nul+037-* 037.fgp`).
    Glob(String, String),
    /// As much as these files, and everything in these folders and their subfolders, hold:
    /// fgpack2.exe's X.dat holds the files X.inf lists (`inf_touches`), which are counted by
    /// their folders (one walk, not a metadata call for each of 30,000 files).
    Tree(Vec<PathBuf>),
    /// hpatchz's new file: the size its diff's header gives (`hdiff_new_size`), else the old
    /// file's and the diff's together.
    Hpatchz { old: PathBuf, diff: PathBuf },
    /// move: nothing within one volume (a rename), the file's size to another.
    Move { from: PathBuf, to: PathBuf },
    /// Not told: it counts as u64::MAX, so the step starts only with no step in flight on its
    /// volume, and none starts beside it there, however much is free. That is on purpose
    /// stricter than "alone only when space is short": with nothing known of what it may write
    /// (lz4 -d's output may be many times its input), no amount of free space is known to be
    /// short or enough, and a finite guess could fill a disk that one step at a time (FitGirl's
    /// installer) fits. It costs nothing measured: such steps are mostly tools whose memory
    /// isn't told either, which run alone anyway, and the rest (a Files tool with a switch other
    /// than a level, a move of other than one or two names) is in none of the 361 bench logs'
    /// steps.
    Unknown,
}

/// `Disk` of a tool (`memory` tells which kind it is) run with `args`, after `skip` mode words,
/// in `dir`: the files it names, as they are when it starts. Each one's output is no bigger than
/// its inputs together, or about as big: xdelta3's (`-d -s source delta out`) is its source's
/// bytes with the delta's changes (Batman: Arkham City's X.usm from X.mpg and X.usm.x); raw2hif's
/// .raw is the deflated form of its .unp; fsb, FS22's fgpack and the xor stand-in write as much
/// as they read; lz4 -12 and LzmaAlone's e compress (data that doesn't compress grows by well
/// under 1%, which `DISK_SPARE` holds); x2n patches its target in place. An output that is there
/// already (-f) counts too: more, never less. hpatchz's new file is told by its diff
/// (`Disk::Hpatchz`). Anything else (another shape, LzmaAlone's d, a switch such as lz4's -d
/// that may make the output bigger than its input) is `Disk::Unknown`.
fn tool_disk(memory: crate::tools::Memory, args: &[String], skip: usize, dir: &Path) -> Disk {
    use crate::tools::Memory;
    let words = args.get(skip..).unwrap_or_default();
    let files: Vec<PathBuf> = words.iter().filter(|w| !w.starts_with('-') && !w.eq_ignore_ascii_case("nul")).map(|w| resolve_in(dir, w)).collect();
    match memory {
        Memory::Hpatchz => match files.as_slice() {
            [old, diff, _] => Disk::Hpatchz { old: old.clone(), diff: diff.clone() },
            _ => Disk::Unknown,
        },
        Memory::Xdelta3 => Disk::Files(files),
        Memory::Lzma if args.first().map(String::as_str) == Some("e") => Disk::Files(files),
        // (Only a compression level such as lz4's -12 is known to keep the output small.)
        Memory::Files if words.iter().filter_map(|w| w.strip_prefix('-')).all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())) => {
            Disk::Files(files)
        }
        _ => Disk::Unknown,
    }
}

/// The first `n` bytes of a file (fewer if it is shorter or can't be read).
fn read_head(p: &Path, n: u64) -> Vec<u8> {
    let mut head = Vec::new();
    if let Ok(f) = std::fs::File::open(p) {
        let _ = f.take(n).read_to_end(&mut head);
    }
    head
}

/// The new file's size an hpatchz diff's first bytes give: `HDIFF13&`, its compressor's name and
/// a NUL (the header itself isn't compressed), then newDataSize as HDiffPatch packs a number
/// (patch.c, `read_diffz_head` and `hpatch_unpackUIntWithTag`: 7 bits a byte, the most
/// significant first, the top bit set on every byte but the last). None for anything else.
fn hdiff_new_size(head: &[u8]) -> Option<u64> {
    let rest = head.strip_prefix(b"HDIFF13&")?;
    let end = rest.iter().position(|&b| b == 0)?;
    let mut n = 0u64;
    for &b in rest.get(end + 1..)?.iter().take(10) {
        n = n.checked_mul(128)? | u64::from(b & 0x7f);
        if (b & 0x80) == 0 {
            return Some(n);
        }
    }
    None
}

/// The bytes of the files right in `folder` whose names (lowercase, as `path_key` has them)
/// `keep` takes.
fn folder_bytes(folder: &Path, keep: impl Fn(&str) -> bool) -> u64 {
    let Ok(entries) = std::fs::read_dir(folder) else { return 0 };
    entries
        .flatten()
        .filter(|e| keep(e.file_name().to_string_lossy().to_uppercase().to_lowercase().as_str()))
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .fold(0u64, |a, m| a.saturating_add(m.len()))
}

/// What a file holds, or a folder with all its subfolders (links not followed); 0 if it isn't
/// there. (The sizes come with the folder listing: no call per file.)
fn tree_bytes(p: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(p) else { return 0 };
    if !meta.is_dir() {
        return if meta.is_file() { meta.len() } else { 0 };
    }
    let mut sum = 0u64;
    let mut todo = vec![p.to_path_buf()];
    while let Some(d) = todo.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for e in entries.flatten() {
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() && !m.file_type().is_symlink() {
                todo.push(e.path());
            } else if m.is_file() {
                sum = sum.saturating_add(m.len());
            }
        }
    }
    sum
}

/// What a step may write at most (`Touches::disk`), its files looked at now; None when that
/// isn't told. Files that aren't there count nothing (an output not made yet, or a step whose
/// command fails without them). `volume` tells a folder's volume (`ScriptRunner::volume`, which
/// asks each folder once) for a move.
fn disk_bytes(disk: &[Disk], volume: &mut dyn FnMut(&Path) -> Option<String>) -> Option<u64> {
    let size = |p: &Path| match std::fs::metadata(p) {
        Ok(m) if m.is_dir() => folder_bytes(p, |_| true),
        Ok(m) => m.len(),
        Err(_) => 0,
    };
    disk.iter().try_fold(0u64, |sum, d| {
        let bytes = match d {
            Disk::Files(files) => files.iter().fold(0u64, |a, f| a.saturating_add(size(f))),
            Disk::Built { end, last, sml } => end.saturating_add(last.iter().map(|p| size(p)).max().unwrap_or(0)).saturating_add(size(sml)),
            Disk::Glob(folder, prefix) => folder_bytes(Path::new(folder), |name| may_match(name, prefix)),
            Disk::Tree(paths) => paths.iter().fold(0u64, |a, p| a.saturating_add(tree_bytes(p))),
            Disk::Hpatchz { old, diff } => hdiff_new_size(&read_head(diff, 64)).unwrap_or_else(|| size(old).saturating_add(size(diff))),
            Disk::Move { from, to } => {
                // The file stays on its folder's volume; it goes into the folder `to` names, or
                // else into `to`'s folder.
                let from: &Path = from;
                let to: &Path = to;
                let into = if to.is_dir() { to } else { to.parent().unwrap_or(to) };
                let a = volume(from.parent().unwrap_or(from));
                if a.is_some() && a == volume(into) { 0 } else { size(from) }
            }
            Disk::Unknown => return None,
        };
        Some(sum.saturating_add(bytes))
    })
}

/// What steps beside others leave free on their volume: what the preflight keeps beside what the
/// archives unpack to (`need` + 1 GiB).
const DISK_SPARE: u64 = 1 << 30;

/// Whether a step that may write `own` bytes (`disk_bytes`; u64::MAX if not told) on `volume`
/// may start beside the steps in flight (`in_flight`: each one's volume and what it may write),
/// with `free` bytes free there and early extractions still to write `early` bytes there
/// (`ScriptRunner::early_bytes`): only while, once all of them wrote that, `DISK_SPARE` stays
/// free. What steps in flight wrote already counts twice (free space can't tell what a step just
/// started has yet to write), as in `fits`. Steps on other volumes don't count; one whose volume
/// isn't told counts on every volume. With none in flight on its volume, or free space not told,
/// it starts as before, so this never waits for ever.
fn disk_room<'a>(free: Option<u64>, early: u64, volume: Option<&str>, own: u64, in_flight: impl IntoIterator<Item = (Option<&'a str>, u64)>) -> bool {
    let mut theirs: Option<u64> = None;
    for (v, bytes) in in_flight {
        if v.is_none() || volume.is_none() || v == volume {
            theirs = Some(theirs.unwrap_or(0).saturating_add(bytes));
        }
    }
    match (free, theirs) {
        (Some(free), Some(theirs)) => free >= DISK_SPARE.saturating_add(early).saturating_add(own).saturating_add(theirs),
        _ => true,
    }
}

/// What an early extraction may still write (`ScriptRunner::early_bytes`): what it unpacks to
/// (`unpacks`, `unpacked_size`) less what it has written in full so far (`written`,
/// `Publisher::written`), which free space shows already. A file it is still writing counts
/// in full again: more, never less. Without what it unpacks to (its archive couldn't be
/// opened): nothing if it hasn't `started` (its own thread would fail to open it too), and not
/// told (u64::MAX) while it runs.
fn early_left(unpacks: Option<u64>, started: bool, written: u64) -> u64 {
    match unpacks {
        Some(b) => b.saturating_sub(written),
        None if started => u64::MAX,
        None => 0,
    }
}

/// Files a step may write (`disk_bytes`) above this make it a big-file step: what it reads, for
/// every tool but hpatchz, whose new file is about as big as its old one.
const BIG_FILES: u64 = 256 * MIB;

/// Whether a step is a big-file one on a spinning disk (see `seek_room`): what it may write is
/// over `BIG_FILES` (or not told) and its volume has a seek penalty (`spins`, asked only then).
fn heavy_step(writes: u64, spins: impl FnOnce() -> bool) -> bool {
    writes > BIG_FILES && spins()
}

/// Whether a step may start beside the steps in flight (`in_flight`: each one's volume and
/// whether it is heavy, `heavy_step`) as far as a spinning disk goes: a heavy one only while no
/// other heavy one runs on its volume. Steps of one tool ran one at a time until b53fdfb; side by
/// side on one spindle, streams of several GB each (Beast of Reincarnation's 12 `x5 -s-2g` steps
/// on .ucas files of up to 12.9 GB, GTA IV's 80 x5 steps, Batman: Arkham City's 41
/// xdelta3 steps) would make its head seek between them, and may well take longer than one after
/// another (not measured: no HDD here). Small-file steps (FS17's 217 nz steps, CoD Black Ops' 235
/// raw2hif steps) still run beside each other and beside a heavy one.
fn seek_room<'a>(heavy: bool, volume: Option<&str>, in_flight: impl IntoIterator<Item = (Option<&'a str>, bool)>) -> bool {
    !heavy || !in_flight.into_iter().any(|(v, h)| h && v == volume)
}

/// `classify(tool)`, told once per file, not per path (`ToolFile`: path, size and time): an
/// archive may put another program where a tool was. None for a file that isn't there.
fn kind_once(known: &mut HashMap<ToolFile, Option<ToolKind>>, tool: &Path, classify: impl FnOnce(&Path) -> Option<ToolKind>) -> Option<ToolKind> {
    let stamp = file_stamp(tool)?;
    *known.entry((tool.to_path_buf(), stamp)).or_insert_with(|| classify(tool))
}

/// Err when a step in flight (`in_flight`: its number and what it touches) may still change a
/// file this step read to tell what it touches (`Touches::settled`, builder.exe's map), or
/// delete or rename one a short name of its paths was spelled out to (`Touches::named`): what it
/// read may not be what it will find, so it runs alone, after them. (Meeting them is not
/// enough: it would wait for the one it meets, then start beside the others as told before.)
fn settled_beside<'a>(t: &Touches, in_flight: impl IntoIterator<Item = (usize, &'a Touches)>) -> Result<(), String> {
    for (n, o) in in_flight {
        if let Some(s) = t.settled.iter().find(|s| o.may_change(s)) {
            let name = s.rsplit('\\').next().unwrap_or(s);
            return Err(format!("step {n} may still change {name}, which tells what this step touches"));
        }
        if let Some(e) = t.named.iter().find(|e| o.may_rename(e)) {
            let name = e.rsplit('\\').next().unwrap_or(e);
            return Err(format!("step {n} may still delete or rename {name}, whose short (8.3) name this step uses"));
        }
    }
    Ok(())
}

/// `path_key` with short names spelled out (`long_key`), or why the path can't be compared;
/// what was spelled out goes in `named` (`Touches::named`). Not a path that still has a ~ in
/// it: an 8.3 short name of nothing yet (DATAPC~1.FOR), which a file another step makes and
/// names in full may get, or a long name with a ~, which may be such a name once its file is
/// gone; no comparison of names would catch either.
fn touch_key(p: &Path, named: &mut Vec<String>) -> Result<String, String> {
    let (k, last) = long_key(p).ok_or_else(|| format!("{} goes above its drive", p.display()))?;
    if k.contains('~') {
        return Err(format!("{} may be a short (8.3) name", p.display()));
    }
    if let Some(l) = last
        && !named.contains(&l)
    {
        named.push(l);
    }
    Ok(k)
}

/// The command line `cmd /C <line>` runs, quotes treated as cmd.exe treats them (`cmd /?`): if
/// the line has exactly two quotes, none of &<>()@^| between them, whitespace between them, and
/// the text between them names a program (`names_program`), the quotes stay; otherwise a line
/// that starts with a quote loses that quote and the last one, and keeps any text after the
/// last. AC4's `cmd /C "del /f /q DataPC_extra_chr.forge"` runs `del /f /q
/// DataPC_extra_chr.forge` (before, its one quoted word was no builtin, so the step waited for
/// every step in flight). When the quotes stay, the line is as it is: its first word is then the
/// quoted program, as `cmd_words` reads it (`"C:\Users\John Smith\...\x.exe" -d -s a b c`; a
/// program named `del /f /q X` is no tool known here). Err for a quote after more than one
/// space (a case `cmd /?` doesn't cover).
fn cmd_quoted_line(line: &str, names_program: &dyn Fn(&str) -> bool) -> Result<String, String> {
    if line.starts_with(char::is_whitespace) && line.trim_start().starts_with('"') {
        return Err("a quoted cmd line after more than one space".into());
    }
    let line = line.trim_start();
    let Some(rest) = line.strip_prefix('"') else { return Ok(line.trim_end().to_string()) };
    let inner = rest.split('"').next().unwrap_or_default();
    if line.matches('"').count() == 2
        && !inner.contains(['&', '<', '>', '(', ')', '@', '^', '|'])
        && inner.contains(char::is_whitespace)
        && names_program(inner)
    {
        return Ok(line.trim_end().to_string());
    }
    let out = match rest.rfind('"') {
        Some(i) => format!("{}{}", &rest[..i], &rest[i + 1..]),
        None => rest.to_string(),
    };
    Ok(out.trim_end().to_string())
}

/// Whether cmd, run in `dir`, may find a program named `text` (for `cmd_quoted_line`): it looks
/// in its folder and then on PATH, for the name as it is and with each PATHEXT extension.
/// Yes when any of those exists, or a step in flight may make one (`in_flight_may_change`, given
/// a `path_key` with short names spelled out, as theirs are: `long_key`).
fn cmd_may_find(text: &str, dir: &Path, in_flight_may_change: &dyn Fn(&str) -> bool) -> bool {
    let exts = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    let p = Path::new(text);
    let mut bases = vec![resolve_in(dir, text)];
    if !p.is_absolute() {
        bases.extend(std::env::var_os("PATH").iter().flat_map(std::env::split_paths).map(|d| d.join(p)));
    }
    bases.iter().any(|b| {
        let names = std::iter::once(b.clone()).chain(exts.split(';').filter(|e| !e.is_empty()).map(|e| PathBuf::from(format!("{}{e}", b.display()))));
        names.into_iter().any(|c| c.exists() || long_key(&c).is_none_or(|(k, _)| in_flight_may_change(&k)))
    })
}

/// The files and folders a waiting Exec step touches, if it may run beside the next steps:
/// a tool whose files its command line tells (`kind`: named on it, or builder.exe's map), run
/// directly or by `cmd /C` with a chain of `&&` commands, each one such a tool or a plain
/// del/move/copy/ren/rd/md, with no redirection, pipes or variables, and wildcards only as
/// `builtin_touches` takes them. Err says why not. ISExec and Exec report success once a
/// program has run, whatever its exit code
/// (arc-unpack's Exec gives ResultCode 0), so the script can't tell whether it waited: running
/// such steps side by side only changes when they finish. FS17 runs 217 raw2hif steps in a
/// row, one core each.
/// `names_program`: whether cmd would find a program by this name (see `cmd_quoted_line`).
fn step_touches(
    program: &Path,
    args: &str,
    dir: &Path,
    kind: &mut dyn FnMut(&Path) -> Option<ToolKind>,
    names_program: &dyn Fn(&str) -> bool,
) -> Result<Touches, String> {
    const SPECIAL: [char; 10] = ['|', '<', '>', '%', '^', '(', ')', '*', '?', '!'];
    if is_batch(program) {
        return Err("a batch file".into());
    }
    // A program's runtime reads \" as a quote inside a word: its words wouldn't be these.
    if args.contains("\\\"") {
        return Err("a backslash before a quote".into());
    }
    let mut t = Touches::default();
    if !program.file_name().is_some_and(|n| n.eq_ignore_ascii_case("cmd.exe")) {
        // A program run directly, as AC4 runs its cls-pzlib.dll steps between the x.exe steps
        // it runs through cmd: the same rules as for a tool in a cmd line (its own runtime
        // splits the command line, the same way for these words). Before, any such step waited
        // for every step in flight (AC4's x.exe step 86, 5.8 s, before step 87 could start).
        if args.contains(SPECIAL) {
            return Err("its command line has |<>%^()*?! in it".into());
        }
        tool_touches(&mut t, program, &cmd_words(args), dir, kind)?;
        return Ok(t);
    }
    let rest = args.trim_start();
    let line = rest.strip_prefix("/C ").or_else(|| rest.strip_prefix("/c ")).ok_or("cmd without /C")?;
    let line = cmd_quoted_line(line, names_program)?;
    // (A * is del's and copy's to expand: see `builtin_touches`.)
    if line.is_empty() || line.contains(|c| c != '*' && SPECIAL.contains(&c)) {
        return Err("a cmd line with |<>%^()?! in it".into());
    }
    for seg in split_and_and(&line).ok_or("a cmd line with a lone &")? {
        let words = cmd_words(seg);
        let (cmd, rest) = words.split_first().ok_or("an empty command")?;
        const BUILTINS: [&str; 10] = ["del", "erase", "move", "copy", "ren", "rename", "rd", "rmdir", "md", "mkdir"];
        let mut s = Touches::default();
        if BUILTINS.contains(&cmd.to_ascii_lowercase().as_str()) {
            builtin_touches(&mut s, &cmd.to_ascii_lowercase(), rest, dir)?;
        } else {
            tool_touches(&mut s, &resolve_in(dir, cmd), rest, dir, kind)?;
        }
        // What a command was told by (`Touches::settled`: builder.exe's map, a tool's program, a
        // one-name copy's source) is read now, before the line runs: an earlier command of the
        // same line that may change it (`copy /y 278.asr.map2 278.asr.map&&builder.exe 278.asr`,
        // `copy /y xnew.exe x.exe&&x.exe ...`) would leave it told by the old file, and the new
        // one may touch other files. settled_beside only asks the steps in flight. Later
        // commands may change it (SE3's own `builder.exe X&&del X.map`): they run after it.
        if let Some(p) = s.settled.iter().find(|p| t.may_change(p)) {
            let name = p.rsplit('\\').next().unwrap_or(p);
            return Err(format!("an earlier command of its line may change {name}, which tells what a later one touches"));
        }
        // So is what a short name of a command was spelled out to (`Touches::named`): an
        // earlier command that deletes or renames it may leave that name to another file.
        if let Some(e) = s.named.iter().find(|e| t.may_rename(e)) {
            let name = e.rsplit('\\').next().unwrap_or(e);
            return Err(format!("an earlier command of its line may delete or rename {name}, whose short (8.3) name a later one uses"));
        }
        t.absorb(s);
    }
    Ok(t)
}

/// Adds what a tool (`kind`) touches with these arguments, or says why it can't run beside
/// others.
fn tool_touches(t: &mut Touches, tool: &Path, args: &[String], dir: &Path, kind: &mut dyn FnMut(&Path) -> Option<ToolKind>) -> Result<(), String> {
    let name = tool.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let (skip, memory) = match kind(tool) {
        Some(ToolKind::Named(skip, memory)) => (skip, memory),
        Some(ToolKind::MapListed) => return builder_touches(t, tool, args, dir),
        Some(ToolKind::InfListed) => return inf_touches(t, tool, args, dir),
        None => return Err(format!("{name} isn't known to touch only the files it is given")),
    };
    t.memory.push(tool_need(memory, args, skip, dir));
    t.disk.push(tool_disk(memory, args, skip, dir));
    // Its program is only read: steps of the same tool run at once (FS17's nz.exe step 124
    // waited for step 123, 15.5 s, only for sharing nz.exe). A step that changes or deletes
    // the program still meets it. It is settled too: it was told by its file just now, so a
    // step in flight that may still replace it (`copy /y x_new.exe x.exe`) sends this one to
    // run alone, told again after them (this step would run the new program).
    let key = touch_key(tool, &mut t.named)?;
    t.reads.push(key.clone());
    t.settled.push(key);
    // Every other word that isn't a switch counts as a file it changes, as the tool sees it:
    // the whole word (a tool doesn't split `a+b.dat`).
    for w in args.get(skip..).unwrap_or_default() {
        let switch = w.starts_with('-') || (w.starts_with('/') && w.len() <= 3);
        if w.contains(['*', '?']) {
            // (MinGW's runtime expands wildcards in a program's arguments itself.)
            return Err(format!("a wildcard given to a tool ({w})"));
        }
        if !switch && !w.eq_ignore_ascii_case("nul") {
            t.writes.push(touch_key(&resolve_in(dir, w), &mut t.named)?);
        }
    }
    Ok(())
}

/// Adds what `builder X` (FitGirl's builder.exe, `tools::MAP_LISTED`) touches: it writes X and
/// reads X.map, X.sml and every file X.map lists, read from the map now (Sniper Elite 3 runs
/// 403 of these in a row, 68 s, one at a time before). Their maps list files of other folders
/// too, which later steps delete (`rd /q /s 249` after 278.asr, whose map lists 249's files):
/// counted as read, those make the delete wait. The map itself is `settled`: a step in flight
/// that may still change it makes this one run alone.
fn builder_touches(t: &mut Touches, tool: &Path, args: &[String], dir: &Path) -> Result<(), String> {
    let [out] = args else { return Err("builder.exe with other than one file".into()) };
    if out.starts_with(['-', '/']) || out.contains(['*', '?']) {
        return Err(format!("builder.exe {out}"));
    }
    let out = resolve_in(dir, out);
    let with = |ext: &str| PathBuf::from(format!("{}{ext}", out.display()));
    let map = with(".map");
    let bytes = std::fs::read(&map).map_err(|e| format!("reading {}: {e}", map.display()))?;
    let entries = crate::tools::builder_map_entries(&bytes).ok_or_else(|| format!("{} isn't a map builder.exe reads as such", map.display()))?;
    // (Its program is read and settled as any tool's: see `tool_touches`. It streams, so the
    // step's floor is all it may take: `STEP_FLOOR`.)
    t.memory.push(Need::Bytes(0, Vec::new()));
    let key = touch_key(tool, &mut t.named)?;
    t.reads.push(key.clone());
    t.settled.push(key);
    t.writes.push(touch_key(&out, &mut t.named)?);
    t.settled.push(touch_key(&map, &mut t.named)?);
    t.reads.push(touch_key(&map, &mut t.named)?);
    t.reads.push(touch_key(&with(".sml"), &mut t.named)?);
    // What it writes, X, is the listed files at their offsets with X.sml's bytes between them
    // (`tools::MAP_LISTED`), so it ends with the file at the largest offset and what of X.sml
    // follows it: `Disk::Built`, two files' sizes, not every listed one's.
    let end = entries.iter().map(|e| e.1).max().unwrap_or(0);
    let mut last = Vec::new();
    for (n, offset) in entries {
        if n.contains(['*', '?']) {
            return Err(format!("a wildcard in {}", map.display()));
        }
        let p = resolve_in(dir, &n);
        t.reads.push(touch_key(&p, &mut t.named)?);
        if offset == end {
            last.push(p);
        }
    }
    t.disk.push(Disk::Built { end, last, sml: with(".sml") });
    Ok(())
}

/// Adds what `fgpack2 X.inf` (MGSV's QAR tool, `tools::INF_LISTED`) touches: it reads X.inf and
/// every path X.inf lists, and writes X.dat (X up to the name's first dot), in the folder X.inf
/// is in. The .inf is read now and `settled` (a step in flight that may still change it makes
/// this one run alone). Its paths name the folder they were unpacked to and the files inside
/// (texture0\Assets\...): counted as read by their first folder, so 30,000 of them make a few
/// keys, which the step's own `&&rd /q /s texture0` and later steps meet as before. What it may
/// write is what those hold together (`Disk::Tree`); in memory, a 32-bit program without the
/// large-address flag: 2 GiB at most.
fn inf_touches(t: &mut Touches, tool: &Path, args: &[String], dir: &Path) -> Result<(), String> {
    let [inf] = args else { return Err("fgpack2.exe with other than one file".into()) };
    // (It goes into the .inf's folder only for a \ in its name: with a /, it would read the
    // listed paths and write X.dat from where it started.)
    if inf.starts_with('-') || inf.contains(['*', '?', '/']) {
        return Err(format!("fgpack2.exe {inf}"));
    }
    let inf = resolve_in(dir, inf);
    let (Some(folder), Some(name)) = (inf.parent(), inf.file_name().and_then(|n| n.to_str())) else {
        return Err(format!("fgpack2.exe {}", inf.display()));
    };
    // It packs only for a name holding ".inf" as written (strstr), and names X.dat after the
    // name's first dot.
    if !name.ends_with(".inf") {
        return Err(format!("fgpack2.exe {name} (it packs an .inf, written so)"));
    }
    let base = name.split('.').next().unwrap_or_default();
    let bytes = std::fs::read(&inf).map_err(|e| format!("reading {}: {e}", inf.display()))?;
    let paths = crate::tools::qar_inf_paths(&bytes).ok_or_else(|| format!("{} isn't an .inf fgpack2.exe reads as such", inf.display()))?;
    t.memory.push(Need::Bytes(2 << 30, Vec::new()));
    let key = touch_key(tool, &mut t.named)?;
    t.reads.push(key.clone());
    t.settled.push(key);
    let inf_key = touch_key(&inf, &mut t.named)?;
    t.reads.push(inf_key.clone());
    t.settled.push(inf_key);
    t.writes.push(touch_key(&folder.join(format!("{base}.dat")), &mut t.named)?);
    let mut tops: Vec<PathBuf> = Vec::new();
    for p in paths {
        if p.contains(['*', '?']) {
            return Err(format!("a wildcard in {}", inf.display()));
        }
        // A relative path inside a folder counts as that folder; anything else as itself.
        let mut parts = p.split(['\\', '/']).filter(|s| !s.is_empty());
        let first = parts.next().unwrap_or_default();
        let relative = !p.starts_with(['\\', '/']) && !p.contains(':');
        let top = if relative && parts.next().is_some() && first != "." && first != ".." { folder.join(first) } else { resolve_in(folder, &p) };
        if !tops.contains(&top) {
            t.reads.push(touch_key(&top, &mut t.named)?);
            tops.push(top);
        }
    }
    t.disk.push(Disk::Tree(tops));
    Ok(())
}

/// Adds what one of cmd's del/erase/move/copy/ren/rd/md (`cmd`, lowercase) touches. Every word
/// that isn't a switch counts as a file or folder it changes: a folder can be named "04"
/// (Sleeping Dogs' `rd /q /s 04`); copy's `a+b` names a, b (and a+b). Switches start with /
/// (a word starting with - is a file to cmd). Not `del /s`, which deletes the name in every
/// subfolder too. ren's new name is in the old one's folder; copy or move with one name puts it
/// in `dir`. Wildcards (`glob_of`) only in what del deletes and in what copy copies from.
fn builtin_touches(t: &mut Touches, cmd: &str, words: &[String], dir: &Path) -> Result<(), String> {
    let (switches, files): (Vec<&String>, Vec<&String>) = words.iter().partition(|w| w.starts_with('/'));
    // cmd reads joined switches one by one (`del /q/s zz` deleted sub\zz too; checked in cmd):
    // any switch starting with s counts.
    let s_switch = switches.iter().flat_map(|w| w.split('/')).any(|s| s.starts_with(['s', 'S']));
    if matches!(cmd, "del" | "erase") && s_switch {
        return Err(format!("{cmd} /s reaches into every subfolder"));
    }
    if files.iter().any(|w| w.contains('/')) {
        return Err(format!("{cmd} with a / inside a word (cmd may take it for a switch)"));
    }
    // cmd's builtins split names at , ; and = too (`del a,b`, `del c;d` and `del e=f` each
    // deleted both files; checked in cmd), and the quotes that keep them in a name are gone
    // from these words.
    if let Some(w) = words.iter().find(|w| w.contains([',', ';', '='])) {
        return Err(format!("{cmd} with , ; or = in a word ({w})"));
    }
    for (i, w) in files.iter().enumerate() {
        let source = cmd == "copy" && i + 1 < files.len();
        let wild = w.contains(['*', '?']);
        if wild && !(matches!(cmd, "del" | "erase") || source) {
            return Err(format!("a wildcard in {cmd} ({w})"));
        }
        // copy's a+b names a, b, and (no wildcard in it) the whole word too.
        let mut parts: Vec<&str> = w.split('+').collect();
        if parts.len() > 1 && !wild {
            parts.push(w);
        }
        for part in parts {
            if part.is_empty() || part.eq_ignore_ascii_case("nul") {
                continue;
            }
            if part.contains(['*', '?']) {
                t.globs.push(glob_of(dir, part, &mut t.named)?);
            } else {
                t.writes.push(touch_key(&resolve_in(dir, part), &mut t.named)?);
            }
        }
    }
    if let (true, [old, new]) = (matches!(cmd, "ren" | "rename"), files.as_slice()) {
        let old = resolve_in(dir, old);
        t.writes.push(touch_key(&old.parent().unwrap_or(dir).join(new), &mut t.named)?);
    }
    if cmd == "copy" && files.iter().any(|w| w.starts_with('+') || w.ends_with('+')) {
        // (`copy a + b` with no destination writes a's name here: which word is which isn't
        // worth telling apart.)
        return Err("copy with a + apart from its names".into());
    }
    if let (true, [word]) = (matches!(cmd, "copy" | "move"), files.as_slice()) {
        // With one name, copy and move put it in the working folder under its own name
        // (`copy ..\parts\037-7` makes 037-7 here; checked in cmd), which a name* wildcard of
        // this folder may find. copy's a+b makes a here. A folder copied so would put each of
        // its files here: Err, and whether it is one is settled (no step in flight may make
        // it one, and later steps that may wait for this one).
        for part in word.split('+').filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("nul")) {
            let src = resolve_in(dir, part);
            if cmd == "copy" {
                if src.is_dir() {
                    return Err(format!("copy {word} copies a folder's files into the working folder"));
                }
                t.settled.push(touch_key(&src, &mut t.named)?);
            }
            let name = Path::new(part).file_name().ok_or_else(|| format!("{cmd} {word} (no name to put here)"))?;
            // A short (8.3) name puts the file here under its long name, and here the short one
            // may be another file's.
            if name.to_string_lossy().contains('~') {
                return Err(format!("{cmd} {word} names the file here after a short (8.3) name's long one"));
            }
            t.writes.push(touch_key(&dir.join(name), &mut t.named)?);
        }
    }
    // What it may write (`Disk`): copy as much as its sources hold (every name but the last, or
    // its one name; a+b's parts; the files a name* wildcard finds), move a file to another
    // volume, del, ren, rd and md nothing.
    if cmd == "copy" {
        let sources = &files[..if files.len() == 1 { 1 } else { files.len().saturating_sub(1) }];
        let mut paths = Vec::new();
        for part in sources.iter().flat_map(|w| w.split('+')).filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("nul")) {
            if part.contains(['*', '?']) {
                let (folder, prefix) = glob_of(dir, part, &mut t.named)?;
                t.disk.push(Disk::Glob(folder, prefix));
            } else {
                paths.push(resolve_in(dir, part));
            }
        }
        t.disk.push(Disk::Files(paths));
    }
    if cmd == "move" {
        t.disk.push(match files.as_slice() {
            [from] => Disk::Move { from: resolve_in(dir, from), to: dir.to_path_buf() },
            [from, to] => Disk::Move { from: resolve_in(dir, from), to: resolve_in(dir, to) },
            _ => Disk::Unknown,
        });
    }
    Ok(())
}

/// The words of a command line, quotes removed ("a b" c -> [a b, c]).
fn cmd_words(line: &str) -> Vec<String> {
    let (mut words, mut cur, mut quoted, mut any) = (Vec::new(), String::new(), false, false);
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any || !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any || !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// The applier and patch file of a step that runs RTPatch's applier (`is_applier`, see
/// `rtpatch`) in its folder: `x3.exe <patch>`, directly or as the first command of a `cmd /C`
/// line (RimWorld: `cmd /C <tmp>\x3.exe rimworld.x3&&del rimworld.x3`). Only that shape: a
/// switch or a second argument (a folder to patch) could change which files it looks for, and
/// an earlier command could change its folder. Later commands in the chain run after it.
fn rtpatch_step(program: &Path, args: &str, dir: &Path, is_applier: impl Fn(&Path) -> bool) -> Option<(PathBuf, PathBuf)> {
    let words = if program.file_name().is_some_and(|n| n.eq_ignore_ascii_case("cmd.exe")) {
        let rest = args.trim_start();
        let line = rest.strip_prefix("/C ").or_else(|| rest.strip_prefix("/c "))?.trim();
        // cmd.exe drops the first and the last quote of a line that starts with one and has more
        // than two: the words it then runs aren't these.
        if line.starts_with('"') && line.matches('"').count() > 2 {
            return None;
        }
        cmd_words(split_and_and(line)?.first()?)
    } else {
        std::iter::once(program.to_string_lossy().into_owned()).chain(cmd_words(args)).collect()
    };
    let [tool, patch] = words.as_slice() else { return None };
    let tool = resolve_in(dir, tool);
    (!patch.starts_with(['/', '-']) && is_applier(&tool)).then(|| (tool, resolve_in(dir, patch)))
}

/// `word` in `text` as a whole word (a file name: not part of a longer name).
fn has_word(text: &str, word: &str) -> bool {
    let name_char = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    text.match_indices(word).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + word.len()..].chars().next();
        before.is_none_or(|c| "\\/\" \t\r\n".contains(c)) && after.is_none_or(|c| !name_char(c))
    })
}

/// Does an Exec step (possibly) change `cfg_name`? Batch files are opaque, so they count.
fn exec_touches(program: &Path, args: &str, cfg_name: &str) -> bool {
    is_batch(program) || args.to_lowercase().contains(cfg_name)
}

fn path_inside(p: &Path, root: &Path) -> bool {
    let (p, r) = (p.to_string_lossy().to_lowercase(), root.to_string_lossy().to_lowercase());
    p.starts_with(&format!("{}\\", r.trim_end_matches('\\')))
}

/// Every extraction of a repack archive (from the repack folder into the game folder) the plan
/// contains, with what must happen before it may start.
fn plan_prefetches(plan: &crate::setup_script::Plan, src: &Path, app: &Path, staging: &Path) -> Vec<Prefetch> {
    use crate::setup_script::Step;
    let mut out = Vec::new();
    for (j, step) in plan.steps.iter().enumerate() {
        let Step::Extract { archive, out: dest, cfg, base } = step else { continue };
        if !path_inside(archive, src) || !(path_inside(dest, app) || dest == app) {
            continue;
        }
        let cfg_rel = cfg.strip_prefix(&plan.tmp).map(Path::to_path_buf).unwrap_or_else(|_| cfg.clone());
        let cfg_name = cfg.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        let same = |p: &Path| p.file_name().is_some_and(|f| f.to_string_lossy().to_lowercase() == cfg_name);
        let writes = plan.writes.iter().filter(|(n, p)| *n <= j && same(p)).count();
        let execs = plan.steps[..j]
            .iter()
            .filter(|s| matches!(s, Step::Exec { program, args, .. } if exec_touches(program, args, &cfg_name)))
            .count();
        out.push(Prefetch {
            archive: archive.clone(),
            out: dest.clone(),
            base: base.clone(),
            cfg_rel,
            cfg_name,
            changes_before: writes + execs,
            stage: staging.join(j.to_string()),
            cancel: Arc::new(AtomicBool::new(false)),
            handle: None,
            used: false,
            programs: None,
            missing: None,
            publish: None,
            bytes: None,
        });
    }
    out
}

/// Why an archive isn't extracted early into the staging folder `stage`, if it isn't; it is
/// then extracted when the script gets to it.
/// - Nothing is known about one whose directory arc-unpack can't read (`Archive::unlisted`),
///   not even the length of its paths.
/// - unarc.dll can't write a path of 260 characters or more (as with the repack's own
///   installer), and the staging folder is longer than the game folder: an archive that would
///   pass that there waits.
fn not_extracted_early(a: &Archive, cfg: &Config, stage: &Path) -> Option<String> {
    if let Some(why) = &a.unlisted {
        return Some(why.clone());
    }
    if extract::goes_to_unarc(a, cfg) {
        let base = std::path::absolute(stage).unwrap_or_else(|_| stage.to_path_buf()).to_string_lossy().chars().count() + 1;
        let longest = a.entries.iter().map(|e| e.path.chars().count()).max().unwrap_or(0);
        if base + longest > 259 {
            return Some(format!(
                "its longest path would be {} characters in the staging folder, and unarc.dll stops at 259",
                base + longest
            ));
        }
    }
    None
}

impl ScriptRunner<'_> {
    fn config(&mut self, arc_ini: &Path) -> Result<Config> {
        let bytes = std::fs::read(arc_ini).with_context(|| format!("read {}", arc_ini.display()))?;
        let hash = sha1_smol::Sha1::from(&bytes).digest().to_string();
        if let Some((_, _, c)) = self.configs.iter().find(|(p, h, _)| p == arc_ini && *h == hash) {
            return Ok(c.clone());
        }
        let toml = crate::arcini::to_toml(arc_ini)?;
        let path = arc_ini.with_extension("arc-unpack.toml");
        std::fs::write(&path, toml)?;
        let cfg = Config::load(&path)?;
        self.configs.push((arc_ini.to_path_buf(), hash, cfg.clone()));
        Ok(cfg)
    }

    /// Extraction options for writing into `dest`; `final_out` is where the files end up (for
    /// MD5 list lookups, which are relative to the game folder).
    fn options(&self, dest: PathBuf, final_out: Option<&Path>, cancel: Arc<AtomicBool>) -> Options {
        let prefix = final_out.and_then(|o| o.strip_prefix(&self.app).ok()).map(|rel| {
            if rel.as_os_str().is_empty() { String::new() } else { format!("{}\\", rel.display()) }
        });
        Options {
            out_dir: Some(dest),
            jobs: self.opts.jobs,
            writers: self.opts.writers,
            overwrite: true,
            skip_missing: false,
            tune: self.opts.tune,
            temp_dir: self.opts.cache_dir.join("tmp"),
            // On the game's drive, as the script has it, and removed with the staging folder.
            scratch_dir: Some(staging_dir(&self.app).join("scratch")),
            host_dir: self.opts.host_dir.clone(),
            stall_timeout: self.opts.stall_timeout,
            cancel,
            heavy_jobs: self.opts.heavy_jobs,
            done_dir: None,
            md5: prefix.as_ref().and(self.md5.clone()),
            md5_prefix: prefix.unwrap_or_default(),
            first_job_started: None,
            publish: None,
        }
    }

    /// Starts every early extraction whose codec config is final by now, largest archive
    /// first: the longest one decides when the install ends, so it must get its memory-heavy
    /// slot before smaller archives take the slots.
    fn start_prefetches(&mut self) {
        let mut ready: Vec<usize> = (0..self.prefetch.len())
            .filter(|&i| {
                let p = &self.prefetch[i];
                !(p.used || p.handle.is_some() || self.changes.get(&p.cfg_name).copied().unwrap_or(0) < p.changes_before)
            })
            .collect();
        let size = |p: &Prefetch| std::fs::metadata(&p.archive).map(|m| m.len()).unwrap_or(0);
        ready.sort_by_key(|&i| std::cmp::Reverse(size(&self.prefetch[i])));
        for i in ready {
            let p = &self.prefetch[i];
            if self.opts.cancel.load(Ordering::Relaxed) {
                return;
            }
            // Not while Windows is short of commit: the rest start at a later call (one runs
            // before and after every step). God of War III started 14 at once and ran out, and
            // its codecs failed to allocate or start, so five archives were decoded twice.
            let (_, total, commit) = crate::guard::memory_and_commit();
            if total > 0 && commit < (2u64 << 30).max(total / 8) {
                return;
            }
            let (archive, stage, cfg_path) = (p.archive.clone(), p.stage.clone(), self.tmp.join(&p.cfg_rel));
            let (out, whole) = (p.out.clone(), p.base.is_none());
            let cfg = match self.config(&cfg_path) {
                Ok(c) => c,
                Err(e) => {
                    events::warn(self.sink, format!("no early extraction of {}: {e:#}", archive.display()));
                    self.prefetch[i].used = true;
                    continue;
                }
            };
            // Its codec programs may still be unpacked by an earlier step: then try again later.
            let programs = self.prefetch[i].programs.get_or_insert_with(|| codec_programs(&cfg, &archive));
            let missing = programs.iter().find(|p| !p.is_file()).cloned();
            if missing.is_some() {
                self.prefetch[i].missing = missing;
                continue;
            }
            let name = archive.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let opened = Archive::open(&archive).ok();
            if let Some(why) = opened.as_ref().and_then(|a| not_extracted_early(a, &cfg, &stage)) {
                events::info(self.sink, format!("{name}: not extracted early: {why}"));
                self.prefetch[i].used = true;
                continue;
            }
            let mut eopts = self.options(stage.clone(), whole.then_some(out.as_path()), self.prefetch[i].cancel.clone());
            let started = Arc::new(AtomicBool::new(false));
            eopts.first_job_started = Some(started.clone());
            let publish = opened.as_ref().map(|a| Arc::new(crate::publish::Publisher::new(a, &stage, &out, self.prefetch[i].base.as_deref())));
            eopts.publish = publish.clone();
            self.prefetch[i].publish = publish;
            // What it will write, from the archive opened here (for `early_bytes`; None if it
            // couldn't be: its thread tries again).
            self.prefetch[i].bytes = opened.as_ref().map(unpacked_size);
            let sink = self.sink.clone();
            events::info(self.sink, format!("{name}: extracting early (the script needs it later)"));
            let handle = std::thread::spawn(move || {
                std::fs::create_dir_all(&stage)?;
                std::fs::create_dir_all(&eopts.temp_dir)?;
                let a = match opened {
                    Some(a) => a,
                    None => Archive::open(&archive)?,
                };
                extract::run(vec![a], &cfg, &eopts, &sink)
            });
            // Let it pick its first job (and slot) before the next, smaller one starts.
            let waited = std::time::Instant::now();
            while !started.load(Ordering::Relaxed) && !handle.is_finished() && waited.elapsed() < std::time::Duration::from_secs(3) {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            self.prefetch[i].handle = Some(handle);
        }
    }

    /// The early extraction for this step, if there is one: waits for it and moves its files in.
    /// Returns None if there was none (or it failed), so the step extracts normally.
    fn take_prefetch(&mut self, archive: &Path, out: &Path, base: Option<&str>) -> Result<Option<bool>> {
        let Some(i) = self.prefetch.iter().position(|p| !p.used && p.archive == archive && p.out == out && p.base.as_deref() == base)
        else {
            return Ok(None);
        };
        self.prefetch[i].used = true;
        let Some(handle) = self.prefetch[i].handle.take() else {
            // Say why, so a step that waits for a whole archive can be told apart in the log.
            let p = &self.prefetch[i];
            let made = self.changes.get(&p.cfg_name).copied().unwrap_or(0);
            let why = if made < p.changes_before {
                format!("{} had {made} of the {} changes made before this step", p.cfg_name, p.changes_before)
            } else if let Some(m) = &p.missing {
                format!("{} was unpacked only later", m.file_name().unwrap_or_default().to_string_lossy())
            } else {
                format!("{} got its last change just before this step", p.cfg_name)
            };
            let name = archive.file_name().unwrap_or_default().to_string_lossy();
            events::info(self.sink, format!("{name}: not extracted early: {why}"));
            return Ok(None);
        };
        let stage = self.prefetch[i].stage.clone();
        // A program the script started without waiting may watch for these files: they move in
        // as they complete, in the archive's order (src/publish.rs). Otherwise all at the end.
        // (One that has finished already moves in only if it succeeded, as below.)
        let watched = self.watched();
        let publish = self.prefetch[i].publish.clone().filter(|_| watched);
        if let Some(p) = &publish
            && !handle.is_finished()
        {
            p.arm();
        }
        while !handle.is_finished() {
            if self.opts.cancel.load(Ordering::Relaxed) {
                self.prefetch[i].cancel.store(true, Ordering::Relaxed);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let result = handle.join().map_err(|_| anyhow::anyhow!("early extraction crashed"))?;
        match result {
            Ok(s) if s.problems.is_empty() && !s.cancelled => {
                let part = match base {
                    Some(b) => stage.join(b.replace('/', "\\")),
                    None => stage.clone(),
                };
                let moved = match &publish {
                    // (Then what the archive's entries don't name: none, or what a codec left.)
                    Some(p) => p.finish().and_then(|()| if part.is_dir() { crate::publish::move_leftovers(&part, out) } else { Ok(()) }),
                    None if part.is_dir() => move_tree(&part, out),
                    None => Ok(()),
                };
                if let Err(e) = moved {
                    let _ = std::fs::remove_dir_all(&stage);
                    return Err(e);
                }
                let _ = std::fs::remove_dir_all(&stage);
                self.merge(s);
                Ok(Some(true))
            }
            Ok(_) if self.opts.cancel.load(Ordering::Relaxed) => {
                let _ = std::fs::remove_dir_all(&stage);
                bail!("cancelled")
            }
            other => {
                let why = match other {
                    Ok(s) => s.problems.join("; "),
                    Err(e) => format!("{e:#}"),
                };
                let _ = std::fs::remove_dir_all(&stage);
                // A codec that made no progress for the whole stall timeout would hang the same
                // way again: don't make the user wait for it twice.
                if why.contains("no progress for") {
                    bail!("{}: {why}", archive.display());
                }
                // Some of its files are in the game folder already, and the program watching for
                // them may be changing them: unpacking it again would undo that. (FreeArc stops.)
                if publish.as_ref().is_some_and(|p| p.moved()) {
                    bail!("{}: {why}", archive.display());
                }
                events::warn(self.sink, format!("early extraction of {} failed ({why}); extracting again", archive.display()));
                Ok(None)
            }
        }
    }

    /// Stops early extractions the script never asked for and waits for them.
    fn discard_prefetches(&mut self) {
        for p in &mut self.prefetch {
            p.cancel.store(true, Ordering::Relaxed);
        }
        for p in &mut self.prefetch {
            if let Some(h) = p.handle.take() {
                let _ = h.join();
            }
        }
    }

    /// Programs the script started without waiting: Setup leaves them running, but they work
    /// on the game's files (the script usually waits for them itself), so the install waits
    /// for them before the file check. Stopped at once when the script failed or the install
    /// was cancelled, and after `BACKGROUND_GRACE` otherwise.
    fn finish_background(&mut self, failed: bool) {
        // Tool steps still running beside the script's last steps.
        if failed || self.opts.cancel.load(Ordering::Relaxed) {
            self.kill_overlapped();
        } else if let Err(e) = self.join_overlapped() {
            self.summary.problems.push(format!("{e:#}"));
        }
        let started = std::time::Instant::now();
        for (name, mut child) in std::mem::take(&mut self.background) {
            loop {
                if !matches!(child.try_wait(), Ok(None)) {
                    break;
                }
                let cancelled = self.opts.cancel.load(Ordering::Relaxed);
                if failed || cancelled || started.elapsed() > BACKGROUND_GRACE {
                    let _ = child.kill();
                    let _ = child.wait();
                    if !failed && !cancelled {
                        let note = format!("{name} (started without waiting) still ran {} s after the script ended: stopped it", BACKGROUND_GRACE.as_secs());
                        events::warn(self.sink, note.clone());
                        self.summary.notes.push(note);
                    }
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }

    /// Is a program the script started without waiting still running? It may be waiting for
    /// files the archives unpack: they then move in in the archive's order (src/publish.rs).
    fn watched(&mut self) -> bool {
        self.background.iter_mut().any(|(_, c)| matches!(c.try_wait(), Ok(None)))
    }

    fn merge(&mut self, s: Summary) {
        let sm = &mut self.summary;
        sm.files_ok += s.files_ok;
        sm.files_unverified += s.files_unverified;
        sm.bytes += s.bytes;
        sm.cancelled |= s.cancelled;
        sm.problems.extend(s.problems);
        for n in s.notes {
            if !sm.notes.contains(&n) {
                sm.notes.push(n);
            }
        }
    }

    fn extract(&mut self, archive: &Path, out: &Path, arc_ini: &Path, base: Option<&str>) -> Result<bool> {
        // `--archives` only skips extracts into the game folder. Archives the script unpacks into
        // {tmp} (codec tools such as awc.exe) must still run, or the selected ones can't decode.
        let into_game = out == self.app || path_inside(out, &self.app);
        if into_game && !archive_wanted(archive, self.opts.only_archives.as_deref()) {
            let name = archive.file_name().unwrap_or_default().to_string_lossy();
            events::info(self.sink, format!("{name}: skipped (not in --archives)"));
            return Ok(true);
        }
        if let Some(ok) = self.take_prefetch(archive, out, base)? {
            return Ok(ok);
        }
        if !archive.is_file() {
            events::warn(self.sink, format!("{}: not found", archive.display()));
            return Ok(false);
        }
        let cfg = self.config(arc_ini)?;
        let a = Archive::open(archive)?;
        if let Some(root) = &self.backup {
            let stem = archive.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "part".into());
            let mut dir = root.join(&stem);
            for i in 2.. {
                if !dir.exists() {
                    break;
                }
                dir = root.join(format!("{stem}-{i}"));
            }
            let moved = back_up_replaced(&a, out, base, &self.app, &dir)?;
            if moved > 0 {
                self.summary.notes.push(format!("{moved} game files {stem} replaces were moved to {}", dir.display()));
            }
            if let Some(why) = &a.unlisted {
                let note = format!("{stem}: {why}, so the game files it replaces could not be backed up first");
                events::warn(self.sink, note.clone());
                self.summary.notes.push(note);
            }
        }
        // While a program the script started without waiting runs, game files go to a staging
        // folder next to the game folder and move in one by one, in the archive's order, as
        // FreeArc writes them (src/publish.rs). unarc.dll writes them in that order itself.
        // (Only into the game folder: the staging folder is on its drive, so a move is a rename.)
        let staged = (out == self.app || path_inside(out, &self.app)) && !extract::goes_to_unarc(&a, &cfg) && self.watched();
        let publish = staged
            .then(|| {
                let stage = staging_dir(&self.app).join(format!("step-{}", self.n));
                let _ = std::fs::remove_dir_all(&stage);
                match std::fs::create_dir_all(&stage) {
                    Ok(()) => Some((stage.clone(), Arc::new(crate::publish::Publisher::new(&a, &stage, out, base)))),
                    Err(e) => {
                        events::warn(self.sink, format!("can't create {} ({e}): unpacking straight into the game folder", stage.display()));
                        None
                    }
                }
            })
            .flatten();
        if let Some((_, p)) = &publish {
            p.arm();
        }
        // A part of the archive: extract everything next to the target, then move that part in.
        let stage = match &publish {
            Some((stage, _)) => Some(stage.clone()),
            None => base.map(|_| out.join(format!(".arc-unpack-part-{}", self.n))),
        };
        // Such a part (unarc.dll unpacks the whole archive) moves in in the archive's order
        // too while that program runs, all at the end: unarc reports no files on the way.
        let in_order = (publish.is_none() && base.is_some() && (out == self.app || path_inside(out, &self.app)) && self.watched())
            .then(|| stage.as_ref().map(|stage| crate::publish::Publisher::new(&a, stage, out, base)))
            .flatten();
        let dest = stage.clone().unwrap_or_else(|| out.to_path_buf());
        let mut eopts = self.options(dest, base.is_none().then_some(out), self.opts.cancel.clone());
        eopts.publish = publish.as_ref().map(|(_, p)| p.clone());
        std::fs::create_dir_all(&eopts.temp_dir)?;
        let s = extract::run(vec![a], &cfg, &eopts, self.sink)?;
        if let Some((stage, p)) = &publish {
            // After a failure the rest stays out, so a file there still means the ones before
            // it are complete.
            if s.problems.is_empty() && !s.cancelled {
                let part = match base {
                    Some(b) => stage.join(b.replace('/', "\\")),
                    None => stage.clone(),
                };
                let moved = p.finish().and_then(|()| if part.is_dir() { crate::publish::move_leftovers(&part, out) } else { Ok(()) });
                if let Err(e) = moved {
                    let _ = std::fs::remove_dir_all(stage);
                    return Err(e);
                }
            }
            let _ = std::fs::remove_dir_all(stage);
        } else if let (Some(stage), Some(base)) = (&stage, base) {
            let part = stage.join(base.replace('/', "\\"));
            match &in_order {
                Some(p) if s.problems.is_empty() && !s.cancelled => {
                    p.finish()?;
                    if part.is_dir() {
                        crate::publish::move_leftovers(&part, out)?;
                    }
                }
                Some(_) => {}
                None if part.is_dir() => move_tree(&part, out)?,
                None => {}
            }
            let _ = std::fs::remove_dir_all(stage);
        }
        let ok = s.problems.is_empty() && !s.cancelled;
        self.merge(s);
        Ok(ok)
    }

    /// ISRarExtract: unpacks a RAR archive with the installer's Unrar.dll, through the 32-bit
    /// helper (Unrar.dll is 32-bit, like unarc.dll).
    fn unrar(&mut self, archive: &Path, out: &Path, unrar: &Path, password: &str) -> Result<bool> {
        if !unrar.is_file() {
            events::warn(self.sink, format!("{}: the installer has no Unrar.dll", archive.display()));
            return Ok(false);
        }
        let host = crate::stage::helper_exe(&["unarc-host-x86.exe"], &self.opts.host_dir)?;
        std::fs::create_dir_all(out)?;
        // (A trailing separator: Unrar.dll treats the destination as a folder.)
        let dest = format!("{}\\", out.display().to_string().trim_end_matches(['\\', '/']));
        let mut cmd = std::process::Command::new(&host);
        cmd.arg("--rar").arg(unrar).arg(archive).arg(&dest);
        if !password.is_empty() {
            cmd.arg(password);
        }
        cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
        crate::stage::apply_child_flags(&mut cmd, self.opts.tune);
        let child = cmd.spawn().with_context(|| format!("start {}", host.display()))?;
        let output = child.wait_with_output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let files = stdout.lines().filter(|l| l.starts_with("file ")).count();
        if !output.status.success() {
            let why = String::from_utf8_lossy(&output.stderr).trim().to_string();
            events::warn(self.sink, format!("unrar {}: {why}", archive.display()));
            return Ok(false);
        }
        let name = archive.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        events::info(self.sink, format!("{name} (RAR): {files} files"));
        Ok(true)
    }

    /// IS7zipExtract: unpacks a 7z archive the way ISDone does (src/sevenz.rs). A failure is
    /// the call returning FALSE; the script decides what happens then.
    fn seven_zip(&mut self, archive: &Path, out: &Path, password: &str) -> bool {
        let name = archive.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let started = std::time::Instant::now();
        match crate::sevenz::extract(archive, out, (!password.is_empty()).then_some(password), &self.opts.cancel) {
            Ok(r) => {
                let mb = r.bytes as f64 / 1e6;
                events::info(self.sink, format!("{name} (7z): {} files, {mb:.1} MB in {:.0}s", r.files, started.elapsed().as_secs_f64()));
                self.summary.problems.extend(r.problems);
                true
            }
            Err(e) => {
                events::warn(self.sink, format!("{name}: {e:#}"));
                false
            }
        }
    }

    fn exec(&mut self, program: &Path, args: &str, dir: &Path, wait: bool) -> Result<bool> {
        if !wait {
            // Started now, as Setup does: it works on beside the next steps. Such a program
            // waits for a file an archive unpacks and then works on the files before it (GTA V's
            // build03.bat: z02.rpf, then z01.rpf; 007 First Light's w01.bat): while it runs,
            // archives move into the game folder in their own order (`watched`).
            // (It counts as changing configs at once: archives waiting for that start now.)
            let (now, after) = self.config_changes(program, args, dir);
            self.count_changes(now);
            self.count_changes(after);
            self.note_unpatchable(program, args, dir);
            let child = self.spawn(program, args, dir)?;
            let name = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            self.background.push((name, child));
            return Ok(true);
        }
        // Archives that only waited for this step to settle their codec config start now, and
        // unpack while it runs (FitGirl's buildNN.bat files never touch it). Before it starts,
        // so they see only files earlier steps finished.
        let (now, after) = self.config_changes(program, args, dir);
        self.count_changes(now);
        self.start_prefetches();
        self.note_unpatchable(program, args, dir);
        let mut child = self.spawn(program, args, dir)?;
        // CPU time of the program and everything it starts (cmd.exe -> run.exe -> 32 tools):
        // shows whether a step is CPU-bound, single-threaded or waiting.
        let cpu = crate::perf::CpuJob::track(&child);
        let started = std::time::Instant::now();
        let mut stall = crate::guard::StallCheck::new(self.opts.stall_timeout);
        let mut next_look = started;
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if std::time::Instant::now() >= next_look {
                next_look = std::time::Instant::now() + std::time::Duration::from_millis(300);
                self.look_after_children();
            }
            if self.opts.cancel.load(Ordering::Relaxed) {
                let _ = child.kill();
                bail!("cancelled");
            }
            if stall.stalled() {
                // Named before stopping it: what still runs is the best hint at why.
                let running = crate::guard::running_programs().join(", ");
                let _ = child.kill();
                let name = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                bail!(
                    "{name}{args} made no progress for {} s (nothing read or written; still running: {running}): stopped it",
                    stall.limit_secs()
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        self.count_changes(after);
        self.report_exit(program, args, status, cpu.as_ref(), started, None);
        // Like ISDone: a program that ran counts as done; the final MD5 check catches failures.
        Ok(true)
    }

    /// Before a step that runs RTPatch's applier: the game files its patch names that it can't
    /// find on this PC (see `rtpatch`), with their MD5s now, so that the final check can tell
    /// them from damaged files: a file it lists is explained there only if it is still exactly
    /// as it is now. (Steps that run beside others never run it: see `step_touches`.)
    fn note_unpatchable(&mut self, program: &Path, args: &str, dir: &Path) {
        let Some((tool, patch)) = rtpatch_step(program, args, dir, crate::rtpatch::is_applier) else { return };
        let oem = crate::rtpatch::oem_code_page();
        let files = match crate::rtpatch::unfound_files(&patch, dir, oem) {
            Ok(f) => f,
            Err(e) => {
                events::warn(self.sink, format!("reading the names in {}: {e}", patch.display()));
                return;
            }
        };
        let mut named = Vec::new();
        for f in files {
            let (Ok(rel), Ok(md5)) = (f.strip_prefix(&self.app), extract::md5_of_file(&f)) else { continue };
            let rel = rel.to_string_lossy().into_owned();
            // (If two steps' patches name it, the first one's MD5 counts: a change in between is
            // left a problem.)
            self.unpatched.files.entry(extract::md5_key(&rel)).or_insert(md5);
            named.push(rel);
        }
        if named.is_empty() {
            return;
        }
        let name = tool.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        self.unpatched.oem = oem;
        if self.unpatched.applier.is_empty() {
            self.unpatched.applier = name.clone();
        }
        events::info(
            self.sink,
            format!(
                "{name} (RTPatch) will leave {} files as they are, as the repack's own installer does on this PC: its patch names \
                 them in code page {}, this PC reads them in its OEM code page {oem} ({})",
                named.len(),
                crate::rtpatch::PATCH_CODE_PAGE,
                named.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
            ),
        );
    }

    /// While programs run: the tools they start (through cmd.exe or the repack's own runner)
    /// get the codecs' tuning (above-normal priority, no power throttling, which would put a
    /// single-threaded tool on the slow cores), and error dialogs are closed. As during
    /// extraction.
    fn look_after_children(&mut self) {
        if self.opts.tune && std::env::var_os("ARC_UNPACK_NO_DESCENDANT_TUNE").is_none() {
            crate::guard::tune_descendants(&mut self.tuned);
        }
        for m in crate::guard::dismiss_codec_dialogs() {
            let note = format!("error dialog (closed automatically): {m}");
            events::warn(self.sink, note.clone());
            self.summary.notes.push(note);
        }
    }

    /// Logs how a step's program did: its CPU use, and an exit code that means trouble.
    fn report_exit(
        &mut self,
        program: &Path,
        args: &str,
        status: std::process::ExitStatus,
        cpu: Option<&crate::perf::CpuJob>,
        started: std::time::Instant,
        step: Option<usize>,
    ) {
        let name = program.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let wall = started.elapsed().as_secs_f64();
        if let Some(n) = step {
            // (The step's own line came when it started.)
            events::info(self.sink, format!("step {n} finished ({wall:.1}s)"));
        }
        if let Some(cpu) = cpu.and_then(|j| j.cpu_seconds())
            && wall >= 1.0
        {
            events::info(self.sink, format!("    {name}: {cpu:.0}s cpu / {wall:.0}s wall ({:.1} cores)", cpu / wall));
        }
        if !status.success() && !benign_exit(program, status.code().unwrap_or(-1)) {
            let note = format!("{name}{args}: exited with code {}", status.code().unwrap_or(-1));
            events::warn(self.sink, note.clone());
            self.summary.notes.push(note);
        }
    }

    /// What a waiting Exec step touches, if it may run beside the next steps (`step_touches`),
    /// and nothing that can change a codec config. Err says why it runs alone, after the steps
    /// in flight.
    fn overlap_touches(&mut self, program: &Path, args: &str, dir: &Path) -> Result<Touches, String> {
        if std::env::var_os("ARC_UNPACK_NO_OVERLAP").is_some() {
            return Err("ARC_UNPACK_NO_OVERLAP is set".into());
        }
        let (now, after) = self.config_changes(program, args, dir);
        if !now.is_empty() || !after.is_empty() {
            return Err("it may change a codec config".into());
        }
        let stand_in = self.standins.as_ref().map(|s| (s.0.clone(), s.1.clone()));
        let in_flight = &self.overlapped;
        let known = &mut self.safe_tools;
        let t = step_touches(
            program,
            args,
            dir,
            &mut |tool: &Path| kind_once(known, tool, |p| tool_kind(p, stand_in.as_ref().map(|(p, m)| (p.as_path(), m.as_path())))),
            &|text: &str| cmd_may_find(text, dir, &|k: &str| in_flight.iter().any(|o| o.touches.may_change(k))),
        )?;
        settled_beside(&t, self.overlapped.iter().map(|o| (o.n, &o.touches)))?;
        Ok(t)
    }

    /// Starts a step that runs beside the next ones, once no step in flight changes what it
    /// touches or touches what it changes, fewer than one per CPU are running, what it and they
    /// may take in memory is free (`fits`), and what they may write fits on its disk
    /// (`disk_room`).
    fn start_overlapped(&mut self, program: &Path, args: &str, dir: &Path, touches: Touches) -> Result<()> {
        let (need, disk, volume, heavy) = self.admit(dir, &touches, None)?;
        let child = self.spawn(program, args, dir)?;
        let cpu = crate::perf::CpuJob::track(&child);
        self.overlapped.push(Overlapped {
            n: self.n,
            program: program.to_path_buf(),
            args: args.to_string(),
            job: Job::Process(child),
            cpu,
            started: std::time::Instant::now(),
            touches,
            need,
            disk,
            volume,
            heavy,
        });
        Ok(())
    }

    /// Waits until a step touching `touches` in `dir` may start beside the steps in flight: none
    /// of them touches what it changes or changes what it touches, a CPU is free, and (with what
    /// they all may take) the spinning disk, memory and disk space allow it. What it may take
    /// in memory and write are told from `touches` (`step_need`, `disk_bytes`), or given in
    /// `told`. Returns those two, its volume and whether it is heavy (for its `Overlapped`).
    fn admit(&mut self, dir: &Path, touches: &Touches, told: Option<(u64, u64)>) -> Result<(u64, u64, Option<String>, bool)> {
        let limit = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        // The steps in flight it meets, worked out once (a builder.exe step reads a thousand
        // files): no step starts meanwhile, and these only finish. Logged when it had to wait,
        // and for what: the .err then shows what kept steps apart.
        let blockers: Vec<(usize, String)> = self.overlapped.iter().filter_map(|o| Some((o.n, o.touches.conflict(touches)?))).collect();
        let ns: Vec<usize> = blockers.iter().map(|b| b.0).collect();
        let full = self.overlapped.len() >= limit;
        let waited = std::time::Instant::now();
        self.wait_overlapped(|r| r.overlapped.is_empty() || (r.overlapped.len() < limit && r.overlapped.iter().all(|o| !ns.contains(&o.n))))?;
        let secs = waited.elapsed().as_secs_f64();
        if let Some((_, path)) = blockers.first() {
            let file = path.rsplit('\\').next().unwrap_or(path);
            events::info(self.sink, format!("step {} waited {secs:.1}s for {} ({file})", self.n, steps_list(&ns)));
        } else if full && secs >= 0.1 {
            events::info(self.sink, format!("step {} waited {secs:.1}s for a free CPU ({limit} steps running)", self.n));
        }
        // What it may write, and where (for the disk below): told from its files now, as its
        // memory is. (A few metadata calls; each folder's volume is asked once.)
        let volume = self.volume(dir);
        let writes = match told {
            Some((_, bytes)) => bytes,
            None => disk_bytes(&touches.disk, &mut |p: &Path| self.volume(p)).unwrap_or(u64::MAX),
        };
        // On a spinning disk, one step with big files at a time (`seek_room`).
        let heavy = heavy_step(writes, || volume.as_deref().is_some_and(|v| self.spins(v)));
        let one_big = |r: &Self| seek_room(heavy, volume.as_deref(), r.overlapped.iter().map(|o| (o.volume.as_deref(), o.heavy)));
        if !one_big(self) {
            let ns: Vec<usize> = self.overlapped.iter().filter(|o| o.heavy && o.volume == volume).map(|o| o.n).collect();
            let waited = std::time::Instant::now();
            self.wait_overlapped(one_big)?;
            events::info(
                self.sink,
                format!(
                    "step {} waited {:.1}s for {} (one step with big files at a time on a spinning disk)",
                    self.n,
                    waited.elapsed().as_secs_f64(),
                    steps_list(&ns)
                ),
            );
        }
        // Then memory: copies of one tool may run one per CPU (12 x5.exe -s-2g in a row), so
        // a step starts beside others only while what they all may take is free. Told from
        // its files now, which no step in flight touches any more.
        let mine = match told {
            Some((bytes, _)) => bytes,
            None => step_need(&touches.memory).unwrap_or(u64::MAX),
        };
        let room = move |r: &Self| {
            let in_flight = r.overlapped.iter().fold(0u64, |a, o| a.saturating_add(o.need));
            let (free, total, commit) = crate::guard::memory_and_commit();
            r.overlapped.is_empty() || fits(free, commit, total, mine, in_flight)
        };
        if !room(self) {
            let ns: Vec<usize> = self.overlapped.iter().map(|o| o.n).collect();
            let theirs = self.overlapped.iter().fold(0u64, |a, o| a.saturating_add(o.need));
            let mb = |b: u64| if b == u64::MAX { "an amount not told".to_string() } else { format!("{} MB", b >> 20) };
            let waited = std::time::Instant::now();
            self.wait_overlapped(room)?;
            events::info(
                self.sink,
                format!(
                    "step {} waited {:.1}s for free memory (it may take {}, {} may take {})",
                    self.n,
                    waited.elapsed().as_secs_f64(),
                    mb(mine),
                    steps_list(&ns),
                    mb(theirs)
                ),
            );
        }
        // Then disk space: steps that ran one after another may now run side by side, so what
        // they write is on the disk at once. Batman: Arkham City's 41 `x.exe -f -d -s
        // "MoviesStereo\X.mpg" "MoviesStereo\X.usm.x" "MoviesStereo\X.usm"&&del ..&&del ..`
        // steps (3-43) ran one at a time until b53fdfb (they shared x.exe: one partly written
        // .usm of 0.72 GB at most), and one per CPU since (32 on this PC: about 4.6 GB of
        // partly written .usm files at the peak), while the preflight keeps only 1 GiB spare
        // beyond what the archives unpack to. On a disk with 1.5 GB to spare, which the original
        // installer and one step at a time fill fine, xdelta3 would fail mid-file, its && chain
        // stop, and the .usm stay cut. So a step starts beside others only while what it and
        // the steps in flight on its volume may write leaves `DISK_SPARE` free. With room to
        // spare nothing changes. Early extractions write beside the game folder meanwhile
        // (`staging_dir`, started after any step, and not short of room themselves): what they
        // may still write there counts as written, else the room this step was let in by would
        // be theirs later. (These, and free space, are asked only with steps in flight: without,
        // it starts anyway; the staging folder's volume only with early extractions to come.)
        let early = if self.overlapped.is_empty() { 0 } else { self.early_bytes() };
        let early = if early == 0 {
            0
        } else {
            let staging_folder = staging_dir(&self.app);
            let staging = self.volume(&staging_folder);
            if staging.is_none() || volume.is_none() || staging == volume { early } else { 0 }
        };
        let space = {
            let (dir, volume) = (dir.to_path_buf(), volume.clone());
            move |r: &Self| {
                r.overlapped.is_empty()
                    || disk_room(crate::guard::free_space(&dir), early, volume.as_deref(), writes, r.overlapped.iter().map(|o| (o.volume.as_deref(), o.disk)))
            }
        };
        if !space(self) {
            let there = |o: &Overlapped| o.volume.is_none() || volume.is_none() || o.volume == volume;
            let ns: Vec<usize> = self.overlapped.iter().filter(|&o| there(o)).map(|o| o.n).collect();
            let theirs = self.overlapped.iter().filter(|&o| there(o)).fold(0u64, |a, o| a.saturating_add(o.disk));
            let free = crate::guard::free_space(dir).unwrap_or(0);
            let mb = |b: u64| if b == u64::MAX { "an amount not told".to_string() } else { format!("{} MB", b >> 20) };
            let waited = std::time::Instant::now();
            self.wait_overlapped(&space)?;
            events::info(
                self.sink,
                format!(
                    "step {} waited {:.1}s for free disk space (it may write {}, {} may write {}, early extractions {} more, {} free)",
                    self.n,
                    waited.elapsed().as_secs_f64(),
                    mb(writes),
                    steps_list(&ns),
                    mb(theirs),
                    mb(early),
                    mb(free)
                ),
            );
        }
        Ok((mine, writes, volume, heavy))
    }

    /// What early extractions may still write (for `disk_room`): `early_left` of each one that
    /// hasn't finished, started or not (one not started yet may start beside the steps in
    /// flight: `start_prefetches` runs after each step starts). What it unpacks to is recorded by
    /// `start_prefetches` from the archive it opened; for one not started, its archive is opened
    /// here, once. One that won't run early (`used` with no files moved in) is extracted by its
    /// own step, which runs alone, after the steps in flight.
    fn early_bytes(&mut self) -> u64 {
        let mut sum = 0u64;
        for p in self.prefetch.iter_mut() {
            if p.used || p.handle.as_ref().is_some_and(|h| h.is_finished()) {
                continue;
            }
            if p.bytes.is_none() {
                p.bytes = Archive::open(&p.archive).ok().map(|a| unpacked_size(&a));
            }
            let written = p.publish.as_ref().map_or(0, |w| w.written());
            sum = sum.saturating_add(early_left(p.bytes, p.handle.is_some(), written));
        }
        sum
    }

    /// The volume `folder` is on (`guard::volume_of`), asked once per folder: each call walks the
    /// path (GetVolumePathNameW) and asks the mount manager (GetVolumeNameForVolumeMountPointW),
    /// and the steps of a script run in a few folders, whose volumes don't change while it runs.
    fn volume(&mut self, folder: &Path) -> Option<String> {
        if let Some(v) = self.volumes.get(folder) {
            return v.clone();
        }
        let v = crate::guard::volume_of(folder);
        self.volumes.insert(folder.to_path_buf(), v.clone());
        v
    }

    /// Whether the disk under `volume` spins (`guard::seek_penalty`), asked once per volume and
    /// logged when it does. When Windows doesn't say, it counts as not spinning: steps then run
    /// side by side as on an SSD, as they did before this was asked.
    fn spins(&mut self, volume: &str) -> bool {
        if let Some(&s) = self.spinning.get(volume) {
            return s;
        }
        let s = crate::guard::seek_penalty(volume).unwrap_or(false);
        if s {
            events::info(self.sink, format!("{volume} is on a spinning disk: steps with big files there run one at a time"));
        }
        self.spinning.insert(volume.to_string(), s);
        s
    }

    /// Waits for every step in flight.
    fn join_overlapped(&mut self) -> Result<()> {
        self.wait_overlapped(|r| r.overlapped.is_empty())
    }

    /// Waits for every step in flight before `what` runs alone, and logs it when there were
    /// any: how long, for which steps, and `why` it couldn't run beside them.
    fn join_logged(&mut self, what: &str, why: &str) -> Result<()> {
        if self.overlapped.is_empty() {
            return Ok(());
        }
        let ns: Vec<usize> = self.overlapped.iter().map(|o| o.n).collect();
        let waited = std::time::Instant::now();
        self.join_overlapped()?;
        events::info(self.sink, format!("{what} waited {:.1}s for {} ({why})", waited.elapsed().as_secs_f64(), steps_list(&ns)));
        Ok(())
    }

    /// Reaps (and reports) finished steps in flight until `done` holds, looking after the running
    /// ones as `exec` does: tuning, error dialogs, cancel, and the stall check.
    fn wait_overlapped(&mut self, done: impl Fn(&Self) -> bool) -> Result<()> {
        let mut stall = crate::guard::StallCheck::new(self.opts.stall_timeout);
        let mut next_look = std::time::Instant::now();
        loop {
            let mut i = 0;
            while i < self.overlapped.len() {
                match &mut self.overlapped[i].job {
                    Job::Process(child) => match child.try_wait()? {
                        Some(status) => {
                            let o = self.overlapped.remove(i);
                            self.report_exit(&o.program, &o.args, status, o.cpu.as_ref(), o.started, Some(o.n));
                        }
                        None => i += 1,
                    },
                    Job::Extract { handle, .. } if handle.as_ref().is_none_or(|h| h.is_finished()) => {
                        let done = handle.take().map(|h| h.join());
                        let o = self.overlapped.remove(i);
                        if let Err(e) = self.report_extract(&o, done) {
                            self.kill_overlapped();
                            return Err(e);
                        }
                    }
                    Job::Extract { .. } => i += 1,
                }
            }
            if done(self) {
                return Ok(());
            }
            if std::time::Instant::now() >= next_look {
                next_look = std::time::Instant::now() + std::time::Duration::from_millis(300);
                self.look_after_children();
            }
            if self.opts.cancel.load(Ordering::Relaxed) {
                self.kill_overlapped();
                bail!("cancelled");
            }
            if stall.stalled() {
                let running = crate::guard::running_programs().join(", ");
                let steps: Vec<String> = self.overlapped.iter().map(|o| format!("step {}", o.n)).collect();
                self.kill_overlapped();
                bail!("{} made no progress for {} s (nothing read or written; still running: {running}): stopped them", steps.join(", "), stall.limit_secs());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Starts the extraction of `archive` into `out` beside the next steps, if it may: Ok(Err)
    /// says why it runs alone instead. Only for an archive the script made itself (not one from
    /// the repack folder: those are extracted early, `plan_prefetches`), whole, with no backup
    /// of the files it replaces and nothing the script started without waiting still running
    /// (both need it alone: `extract`). It waits for the steps in flight that may still change
    /// the archive or its config, then reads its file list: what it writes (`extract_touches`).
    /// The steps after it wait for it where they meet it, as for a tool step.
    fn overlap_extract(&mut self, archive: &Path, out: &Path, arc_ini: &Path) -> Result<Result<(), String>> {
        if std::env::var_os("ARC_UNPACK_EXTRACT_ALONE").is_some() {
            return Ok(Err("ARC_UNPACK_EXTRACT_ALONE is set".into()));
        }
        // (Tools the script unpacks to {tmp} are swapped for stand-ins before each tool step,
        // `substitute_tools`: they must be complete by then.)
        if !(out == self.app || path_inside(out, &self.app)) {
            return Ok(Err("it unpacks outside the game folder".into()));
        }
        // Repack archives into the game folder always go through `extract` / early prefetch, never
        // beside other steps. Checking only `self.prefetch` is not enough: `--archives` drops the
        // ones it skips from that list, and those must not start here either.
        let repack = std::path::absolute(&self.opts.repack_dir).unwrap_or_else(|_| self.opts.repack_dir.clone());
        if path_inside(archive, &repack) || archive.starts_with(&repack) {
            return Ok(Err("it is a repack archive (extracted early, or not at all beside steps)".into()));
        }
        if !archive_wanted(archive, self.opts.only_archives.as_deref()) {
            return Ok(Err("not in --archives".into()));
        }
        if self.prefetch.iter().any(|p| p.archive == archive) {
            return Ok(Err("it is a repack archive (extracted early, or not at all beside steps)".into()));
        }
        if self.backup.is_some() {
            return Ok(Err("the game files it replaces are backed up first".into()));
        }
        if self.watched() {
            return Ok(Err("a program the script started without waiting is still running".into()));
        }
        let (Some(arc_key), Some(cfg_key)) = (path_key(archive), path_key(arc_ini)) else {
            return Ok(Err("its paths can't be compared".into()));
        };
        let ns: Vec<usize> = self.overlapped.iter().filter(|o| o.touches.may_change(&arc_key) || o.touches.may_change(&cfg_key)).map(|o| o.n).collect();
        if !ns.is_empty() {
            let waited = std::time::Instant::now();
            self.wait_overlapped(|r| r.overlapped.iter().all(|o| !ns.contains(&o.n)))?;
            let file = archive.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
            events::info(self.sink, format!("step {} waited {:.1}s for {} ({file})", self.n, waited.elapsed().as_secs_f64(), steps_list(&ns)));
        }
        if !archive.is_file() {
            return Ok(Err("its archive isn't there".into()));
        }
        let cfg = self.config(arc_ini)?;
        let a = match Archive::open(archive) {
            Ok(a) => a,
            Err(e) => return Ok(Err(format!("its archive can't be read ({e:#})"))),
        };
        if let Some(why) = &a.unlisted {
            return Ok(Err(format!("what it unpacks isn't known: {why}")));
        }
        let programs = codec_programs(&cfg, archive);
        let touches = match extract_touches(archive, arc_ini, &programs, out, a.entries.iter().map(|e| e.path.as_str())) {
            Ok(t) => t,
            Err(why) => return Ok(Err(why)),
        };
        // Its memory is the codecs', which the extraction itself waits for (src/guard.rs), as an
        // early extraction does: 0 here, and what it holds shows in the free memory steps see.
        let bytes = unpacked_size(&a);
        let (need, disk, volume, heavy) = self.admit(out, &touches, Some((0, bytes)))?;
        let cancel = Arc::new(AtomicBool::new(false));
        let eopts = self.options(out.to_path_buf(), Some(out), cancel.clone());
        std::fs::create_dir_all(&eopts.temp_dir)?;
        let sink = self.sink.clone();
        let handle = std::thread::spawn(move || extract::run(vec![a], &cfg, &eopts, &sink));
        self.overlapped.push(Overlapped {
            n: self.n,
            program: archive.to_path_buf(),
            args: String::new(),
            job: Job::Extract { handle: Some(handle), cancel },
            cpu: None,
            started: std::time::Instant::now(),
            touches,
            need,
            disk,
            volume,
            heavy,
        });
        Ok(Ok(()))
    }

    /// Logs how an extraction beside other steps did, and counts its files and problems as
    /// `extract` does; an error (or a thread that panicked) fails the install, as there.
    fn report_extract(&mut self, o: &Overlapped, done: Option<std::thread::Result<Result<Summary>>>) -> Result<()> {
        let wall = o.started.elapsed().as_secs_f64();
        let s = match done {
            Some(Ok(r)) => r.with_context(|| format!("step {}: extract {}", o.n, o.program.display()))?,
            _ => bail!("step {}: the extraction of {} stopped unexpectedly", o.n, o.program.display()),
        };
        let ok = s.problems.is_empty() && !s.cancelled;
        events::info(self.sink, format!("step {} finished ({wall:.1}s){}", o.n, if ok { "" } else { " FAILED" }));
        self.merge(s);
        Ok(())
    }

    fn kill_overlapped(&mut self) {
        for mut o in std::mem::take(&mut self.overlapped) {
            match &mut o.job {
                Job::Process(child) => {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                Job::Extract { handle, cancel } => {
                    cancel.store(true, Ordering::Relaxed);
                    if let Some(h) = handle.take() {
                        let _ = h.join();
                    }
                }
            }
        }
    }

    /// Puts stand-ins in place of the known tools in the temporary folder (see src/tools.rs):
    /// before each program the script runs, as its archives may have unpacked new tools.
    fn substitute_tools(&mut self) {
        let Some((program, map, originals)) = &self.standins else { return };
        match crate::tools::substitute(&self.tmp, program, originals, map) {
            Ok(done) => {
                for d in done {
                    events::info(self.sink, format!("using arc-unpack's own version of {d}"));
                }
            }
            Err(e) => events::warn(self.sink, format!("stand-in for a repack tool: {e:#}")),
        }
    }

    /// What the stand-ins did: how often they did the work themselves, and (with
    /// ARC_UNPACK_TOOL_VERIFY=1) how their output compared with the original tools'.
    fn report_standins(&mut self) {
        let Some((_, map, _)) = &self.standins else { return };
        let log = std::fs::read_to_string(map.with_extension("log")).unwrap_or_default();
        let mut counts: BTreeMap<String, (usize, f64)> = BTreeMap::new();
        for l in log.lines() {
            let mut w = l.split_whitespace();
            if let (Some(role), Some("native"), Some(secs)) = (w.next(), w.next(), w.next().and_then(|x| x.parse::<f64>().ok())) {
                let c = counts.entry(role.to_string()).or_default();
                c.0 += 1;
                c.1 += secs;
            }
            if l.contains(" failed (") {
                events::warn(self.sink, format!("stand-in: {l}"));
            }
        }
        for (role, (n, secs)) in counts {
            events::info(self.sink, format!("arc-unpack's own {role}: {n} runs, {secs:.0} s in all"));
        }
        let verify = std::fs::read_to_string(map.with_extension("verify.log")).unwrap_or_default();
        let (mut same, mut different) = (0, 0);
        // One result per line normally; count every result on a line anyway (lines written by
        // several processes at once could merge).
        const VERDICTS: [&str; 5] = [": same (", ": DIFFERENT", ": ours FAILED", ": original wrote nothing", ": ours wrote nothing"];
        for l in verify.lines().filter(|l| !l.trim().is_empty()) {
            let results = VERDICTS.iter().map(|v| l.matches(v).count()).sum::<usize>().max(1);
            let ok = l.matches(VERDICTS[0]).count();
            same += ok;
            if ok < results {
                different += results - ok;
                events::warn(self.sink, format!("tool check: {l}"));
                self.summary.problems.push(format!("a stand-in's output differs from the original tool's: {l}"));
            }
        }
        if same + different > 0 {
            events::info(self.sink, format!("tool check: {same} of {} outputs identical to the original tools'", same + different));
        }
    }

    fn spawn(&mut self, program: &Path, args: &str, dir: &Path) -> Result<std::process::Child> {
        let mut cmd = step_command(program, args);
        cmd.current_dir(dir).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        standin_env(&mut cmd, self.standins.as_ref().map(|(_, map, _)| map.as_path()), cli_exe());
        crate::stage::apply_child_flags(&mut cmd, self.opts.tune);
        cmd.spawn().with_context(|| format!("start {}", program.display()))
    }

    /// The codec configs (of early extractions) a step may change, split into those it can't
    /// really touch (counted as changed at once, so archives waiting for it can start while it
    /// runs) and those it may (counted once it has finished). Batch files are read to decide
    /// (`batch_touches`); any other program touches a config its command line names.
    fn config_changes(&self, program: &Path, args: &str, dir: &Path) -> (Vec<String>, Vec<String>) {
        let names: HashSet<String> = self.prefetch.iter().map(|p| p.cfg_name.clone()).collect();
        let (mut now, mut after) = (Vec::new(), Vec::new());
        for n in names {
            if !exec_touches(program, args, &n) {
                continue;
            }
            if is_batch(program) && !batch_touches(program, dir, &n, &self.tmp) {
                now.push(n);
            } else {
                after.push(n);
            }
        }
        (now, after)
    }

    fn count_changes(&mut self, names: Vec<String>) {
        for n in names {
            *self.changes.entry(n).or_default() += 1;
        }
    }
}

impl crate::setup_script::Runner for ScriptRunner<'_> {
    fn run(&mut self, step: &crate::setup_script::Step) -> Result<bool> {
        use crate::setup_script::Step;
        ensure!(!self.opts.cancel.load(Ordering::Relaxed), "cancelled");
        self.start_prefetches();
        self.n += 1;
        let total = self.steps_total.max(self.n);
        (self.sink)(Event::Step { index: self.n, total, label: step_label(step) });
        if matches!(step, Step::Exec { .. }) {
            self.substitute_tools();
        }
        // An archive an earlier step made (Call of Duty: Black Ops' 26 iw_XX.fgpack, each made by
        // builder.exe and extracted right after) extracts beside the next steps when nothing in
        // flight or to come meets it; else it runs alone, as before.
        let mut extract_alone = None;
        if let Step::Extract { archive, out, cfg, base: None } = step {
            match self.overlap_extract(archive, out, cfg)? {
                Ok(()) => {
                    events::info(self.sink, format!("step {}: {step} (runs beside the next steps)", self.n));
                    self.start_prefetches();
                    return Ok(true);
                }
                Err(why) => extract_alone = Some(why),
            }
        }
        let alone = match step {
            Step::Exec { program, args, dir, wait: true } => match self.overlap_touches(program, args, dir) {
                Ok(touches) => {
                    self.start_overlapped(program, args, dir, touches)?;
                    events::info(self.sink, format!("step {}: {step} (runs beside the next steps)", self.n));
                    self.start_prefetches();
                    return Ok(true);
                }
                Err(why) => why,
            },
            Step::Exec { wait: false, .. } => "the script doesn't wait for it".into(),
            Step::Extract { .. } => extract_alone.unwrap_or_else(|| "it unpacks part of an archive".into()),
            Step::Rar { .. } | Step::SevenZip { .. } => "it unpacks an archive".into(),
        };
        // Everything else runs alone, after the tool steps still running.
        self.join_logged(&format!("step {}", self.n), &format!("runs alone: {alone}"))?;
        let started = std::time::Instant::now();
        let ok = match step {
            Step::Extract { archive, out, cfg, base } => self.extract(archive, out, cfg, base.as_deref())?,
            Step::Exec { program, args, dir, wait } => self.exec(program, args, dir, *wait)?,
            Step::Rar { archive, out, unrar, password } => self.unrar(archive, out, unrar, password)?,
            Step::SevenZip { archive, out, password } => self.seven_zip(archive, out, password),
        };
        let secs = started.elapsed().as_secs_f64();
        events::info(self.sink, format!("step {}: {step} ({secs:.1}s){}", self.n, if ok { "" } else { " FAILED" }));
        self.start_prefetches();
        Ok(ok)
    }

    fn file_written(&mut self, path: &Path) {
        if let Some(name) = path.file_name() {
            *self.changes.entry(name.to_string_lossy().to_lowercase()).or_default() += 1;
        }
    }

    fn barrier(&mut self) -> Result<()> {
        self.join_logged(&format!("after step {}, the script", self.n), "it looks at files itself")
    }
}

/// A step in plain words, for the window.
/// What a `cmd /C ...` step that runs no program of the repack's does, from the first command
/// word in it (`if exist x del x` deletes): Far Cry 4's 55 copies and 48 mkdirs read as such, not
/// as hundreds of "Finishing up files". The same words for every file, so the window can group
/// a run of them.
fn cmd_label(args: &str) -> &'static str {
    args.split(|c: char| c.is_whitespace() || matches!(c, '"' | '(' | ')' | '&' | '|'))
        .find_map(|t| match t.to_ascii_lowercase().as_str() {
            "copy" | "xcopy" | "robocopy" => Some("Copying files"),
            "move" => Some("Moving files"),
            "del" | "erase" => Some("Deleting files"),
            "ren" | "rename" => Some("Renaming files"),
            "mkdir" | "md" => Some("Making folders"),
            "rd" | "rmdir" => Some("Removing folders"),
            _ => None,
        })
        .unwrap_or("Finishing up files")
}

fn step_label(step: &crate::setup_script::Step) -> String {
    use crate::setup_script::Step;
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    match step {
        Step::Extract { archive, .. } | Step::Rar { archive, .. } | Step::SevenZip { archive, .. } => {
            format!("Unpacking {}", name(archive))
        }
        Step::Exec { program, args, .. } => {
            // `cmd /C tool.exe ...`: name the tool, not cmd.
            let tool = args
                .split(|c: char| c.is_whitespace() || c == '"')
                .find(|t| {
                    let t = t.to_ascii_lowercase();
                    t.ends_with(".exe") || t.ends_with(".bat") || t.ends_with(".cmd")
                })
                .map(|t| name(Path::new(t)))
                .filter(|_| name(program).eq_ignore_ascii_case("cmd.exe"))
                .unwrap_or_else(|| name(program));
            if tool.eq_ignore_ascii_case("cmd.exe") {
                cmd_label(args).to_string()
            } else {
                format!("Running the repack's tools ({tool})")
            }
        }
    }
}

#[cfg(windows)]
fn raw_arg(cmd: &mut std::process::Command, args: &str) {
    use std::os::windows::process::CommandExt;
    if !args.is_empty() {
        cmd.raw_arg(args);
    }
}

#[cfg(not(windows))]
fn raw_arg(cmd: &mut std::process::Command, args: &str) {
    cmd.args(args.split_whitespace());
}

/// Moves every file under `from` into `to` (same volume: renames), replacing existing ones.
fn move_tree(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let dst = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            move_tree(&e.path(), &dst)?;
        } else {
            std::fs::rename(e.path(), &dst).with_context(|| format!("move {} to {}", e.path().display(), dst.display()))?;
        }
    }
    Ok(())
}

/// The repack's list of installed-file MD5s shipped inside setup.exe (FitGirl:
/// `{app}\_Redist\fitgirl.md5`, lines like `<md5> *..\Game\file.dat` relative to the list's
/// own folder). With a selection, only the lists of selected components: a repack with a
/// language choice ships one list per language, all written to the same file.
fn md5_list_from_setup(inno: &crate::inno::Setup, selected: Option<&std::collections::BTreeSet<String>>) -> Result<Option<Md5List>> {
    let mut list = Md5List::new();
    for f in inno.files.iter().filter(|f| f.has_data() && english_or_neutral(&f.languages)) {
        let Some(rel) = f.app_relative() else { continue };
        if let Some(sel) = selected
            && !f.components.is_empty()
            && !crate::setup_script::eval_components(&f.components, sel).unwrap_or(true)
        {
            continue;
        }
        // FitGirl ships optional parts' entries as `*.addon` next to the list (the installer
        // appends them when the part is installed).
        let lower = rel.to_ascii_lowercase();
        if !lower.ends_with(".md5") && !lower.ends_with(".addon") {
            continue;
        }
        let mut base: Vec<&str> = rel.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        base.pop();
        parse_installed_md5(&md5_list_text(&inno.read(f)?), &base, &mut list);
    }
    Ok((!list.is_empty()).then_some(list))
}

/// The text of an MD5 list. Names that aren't plain ASCII are in an ANSI code page, not UTF-8:
/// 1251 in RimWorld's list ("Russian (Русский).tar", made on a Russian Windows), but 1252 in
/// EA SPORTS FC 27's ("Suporte Técnico.rtf": read as 1251 it was "TЙcnico", and 7 files were
/// reported missing although the install was identical). Lines that are valid UTF-8 are taken as
/// they are; each other line is read in the code page that makes real words of it (`ansi_line`).
pub(crate) fn md5_list_text(bytes: &[u8]) -> String {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    bytes
        .split_inclusive(|&b| b == b'\n')
        .map(|line| std::str::from_utf8(line).map(str::to_owned).unwrap_or_else(|_| ansi_line(line)))
        .collect()
}

/// A line in some ANSI code page: read in 1251 (Cyrillic, FitGirl's own), 1252 (Western) and
/// 1250 (Central European), the first that gives no word mixing Latin and Cyrillic letters and no
/// symbol inside a word. "Suporte T\xe9cnico" is "TЙcnico" in 1251 (a mixed word), "Técnico" in
/// 1252; "Russian (\xd0\xf3\xf1\xf1\xea\xe8\xe9)" is "Русский" in 1251, and on such a tie 1251 wins.
fn ansi_line(bytes: &[u8]) -> String {
    [1251, 1252, 1250].into_iter().map(|cp| code_page(cp, bytes)).min_by_key(|s| oddness(s)).unwrap_or_default()
}

/// How unlike real names a decoded line is: words mixing Latin and Cyrillic letters count most,
/// then symbols inside words ("³" for Polish "ł" read as 1252).
fn oddness(s: &str) -> usize {
    let latin = |c: char| c.is_ascii_alphabetic() || (('\u{c0}'..='\u{24f}').contains(&c) && c.is_alphabetic());
    let cyrillic = |c: char| ('\u{400}'..='\u{4ff}').contains(&c);
    let symbol = |c: char| !c.is_ascii() && !c.is_alphabetic() && !('\u{2010}'..='\u{206f}').contains(&c);
    s.split(|c: char| c.is_whitespace() || "\\/.,;:()[]{}_-+&'\"!?*#".contains(c))
        .map(|w| if w.chars().any(latin) && w.chars().any(cyrillic) { 1000 } else { w.chars().filter(|&c| symbol(c)).count() })
        .sum()
}

fn code_page(cp: u32, bytes: &[u8]) -> String {
    use windows_sys::Win32::Globalization::MultiByteToWideChar;
    let Ok(len) = i32::try_from(bytes.len()) else { return String::from_utf8_lossy(bytes).into_owned() };
    // SAFETY: `bytes` is `len` bytes long; the second call writes at most `n` units into `wide`.
    let n = unsafe { MultiByteToWideChar(cp, 0, bytes.as_ptr(), len, std::ptr::null_mut(), 0) };
    if n <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; n as usize];
    let n = unsafe { MultiByteToWideChar(cp, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), n) };
    String::from_utf16_lossy(&wide[..n.max(0) as usize])
}

fn parse_installed_md5(text: &str, base: &[&str], list: &mut Md5List) {
    for line in text.lines().map(str::trim) {
        if line.starts_with(';') {
            continue;
        }
        let (Some(hash), Some(rest)) = (line.get(..32), line.get(32..)) else { continue };
        let Some(md5) = parse_hex16(hash) else { continue };
        let mut parts: Vec<&str> = base.to_vec();
        let mut inside = true;
        for p in rest.trim().trim_start_matches('*').trim().split(['\\', '/']) {
            match p {
                "" | "." => {}
                ".." => inside &= parts.pop().is_some(),
                p => parts.push(p),
            }
        }
        if inside && !parts.is_empty() && parts.iter().all(|p| !p.contains(':')) {
            let path = parts.join("\\");
            list.insert(extract::md5_key(&path), ExpectedMd5::new(md5, path));
        }
    }
}

/// The checksum lines of an MD5 list, normalised (lower case, trimmed), for comparing lists.
fn hash_lines(text: &str) -> HashSet<String> {
    text.lines()
        .map(str::trim)
        .filter_map(|l| {
            let (hash, rest) = (l.get(..32)?, l.get(32..)?);
            parse_hex16(hash)?;
            Some(format!("{} {}", hash.to_ascii_lowercase(), rest.trim().to_ascii_lowercase()))
        })
        .collect()
}

/// The component names in an Inno component expression ("bonus", "voice\french or text").
fn component_words(expr: &str) -> impl Iterator<Item = String> + '_ {
    expr.split(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .map(str::to_ascii_lowercase)
        .filter(|w| !w.is_empty() && !matches!(w.as_str(), "and" | "or" | "not"))
}

/// A game folder with this repack's game already installed.
#[derive(Debug, Clone)]
pub struct InstalledGame {
    /// Files the game's own list names (all present).
    pub files: usize,
    /// Optional components whose file lists are already merged into the game's list.
    pub parts: std::collections::BTreeSet<String>,
    /// Whether the game folder still has its file list (`_Redist\fitgirl.md5`).
    pub list: bool,
}

/// Checks that `target` has this repack's game installed, by its own installer or by
/// arc-unpack (both leave the repack's file list, `_Redist\fitgirl.md5`): the list is there,
/// matches this repack's, and every file it names exists. Adding optional parts needs that.
pub fn find_installed(inno: &crate::inno::Setup, target: &Path) -> Result<InstalledGame> {
    let is_list = |f: &&crate::inno::SetupFile| {
        f.has_data() && english_or_neutral(&f.languages) && f.app_relative().is_some_and(|r| r.to_ascii_lowercase().ends_with(".md5"))
    };
    let lists: Vec<&crate::inno::SetupFile> = inno.files.iter().filter(is_list).collect();
    ensure!(!lists.is_empty(), "this repack has no file list, so an installed copy of its game can't be recognised");
    let (mut files, mut have, mut list_found) = (0, HashSet::new(), true);
    for f in lists {
        let rel = f.app_relative().unwrap_or_default();
        let ours = md5_list_text(&inno.read(f)?);
        // The game's own copy of the list; people often delete `_Redist` after installing.
        let on_disk = std::fs::read(target.join(crate::inno::safe_dest(rel)?)).ok().map(|b| hash_lines(&md5_list_text(&b)));
        if let Some(on_disk) = &on_disk {
            ensure!(
                hash_lines(&ours).is_subset(on_disk),
                "{} has a different version of this game: its file list doesn't match this repack's",
                target.display()
            );
        }
        let mut base: Vec<&str> = rel.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        base.pop();
        let mut list = Md5List::new();
        parse_installed_md5(&ours, &base, &mut list);
        let mut missing: Vec<&str> = list.values().filter(|e| !target.join(&e.path).is_file()).map(|e| e.path.as_str()).collect();
        missing.sort();
        ensure!(missing.len() < list.len(), "the game isn't installed in {}", target.display());
        ensure!(
            missing.is_empty(),
            "{} of the game's {} files are missing from {} (e.g. {}): install the base game first",
            missing.len(),
            list.len(),
            target.display(),
            missing.first().unwrap_or(&"")
        );
        if on_disk.is_none() {
            // No list to compare: check a few of the game's smallest files instead (quick), so a
            // different version of the game isn't mistaken for this one.
            let mut sized: Vec<(u64, &ExpectedMd5)> =
                list.values().map(|e| (std::fs::metadata(target.join(&e.path)).map(|m| m.len()).unwrap_or(0), e)).collect();
            sized.sort_by_key(|(len, e)| (*len, e.path.clone()));
            for (_, e) in sized.iter().filter(|(len, _)| *len > 0).take(8) {
                let got = extract::md5_of_file(&target.join(&e.path))?;
                ensure!(
                    got == e.md5,
                    "{} has a different version of this game: {} doesn't match this repack's file list",
                    target.display(),
                    e.path
                );
            }
            list_found = false;
        }
        files += list.len();
        have.extend(on_disk.unwrap_or_default());
    }
    let mut parts = std::collections::BTreeSet::new();
    for f in inno.files.iter().filter(|f| f.has_data() && !f.components.is_empty()) {
        if f.app_relative().is_some_and(|r| r.to_ascii_lowercase().ends_with(".addon")) {
            let lines = hash_lines(&md5_list_text(&inno.read(f)?));
            if !lines.is_empty() && lines.is_subset(&have) {
                parts.extend(component_words(&f.components));
            }
        }
    }
    Ok(InstalledGame { files, parts, list: list_found })
}

/// Adding parts: FitGirl's installer merges each installed part's file list (`*.addon`) into
/// the game's (`copy /b fitgirl.md5+*.addon`) as its very last step, which belongs to the base
/// game's archives and is left out. The same merge, byte for byte (a list already merged is
/// left alone). Returns the merged lists' entries, to check the part's files against.
fn merge_part_lists(inno: &crate::inno::Setup, target: &Path, selected: &std::collections::BTreeSet<String>) -> Result<HashSet<String>> {
    let mut keys = HashSet::new();
    let dir_of = |rel: &str| rel.rsplit_once(['\\', '/']).map(|(d, _)| d.to_ascii_lowercase()).unwrap_or_default();
    for f in inno.files.iter().filter(|f| f.has_data() && english_or_neutral(&f.languages) && !f.components.is_empty()) {
        let Some(rel) = f.app_relative() else { continue };
        if !rel.to_ascii_lowercase().ends_with(".addon") || !crate::setup_script::eval_components(&f.components, selected).unwrap_or(false) {
            continue;
        }
        let addon = inno.read(f)?;
        let mut base: Vec<&str> = rel.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        base.pop();
        let mut list = Md5List::new();
        parse_installed_md5(&md5_list_text(&addon), &base, &mut list);
        keys.extend(list.into_keys());
        let game_list = inno.files.iter().filter_map(|g| g.app_relative()).find(|r| r.to_ascii_lowercase().ends_with(".md5") && dir_of(r) == dir_of(rel));
        // (No list when `_Redist` was deleted after installing: nothing to merge into.)
        if let Some(list_rel) = game_list
            && let Ok(mut text) = std::fs::read(target.join(crate::inno::safe_dest(list_rel)?))
        {
            let path = target.join(crate::inno::safe_dest(list_rel)?);
            if !hash_lines(&md5_list_text(&addon)).is_subset(&hash_lines(&md5_list_text(&text))) {
                text.extend_from_slice(&addon);
                std::fs::write(&path, text).with_context(|| format!("write {}", path.display()))?;
            }
        }
        let _ = std::fs::remove_file(target.join(crate::inno::safe_dest(rel)?));
    }
    Ok(keys)
}

/// Adding parts: game files an archive would replace are moved into `backup` first (same paths
/// relative to the game folder), so they can be put back by hand. Returns how many were moved.
fn back_up_replaced(archive: &Archive, out: &Path, base: Option<&str>, game: &Path, backup: &Path) -> Result<usize> {
    let mut moved = 0;
    let prefix = base.map(|b| format!("{}/", b.replace('\\', "/").trim_matches('/').to_ascii_lowercase()));
    for e in archive.entries.iter().filter(|e| !e.is_dir) {
        let rel = match &prefix {
            // Only this part of the archive is extracted, without the prefix.
            Some(p) if e.path.to_ascii_lowercase().starts_with(p.as_str()) => &e.path[p.len()..],
            Some(_) => continue,
            None => e.path.as_str(),
        };
        let dest = extract::safe_join(out, rel)?;
        if !dest.is_file() {
            continue;
        }
        let inside = dest.strip_prefix(game).map(Path::to_path_buf).unwrap_or_else(|_| PathBuf::from(rel));
        let to = backup.join(inside);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::rename(&dest, &to).with_context(|| format!("move {} to {}", dest.display(), to.display()))?;
        moved += 1;
    }
    Ok(moved)
}

fn parse_hex16(s: &str) -> Option<[u8; 16]> {
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

struct Md5Check {
    ok: usize,
    /// Of `ok`: hashed after extraction instead of while being written.
    after: usize,
    problems: Vec<String>,
    notes: Vec<String>,
}

/// Completes the MD5 check. Files whose hash matched while they were written only need to
/// still exist; everything else (written by unarc.dll, skipped by a resumed run, or
/// mismatched at write time and possibly replaced later) is hashed from disk now. Missing
/// files are problems, except, with `in_archives`, those no archive here contains (optional
/// parts not downloaded), which are only noted. So are mismatches `unpatched` explains: files an
/// RTPatch step couldn't find (see `rtpatch`) that are still exactly as they were before it.
fn check_md5_list(
    entries: &[(&String, &ExpectedMd5)],
    target: &Path,
    in_archives: Option<&HashSet<String>>,
    unpatched: Option<&crate::rtpatch::Unpatched>,
    cancel: &AtomicBool,
) -> Md5Check {
    let mut check = Md5Check { ok: 0, after: 0, problems: Vec::new(), notes: Vec::new() };
    let path_of = |x: &ExpectedMd5| target.join(x.path.replace('/', "\\"));
    let mut todo = Vec::new();
    let mut gone = Vec::new();
    for &(key, x) in entries {
        if x.checked.load(Ordering::Relaxed) && x.matched.load(Ordering::Relaxed) {
            if path_of(x).is_file() {
                check.ok += 1;
            } else {
                gone.push((key, x));
            }
        } else {
            todo.push((key, x));
        }
    }
    // Largest first: one thread hashes a file, so the biggest one decides when the check ends,
    // and it shouldn't start after a thread's share of the others.
    todo.sort_by_cached_key(|&(_, x)| std::cmp::Reverse(std::fs::metadata(path_of(x)).map(|m| m.len()).unwrap_or(0)));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(8);
    let todo_ref = &todo;
    let mut results: Vec<(usize, Result<[u8; 16], String>)> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut out = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= todo_ref.len() || cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        let r = extract::md5_of_file(&path_of(todo_ref[i].1));
                        out.push((i, r.map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { String::new() } else { e.to_string() })));
                    }
                    out
                })
            })
            .collect();
        workers.into_iter().flat_map(|w| w.join().unwrap_or_default()).collect()
    });
    let base = todo.len();
    todo.extend(gone);
    results.extend((base..todo.len()).map(|i| (i, Err(String::new()))));
    let (mut missing, mut absent, mut bad, mut left) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (i, r) in results {
        let (key, x) = todo[i];
        match r {
            Ok(md5) if md5 == x.md5 => {
                check.ok += 1;
                check.after += 1;
            }
            Ok(md5) if unpatched.is_some_and(|u| u.files.get(key.as_str()) == Some(&md5)) => left.push(x.path.clone()),
            Ok(_) => bad.push(format!("{} (MD5 mismatch with the repack's list)", x.path)),
            Err(e) if e.is_empty() && in_archives.is_none_or(|a| a.contains(key.as_str())) => missing.push(x.path.clone()),
            Err(e) if e.is_empty() => absent.push(x.path.clone()),
            Err(e) => bad.push(format!("{}: {e}", x.path)),
        }
    }
    let sample = |v: &[String]| v.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
    check.problems.extend(bad);
    if !missing.is_empty() {
        check.problems.push(format!("{} files from the archives are missing: {}", missing.len(), sample(&missing)));
    }
    if !absent.is_empty() {
        check.notes.push(format!(
            "{} files in the repack's MD5 list are in none of the archives here (made by the installer's own \
             post-processing, or optional parts not downloaded): {}",
            absent.len(),
            sample(&absent)
        ));
    }
    if let Some(u) = unpatched
        && !left.is_empty()
    {
        left.sort();
        check.notes.push(crate::rtpatch::note(&left, u));
    }
    check
}

/// Whether an Inno `Languages:` expression includes English (or is empty = every language).
/// The silent default is the installer's first language; repacks list English as "en"/"english".
pub fn english_or_neutral(languages: &str) -> bool {
    let words: Vec<String> = languages
        .split(|c: char| c.is_whitespace() || c == ',' || c == '(' || c == ')')
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    words.is_empty() || words.iter().any(|w| w == "en" || w == "eng" || w.starts_with("english"))
}

/// Writes the files the installer itself puts in the game folder (`{app}\...`): launcher
/// stubs, `_Redist` tools, the MD5 list. Same choice as a default silent install: English or
/// language-neutral entries of every component (all archives get installed too). Entries that
/// depend on a task or a script check are skipped and reported. Files the archives already
/// produced are left alone (the installer writes these first, then the archives overwrite).
fn install_setup_files(
    inno: &crate::inno::Setup,
    target: &Path,
    sink: &Sink,
    selected: Option<&std::collections::BTreeSet<String>>,
    parts_only: bool,
) -> Result<usize> {
    let mut skipped = Vec::new();
    // `[Dirs]` first, as Inno makes them: a step may run in one before any archive fills it
    // (NARUTO X BORUTO's build01.bat in {app}\data\launch failed to start without it).
    let mut made = 0;
    for d in &inno.dirs {
        let Some(rel) = d.app_relative() else { continue };
        if !english_or_neutral(&d.languages) || (parts_only && d.components.is_empty()) {
            continue;
        }
        if let Some(sel) = selected
            && !d.components.is_empty()
            && !crate::setup_script::eval_components(&d.components, sel).unwrap_or(true)
        {
            continue;
        }
        if !d.tasks.is_empty() || !d.check.is_empty() {
            skipped.push(format!("{rel}\\ (depends on {})", if d.check.is_empty() { &d.tasks } else { &d.check }));
            continue;
        }
        let path = target.join(crate::inno::safe_dest(rel)?);
        if !path.is_dir() {
            std::fs::create_dir_all(&path).with_context(|| format!("create {}", path.display()))?;
            made += 1;
        }
    }
    if made > 0 {
        events::info(sink, format!("{made} folders from setup.exe's [Dirs] made in the game folder"));
    }
    let written = inno.extract_with(|f| {
        let Some(rel) = f.app_relative() else { return Ok(None) };
        if !english_or_neutral(&f.languages) {
            return Ok(None);
        }
        // Adding parts: only the parts' own files. Their file lists (`*.addon`) are merged into
        // the game's list afterwards, and the base game's files are left as they are (also when
        // the player deleted some, such as `_Redist`).
        if parts_only && (f.components.is_empty() || rel.to_ascii_lowercase().ends_with(".addon")) {
            return Ok(None);
        }
        if let Some(sel) = selected
            && !f.components.is_empty()
            && !crate::setup_script::eval_components(&f.components, sel).unwrap_or(true)
        {
            return Ok(None);
        }
        if !f.tasks.is_empty() || !f.check.is_empty() {
            skipped.push(format!("{rel} (depends on {})", if f.check.is_empty() { &f.tasks } else { &f.check }));
            return Ok(None);
        }
        let path = target.join(crate::inno::safe_dest(rel)?);
        Ok((!path.exists()).then_some(path))
    })?;
    for s in skipped {
        events::warn(sink, format!("not installed from setup.exe: {s}"));
    }
    if !written.is_empty() {
        events::info(sink, format!("{} files from setup.exe written to the game folder", written.len()));
    }
    Ok(written.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::Memory;

    #[test]
    fn cmd_steps_say_what_they_do() {
        // As Far Cry 4's script words them.
        assert_eq!(cmd_label(r#"/C "copy /Y "data\a.forge" "C:\Games\Far Cry 4\data_win32\a.forge"""#), "Copying files");
        assert_eq!(cmd_label(r#"/C "mkdir temp-fitgirl""#), "Making folders");
        assert_eq!(cmd_label(r#"/C "rd /S /Q temp-fitgirl""#), "Removing folders");
        assert_eq!(cmd_label(r#"/C "if exist x.tmp del /Q x.tmp""#), "Deleting files");
        assert_eq!(cmd_label(r#"/C "if exist a ren a b""#), "Renaming files");
        assert_eq!(cmd_label("/C echo done"), "Finishing up files");
    }

    #[test]
    fn only_archives_matches_by_file_name() {
        let only = parse_archive_names("fg-03.bin, E:\\Torrents\\fg-04.BIN;fg-05.bin").unwrap();
        assert_eq!(only, ["fg-03.bin", "fg-04.BIN", "fg-05.bin"]);
        assert!(archive_wanted(Path::new(r"E:\r\fg-03.bin"), Some(&only)));
        assert!(archive_wanted(Path::new("fg-04.bin"), Some(&only)));
        assert!(!archive_wanted(Path::new("fg-01.bin"), Some(&only)));
        assert!(archive_wanted(Path::new("fg-01.bin"), None));
        assert!(parse_archive_names("  , ; ").is_none());
    }

    #[test]
    fn remaining_need_credits_files_already_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let game = dir.path().join("game");
        std::fs::create_dir_all(&game).unwrap();
        std::fs::write(game.join("a.bin"), vec![0u8; 100]).unwrap();
        std::fs::write(game.join("b.bin"), vec![0u8; 40]).unwrap();
        let a = Archive {
            path: PathBuf::from("fg-03.bin"),
            len: 0,
            checksum: crate::format::Checksum::Standard,
            blocks: Vec::new(),
            entries: vec![
                crate::format::Entry { path: "a.bin".into(), size: 100, mtime: 0, is_dir: false, crc: 0 },
                crate::format::Entry { path: "b.bin".into(), size: 80, mtime: 0, is_dir: false, crc: 0 },
                crate::format::Entry { path: "c.bin".into(), size: 50, mtime: 0, is_dir: false, crc: 0 },
            ],
            unlisted: None,
        };
        // a.bin full, b.bin short by 40, c.bin missing: 0 + 40 + 50.
        assert_eq!(remaining_for_archive(&a, dir.path()), 90);
    }

    /// What an installer unpacks into the codec cache's `setup` folder (FitGirl's layout).
    const SETUP: &[(&str, &[u8])] = &[
        ("tmp\\unarc.dll", b"MZ unarc"),
        ("tmp\\xtool\\xtool.exe", b"MZ xtool"),
        ("tmp\\CLS.ini", b"[Srep]\r\nTempPath={app}\\srep\r\n"),
        ("tmp\\arc.ini", b"[External compressor:ucrn]\r\nunpackcmd = ucrn.exe d $$arcdatafile$$.tmp\r\n"),
        ("app\\fitgirl.md5", b"00"),
    ];

    /// A codec cache as `prepare_codecs` makes it from an installer with `files`: unpacked, the
    /// originals of CLS.ini and arc.ini kept, and those two edited.
    fn codec_cache(files: &[(&str, &[u8])]) -> (tempfile::TempDir, Vec<SetupFileSum>) {
        let root = tempfile::tempdir().unwrap();
        let sums: Vec<SetupFileSum> = files.iter().map(|(rel, b)| (PathBuf::from(rel), b.len() as u64, sha1_smol::Sha1::from(b).digest().bytes())).collect();
        for (rel, b) in files {
            let p = root.path().join("setup").join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b).unwrap();
        }
        std::fs::create_dir_all(root.path().join("originals")).unwrap();
        for (rel, name) in edited(&sums) {
            std::fs::copy(root.path().join("setup").join(rel), root.path().join("originals").join(name)).unwrap();
        }
        remake_edited(&root.path().join("setup"), &root.path().join("originals"), &sums, &root.path().join("work")).unwrap();
        (root, sums)
    }

    fn check_cache(root: &Path, sums: &[SetupFileSum]) -> Result<()> {
        check_codec_cache(&root.join("setup"), &root.join("originals"), sums)
    }

    /// The codec cache is used only as setup.exe made it: any program of the user's can change
    /// it, and its codecs run as administrator.
    #[test]
    fn a_codec_cache_is_used_only_as_setup_made_it() {
        let (root, sums) = codec_cache(SETUP);
        check_cache(root.path(), &sums).unwrap();
        // CLS.ini and arc.ini are edited (checked through their originals).
        let cls = std::fs::read_to_string(root.path().join("setup\\tmp\\CLS.ini")).unwrap();
        assert!(cls.contains(&*root.path().join("work").to_string_lossy()) && !cls.contains("{app}"), "{cls}");
        assert!(std::fs::read_to_string(root.path().join("setup\\tmp\\arc.ini")).unwrap().contains("ucrn.exe -m1g d"));

        let changed = |change: &dyn Fn(&Path), why: &str| {
            let (root, sums) = codec_cache(SETUP);
            change(root.path());
            let e = format!("{:#}", check_cache(root.path(), &sums).unwrap_err());
            assert!(e.contains(why), "{e}");
        };
        changed(&|r| std::fs::write(r.join("setup\\tmp\\xtool\\xtool.exe"), b"MZ other program").unwrap(), "xtool.exe is not setup.exe's");
        // (Same size: the SHA-1 tells.)
        changed(&|r| std::fs::write(r.join("setup\\tmp\\unarc.dll"), b"MZ unarX").unwrap(), "unarc.dll is not setup.exe's");
        changed(&|r| std::fs::write(r.join("setup\\tmp\\xtool\\version.dll"), b"MZ planted").unwrap(), "version.dll is not one of setup.exe's files");
        changed(&|r| std::fs::write(r.join("setup\\tmp\\cls-x.dll"), b"MZ planted").unwrap(), "cls-x.dll is not one of setup.exe's files");
        changed(&|r| std::fs::remove_file(r.join("setup\\app\\fitgirl.md5")).unwrap(), "1 of setup.exe's files are missing");
        changed(&|r| std::fs::write(r.join("originals\\arc.ini"), b"[External compressor:x]\r\nunpackcmd = x.exe\r\n").unwrap(), "the original of tmp\\arc.ini");
        #[cfg(windows)]
        changed(
            &|r| {
                // A folder made a link to one elsewhere (mklink /J needs no administrator rights).
                let (xtool, elsewhere) = (r.join("setup\\tmp\\xtool"), r.join("elsewhere"));
                std::fs::rename(&xtool, &elsewhere).unwrap();
                let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&xtool).arg(&elsewhere).output().unwrap();
                assert!(made.status.success(), "{made:?}");
            },
            "xtool is a link",
        );
    }

    /// A CLS.ini or arc.ini changed in the cache is made again from its original; a copy of the
    /// xtool plugin that isn't arc-unpack's own is removed (`place_xtool_timer` puts it back).
    #[test]
    fn a_codec_cache_is_made_as_setup_made_it_again() {
        let (root, sums) = codec_cache(SETUP);
        let (setup, cls) = (root.path().join("setup"), root.path().join("setup\\tmp\\CLS.ini"));
        let made = std::fs::read(&cls).unwrap();
        std::fs::write(&cls, b"[Srep]\r\nTempPath=C:\\elsewhere\r\n").unwrap();
        let plugin = setup.join("tmp\\xtool").join(crate::helpers::XTOOL_TIMER);
        std::fs::write(&plugin, b"MZ other plugin").unwrap();
        check_cache(root.path(), &sums).unwrap();
        assert!(!plugin.exists());
        remake_edited(&setup, &root.path().join("originals"), &sums, &root.path().join("work")).unwrap();
        assert_eq!(std::fs::read(&cls).unwrap(), made);
    }

    /// Runs Windows' icacls.exe on `path` with `args`.
    #[cfg(windows)]
    fn icacls(path: &Path, args: &[&str]) {
        let out = std::process::Command::new(crate::sysdirs::system32().join("icacls.exe")).arg(path).args(args).output().unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    /// Makes `file` one that can't be deleted, as any program can do to a file of its own: no
    /// one (Everyone, S-1-1-0) may delete it, nor delete files in its folder. Undone by
    /// `deletable`.
    #[cfg(windows)]
    fn undeletable(file: &Path) {
        icacls(file, &["/deny", "*S-1-1-0:(D)"]);
        icacls(file.parent().unwrap(), &["/deny", "*S-1-1-0:(DC)"]);
        assert!(std::fs::remove_file(file).is_err(), "{} was deleted", file.display());
    }

    #[cfg(windows)]
    fn deletable(file: &Path) {
        icacls(file.parent().unwrap(), &["/remove:d", "*S-1-1-0"]);
        icacls(file, &["/remove:d", "*S-1-1-0"]);
    }

    /// A file planted in the codec cache that can't be deleted makes the cache unusable, never a
    /// file beside the codecs unpacked again (xtool loads every DLL in its folder).
    #[cfg(windows)]
    #[test]
    fn a_codec_cache_with_a_file_that_cant_be_deleted_is_not_used() {
        let (root, sums) = codec_cache(SETUP);
        let planted = root.path().join("setup\\tmp\\xtool\\evil.dll");
        std::fs::write(&planted, b"MZ planted").unwrap();
        undeletable(&planted);
        let e = format!("{:#}", check_cache(root.path(), &sums).unwrap_err());
        assert!(e.contains("evil.dll is not one of setup.exe's files"), "{e}");
        // What prepare_codecs does then, before it extracts setup.exe.
        let e = format!("{:#}", fresh_dir(root.path(), &root.path().join("setup")).unwrap_err());
        assert!(e.contains("holds files arc-unpack can't delete"), "{e}");
        assert!(planted.is_file());
        deletable(&planted);
        fresh_dir(root.path(), &root.path().join("setup")).unwrap();
        assert_eq!(std::fs::read_dir(root.path().join("setup")).unwrap().count(), 0);
    }

    /// The codec tools a repack's archives put in the codec cache go again when the install
    /// ends, so the next install finds the cache as setup.exe made it; nothing else goes.
    #[test]
    fn codec_tools_leave_the_cache_as_setup_made_it() {
        use crate::format::Entry;
        let (root, sums) = codec_cache(SETUP);
        let codec_dir = root.path().join("setup\\tmp");
        let entry = |p: &str, is_dir: bool| Entry { path: p.into(), size: 1, mtime: 0, is_dir, crc: 0 };
        let entries = vec![entry("xtool3", true), entry("xtool3/xtool.exe", false), entry("xtool3/x/plugin.dll", false), entry("xtool/tool.exe", false)];
        let archive = Archive { path: PathBuf::new(), len: 0, blocks: Vec::new(), entries, checksum: crate::format::Checksum::Standard, unlisted: None };
        let tools = ScannedArchive { archive, role: Role::CodecTools, md5: None };
        let tools_in_cache = CodecTools::new(root.path(), &codec_dir, &[&tools]);
        for f in ["xtool3\\xtool.exe", "xtool3\\x\\plugin.dll", "xtool\\tool.exe"] {
            std::fs::create_dir_all(codec_dir.join(f).parent().unwrap()).unwrap();
            std::fs::write(codec_dir.join(f), b"MZ tool").unwrap();
        }
        assert!(check_cache(root.path(), &sums).is_err());
        drop(tools_in_cache);
        assert!(!codec_dir.join("xtool3").exists());
        // xtool\ is setup.exe's folder: only the tool's file left it.
        assert!(codec_dir.join("xtool\\xtool.exe").is_file());
        check_cache(root.path(), &sums).unwrap();
    }

    /// The codec tools go through no link, also none on the way to the codec folder: a
    /// `codecs\<key>` swapped for a junction once the codecs have exited leaves the folder it
    /// leads to as it was.
    #[cfg(windows)]
    #[test]
    fn codec_tools_go_through_no_link() {
        use crate::format::Entry;
        let cache = tempfile::tempdir().unwrap();
        let key = cache.path().join("codecs\\0123456789ab");
        let codec_dir = key.join("setup\\tmp");
        std::fs::create_dir_all(&codec_dir).unwrap();
        let entries = vec![Entry { path: "xtool.exe".into(), size: 1, mtime: 0, is_dir: false, crc: 0 }];
        let archive = Archive { path: PathBuf::new(), len: 0, blocks: Vec::new(), entries, checksum: crate::format::Checksum::Standard, unlisted: None };
        let tools = ScannedArchive { archive, role: Role::CodecTools, md5: None };
        let tools_in_cache = CodecTools::new(cache.path(), &codec_dir, &[&tools]);
        std::fs::write(codec_dir.join("xtool.exe"), b"MZ tool").unwrap();
        let elsewhere = cache.path().join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("setup\\tmp")).unwrap();
        std::fs::write(elsewhere.join("setup\\tmp\\xtool.exe"), b"keep").unwrap();
        std::fs::rename(&key, cache.path().join("moved")).unwrap();
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&key).arg(&elsewhere).output().unwrap();
        assert!(made.status.success(), "{made:?}");
        drop(tools_in_cache);
        assert_eq!(std::fs::read(elsewhere.join("setup\\tmp\\xtool.exe")).unwrap(), b"keep");
        std::fs::remove_dir(&key).unwrap();
    }

    /// Each scripted install starts from an empty temporary folder of its own: what an earlier
    /// one (or a program of the user's) left is removed, and one that can't be is an error.
    #[cfg(windows)]
    #[test]
    fn a_scripted_install_has_a_fresh_temporary_folder() {
        let cache = tempfile::tempdir().unwrap();
        let target = Path::new(r"C:\Games\Game");
        let run = fresh_run_dir(cache.path(), target).unwrap();
        assert!(run.starts_with(cache.path().join("run")));
        let planted = run.join("tmp\\xtool\\evil.dll");
        let plant = || {
            std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
            std::fs::write(&planted, b"MZ planted").unwrap();
        };
        plant();
        assert_eq!(fresh_run_dir(cache.path(), target).unwrap(), run);
        assert_eq!(std::fs::read_dir(&run).unwrap().count(), 0);
        plant();
        undeletable(&planted);
        let e = format!("{:#}", fresh_run_dir(cache.path(), target).unwrap_err());
        assert!(e.contains("holds files arc-unpack can't delete"), "{e}");
        assert!(planted.is_file());
        deletable(&planted);
    }

    /// A link in arc-unpack's folders is never followed, to delete or write: `codecs\<key>`
    /// made a junction to another folder (C:\Program Files\<Vendor>, say) leaves that alone.
    #[cfg(windows)]
    #[test]
    fn links_in_the_cache_are_not_followed() {
        let cache = tempfile::tempdir().unwrap();
        let (key, vendor) = (cache.path().join("codecs\\0123456789ab"), cache.path().join("vendor"));
        std::fs::create_dir_all(vendor.join("setup")).unwrap();
        std::fs::write(vendor.join("setup\\keep.txt"), b"keep").unwrap();
        std::fs::create_dir(cache.path().join("codecs")).unwrap();
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&key).arg(&vendor).output().unwrap();
        assert!(made.status.success(), "{made:?}");
        for path in [key.join("setup"), key.join("codecs.toml"), key.clone()] {
            let e = format!("{:#}", no_links_below(cache.path(), &path).unwrap_err());
            assert!(e.contains("0123456789ab is a link"), "{e}");
        }
        let e = format!("{:#}", fresh_dir(cache.path(), &key.join("setup")).unwrap_err());
        assert!(e.contains("is a link"), "{e}");
        assert_eq!(std::fs::read(vendor.join("setup\\keep.txt")).unwrap(), b"keep");
        // (The cache folder itself may be one: whatever it leads to, nothing below it is a link.)
        no_links_below(&key, &key.join("setup")).unwrap();
        // A link that can't be read (Everyone, administrators too, denied reading it and its
        // folder's list) is still one to follow; it can't be checked, so it isn't followed either.
        let codecs = cache.path().join("codecs");
        let link_acl = |args: &[&str]| {
            let out = std::process::Command::new(crate::sysdirs::system32().join("icacls.exe")).arg(&key).arg("/L").args(args).output().unwrap();
            assert!(out.status.success(), "{out:?}");
        };
        link_acl(&["/deny", "*S-1-1-0:(RA,REA,RD)"]);
        icacls(&codecs, &["/deny", "*S-1-1-0:(RD)"]);
        let unreadable = std::fs::symlink_metadata(&key).is_err();
        let through = key.join("setup\\keep.txt").is_file();
        let checked = [no_links_below(cache.path(), &key.join("setup")).map_err(|e| format!("{e:#}")), fresh_dir(cache.path(), &key.join("setup")).map_err(|e| format!("{e:#}"))];
        icacls(&codecs, &["/remove:d", "*S-1-1-0"]);
        link_acl(&["/remove:d", "*S-1-1-0"]);
        assert!(unreadable && through, "the link could be read, or not followed: the test shows nothing");
        for e in checked {
            let e = e.unwrap_err();
            assert!(e.contains("0123456789ab can't be checked"), "{e}");
        }
        assert_eq!(std::fs::read(vendor.join("setup\\keep.txt")).unwrap(), b"keep");
        std::fs::remove_dir(&key).unwrap();
    }

    #[test]
    fn md5_list_parsing() {
        let dir = std::env::temp_dir().join(format!("arcunp-md5-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.md5");
        std::fs::write(&p, "; comment\r\n0123456789abcdef0123456789ABCDEF *data-01.bin\r\nffffffffffffffffffffffffffffffff  sub\\data-02.bin\r\n").unwrap();
        let m = read_md5_list(&p);
        assert_eq!(m.get("data-01.bin").unwrap(), "0123456789abcdef0123456789abcdef");
        assert_eq!(m.get("data-02.bin").unwrap(), "ffffffffffffffffffffffffffffffff");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn md5_lists_in_code_page_1251() {
        // RimWorld's fitgirl.md5: ASCII lines, and Cyrillic names in code page 1251.
        let mut bytes = b"\xef\xbb\xbf0123456789abcdef0123456789abcdef *..\\Data\\Core\\About.xml\r\n".to_vec();
        bytes.extend_from_slice(b"2791a01a58fc95edd73f1812840669d2 *..\\Data\\Core\\Languages\\Russian (\xd0\xf3\xf1\xf1\xea\xe8\xe9).tar\r\n");
        bytes.extend_from_slice(b"7a1e8599571ee9838bf3be2f41273f86 *..\\Data\\Biotech\\Languages\\Ukrainian (\xd3\xea\xf0\xe0\xbf\xed\xf1\xfc\xea\xe0).tar\r\n");
        let text = md5_list_text(&bytes);
        assert!(text.starts_with("0123456789abcdef"));
        assert!(text.contains(r"Languages\Russian (Русский).tar"));
        assert!(text.contains(r"Languages\Ukrainian (Українська).tar"));
        let mut list = Md5List::new();
        parse_installed_md5(&text, &["_Redist"], &mut list);
        assert!(list.contains_key(&extract::md5_key(r"Data\Biotech\Languages\Ukrainian (Українська).tar")));
        // Cities: Skylines: a dash in code page 1251 (0x96).
        let dash = md5_list_text(b"00000000000000000000000000000000 *..\\Files\\Radio\\Music\\GoldFM\\Etta James \x96 At Last.ogg\n");
        assert!(dash.ends_with("Etta James – At Last.ogg\n"));
        // UTF-8 lists are unchanged.
        assert_eq!(md5_list_text("a *Español.txt\n".as_bytes()), "a *Español.txt\n");
    }

    #[test]
    fn md5_lists_in_code_page_1252() {
        // EA SPORTS FC 27's fitgirl.md5: Western names in code page 1252. Read as 1251 they were
        // "Suporte TЙcnico.rtf" and the like, and arc-unpack reported 7 files missing.
        let line = |name: &[u8]| [b"0123456789abcdef0123456789abcdef *Support\\EA Help\\".as_slice(), name, b".rtf\r\n"].concat();
        for (bytes, name) in [
            (line(b"Suporte T\xe9cnico"), "Suporte Técnico"),
            (line(b"Servicio t\xe9cnico"), "Servicio técnico"),
            (line(b"Technick\xe1 podpora"), "Technická podpora"),
            (line(b"Apoio T\xe9cnico"), "Apoio Técnico"),
            (line(b"Hj\xe4lp"), "Hjälp"),
            (line(b"Assist\xeancia"), "Assistência"),
        ] {
            assert!(md5_list_text(&bytes).contains(&format!("EA Help\\{name}.rtf")), "{name}: {}", md5_list_text(&bytes));
        }
        // A list mixing both: each line on its own.
        let mut both = line(b"Suporte T\xe9cnico");
        both.extend_from_slice(b"2791a01a58fc95edd73f1812840669d2 *Languages\\Russian (\xd0\xf3\xf1\xf1\xea\xe8\xe9).tar\r\n");
        let text = md5_list_text(&both);
        assert!(text.contains("Suporte Técnico.rtf") && text.contains("Russian (Русский).tar"), "{text}");
        // Polish "ł" (0xb3) is a symbol in 1252 ("³"), a letter in 1250.
        assert!(md5_list_text(b"0 *Pomoc techniczna \xb3\xb9cznie.txt\n").contains("łącznie"));
    }

    #[test]
    fn file_lists_compare_by_line() {
        let a = hash_lines("; header\r\n0123456789ABCDEF0123456789ABCDEF *..\\Game\\A.dat\r\nnot a line\r\n");
        let b = hash_lines("0123456789abcdef0123456789abcdef *..\\game\\a.dat\nffffffffffffffffffffffffffffffff *..\\x\n");
        assert_eq!(a.len(), 1);
        assert!(a.is_subset(&b));
        assert!(!b.is_subset(&a));
    }

    #[test]
    fn replaced_files_are_backed_up() {
        use crate::format::Entry;
        let root = std::env::temp_dir().join(format!("arcunp-backup-{}", std::process::id()));
        let (game, backup) = (root.join("game"), root.join("game").join(BACKUP_DIR).join("fg-selective-french"));
        std::fs::create_dir_all(game.join("Data")).unwrap();
        std::fs::write(game.join("Data").join("voice.pck"), b"english").unwrap();
        std::fs::write(game.join("keep.txt"), b"untouched").unwrap();
        let entry = |p: &str, is_dir: bool| Entry { path: p.into(), size: 1, mtime: 0, is_dir, crc: 0 };
        let archive = |entries| Archive { path: PathBuf::new(), len: 0, blocks: Vec::new(), entries, checksum: crate::format::Checksum::Standard, unlisted: None };
        // Only files the archive holds and the game already has are moved, keeping their paths.
        let a = archive(vec![entry("Data", true), entry("Data/voice.pck", false), entry("new.txt", false)]);
        assert_eq!(back_up_replaced(&a, &game, None, &game, &backup).unwrap(), 1);
        assert!(!game.join("Data").join("voice.pck").exists());
        assert_eq!(std::fs::read(backup.join("Data").join("voice.pck")).unwrap(), b"english");
        assert!(game.join("keep.txt").is_file());
        // A part of an archive (ExtractedPath): its prefix is dropped, other paths are ignored.
        let a = archive(vec![entry("Sub/keep.txt", false), entry("Other/keep.txt", false)]);
        assert_eq!(back_up_replaced(&a, &game, Some("Sub"), &game, &backup).unwrap(), 1);
        assert_eq!(std::fs::read(backup.join("keep.txt")).unwrap(), b"untouched");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn installed_md5_list_paths() {
        let mut list = Md5List::new();
        let text = "; header\r\n\
            0123456789abcdef0123456789ABCDEF *..\\Game_Data\\level0\r\n\
            ffffffffffffffffffffffffffffffff *local.txt\r\n\
            00000000000000000000000000000000 *..\\..\\outside.txt\r\n\
            nothex0123456789abcdef0123456789 *..\\x\r\n";
        parse_installed_md5(text, &["_Redist"], &mut list);
        assert_eq!(list.len(), 2);
        let e = &list[&extract::md5_key("game_data/LEVEL0")];
        assert_eq!(e.path, r"Game_Data\level0");
        assert_eq!(extract::hex(&e.md5), "0123456789abcdef0123456789abcdef");
        assert!(list.contains_key(&extract::md5_key(r"_Redist\local.txt")));
    }

    #[test]
    fn md5_check_after_extraction() {
        let dir = std::env::temp_dir().join(format!("arcunp-md5chk-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub").join("a.txt"), b"hello").unwrap();
        std::fs::write(dir.join("b.txt"), b"tampered").unwrap();
        let mut list = Md5List::new();
        for (p, content) in [(r"sub\a.txt", &b"hello"[..]), ("b.txt", b"original"), ("gone.txt", b"x"), ("optional.txt", b"y")] {
            list.insert(extract::md5_key(p), ExpectedMd5::new(md5::compute(content).0, p.to_string()));
        }
        let in_archives: HashSet<String> = ["sub/a.txt", "b.txt", "gone.txt"].iter().map(|p| extract::md5_key(p)).collect();
        let entries: Vec<(&String, &ExpectedMd5)> = list.iter().collect();
        let c = check_md5_list(&entries, &dir, Some(&in_archives), None, &AtomicBool::new(false));
        assert_eq!((c.ok, c.after), (1, 1));
        assert_eq!(c.problems.len(), 2, "{:?}", c.problems);
        assert!(c.problems.iter().any(|p| p.starts_with("b.txt (MD5 mismatch")));
        assert!(c.problems.iter().any(|p| p.contains("gone.txt")));
        assert_eq!(c.notes.len(), 1);
        assert!(c.notes[0].contains("optional.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A FreeArc archive whose one directory block is in tor, which arc-unpack doesn't decode:
    /// tests/synthetic.rs's `build_full` layout, cut down to what `Archive::open` reads (the
    /// footer, stored, and the directory's bytes, never decoded).
    fn tor_directory_archive() -> Vec<u8> {
        use crate::format::{BLOCK_DIR, BLOCK_FOOTER, SIGNATURE, encode_varint as varint};
        let cstr = |out: &mut Vec<u8>, s: &str| {
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        };
        let mut out = SIGNATURE.to_vec();
        out.extend_from_slice(&[0; 4]);
        let dir_pos = out.len() as u64;
        out.extend_from_slice(b"tor data");
        let footer_pos = out.len() as u64;
        let mut footer = varint(1);
        footer.extend(varint(BLOCK_DIR));
        cstr(&mut footer, "tor:3");
        footer.extend(varint(footer_pos - dir_pos));
        footer.extend(varint(100));
        footer.extend(varint(8));
        footer.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&footer);
        let mut desc = SIGNATURE.to_vec();
        desc.extend(varint(BLOCK_FOOTER));
        cstr(&mut desc, "storing");
        desc.extend(varint(footer.len() as u64));
        desc.extend(varint(footer.len() as u64));
        desc.extend_from_slice(&crc32fast::hash(&footer).to_le_bytes());
        let desc_crc = crc32fast::hash(&desc);
        desc.extend_from_slice(&desc_crc.to_le_bytes());
        out.extend_from_slice(&desc);
        out
    }

    /// An archive whose directory arc-unpack can't read (`Archive::unlisted`) is still scanned:
    /// as game files, counting its own size for the space check, never extracted early, and with
    /// every missing file of the MD5 list a problem (any may be one of its).
    #[test]
    fn unlisted_archive_in_the_install_flow() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = tor_directory_archive();
        std::fs::write(dir.path().join("fg-01.bin"), &bytes).unwrap();
        let scan = scan(dir.path(), None).unwrap();
        assert_eq!(scan.archives.len(), 1);
        let a = &scan.archives[0];
        assert_eq!(a.role, Role::Game);
        assert_eq!(a.archive.unlisted.as_deref(), Some("its directory is compressed with 'tor:3', which arc-unpack doesn't decode itself"));
        let len = bytes.len() as u64;
        assert_eq!(needed_size(&scan, None), (len, len));
        assert_eq!(scan.game_bytes(), len);

        let stage = dir.path().join("staging");
        let cfg = Config::default();
        assert_eq!(not_extracted_early(&a.archive, &cfg, &stage), a.archive.unlisted);
        let entry = |p: &str| crate::format::Entry { path: p.into(), size: 1, mtime: 0, is_dir: false, crc: 0 };
        let listed = ScannedArchive {
            archive: Archive { path: PathBuf::new(), len: 0, blocks: Vec::new(), entries: vec![entry("Data/a.pak")], checksum: crate::format::Checksum::Standard, unlisted: None },
            role: Role::Game,
            md5: None,
        };
        assert_eq!(not_extracted_early(&listed.archive, &cfg, &stage), None);

        // Data/b.pak is listed and missing: with the unlisted archive among the game archives
        // it is a problem; were it known to be in none of them, only a note (a part that wasn't
        // downloaded).
        let mut list = Md5List::new();
        let b = r"Data\b.pak";
        list.insert(extract::md5_key(b), ExpectedMd5::new(md5::compute(b"b").0, b.to_string()));
        let entries: Vec<(&String, &ExpectedMd5)> = list.iter().collect();
        let target = dir.path().join("game");
        assert_eq!(files_in_archives(&[&listed, a]), None);
        let c = check_md5_list(&entries, &target, files_in_archives(&[&listed, a]).as_ref(), None, &AtomicBool::new(false));
        assert_eq!((c.problems.len(), c.notes.len()), (1, 0), "{:?}", c.problems);
        assert!(c.problems[0].contains(b), "{}", c.problems[0]);
        let only_listed = files_in_archives(&[&listed]);
        assert_eq!(only_listed, Some([extract::md5_key("Data/a.pak")].into_iter().collect()));
        let c = check_md5_list(&entries, &target, only_listed.as_ref(), None, &AtomicBool::new(false));
        assert_eq!((c.problems.len(), c.notes.len()), (0, 1), "{:?}", c.problems);
    }

    #[test]
    fn md5_check_explains_files_rtpatch_left() {
        // RimWorld on a PC with OEM code page 437: x3.exe couldn't find the Cyrillic-named files
        // its patch names, so they keep the bytes they had before its step.
        let dir = tempfile::tempdir().unwrap();
        let lang = dir.path().join("Data").join("Core").join("Languages");
        std::fs::create_dir_all(&lang).unwrap();
        let (ru, ua, ko) = (r"Data\Core\Languages\Russian (Русский).tar", r"Data\Core\Languages\Ukrainian (Українська).tar", r"Data\Core\Languages\Korean (한국어).tar");
        std::fs::write(dir.path().join(ru), b"unpatched").unwrap();
        // Changed after the step (or by it): a problem, whatever the step left.
        std::fs::write(dir.path().join(ua), b"damaged").unwrap();
        // Not one the step couldn't find: a problem.
        std::fs::write(dir.path().join(ko), b"damaged").unwrap();
        std::fs::write(dir.path().join("Version.txt"), b"1.5").unwrap();
        let mut list = Md5List::new();
        for (p, content) in [(ru, &b"patched"[..]), (ua, b"patched"), (ko, b"patched"), ("Version.txt", b"1.5")] {
            list.insert(extract::md5_key(p), ExpectedMd5::new(md5::compute(content).0, p.to_string()));
        }
        let mut unpatched = crate::rtpatch::Unpatched { oem: 437, applier: "x3.exe".into(), ..Default::default() };
        unpatched.files.insert(extract::md5_key(ru), md5::compute(b"unpatched").0);
        unpatched.files.insert(extract::md5_key(ua), md5::compute(b"unpatched").0);
        let entries: Vec<(&String, &ExpectedMd5)> = list.iter().collect();
        let c = check_md5_list(&entries, dir.path(), None, Some(&unpatched), &AtomicBool::new(false));
        assert_eq!(c.ok, 1);
        assert_eq!(c.problems.len(), 2, "{:?}", c.problems);
        assert!(c.problems.iter().any(|p| p.starts_with(&format!("{ua} (MD5 mismatch"))));
        assert!(c.problems.iter().any(|p| p.starts_with(&format!("{ko} (MD5 mismatch"))));
        assert_eq!(c.notes.len(), 1, "{:?}", c.notes);
        assert!(c.notes[0].starts_with("1 file with a Cyrillic name was left unpatched by the repack's own patch step (x3.exe, RTPatch)"), "{}", c.notes[0]);
        assert!(c.notes[0].contains("OEM code page is 437") && c.notes[0].ends_with(ru), "{}", c.notes[0]);
        // Without the record, every mismatch is a problem.
        let c = check_md5_list(&entries, dir.path(), None, None, &AtomicBool::new(false));
        assert_eq!((c.problems.len(), c.notes.len()), (3, 0), "{:?}", c.problems);
    }

    #[test]
    fn rtpatch_steps() {
        let dir = Path::new(r"C:\Games\RimWorld");
        let x3 = |p: &Path| p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("x3.exe"));
        let cmd = Path::new(r"C:\Windows\system32\cmd.exe");
        let step = |program: &Path, args: &str| rtpatch_step(program, args, dir, x3);
        // RimWorld's step 24.
        assert_eq!(
            step(cmd, r" /C C:\Run\tmp\x3.exe rimworld.x3&&del rimworld.x3"),
            Some((PathBuf::from(r"C:\Run\tmp\x3.exe"), dir.join("rimworld.x3")))
        );
        assert_eq!(step(cmd, r#"/c "C:\Run\tmp\x3.exe" D:\p\game.x3"#), Some((PathBuf::from(r"C:\Run\tmp\x3.exe"), PathBuf::from(r"D:\p\game.x3"))));
        // cmd.exe strips this line's first and last quote, so x3 never runs as written.
        assert_eq!(step(cmd, r#"/c "C:\Run\tmp\x3.exe" "D:\p\game.x3""#), None);
        assert_eq!(step(Path::new(r"C:\Run\tmp\x3.exe"), " rimworld.x3"), Some((PathBuf::from(r"C:\Run\tmp\x3.exe"), dir.join("rimworld.x3"))));
        // Other shapes, and other programs, aren't.
        assert_eq!(step(cmd, r"/C cd Data&&C:\Run\tmp\x3.exe rimworld.x3"), None);
        assert_eq!(step(cmd, r"/C C:\Run\tmp\x3.exe /u rimworld.x3"), None);
        assert_eq!(step(cmd, r"/C C:\Run\tmp\x3.exe /u"), None);
        assert_eq!(step(cmd, r"/C C:\Run\tmp\x3.exe rimworld.x3 Data"), None);
        assert_eq!(step(cmd, r"/C C:\Run\tmp\x3.exe rimworld.x3 & del rimworld.x3"), None);
        assert_eq!(step(cmd, r"/C C:\Run\tmp\x5.exe a b c"), None);
        assert_eq!(step(Path::new(r"C:\Run\tmp\x5.exe"), " rimworld.x3"), None);
    }

    /// Every cmd.exe a step starts gets /D (no AutoRun commands from the user's registry), with
    /// the rest of its line as before.
    #[test]
    fn steps_start_cmd_without_autorun() {
        // The script's {cmd} as Inno spells it, as GetSystemDirectoryW does, and in capitals.
        let inno = crate::sysdirs::windows().join("System32").join("cmd.exe");
        for cmd in [inno.clone(), crate::sysdirs::cmd(), PathBuf::from(inno.to_string_lossy().to_uppercase())] {
            assert_eq!(exec_line(&cmd, r#" /C "copy /b a+b c""#), (cmd.clone(), r#"/D /C "copy /b a+b c""#.to_string()));
        }
        assert_eq!(exec_line(&inno, "").1, "/D");
        let bat = Path::new(r"C:\Run\tmp\a b\x y.bat");
        assert_eq!(exec_line(bat, r#" one "two words""#), (crate::sysdirs::cmd(), r#"/D /C ""C:\Run\tmp\a b\x y.bat" one "two words"""#.to_string()));
        // A repack's own program of that name isn't Windows' cmd.exe; other programs keep their line.
        assert_eq!(exec_line(Path::new(r"C:\Run\tmp\cmd.exe"), " /C x").1, "/C x");
        assert_eq!(exec_line(Path::new(r"C:\Run\tmp\x.exe"), " -d a b").1, "-d a b");
    }

    /// A step's program gets the stand-ins' variables only from arc-unpack: an ARC_UNPACK_SELF
    /// (or a list of stand-ins) from the user's environment never reaches it, also when no
    /// program of arc-unpack's own is known (this test program is none).
    #[test]
    fn standins_learn_arc_unpacks_program_only_from_it() {
        use crate::tools::{MAP_ENV, SELF_ENV};
        assert_eq!(cli_exe(), None);
        let envs = |map: Option<&Path>, cli: Option<PathBuf>| {
            let mut cmd = std::process::Command::new("x.exe");
            // As if inherited.
            cmd.env(SELF_ENV, r"C:\Users\u\x.exe").env(MAP_ENV, r"C:\Users\u\map.txt");
            standin_env(&mut cmd, map, cli);
            let get = |k: &str| cmd.get_envs().find(|(n, _)| *n == k).and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()));
            (get(MAP_ENV), get(SELF_ENV))
        };
        let (map, cli) = (Path::new(r"C:\run\tools.map"), PathBuf::from(r"C:\Downloads\arc-unpack.exe"));
        assert_eq!(envs(None, Some(cli.clone())), (None, None));
        assert_eq!(envs(Some(map), None), (Some(map.display().to_string()), None));
        assert_eq!(envs(Some(map), Some(cli.clone())), (Some(map.display().to_string()), Some(cli.display().to_string())));
    }

    /// The stand-ins' arc-unpack is the program the install runs in, and only arc-unpack.exe or
    /// the window: never an arc-unpack.exe next to the window (as one planted in Downloads), and
    /// none for a program by another name, also a renamed copy of the window.
    #[test]
    fn standins_run_only_the_program_the_install_runs_in() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, b"MZ").unwrap();
            p
        };
        // The window, with an arc-unpack.exe and a renamed window next to it.
        let (gui, beside, renamed) = (file("arc-unpack-gui.exe"), file("arc-unpack.exe"), file("arc-unpack-gui (1).exe"));
        assert_eq!(cli_exe_for(gui.clone()), Some(gui), "the window gives itself, never the arc-unpack.exe beside it");
        let upper = dir.path().join("ARC-UNPACK-GUI.EXE");
        assert_eq!(cli_exe_for(upper.clone()), Some(upper));
        // arc-unpack.exe itself, when the install runs in it.
        assert_eq!(cli_exe_for(beside.clone()), Some(beside));
        assert_eq!(cli_exe_for(renamed), None);
        assert_eq!(cli_exe_for(dir.path().join("x.exe")), None);
        // The engine of another program (arc-unpack-vanta), which takes the same command line.
        let vanta = file("arc-unpack-vanta.exe");
        assert_eq!(cli_exe_for(vanta.clone()), Some(vanta));
    }

    /// With /D, cmd runs the steps' lines as before, quotes and all (`cmd /?`: the line after
    /// /C is read the same way whatever switches come before it).
    #[cfg(windows)]
    #[test]
    fn cmd_lines_run_as_before_with_d() {
        let dir = tempfile::tempdir().unwrap();
        let ab = dir.path().join("a b");
        std::fs::create_dir(&ab).unwrap();
        let bat = ab.join("x y.bat");
        std::fs::write(&bat, "@>\"%~dp0out.txt\" echo 1=%1 2=%2\r\n").unwrap();
        std::fs::write(ab.join("t1.txt"), "hello").unwrap();
        std::fs::write(ab.join("t2.txt"), " world").unwrap();
        let run = |program: &Path, args: &str| {
            let (exe, line) = exec_line(program, args);
            let mut c = std::process::Command::new(exe);
            raw_arg(&mut c, &line);
            assert!(c.current_dir(&ab).status().unwrap().success(), "{line}");
        };
        run(&bat, r#" one "two words""#);
        assert_eq!(std::fs::read_to_string(ab.join("out.txt")).unwrap().trim_end(), r#"1=one 2="two words""#);
        let cmd = crate::sysdirs::windows().join("System32").join("cmd.exe");
        run(&cmd, r#" /C "copy /b t1.txt+t2.txt t3.txt""#);
        assert_eq!(std::fs::read_to_string(ab.join("t3.txt")).unwrap(), "hello world");
        run(&cmd, r#" /C copy /b t1.txt+t2.txt t4.txt&&del t1.txt"#);
        assert_eq!(std::fs::read_to_string(ab.join("t4.txt")).unwrap(), "hello world");
        assert!(!ab.join("t1.txt").exists());
    }

    /// Set (to the test's folder) in the run of this test program that
    /// `steps_take_no_comspec_from_the_environment` starts, with ComSpec naming a program
    /// planted there.
    #[cfg(windows)]
    const COMSPEC_INNER: &str = "ARC_UNPACK_TEST_COMSPEC_INNER";

    /// A batch step's FOR /F command and pipe run in Windows' cmd.exe when the environment names
    /// another program as ComSpec (a copy of hostname.exe here, which answers neither): a cmd.exe
    /// started as before takes it for both, a step's doesn't, nor one started as before once
    /// `use_windows_comspec` has given this process Windows' ComSpec.
    #[cfg(windows)]
    #[test]
    fn steps_take_no_comspec_from_the_environment() {
        use std::process::Command;
        let out = |c: &mut Command| String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned();
        if let Some(dir) = std::env::var_os(COMSPEC_INNER).map(PathBuf::from) {
            let bat = dir.join("t.bat");
            let before = || {
                let (exe, line) = exec_line(&bat, "");
                let mut c = Command::new(exe);
                raw_arg(&mut c, &line);
                out(&mut c)
            };
            let both = |text: &str| text.contains("got-forf-ok") && text.contains("pipe-ok");
            let was = before();
            assert!(!was.contains("forf-ok") && !was.contains("pipe-ok"), "cmd didn't take the planted ComSpec: the test shows nothing ({was})");
            let step = out(&mut step_command(&bat, ""));
            assert!(both(&step), "{step}");
            crate::sysdirs::use_windows_comspec();
            assert!(crate::sysdirs::is_cmd(Path::new(&std::env::var_os("ComSpec").unwrap())));
            let now = before();
            assert!(both(&now), "{now}");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let planted = dir.path().join("planted.exe");
        std::fs::copy(crate::sysdirs::system32().join("hostname.exe"), &planted).unwrap();
        let bat = "@echo off\r\nfor /f \"delims=\" %%a in ('echo forf-ok') do echo got-%%a\r\necho pipe-ok | findstr pipe\r\n";
        std::fs::write(dir.path().join("t.bat"), bat).unwrap();
        let run = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "install::tests::steps_take_no_comspec_from_the_environment", "--test-threads", "1"])
            .env(COMSPEC_INNER, dir.path())
            .env("ComSpec", &planted)
            .output()
            .unwrap();
        let all = format!("{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
        assert!(run.status.success() && all.contains("1 passed"), "{all}");
    }

    #[test]
    fn setup_file_languages() {
        assert!(english_or_neutral(""));
        assert!(english_or_neutral("en"));
        assert!(english_or_neutral("russian or english"));
        assert!(!english_or_neutral("russian"));
        assert!(!english_or_neutral("de"));
    }

    #[test]
    fn tool_paths_from_config() {
        let cfg: Config = toml::from_str(
            "[methods.xt]\ncmd = 'xtool3\\xtool.exe decode -t100p - -'\n[methods.p]\ncmd = 'precomp.exe -r'\n",
        )
        .unwrap();
        let t = referenced_tool_paths(&cfg);
        assert!(t.contains("xtool3/xtool.exe"));
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn benign_exit_codes() {
        let dir = tempfile::tempdir().unwrap();
        let fart = dir.path().join("fart.exe");
        assert!(benign_exit(&fart, 8), "fart: 8 replacements");
        assert!(benign_exit(&fart, 0));
        assert!(!benign_exit(&fart, -2), "fart: an error");
        // A bat that deleted itself; one that is still there failed for real.
        let gone = dir.path().join("build01.bat");
        assert!(benign_exit(&gone, 1));
        assert!(!benign_exit(&gone, 2));
        let kept = dir.path().join("build02.bat");
        std::fs::write(&kept, "@echo off").unwrap();
        assert!(!benign_exit(&kept, 1));
        assert!(!benign_exit(&dir.path().join("x5.exe"), 2));
    }

    #[test]
    fn fitgirl_batch_files_dont_touch_the_codec_config() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("Run").join("tmp");
        let work = tmp.join("work");
        let app = dir.path().join("Game");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&app).unwrap();
        let t = tmp.display().to_string();
        // Shapes of the saved bats and lists, after FitGirl's fart.exe put the real {tmp} in.
        let bat = work.join("build01.bat");
        std::fs::write(
            &bat,
            format!("\"{t}\\work\\run.exe\" \" \" http://bit.ly/fitgirl-repacks-new-list \"{t}\\work\\fitgirl01.txt\" 0\r\ndel \"{t}\\work\\fitgirl01.txt\"\r\ndel \"{t}\\work\\build01.bat\""),
        )
        .unwrap();
        let list = work.join("fitgirl01.txt");
        // Cricket 19, and The Sims 3 (whose files are named like 160-1-ini.ini).
        std::fs::write(
            &list,
            format!(
                "cmd /c \"\"{t}\\work\\fgpack.exe\" e 22.fgpack 22.fgpack_ >nul 2>&1&&del 22.fgpack&&\"{t}\\work\\x5.exe\" 22.fgpack_ 22.fgpack.x5 22.fgpack\"\r\ncmd /c \"\"{t}\\work\\fgpack.exe\" c 160-1-ini.ini 160-1-ini.ini_ \"c1\" nul nul&&move 160-1-ini.ini_ 160-1-ini.ini\"\r\n"
            ),
        )
        .unwrap();
        assert!(!batch_touches(&bat, &app, "arc.ini", &tmp));
        assert!(!batch_touches(&bat, &app, "ini.ini", &tmp), "names are whole words");
        assert!(batch_touches(&bat, &app, "160-1-ini.ini", &tmp), "a name in the list");
        // Run in {tmp} itself: its relative names could be anything there.
        assert!(batch_touches(&bat, &tmp, "arc.ini", &tmp));
        assert!(!batch_touches(&bat, &work, "arc.ini", &tmp));

        let touching = |body: String| {
            let b = work.join("build02.bat");
            std::fs::write(&b, body).unwrap();
            batch_touches(&b, &app, "arc.ini", &tmp)
        };
        assert!(touching(format!("copy x \"{t}\\arc.ini\"")), "the config itself");
        assert!(touching("copy x arc.ini".into()), "the config by name");
        assert!(!touching("copy x xarc.ini".into()), "another name that ends like it");
        assert!(touching(format!("del \"{t}\\cls-srep.dll\"")), "a codec in {{tmp}}");
        assert!(touching("call other.bat".into()), "another batch file");
        assert!(touching(format!("\"{t}\\work\\run.exe\" \" \" url \"{t}\\work\\missing.txt\" 0")), "an unreadable list");
        assert!(batch_touches(&work.join("none.bat"), &app, "arc.ini", &tmp), "an unreadable bat");
    }

    #[test]
    fn command_words() {
        assert_eq!(cmd_words(r#""C:\t\run.exe" " " http://x "C:\t\l.txt" 0"#), [r"C:\t\run.exe", " ", "http://x", r"C:\t\l.txt", "0"]);
        assert!(has_word("del arc.ini\r\n", "arc.ini") && has_word(r"x\arc.ini", "arc.ini") && !has_word("xarc.ini", "arc.ini") && !has_word("arc.ini_", "arc.ini"));
    }

    #[test]
    fn and_chains_and_paths() {
        assert_eq!(split_and_and(r#"C:\t\nz.exe d9 a.unp a.hif9 a.raw&&del a.unp"#), Some(vec![r"C:\t\nz.exe d9 a.unp a.hif9 a.raw", "del a.unp"]));
        assert_eq!(split_and_and(r#""C:\a & b\x.exe" in out"#), Some(vec![r#""C:\a & b\x.exe" in out"#]), "& inside quotes");
        assert_eq!(split_and_and("a & b"), None, "a lone & is not a chain");
        assert_eq!(split_and_and("a&&"), None);
        assert_eq!(path_key(Path::new(r"C:\Games\X\..\Y\File.TXT\")).as_deref(), Some(r"c:\games\y\file.txt"));
        assert_eq!(path_key(Path::new(r"C:\ſ.dat")), path_key(Path::new(r"C:\S.DAT")), "one name to NTFS");
        let a = r"c:\g\inner_";
        assert!(meets(a, r"c:\g\inner_\00000137.raw"), "a file inside a folder another step removes");
        assert!(meets(r"c:\g\inner_\00000137.raw", a));
        assert!(meets(a, r"c:\g\inner_"));
        assert!(!meets(a, r"c:\g\inner_2") && !meets(a, r"c:\g\inner"));
    }

    /// The tool kinds of the overlap tests: nz.exe (raw2hif, one mode word), x.exe (xdelta3)
    /// and x5.exe (hpatchz) in `C:\Run\tmp` (x.exe also in a {tmp} with a space), and
    /// builder.exe.
    fn test_kind(tool: &Path) -> Option<ToolKind> {
        match tool.to_string_lossy().to_ascii_lowercase().as_str() {
            r"c:\run\tmp\nz.exe" => Some(ToolKind::Named(1, Memory::Files)),
            r"c:\run\tmp\x.exe" | r"c:\users\john smith\run\tmp\x.exe" => Some(ToolKind::Named(0, Memory::Xdelta3)),
            r"c:\run\tmp\x5.exe" => Some(ToolKind::Named(0, Memory::Hpatchz)),
            r"c:\run\tmp\x2.exe" | r"c:\run\tmp\fsb.exe" | r"c:\run\tmp\cls-precomp.dll" => Some(ToolKind::Named(0, Memory::Files)),
            r"c:\run\tmp\_redist\builder.exe" => Some(ToolKind::MapListed),
            r"c:\run\tmp\work\fgpack2.exe" => Some(ToolKind::InfListed),
            _ => None,
        }
    }

    #[test]
    fn steps_beside_others_fit_in_memory() {
        const GIB: u64 = 1 << 30;
        let tmp = tempfile::tempdir().unwrap();
        let long = std::fs::canonicalize(tmp.path()).unwrap();
        let dir = PathBuf::from(long.to_string_lossy().trim_start_matches(r"\\?\"));
        let d = dir.to_string_lossy().into_owned();
        // Beast of Reincarnation's x5 steps: a 2 GB cache each, the diffs not compressed (as
        // Far Cry 3's cze.fgpack.x5 starts).
        std::fs::write(dir.join("p1.ucas.x5"), b"HDIFF13&\0\x81\xda\xd1\x88\x5e").unwrap();
        let beast = touches(CMD, r" /C C:\Run\tmp\x5.exe -s-2g p1.ucas p1.ucas.x5 p1.ucas_&&del p1.ucas p1.ucas.x5&&move p1.ucas_ p1.ucas", &d).unwrap();
        assert_eq!(beast.memory, [Need::Hpatchz { cache: 2 * GIB, old: None, diff: dir.join("p1.ucas.x5") }]);
        assert_eq!(step_need(&beast.memory), Some(2 * GIB + STEP_FLOOR));
        // 128m without -s-N; -m loads the old file whole; a compressed diff, or none, isn't told.
        std::fs::write(dir.join("old"), vec![0u8; 3000]).unwrap();
        let x5 = |args: &str| step_need(&touches(r"C:\Run\tmp\x5.exe", args, &d).unwrap().memory);
        assert_eq!(x5(" old p1.ucas.x5 new"), Some(128 * MIB + STEP_FLOOR));
        assert_eq!(x5(" -s-256m old p1.ucas.x5 new"), Some(256 * MIB + STEP_FLOOR));
        assert_eq!(x5(" -s-512k old p1.ucas.x5 new"), Some(512 * 1024 + STEP_FLOOR));
        assert_eq!(x5(" -m old p1.ucas.x5 new"), Some(3000 + STEP_FLOOR));
        std::fs::write(dir.join("z.x5"), b"HDIFF13&lzma\0").unwrap();
        for args in [" old z.x5 new", " old none.x5 new", " -s-1x old p1.ucas.x5 new", " -o old p1.ucas.x5 new", " old p1.ucas.x5"] {
            assert_eq!(x5(args), None, "{args}");
        }
        // xdelta3: its source window (-B, 64 MiB by default, rounded up to a power of two) and
        // 4 × 16 MiB for its target window, when its delta's header says that is all; an encode
        // or another switch isn't told.
        std::fs::write(dir.join("delta"), b"\xD6\xC3\xC4\x00\x00").unwrap();
        let x = |args: &str| step_need(&touches(r"C:\Run\tmp\x.exe", args, &d).unwrap().memory);
        assert_eq!(x(" -v -f -d -s src delta out"), Some(128 * MIB + STEP_FLOOR));
        assert_eq!(x(" -f -d -B 1048576 -s src delta out"), Some(MIB + 64 * MIB + STEP_FLOOR));
        assert_eq!(x(" -f -d -B2097152 -s src delta out"), Some(2 * MIB + 64 * MIB + STEP_FLOOR));
        assert_eq!(x(" -f -d -B 600000000 -s src delta out"), Some(GIB + 64 * MIB + STEP_FLOOR));
        assert_eq!(x(" -e -s src new delta"), None);
        assert_eq!(x(" -f -d -B 64m -s src delta out"), None);
        assert_eq!(x(" -f -d -s"), None, "no source");
        // An LZMA secondary compressor (its decoders' dictionaries aren't told), a delta that
        // isn't there: not told. djw and fgk are.
        std::fs::write(dir.join("lzma.x"), b"\xD6\xC3\xC4\x00\x01\x02").unwrap();
        std::fs::write(dir.join("djw.x"), b"\xD6\xC3\xC4\x00\x05\x01").unwrap();
        assert_eq!(x(" -f -d -s src lzma.x out"), None);
        assert_eq!(x(" -f -d -s src none.x out"), None);
        assert_eq!(x(" -f -d -s src djw.x out"), Some(128 * MIB + STEP_FLOOR));
        assert!(vcdiff_told(b"\xD6\xC3\xC4\x00\x00") && vcdiff_told(b"\xD6\xC3\xC4\x00\x01\x10"));
        assert!(!vcdiff_told(b"\xD6\xC3\xC4\x00\x01\x07"), "a secondary id xdelta3 doesn't offer");
        assert!(!vcdiff_told(b"\xD6\xC3\xC4\x00\x01"), "cut short");
        assert!(!vcdiff_told(b"\xD6\xC3\xC4\x00") && !vcdiff_told(b"\x1f\x8b\x08\x00\x00") && !vcdiff_told(b""));
        // A tool with no memory option: its floor and twice its files that are there.
        std::fs::write(dir.join("a.unp"), vec![0u8; 1000]).unwrap();
        let nz = touches(CMD, r" /C C:\Run\tmp\nz.exe d9 a.unp a.hif9 a.raw&&del a.unp", &d).unwrap();
        assert_eq!(step_need(&nz.memory), Some(TOOL_FLOOR + 2000 + STEP_FLOOR));
        // LzmaAlone: e with its dictionary; d isn't told.
        assert_eq!(tool_need(Memory::Lzma, &["e".into(), "-d19".into(), "a".into(), "b".into()], 1, &dir), Need::Bytes(12 << 19, vec![]));
        assert_eq!(tool_need(Memory::Lzma, &["e".into(), "a".into(), "b".into()], 1, &dir), Need::Bytes(12 << 24, vec![]));
        assert_eq!(tool_need(Memory::Lzma, &["d".into(), "a".into(), "b".into()], 1, &dir), Need::Unknown);
        assert_eq!(tool_need(Memory::Lzma, &["e".into(), "-d31".into(), "a".into(), "b".into()], 1, &dir), Need::Unknown);
        // Its switches in any case (-D27 is -d27); only those whose memory is known: -f86 (the
        // whole file in memory), -si, -so or any other isn't told.
        let lz = |w: &[&str]| tool_need(Memory::Lzma, &w.iter().map(|s| s.to_string()).collect::<Vec<_>>(), 1, &dir);
        assert_eq!(lz(&["e", "-D27", "a", "b"]), Need::Bytes(12 << 27, vec![]));
        let known = ["e", "-d20", "-mfbt4", "-MFHC4", "-mfbt2", "-fb273", "-mc32", "-lc3", "-LP0", "-pb2", "-a1", "-mt2", "-eos", "-EOS", "a", "b"];
        assert_eq!(lz(&known), Need::Bytes(12 << 20, vec![]));
        for sw in ["-f86", "-F86", "-si", "-SO", "-mfbt5", "-mm", "-x9", "-e", "-", "-lzma2", "-d", "-D"] {
            assert_eq!(lz(&["e", sw, "a", "b"]), Need::Unknown, "{sw}");
        }
        // A chain takes the most of its tools; builtins and builder.exe only the floor.
        assert_eq!(step_need(&[Need::Bytes(5, vec![]), Need::Bytes(9, vec![])]), Some(9 + STEP_FLOOR));
        assert_eq!(step_need(&[Need::Bytes(5, vec![]), Need::Unknown]), None);
        assert_eq!(step_need(&touches(CMD, " /C del a.unp", &d).unwrap().memory), Some(STEP_FLOOR));

        // This PC (31.8 GB, 19.7 GB free): of Beast's 12 steps, the first starts alone and six
        // more beside it, whatever they took so far; then they would leave the reserve free.
        let (total, free, commit, each) = (31_800 * MIB, 19_700 * MIB, 40 * GIB, 2 * GIB + STEP_FLOOR);
        let running = (0..12u64).take_while(|&k| k == 0 || fits(free, commit, total, each, k * each)).count();
        assert_eq!(running, 7);
        // Once they took it, what they took counts twice: four then keep a fifth waiting.
        assert!(fits(free - 3 * each, commit, total, each, 3 * each));
        assert!(!fits(free - 4 * each, commit, total, each, 4 * each));
        // A 16 GB PC with 8 GB free: two at once. Short of commit (a small page file): none
        // beside. Not told: none beside, and none beside it.
        let running = (0..12u64).take_while(|&k| k == 0 || fits(8 * GIB, commit, 16 * GIB, each, k * each)).count();
        assert_eq!(running, 2);
        assert!(!fits(free, 3 * GIB, total, each, each));
        assert!(!fits(free, commit, total, u64::MAX, each) && !fits(free, commit, total, each, u64::MAX));
        // FS17's 217 nz.exe steps (small files): one per CPU.
        let nz_each = TOOL_FLOOR + STEP_FLOOR + 2 * 20 * MIB;
        assert!(fits(free, commit, total, nz_each, 31 * nz_each));
    }

    #[test]
    fn steps_beside_others_fit_on_the_disk() {
        const GIB: u64 = 1 << 30;
        let tmp = tempfile::tempdir().unwrap();
        let long = std::fs::canonicalize(tmp.path()).unwrap();
        let dir = PathBuf::from(long.to_string_lossy().trim_start_matches(r"\\?\"));
        let d = dir.to_string_lossy().into_owned();
        let write = |name: &str, len: usize| std::fs::write(dir.join(name), vec![0u8; len]).unwrap();
        let disk = |program: &str, args: &str| disk_bytes(&touches(program, args, &d).unwrap().disk, &mut |p: &Path| crate::guard::volume_of(p));
        // Batman: Arkham City's xdelta3 steps write about their source and delta (X.usm); the
        // dels after write nothing.
        write("X.mpg", 3000);
        write("X.usm.x", 500);
        let batman = r#" /C C:\Run\tmp\x.exe -f -d -s "X.mpg" "X.usm.x" "X.usm"&&del "X.mpg"&&del "X.usm.x""#;
        assert_eq!(disk(CMD, batman), Some(3500));
        // An output that is there already counts too (-f writes over it).
        write("X.usm", 100);
        assert_eq!(disk(CMD, batman), Some(3600));
        // hpatchz: the new file's size from its diff's header, else the old file and the diff
        // together. Beast of Reincarnation's chain: its move within the folder writes nothing.
        write("old", 3000);
        std::fs::write(dir.join("p.x5"), b"HDIFF13&lzma\0\x82\x01\x96\x30").unwrap();
        assert_eq!(disk(r"C:\Run\tmp\x5.exe", " -s-2g old p.x5 new"), Some(257));
        std::fs::write(dir.join("q.x5"), b"HDIFF19&").unwrap();
        assert_eq!(disk(r"C:\Run\tmp\x5.exe", " old q.x5 new"), Some(3008));
        std::fs::write(dir.join("p1.ucas.x5"), b"HDIFF13&\0\x81\xda\xd1\x88\x5e").unwrap();
        let beast = r" /C C:\Run\tmp\x5.exe -s-2g p1.ucas p1.ucas.x5 p1.ucas_&&del p1.ucas p1.ucas.x5&&move p1.ucas_ p1.ucas";
        assert_eq!(disk(CMD, beast), Some(458_507_358));
        assert_eq!(hdiff_new_size(b"HDIFF13&\0\x05"), Some(5));
        assert_eq!(hdiff_new_size(b"HDIFF13&lzma\0\x81"), None, "cut short");
        assert_eq!(hdiff_new_size(b"HDIFF13&lzma"), None);
        assert_eq!(hdiff_new_size(b"HDIFFSF20&\0\x05"), None);
        // builder.exe: its map's largest offset, the biggest file listed there and X.sml (the
        // files lie at their offsets with X.sml's bytes between them: here a.dat, 5 of o.sml's
        // bytes, b.dat and its last 5, 310 bytes). An empty file at the same offset counts no
        // more; a listed file that isn't there isn't looked at.
        let mut map = 4u32.to_le_bytes().to_vec();
        for (f, at) in [("a.dat", 0u64), ("gone.dat", 50), ("e.dat", 105), ("b.dat", 105)] {
            map.extend(f.as_bytes());
            map.push(0);
            map.extend(at.to_le_bytes());
        }
        std::fs::write(dir.join("o.map"), map).unwrap();
        write("a.dat", 100);
        write("e.dat", 0);
        write("b.dat", 200);
        write("o.sml", 10);
        assert_eq!(disk(CMD, r" /C C:\Run\tmp\_Redist\builder.exe o&&del o.map&&del o.sml"), Some(105 + 200 + 10));
        // copy: its sources (a+b's parts, the files a name* wildcard finds); del, ren, rd, md and
        // a move within the volume: nothing.
        write("037-1", 1000);
        write("037-2", 2000);
        write("038-1", 4000);
        assert_eq!(disk(CMD, r#" /C "copy /b nul+037-* 037.fgp&&del 037-*""#), Some(3000));
        assert_eq!(disk(CMD, " /C copy /b a.dat+b.dat c.dat"), Some(300));
        assert_eq!(disk(CMD, " /C copy /y a.dat c.dat"), Some(100));
        assert_eq!(disk(CMD, " /C del a.dat&&ren b.dat e.dat&&rd /q /s sub&&md sub2&&move old f.dat"), Some(0));
        // A tool with no memory option: its named files.
        assert_eq!(disk(CMD, r" /C C:\Run\tmp\nz.exe d9 a.dat b.dat a.raw&&del a.dat"), Some(300));
        // Not told: a tool whose memory isn't told, LzmaAlone's d, a switch that may make a
        // tool's output bigger (lz4's -d; its -12 compresses).
        let none: [String; 0] = [];
        assert_eq!(tool_disk(Memory::Unknown, &none, 0, &dir), Disk::Unknown);
        let words = |w: &[&str]| w.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(tool_disk(Memory::Lzma, &words(&["d", "a", "b"]), 1, &dir), Disk::Unknown);
        assert_eq!(tool_disk(Memory::Lzma, &words(&["e", "a.dat", "b"]), 1, &dir), Disk::Files(vec![dir.join("a.dat"), dir.join("b")]));
        assert_eq!(tool_disk(Memory::Files, &words(&["-d", "a", "b"]), 0, &dir), Disk::Unknown);
        assert_eq!(tool_disk(Memory::Files, &words(&["-12", "a", "b"]), 0, &dir), Disk::Files(vec![dir.join("a"), dir.join("b")]));
        assert_eq!(disk_bytes(&[Disk::Files(vec![dir.join("a.dat")]), Disk::Unknown], &mut |p: &Path| crate::guard::volume_of(p)), None);
        // A move counts its file only to another volume, told by folder (asked of the caller,
        // which asks each once): the file's, and the folder it goes into, `to` itself when that
        // is a folder.
        let mv = |from: &str, to: PathBuf| vec![Disk::Move { from: dir.join(from), to }];
        let mut asked: Vec<PathBuf> = Vec::new();
        let same = disk_bytes(
            &mv("a.dat", dir.join("f.dat")),
            &mut |p: &Path| {
                asked.push(p.to_path_buf());
                Some("C:".to_string())
            },
        );
        assert_eq!(same, Some(0));
        assert_eq!(asked, [dir.clone(), dir.clone()]);
        std::fs::create_dir_all(dir.join("sub3")).unwrap();
        let other = |p: &Path| Some((if p == dir.as_path() { "C:" } else { "D:" }).to_string());
        assert_eq!(disk_bytes(&mv("a.dat", dir.join("sub3")), &mut |p: &Path| other(p)), Some(100));
        assert_eq!(disk_bytes(&mv("a.dat", dir.join("sub3").join("g.dat")), &mut |p: &Path| other(p)), Some(100));
        assert_eq!(disk_bytes(&mv("a.dat", dir.join("h.dat")), &mut |p: &Path| other(p)), Some(0));
        assert_eq!(disk_bytes(&mv("a.dat", dir.join("h.dat")), &mut |_: &Path| None::<String>), Some(100), "volumes not told");

        // The gate. Batman's steps of 700 MB each on a disk with 1.5 GB to spare beyond what
        // the archives unpacked: one at a time, as before b53fdfb; with 100 GB free, all side by
        // side (up to one per CPU).
        let (c, each) = (Some("C:"), 700 * MIB);
        let running = |free: u64| (0..41usize).take_while(|&k| k == 0 || disk_room(Some(free), 0, c, each, std::iter::repeat_n((c, each), k))).count();
        assert_eq!(running(1_500 * MIB), 1);
        assert_eq!(running(100 * GIB), 41);
        // What steps in flight may write counts on top of what is free now.
        assert!(disk_room(Some(GIB + 2 * each), 0, c, each, [(c, each)]));
        assert!(!disk_room(Some(GIB + 2 * each - 1), 0, c, each, [(c, each)]));
        // So does what early extractions may still write: 100 GB free with 99 GB of archives
        // still to unpack is 1 GB to spare.
        assert!(!disk_room(Some(100 * GIB), 99 * GIB, c, each, [(c, each)]));
        assert!(disk_room(Some(100 * GIB), 90 * GIB, c, each, [(c, each)]));
        // An early extraction counts what it unpacks to less the files it wrote in full (free
        // space shows those already); one whose archive couldn't be opened counts nothing
        // until it starts, and all while it runs.
        assert_eq!(early_left(Some(20 * GIB), true, 12 * GIB), 8 * GIB);
        assert_eq!(early_left(Some(20 * GIB), false, 0), 20 * GIB);
        assert_eq!(early_left(Some(5), true, 9), 0);
        assert_eq!(early_left(None, false, 0), 0);
        assert_eq!(early_left(None, true, 0), u64::MAX);
        // Nothing in flight on its volume: it starts, whatever it and early extractions may
        // write, as before; so does a step when free space isn't told.
        assert!(disk_room(Some(0), u64::MAX, c, u64::MAX, []));
        assert!(disk_room(None, u64::MAX, c, u64::MAX, [(c, u64::MAX)]));
        // Not told what it writes: not beside others there, and none beside it.
        assert!(!disk_room(Some(100 * GIB), 0, c, u64::MAX, [(c, 0)]));
        assert!(!disk_room(Some(100 * GIB), 0, c, 0, [(c, u64::MAX)]));
        // Steps on another volume don't count; one whose volume isn't told counts on all.
        let dv = Some("D:");
        assert!(disk_room(Some(1_500 * MIB), 0, dv, each, [(c, 50 * GIB)]));
        assert!(!disk_room(Some(1_500 * MIB), 0, dv, each, [(None, each)]));
        assert!(!disk_room(Some(1_500 * MIB), 0, None, each, [(c, each)]));
    }

    #[test]
    fn one_step_with_big_files_at_a_time_on_a_spinning_disk() {
        // A step's files over 256 MiB (or not told) on a disk that spins make it heavy; whether
        // the disk spins is asked only then.
        assert!(heavy_step(BIG_FILES + 1, || true) && heavy_step(u64::MAX, || true));
        assert!(!heavy_step(BIG_FILES + 1, || false), "an SSD, or a disk that doesn't say");
        assert!(!heavy_step(BIG_FILES, || panic!("asked for a small step")));
        assert!(!heavy_step(20 * MIB, || panic!("asked for a small step")), "FS17's nz steps");
        // Beast of Reincarnation's x5 steps on a spinning disk: one at a time, as before b53fdfb.
        let (c, d) = (Some("C:"), Some("D:"));
        assert!(!seek_room(true, c, [(c, true)]));
        assert!(!seek_room(true, c, [(c, false), (c, true)]));
        // Small-file steps run beside a heavy one and beside each other, and a heavy one beside
        // small ones.
        assert!(seek_room(false, c, [(c, true)]));
        assert!(seek_room(false, c, [(c, false), (c, false)]));
        assert!(seek_room(true, c, [(c, false), (c, false)]));
        // A heavy one on another disk, or nothing in flight: it starts.
        assert!(seek_room(true, c, [(d, true)]));
        assert!(seek_room(true, c, []));
    }

    #[test]
    fn builder_steps_read_what_their_maps_list() {
        let tmp = tempfile::tempdir().unwrap();
        // (Its long name: the steps' keys spell out short names, `key` below doesn't.)
        let long = std::fs::canonicalize(tmp.path()).unwrap();
        let dir = PathBuf::from(long.to_string_lossy().trim_start_matches(r"\\?\"));
        let map = |name: &str, files: &[&str]| {
            let mut b = (files.len() as u32).to_le_bytes().to_vec();
            for (i, f) in files.iter().enumerate() {
                b.extend(f.as_bytes());
                b.push(0);
                b.extend((i as u64 * 100).to_le_bytes());
            }
            std::fs::write(dir.join(format!("{name}.map")), b).unwrap();
        };
        // Sniper Elite 3: 278.asr.map lists files of 031, 188 and 249 (with Windows' trailing
        // space), 277.asr.map also 031's.
        map("278.asr", &["249\\FAAN_chunk\\.84.dat ", "188\\a.dat", "031\\shared.dat", "278\\b.dat"]);
        map("277.asr", &["031\\shared.dat", "277\\c.dat"]);
        map("249.asr", &["249\\FAAN_chunk\\.84.dat "]);
        let d = dir.to_string_lossy().into_owned();
        let builder = r"C:\Run\tmp\_Redist\builder.exe";
        let step = |n: &str| touches(CMD, &format!(r" /C {builder} {n}.asr&&del {n}.asr.map&&del {n}.asr.sml&&rd /q /s {n}"), &d).unwrap();
        let (s278, s277, s249) = (step("278"), step("277"), step("249"));
        let key = |rel: &str| path_key(&dir.join(rel)).unwrap();
        assert!(s278.reads.contains(&key(r"249\FAAN_chunk\.84.dat")) && s278.reads.contains(&key(r"031\shared.dat")));
        assert!(s278.reads.contains(&key("278.asr.map")) && s278.reads.contains(&key("278.asr.sml")));
        assert_eq!(s278.settled, [r"c:\run\tmp\_redist\builder.exe".to_string(), key("278.asr.map")]);
        assert!(s278.writes.contains(&key("278.asr")));
        // Two builders reading the same file run at once; the step that deletes a folder
        // whose files an earlier builder reads waits for it.
        assert_eq!(s278.conflict(&s277), None);
        assert_eq!(s278.conflict(&s249).as_deref(), Some(key(r"249\FAAN_chunk\.84.dat").as_str()));
        // Run directly too (step 1: `builder.exe QuickSFV.zip` in _Redist).
        map("QuickSFV.zip", &["QuickSFV.EXE"]);
        let quick = touches(builder, " QuickSFV.zip", &d).unwrap();
        assert!(quick.reads.contains(&key("QuickSFV.EXE")) && quick.writes == [key("QuickSFV.zip")]);
        // No map, or one builder doesn't read as such, or another shape: it runs alone.
        assert!(touches(CMD, &format!(r" /C {builder} 999.asr"), &d).unwrap_err().starts_with("reading "));
        std::fs::write(dir.join("bad.asr.map"), b"\x05\x00\x00\x00x").unwrap();
        assert!(touches(CMD, &format!(r" /C {builder} bad.asr"), &d).unwrap_err().ends_with("isn't a map builder.exe reads as such"));
        assert!(touches(CMD, &format!(r" /C {builder} 278.asr 277.asr"), &d).is_err());
        // A step in flight that may still change the map (a copy over it, or deleting its
        // folder) sends the builder step to run alone; one that only reads it doesn't.
        let over = touches(CMD, " /C copy /y new.map 278.asr.map", &d).unwrap();
        let rd = touches(CMD, &format!(r" /C rd /q /s {d}"), r"C:\").unwrap();
        assert_eq!(settled_beside(&s278, [(7, &over)]).unwrap_err(), "step 7 may still change 278.asr.map, which tells what this step touches");
        assert!(settled_beside(&s278, [(3, &s277), (8, &rd)]).unwrap_err().starts_with("step 8 "));
        assert_eq!(settled_beside(&s278, [(3, &s277), (4, &s249)]), Ok(()));
        assert_eq!(settled_beside(&s278, []), Ok(()));
        // So does a line that changes the map itself before its builder runs (it was told by the
        // old map); its own del of the map after the builder is fine (`step("278")` above).
        assert_eq!(
            touches(CMD, &format!(r" /C copy /y 278.asr.map2 278.asr.map&&{builder} 278.asr&&del 278.asr.map"), &d).unwrap_err(),
            "an earlier command of its line may change 278.asr.map, which tells what a later one touches"
        );
        assert!(touches(CMD, &format!(r" /C del 278*&&{builder} 278.asr"), &d).is_err(), "a wildcard that may delete the map");
        assert_eq!(path_key(Path::new(r"C:\a\.101.dat ")).as_deref(), Some(r"c:\a\.101.dat"));
        assert_eq!(path_key(Path::new(r"C:\a. \b")).as_deref(), Some(r"c:\a\b"));
        assert_eq!(path_key(Path::new(r"C:\a\...")), None);
    }

    fn touches(program: &str, args: &str, dir: &str) -> Result<Touches, String> {
        step_touches(Path::new(program), args, Path::new(dir), &mut test_kind, &|_| false)
    }

    #[test]
    fn cmd_quotes_as_cmd_strips_them() {
        let none = |_: &str| false;
        let all = |_: &str| true;
        let line = |l: &str, p: &dyn Fn(&str) -> bool| cmd_quoted_line(l, p);
        // AC4: two quotes, no special characters, whitespace inside, and no program by that
        // name: cmd strips them.
        assert_eq!(line(r#""del /f /q DataPC_extra_chr.forge""#, &none).unwrap(), "del /f /q DataPC_extra_chr.forge");
        // ... but were there a program called that, cmd would run it: the quotes stay, and the
        // line is as it is.
        assert_eq!(line(r#""del /f /q X.forge""#, &all).unwrap(), r#""del /f /q X.forge""#);
        assert_eq!(line(r#""C:\My Tools\x5.exe" a b c "#, &all).unwrap(), r#""C:\My Tools\x5.exe" a b c"#);
        assert_eq!(line(r#""C:\My Tools\x5.exe""#, &none).unwrap(), r"C:\My Tools\x5.exe");
        // Any of the other conditions failing strips them, program or not: a special
        // character between them (Sims 3), no whitespace between them, more than two quotes.
        assert_eq!(line(r#""copy /b nul+037-* 037.fgp&&del 037-*""#, &all).unwrap(), "copy /b nul+037-* 037.fgp&&del 037-*");
        assert_eq!(line(r#""C:\t\x5.exe" a b c"#, &all).unwrap(), r"C:\t\x5.exe a b c");
        // (The first and the last quote go; the text after the last stays.)
        assert_eq!(line(r#""C:\a b\x.exe" "in file" out"#, &all).unwrap(), r#"C:\a b\x.exe" "in file out"#);
        assert_eq!(line(r#""del x" y"#, &none).unwrap(), "del x y");
        assert_eq!(line(r#""del x"#, &none).unwrap(), "del x");
        // A line that doesn't start with a quote is as it is.
        assert_eq!(line(r#"C:\t\x.exe -d -s "a b" c&&del "a b""#, &all).unwrap(), r#"C:\t\x.exe -d -s "a b" c&&del "a b""#);
        // A quote after more spaces than the one after /C: not something to rely on.
        assert!(line(r#"  "del x""#, &none).is_err());
        assert_eq!(line(" del x ", &none).unwrap(), "del x");

        // In a step: AC4's quoted del is a builtin now, and meets only its own file.
        let dir = r"C:\ab\2-a";
        let del = touches(CMD, r#" /C "del /f /q DataPC_CaribbeanSea.forge""#, dir).unwrap();
        assert_eq!(del, Touches { writes: vec![r"c:\ab\2-a\datapc_caribbeansea.forge".into()], ..Default::default() });
        let x = touches(CMD, r" /C C:\Run\tmp\x.exe -v -f -d -s DataPC_extra_chr.forge2 DataPC_extra_chr.forge.x DataPC_extra_chr.forge", dir).unwrap();
        assert_eq!(del.conflict(&x), None);
        // A program named "del /f /q X.forge" is no tool known here.
        let quoted_program = step_touches(Path::new(CMD), r#" /C "del /f /q X.forge""#, Path::new(dir), &mut test_kind, &|_| true);
        assert!(quoted_program.unwrap_err().ends_with("X.forge isn't known to touch only the files it is given"));
        // A tool in a folder with a space, quoted ({tmp} of a user named so): cmd keeps the
        // quotes and runs it with its words, which run beside others as unquoted ones do.
        let spaced = r#" /C "C:\Users\John Smith\run\tmp\x.exe" -d -s a b c"#;
        let t = step_touches(Path::new(CMD), spaced, Path::new(dir), &mut test_kind, &|p| p == r"C:\Users\John Smith\run\tmp\x.exe").unwrap();
        assert_eq!((t.reads, t.writes), (vec![r"c:\users\john smith\run\tmp\x.exe".to_string()], vec![r"c:\ab\2-a\a".to_string(), r"c:\ab\2-a\b".into(), r"c:\ab\2-a\c".into()]));
        // (With no program there, cmd strips them, and runs C:\Users\John.)
        assert!(step_touches(Path::new(CMD), spaced, Path::new(dir), &mut test_kind, &|_| false).is_err());
    }

    #[test]
    fn wildcards_meet_every_name_they_may_find() {
        // The Sims 3: each copy joins the parts of one file, then x5 patches it.
        let dir = r"C:\ab\9-a\temp2";
        let copy = |n: &str| touches(CMD, &format!(r#" /C "copy /b nul+{n}-* {n}.fgp&&del {n}-*""#), dir).unwrap();
        let x5 = |n: &str| touches(CMD, &format!(r" /C C:\Run\tmp\x.exe {n}.fgp {n}.package.x5 {n}.package&&del {n}.fgp&&del {n}.package.x5"), dir).unwrap();
        let c37 = copy("037");
        assert_eq!(c37.globs, [(r"c:\ab\9-a\temp2".to_string(), "037-".to_string()), (r"c:\ab\9-a\temp2".to_string(), "037-".to_string())]);
        assert_eq!(c37.writes, [r"c:\ab\9-a\temp2\037.fgp"]);
        // The patch waits for its copy; the next copy runs beside that patch.
        assert_eq!(c37.conflict(&x5("037")).as_deref(), Some(r"c:\ab\9-a\temp2\037.fgp"));
        assert_eq!(copy("038").conflict(&x5("037")), None);
        assert_eq!(copy("038").conflict(&c37), None);
        // Whatever makes, deletes or reads a name it may find meets it, before or after it in
        // the script: also through an 8.3 name (spaces and dots dropped) or any name that isn't
        // ASCII, and the folder itself or one around it.
        let step = |line: &str| touches(CMD, line, dir).unwrap();
        for line in [r" /C C:\Run\tmp\x.exe a 037-9 b", r" /C del 037-1", r" /C ren x 037-2", r#" /C del "0 37-x""#, r" /C del 037.-x", r" /C del 03ü7", r" /C rd /q /s ..\temp2", r" /C rd /q /s C:\ab"] {
            assert!(step(line).conflict(&c37).is_some(), "{line}");
        }
        assert_eq!(step(r" /C del 037x").conflict(&c37), None);
        assert_eq!(step(r" /C del 0370-1").conflict(&c37), None);
        assert_eq!(step(r" /C del ..\037-1").conflict(&c37), None, "another folder");
        assert_eq!(step(r" /C del sub\037-1").conflict(&c37), None, "a subfolder whose own name doesn't match");
        assert!(step(r" /C del 037-sub\x").conflict(&c37).is_some(), "inside a folder whose name matches");
        // Two wildcards in one folder meet when one prefix starts the other.
        assert!(step(r" /C del 03*").conflict(&c37).is_some());
        assert!(step(r" /C del sub\x*").conflict(&step(r" /C del s*")).is_some(), "a folder that matches");
        assert_eq!(step(r" /C del sub\x*").conflict(&step(r" /C del t*")), None);
        // Only name* in del and in copy's sources; nothing else with a wildcard runs beside.
        for line in [r" /C del *.fgp", r" /C del 037-?", r" /C del 037-*.dat", r" /C del a*b", r" /C del *", r" /C del \037-*", r" /C copy a 037-*", r" /C move 037-* x", r" /C rd 037-*", r" /C C:\Run\tmp\x.exe 037-* a b", r" /C del 0_*"] {
            assert!(touches(CMD, line, dir).is_err(), "{line}");
        }
        assert_eq!(step(r" /C del sub\037-*").globs, [(r"c:\ab\9-a\temp2\sub".to_string(), "037-".to_string())]);
        // copy or move with one name puts it here: the copy /b waits for the part it may find.
        let in_here = step(r" /C copy ..\parts\037-7");
        assert_eq!(in_here.writes, [r"c:\ab\9-a\parts\037-7", r"c:\ab\9-a\temp2\037-7"]);
        assert_eq!(in_here.settled, [r"c:\ab\9-a\parts\037-7"], "whether it is a folder");
        assert_eq!(in_here.conflict(&c37).as_deref(), Some(r"c:\ab\9-a\temp2\037-7"));
        assert!(step(r" /C move ..\parts\037-8").conflict(&c37).is_some());
        assert_eq!(step(r" /C move ..\parts\m1").writes, [r"c:\ab\9-a\parts\m1", r"c:\ab\9-a\temp2\m1"]);
        assert_eq!(step(r" /C copy /b ..\p\a+..\q\b").writes[3..], [r"c:\ab\9-a\temp2\a".to_string(), r"c:\ab\9-a\temp2\b".to_string()]);
        // Two names: the second is where it goes.
        assert_eq!(step(r" /C copy ..\parts\037-7 x").writes, [r"c:\ab\9-a\parts\037-7", r"c:\ab\9-a\temp2\x"]);
        // A folder copied so puts all its files here; a + of its own leaves the destination
        // to cmd; a name with no name part.
        // (In %TEMP%, which on GitHub's runners is C:\Users\RUNNER~1\...: that short name is
        // spelled out before the folder is looked at.)
        let tmp = tempfile::tempdir().unwrap();
        let folder = format!(r#" /C copy "{}""#, tmp.path().display());
        assert!(touches(CMD, &folder, dir).unwrap_err().contains("copies a folder's files"));
        for line in [r" /C copy a + b", r" /C copy a+ b", r" /C copy ..", r" /C move C:\"] {
            assert!(touches(CMD, line, dir).is_err(), "{line}");
        }
        assert!(may_match("037-1", "037-") && may_match("0 3 7 - 1", "037-") && may_match("é", "037-") && !may_match("037", "037-"));
        // NTFS's hashed short names: the first two characters, four hex digits, ~N. A prefix
        // whose third to sixth characters may be such digits may find any name starting with
        // its first two (FS17's 000000C3.hif9 may be 00A3F2~1.HIF); Sims 3's 037- may not.
        assert!(may_match("000000c3.hif9", "00a3") && may_match("000000c3.hif9", "00a3f2") && may_match("000000c3.hif9", "00f"));
        assert!(!may_match("000000c3.hif9", "00a3f2b") && !may_match("000000c3.hif9", "01a3") && !may_match("03abc", "037-") && !may_match("0x1", "0a"));
        let hif = r"C:\ab\2-a\inner_";
        let nz = touches(CMD, r" /C C:\Run\tmp\nz.exe d9 000000C3.unp 000000C3.hif9 000000C3.raw", hif).unwrap();
        assert!(touches(CMD, r" /C del 00a3*", hif).unwrap().conflict(&nz).is_some());
        assert!(touches(CMD, r" /C del 0000*", hif).unwrap().conflict(&touches(CMD, r" /C del 00a3*", hif).unwrap()).is_some(), "one file by two names");
        assert!(step(r" /C del 03ab*").conflict(&c37).is_some());
        assert_eq!(step(r" /C del 03xy*").conflict(&c37), None);
    }

    #[test]
    fn stand_ins_count_while_they_are_there() {
        let dir = tempfile::tempdir().unwrap();
        let (program, tool, map) = (dir.path().join("arc-unpack-tool.exe"), dir.path().join("xx.exe"), dir.path().join("tool-standins.txt"));
        std::fs::write(&program, b"MZ stand-in").unwrap();
        std::fs::copy(&program, &tool).unwrap();
        std::fs::write(&map, format!("{}\txor\t{}\n", tool.display(), dir.path().join("orig").display())).unwrap();
        let with = Some((program.as_path(), map.as_path()));
        assert_eq!(tool_kind(&tool, with), Some(ToolKind::Named(0, Memory::Files)), "Xor 0.2's stand-in");
        assert_eq!(tool_kind(&tool, None), None);
        // Another program put where the stand-in was is told by itself.
        std::fs::write(&tool, b"MZ another tool").unwrap();
        assert_eq!(tool_kind(&tool, with), None);
        assert_eq!(tool_kind(&dir.path().join("gone.exe"), with), None);
    }

    #[test]
    fn tools_are_told_once_per_file() {
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("x.exe");
        std::fs::write(&tool, b"MZ xdelta3").unwrap();
        let (mut known, told) = (HashMap::new(), std::cell::Cell::new(0));
        let kind = |known: &mut HashMap<ToolFile, Option<ToolKind>>| {
            kind_once(known, &tool, |_| {
                told.set(told.get() + 1);
                Some(ToolKind::Named(0, Memory::Files))
            })
        };
        assert_eq!((kind(&mut known), kind(&mut known), told.get()), (Some(ToolKind::Named(0, Memory::Files)), Some(ToolKind::Named(0, Memory::Files)), 1));
        // Another program put at the same path (an archive unpacking over it) is told again.
        std::fs::write(&tool, b"MZ another program").unwrap();
        assert_eq!((kind(&mut known), told.get()), (Some(ToolKind::Named(0, Memory::Files)), 2));
        // Nothing there: no tool, and nothing told.
        std::fs::remove_file(&tool).unwrap();
        assert_eq!((kind(&mut known), told.get()), (None, 2));
    }

    #[test]
    fn programs_cmd_may_find() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("my tool.exe"), b"MZ").unwrap();
        // As named, or with a PATHEXT extension, in the working folder.
        let nothing = |_: &str| false;
        assert!(cmd_may_find("my tool.exe", dir.path(), &nothing));
        assert!(cmd_may_find("my tool", dir.path(), &nothing));
        assert!(!cmd_may_find("del /f /q X.forge", dir.path(), &nothing));
        assert!(!cmd_may_find("other tool", dir.path(), &nothing));
        // One a step in flight may make counts too (its key as steps have it: with the short
        // names %TEMP% may have spelled out, `long_key`).
        let making = Touches { writes: vec![long_key(&dir.path().join("other tool.exe")).unwrap().0], ..Default::default() };
        assert!(cmd_may_find("other tool", dir.path(), &|k: &str| making.may_change(k)));
    }

    /// GetShortPathNameW's form of `p`: its short (8.3) names, where they were made.
    #[cfg(windows)]
    fn short_path_name(p: &Path) -> PathBuf {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let wide: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
        let mut buf = vec![0u16; 1024];
        // SAFETY: `wide` ends with a zero, and the buffer holds `buf.len()` characters.
        let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        assert!(n > 0 && n < buf.len(), "GetShortPathNameW {}: {}", p.display(), std::io::Error::last_os_error());
        PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]))
    }

    #[cfg(windows)]
    #[test]
    fn short_names_are_spelled_out() {
        let tmp = tempfile::tempdir().unwrap();
        // A game folder with spaces in its name, by its long name (%TEMP% may have short ones).
        let long = long_path_name(tmp.path()).unwrap().join("Game Folder With Spaces");
        std::fs::create_dir(&long).unwrap();
        for f in ["data file.forge", "save~old.dat"] {
            std::fs::write(long.join(f), b"x").unwrap();
        }
        let d = long.to_string_lossy().into_owned();
        let tool_line = r"C:\Run\tmp\x.exe -d -s a.forge2 a.forge.x a.forge";
        let x = &format!(" /C {tool_line}");
        // Whatever the volume makes: a long name with a ~ still runs alone (once its file is
        // gone, it may be another one's short name), and so does a short-looking name of
        // nothing, as a file or as a folder.
        assert_eq!(touches(CMD, r" /C del save~old.dat", &d).unwrap_err(), format!(r"{d}\save~old.dat may be a short (8.3) name"));
        assert!(touches(CMD, r" /C del NOTHER~1.FOR", &d).unwrap_err().ends_with("may be a short (8.3) name"));
        assert!(touches(CMD, x, &format!(r"{d}\NOTHER~1")).unwrap_err().ends_with("may be a short (8.3) name"));
        let short = short_path_name(&long);
        if short == long {
            // (Not on GitHub's runners, whose %TEMP% is C:\Users\RUNNER~1\...: there it must
            // run, or this test would pass without testing anything.)
            assert!(std::env::var_os("GITHUB_ACTIONS").is_none(), "no short (8.3) names on the way to {d} on a GitHub runner");
            eprintln!("no short (8.3) names on the way to {d}: the rest is skipped");
            return;
        }
        // Reached through its short names (C:\Users\RUNNER~1\... on GitHub's runners), it runs
        // beside others as by its long name: the same keys, with what was spelled out noted.
        let s = short.to_string_lossy().into_owned();
        let (by_short, by_long) = (touches(CMD, x, &s).unwrap(), touches(CMD, x, &d).unwrap());
        assert_eq!(by_short.writes, by_long.writes);
        assert_eq!((by_short.named.len(), by_long.named.len()), (1, 0));
        assert!(path_key(&long).unwrap().starts_with(&by_short.named[0]));
        assert_eq!(long_key(&short.join(r"new\..\later.dat")).unwrap().0, path_key(&long.join("later.dat")).unwrap(), "a name not there yet stays");
        // What a short name stands for was read now: a step in flight that may delete or rename
        // it, or a folder it is in, sends the step to run alone. One that writes inside it
        // doesn't, nor one told by the long name (it only meets the rename, and waits for it).
        let entry = Path::new(&by_short.named[0]);
        let (name, parent) = (entry.file_name().unwrap().to_string_lossy(), entry.parent().unwrap().to_string_lossy());
        let ren = touches(CMD, &format!(r#" /C ren "{name}" other"#), &parent).unwrap();
        assert!(settled_beside(&by_short, [(5, &ren)]).unwrap_err().starts_with(&format!("step 5 may still delete or rename {name}, ")));
        let rd = touches(CMD, &format!(r#" /C rd /q /s "{parent}""#), r"C:\").unwrap();
        assert!(settled_beside(&by_short, [(6, &rd)]).is_err());
        assert_eq!(settled_beside(&by_short, [(7, &by_long)]), Ok(()));
        assert_eq!(settled_beside(&by_long, [(5, &ren)]), Ok(()));
        assert!(by_long.conflict(&ren).is_some());
        // So does a line that renames it before a command told by its short name; renaming it
        // after is fine.
        let entry = entry.display();
        assert!(touches(CMD, &format!(r#" /C ren "{entry}" other&&{tool_line}"#), &s).unwrap_err().starts_with("an earlier command of its line may delete or rename "));
        assert!(touches(CMD, &format!(r#"{x}&&ren "{entry}" other"#), &s).is_ok());
        // One file by two names: a del through its short name meets a tool given its long one.
        let file = short_path_name(&long.join("data file.forge"));
        let alias = file.file_name().unwrap().to_string_lossy();
        if alias != "data file.forge" {
            let del = touches(CMD, &format!(" /C del {alias}"), &d).unwrap();
            let tool = touches(CMD, r#" /C C:\Run\tmp\x.exe -d -s a b "data file.forge""#, &d).unwrap();
            assert_eq!(del.conflict(&tool), path_key(&long.join("data file.forge")));
            // A copy given only its source's short name makes the long one here, while here that
            // short name may be another file's ("data file two.forge" above the game folder).
            let above = long.parent().unwrap();
            std::fs::write(above.join("data file two.forge"), b"x").unwrap();
            let copy = touches(CMD, &format!(r#" /C copy "Game Folder With Spaces\{alias}""#), &above.to_string_lossy());
            assert!(copy.unwrap_err().contains("short (8.3)"));
        }
    }

    const CMD: &str = r"C:\Windows\system32\cmd.exe";

    #[test]
    fn steps_of_one_tool_run_at_once() {
        // FS17's steps 123 and 124: nz.exe is only read, so they don't meet.
        let dir = r"C:\ab\2-a\inner_";
        let a = touches(CMD, r" /C C:\Run\tmp\nz.exe d9 000000C3.unp 000000C3.hif9 000000C3.raw&&del 000000C3.unp", dir).unwrap();
        let b = touches(CMD, r" /C C:\Run\tmp\nz.exe d9 000000C4.unp 000000C4.hif9 000000C4.raw&&del 000000C4.unp", dir).unwrap();
        assert_eq!(a.reads, [r"c:\run\tmp\nz.exe"]);
        assert_eq!(a.writes, [r"c:\ab\2-a\inner_\000000c3.unp", r"c:\ab\2-a\inner_\000000c3.hif9", r"c:\ab\2-a\inner_\000000c3.raw", r"c:\ab\2-a\inner_\000000c3.unp"]);
        assert_eq!(a.conflict(&b), None);
        // A step that deletes or replaces the program meets every step that runs it, and one
        // that removes the folder meets every step inside it.
        let del = touches(CMD, r" /C del C:\Run\tmp\nz.exe", dir).unwrap();
        assert_eq!(a.conflict(&del).as_deref(), Some(r"c:\run\tmp\nz.exe"));
        assert_eq!(del.conflict(&b).as_deref(), Some(r"c:\run\tmp\nz.exe"));
        let rd = touches(CMD, r" /C rd /q /s C:\Run\tmp", dir).unwrap();
        assert!(rd.conflict(&a).is_some());
        // The program was told by its file now: while a step in flight may still replace it,
        // a step running it runs alone (then it is told again), directly or through cmd.
        let replace = touches(CMD, r" /C copy /y C:\Run\tmp\nz_new.exe C:\Run\tmp\nz.exe", dir).unwrap();
        assert_eq!(a.settled, [r"c:\run\tmp\nz.exe"]);
        assert_eq!(settled_beside(&a, [(122, &replace)]).unwrap_err(), "step 122 may still change nz.exe, which tells what this step touches");
        let direct = touches(r"C:\Run\tmp\nz.exe", " d9 a.unp a.hif9 a.raw", dir).unwrap();
        assert!(settled_beside(&direct, [(122, &replace)]).is_err());
        assert_eq!(settled_beside(&a, [(123, &b)]), Ok(()), "another step of the same tool");
        // A line that replaces the program itself before running it: alone too. Running it and
        // then deleting it is fine.
        assert_eq!(
            touches(CMD, r" /C copy /y C:\Run\tmp\xnew.exe C:\Run\tmp\x.exe&&C:\Run\tmp\x.exe -f -d -s a b c", dir).unwrap_err(),
            "an earlier command of its line may change x.exe, which tells what a later one touches"
        );
        assert!(touches(CMD, r" /C C:\Run\tmp\x.exe -f -d -s a b c&&del C:\Run\tmp\x.exe", dir).is_ok());
        let rd = touches(CMD, r" /C rd /q /s inner_", r"C:\ab\2-a").unwrap();
        assert_eq!(rd.conflict(&a).as_deref(), Some(r"c:\ab\2-a\inner_\000000c3.unp"));
        // Steps naming the same file still meet.
        let c = touches(CMD, r" /C C:\Run\tmp\nz.exe d9 000000C3.unp x.hif9 y.raw", dir).unwrap();
        assert_eq!(a.conflict(&c).as_deref(), Some(r"c:\ab\2-a\inner_\000000c3.unp"));
        // A program not known to touch only its named files never runs beside others.
        assert_eq!(touches(CMD, r" /C C:\Run\tmp\x3.exe a.x3", dir).unwrap_err(), "x3.exe isn't known to touch only the files it is given");
        assert_eq!(steps_list(&[86]), "step 86");
        assert_eq!(steps_list(&[85, 86]), "steps 85, 86");
        // What cmd's builtins really touch: a word starting with - is a file to them; ren's new
        // name is in the old one's folder; del /s reaches into subfolders.
        assert_eq!(touches(CMD, r" /C del /f /q -x.dat", dir).unwrap().writes, [r"c:\ab\2-a\inner_\-x.dat"]);
        assert_eq!(touches(CMD, r" /C ren sub\a.dat b.dat", dir).unwrap().writes, [r"c:\ab\2-a\inner_\sub\a.dat", r"c:\ab\2-a\inner_\b.dat", r"c:\ab\2-a\inner_\sub\b.dat"]);
        assert_eq!(touches(CMD, r" /C del /s /q a.dat", dir).unwrap_err(), "del /s reaches into every subfolder");
        for (cmd, line) in [("del", r" /C del /q/s a.dat"), ("del", r" /C del /f/S/q a.dat"), ("erase", r" /C erase /S a.dat")] {
            assert_eq!(touches(CMD, line, dir).unwrap_err(), format!("{cmd} /s reaches into every subfolder"), "{line}");
        }
        assert_eq!(touches(CMD, r" /C del /f/q a.dat", dir).unwrap().writes, [r"c:\ab\2-a\inner_\a.dat"]);
        assert_eq!(touches(CMD, r" /C del /a:s a.dat", dir).unwrap().writes, [r"c:\ab\2-a\inner_\a.dat"], "system files, not subfolders");
        assert!(touches(CMD, r" /C del sub/a.dat", dir).is_err());
        // , ; and = part names for cmd's builtins (but not for a tool's runtime).
        for line in [r" /C del a,b", r" /C del c;d", r" /C del e=f", r#" /C del "a,b""#, r" /C move x a;b", r" /C copy /b a+b,c d"] {
            assert!(touches(CMD, line, dir).unwrap_err().contains(", ; or ="), "{line}");
        }
        assert_eq!(touches(CMD, r" /C C:\Run\tmp\x.exe -d -s a,b c d", dir).unwrap().writes[0], r"c:\ab\2-a\inner_\a,b");
        assert_eq!(touches(CMD, r" /C copy /b a+b c", dir).unwrap().writes, [r"c:\ab\2-a\inner_\a", r"c:\ab\2-a\inner_\b", r"c:\ab\2-a\inner_\a+b", r"c:\ab\2-a\inner_\c"]);
        // A tool gets the whole word, and its runtime's \" isn't cmd's.
        assert_eq!(touches(CMD, r" /C C:\Run\tmp\x.exe -d -s old+1.dat d n", dir).unwrap().writes, [r"c:\ab\2-a\inner_\old+1.dat", r"c:\ab\2-a\inner_\d", r"c:\ab\2-a\inner_\n"]);
        assert_eq!(touches(r"C:\Run\tmp\x.exe", r#" -d -s "a\" b c"#, dir).unwrap_err(), "a backslash before a quote");
        // An 8.3 name of nothing yet may become another name of a file another step names in
        // full (those that are there are spelled out: `short_names_are_spelled_out`).
        assert_eq!(touches(CMD, r" /C del DATAPC~1.FOR", dir).unwrap_err(), r"C:\ab\2-a\inner_\DATAPC~1.FOR may be a short (8.3) name");
        assert!(touches(CMD, r" /C del x", r"C:\ab\NOGAME~1\Game").is_err());
    }

    #[test]
    fn extracts_of_made_archives_run_beside_others() {
        // Call of Duty: Black Ops: builder.exe makes iw_39.fgpack, which is extracted into main;
        // then builder.exe makes iw_38.fgpack from its own folder.
        let main = Path::new(r"C:\ab\2-a\main");
        let (archive, ini, tool) = (main.join("iw_39.fgpack"), PathBuf::from(r"C:\Run\tmp\arc.ini"), PathBuf::from(r"C:\Run\tmp\cls-lolz.dll"));
        let x = extract_touches(&archive, &ini, std::slice::from_ref(&tool), main, ["zone/english/a.ff", "b.ff"].into_iter()).unwrap();
        assert_eq!(x.reads, [r"c:\ab\2-a\main\iw_39.fgpack", r"c:\run\tmp\arc.ini", r"c:\run\tmp\cls-lolz.dll"]);
        assert_eq!(x.writes, [r"c:\ab\2-a\main\zone\english\a.ff", r"c:\ab\2-a\main\b.ff"]);
        let next = touches(CMD, r" /C C:\Run\tmp\x.exe -f -d -s iw_38.x iw_38.fgpack.x iw_38.fgpack&&del iw_38.x&&rd /q /s iw_38", r"C:\ab\2-a\main").unwrap();
        assert_eq!(x.conflict(&next), None);
        // A step that makes the archive, deletes what it unpacks or its folder, or replaces a
        // codec it runs, meets it.
        let make = touches(CMD, r" /C C:\Run\tmp\x.exe -f -d -s iw_39.x iw_39.fgpack.x iw_39.fgpack", r"C:\ab\2-a\main").unwrap();
        assert_eq!(x.conflict(&make).as_deref(), Some(r"c:\ab\2-a\main\iw_39.fgpack"));
        let del = touches(CMD, r" /C del b.ff", r"C:\ab\2-a\main").unwrap();
        assert_eq!(x.conflict(&del).as_deref(), Some(r"c:\ab\2-a\main\b.ff"));
        let rd = touches(CMD, r" /C rd /q /s zone", r"C:\ab\2-a\main").unwrap();
        assert!(x.conflict(&rd).is_some());
        let codec = touches(CMD, r" /C copy /y C:\Run\tmp\new.dll C:\Run\tmp\cls-lolz.dll", r"C:\ab\2-a").unwrap();
        assert_eq!(x.conflict(&codec).as_deref(), Some(r"c:\run\tmp\cls-lolz.dll"));
        // Another archive unpacking the same file goes after it.
        let y = extract_touches(&main.join("iw_38.fgpack"), &ini, &[], main, ["b.ff"].into_iter()).unwrap();
        assert_eq!(x.conflict(&y).as_deref(), Some(r"c:\ab\2-a\main\b.ff"));
        // A short (8.3) name, or a path that leaves the folder, keeps it alone.
        assert!(extract_touches(&archive, &ini, &[], Path::new(r"C:\ab\NOGAME~1"), ["a"].into_iter()).unwrap_err().contains("short (8.3)"));
        assert!(extract_touches(&archive, &ini, &[], main, ["../x"].into_iter()).is_err());
    }

    #[test]
    fn fsb_steps_run_beside_the_next_files_x2_steps() {
        // SILENT HILL - Townfall's steps 4-7: x2 patches each .fgpack, then fsb rebuilds it.
        // The x2 of the next file meets neither the fsb before it nor that fsb's move, so the
        // fsb steps run side by side; the fsb of a file waits for that file's own x2.
        let dir = r"C:\ab\2-a";
        let x2_01 = touches(CMD, r" /C C:\Run\tmp\x2.exe 01.fgpack 01.fgpack.x2&&del 01.fgpack.x2", dir).unwrap();
        let fsb_01 = touches(CMD, r" /C C:\Run\tmp\fsb.exe 01.fgpack 01.fgpack.fsb&&move 01.fgpack.fsb 01.fgpack", dir).unwrap();
        let x2_02 = touches(CMD, r" /C C:\Run\tmp\x2.exe 02.fgpack 02.fgpack.x2&&del 02.fgpack.x2", dir).unwrap();
        let fsb_02 = touches(CMD, r" /C C:\Run\tmp\fsb.exe 02.fgpack 02.fgpack.fsb&&move 02.fgpack.fsb 02.fgpack", dir).unwrap();
        assert_eq!(x2_02.writes, [r"c:\ab\2-a\02.fgpack", r"c:\ab\2-a\02.fgpack.x2", r"c:\ab\2-a\02.fgpack.x2"]);
        assert_eq!(fsb_01.conflict(&x2_02), None);
        assert_eq!(fsb_01.conflict(&fsb_02), None);
        assert_eq!(x2_01.conflict(&fsb_01).as_deref(), Some(r"c:\ab\2-a\01.fgpack"));
        assert_eq!(x2_02.conflict(&fsb_02).as_deref(), Some(r"c:\ab\2-a\02.fgpack"));
    }

    #[test]
    fn sims3_ealayer3_steps_run_beside_the_next_files() {
        // The Sims 3's steps 36-39: ealayer3 (cls-precomp.dll) encodes each .sns, then x5
        // patches it. The next file's ealayer3 meets neither, so they run side by side; each
        // file's x5 still waits for that file's ealayer3, which it reads (and whose input it
        // makes again after ealayer3's del).
        let dir = r"C:\ab\9-a\temp2";
        let ea_0 = touches(CMD, r" /C C:\Run\tmp\cls-precomp.dll -E 008-0-sns.sns -o 008-0-sns.sns_&&del 008-0-sns.sns", dir).unwrap();
        let x5_0 = touches(CMD, r" /C C:\Run\tmp\x5.exe 008-0-sns.sns_ 008-0-sns.sns.x5 008-0-sns.sns&&del 008-0-sns.sns.x5&&del 008-0-sns.sns_", dir).unwrap();
        let ea_1 = touches(CMD, r" /C C:\Run\tmp\cls-precomp.dll -E 008-1-sns.sns -o 008-1-sns.sns_&&del 008-1-sns.sns", dir).unwrap();
        let x5_1 = touches(CMD, r" /C C:\Run\tmp\x5.exe 008-1-sns.sns_ 008-1-sns.sns.x5 008-1-sns.sns&&del 008-1-sns.sns.x5&&del 008-1-sns.sns_", dir).unwrap();
        // -E and -o are switches; the files are the input and the output, then the del.
        assert_eq!(ea_0.reads, [r"c:\run\tmp\cls-precomp.dll"]);
        assert_eq!(ea_0.writes, [r"c:\ab\9-a\temp2\008-0-sns.sns", r"c:\ab\9-a\temp2\008-0-sns.sns_", r"c:\ab\9-a\temp2\008-0-sns.sns"]);
        assert_eq!(ea_0.conflict(&ea_1), None);
        assert_eq!(x5_0.conflict(&ea_1), None);
        assert_eq!(ea_0.conflict(&x5_1), None);
        assert!(ea_0.conflict(&x5_0).is_some());
        assert!(ea_1.conflict(&x5_1).is_some());
        // A step that names the same file still waits.
        let del = touches(CMD, r" /C del 008-1-sns.sns", dir).unwrap();
        assert_eq!(ea_1.conflict(&del).as_deref(), Some(r"c:\ab\9-a\temp2\008-1-sns.sns"));
    }

    #[test]
    fn mgsv_fgpack2_steps_run_beside_each_other() {
        // MGSV's steps 10-14 (texture0-4) and 216-221 (chunk0-4, data1): `fgpack2 X.inf&&rd /q /s
        // X` packs the files X.inf lists, in folder X, into X.dat. One .inf's step meets no other's;
        // X.dat's x2n step, a step that removes another's folder, and the `del *.inf` after
        // them wait.
        const GIB: u64 = 1 << 30;
        let tmp = tempfile::tempdir().unwrap();
        let long = std::fs::canonicalize(tmp.path()).unwrap();
        let dir = PathBuf::from(long.to_string_lossy().trim_start_matches(r"\\?\"));
        let d = dir.to_string_lossy().into_owned();
        let key = |rel: &str| path_key(&dir.join(rel)).unwrap();
        // An .inf as the QAR tool's unpack writes it: SQAR, its flags and section, then a
        // hash|path line for each file.
        let inf = |name: &str, files: &[(&str, usize)]| {
            let mut s = String::from("SQAR\nflags 800\nunk_section 1\n5c3a2b19\n");
            for (i, (p, n)) in files.iter().enumerate() {
                s += &format!("{:x}|{p} key=0 version=0 compressed=0\n", 0x1f2e_3d4c_5b6a_7900u64 + i as u64);
                let f = dir.join(p);
                std::fs::create_dir_all(f.parent().unwrap()).unwrap();
                std::fs::write(f, vec![0u8; *n]).unwrap();
            }
            std::fs::write(dir.join(name), s).unwrap();
        };
        inf("texture0.inf", &[(r"texture0\Assets\tpp\a.ftexs", 3000), (r"texture0\Assets\tpp\b.ftexs", 500), (r"texture0\5c1f7a.lua", 20)]);
        inf("texture1.inf", &[(r"texture1\Assets\c.ftexs", 700)]);
        inf("chunk0.inf", &[(r"chunk0\x.fpk", 10)]);
        inf("chunk1.inf", &[(r"chunk1\y.fpk", 10)]);
        const TOOL: &str = r"C:\Run\tmp\work\fgpack2.exe";
        let step = |line: &str| touches(CMD, &format!(r" /C {TOOL} {line}"), &d);
        let t0 = step("texture0.inf&&rd /q /s texture0").unwrap();
        let t1 = step("texture1.inf&&rd /q /s texture1").unwrap();
        // It reads its program, the .inf and the folder of the listed files, and writes X.dat
        // (the rd is the line's own).
        assert_eq!(t0.reads, [r"c:\run\tmp\work\fgpack2.exe".to_string(), key("texture0.inf"), key("texture0")]);
        assert_eq!(t0.writes, [key("texture0.dat"), key("texture0")]);
        assert!(t0.settled.contains(&key("texture0.inf")));
        assert_eq!(t0.conflict(&t1), None);
        // A 32-bit program without the large-address flag; on the disk, what the folder holds.
        assert_eq!(step_need(&t0.memory), Some(2 * GIB + STEP_FLOOR));
        assert!(t0.disk.contains(&Disk::Tree(vec![dir.join("texture0")])));
        assert_eq!(tree_bytes(&dir.join("texture0")), 3520);
        assert_eq!(tree_bytes(&dir.join(r"texture0\5c1f7a.lua")), 20);
        // X.dat's patch waits for it, as does a step changing a listed file.
        let x2 = touches(CMD, r" /C C:\Run\tmp\x2.exe texture0.dat texture0.dat.x2", &d).unwrap();
        assert_eq!(t0.conflict(&x2).as_deref(), Some(key("texture0.dat").as_str()));
        let inside = touches(CMD, r" /C C:\Run\tmp\x2.exe texture0\Assets\tpp\a.ftexs a.x2", &d).unwrap();
        assert!(t0.conflict(&inside).is_some());
        // Step 217 also removes chunk0, which step 216 reads: it waits.
        let c0 = step("chunk0.inf&&rd /q /s chunk0").unwrap();
        let c1 = step("chunk1.inf&&rd /q /s chunk1&&rd /q /s chunk0").unwrap();
        assert!(c0.conflict(&c1).is_some());
        assert_eq!(c1.conflict(&t0), None);
        // Step 227's `del ... *.inf` (a wildcard other than name*) runs alone, after them all.
        let del = touches(CMD, r" /C C:\Run\tmp\x2.exe data1.dat data1.dat.x2&&del data1.dat.x2 *.inf", &d);
        assert!(del.unwrap_err().contains("other than name*"));
        // Anything else runs alone: another case of the name (it would unpack), switches, a
        // missing or unknown .inf, a / (it would stay in its folder).
        assert!(step("texture0.INF").unwrap_err().contains("written so"));
        assert!(step("-r texture0.inf").unwrap_err().contains("other than one file"));
        assert!(step("missing.inf").unwrap_err().contains("reading"));
        std::fs::write(dir.join("odd.inf"), "hello\n").unwrap();
        assert!(step("odd.inf").unwrap_err().contains("isn't an .inf"));
        assert!(step("sub/texture0.inf").is_err());
        // In a folder named with a \, it reads and writes there.
        std::fs::create_dir_all(dir.join(r"1\0")).unwrap();
        std::fs::write(dir.join(r"1\0\00.inf"), "QARversion=24\n1a2b|00\\Assets\\x.lua key=0 version=0\n").unwrap();
        let sub = step(r"1\0\00.inf").unwrap();
        assert_eq!(sub.writes, [key(r"1\0\00.dat")]);
        assert_eq!(sub.reads[2], key(r"1\0\00"));
    }

    #[test]
    fn direct_tool_steps_run_beside_others() {
        // AC4's shapes: x.exe through cmd, then a program run directly. A direct step of a tool
        // known to touch only its named files runs beside the others like the cmd form.
        let dir = r"C:\ab\2-a";
        let cmd = touches(CMD, r" /C C:\Run\tmp\x.exe -v -f -d -s DataPC_extra_chr.forge2 DataPC_extra_chr.forge.x DataPC_extra_chr.forge&&del DataPC_extra_chr.forge.x&&del DataPC_extra_chr.forge2", dir).unwrap();
        let direct = touches(r"C:\Run\tmp\x.exe", r" -f -d -s DataPC_CaribbeanSea.forge2 DataPC_CaribbeanSea.forge.x DataPC_CaribbeanSea.forge", dir).unwrap();
        assert_eq!(direct.reads, [r"c:\run\tmp\x.exe"]);
        assert_eq!(direct.writes, [r"c:\ab\2-a\datapc_caribbeansea.forge2", r"c:\ab\2-a\datapc_caribbeansea.forge.x", r"c:\ab\2-a\datapc_caribbeansea.forge"]);
        assert_eq!(cmd.conflict(&direct), None);
        let same = touches(r"C:\Run\tmp\x.exe", r" -f -d -s DataPC_extra_chr.forge2 a.x b", dir).unwrap();
        assert_eq!(cmd.conflict(&same).as_deref(), Some(r"c:\ab\2-a\datapc_extra_chr.forge2"));
        // Mode words are no files (nz.exe's d9), whichever way it runs.
        assert_eq!(touches(r"C:\Run\tmp\nz.exe", " d9 a.unp a.hif9 a.raw", dir).unwrap().writes.len(), 3);
        // A program that isn't known stays alone: AC4's cls-pzlib.dll, a batch file, anything
        // whose own runtime might expand a wildcard.
        assert_eq!(
            touches(r"C:\ab\2-a\cls-pzlib.dll", " DataPC_CaribbeanSea.forge DataPC_CaribbeanSea.forge2", dir).unwrap_err(),
            "cls-pzlib.dll isn't known to touch only the files it is given"
        );
        assert_eq!(touches(r"C:\Run\tmp\work\build01.bat", "", dir).unwrap_err(), "a batch file");
        assert!(touches(r"C:\Run\tmp\x.exe", " -f -d -s *.forge2 a.x b", dir).is_err());
    }
}
