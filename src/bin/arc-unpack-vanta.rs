//! arc-unpack-vanta: arc-unpack's install engine for another program to run (Vanta Deck), with
//! no window or console of its own.
//!
//! - `probe <repack> --target <folder>`: what an install of the repack would be: one JSON object
//!   on stdout. Needs no administrator rights and changes nothing.
//! - `install <repack> <target> --events-file <p> --cancel-file <p> --parent-pid <n>
//!   --parent-start-time <filetime> [--components a,b] [--memory-limit GB] [--heavy-jobs N]`:
//!   installs, run as administrator by the caller (it never asks for rights itself). It reports
//!   through the events file (JSON Lines, `events_jsonl`); the caller asks it to stop by making
//!   the cancel file (only its existence is looked at), and the run stops too when the caller's
//!   process (`--parent-pid`, its creation time as a FILETIME in `--parent-start-time`) is gone.
//!   No uninstaller, shortcuts, Start menu entries or runtimes, and no flags for them.
//!
//! Exit codes: 0 installed; 1 failed; 2 installed with problems; 3 stopped by force after a
//! cancel; 4 cancelled; 5 panic; 10 not run as administrator; 11 the events file couldn't be
//! made; 64 bad command line.
#![cfg_attr(not(test), windows_subsystem = "windows")]

use anyhow::{Context, Result};
use arc_unpack::events::Level;
use arc_unpack::events_jsonl::{Done, EventsFile};
use arc_unpack::install;
use arc_unpack::setup_script as ss;
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// This patch's version, after arc-unpack's own.
const VANTA_PATCH: u32 = 3;
/// How long a cancelled run may take to stop before it is ended.
const CANCEL_GRACE: Duration = Duration::from_secs(30);
/// How often the cancel file and the caller's process are looked at.
const POLL: Duration = Duration::from_millis(250);

const EXIT_FAILED: i32 = 1;
const EXIT_PROBLEMS: i32 = 2;
const EXIT_FORCED: i32 = 3;
const EXIT_CANCELLED: i32 = 4;
const EXIT_PANIC: i32 = 5;
const EXIT_NOT_ELEVATED: i32 = 10;
const EXIT_EVENTS_FILE: i32 = 11;
const EXIT_USAGE: i32 = 64;

fn engine_version() -> String {
    format!("{}+vanta.{VANTA_PATCH}", env!("CARGO_PKG_VERSION"))
}

#[derive(Parser)]
#[command(name = "arc-unpack-vanta", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print what installing the repack would be, as JSON (changes nothing).
    Probe {
        repack: PathBuf,
        #[arg(long)]
        target: PathBuf,
    },
    /// Install, reporting to the events file (run as administrator).
    Install(InstallArgs),
}

#[derive(Args)]
struct InstallArgs {
    repack: PathBuf,
    target: PathBuf,
    #[arg(long)]
    events_file: PathBuf,
    #[arg(long)]
    cancel_file: PathBuf,
    #[arg(long)]
    parent_pid: u32,
    /// The caller's creation time (FILETIME, 100 ns units since 1601), against PID reuse.
    #[arg(long)]
    parent_start_time: u64,
    #[arg(long, value_delimiter = ',')]
    components: Option<Vec<String>>,
    #[arg(long, value_name = "GB", value_parser = clap::value_parser!(u64).range(1..=1024))]
    memory_limit: Option<u64>,
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u64).range(1..=16))]
    heavy_jobs: u64,
}

fn main() {
    arc_unpack::sysdirs::use_windows_comspec();
    // Started by a stand-in for FreeArc's unarc as arc-unpack's program (`install::cli_exe`).
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some(code) = arc_unpack::tools::extract_main(&args) {
        std::process::exit(code);
    }
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            std::process::exit(if e.use_stderr() { EXIT_USAGE } else { 0 });
        }
    };
    let code = match cli.cmd {
        Cmd::Probe { repack, target } => {
            let report = probe(&repack, &target);
            match serde_json::to_string(&report) {
                Ok(json) => {
                    println!("{json}");
                    0
                }
                Err(_) => EXIT_FAILED,
            }
        }
        Cmd::Install(a) => run_install(a),
    };
    std::process::exit(code);
}

// ---------------------------------------------------------------------------------------------
// probe

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct ProbeReport {
    schema: u32,
    engine_version: String,
    /// Whether this engine can install the repack (else the caller runs its installer).
    supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    game: Option<String>,
    inno_version: Option<String>,
    components: Vec<Component>,
    runtimes: Vec<RuntimeStatus>,
    /// Bytes the default selection writes into the target (less what is there already).
    #[serde(skip_serializing_if = "Option::is_none")]
    output_bytes: Option<u64>,
    /// Steps of the installer's script for the default selection.
    steps: usize,
    /// Archives the default selection needs that aren't in the repack folder.
    missing_archives: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Component {
    /// What `--components` takes (lower case).
    name: String,
    description: String,
    default_on: bool,
    /// The part's archive is in the repack folder (false: not downloaded, can't be chosen).
    archive_present: bool,
    /// Part of the base game (always installed).
    base: bool,
    /// One of a group where exactly one is chosen (a language).
    exclusive: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeStatus {
    id: String,
    label: String,
    installed: bool,
}

fn probe(repack: &Path, target: &Path) -> ProbeReport {
    let mut r = ProbeReport { schema: 1, engine_version: engine_version(), ..Default::default() };
    if let Err(e) = probe_into(&mut r, repack, target) {
        r.supported = false;
        r.reason = Some(format!("{e:#}"));
    }
    r
}

fn probe_into(r: &mut ProbeReport, repack: &Path, target: &Path) -> Result<()> {
    let repack = std::path::absolute(repack)?;
    let target = std::path::absolute(target)?;
    let scan = install::scan(&repack, None)?;
    let exe = scan.setup.clone().context("no setup.exe in the repack folder")?;
    let inno = arc_unpack::inno::Setup::open(&exe).context("this setup.exe isn't supported")?;
    r.game = inno.app.display_name();
    r.inno_version = Some(inno.version.clone());
    anyhow::ensure!(!inno.code.is_empty(), "the installer has no install script");
    let script = arc_unpack::pascal::Script::load(&inno.code).context("the installer's script can't be read")?;
    let plan = ss::plan_with(&inno, &script, &exe, &repack, &target, None)?;
    if let Some(e) = &plan.error {
        anyhow::bail!("the installer's script can't be run: {e}");
    }
    let choices = ss::choices(&inno, &plan, &repack);
    let base = ss::base_components(&inno);
    let archives: Vec<PathBuf> = scan.archives.iter().map(|a| a.archive.path.clone()).collect();
    let chosen = choices.iter().filter_map(|c| {
        let selected = with_choice(&always_on(&choices, &base), c);
        ss::plan_with(&inno, &script, &exe, &repack, &target, Some(selected)).ok()
    });
    let unclaimed = ss::unclaimed_archives(&archives, &plan, chosen);
    anyhow::ensure!(unclaimed.is_empty(), "the installer's own window decides about {}", unclaimed.join(", "));
    let missing_parts = not_downloaded(&inno, &script, &exe, &repack, &choices, &base);
    r.components = choices
        .iter()
        .map(|c| Component {
            name: c.name.clone(),
            description: c.label.clone(),
            default_on: c.default && !missing_parts.contains_key(&c.name),
            archive_present: !missing_parts.contains_key(&c.name),
            base: c.fixed || base.contains(&c.name),
            exclusive: c.exclusive,
        })
        .collect();
    r.runtimes = arc_unpack::runtimes::of_repack(&inno, Some(&script), &ss::repack_files(&repack))
        .into_iter()
        .map(|x| RuntimeStatus { id: x.component, label: x.label, installed: x.installed })
        .collect();
    let pf = ss::preflight(&plan, &repack);
    r.output_bytes = Some(install::install_need(&scan, Some(&pf), None, Some(&target)).0);
    r.steps = plan.steps.len();
    r.missing_archives = pf.missing.clone();
    r.supported = true;
    Ok(())
}

/// The components every install has.
fn always_on(choices: &[ss::Choice], base: &BTreeSet<String>) -> BTreeSet<String> {
    choices.iter().filter(|c| c.fixed || base.contains(&c.name)).map(|c| c.name.clone()).collect()
}

/// `selected` with one more component ticked, and its parent.
fn with_choice(selected: &BTreeSet<String>, c: &ss::Choice) -> BTreeSet<String> {
    let mut out = selected.clone();
    out.insert(c.name.clone());
    if let Some((parent, _)) = c.name.rsplit_once('\\') {
        out.insert(parent.to_string());
    }
    out
}

/// The optional parts whose archives aren't in the repack folder (as arc-unpack's window
/// works them out): each part planned on its own on top of the base game.
fn not_downloaded(
    inno: &arc_unpack::inno::Setup,
    script: &arc_unpack::pascal::Script,
    exe: &Path,
    repack: &Path,
    choices: &[ss::Choice],
    base: &BTreeSet<String>,
) -> BTreeMap<String, Vec<String>> {
    let missing = |selected: BTreeSet<String>| -> Vec<String> {
        match ss::plan_with(inno, script, exe, repack, Path::new("C:\\arc-unpack-plan"), Some(selected)) {
            Ok(plan) => ss::preflight(&plan, repack).missing.into_iter().filter(|m| ss::is_optional_archive(m)).collect(),
            Err(_) => Vec::new(),
        }
    };
    let always = always_on(choices, base);
    let before = missing(always.clone());
    let mut out = BTreeMap::new();
    for c in choices.iter().filter(|c| !always.contains(&c.name)) {
        let own: Vec<String> = missing(with_choice(&always, c)).into_iter().filter(|m| !before.contains(m)).collect();
        if !own.is_empty() {
            out.insert(c.name.clone(), own);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// install

/// The events file, for the panic hook.
static EVENTS: OnceLock<Arc<EventsFile>> = OnceLock::new();

fn run_install(a: InstallArgs) -> i32 {
    let started = Instant::now();
    let events = match EventsFile::create(&a.events_file) {
        Ok(f) => Arc::new(f),
        Err(_) => return EXIT_EVENTS_FILE,
    };
    let _ = EVENTS.set(events.clone());
    std::panic::set_hook(Box::new(move |info| {
        if let Some(ev) = EVENTS.get() {
            let error = Some(format!("panic: {info}"));
            ev.done_from_panic(Done { exit_code: EXIT_PANIC, error, secs: started.elapsed().as_secs_f64(), ..Default::default() });
        }
        // A panic ends the run, whichever thread it is on (the job object ends the codecs).
        std::process::exit(EXIT_PANIC);
    }));
    events.hello(&engine_version());
    let finish = |d: Done| -> i32 {
        let code = d.exit_code;
        events.done(Done { secs: started.elapsed().as_secs_f64(), ..d });
        code
    };
    if !arc_unpack::guard::is_elevated() {
        return finish(Done { exit_code: EXIT_NOT_ELEVATED, error: Some("not run as administrator".into()), ..Default::default() });
    }
    // Every codec process started dies with this one, whatever ends it.
    arc_unpack::guard::kill_descendants_on_exit();
    arc_unpack::perf::tune_self();

    let cancel = Arc::new(AtomicBool::new(false));
    let mut watch = Watch::new(a.cancel_file.clone(), a.parent_pid, a.parent_start_time);
    if let Some(why) = watch.poll() {
        events.message(Level::Warn, why);
        return finish(Done { cancelled: true, exit_code: EXIT_CANCELLED, ..Default::default() });
    }
    let finished = Arc::new(AtomicBool::new(false));
    {
        let (events, cancel, finished) = (events.clone(), cancel.clone(), finished.clone());
        std::thread::spawn(move || watcher(watch, &events, &cancel, &finished, started));
    }

    let abs = |p: &PathBuf| std::path::absolute(p).unwrap_or_else(|_| p.clone());
    let opts = install::InstallOptions {
        repack_dir: abs(&a.repack),
        target_dir: abs(&a.target),
        cache_dir: install::default_cache_dir(),
        config: None,
        verify_md5: true,
        jobs: 3,
        heavy_jobs: if a.memory_limit.is_some() { 1 } else { a.heavy_jobs as usize },
        writers: 8,
        overwrite: true,
        stall_timeout: 600,
        tune: true,
        host_dir: std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)).unwrap_or_default(),
        cancel: cancel.clone(),
        skip_verify: Default::default(),
        dry_run: false,
        script: true,
        components: a.components.map(|v| v.into_iter().map(|c| c.trim().to_ascii_lowercase()).filter(|c| !c.is_empty()).collect()),
        runtimes: false,
        memory_limit: a.memory_limit.map(|gb| gb << 30),
        uninstaller: false,
        desktop_shortcut: false,
        start_menu: false,
        only_archives: None,
    };
    let result = install::install(&opts, &events.sink());
    finished.store(true, Ordering::SeqCst);
    let cancelled = cancel.load(Ordering::SeqCst);
    let done = match result {
        Ok(r) => {
            let s = &r.summary;
            for n in &s.notes {
                events.message(Level::Info, &format!("note: {n}"));
            }
            let cancelled = cancelled || s.cancelled;
            let exit_code = if cancelled {
                EXIT_CANCELLED
            } else if s.problems.is_empty() {
                0
            } else {
                EXIT_PROBLEMS
            };
            Done {
                ok: exit_code == 0,
                cancelled,
                exit_code,
                files_ok: s.files_ok,
                files_unverified: s.files_unverified,
                files_md5: r.files_md5 as u64,
                bytes: s.bytes,
                problems: s.problems.clone(),
                problem_count: s.problems.len(),
                ..Default::default()
            }
        }
        Err(e) if cancelled => Done { cancelled: true, exit_code: EXIT_CANCELLED, error: Some(format!("{e:#}")), ..Default::default() },
        Err(e) => Done { exit_code: EXIT_FAILED, error: Some(format!("{e:#}")), ..Default::default() },
    };
    finish(done)
}

/// Every `POLL`: looks for a cancel, writes pending progress, and ends the process if a cancel
/// isn't honoured within `CANCEL_GRACE`.
fn watcher(mut watch: Watch, events: &EventsFile, cancel: &AtomicBool, finished: &AtomicBool, started: Instant) {
    let mut cancelled_at: Option<Instant> = None;
    while !finished.load(Ordering::SeqCst) {
        if cancelled_at.is_none()
            && let Some(why) = watch.poll()
        {
            events.message(Level::Warn, why);
            cancel.store(true, Ordering::SeqCst);
            cancelled_at = Some(Instant::now());
        }
        events.tick();
        if overdue(cancelled_at, Instant::now()) && !finished.load(Ordering::SeqCst) {
            let forced = Done { cancelled: true, forced: true, exit_code: EXIT_FORCED, secs: started.elapsed().as_secs_f64(), ..Default::default() };
            if events.done(forced) {
                std::process::exit(EXIT_FORCED);
            }
            return;
        }
        std::thread::sleep(POLL);
    }
}

/// Whether a run cancelled at `cancelled_at` has had its grace period by `now`.
fn overdue(cancelled_at: Option<Instant>, now: Instant) -> bool {
    cancelled_at.is_some_and(|t| now.saturating_duration_since(t) >= CANCEL_GRACE)
}

/// What asks the run to stop: the cancel file, or the caller's process going away.
struct Watch {
    cancel_file: PathBuf,
    parent: Parent,
}

impl Watch {
    fn new(cancel_file: PathBuf, pid: u32, start_time: u64) -> Self {
        Watch { cancel_file, parent: Parent::open(pid, start_time) }
    }

    /// Why the run should stop, if it should.
    fn poll(&mut self) -> Option<&'static str> {
        if cancel_requested(&self.cancel_file) {
            return Some("cancel requested");
        }
        if !self.parent.alive() {
            return Some("the program that started the install is gone; stopping");
        }
        None
    }
}

/// Whether the cancel file exists. Only its directory entry is looked at (never followed or
/// read): anything at that name is a cancel.
fn cancel_requested(cancel_file: &Path) -> bool {
    std::fs::symlink_metadata(cancel_file).is_ok()
}

/// The caller's process, opened once and checked against its creation time: a handle keeps
/// the process object, so its PID can't be reused while we watch it.
enum Parent {
    Open(ProcessHandle),
    /// It couldn't be opened, or isn't the process that started us (PID reused).
    Gone,
}

impl Parent {
    fn open(pid: u32, start_time: u64) -> Self {
        match ProcessHandle::open(pid) {
            Some(h) if h.creation_time() == Some(start_time) => Parent::Open(h),
            _ => Parent::Gone,
        }
    }

    fn alive(&self) -> bool {
        match self {
            Parent::Open(h) => h.running(),
            Parent::Gone => false,
        }
    }
}

struct ProcessHandle(windows_sys::Win32::Foundation::HANDLE);

// The handle is only waited on and queried.
unsafe impl Send for ProcessHandle {}

impl ProcessHandle {
    fn open(pid: u32) -> Option<Self> {
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE};
        let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        (!h.is_null()).then_some(ProcessHandle(h))
    }

    /// The process's creation time as a FILETIME (100 ns units since 1601).
    fn creation_time(&self) -> Option<u64> {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::GetProcessTimes;
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        let ok = unsafe { GetProcessTimes(self.0, &mut created, &mut exited, &mut kernel, &mut user) } != 0;
        ok.then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }

    /// Not yet exited (a failed wait counts as exited).
    fn running(&self) -> bool {
        use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_TIMEOUT }
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own_start_time() -> u64 {
        ProcessHandle::open(std::process::id()).and_then(|h| h.creation_time()).unwrap()
    }

    #[test]
    fn cancel_file_triggers_by_existence_only() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let flag = dir.path().join("cancel");
        let mut w = Watch::new(flag.clone(), std::process::id(), own_start_time());
        assert_eq!(w.poll(), None);
        // Empty, unreadable or a directory: any entry at that name is a cancel.
        std::fs::create_dir(&flag)?;
        assert_eq!(w.poll(), Some("cancel requested"));
        std::fs::remove_dir(&flag)?;
        assert_eq!(w.poll(), None);
        std::fs::write(&flag, b"")?;
        assert_eq!(w.poll(), Some("cancel requested"));
        Ok(())
    }

    #[test]
    fn a_dangling_link_is_a_cancel_too() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let flag = dir.path().join("cancel");
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&flag).arg(dir.path().join("nowhere")).output()?;
        assert!(made.status.success());
        assert!(cancel_requested(&flag));
        Ok(())
    }

    #[test]
    fn the_parent_must_be_the_same_live_process() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let flag = dir.path().join("cancel");
        let me = std::process::id();
        // This process, with its real creation time: running.
        assert_eq!(Watch::new(flag.clone(), me, own_start_time()).poll(), None);
        // The same PID with another creation time (a reused PID): stop.
        assert!(Watch::new(flag.clone(), me, own_start_time() + 1).poll().is_some());
        // A PID that can't be opened: stop.
        assert!(Watch::new(flag.clone(), 0, 0).poll().is_some());
        // A process that exits while watched: stop.
        let mut child = std::process::Command::new("cmd").args(["/c", "ping -n 3 127.0.0.1 >nul"]).spawn()?;
        let start = ProcessHandle::open(child.id()).and_then(|h| h.creation_time()).unwrap();
        let mut w = Watch::new(flag, child.id(), start);
        assert_eq!(w.poll(), None);
        child.wait()?;
        assert!(w.poll().is_some());
        Ok(())
    }

    #[test]
    fn cancel_grace_period() {
        let t = Instant::now();
        assert!(!overdue(None, t + Duration::from_secs(100)));
        assert!(!overdue(Some(t), t + Duration::from_secs(29)));
        assert!(overdue(Some(t), t + CANCEL_GRACE));
    }

    #[test]
    fn install_has_no_flags_for_system_changes() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let install = cmd.find_subcommand("install").unwrap();
        let flags: Vec<String> = install.get_arguments().filter_map(|a| a.get_long().map(str::to_string)).collect();
        for banned in ["runtimes", "shortcuts", "no-uninstaller", "uninstaller", "start-menu", "keep-open", "no-elevate", "config", "archives"] {
            assert!(!flags.iter().any(|f| f == banned), "--{banned} must not exist");
        }
        Cli::command().debug_assert();
    }

    #[test]
    fn install_requires_the_channel_and_parent() {
        let base = ["arc-unpack-vanta", "install", r"D:\r", r"C:\g"];
        assert!(Cli::try_parse_from(base).is_err());
        let full = [
            &base[..],
            &["--events-file", r"C:\run\e.jsonl", "--cancel-file", r"C:\run\cancel", "--parent-pid", "4", "--parent-start-time", "1"],
        ]
        .concat();
        assert!(Cli::try_parse_from(&full).is_ok());
        assert!(Cli::try_parse_from([&full[..], &["--memory-limit", "0"]].concat()).is_err());
        assert!(Cli::try_parse_from([&full[..], &["--components", "text,local\\eng", "--memory-limit", "8", "--heavy-jobs", "1"]].concat()).is_ok());
    }
}
