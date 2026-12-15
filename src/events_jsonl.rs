//! A listener (`Sink`) that writes the engine's events to a JSON Lines file, for a program that
//! runs `arc-unpack-vanta install` elevated and can't read its output any other way (a UAC
//! launch passes no standard handles). Each line is a whole JSON object with `v` (format
//! version), `seq` (1, 2, ... in file order), `t` (milliseconds since the file was made) and
//! `kind`:
//!
//! - `hello`: first line: `pid`, `engine` (version).
//! - `progress`: a snapshot of the whole install, at most one every 250 ms (and the last state
//!   right before `done`): `phase` (as the
//!   engine words it), `phaseId` (a fixed word for it), `stepIndex`/`stepTotal`, `stepKind`
//!   (`extract` | `run` | `other`), `stepFile`, `inDone`/`inTotal` (compressed bytes),
//!   `outDone`/`outTotal` (decoded bytes), `jobs` (running), `retries`.
//! - `message`: `level` (`info` | `warn` | `error`), `text` (at most 500 characters).
//! - `done`: always the last line, whatever ends the run (an error, a panic, a forced stop).
//!
//! The file is made with CREATE_NEW and its real path checked through the handle, so that a
//! junction or link planted by another program can't redirect what an elevated process writes.
//! It is shared for reading only, so no other program writes into it while the run lasts; the
//! handle also has DELETE access (to delete a redirected file), so a reader must share reading,
//! writing and deleting (Rust's `File::open` does; .NET needs `FileShare.ReadWrite | Delete`).

use crate::events::{Event, Level, Sink};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The line format's version (`v`).
pub const FORMAT: u32 = 1;
/// Progress snapshots are written at most this often.
pub const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);
/// Longest `message` text, in characters.
pub const MAX_TEXT: usize = 500;
/// At most this many `message` lines per run (an install logs a few hundred).
pub const MAX_MESSAGES: usize = 5000;
/// At most this many problems in `done`.
pub const MAX_PROBLEMS: usize = 50;

/// What a script step does, from its label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StepKind {
    Extract,
    Run,
    Other,
}

/// A step's kind and the file it works on, from the label `install.rs` gives it ("Unpacking
/// fg-02.bin", "Running the repack's tools (x5.exe)", "Copying files") or from its log line
/// ("extract C:\r\fg-02.bin -> C:\g", "run build01.bat (in C:\g)").
pub fn parse_step(label: &str) -> (StepKind, Option<String>) {
    let label = label.trim();
    let file_name = |p: &str| -> Option<String> {
        let p = p.trim().trim_matches('"');
        let name = p.rsplit(['\\', '/']).next().unwrap_or(p).trim();
        (!name.is_empty()).then(|| name.to_string())
    };
    if let Some(rest) = label.strip_prefix("Unpacking ") {
        return (StepKind::Extract, file_name(rest));
    }
    if let Some(rest) = label.strip_prefix("Running the repack's tools (") {
        return (StepKind::Run, file_name(rest.strip_suffix(')').unwrap_or(rest)));
    }
    // The log line forms: "extract <archive>[ [base]] -> <out>", "unrar <archive> -> <out>",
    // "un7z <archive> -> <out>", "run <program><args> (in <dir>[, without waiting])".
    for verb in ["extract ", "unrar ", "un7z "] {
        if let Some(rest) = label.strip_prefix(verb)
            && let Some((archive, _)) = rest.split_once(" -> ")
        {
            let archive = match archive.rsplit_once(" [") {
                Some((a, base)) if base.ends_with(']') => a,
                _ => archive,
            };
            return (StepKind::Extract, file_name(archive));
        }
    }
    if let Some(rest) = label.strip_prefix("run ") {
        let program = rest.rsplit_once(" (in ").map_or(rest, |(p, _)| p);
        // The program's name runs up to its extension; arguments follow it directly.
        let lower = program.to_ascii_lowercase();
        let end = [".exe", ".bat", ".cmd", ".com"].iter().filter_map(|x| lower.find(x).map(|i| i + x.len())).min();
        let program = end.map_or(program, |e| &program[..e]);
        return (StepKind::Run, file_name(program));
    }
    (StepKind::Other, None)
}

/// A fixed word for the engine's phase names, for a program that shows them in its own words.
pub fn phase_id(name: &str) -> &'static str {
    match name {
        "Scanning" => "scanning",
        "Preparing codecs" | "Extracting codec tools" | "Setting aside installer scripts" => "preparing",
        "Verifying archives" => "verifying",
        "Installing game files" | "Installing" => "installing",
        "Checking files" => "checking",
        "Installing runtimes" => "runtimes",
        "Done" => "done",
        "Cancelled" => "cancelled",
        _ => "other",
    }
}

/// Whether an engine warning means an archive is being extracted again (a retry).
pub fn is_retry(level: Level, text: &str) -> bool {
    level == Level::Warn && text.contains("extracting again")
}

/// At most `max` characters of `text`.
pub fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((i, _)) => text[..i].to_string(),
        None => text.to_string(),
    }
}

/// The install's state as the `progress` line gives it.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub phase: String,
    pub phase_id: &'static str,
    pub step_index: usize,
    pub step_total: usize,
    pub step_kind: Option<StepKind>,
    pub step_file: Option<String>,
    pub in_done: u64,
    pub in_total: u64,
    pub out_done: u64,
    pub out_total: u64,
    pub jobs: usize,
    pub retries: u64,
}

/// What the `done` line reports. `retries` is filled in by the writer.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Done {
    pub ok: bool,
    pub cancelled: bool,
    /// The run didn't stop within the grace period after cancelling and was ended.
    pub forced: bool,
    pub exit_code: i32,
    pub files_ok: u64,
    pub files_unverified: u64,
    pub files_md5: u64,
    pub bytes: u64,
    pub retries: u64,
    /// The first `MAX_PROBLEMS` problems; `problem_count` has them all.
    pub problems: Vec<String>,
    pub problem_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub secs: f64,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
enum Body<'a> {
    Hello { pid: u32, engine: &'a str },
    Progress(&'a Snapshot),
    Message { level: &'static str, text: String },
    Done(&'a Done),
}

#[derive(Serialize)]
struct Line<'a> {
    v: u32,
    seq: u64,
    t: u64,
    #[serde(flatten)]
    body: Body<'a>,
}

#[derive(Default)]
struct Job {
    compressed: u64,
    output: u64,
    in_seen: u64,
    out_seen: u64,
}

struct Inner {
    out: Box<dyn Write + Send>,
    seq: u64,
    snap: Snapshot,
    /// The overall totals came from a `Total` event: later `Plan` events are part of them.
    fixed_total: bool,
    jobs: HashMap<usize, Job>,
    dirty: bool,
    last_progress: Option<Instant>,
    messages: usize,
}

/// The JSONL writer. Shared between the engine's threads (as a `Sink`), the watcher thread
/// (`tick`, a forced `done`) and the panic hook.
pub struct EventsFile {
    inner: Mutex<Inner>,
    started: Instant,
    /// Set once `done` is written: nothing is written after it.
    finished: AtomicBool,
}

impl EventsFile {
    /// Makes the events file at `path` (which must not exist) and checks where it really is.
    pub fn create(path: &Path) -> Result<Self> {
        Ok(Self::from_writer(Box::new(create_new_checked(path)?)))
    }

    pub fn from_writer(out: Box<dyn Write + Send>) -> Self {
        EventsFile {
            inner: Mutex::new(Inner {
                out,
                seq: 0,
                snap: Snapshot { phase_id: "other", ..Default::default() },
                fixed_total: false,
                jobs: HashMap::new(),
                dirty: false,
                last_progress: None,
                messages: 0,
            }),
            started: Instant::now(),
            finished: AtomicBool::new(false),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Writes one line (one write call, so a reader sees whole lines or a partial last one).
    fn write(&self, inner: &mut Inner, body: Body) {
        if self.finished.load(Ordering::SeqCst) {
            return;
        }
        inner.seq += 1;
        let line = Line { v: FORMAT, seq: inner.seq, t: self.started.elapsed().as_millis() as u64, body };
        if let Ok(mut text) = serde_json::to_string(&line) {
            text.push('\n');
            let _ = inner.out.write_all(text.as_bytes());
            let _ = inner.out.flush();
        }
    }

    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::SeqCst)
    }

    pub fn hello(&self, engine: &str) {
        let mut inner = self.lock();
        self.write(&mut inner, Body::Hello { pid: std::process::id(), engine });
    }

    pub fn message(&self, level: Level, text: &str) {
        let mut inner = self.lock();
        self.message_locked(&mut inner, level, text);
    }

    fn message_locked(&self, inner: &mut Inner, level: Level, text: &str) {
        if is_retry(level, text) {
            inner.snap.retries += 1;
            inner.dirty = true;
        }
        if inner.messages >= MAX_MESSAGES {
            return;
        }
        inner.messages += 1;
        let text = if inner.messages == MAX_MESSAGES { "(more messages left out)".to_string() } else { clip(text, MAX_TEXT) };
        let level = match level {
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
        };
        self.write(inner, Body::Message { level, text });
    }

    /// Takes in an engine event: messages are written at once, everything else updates the
    /// snapshot, written when `PROGRESS_INTERVAL` has passed since the last one.
    pub fn handle(&self, e: Event) {
        self.handle_inner(e, None);
    }

    /// `handle` at a given time (tests).
    pub fn handle_at(&self, e: Event, now: Instant) {
        self.handle_inner(e, Some(now));
    }

    fn handle_inner(&self, e: Event, at: Option<Instant>) {
        let mut inner = self.lock();
        let inner = &mut *inner;
        // The time is read with the lock held: read before it, a thread that waited for the
        // lock would record a time older than the line it writes, and let the next one through
        // early.
        let now = at.unwrap_or_else(Instant::now);
        match e {
            Event::Message { level, text } => return self.message_locked(inner, level, &text),
            Event::Phase { name } => {
                inner.snap.phase_id = phase_id(&name);
                inner.snap.phase = name;
                inner.snap.in_done = 0;
                inner.snap.in_total = 0;
                inner.snap.out_done = 0;
                inner.snap.out_total = 0;
                inner.fixed_total = false;
                inner.jobs.clear();
            }
            Event::Total { compressed, output } => {
                inner.snap.in_done = 0;
                inner.snap.out_done = 0;
                inner.snap.in_total = compressed;
                inner.snap.out_total = output;
                inner.fixed_total = true;
            }
            Event::Plan { compressed, output, .. } => {
                if !inner.fixed_total {
                    inner.snap.in_total += compressed;
                    inner.snap.out_total += output;
                }
            }
            Event::JobStarted { id, compressed, output, .. } => {
                inner.jobs.insert(id, Job { compressed, output, ..Default::default() });
            }
            Event::JobProgress { id, done } => {
                if let Some(j) = inner.jobs.get_mut(&id)
                    && done > j.in_seen
                {
                    inner.snap.in_done += done - j.in_seen;
                    j.in_seen = done;
                }
            }
            Event::JobOutput { id, done } => {
                if let Some(j) = inner.jobs.get_mut(&id)
                    && done > j.out_seen
                {
                    inner.snap.out_done += done - j.out_seen;
                    j.out_seen = done;
                }
            }
            Event::JobFinished { id, error, .. } => {
                // A finished job counts whole (some decoders report little progress).
                if let Some(j) = inner.jobs.remove(&id)
                    && error.is_none()
                {
                    inner.snap.in_done += j.compressed.saturating_sub(j.in_seen);
                    inner.snap.out_done += j.output.saturating_sub(j.out_seen);
                }
            }
            Event::Step { index, total, label } => {
                let (kind, file) = parse_step(&label);
                inner.snap.step_index = index;
                inner.snap.step_total = total;
                inner.snap.step_kind = Some(kind);
                inner.snap.step_file = file;
            }
        }
        inner.snap.jobs = inner.jobs.len();
        inner.dirty = true;
        self.progress_locked(inner, now);
    }

    /// Writes the snapshot if it changed and the interval has passed (the watcher calls this
    /// every 250 ms, so the last change is never held back for long).
    pub fn tick(&self) {
        let mut inner = self.lock();
        self.progress_locked(&mut inner, Instant::now());
    }

    /// `tick` at a given time (tests).
    pub fn tick_at(&self, now: Instant) {
        let mut inner = self.lock();
        self.progress_locked(&mut inner, now);
    }

    fn progress_locked(&self, inner: &mut Inner, now: Instant) {
        let due = inner.last_progress.is_none_or(|last| now.saturating_duration_since(last) >= PROGRESS_INTERVAL);
        if !inner.dirty || !due {
            return;
        }
        inner.dirty = false;
        inner.last_progress = Some(now);
        let mut snap = inner.snap.clone();
        if snap.in_total > 0 {
            snap.in_done = snap.in_done.min(snap.in_total);
        }
        if snap.out_total > 0 {
            snap.out_done = snap.out_done.min(snap.out_total);
        }
        self.write(inner, Body::Progress(&snap));
    }

    /// Archives extracted again so far.
    pub fn retries(&self) -> u64 {
        self.lock().snap.retries
    }

    /// Writes the `done` line, unless one was written already. Returns whether it wrote it.
    pub fn done(&self, d: Done) -> bool {
        let mut inner = self.lock();
        self.done_locked(&mut inner, d)
    }

    fn done_locked(&self, inner: &mut Inner, mut d: Done) -> bool {
        if self.finished.load(Ordering::SeqCst) {
            return false;
        }
        // The last state first, so a reader sees where the run ended.
        inner.last_progress = None;
        self.progress_locked(inner, Instant::now());
        d.retries = inner.snap.retries;
        d.problem_count = d.problem_count.max(d.problems.len());
        d.problems = d.problems.iter().take(MAX_PROBLEMS).map(|p| clip(p, MAX_TEXT)).collect();
        d.error = d.error.map(|e| clip(&e, MAX_TEXT));
        self.write(inner, Body::Done(&d));
        self.finished.store(true, Ordering::SeqCst);
        true
    }

    /// `done` from the panic hook: the panicking thread may hold the lock (then it waits up to
    /// a second for it, and gives up rather than deadlock).
    pub fn done_from_panic(&self, d: Done) -> bool {
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match self.inner.try_lock() {
                Ok(mut inner) => return self.done_locked(&mut inner, d),
                Err(std::sync::TryLockError::Poisoned(p)) => return self.done_locked(&mut p.into_inner(), d),
                Err(std::sync::TryLockError::WouldBlock) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                Err(std::sync::TryLockError::WouldBlock) => return false,
            }
        }
    }

    pub fn sink(self: &Arc<Self>) -> Sink {
        let me = self.clone();
        Arc::new(move |e| me.handle(e))
    }
}

/// Opens `path` as a new file (CREATE_NEW: never an existing file or link), shared for reading
/// only, then checks through the handle that it is where `path` says, with one name: a
/// junction or symbolic link anywhere on the way, or a second hard link, and the file is
/// deleted again and this fails.
#[cfg(windows)]
pub fn create_new_checked(path: &Path) -> Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_DISPOSITION_INFO, FILE_GENERIC_WRITE, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
        FileDispositionInfo, GetFileInformationByHandle, GetFinalPathNameByHandleW, SetFileInformationByHandle, VOLUME_NAME_DOS,
    };
    anyhow::ensure!(path.is_absolute(), "the events file must be given as an absolute path: {}", path.display());
    let wanted = std::path::absolute(path)?;
    // Where the file will be, as GetFinalPathNameByHandleW names it: the folder's 8.3 short
    // names (C:\Users\RUNNER~1\...) in their long form. Only names are expanded, links are
    // not followed (as std::fs::canonicalize would): a junction on the way still differs.
    let name = wanted.file_name().context("the events file has no file name")?;
    let parent = wanted.parent().context("the events file has no folder")?;
    let expected = long_path(parent)?.join(name);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(FILE_GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ)
        .open(&wanted)
        .with_context(|| format!("create {}", wanted.display()))?;
    let h = file.as_raw_handle() as HANDLE;
    let checked = (|| -> Result<()> {
        let mut buf = vec![0u16; 1024];
        let mut n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
        if n > buf.len() {
            buf.resize(n, 0);
            n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
        }
        anyhow::ensure!(n > 0 && n <= buf.len(), "can't read where the events file is: {}", std::io::Error::last_os_error());
        let real = String::from_utf16_lossy(&buf[..n]);
        if !same_path(&real, &expected.to_string_lossy()) {
            bail!("the events file is at {real}, not {} (a link on the way?)", expected.display());
        }
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        anyhow::ensure!(unsafe { GetFileInformationByHandle(h, &mut info) } != 0, "can't read the events file: {}", std::io::Error::last_os_error());
        anyhow::ensure!(info.nNumberOfLinks == 1, "the events file has {} names", info.nNumberOfLinks);
        Ok(())
    })();
    if let Err(e) = checked {
        // Delete it through the handle: the name may lead somewhere else.
        let del = FILE_DISPOSITION_INFO { DeleteFile: true };
        unsafe {
            SetFileInformationByHandle(h, FileDispositionInfo, &del as *const _ as *const core::ffi::c_void, size_of::<FILE_DISPOSITION_INFO>() as u32);
        }
        return Err(e);
    }
    Ok(file)
}

/// `p` (an existing path) with each 8.3 short name in it replaced by its long name. Junctions
/// and symbolic links on the way are kept as they are, not followed.
#[cfg(windows)]
fn long_path(p: &Path) -> Result<std::path::PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;
    let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut buf = vec![0u16; 512];
    loop {
        // The length written (without the NUL), or the size needed (with it) when too small.
        let n = unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        anyhow::ensure!(n > 0, "read the long name of {}: {}", p.display(), std::io::Error::last_os_error());
        if n < buf.len() {
            buf.truncate(n);
            return Ok(std::ffi::OsString::from_wide(&buf).into());
        }
        buf.resize(n, 0);
    }
}

#[cfg(not(windows))]
pub fn create_new_checked(path: &Path) -> Result<std::fs::File> {
    Ok(std::fs::OpenOptions::new().write(true).create_new(true).open(path)?)
}

/// Whether a path from `GetFinalPathNameByHandleW` (`\\?\C:\...`, `\\?\UNC\server\...`) names
/// `wanted` (an absolute path), ignoring case as Windows does.
pub fn same_path(real: &str, wanted: &str) -> bool {
    let strip = |p: &str| -> String {
        let p = if let Some(unc) = p.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{unc}")
        } else {
            p.strip_prefix(r"\\?\").unwrap_or(p).to_string()
        };
        p.replace('/', "\\").trim_end_matches('\\').to_uppercase()
    };
    strip(real) == strip(wanted)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer whose lines the test can read back.
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);

    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Buf {
        fn lines(&self) -> Vec<serde_json::Value> {
            let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
            text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
        }
    }

    fn writer() -> (EventsFile, Buf) {
        let buf = Buf::default();
        (EventsFile::from_writer(Box::new(buf.clone())), buf)
    }

    #[test]
    fn step_labels_give_kind_and_file() {
        use StepKind::*;
        assert_eq!(parse_step("Unpacking fg-02.bin"), (Extract, Some("fg-02.bin".into())));
        assert_eq!(parse_step("Running the repack's tools (x5.exe)"), (Run, Some("x5.exe".into())));
        assert_eq!(parse_step("Running the repack's tools (restore-duplicates.bat)"), (Run, Some("restore-duplicates.bat".into())));
        assert_eq!(parse_step("Copying files"), (Other, None));
        assert_eq!(parse_step("Finishing up files"), (Other, None));
        // The log line forms.
        assert_eq!(parse_step(r"extract D:\Games\Silksong\fg-01.bin -> C:\Games\Silksong"), (Extract, Some("fg-01.bin".into())));
        assert_eq!(parse_step(r"extract D:\r\fg-selective-english.bin [data] -> C:\g"), (Extract, Some("fg-selective-english.bin".into())));
        assert_eq!(parse_step(r"unrar C:\g\inner.rar -> C:\g"), (Extract, Some("inner.rar".into())));
        assert_eq!(parse_step(r"un7z C:\g\inner.pack -> C:\g"), (Extract, Some("inner.pack".into())));
        assert_eq!(parse_step(r"run build01.bat (in C:\Games\Watch Dogs\temp)"), (Run, Some("build01.bat".into())));
        assert_eq!(parse_step(r"run x5.exe -d -t8 data.x5 (in C:\g, without waiting)"), (Run, Some("x5.exe".into())));
        assert_eq!(parse_step("something new"), (Other, None));
        assert_eq!(parse_step("Unpacking "), (Other, None));
    }

    #[test]
    fn phases_have_fixed_words() {
        assert_eq!(phase_id("Verifying archives"), "verifying");
        assert_eq!(phase_id("Installing game files"), "installing");
        assert_eq!(phase_id("Installing"), "installing");
        assert_eq!(phase_id("Checking files"), "checking");
        assert_eq!(phase_id("Extracting codec tools"), "preparing");
        assert_eq!(phase_id("Something else"), "other");
    }

    #[test]
    fn clip_counts_characters() {
        assert_eq!(clip("abc", 5), "abc");
        assert_eq!(clip("çğüşöı", 3), "çğü");
        assert_eq!(clip(&"x".repeat(600), MAX_TEXT).len(), MAX_TEXT);
    }

    #[test]
    fn progress_is_throttled_to_one_snapshot_per_interval() {
        let (w, buf) = writer();
        let t0 = Instant::now();
        w.handle_at(Event::Phase { name: "Installing".into() }, t0);
        w.handle_at(Event::Total { compressed: 1000, output: 4000 }, t0);
        w.handle_at(Event::JobStarted { id: 1, label: "fg-01.bin".into(), method: "lzma".into(), compressed: 1000, output: 4000 }, t0);
        for i in 1..=100u64 {
            w.handle_at(Event::JobProgress { id: 1, done: i * 5 }, t0 + Duration::from_millis(i));
        }
        // Only the first event got a line: the rest fell within 250 ms of it.
        assert_eq!(buf.lines().len(), 1);
        // The watcher's tick writes the latest state once the interval is over...
        w.tick_at(t0 + Duration::from_millis(100));
        assert_eq!(buf.lines().len(), 1);
        w.tick_at(t0 + PROGRESS_INTERVAL);
        let lines = buf.lines();
        assert_eq!(lines.len(), 2);
        let p = &lines[1];
        assert_eq!(p["kind"], "progress");
        assert_eq!(p["phaseId"], "installing");
        assert_eq!(p["inDone"], 500);
        assert_eq!(p["inTotal"], 1000);
        assert_eq!(p["jobs"], 1);
        // ...and nothing when nothing changed.
        w.tick_at(t0 + Duration::from_secs(5));
        assert_eq!(buf.lines().len(), 2);
        // A finished job counts whole.
        w.handle_at(
            Event::JobFinished { id: 1, label: "fg-01.bin".into(), files: 3, output: 4000, secs: 1.0, codecs: vec![], error: None },
            t0 + Duration::from_secs(6),
        );
        let last = buf.lines().pop().unwrap();
        assert_eq!((last["inDone"].as_u64(), last["outDone"].as_u64(), last["jobs"].as_u64()), (Some(1000), Some(4000), Some(0)));
    }

    #[test]
    fn progress_lines_are_spaced_under_contention() {
        let (w, buf) = writer();
        let w = Arc::new(w);
        let sink = w.sink();
        sink(Event::Total { compressed: u64::MAX, output: 0 });
        let threads: Vec<_> = (0..8)
            .map(|id| {
                let sink = sink.clone();
                std::thread::spawn(move || {
                    sink(Event::JobStarted { id, label: String::new(), method: String::new(), compressed: 1 << 40, output: 0 });
                    let until = Instant::now() + Duration::from_millis(1200);
                    let mut done = 0;
                    while Instant::now() < until {
                        done += 1;
                        sink(Event::JobProgress { id, done });
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let t: Vec<u64> = buf.lines().iter().filter(|l| l["kind"] == "progress").map(|l| l["t"].as_u64().unwrap()).collect();
        assert!(t.len() >= 3, "{t:?}");
        // (`t` is whole milliseconds, the interval is measured finer.)
        assert!(t.windows(2).all(|p| p[1] - p[0] >= PROGRESS_INTERVAL.as_millis() as u64 - 1), "{t:?}");
    }

    #[test]
    fn steps_messages_and_retries() {
        let (w, buf) = writer();
        let t0 = Instant::now();
        w.handle_at(Event::Step { index: 3, total: 11, label: "Unpacking fg-02.bin".into() }, t0);
        w.handle_at(Event::Message { level: Level::Warn, text: r"early extraction of C:\r\fg-02.bin failed (broken compressed data); extracting again".into() }, t0);
        w.handle_at(Event::Message { level: Level::Info, text: "x".repeat(2000) }, t0);
        w.tick_at(t0 + PROGRESS_INTERVAL);
        let lines = buf.lines();
        assert_eq!(lines[0]["kind"], "progress");
        assert_eq!(lines[0]["stepKind"], "extract");
        assert_eq!(lines[0]["stepFile"], "fg-02.bin");
        assert_eq!(lines[0]["stepIndex"], 3);
        assert_eq!(lines[1]["kind"], "message");
        assert_eq!(lines[1]["level"], "warn");
        assert_eq!(lines[2]["text"].as_str().unwrap().chars().count(), MAX_TEXT);
        assert_eq!(lines[3]["retries"], 1);
        assert_eq!(w.retries(), 1);
    }

    #[test]
    fn every_line_has_version_seq_and_time_and_done_is_last() {
        let (w, buf) = writer();
        w.hello("1.0.16-dev+vanta.1");
        w.handle(Event::Phase { name: "Scanning".into() });
        w.message(Level::Info, "hi");
        assert!(w.done(Done { ok: true, exit_code: 0, problems: vec!["p".into(); 80], ..Default::default() }));
        // Nothing after done: a second done, events, messages, ticks.
        assert!(!w.done(Done { ok: false, ..Default::default() }));
        assert!(!w.done_from_panic(Done::default()));
        w.handle(Event::Phase { name: "Done".into() });
        w.message(Level::Error, "late");
        w.tick_at(Instant::now() + Duration::from_secs(10));
        let lines = buf.lines();
        for (i, l) in lines.iter().enumerate() {
            assert_eq!(l["v"], FORMAT);
            assert_eq!(l["seq"], i as u64 + 1);
            assert!(l["t"].is_u64());
        }
        assert_eq!(lines[0]["kind"], "hello");
        assert!(lines[0]["pid"].is_u64());
        let done = lines.last().unwrap();
        assert_eq!(done["kind"], "done");
        assert_eq!(done["ok"], true);
        assert_eq!(done["problems"].as_array().unwrap().len(), MAX_PROBLEMS);
        assert_eq!(done["problemCount"], 80);
        assert!(done.get("error").is_none());
        assert!(w.is_finished());
        assert_eq!(lines.iter().filter(|l| l["kind"] == "done").count(), 1);
    }

    #[test]
    fn done_writes_the_pending_snapshot_first() {
        let (w, buf) = writer();
        let t0 = Instant::now();
        w.handle_at(Event::Phase { name: "Installing".into() }, t0);
        w.handle_at(Event::Step { index: 7, total: 9, label: "Copying files".into() }, t0 + Duration::from_millis(10));
        w.done(Done { cancelled: true, exit_code: 4, ..Default::default() });
        let lines = buf.lines();
        let n = lines.len();
        assert_eq!(lines[n - 2]["stepIndex"], 7);
        assert_eq!(lines[n - 1]["cancelled"], true);
    }

    #[test]
    fn done_from_panic_does_not_wait_forever_for_a_held_lock() {
        let (w, buf) = writer();
        let held = w.inner.lock().unwrap();
        let started = Instant::now();
        assert!(!w.done_from_panic(Done::default()));
        assert!(started.elapsed() < Duration::from_secs(3));
        drop(held);
        assert!(w.done_from_panic(Done { error: Some("panic: boom".into()), exit_code: 5, ..Default::default() }));
        assert_eq!(buf.lines().last().unwrap()["error"], "panic: boom");
    }

    #[test]
    fn same_path_ignores_prefix_case_and_separators() {
        assert!(same_path(r"\\?\C:\Users\Mert\AppData\run\events.jsonl", r"c:\users\mert\appdata\run\events.jsonl"));
        assert!(same_path(r"\\?\UNC\server\share\e.jsonl", r"\\server\share\e.jsonl"));
        assert!(same_path(r"\\?\C:\a\b", "C:/a/b"));
        assert!(!same_path(r"\\?\D:\elsewhere\events.jsonl", r"C:\run\events.jsonl"));
    }

    #[cfg(windows)]
    #[test]
    fn events_file_is_new_and_where_it_says() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("events.jsonl");
        let w = EventsFile::create(&p)?;
        w.hello("test");
        // Readable by others while it is being written (a reader shares writing and deleting,
        // as Rust's File::open does)...
        assert!(std::fs::read_to_string(&p)?.contains("\"kind\":\"hello\""));
        // ...but not written by them.
        assert!(std::fs::OpenOptions::new().append(true).open(&p).is_err());
        // And never made over an existing file.
        assert!(create_new_checked(&p).is_err());
        drop(w);
        assert!(create_new_checked(Path::new("relative.jsonl")).is_err());
        Ok(())
    }

    /// `p`'s 8.3 short form (`p` itself when the volume makes no short names).
    #[cfg(windows)]
    fn short_path(p: &Path) -> std::path::PathBuf {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut buf = vec![0u16; 1024];
        let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        assert!(n > 0 && n < buf.len(), "GetShortPathNameW: {}", std::io::Error::last_os_error());
        std::ffi::OsString::from_wide(&buf[..n]).into()
    }

    /// GitHub's runners give TEMP as C:\Users\RUNNER~1\...: the file's real path has the long
    /// names, and that is the same place.
    #[cfg(windows)]
    #[test]
    fn events_file_under_an_8dot3_short_path_is_accepted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let long = dir.path().join("a folder with a long name");
        std::fs::create_dir(&long)?;
        let short = short_path(&long);
        if short.file_name() == long.file_name() {
            eprintln!("this volume makes no 8.3 names: nothing to check");
            return Ok(());
        }
        let w = EventsFile::create(&short.join("events.jsonl"))?;
        w.hello("test");
        assert!(std::fs::read_to_string(long.join("events.jsonl"))?.contains("\"kind\":\"hello\""));
        // A junction reached by its short name is still a junction.
        let real = dir.path().join("real");
        std::fs::create_dir(&real)?;
        let link = dir.path().join("a junction with a long name");
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&real).output()?;
        assert!(made.status.success(), "mklink /J failed");
        let short_link = short_path(&link);
        assert_ne!(short_link.file_name(), link.file_name());
        let err = create_new_checked(&short_link.join("events.jsonl")).err().map(|e| format!("{e:#}"));
        assert!(err.as_deref().is_some_and(|e| e.contains("a link on the way")), "{err:?}");
        assert!(!real.join("events.jsonl").exists(), "the redirected file is deleted again");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn events_file_through_a_junction_is_refused_and_deleted() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let real = dir.path().join("real");
        std::fs::create_dir(&real)?;
        let link = dir.path().join("run");
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&real).output()?;
        assert!(made.status.success(), "mklink /J failed");
        let err = create_new_checked(&link.join("events.jsonl")).err().map(|e| format!("{e:#}"));
        assert!(err.as_deref().is_some_and(|e| e.contains("a link on the way")), "{err:?}");
        assert!(!real.join("events.jsonl").exists(), "the redirected file is deleted again");
        Ok(())
    }
}
