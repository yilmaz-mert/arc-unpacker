//! Per-block pipeline: read compressed range -> decode stages -> split into files -> writer pool.
//! Blocks (across all archives) are scheduled biggest-first on `jobs` parallel workers.
//! Progress is reported as `Event`s to a `Sink`; this module draws nothing itself.

use crate::config::Config;
use crate::events::{self, CodecCpu, Event, Level, Sink};
use crate::format::{Archive, Checksum, DataBlock, Entry};
use crate::stage::{self, Ctx, Registry, Stream};
use anyhow::{Context, Result, anyhow, bail, ensure};
use crossbeam_channel::{Receiver, Sender, bounded, unbounded};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const CHUNK: usize = 4 << 20;

pub struct Options {
    /// None = test mode (decode + verify CRCs, write nothing).
    pub out_dir: Option<PathBuf>,
    pub jobs: usize,
    pub writers: usize,
    pub overwrite: bool,
    pub skip_missing: bool,
    pub tune: bool,
    pub temp_dir: PathBuf,
    /// See `stage::Ctx::scratch_dir`.
    pub scratch_dir: Option<PathBuf>,
    pub host_dir: PathBuf,
    /// Seconds without any progress before a block is declared hung and stopped (0 = never).
    pub stall_timeout: u64,
    /// Set to stop: running blocks are killed, queued ones are skipped.
    pub cancel: Arc<AtomicBool>,
    /// At most this many memory-heavy jobs at once (0 = no limit). The limit is machine-wide:
    /// slots are shared with every other arc-unpack process.
    pub heavy_jobs: usize,
    /// Resume support: a marker per finished job is written here, and jobs that already have
    /// one are skipped.
    pub done_dir: Option<PathBuf>,
    /// The repack's own list of installed-file MD5s (e.g. `_Redist\fitgirl.md5`). Listed files
    /// are hashed while they are written, so no separate verification pass is needed.
    pub md5: Option<Arc<Md5List>>,
    /// Where `out_dir` sits inside the game folder (e.g. `temp\`), for MD5 list lookups.
    pub md5_prefix: String,
    /// Set once this run has picked its first job (or has none): lets a caller start several
    /// runs in a chosen order, each getting its memory-heavy slot before the next asks.
    pub first_job_started: Option<Arc<AtomicBool>>,
    /// Told about every file written in full (src/publish.rs): `out_dir` is then a staging
    /// folder, and it moves the files on in the archive's order.
    pub publish: Option<Arc<crate::publish::Publisher>>,
}

/// Expected MD5 of one installed file.
pub struct ExpectedMd5 {
    pub md5: [u8; 16],
    /// Install-relative path as the list spells it (for messages).
    pub path: String,
    /// Set once the file was hashed while being written...
    pub checked: AtomicBool,
    /// ...and whether it matched.
    pub matched: AtomicBool,
}

impl ExpectedMd5 {
    pub fn new(md5: [u8; 16], path: String) -> Self {
        ExpectedMd5 { md5, path, checked: AtomicBool::new(false), matched: AtomicBool::new(false) }
    }
}

/// Keyed by [`md5_key`] of the path relative to the install folder.
pub type Md5List = std::collections::HashMap<String, ExpectedMd5>;

/// Normalized lookup key for an install-relative path.
pub fn md5_key(rel: &str) -> String {
    rel.replace('/', "\\").trim_start_matches('\\').to_lowercase()
}

pub fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Default)]
pub struct Summary {
    /// Files whose CRC matched.
    pub files_ok: u64,
    /// Files decoded completely but not CRC-checked (the archive's checksum kind is unknown).
    pub files_unverified: u64,
    pub bytes: u64,
    pub problems: Vec<String>,
    pub notes: Vec<String>,
    pub cancelled: bool,
    /// Jobs skipped because an earlier run already finished them (resume).
    pub skipped: u64,
}

enum JobKind {
    /// One data block through arc-unpack's own stage pipeline.
    Block(usize),
    /// The whole archive through FreeArc's unarc.dll (for FreeArc built-in methods).
    Unarc,
}

struct Job {
    archive: Arc<Archive>,
    kind: JobKind,
}

impl Job {
    fn compsize(&self) -> u64 {
        match self.kind {
            JobKind::Block(i) => self.archive.blocks[i].compsize,
            JobKind::Unarc => self.archive.packed_size(),
        }
    }
    fn origsize(&self) -> u64 {
        match self.kind {
            JobKind::Block(i) => self.archive.blocks[i].origsize,
            JobKind::Unarc => self.archive.total_size(),
        }
    }
    fn method(&self) -> String {
        match self.kind {
            JobKind::Block(i) => self.archive.blocks[i].method.clone(),
            JobKind::Unarc => "unarc.dll (whole archive)".into(),
        }
    }
    /// Resume marker file name for this job (archive name, block, archive size).
    fn marker(&self) -> String {
        let part = match self.kind {
            JobKind::Block(i) => i.to_string(),
            JobKind::Unarc => "all".into(),
        };
        format!("{}-{}-{}.done", self.archive.name(), part, self.archive.len)
    }
    fn label(&self) -> String {
        match self.kind {
            JobKind::Block(i) => format!("{} #{i}", self.archive.name()),
            JobKind::Unarc => format!("{} (unarc)", self.archive.name()),
        }
    }
}

/// Whether a block is decoded at all. FreeArc 0.67 decodes a block only if a file it extracts
/// from it has data (Unarc/ArcProcess.h, PROCESS::ExtractFiles: `extractUntil` stays -1
/// otherwise); it creates the block's folders and empty files without decoding anything. So a
/// block whose files are all empty never runs its method, even when bytes are stored for it.
fn has_data(b: &DataBlock) -> bool {
    b.origsize > 0
}

/// Whether `run` hands this archive to unarc.dll whole: a block uses a method arc-unpack doesn't
/// decode itself, or its directory does (`Archive::unlisted`), and the installer has unarc.dll.
pub fn goes_to_unarc(a: &Archive, cfg: &Config) -> bool {
    (a.unlisted.is_some() || a.blocks.iter().filter(|b| has_data(b)).any(|b| !cfg.missing(&b.method).is_empty())) && cfg.unarc_dll().is_some_and(|p| p.is_file())
}

pub fn run(archives: Vec<Archive>, cfg: &Config, opts: &Options, sink: &Sink) -> Result<Summary> {
    let archives: Vec<Arc<Archive>> = archives.into_iter().map(Arc::new).collect();
    if opts.tune {
        crate::helpers::place_xtool_timer(&cfg.codec_dir(), &opts.host_dir);
    }

    // Validate everything up front: a missing codec should fail in one second, not one hour.
    let mut missing = Vec::new();
    let mut jobs = Vec::new();
    // Blocks without data that have empty files to make (make_empty_files).
    let mut empties = Vec::new();
    for a in &archives {
        if goes_to_unarc(a, cfg) {
            if let Some(why) = &a.unlisted {
                events::info(sink, format!("{}: {why}: unarc.dll extracts it whole", a.name()));
            }
            jobs.push(Job { archive: a.clone(), kind: JobKind::Unarc });
            continue;
        }
        if let Some(why) = &a.unlisted {
            let msg = format!("{}: {why}, and no unarc.dll is configured to read it", a.name());
            if opts.skip_missing {
                events::warn(sink, format!("skipping {msg}"));
            } else {
                missing.push(msg);
            }
            continue;
        }
        for (i, b) in a.blocks.iter().enumerate() {
            if !has_data(b) {
                // Not decoded, so its method needs no decoder. Its folders are made with all
                // the others (create_dirs).
                if a.entries[b.entries()].iter().any(|e| !e.is_dir) {
                    empties.push(Job { archive: a.clone(), kind: JobKind::Block(i) });
                }
                continue;
            }
            let m = cfg.missing(&b.method);
            if m.is_empty() {
                jobs.push(Job { archive: a.clone(), kind: JobKind::Block(i) });
            } else if opts.skip_missing {
                events::warn(sink, format!("skipping {} block {i} ({}): no decoder for {}", a.name(), b.method, m.join(", ")));
            } else {
                missing.extend(m.into_iter().map(|m| format!("{} block {i}: {m}", a.name())));
            }
        }
    }
    if !missing.is_empty() {
        bail!("missing decoders (use --skip-missing to extract the rest):\n  {}", missing.join("\n  "));
    }

    // Without administrator rights these codecs can't create their shared memory: they fail, and
    // their helper processes wait forever. Stop before starting any.
    if !crate::guard::is_elevated() {
        let needs = codecs_needing_admin(&jobs, cfg);
        ensure!(
            needs.is_empty(),
            "these codecs need administrator rights (they create Global\\ shared memory): {}. Run arc-unpack as \
             administrator (without --no-elevate).",
            needs.join(", ")
        );
    }

    let mut summary = Summary::default();
    let via_unarc: Vec<String> =
        jobs.iter().filter(|j| matches!(j.kind, JobKind::Unarc)).map(|j| j.archive.name()).collect();
    // (An archive whose directory isn't read has no known checksum kind: that says nothing
    // about the archive, and it was skipped or failed above if unarc.dll doesn't read it.)
    for a in archives.iter().filter(|a| a.unlisted.is_none() && !a.checksum.verifies() && !via_unarc.contains(&a.name())) {
        summary.notes.push(format!(
            "{}: block checksums are neither standard nor FitGirl CRC-32 (another modified FreeArc), \
             so file CRCs cannot be verified; sizes and codec exit codes are still checked",
            a.name()
        ));
    }
    if let Some(out) = &opts.out_dir {
        create_dirs(&archives, out, opts.overwrite, &mut summary)?;
    }
    make_empty_files(&empties, opts, sink, &mut summary);

    jobs.sort_by_key(|j| std::cmp::Reverse(j.compsize()));
    sink(Event::Plan {
        jobs: jobs.len(),
        compressed: jobs.iter().map(Job::compsize).sum(),
        output: jobs.iter().map(Job::origsize).sum(),
    });

    // How the lolz decoders will run, from their stream headers: tells a decoder-bound block
    // from one held up elsewhere in the logs.
    for j in &jobs {
        if let JobKind::Block(i) = j.kind {
            let b = &j.archive.blocks[i];
            if let Some(h) = lolz_header(&j.archive, b) {
                let name = b.method.rsplit('+').next().unwrap_or("").split(':').next().unwrap_or("");
                events::info(sink, format!("{} #{i}: {name}: {}", j.archive.name(), h.describe()));
            }
        }
    }

    let summary = Arc::new(Mutex::new(summary));
    let pending: Vec<(usize, Job, bool, Held)> =
        jobs.into_iter().map(|j| { let heavy = is_heavy(&j, cfg); (next_job_id(), j, heavy, Held::default()) }).collect();
    let queue = Mutex::new(Queue { pending, heavy_running: 0, told_waiting: false });
    let wake = std::sync::Condvar::new();

    let all_done = AtomicBool::new(false);
    let dialogs: Mutex<Vec<String>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        // Codecs that report errors with a MessageBox would otherwise block until someone
        // clicks OK. Record the text and close the dialog, so their error path continues.
        s.spawn(|| {
            let mut tuned = std::collections::HashSet::new();
            let tune = opts.tune && std::env::var_os("ARC_UNPACK_NO_DESCENDANT_TUNE").is_none();
            while !all_done.load(Ordering::Relaxed) {
                if tune {
                    crate::guard::tune_descendants(&mut tuned);
                }
                for m in crate::guard::dismiss_codec_dialogs() {
                    sink(Event::Message { level: Level::Warn, text: format!("codec error dialog (closed automatically): {m}") });
                    dialogs.lock().unwrap().push(m);
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        });
        let mut workers = Vec::new();
        for _ in 0..opts.jobs.max(1) {
            let summary = summary.clone();
            let (queue, wake) = (&queue, &wake);
            workers.push(s.spawn(move || {
                while let Some((id, job, heavy, slot)) = next_job(queue, wake, opts, sink) {
                    if let Some(f) = &opts.first_job_started {
                        f.store(true, Ordering::Relaxed);
                    }
                    let label = job.label();
                    let marker = opts.done_dir.as_ref().map(|d| d.join(job.marker()));
                    if marker.as_ref().is_some_and(|m| m.is_file()) {
                        events::info(sink, format!("{label}: already extracted by an earlier run, skipping"));
                        summary.lock().unwrap().skipped += 1;
                        drop(slot);
                        if heavy {
                            queue.lock().unwrap().heavy_running -= 1;
                            wake.notify_all();
                        }
                        continue;
                    }
                    sink(Event::JobStarted {
                        id,
                        label: label.clone(),
                        method: job.method(),
                        compressed: job.compsize(),
                        output: job.origsize(),
                    });
                    let mut proxies = ProxyUse::begin(proxy_use(&job, cfg), &opts.cancel);
                    // Free RAM may have dropped while it waited: srep may swap after all.
                    while !opts.cancel.load(Ordering::Relaxed) {
                        let want = proxy_use(&job, cfg);
                        if want.iter().all(|w| proxies.names.contains(w)) {
                            break;
                        }
                        drop(proxies);
                        proxies = ProxyUse::begin(want, &opts.cancel);
                    }
                    if let Some((secs, names)) = &proxies.waited {
                        events::info(sink, format!("{label}: waited {secs:.1} s for {}, which another job was using", names.join(", ")));
                    }
                    let started = Instant::now();
                    let res = match job.kind {
                        JobKind::Block(i) => run_block(&job.archive, &job.archive.blocks[i], cfg, opts, id, sink),
                        JobKind::Unarc => run_unarc(&job.archive, cfg, opts, id, sink),
                    };
                    drop(proxies);
                    let secs = started.elapsed().as_secs_f64();
                    let mut sm = summary.lock().unwrap();
                    match res {
                        Ok(r) => {
                            if let Some(m) = &marker
                                && r.problems.is_empty()
                            {
                                let _ = std::fs::create_dir_all(m.parent().unwrap());
                                let _ = std::fs::write(m, format!("{} files
", r.files_ok + r.files_unverified));
                            }
                            sm.files_ok += r.files_ok;
                            sm.files_unverified += r.files_unverified;
                            sm.bytes += job.origsize();
                            sm.problems.extend(r.problems.into_iter().map(|p| format!("{label}: {p}")));
                            sink(Event::JobFinished {
                                id,
                                label,
                                files: r.files_ok + r.files_unverified,
                                output: job.origsize(),
                                secs,
                                codecs: r.codecs,
                                error: None,
                            });
                        }
                        Err(e) => {
                            let msg = format!("{e:#}");
                            sm.problems.push(format!("{label}: {msg}"));
                            sink(Event::JobFinished { id, label, files: 0, output: 0, secs, codecs: Vec::new(), error: Some(msg) });
                        }
                    }
                    drop(sm);
                    drop(slot);
                    if heavy {
                        queue.lock().unwrap().heavy_running -= 1;
                        wake.notify_all();
                    }
                }
            }));
        }
        for w in workers {
            let _ = w.join();
        }
        all_done.store(true, Ordering::Relaxed);
    });
    let mut summary = Arc::try_unwrap(summary).ok().unwrap().into_inner().unwrap();
    summary.problems.extend(dialogs.into_inner().unwrap().into_iter().map(|m| format!("codec error dialog: {m}")));
    summary.cancelled = opts.cancel.load(Ordering::Relaxed);
    Ok(summary)
}

/// Makes the empty files of blocks without data (`has_data`), or in test mode checks their
/// CRCs, as FreeArc does with them (it CRC-checks an empty file too). Through `split` with
/// nothing to read, so they are written like any other file (overwrite rule, mtime, MD5 list,
/// publish). Before any block is decoded: FreeArc makes them when it reaches their block, so a
/// file of the same name in a later block still replaces one. Each block leaves a resume
/// marker like a decoded one, so a resumed install doesn't empty a file a later archive wrote.
fn make_empty_files(jobs: &[Job], opts: &Options, sink: &Sink, summary: &mut Summary) {
    for job in jobs {
        let JobKind::Block(i) = job.kind else { continue };
        if opts.cancel.load(Ordering::Relaxed) {
            return;
        }
        let label = job.label();
        let marker = opts.done_dir.as_ref().map(|d| d.join(job.marker()));
        if marker.as_ref().is_some_and(|m| m.is_file()) {
            events::info(sink, format!("{label}: already extracted by an earlier run, skipping"));
            summary.skipped += 1;
            continue;
        }
        let b = &job.archive.blocks[i];
        let entries = &job.archive.entries[b.entries()];
        let files = entries.iter().filter(|e| !e.is_dir).count();
        events::info(sink, format!("{label}: not decoded, none of its {files} file(s) has data ({})", b.method));
        match split(Box::new(std::io::empty()), entries, b.first_entry, opts, job.archive.checksum) {
            Ok(r) => {
                if let Some(m) = &marker
                    && r.problems.is_empty()
                {
                    let _ = std::fs::create_dir_all(m.parent().unwrap());
                    let _ = std::fs::write(m, format!("{} files\n", r.files_ok + r.files_unverified));
                }
                summary.files_ok += r.files_ok;
                summary.files_unverified += r.files_unverified;
                summary.problems.extend(r.problems.into_iter().map(|p| format!("{label}: {p}")));
            }
            Err(e) => summary.problems.push(format!("{label}: {e:#}")),
        }
    }
}

struct Queue {
    /// (id, job, heavy, whether it was held back), biggest first.
    pending: Vec<(usize, Job, bool, Held)>,
    heavy_running: usize,
    told_waiting: bool,
}

/// Why a pending job was passed over (WAIT_* bits), and since when.
#[derive(Default)]
struct Held {
    why: u8,
    since: Option<Instant>,
}

/// A heavy job was passed over because this run had its heavy jobs running already.
const WAIT_HEAVY_HERE: u8 = 1;
/// ... because the machine-wide slots were taken (by an early extraction or another process).
const WAIT_HEAVY_ELSEWHERE: u8 = 2;

/// Next job this worker may start: the biggest pending one, except that heavy jobs wait while
/// `heavy_jobs` of them are already running (light ones may overtake them). None = all done.
/// A heavy job also needs one of the machine-wide slots (guard::try_heavy_slot), so separate
/// arc-unpack processes share the limit.
fn next_job(
    queue: &Mutex<Queue>,
    wake: &std::sync::Condvar,
    opts: &Options,
    sink: &Sink,
) -> Option<(usize, Job, bool, Option<crate::guard::HeavySlot>)> {
    let mut q = queue.lock().unwrap();
    loop {
        if opts.cancel.load(Ordering::Relaxed) {
            q.pending.clear();
            wake.notify_all();
        }
        if q.pending.is_empty() {
            return None;
        }
        let limit = opts.heavy_jobs;
        let running = q.heavy_running;
        let mut slot = None;
        let mut blocked_elsewhere = false;
        let pick = q.pending.iter_mut().position(|(_, _, heavy, held)| {
            if !*heavy || limit == 0 {
                return true;
            }
            let mut hold = |why: u8| {
                held.why |= why;
                held.since.get_or_insert_with(Instant::now);
            };
            if running >= limit {
                hold(WAIT_HEAVY_HERE);
                return false;
            }
            if slot.is_none() {
                slot = crate::guard::try_heavy_slot(limit);
                blocked_elsewhere |= slot.is_none();
            }
            if slot.is_none() {
                hold(WAIT_HEAVY_ELSEWHERE);
            }
            slot.is_some()
        });
        if let Some(pos) = pick {
            let (id, job, heavy, Held { why, since }) = q.pending.remove(pos);
            if heavy {
                q.heavy_running += 1;
            }
            // Why a job started late, when it was held back as memory-heavy (waiting for a free
            // worker is the normal case and not logged).
            let waited = since.map_or(0.0, |t| t.elapsed().as_secs_f64());
            if waited >= 1.0 {
                let mut reasons = Vec::new();
                if why & WAIT_HEAVY_HERE != 0 {
                    reasons.push(format!("{limit} memory-heavy job(s) of this archive set running"));
                }
                if why & WAIT_HEAVY_ELSEWHERE != 0 {
                    reasons.push("the machine-wide memory-heavy slots taken (an early extraction or another arc-unpack)".to_string());
                }
                events::info(sink, format!("{}: started after {waited:.1} s held back for {}", job.label(), reasons.join(" and ")));
            }
            return Some((id, job, heavy, slot));
        }
        if blocked_elsewhere && !q.told_waiting {
            q.told_waiting = true;
            events::warn(sink, "another arc-unpack job is running a memory-heavy step; waiting for it to finish");
        }
        q = wake.wait_timeout(q, Duration::from_millis(250)).unwrap().0;
    }
}

/// Whether a job needs a memory-heavy slot (whole-archive unarc runs included, which load the
/// same codecs). What decides is the codec, not how it is run: the multi-threaded lolz
/// decoders (magic*, lolly*) size their thread count by a share of RAM, and srep keeps the data
/// it may need again in memory. The single-threaded lolzi/lolzx/lolz take what the stream says.
fn is_heavy(job: &Job, cfg: &Config) -> bool {
    let block = |b: &DataBlock| {
        // A single-threaded magic*/lolly* stream that needs little memory (its header says so)
        // is light: then only the rest of the chain counts. (Hades: small magic2 side archives.)
        match lolz_header(&job.archive, b) {
            Some(h) if h.light() => {
                let rest: Vec<&str> = b.method.split('+').collect();
                rest.len() > 1 && method_is_heavy(&rest[..rest.len() - 1].join("+"), b.origsize, cfg)
            }
            _ => method_is_heavy(&b.method, b.origsize, cfg),
        }
    };
    match job.kind {
        // (Nothing is known about the methods of an archive whose directory isn't read.)
        JobKind::Unarc => job.archive.unlisted.is_some() || job.archive.blocks.iter().any(block),
        JobKind::Block(i) => block(&job.archive.blocks[i]),
    }
}

fn method_is_heavy(chain: &str, block_size: u64, cfg: &Config) -> bool {
    method_is_heavy_with(chain, block_size, cfg, crate::memlimit::get())
}

/// The header of a magic*/lolly* stream: the first bytes of the data block, when that decoder
/// is the chain's last (outermost) method. Reverse-engineered (the same layout in every magic
/// and lolly build; cls-magic2_x64.exe FUN_140013da0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LolzHeader {
    /// Block-parallel ("mtt1"): decoded by T threads, T from MaxThreadsUsage, the CPUs and
    /// MaxMemoryUsage / `need()`. Otherwise `threads` (fixed at pack time) decode it.
    mtt: bool,
    threads: u32,
    /// Dictionary, 16 MiB units.
    dict16: u32,
    mode: u32,
    f2bc: u32,
    b: u32,
    ldmf: bool,
    /// mtt: each thread's input buffer, 64 KiB units.
    thrbuf: u32,
}

impl LolzHeader {
    fn parse(h: &[u8]) -> Option<LolzHeader> {
        let w0 = u32::from_le_bytes(h.get(0..4)?.try_into().ok()?);
        let w1 = u32::from_le_bytes(h.get(4..8)?.try_into().ok()?);
        let mtt = w0 >> 31 == 1;
        let thrbuf = if mtt { u16::from_le_bytes(h.get(9..11)?.try_into().ok()?) as u32 } else { 0 };
        Some(LolzHeader {
            mtt,
            threads: ((w1 >> 20) & 0xF) + 1,
            dict16: (w1 >> 13) & 0x7F,
            mode: (w1 >> 8) & 7,
            f2bc: (w1 >> 11) & 3,
            b: w1 & 0xFF,
            ldmf: *h.get(8)? & 1 == 1,
            thrbuf,
        })
    }

    /// Memory per decode thread, bytes (magic2's formula; the others are close).
    fn need(&self) -> u64 {
        let mut n = self.thrbuf as u64 * (64 << 10) + self.dict16 as u64 * (16 << 20) + 0x599E44;
        if self.ldmf {
            n += 0x128A14;
        }
        if self.f2bc != 0 {
            n += (self.b as u64 * (512 << 10) + (512 << 10)) * 4 + 0x9C4C2;
        }
        if self.mode < 3 {
            n += 0x1B96C0;
        }
        n += match self.mode {
            1 | 3 => 0x992200,
            2 | 4 => 0x3420000,
            _ => 0,
        };
        n
    }

    /// A fixed-thread stream that needs under 1 GB in all.
    fn light(&self) -> bool {
        !self.mtt && self.threads as u64 * (self.dict16 as u64 * (16 << 20) + (10 << 20)) < 1 << 30
    }

    fn describe(&self) -> String {
        if self.mtt {
            format!("multi-threaded stream, up to 16 threads as memory allows ({} MB each)", self.need() >> 20)
        } else {
            format!("{} decode thread(s), fixed when packed ({} MB dictionary)", self.threads, self.dict16 * 16)
        }
    }
}

/// The lolz header of block `b`, if its outermost method is a magic*/lolly* decoder.
fn lolz_header(archive: &Archive, b: &DataBlock) -> Option<LolzHeader> {
    let last = b.method.rsplit('+').next()?.split(':').next()?.to_ascii_lowercase();
    if !(last.starts_with("magic") || last.starts_with("lolly")) || b.compsize < 16 {
        return None;
    }
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(&archive.path).ok()?;
    f.seek(SeekFrom::Start(b.pos)).ok()?;
    let mut h = [0u8; 11];
    f.read_exact(&mut h).ok()?;
    LolzHeader::parse(&h)
}

/// `method_is_heavy` with the RAM limit (`limit`, bytes) given.
fn method_is_heavy_with(chain: &str, block_size: u64, cfg: &Config, limit: Option<u64>) -> bool {
    // magic*, lolly*: they size their threads from the free RAM (and sit inside 4x4 as "lolz").
    const HUNGRY: [&str; 2] = ["magic", "lolly"];
    let hungry = |s: &str| HUNGRY.iter().any(|h| s.to_ascii_lowercase().starts_with(h));
    let lolz_inside = |s: &str| s.to_ascii_lowercase().starts_with("lolz");
    // lolzi, lolzx, lolz: single-threaded decoders whose memory comes from the stream (about
    // 0.5 GB for d512; reverse-engineered), so several can run beside the heavy jobs.
    const SINGLE: [&str; 3] = ["lolzi", "lolzx", "lolz"];
    crate::method::parse_chain(chain).iter().any(|m| {
        let name = m.name.to_ascii_lowercase();
        if hungry(&name) || m.params.iter().any(|p| hungry(p) || lolz_inside(p)) {
            return true;
        }
        if SINGLE.contains(&name.as_str()) {
            // "d512": the dictionary in MB.
            let dict_mb = m.params.iter().find_map(|p| {
                let rest = p.strip_prefix('d')?;
                if rest.chars().all(|c| c.is_ascii_digit()) { rest.parse::<u64>().ok() } else { crate::method::parse_size(rest).map(|b| b >> 20) }
            });
            return limit.is_some() || dict_mb.is_some_and(|d| d >= 1024);
        }
        if name.starts_with("lolz") {
            return true;
        }
        // mpzz (OGGRE, cls-mpzz.dll): x86, so it runs in the 32-bit host (at most 4 GB of address
        // space), and single-threaded: like lolzi, light unless a RAM limit is set.
        if name == "mpzz" {
            return limit.is_some();
        }
        if name == "srep" {
            // "mem228mb": how much the compressor says decompression needs. Without it, go by size.
            let declared = m.params.iter().find_map(|p| p.strip_prefix("mem").and_then(crate::method::parse_size));
            // With a RAM limit srep gets less memory and spills to one fixed-name temp file
            // (srep-virtual-memory.tmp) in a shared folder: two spilling at once corrupt each
            // other, so such blocks are heavy (and a limit runs heavy jobs one at a time).
            if let (Some(limit), Some(need)) = (limit, declared)
                && need > crate::memlimit::srep_mb(limit) << 20
            {
                return true;
            }
            return declared.map(|need| need > 1 << 30).unwrap_or(block_size > 2 << 30);
        }
        // Any other CLS codec has an unknown appetite: heavy when the block is big.
        let cls = cfg.resolve(&m.full()).is_ok_and(|st| Config::flatten(&st).iter().any(|s| matches!(s.codec, crate::config::Codec::Cls { .. })));
        cls && block_size > 1 << 30
    })
}

/// CLS codecs (or their helper executables) that hard-code "Global\" object names, which only
/// works with administrator rights.
fn codecs_needing_admin(jobs: &[Job], cfg: &Config) -> Vec<String> {
    let mut dlls = std::collections::BTreeSet::new();
    for job in jobs {
        match job.kind {
            JobKind::Block(i) => {
                let stages = cfg.resolve(&job.archive.blocks[i].method).unwrap_or_default();
                for st in Config::flatten(&stages) {
                    if let crate::config::Codec::Cls { dll, .. } = &st.codec {
                        dlls.insert(dll.clone());
                    }
                }
            }
            JobKind::Unarc => dlls.extend(unarc_cls_dlls(&job.archive, cfg)),
        }
    }
    let has_global = |p: &Path| std::fs::read(p).map(|b| b.windows(7).any(|w| w == b"Global\\")).unwrap_or(false);
    dlls.into_iter()
        .filter(|dll| has_global(dll) || proxy_helper(dll).is_some_and(|h| has_global(&h)))
        .map(|d| d.file_name().unwrap_or_default().to_string_lossy().into_owned())
        .collect()
}

/// The CLS codecs unarc.dll may load for a whole-archive job. It loads cls-<name>.dll for a
/// method <name>, and any word of a block's method string can be one ("4x4:b128mb:mpzz+srep").
/// The methods of an archive whose directory arc-unpack can't read (`Archive::unlisted`) are
/// unknown: every cls-*.dll in the codec folder is taken to be one of them.
fn unarc_cls_dlls(archive: &Archive, cfg: &Config) -> Vec<PathBuf> {
    if archive.unlisted.is_some() {
        let is_cls = |n: &str| {
            let n = n.to_ascii_lowercase();
            n.starts_with("cls-") && n.ends_with(".dll")
        };
        let mut dlls: Vec<PathBuf> = std::fs::read_dir(cfg.codec_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| is_cls(&e.file_name().to_string_lossy()))
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        dlls.sort();
        return dlls;
    }
    let mut dlls = Vec::new();
    for b in &archive.blocks {
        for word in b.method.split(['+', ':']).map(str::trim).filter(|w| !w.is_empty()) {
            let dll = cfg.codec_dir().join(format!("cls-{}.dll", word.to_ascii_lowercase()));
            if dll.is_file() {
                dlls.push(dll);
            }
        }
    }
    dlls
}

/// The helper program a CLS codec runs its decoder in, if it has one: `<stem>_x64.exe` or
/// `_x86.exe` next to it (cls-srep.dll + cls-srep_x64.exe), or the same without the "cls-"
/// prefix (cls-sdr.dll looks for cls-sdr_x64.exe, then sdr_x64.exe, which Sleeping Dogs ships;
/// reverse-engineered).
fn proxy_helper(dll: &Path) -> Option<PathBuf> {
    let stem = dll.file_stem()?.to_string_lossy().into_owned();
    let bare = stem.get(..4).filter(|p| p.eq_ignore_ascii_case("cls-")).map(|_| stem[4..].to_string());
    ["x64", "x86"].iter().find_map(|a| {
        std::iter::once(&stem).chain(bare.as_ref()).map(|s| dll.with_file_name(format!("{s}_{a}.exe"))).find(|p| p.is_file())
    })
}

/// CLS codecs that run their decoder in a helper program (cls-srep.dll + cls-srep_x64.exe) talk
/// to it through events and shared memory numbered 00-99, each instance taking the first free
/// number: two that start at the same moment can take the same one and mix their data.
/// arc-unpack's codec host starts them one at a time (guard::InitLock); unarc.dll, which loads
/// them itself for whole-archive jobs and starts them at any time, gets them preloaded with
/// their channel claim hooked to take the same lock (unarc-host, guard::hook_channel_claims).
/// A proxy that can't be hooked there (a packed DLL) is held alone by a whole-archive job: it
/// waits until no other job uses it, and jobs using it wait for it. Codecs with fixed-name temp
/// files are held alone by any job (`SPILLING_PROXIES`). Per process: early extractions of later archives
/// run in the same process.
static PROXY_USE: Mutex<Vec<(String, usize, bool)>> = Mutex::new(Vec::new());
static PROXY_FREED: std::sync::Condvar = std::sync::Condvar::new();

/// Codecs that use fixed-name temp files or shared objects, so one runs at a time:
/// - magic2l and magicl write `<ldmfTempPath>temp_<worker>.ldmf` (fopen "w+b"); a second
///   instance shows "Can't create vm temp file!" and crashes;
/// - precomp.inside (CLS-precomp.dll, which drives the repack's precomp.exe rather than an
///   `_x64` helper; reverse-engineered): it numbers its events and mappings with a 2-digit NN
///   found by probing `OpenEventA(PrecompInside_IOEvent<NN>)`, never checking for an existing
///   object (a probe/claim race), and the patched precomp.exe spills a record's output beyond
///   CLS.ini [Precomp] Memory (256 MiB after PrecompInit) to the fixed `<TempPath>\tempPrecomp.tmp`
///   (CREATE_ALWAYS, shared). Call of Duty: Black Ops runs two such blocks.
/// - srep (cls-srep.dll's helper) swaps what doesn't fit in CLS.ini's [Srep] Memory to
///   `<TempPath>\srep-virtual-memory.tmp` (_fsopen "w+b", shared): two swapping at once corrupt
///   each other silently. Only blocks that will swap take `SREP_SWAP`, so the others still run
///   side by side.
/// - cls-precompmt (Razor12911's multi-threaded precomp; reverse-engineered) works in
///   `<cls-precompmt.ini [CLS] Temp, else its working folder>\cls-precompmt-tmp\<n>\`: it deletes
///   and makes each thread's folder again every round, runs precomp64.exe there (fixed temp file
///   names), and deletes the whole tree when it ends. It never reads precomp's exit code and
///   takes a missing output as empty, so two instances cut each other's output short with no
///   error: Assetto Corsa's setup-fitgirl-06, 08 and 11, extracted early side by side, ended
///   early at a different file each time, and decoded fine alone.
const SPILLING_PROXIES: [&str; 5] = ["cls-magic2l", "cls-magicl", "cls-precomp", "cls-precompmt", SREP_SWAP];

/// The name a srep block that will swap holds exclusively (see `SPILLING_PROXIES`).
const SREP_SWAP: &str = "srep-virtual-memory.tmp";

/// Whether this block's srep needs more than CLS.ini lets it keep in memory ("mem900mb" in its
/// method is what the compressor says decoding needs), so it swaps to its temp file.
fn srep_will_swap(method: &str, cfg: &Config) -> bool {
    let declared = crate::method::parse_chain(method)
        .iter()
        .filter(|m| m.name.eq_ignore_ascii_case("srep"))
        .filter_map(|m| m.params.iter().find_map(|p| p.strip_prefix("mem").and_then(crate::method::parse_size)))
        .max();
    let Some(need) = declared else { return false };
    // The helper works its memory out from the RAM available when it starts. Half of what is
    // free now: another helper starting at the same time takes from it too. (If the figure
    // can't be read, every such block is taken to swap, which is safe.)
    let (available, _) = crate::guard::memory();
    need > crate::memlimit::srep_memory_mb(&cfg.codec_dir(), available / 2) << 20
}

struct ProxyUse {
    /// Codec names, and whether this job holds each one exclusively.
    names: Vec<(String, bool)>,
    /// How long it waited (1 s or more) and for which of them.
    waited: Option<(f64, Vec<String>)>,
}

impl ProxyUse {
    /// Waits until the codecs `names` are free for this job: (name, whether it holds it alone;
    /// see `proxy_use`).
    fn begin(names: Vec<(String, bool)>, cancel: &AtomicBool) -> ProxyUse {
        if names.is_empty() {
            return ProxyUse { names, waited: None };
        }
        let (since, mut blockers) = (Instant::now(), Vec::new());
        let mut using = PROXY_USE.lock().unwrap();
        loop {
            let busy: Vec<&String> = names
                .iter()
                .filter(|(n, want_excl)| match using.iter().find(|u| &u.0 == n) {
                    None => false,
                    Some((_, shared, excl)) => *excl || (*want_excl && *shared > 0),
                })
                .map(|(n, _)| n)
                .collect();
            if busy.is_empty() || cancel.load(Ordering::Relaxed) {
                break;
            }
            for n in busy {
                if !blockers.contains(n) {
                    blockers.push(n.clone());
                }
            }
            using = PROXY_FREED.wait_timeout(using, Duration::from_millis(250)).unwrap().0;
        }
        let secs = since.elapsed().as_secs_f64();
        let waited = (secs >= 1.0).then_some((secs, blockers));
        for (n, excl) in &names {
            if !using.iter().any(|u| &u.0 == n) {
                using.push((n.clone(), 0, false));
            }
            let u = using.iter_mut().find(|u| &u.0 == n).unwrap();
            if *excl {
                u.2 = true;
            } else {
                u.1 += 1;
            }
        }
        ProxyUse { names, waited }
    }
}

impl Drop for ProxyUse {
    fn drop(&mut self) {
        if self.names.is_empty() {
            return;
        }
        let mut using = PROXY_USE.lock().unwrap();
        for (n, excl) in &self.names {
            if let Some(u) = using.iter_mut().find(|u| &u.0 == n) {
                if *excl {
                    u.2 = false;
                } else {
                    u.1 = u.1.saturating_sub(1);
                }
            }
        }
        using.retain(|u| u.1 > 0 || u.2);
        PROXY_FREED.notify_all();
    }
}

/// The helper-program CLS codecs a job uses (see `ProxyUse`), by lowercase DLL name.
fn proxy_codecs(job: &Job, cfg: &Config) -> Vec<String> {
    let mut dlls = Vec::new();
    match job.kind {
        JobKind::Block(i) => {
            let stages = cfg.resolve(&job.archive.blocks[i].method).unwrap_or_default();
            for st in Config::flatten(&stages) {
                if let crate::config::Codec::Cls { dll, .. } = &st.codec {
                    dlls.push(dll.clone());
                }
            }
        }
        JobKind::Unarc => dlls = unarc_cls_dlls(&job.archive, cfg),
    }
    let mut names: Vec<String> = dlls
        .iter()
        .filter(|dll| {
            let stem = dll.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
            SPILLING_PROXIES.contains(&stem.to_lowercase().as_str()) || proxy_helper(dll).is_some()
        })
        .filter_map(|dll| dll.file_stem().map(|s| s.to_string_lossy().to_lowercase()))
        .collect();
    let swaps = match job.kind {
        JobKind::Block(i) => srep_will_swap(&job.archive.blocks[i].method, cfg),
        // (An unlisted archive's srep options are unknown: it is taken to swap.)
        JobKind::Unarc => job.archive.unlisted.is_some() || job.archive.blocks.iter().any(|b| srep_will_swap(&b.method, cfg)),
    };
    if swaps && names.iter().any(|n| n == "cls-srep") {
        names.push(SREP_SWAP.to_string());
    }
    names.sort();
    names.dedup();
    names
}

/// The codecs a job must wait for (`proxy_codecs`), and whether it holds each alone. The ones
/// with fixed-name temp files (`SPILLING_PROXIES`, a swapping srep) always. A whole-archive
/// job also holds alone a proxy whose channel claim unarc-host can't hook (a packed DLL), as
/// unarc.dll starts its instances at any time; the others claim their channel under the codec
/// start-up lock in either host (`guard::hook_channel_claims`, `guard::InitLock`), so they
/// are shared.
fn proxy_use(job: &Job, cfg: &Config) -> Vec<(String, bool)> {
    proxy_codecs(job, cfg)
        .into_iter()
        .map(|n| {
            let alone = SPILLING_PROXIES.contains(&n.as_str())
                || (matches!(job.kind, JobKind::Unarc) && !crate::guard::imports_channel_claims(&cfg.codec_dir().join(format!("{n}.dll"))));
            (n, alone)
        })
        .collect()
}

struct BlockResult {
    files_ok: u64,
    files_unverified: u64,
    problems: Vec<String>,
    codecs: Vec<CodecCpu>,
}

/// Counts decoded bytes coming out of the last stage (for the stall watchdog), and reports
/// them as output progress every few MB.
struct CountOut {
    inner: Stream,
    n: Arc<AtomicU64>,
    id: usize,
    sink: Sink,
    reported: u64,
}
impl Read for CountOut {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let k = self.inner.read(buf)?;
        let n = self.n.fetch_add(k as u64, Ordering::Relaxed) + k as u64;
        if n >= self.reported + (4 << 20) || (k == 0 && n > self.reported) {
            self.reported = n;
            (self.sink)(Event::JobOutput { id: self.id, done: n });
        }
        Ok(k)
    }
}

/// Counts compressed bytes read, and reports them as progress.
struct Counting<R> {
    inner: R,
    done: Arc<AtomicU64>,
    id: usize,
    sink: Sink,
}
impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        let done = self.done.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
        (self.sink)(Event::JobProgress { id: self.id, done });
        Ok(n)
    }
}

fn run_block(archive: &Archive, block: &DataBlock, cfg: &Config, opts: &Options, id: usize, sink: &Sink) -> Result<BlockResult> {
    let stages = cfg.resolve(&block.method)?;
    let mut f = File::open(&archive.path).with_context(|| format!("open {}", archive.path.display()))?;
    f.seek(SeekFrom::Start(block.pos)).with_context(|| format!("seek in {}", archive.path.display()))?;
    let consumed = Arc::new(AtomicU64::new(0));
    let input: Stream = Box::new(Counting {
        inner: BufReader::with_capacity(CHUNK, f.take(block.compsize)),
        done: consumed.clone(),
        id,
        sink: sink.clone(),
    });

    let reg = Registry::default();
    let ctx = Ctx { temp_dir: opts.temp_dir.clone(), scratch_dir: opts.scratch_dir.clone(), host_dir: opts.host_dir.clone(), tune: opts.tune, reg: reg.clone(), readahead: true };
    let output = stage::build(&stages, input, Some(block.origsize), &ctx).with_context(|| format!("start the decoders for {}", block.method))?;
    let produced = Arc::new(AtomicU64::new(0));
    let output: Stream = Box::new(CountOut { inner: output, n: produced.clone(), id, sink: sink.clone(), reported: 0 });

    // Watchdog: stops the block when cancelled, or when no compressed input is consumed and no
    // output produced for a long time (a hung codec, or one waiting on something it can't get).
    let done = Arc::new(AtomicBool::new(false));
    let stalled = Arc::new(AtomicBool::new(false));
    let watchdog = {
        let (done, stalled, produced, consumed, reg, cancel) =
            (done.clone(), stalled.clone(), produced.clone(), consumed.clone(), reg.clone(), opts.cancel.clone());
        let limit = (opts.stall_timeout > 0).then(|| Duration::from_secs(opts.stall_timeout));
        std::thread::spawn(move || {
            let mut last = (u64::MAX, u64::MAX);
            let mut since = Instant::now();
            while !done.load(Ordering::Relaxed) {
                if cancel.load(Ordering::Relaxed) {
                    reg.kill_all();
                    return;
                }
                let now = (consumed.load(Ordering::Relaxed), produced.load(Ordering::Relaxed));
                if now != last {
                    last = now;
                    since = Instant::now();
                } else if limit.is_some_and(|l| since.elapsed() > l) {
                    stalled.store(true, Ordering::Relaxed);
                    reg.stalled.store(true, Ordering::Relaxed);
                    reg.kill_all();
                    return;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        })
    };

    let entries = &archive.entries[block.entries()];
    let split = split(output, entries, block.first_entry, opts, archive.checksum).with_context(|| format!("decode {}", block.method));
    done.store(true, Ordering::Relaxed);
    let _ = watchdog.join();
    if split.is_err() {
        reg.kill_all();
    }
    let split = if opts.cancel.load(Ordering::Relaxed) {
        Err(anyhow!("cancelled"))
    } else if stalled.load(Ordering::Relaxed) {
        Err(anyhow!(
            "no progress for {} s: a codec hung (or is waiting on something it can't get); stopped it",
            opts.stall_timeout
        ))
    } else {
        split
    };
    let stage_errs = reg.join();
    let codecs = codec_report(&reg);

    match split {
        Ok(mut r) => {
            // Stage errors after a fully verified split (e.g. a codec complaining about trailing
            // bytes) are reported but don't invalidate the files.
            r.problems.extend(stage_errs.iter().map(|e| format!("{e:#}")));
            r.codecs = codecs;
            Ok(r)
        }
        Err(e) if !stage_errs.is_empty() && !opts.cancel.load(Ordering::Relaxed) => {
            let detail: Vec<String> = stage_errs.iter().map(|e| format!("{e:#}")).collect();
            Err(anyhow!("{e:#}\n    stage errors:\n    {}", detail.join("\n    ")))
        }
        Err(e) => Err(e),
    }
}

/// Extracts (or tests) a whole archive through unarc.dll via unarc-host-x86.exe. unarc checks
/// file CRCs with its own (possibly modified) algorithm, so success means the files verified.
/// Job ids are unique per process, so the events of extractions running side by side (the
/// install script's early extractions) never mix.
pub fn next_job_id() -> usize {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Files from this size on are read on a thread of their own (see `md5_of_file`).
const READ_AHEAD_MIN: u64 = 16 << 20;

/// MD5 of a file on disk. A big one is read on a second thread, a few chunks ahead of the
/// hashing: MD5 runs at one core's speed, and each read made it wait in between (007 First
/// Light's final check of chunk1.rpkg, 35.8 GB: 45 s at about 795 MB/s on one thread).
pub fn md5_of_file(path: &Path) -> std::io::Result<[u8; 16]> {
    let mut f = File::open(path)?;
    if f.metadata()?.len() < READ_AHEAD_MIN {
        let mut ctx = md5::Context::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                return Ok(ctx.finalize().0);
            }
            ctx.consume(&buf[..n]);
        }
    }
    std::thread::scope(|s| {
        // Three buffers: one being hashed, one read, one waiting. A failed read ends the file.
        // (The channels live in here: returning early drops them before the reader is joined,
        // so it ends wherever it waits.)
        let (full_tx, full_rx) = bounded::<std::io::Result<(Vec<u8>, usize)>>(2);
        let (free_tx, free_rx) = bounded::<Vec<u8>>(3);
        for _ in 0..3 {
            let _ = free_tx.send(vec![0u8; CHUNK]);
        }
        s.spawn(move || {
            while let Ok(mut buf) = free_rx.recv() {
                let r = read_full(&mut f, &mut buf);
                let end = !matches!(r, Ok(n) if n > 0);
                if full_tx.send(r.map(|n| (buf, n))).is_err() || end {
                    return;
                }
            }
        });
        let mut ctx = md5::Context::new();
        for r in &full_rx {
            let (buf, n) = r?;
            if n == 0 {
                break;
            }
            ctx.consume(&buf[..n]);
            let _ = free_tx.send(buf);
        }
        Ok(ctx.finalize().0)
    })
}

/// Reads until `buf` is full or the file ends; how much it read.
fn read_full(f: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(r) => n += r,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Hashes the files of `entries` under `out` that the MD5 list names and that haven't been
/// checked yet, on a few threads, and records the outcome in the list.
fn hash_written(list: &Md5List, out: &Path, prefix: &str, entries: &[Entry], cancel: &AtomicBool) {
    let todo: Vec<(&ExpectedMd5, PathBuf)> = entries.iter().filter_map(|e| unchecked(list, out, prefix, e)).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 4);
    std::thread::scope(|s| {
        for _ in 0..threads.min(todo.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= todo.len() || cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    let (x, path) = &todo[i];
                    // A file that can't be read stays unchecked: the final check reports it.
                    if let Ok(got) = md5_of_file(path) {
                        x.matched.store(got == x.md5, Ordering::Relaxed);
                        x.checked.store(true, Ordering::Relaxed);
                    }
                }
            });
        }
    });
}

/// The MD5 list's entry for this written file and where it is, if it isn't checked yet.
fn unchecked<'a>(list: &'a Md5List, out: &Path, prefix: &str, e: &Entry) -> Option<(&'a ExpectedMd5, PathBuf)> {
    if e.is_dir {
        return None;
    }
    let x = list.get(&md5_key(&format!("{prefix}{}", e.path)))?;
    (!x.checked.load(Ordering::Relaxed)).then_some(())?;
    Some((x, safe_join(out, &e.path).ok()?))
}

/// `hash_written` for one file.
fn hash_one(list: &Md5List, out: &Path, prefix: &str, e: &Entry) {
    if let Some((x, path)) = unchecked(list, out, prefix, e)
        && let Ok(got) = md5_of_file(&path)
    {
        x.matched.store(got == x.md5, Ordering::Relaxed);
        x.checked.store(true, Ordering::Relaxed);
    }
}

struct RemoveDirOnDrop(PathBuf);

impl Drop for RemoveDirOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Mirrors `src` into `dst` with hard links (copies where linking fails), for a private working
/// folder. Gives up on folders with more than a few thousand files (the shared one is used then).
fn mirror_codecs(src: &Path, dst: &Path) -> Result<PathBuf> {
    fn walk(src: &Path, dst: &Path, budget: &mut usize) -> Result<()> {
        std::fs::create_dir_all(dst)?;
        for e in std::fs::read_dir(src)? {
            let e = e?;
            anyhow::ensure!(*budget > 0, "too many files to mirror");
            *budget -= 1;
            let to = dst.join(e.file_name());
            if e.file_type()?.is_dir() {
                walk(&e.path(), &to, budget)?;
            } else if std::fs::hard_link(e.path(), &to).is_err() {
                std::fs::copy(e.path(), &to)?;
            }
        }
        Ok(())
    }
    let mut budget = 4000;
    walk(src, dst, &mut budget)?;
    Ok(dst.to_path_buf())
}

fn run_unarc(archive: &Archive, cfg: &Config, opts: &Options, id: usize, sink: &Sink) -> Result<BlockResult> {
    use std::io::BufRead;
    let dll = cfg.unarc_dll().context("no unarc configured")?;
    let host = stage::helper_exe(&["unarc-host-x86.exe"], &opts.host_dir)?;
    let abs = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    // A work folder per job, for cleaning up after it (unarc.dll gives every external-codec call
    // a fresh freearc<N>.tmp folder inside it, so calls never share temp files).
    let work = opts.temp_dir.join(format!("unarc-{}-{}", std::process::id(), stage::unique()));
    std::fs::create_dir_all(&work).with_context(|| format!("create {}", work.display()))?;
    let _work_cleanup = RemoveDirOnDrop(work.clone());
    // unarc.dll starts its external codecs (rz, precomp, ...) in its current folder, and the CLS
    // proxies it loads start their helpers (cls-srep_x64.exe, ...) in the proxy's own folder. Some
    // keep fixed-name temp files there (the Razor rz-1.03.7-stdio build, precomp's ~temp files):
    // two unarc jobs sharing the codec folder overwrite each other's (a CRC error in a file). So
    // each job runs from a private copy of the codec folder made of hard links: unarc.dll, the
    // proxies, their helpers and the codecs. CreateProcess finds unarc's external codecs (rzw.exe,
    // xtool\...) relative to the current folder.
    let (codecs, dll) = match mirror_codecs(&cfg.codec_dir(), &work.join("codecs")) {
        Ok(private) => {
            let dll = dll.file_name().map(|n| private.join(n)).filter(|p| p.is_file()).unwrap_or(dll);
            (private, dll)
        }
        Err(_) => (cfg.codec_dir(), dll),
    };
    let mut cmd = std::process::Command::new(host);
    cmd.arg(&dll).arg(if opts.out_dir.is_some() { "x" } else { "t" }).arg(abs(&archive.path));
    cmd.arg(if opts.overwrite { "-o+" } else { "-o-" });
    if let Some(ini) = cfg.arc_ini_path() {
        cmd.arg(format!("-cfg{}", abs(&ini).display()));
        // unarc.dll starts arc.ini's commands itself, with the scratch folder they name. Under the
        // original installer that folder is there (see `stage::own_scratch`).
        for dir in std::fs::read(&ini).map(|b| crate::arcini::scratch_folders(&String::from_utf8_lossy(&b))).unwrap_or_default() {
            let _ = std::fs::create_dir_all(dir);
        }
    }
    if let Some(out) = &opts.out_dir {
        cmd.arg(format!("-dp{}", abs(out).display()));
    }
    cmd.arg(format!("-w{}", abs(&work).display()));
    cmd.current_dir(&codecs);
    cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    stage::apply_child_flags(&mut cmd, opts.tune);
    let child = cmd.spawn().context("start unarc-host-x86.exe")?;
    let job = crate::perf::CpuJob::track(&child);
    if opts.tune {
        crate::perf::tune_child(&child, false);
    }
    let started = Instant::now();
    let child = Arc::new(Mutex::new(child));
    let stderr = child.lock().unwrap().stderr.take().unwrap();
    let stdout = child.lock().unwrap().stdout.take().unwrap();
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = BufReader::new(stderr).read_to_string(&mut s);
        s
    });
    // Cancel support: unarc reports progress in coarse steps, so watch the flag separately.
    // Also stopped when nothing moves on disk for the stall timeout (a hung external codec).
    let finished = Arc::new(AtomicBool::new(false));
    let stalled = Arc::new(Mutex::new(None::<String>));
    let canceller = {
        let (child, finished, cancel, stalled) = (child.clone(), finished.clone(), opts.cancel.clone(), stalled.clone());
        let mut stall = crate::guard::StallCheck::new(opts.stall_timeout);
        std::thread::spawn(move || {
            while !finished.load(Ordering::Relaxed) {
                if cancel.load(Ordering::Relaxed) {
                    let _ = child.lock().unwrap().kill();
                    return;
                }
                if stall.stalled() {
                    let running = crate::guard::running_programs().join(", ");
                    *stalled.lock().unwrap() = Some(format!(
                        "unarc.dll made no progress for {} s (nothing read or written; still running: {running}): stopped it",
                        stall.limit_secs()
                    ));
                    let _ = child.lock().unwrap().kill();
                    return;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        })
    };
    let total = archive.packed_size();
    let mut last = 0u64;
    // What unarc.dll reported, for the file count when the archive's directory isn't read.
    let mut named: Vec<String> = Vec::new();
    std::thread::scope(|s| {
        // Into a staging folder (src/publish.rs): each file unarc.dll completes is passed on,
        // hashed first if the MD5 list names it, as the writers do (the program the script
        // started may change it once it's in the game folder).
        let (done_tx, done_rx) = std::sync::mpsc::channel::<std::ops::Range<usize>>();
        if let Some(p) = &opts.publish {
            s.spawn(move || {
                for i in done_rx.into_iter().flatten() {
                    if let (Some(list), Some(out)) = (&opts.md5, &opts.out_dir)
                        && !opts.cancel.load(Ordering::Relaxed)
                    {
                        hash_one(list, out, &opts.md5_prefix, &archive.entries[i]);
                    }
                    p.file_done(i);
                }
            });
        }
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if let Some(mb) = line.strip_prefix("write ").and_then(|v| v.trim().parse::<u64>().ok()) {
                sink(Event::JobOutput { id, done: mb << 20 });
            }
            if let Some(mb) = line.strip_prefix("read ").and_then(|v| v.trim().parse::<u64>().ok()) {
                let pos = (mb << 20).min(total);
                if pos > last {
                    sink(Event::JobProgress { id, done: pos });
                    last = pos;
                }
            }
            if archive.unlisted.is_some()
                && let Some(name) = line.strip_prefix("file ")
            {
                named.push(name.trim_end().to_string());
            }
            if let (Some(p), Some(name)) = (&opts.publish, line.strip_prefix("file ")) {
                let done = p.started(name.trim_end());
                if !done.is_empty() {
                    let _ = done_tx.send(done);
                }
            }
        }
        drop(done_tx);
    });
    // Poll instead of wait(): holding the lock in a blocking wait would stop the canceller.
    let status = loop {
        if let Some(st) = child.lock().unwrap().try_wait()? {
            break st;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    finished.store(true, Ordering::Relaxed);
    let _ = canceller.join();
    let errors = err_thread.join().unwrap_or_default();
    let wall = started.elapsed().as_secs_f64();
    let cpu = job.as_ref().and_then(|j| j.cpu_seconds()).or_else(|| crate::perf::cpu_seconds(&child.lock().unwrap()));
    if opts.cancel.load(Ordering::Relaxed) {
        bail!("cancelled");
    }
    if let Some(why) = stalled.lock().unwrap().take() {
        bail!("{why}");
    }
    if !status.success() {
        bail!("unarc.dll failed ({status}): {}", errors.trim());
    }
    sink(Event::JobProgress { id, done: total });
    let mut problems = Vec::new();
    let reported = unarc_errors(&errors);
    if !reported.is_empty() {
        problems.push(format!("unarc.dll reported: {}", reported.join("; ")));
    }
    // unarc.dll wrote these files itself, so they weren't hashed on the way to disk: check the
    // listed ones now, while other archives are still decoding, instead of in a pass at the end.
    if let (Some(list), Some(out)) = (&opts.md5, &opts.out_dir) {
        hash_written(list, out, &opts.md5_prefix, &archive.entries, &opts.cancel);
    }
    let files = if archive.unlisted.is_some() { unarc_file_count(&named, opts.out_dir.as_deref()) } else { archive.entries.iter().filter(|e| !e.is_dir).count() as u64 };
    let codecs = vec![CodecCpu { label: "unarc.dll".into(), cpu_secs: cpu, wall_secs: wall }];
    Ok(BlockResult { files_ok: files, files_unverified: 0, problems, codecs })
}

/// How many of the entries unarc.dll named (its "filename" callback, once per entry) are files.
/// When extracting it names folders too, after creating them, but not when testing (0.67
/// Unarc/ArcProcess.h outfile_open: `!(isdir && cmd != 'x')`); the callback doesn't say which
/// is which, so the ones that are folders under `out` now are left out. unarc.dll checked
/// every file's CRC as it wrote it.
fn unarc_file_count(named: &[String], out: Option<&Path>) -> u64 {
    match out {
        Some(out) => named.iter().filter(|n| !out.join(n).is_dir()).count() as u64,
        None => named.len() as u64,
    }
}

/// The errors unarc.dll itself reported. External codecs it runs (bcm, rz, ...) share the
/// helper's stderr and print progress there ("Decompressing $$arcpackedfile$$.tmp", "CRC = ...");
/// that chatter isn't an error when unarc finished successfully.
fn unarc_errors(stderr: &str) -> Vec<&str> {
    stderr
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("unarc error") || l.starts_with("unarc-host:"))
        .collect()
}

fn codec_report(reg: &Registry) -> Vec<CodecCpu> {
    reg.cpu_report()
        .into_iter()
        .map(|(label, cpu_secs, wall_secs)| CodecCpu { label, cpu_secs, wall_secs })
        .collect()
}

struct FileJob {
    path: PathBuf,
    rel: String,
    /// Its index in the archive's entries.
    index: usize,
    size: u64,
    mtime: u32,
    crc: u32,
    chunks: Receiver<Chunk>,
}

/// A piece of a file on its way to its writer: `buf[..len]`.
struct Chunk {
    buf: Vec<u8>,
    len: usize,
    /// The buffer is one of the block's `ChunkPool` and goes back to it once written.
    pooled: bool,
}

impl Chunk {
    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Buffers of a block's chunks at most in its `ChunkPool` (32 MiB): the feeder fills one while
/// writers write others. When the writers fall behind, more chunks than this wait (up to 4 per
/// queued file), and those get buffers of their own as before: a block holds at most this
/// much more than it did.
const POOLED: usize = 8;
/// Smaller chunks (small files, file ends) get buffers of their own: below this the heap reuses
/// memory it has mapped, and a small file doesn't hold a 4 MiB buffer while it waits for a writer.
const POOL_MIN: usize = 64 << 10;

/// Chunk buffers the writers hand back for the feeder to fill again. A fresh 4 MiB buffer per
/// chunk is above the x64 NT heap's VirtualAlloc threshold (1,016 KiB), so it was a VirtualAlloc,
/// 1,024 demand-zero page faults as the decoded data was read into it, and a VirtualFree, for
/// every byte installed: arc-unpack.exe took 3.0 M page faults installing Frontier Paladin (12.2 GB
/// of files: 3.0 M pages) and 5.1 M for Sekiro (process sampling, 2026-11-29). Extracting FS17
/// setup-fitgirl-03 (808.7 MB, 1,039 files): 371,000 page faults before, 209,000 now.
struct ChunkPool {
    tx: Sender<Vec<u8>>,
    rx: Receiver<Vec<u8>>,
    made: AtomicUsize,
}

impl ChunkPool {
    fn new() -> ChunkPool {
        let (tx, rx) = bounded(POOLED);
        ChunkPool { tx, rx, made: AtomicUsize::new(0) }
    }

    /// A chunk of `len` bytes (at most CHUNK) to read into. A pooled buffer still holds an
    /// earlier chunk's bytes: `len` of them are read over in full before it is sent (or the
    /// read fails and it isn't), and only those `len` are ever written out.
    fn take(&self, len: usize) -> Chunk {
        if len >= POOL_MIN {
            if let Ok(buf) = self.rx.try_recv() {
                return Chunk { buf, len, pooled: true };
            }
            // (Only the feeder takes, so this never makes more than POOLED.)
            if self.made.load(Ordering::Relaxed) < POOLED {
                self.made.fetch_add(1, Ordering::Relaxed);
                return Chunk { buf: vec![0u8; CHUNK], len, pooled: true };
            }
        }
        Chunk { buf: vec![0u8; len], len, pooled: false }
    }

    /// Back to the pool (a buffer of its own is just freed). There is always room: no more
    /// than POOLED pooled buffers exist.
    fn give(&self, chunk: Chunk) {
        if chunk.pooled {
            let _ = self.tx.try_send(chunk.buf);
        }
    }
}

/// Cuts the decoded stream into files. In extract mode, files go to a pool of writer threads
/// (file creation/close is the slow part on Windows, so it pays to overlap it); in test mode
/// CRCs are checked inline.
/// `first`: the index of `entries[0]` in the archive's entries.
fn split(stream: Stream, entries: &[Entry], first: usize, opts: &Options, checksum: Checksum) -> Result<BlockResult> {
    split_with(stream, entries, first, opts, checksum, &ChunkPool::new())
}

/// `split`, with the chunk buffers from `pool`.
fn split_with(mut stream: Stream, entries: &[Entry], first: usize, opts: &Options, checksum: Checksum, pool: &ChunkPool) -> Result<BlockResult> {
    let verify = checksum.verifies();
    let mut problems = Vec::new();
    let mut files_ok = 0u64;
    let mut files_unverified = 0u64;

    let Some(out_dir) = &opts.out_dir else {
        let mut buf = vec![0u8; CHUNK];
        for e in entries.iter().filter(|e| !e.is_dir) {
            let mut h = checksum.hasher();
            let expected = expected_md5(opts, &e.path);
            let mut m = expected.map(|_| md5::Context::new());
            let mut left = e.size;
            while left > 0 {
                let n = (left as usize).min(CHUNK);
                stream.read_exact(&mut buf[..n]).with_context(|| short_msg(e, left))?;
                h.update(&buf[..n]);
                if let Some(m) = &mut m {
                    m.consume(&buf[..n]);
                }
                left -= n as u64;
            }
            let crc = h.finalize();
            if let (Some(x), Some(m)) = (expected, m) {
                check_md5(x, m);
            }
            if !verify {
                files_unverified += 1;
            } else if crc == e.crc {
                files_ok += 1;
            } else {
                problems.push(format!("CRC mismatch: {} (got {crc:08x}, want {:08x})", e.path, e.crc));
            }
        }
        check_trailing(&mut stream, &mut problems);
        return Ok(BlockResult { files_ok, files_unverified, problems, codecs: Vec::new() });
    };

    // Small queue: each queued file can hold up to 4 chunks, so this bounds memory.
    let (job_tx, job_rx) = bounded::<FileJob>(opts.writers.max(1) * 2);
    let (res_tx, res_rx) = unbounded::<Result<String, String>>();
    let ok_counter = Arc::new(AtomicU64::new(0));
    let split_result = std::thread::scope(|s| -> Result<()> {
        for _ in 0..opts.writers.max(1) {
            let job_rx = job_rx.clone();
            let res_tx = res_tx.clone();
            let ok_counter = ok_counter.clone();
            let overwrite = opts.overwrite;
            s.spawn(move || {
                while let Ok(job) = job_rx.recv() {
                    match write_file(&job, overwrite, checksum, expected_md5(opts, &job.rel), pool) {
                        Ok(()) => {
                            ok_counter.fetch_add(1, Ordering::Relaxed);
                            if let Some(p) = &opts.publish {
                                p.file_done(job.index);
                            }
                        }
                        Err(e) => {
                            // Keep draining so the splitter never blocks on a dead file.
                            while let Ok(chunk) = job.chunks.recv() {
                                pool.give(chunk);
                            }
                            let _ = res_tx.send(Err(format!("{}: {e:#}", job.rel)));
                        }
                    }
                }
            });
        }
        drop(job_rx);
        let r = feed_files(&mut stream, entries, first, out_dir, &job_tx, pool);
        drop(job_tx);
        r
    });
    drop(res_tx);
    problems.extend(res_rx.iter().filter_map(|r| r.err()));
    split_result?;
    check_trailing(&mut stream, &mut problems);
    let written = ok_counter.load(Ordering::Relaxed);
    if verify {
        files_ok += written;
    } else {
        files_unverified += written;
    }
    Ok(BlockResult { files_ok, files_unverified, problems, codecs: Vec::new() })
}

fn feed_files(stream: &mut Stream, entries: &[Entry], first: usize, out_dir: &Path, job_tx: &Sender<FileJob>, pool: &ChunkPool) -> Result<()> {
    for (i, e) in entries.iter().enumerate().filter(|(_, e)| !e.is_dir) {
        let path = safe_join(out_dir, &e.path)?;
        let (tx, rx) = bounded::<Chunk>(4);
        job_tx
            .send(FileJob { path, rel: e.path.clone(), index: first + i, size: e.size, mtime: e.mtime, crc: e.crc, chunks: rx })
            .map_err(|_| anyhow!("writer pool stopped"))?;
        let mut left = e.size;
        while left > 0 {
            let n = (left as usize).min(CHUNK);
            let mut chunk = pool.take(n);
            stream.read_exact(&mut chunk.buf[..n]).with_context(|| short_msg(e, left))?;
            tx.send(chunk).map_err(|_| anyhow!("writer for {} stopped", e.path))?;
            left -= n as u64;
        }
    }
    Ok(())
}

fn short_msg(e: &Entry, left: u64) -> String {
    format!("decoded stream ended early in {} ({} bytes missing)", e.path, left)
}

fn check_trailing(stream: &mut Stream, problems: &mut Vec<String>) {
    let mut probe = [0u8; 1];
    match stream.read(&mut probe) {
        Ok(0) => {}
        Ok(_) => {
            let mut extra = 1u64;
            let mut sink = vec![0u8; CHUNK];
            while let Ok(n) = stream.read(&mut sink) {
                if n == 0 {
                    break;
                }
                extra += n as u64;
            }
            problems.push(format!("decoded stream has {extra} unexpected trailing bytes"));
        }
        Err(e) => problems.push(format!("error after last file: {e}")),
    }
}

fn expected_md5<'a>(opts: &'a Options, rel: &str) -> Option<&'a ExpectedMd5> {
    opts.md5.as_ref()?.get(&md5_key(&format!("{}{rel}", opts.md5_prefix)))
}

/// Records the hash of a file as written. A mismatch is not an error here: a later step (a
/// later archive, a repack tool) may still replace the file, so mismatches are re-checked
/// from disk once everything is done.
fn check_md5(expected: &ExpectedMd5, ctx: md5::Context) {
    let got = ctx.finalize().0;
    expected.matched.store(got == expected.md5, Ordering::Relaxed);
    expected.checked.store(true, Ordering::Relaxed);
}

fn write_file(job: &FileJob, overwrite: bool, checksum: Checksum, expected: Option<&ExpectedMd5>, pool: &ChunkPool) -> Result<()> {
    let verify = checksum.verifies();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if overwrite { opts.create(true).truncate(true) } else { opts.create_new(true) };
    let file = opts.open(&job.path).with_context(|| format!("create {}", job.path.display()))?;
    if job.size > 0 {
        file.set_len(job.size)?; // reserve space up front: fewer fragments, early "disk full"
    }
    // Each chunk goes straight to the file: all but a file's last are CHUNK bytes, so a 1 MiB
    // BufWriter (it writes bigger pieces through) only ever held the last piece, in a fresh
    // 1 MiB buffer per file (VirtualAlloc, page faults, VirtualFree), for the same one write.
    // (FS17 setup-fitgirl-03 extracted, 1,039 files: 209,000 page faults with it, 146,000 without.)
    let mut h = checksum.hasher();
    let mut written = 0u64;
    let m = match expected {
        // A big listed file's MD5 runs on a thread of its own, a chunk or two behind the CRC and
        // the writes: MD5 is the slowest of the three, and one writer does a file's chunks in
        // order, so the file came in no faster than one core could do all three. (Two chunks
        // queued: with the file's four and one each in hand, a block's eight pooled buffers.)
        Some(_) if job.size >= MD5_THREAD_MIN => std::thread::scope(|s| -> Result<Option<md5::Context>> {
            let (tx, rx) = bounded::<Chunk>(2);
            let hasher = s.spawn(move || {
                let mut m = md5::Context::new();
                for chunk in rx {
                    m.consume(chunk.bytes());
                    pool.give(chunk);
                }
                m
            });
            let wrote = write_chunks(job, &file, &mut h, &mut written, |chunk| {
                let _ = tx.send(chunk);
            });
            drop(tx);
            let m = hasher.join().map_err(|_| anyhow!("the MD5 thread for {} failed", job.rel))?;
            wrote.map(|()| Some(m))
        })?,
        Some(_) => {
            let mut m = md5::Context::new();
            write_chunks(job, &file, &mut h, &mut written, |chunk| {
                m.consume(chunk.bytes());
                pool.give(chunk);
            })?;
            Some(m)
        }
        None => {
            write_chunks(job, &file, &mut h, &mut written, |chunk| pool.give(chunk))?;
            None
        }
    };
    ensure!(written == job.size, "only {written} of {} bytes arrived", job.size);
    let _ = file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(job.mtime as u64));
    let crc = h.finalize();
    ensure!(!verify || crc == job.crc, "CRC mismatch (got {crc:08x}, want {:08x})", job.crc);
    if let (Some(x), Some(m)) = (expected, m) {
        check_md5(x, m);
    }
    Ok(())
}

/// Listed files from this size on get their MD5 on a thread of their own (see `write_file`).
const MD5_THREAD_MIN: u64 = 16 << 20;

/// Writes the job's chunks in order into `file`, with their CRC, and hands each one to `done`.
fn write_chunks(job: &FileJob, mut file: &File, crc: &mut crate::format::Crc, written: &mut u64, mut done: impl FnMut(Chunk)) -> Result<()> {
    for chunk in job.chunks.iter() {
        let data = chunk.bytes();
        crc.update(data);
        file.write_all(data)?;
        *written += data.len() as u64;
        done(chunk);
    }
    Ok(())
}

fn create_dirs(archives: &[Arc<Archive>], out: &Path, _overwrite: bool, summary: &mut Summary) -> Result<()> {
    std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
    let mut dirs = std::collections::BTreeSet::new();
    for a in archives {
        for e in &a.entries {
            let p = match safe_join(out, &e.path) {
                Ok(p) => p,
                Err(err) => {
                    summary.problems.push(format!("{}: {err:#}", a.name()));
                    continue;
                }
            };
            if e.is_dir {
                dirs.insert(p);
            } else if let Some(parent) = p.parent() {
                dirs.insert(parent.to_path_buf());
            }
        }
    }
    for d in dirs {
        std::fs::create_dir_all(&d).with_context(|| format!("create {}", d.display()))?;
    }
    Ok(())
}

/// Joins an archive path onto the output dir, refusing anything that could escape it
/// (`..`, absolute paths, drive letters, alternate data streams, device names).
pub fn safe_join(root: &Path, rel: &str) -> Result<PathBuf> {
    let mut out = root.to_path_buf();
    let mut any = false;
    for part in rel.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        ensure!(part != "..", "refusing path with '..': {rel}");
        ensure!(!part.contains(':'), "refusing path with ':': {rel}");
        let stem = part.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit());
        ensure!(!reserved, "refusing reserved device name: {rel}");
        let mut comps = Path::new(part).components();
        ensure!(matches!((comps.next(), comps.next()), (Some(Component::Normal(_)), None)), "refusing odd path component in {rel}");
        out.push(part);
        any = true;
    }
    ensure!(any, "empty path in archive");
    Ok(out)
}

pub fn human(n: u64) -> String {
    let n = n as f64;
    if n >= 1e9 { format!("{:.2} GB", n / 1e9) } else if n >= 1e6 { format!("{:.1} MB", n / 1e6) } else { format!("{:.0} KB", n / 1e3) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_chatter_is_not_an_unarc_error() {
        let bcm = "Decompressing $$arcpackedfile$$.tmp:\n518979242 -> 519055360 in 11.2s\nCRC = 3f1c0a9e\n";
        assert!(unarc_errors(bcm).is_empty());
        let both = format!("{bcm}unarc error -2: CRC error in data\n");
        assert_eq!(unarc_errors(&both), vec!["unarc error -2: CRC error in data"]);
    }

    #[test]
    fn heavy_is_decided_by_codec() {
        let cfg = Config::default();
        let gb = 1u64 << 30;
        // The multi-threaded lolz decoders are always heavy, also as the inner method of 4x4.
        assert!(method_is_heavy("xt3u+srep:m3yf+magic2", 6 * gb, &cfg));
        assert!(method_is_heavy("precomp+lollypop2", 100 << 20, &cfg));
        assert!(method_is_heavy("4x4:b64mb:lolz", gb, &cfg));
        // The single-threaded ones only with a big dictionary or a RAM limit (Assetto Corsa's
        // lolzi blocks run beside the heavy jobs).
        assert!(!method_is_heavy_with("srep:m3f:mem228mb:l256+lolzi:d512:al1:mc1023:tt8", 6 * gb, &cfg, None));
        assert!(!method_is_heavy_with("lolz:d512:al1:mc1023:tt2:cm1:pa4", gb, &cfg, None));
        assert!(method_is_heavy_with("lolzi:d1024:al1", gb, &cfg, None));
        assert!(method_is_heavy_with("lolzi:d512:al1:mc1023:tt8", gb, &cfg, Some(8 * gb)));
        // OGGRE likewise (Hades fg-02: 1.26 GB).
        assert!(!method_is_heavy_with("mpzz+srep:m3f:mem228mb", 1260 << 20, &cfg, None));
        assert!(method_is_heavy_with("mpzz+srep:m3f:mem228mb", 1260 << 20, &cfg, Some(8 * gb)));
        // With a RAM limit, srep blocks that would spill to its one temp file are heavy.
        assert!(method_is_heavy_with("srep:m3f:mem900mb+lzma", gb / 2, &cfg, Some(2 * gb)));
        assert!(!method_is_heavy_with("srep:m3f:mem228mb+lzma", gb / 2, &cfg, Some(2 * gb)));
        // srep says what it needs; without that, only big blocks count.
        assert!(!method_is_heavy("4x4:b128mb:mpzz+srep:m3f:mem228mb+4x4:tor:16mb:c3", gb / 2, &cfg));
        assert!(method_is_heavy("srep:m3f:mem3gb+lzma", gb / 2, &cfg));
        assert!(!method_is_heavy("srep:m3zf+dispack070+delta+rzwb", 111 << 20, &cfg));
        assert!(method_is_heavy("srep:m3f+rzs", 5 * gb, &cfg));
        // Plain FreeArc methods never are.
        assert!(!method_is_heavy("dispack070+delta+lzma:96mb", 8 * gb, &cfg));
        assert!(!method_is_heavy("storing", 50 * gb, &cfg));
    }

    #[test]
    fn helpers_with_and_without_the_cls_prefix() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["cls-sdr.dll", "sdr_x64.exe", "cls-srep.dll", "cls-srep_x64.exe", "cls-msc.dll"] {
            std::fs::write(dir.path().join(f), b"x").unwrap();
        }
        assert_eq!(proxy_helper(&dir.path().join("cls-sdr.dll")), Some(dir.path().join("sdr_x64.exe")));
        assert_eq!(proxy_helper(&dir.path().join("cls-srep.dll")), Some(dir.path().join("cls-srep_x64.exe")));
        assert_eq!(proxy_helper(&dir.path().join("cls-msc.dll")), None);
    }

    /// A whole-archive job holds the codecs unarc.dll may load for it (`proxy_use`). For an
    /// archive whose directory isn't read, every CLS codec in the folder may be one, and its srep
    /// is taken to swap; a listed archive holds only those its methods name.
    #[test]
    fn unlisted_archive_holds_every_cls_codec() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["cls-srep.dll", "cls-srep_x64.exe", "CLS-precomp.dll", "cls-magic2l.dll", "cls-msc.dll", "unarc.dll", "cls-notes.txt"] {
            std::fs::write(dir.path().join(f), b"x").unwrap();
        }
        let cfg = Config { codec_dir: Some(dir.path().to_path_buf()), ..Config::default() };
        let block = |method: &str| DataBlock { method: method.into(), pos: 0, compsize: 1, first_entry: 0, entry_count: 0, origsize: 1 };
        let archive = |blocks, unlisted: Option<&str>| Archive {
            path: PathBuf::from("fg-01.bin"),
            len: 1,
            blocks,
            entries: Vec::new(),
            checksum: crate::format::Checksum::Unknown,
            unlisted: unlisted.map(String::from),
        };
        let job = |a| Job { archive: Arc::new(a), kind: JobKind::Unarc };
        let unlisted = job(archive(Vec::new(), Some("its directory is compressed with 'tor:3'")));
        let dlls: Vec<String> = unarc_cls_dlls(&unlisted.archive, &cfg).iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(dlls, ["CLS-precomp.dll", "cls-magic2l.dll", "cls-msc.dll", "cls-srep.dll"]);
        assert_eq!(proxy_codecs(&unlisted, &cfg), ["cls-magic2l", "cls-precomp", "cls-srep", SREP_SWAP]);
        let listed = job(archive(vec![block("4x4:b128mb:mpzz+srep:m3f:mem1mb"), block("lzma")], None));
        assert_eq!(proxy_codecs(&listed, &cfg), ["cls-srep"]);
    }

    /// cls-precompmt has no helper program, but every instance clears the same work folders: a
    /// job using it holds it alone (`SPILLING_PROXIES`; Assetto Corsa's 06, 08 and 11).
    #[test]
    fn precompmt_is_held_alone() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cls-precompmt.dll"), b"x").unwrap();
        let cfg = Config { codec_dir: Some(dir.path().to_path_buf()), ..Config::default() };
        let archive = Archive {
            path: PathBuf::from("setup-fitgirl-08.bin"),
            len: 1,
            blocks: vec![DataBlock { method: "precompmt".into(), pos: 0, compsize: 1, first_entry: 0, entry_count: 0, origsize: 1 }],
            entries: Vec::new(),
            checksum: crate::format::Checksum::Unknown,
            unlisted: None,
        };
        let job = Job { archive: Arc::new(archive), kind: JobKind::Block(0) };
        assert_eq!(proxy_use(&job, &cfg), [("cls-precompmt".to_string(), true)]);
    }

    /// unarc.dll names folders too when extracting: they aren't counted as files.
    #[test]
    fn unarc_file_count_leaves_out_folders() {
        let out = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(out.path().join("Data").join("Maps")).unwrap();
        std::fs::write(out.path().join("Data").join("a.pak"), b"x").unwrap();
        std::fs::write(out.path().join("empty.txt"), b"").unwrap();
        let named: Vec<String> = ["Data", r"Data\Maps", "empty.txt", r"Data\a.pak"].iter().map(|s| s.to_string()).collect();
        assert_eq!(unarc_file_count(&named, Some(out.path())), 2);
        // Testing ('t') names files only.
        assert_eq!(unarc_file_count(&named[2..], None), 2);
    }

    #[test]
    fn lolz_stream_headers() {
        // 007 First Light fg-01 #1 (magic2): block-parallel, 954 MB per thread.
        let h = LolzHeader::parse(&[0x44, 0x48, 0x28, 0xee, 0x1f, 0x00, 0x94, 0xff, 0x00, 0x30, 0x1b]).unwrap();
        assert!(h.mtt && h.threads == 10 && h.dict16 == 32 && h.thrbuf == 6960 && !h.ldmf);
        assert_eq!(h.need() >> 20, 954);
        assert!(!h.light());
        // Hades fg-04 #1 (magic2): 3 fixed threads, 32 MB dictionary: light.
        let h = LolzHeader::parse(&[0x44, 0x48, 0x28, 0x6e, 0x1f, 0x40, 0x20, 0x07, 0x00, 0xb5, 0x00]).unwrap();
        assert!(!h.mtt && h.threads == 3 && h.dict16 == 2 && h.mode == 0 && h.b == 31);
        assert!(h.light());
        assert!(LolzHeader::parse(&[0; 5]).is_none());
    }

    fn options(out_dir: Option<PathBuf>, writers: usize) -> Options {
        Options {
            out_dir,
            jobs: 1,
            writers,
            overwrite: false,
            skip_missing: false,
            tune: false,
            temp_dir: std::env::temp_dir(),
            scratch_dir: None,
            host_dir: std::env::temp_dir(),
            stall_timeout: 0,
            cancel: Arc::new(AtomicBool::new(false)),
            heavy_jobs: 0,
            done_dir: None,
            md5: None,
            md5_prefix: String::new(),
            first_job_started: None,
            publish: None,
        }
    }

    /// Files cut from the stream through reused chunk buffers come out exactly as decoded: the
    /// pool starts full of buffers holding 0xEE (bytes no file has), and every size meets them:
    /// below and above POOL_MIN, around CHUNK, many chunks long, empty. All of them come back.
    #[test]
    fn reused_chunk_buffers_write_only_the_files_bytes() {
        let sizes = [0, 1, POOL_MIN - 1, POOL_MIN, 300_001, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5, 7, 2 * CHUNK, POOL_MIN + 3, 1 << 20];
        let (mut entries, mut stream) = (Vec::new(), Vec::new());
        for (i, &n) in sizes.iter().cycle().take(3 * sizes.len()).enumerate() {
            let data: Vec<u8> = (0..n).map(|j| ((i * 37 + j * 11 + j / 4093) % 0xEE) as u8).collect();
            let crc = Checksum::Standard.hash(&data);
            entries.push(Entry { path: format!("d/f{i}.bin"), size: n as u64, mtime: MTIME, is_dir: false, crc });
            stream.extend_from_slice(&data);
        }
        let out = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(out.path().join("d")).unwrap();
        let pool = ChunkPool::new();
        for _ in 0..POOLED {
            pool.tx.try_send(vec![0xEE; CHUNK]).unwrap();
        }
        pool.made.store(POOLED, Ordering::Relaxed);
        let r = split_with(Box::new(std::io::Cursor::new(stream.clone())), &entries, 0, &options(Some(out.path().into()), 3), Checksum::Standard, &pool).unwrap();
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.files_ok, entries.len() as u64);
        let mut at = 0;
        for e in &entries {
            let got = std::fs::read(out.path().join(&e.path)).unwrap();
            assert!(got == stream[at..at + e.size as usize], "{} differs", e.path);
            at += e.size as usize;
        }
        // Every pooled buffer came back, and none was made.
        assert_eq!(pool.rx.len(), POOLED);
        assert_eq!(pool.made.load(Ordering::Relaxed), POOLED);

        // Writers that fail (the files exist) hand back the chunks they drain too.
        let pool = ChunkPool::new();
        let r = split_with(Box::new(std::io::Cursor::new(stream)), &entries, 0, &options(Some(out.path().into()), 3), Checksum::Standard, &pool).unwrap();
        assert_eq!((r.files_ok, r.problems.len()), (0, entries.len()));
        let made = pool.made.load(Ordering::Relaxed);
        assert!(made > 0 && made <= POOLED);
        assert_eq!(pool.rx.len(), made);
    }

    /// Listed files are hashed as they are written, small ones by their writer and big ones on a
    /// thread of their own: right and wrong MD5s are told apart on both sides of the line, and
    /// every pooled buffer comes back from the MD5 thread.
    #[test]
    fn listed_files_are_hashed_as_written_at_any_size() {
        let big = MD5_THREAD_MIN as usize;
        let sizes = [0, 1, CHUNK, big - 1, big, big + CHUNK + 3];
        let (mut entries, mut stream, mut list) = (Vec::new(), Vec::new(), Md5List::new());
        for (i, &n) in sizes.iter().enumerate() {
            let data: Vec<u8> = (0..n).map(|j| ((i * 31 + j * 7 + j / 1021) % 251) as u8).collect();
            let crc = Checksum::Standard.hash(&data);
            let path = format!("f{i}.bin");
            let mut md5 = md5::compute(&data).0;
            if i % 2 == 1 {
                md5[0] ^= 1; // listed with a wrong MD5
            }
            list.insert(md5_key(&path), ExpectedMd5::new(md5, path.clone()));
            entries.push(Entry { path, size: n as u64, mtime: MTIME, is_dir: false, crc });
            stream.extend_from_slice(&data);
        }
        let out = tempfile::tempdir().unwrap();
        let pool = ChunkPool::new();
        let mut opts = options(Some(out.path().into()), 2);
        let list = Arc::new(list);
        opts.md5 = Some(list.clone());
        let r = split_with(Box::new(std::io::Cursor::new(stream)), &entries, 0, &opts, Checksum::Standard, &pool).unwrap();
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        for (i, e) in entries.iter().enumerate() {
            let x = &list[&md5_key(&e.path)];
            assert!(x.checked.load(Ordering::Relaxed), "{} not hashed", e.path);
            assert_eq!(x.matched.load(Ordering::Relaxed), i % 2 == 0, "{}", e.path);
        }
        let made = pool.made.load(Ordering::Relaxed);
        assert!(made > 0 && made <= POOLED);
        assert_eq!(pool.rx.len(), made);
    }

    /// The MD5 of a file read ahead on a second thread is the file's, at every size around the
    /// line and the chunk size; a missing file is still NotFound (the final check counts on it).
    #[test]
    fn md5_of_file_reads_ahead_and_still_hashes_right() {
        let dir = tempfile::tempdir().unwrap();
        let line = READ_AHEAD_MIN as usize;
        for n in [0, 5, line - 1, line, line + 7] {
            let data: Vec<u8> = (0..n).map(|j| (j * 13 + j / 977) as u8).collect();
            let path = dir.path().join(format!("{n}.bin"));
            std::fs::write(&path, &data).unwrap();
            assert_eq!(md5_of_file(&path).unwrap(), md5::compute(&data).0, "{n} bytes");
        }
        let missing = md5_of_file(&dir.path().join("none.bin")).unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
    }

    const MTIME: u32 = 1_600_000_000;

    #[test]
    fn safe_join_rules() {
        let r = Path::new("C:\\out");
        assert_eq!(safe_join(r, "a/b.txt").unwrap(), Path::new("C:\\out\\a\\b.txt"));
        assert_eq!(safe_join(r, "./a//b").unwrap(), Path::new("C:\\out\\a\\b"));
        for bad in ["../x", "a/../../x", "C:/Windows/x", "a/b:stream", "con", "a/NUL.txt", "LPT1", ""] {
            assert!(safe_join(r, bad).is_err(), "{bad} should be refused");
        }
        assert!(safe_join(r, "console.txt").is_ok());
        assert!(safe_join(r, "COM10.txt").is_ok());
    }
}
