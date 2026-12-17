//! Turns a resolved method chain into running decode stages connected by pipes.
//! Every stage runs concurrently: built-ins on their own thread, codecs as child processes.

use crate::config::{Codec, Stage};
use crate::pipe::{PipeWriter, pipe};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

pub type Stream = Box<dyn Read + Send>;

const IO_BUF: usize = 1 << 20;

pub struct ChildInfo {
    pub label: String,
    pub child: Arc<Mutex<Child>>,
    pub started: Instant,
    /// CPU accounting for the process and its descendants.
    pub job: Option<crate::perf::CpuJob>,
}

type Workers = Vec<(String, JoinHandle<Result<()>>)>;

#[derive(Default, Clone)]
pub struct Registry {
    pub children: Arc<Mutex<Vec<ChildInfo>>>,
    pub workers: Arc<Mutex<Workers>>,
    /// arc-unpack's own stages (the built-in LZMA): (label, cpu seconds, wall seconds), so the
    /// logs show them like the codec programs.
    pub native: Arc<Mutex<Vec<(String, f64, f64)>>>,
    /// Set once the block is being torn down; later failures are consequences, not causes.
    pub aborted: Arc<std::sync::atomic::AtomicBool>,
    /// Set (before `aborted`) when it is torn down because it made no progress.
    pub stalled: Arc<std::sync::atomic::AtomicBool>,
}

impl Registry {
    /// Runs a stage thread. If it fails, every codec process of this block is killed: otherwise
    /// a dead stage leaves its neighbours blocked on full or never-closing pipes forever.
    fn worker(&self, label: String, f: impl FnOnce() -> Result<()> + Send + 'static) {
        let reg = self.clone();
        let run = move || {
            let r = f();
            if r.is_err() {
                if reg.is_aborted() {
                    return r.map_err(|e| e.context("stopped after another stage failed"));
                }
                reg.kill_all();
            }
            r
        };
        let h = std::thread::Builder::new().name(label.clone()).spawn(run).expect("spawn thread");
        self.workers.lock().unwrap().push((label, h));
    }

    pub fn kill_all(&self) {
        self.aborted.store(true, std::sync::atomic::Ordering::Relaxed);
        for c in self.children.lock().unwrap().iter() {
            if let Ok(mut ch) = c.child.try_lock() {
                let _ = ch.kill();
            }
        }
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Joins every stage thread (including ones started by other stage threads) and returns their errors.
    pub fn join(&self) -> Vec<anyhow::Error> {
        let mut errs = Vec::new();
        loop {
            let workers = std::mem::take(&mut *self.workers.lock().unwrap());
            if workers.is_empty() {
                return errs;
            }
            for (label, h) in workers {
                match h.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => errs.push(e.context(label)),
                    Err(_) => errs.push(anyhow!("{label}: thread panicked")),
                }
            }
        }
    }

    /// (label, cpu seconds, wall seconds) per codec process.
    /// Processes with the same label (one per chunk of a split xtool) are added up.
    pub fn cpu_report(&self) -> Vec<(String, Option<f64>, f64)> {
        let mut out: Vec<(String, Option<f64>, f64)> = Vec::new();
        for c in self.children.lock().unwrap().iter() {
            let ch = c.child.lock().unwrap();
            let cpu = c.job.as_ref().and_then(|j| j.cpu_seconds()).or_else(|| crate::perf::cpu_seconds(&ch));
            let wall = c.started.elapsed().as_secs_f64();
            match out.iter_mut().find(|o| o.0 == c.label) {
                Some(o) => {
                    o.1 = match (o.1, cpu) {
                        (Some(a), Some(b)) => Some(a + b),
                        (a, b) => a.or(b),
                    };
                    o.2 = o.2.max(wall);
                }
                None => out.push((c.label.clone(), cpu, wall)),
            }
        }
        for (label, cpu, wall) in self.native.lock().unwrap().iter() {
            match out.iter_mut().find(|o| &o.0 == label) {
                Some(o) => {
                    o.1 = Some(o.1.unwrap_or(0.0) + cpu);
                    o.2 = o.2.max(*wall);
                }
                None => out.push((label.clone(), Some(*cpu), *wall)),
            }
        }
        out
    }
}

#[derive(Clone)]
pub struct Ctx {
    pub temp_dir: PathBuf,
    /// Where a codec told to keep a scratch file (`--scratch=<folder>`) gets a folder of its own
    /// (None: in `temp_dir`). See `own_scratch`.
    pub scratch_dir: Option<PathBuf>,
    pub host_dir: PathBuf,
    pub tune: bool,
    pub reg: Registry,
    /// Deep read-ahead around codecs that stop reading while they work (`barrier_codec`); off
    /// inside 4x4, whose blocks are in memory already.
    pub readahead: bool,
}

/// Builds the decode pipeline. `stages` are in compression order; `final_size` is the size of
/// the fully decoded block (known from the directory; None when it isn't known, as in `replay`
/// of a saved stage input: a built-in LZMA that decodes last then reads up to its end marker).
pub fn build(stages: &[Stage], input: Stream, final_size: Option<u64>, ctx: &Ctx) -> Result<Stream> {
    let mut stream = input;
    let mut rank = 0;
    for (i, st) in stages.iter().enumerate().rev() {
        let label = st.method.full();
        stream = match &st.codec {
            Codec::Storing => stream,
            Codec::FlagOnly => Box::new(FlagOnly { input: stream, label, flag_read: false }),
            Codec::Lzma(params) => {
                let params = *params;
                let (mut w, r) = pipe(8);
                let size = if i == 0 { final_size } else { None };
                // --tee-dir: its input is saved like a codec's (ranked like the next
                // codec process: 0 when none decodes before it), so `replay` can time it alone;
                // the name also carries the size it is told, which `replay --size` needs.
                let (stream, teed) = tee_stage(&label, rank, false, size, stream)?;
                let native = ctx.reg.native.clone();
                let report = label.clone();
                ctx.reg.worker(format!("lzma ({label})"), move || {
                    let (t0, c0) = (Instant::now(), crate::perf::thread_cpu_seconds());
                    let mut input = BufReader::with_capacity(IO_BUF, stream);
                    crate::lzma::decode(&params, &mut input, &mut w, size)?;
                    if teed {
                        // Told the size, it stops at the last byte, maybe before the end marker:
                        // the rest goes into the copy too, so it is the whole input.
                        io::copy(&mut input, &mut io::sink()).context("reading the rest of the LZMA input into its copy (--tee-dir)")?;
                    }
                    w.finish()?;
                    if let (Some(c0), Some(c1)) = (c0, crate::perf::thread_cpu_seconds()) {
                        native.lock().unwrap().push((report, c1 - c0, t0.elapsed().as_secs_f64()));
                    }
                    Ok(())
                });
                Box::new(r)
            }
            Codec::External(e) => {
                let spec = ExtSpec {
                    label,
                    argv: e.argv.clone(),
                    workdir: e.workdir.clone(),
                    input_file: e.input_file,
                    output_file: e.output_file,
                    header: e.header,
                    performance_cores: e.performance_cores,
                    rank,
                    datafile: e.datafile.clone(),
                };
                rank += 1;
                // pref (precomp 0.4.8): its stream restored in parts by several copies.
                match crate::pcfsplit::known_pref(&spec.argv) {
                    Some(_) if crate::pcfsplit::workers(crate::pcfsplit::Version::V048) > 1 => pref_split(spec, stream, ctx)?,
                    _ => external(spec, stream, ctx)?,
                }
            }
            Codec::FourByFour(inner) => four_by_four(inner.clone(), stream, ctx, label)?,
            Codec::Cls { dll, method, performance_cores } => {
                let host = cls_host_for(dll, &ctx.host_dir)?;
                let spec = ExtSpec {
                    label: format!("{label} [{}]", dll.file_name().unwrap_or_default().to_string_lossy()),
                    argv: vec![host.to_string_lossy().into_owned(), dll.to_string_lossy().into_owned(), method.clone()],
                    workdir: dll.parent().map(Path::to_path_buf),
                    input_file: false,
                    output_file: false,
                    header: false,
                    performance_cores: *performance_cores,
                    rank,
                    datafile: None,
                };
                rank += 1;
                // precomp.inside: its stream restored in parts by several plain precomp.exe.
                match crate::pcfsplit::known_precomp(dll) {
                    Some(exe) if crate::pcfsplit::workers(crate::pcfsplit::Version::V043) > 1 => precomp_split(spec, exe, stream, ctx)?,
                    // cls-zstd: its videos decoded by several copies at once.
                    _ if crate::bikzsplit::known(dll) && crate::bikzsplit::workers() > 1 => bink_split(spec, stream, ctx)?,
                    // cls-lzo1xl: its LZO chunks compressed by several copies at once.
                    _ if crate::uelrsplit::known(dll) && crate::uelrsplit::workers() > 1 => uelr_split(spec, stream, ctx)?,
                    _ => external(spec, stream, ctx)?,
                }
            }
        };
    }
    Ok(stream)
}

/// An arc.ini method with `header` on and no unpackcmd (FreeArc 0.67 C_External.cpp DeCompress
/// with an empty command): the stage's flag byte is read and dropped, and the rest is copied
/// through as it is, whether the flag says 1 or 0. A first byte other than 0 or 1 (archives from
/// FreeArc versions that wrote no flag) is data and stays. FreeArc fails on a stage with nothing
/// after its first byte (its temp file is never made; it can't write such a stage either), and
/// so does this.
struct FlagOnly {
    input: Stream,
    label: String,
    flag_read: bool,
}

impl Read for FlagOnly {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.flag_read {
            let mut head = [0u8; 2];
            let mut got = 0;
            while got < head.len() {
                match self.input.read(&mut head[got..])? {
                    0 => break,
                    n => got += n,
                }
            }
            if got < head.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("{}: no data after the stage's flag byte", self.label)));
            }
            let keep = if head[0] <= 1 { head[1..].to_vec() } else { head.to_vec() };
            let rest = std::mem::replace(&mut self.input, Box::new(io::empty()));
            self.input = Box::new(io::Cursor::new(keep).chain(rest));
            self.flag_read = true;
        }
        self.input.read(buf)
    }
}

/// FreeArc's 4x4 (C_4x4.cpp): an int32 version (0), then blocks of [original size int32 (-1 =
/// stored as is), packed size int32, packed data], each compressed on its own with the inner
/// method. Blocks are decoded through the inner chain several at a time and written in order;
/// each must come out at its recorded size.
fn four_by_four(inner: Vec<Stage>, input: Stream, ctx: &Ctx, label: String) -> Result<Stream> {
    use std::collections::BTreeMap;
    let (mut w, r) = pipe(8);
    let mut ctx2 = ctx.clone();
    ctx2.readahead = false;
    ctx.reg.worker(label.clone(), move || {
        let mut input = input;
        let mut v = [0u8; 4];
        if !read_full(&mut input, &mut v)? {
            w.finish()?;
            return Ok(());
        }
        ensure!(i32::from_le_bytes(v) == 0, "4x4: unknown format version {}", i32::from_le_bytes(v));
        type Done = (Mutex<BTreeMap<u64, std::result::Result<Vec<u8>, String>>>, std::sync::Condvar);
        let done: Arc<Done> = Arc::new((Mutex::new(BTreeMap::new()), std::sync::Condvar::new()));
        let mut workers = Vec::new();
        let mut jobs: Option<crossbeam_channel::Sender<(u64, i32, Vec<u8>)>> = None;
        // (From the first block on, once `ahead` is known.)
        let mut buffers: Option<BlockBuffers> = None;
        let (mut next_out, mut index, mut ahead) = (0u64, 0u64, 1usize);
        let mut reserved = ReservedMemory::take(0);
        // Writes finished blocks in order; with `wait`, until block `upto` has been written.
        let emit = |next_out: &mut u64, upto: u64, w: &mut crate::pipe::PipeWriter, buffers: Option<&BlockBuffers>| -> Result<()> {
            loop {
                let block = {
                    let mut d = done.0.lock().unwrap();
                    loop {
                        if let Some(b) = d.remove(next_out) {
                            break Some(b);
                        }
                        if *next_out >= upto {
                            break None;
                        }
                        d = done.1.wait(d).unwrap();
                    }
                };
                match block {
                    Some(Ok(data)) => {
                        w.write_all(&data).context("4x4 output")?;
                        *next_out += 1;
                        if let Some(b) = buffers {
                            b.give_decoded(data);
                        }
                    }
                    Some(Err(e)) => bail!("4x4 block {next_out}: {e}"),
                    None => return Ok(()),
                }
            }
        };
        let mut head = [0u8; 8];
        while read_full(&mut input, &mut head)? {
            let orig = i32::from_le_bytes(head[..4].try_into().unwrap());
            let packed = i32::from_le_bytes(head[4..].try_into().unwrap());
            ensure!(packed >= 0 && orig >= -1, "4x4: bad block header");
            let mut data = match &buffers {
                Some(b) => b.packed(packed as usize),
                None => vec![0u8; packed as usize],
            };
            ensure!(read_full(&mut input, &mut data)?, "4x4: stream cut short");
            if jobs.is_none() {
                // Blocks in flight: as many as cores, as far as free RAM allows (see
                // `four_by_four_workers`), reserved so that 4x4 streams starting together
                // don't all count the same free memory.
                let block = (orig.max(packed) as u64).max(1 << 20);
                let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
                // Free RAM, or what Windows can still commit if less (each block may start a
                // codec process: God of War III's mpz failed to start when commit ran out).
                let (free, _, commit) = crate::guard::memory_and_commit();
                let available = free.min(commit);
                let others = FOUR_BY_FOUR_RESERVED.load(std::sync::atomic::Ordering::Relaxed);
                ahead = four_by_four_workers(block, &inner, available.saturating_sub(others), crate::memlimit::get(), threads);
                reserved = ReservedMemory::take(ahead as u64 * per_block_memory(block, &inner));
                let b = BlockBuffers::new(ahead);
                let (tx, rx) = crossbeam_channel::bounded::<(u64, i32, Vec<u8>)>(ahead);
                for _ in 0..ahead {
                    let (rx, done, inner, ctx, b) = (rx.clone(), done.clone(), inner.clone(), ctx2.clone(), b.clone());
                    workers.push(std::thread::spawn(move || {
                        for (i, orig, data) in rx.iter() {
                            let r = if orig == -1 {
                                Ok(data)
                            } else {
                                decode_block(&inner, data, orig as usize, &ctx, &b).map_err(|e| format!("{e:#}"))
                            };
                            done.0.lock().unwrap().insert(i, r);
                            done.1.notify_all();
                        }
                    }));
                }
                jobs = Some(tx);
                buffers = Some(b);
            }
            // Keep at most `ahead` blocks beyond the one being written.
            if index >= next_out + 2 * ahead as u64 {
                emit(&mut next_out, index - 2 * ahead as u64 + 1, &mut w, buffers.as_ref())?;
            }
            jobs.as_ref().unwrap().send((index, orig, data)).map_err(|_| anyhow!("4x4 workers stopped"))?;
            index += 1;
            emit(&mut next_out, 0, &mut w, buffers.as_ref())?;
        }
        drop(jobs);
        let r = emit(&mut next_out, index, &mut w, buffers.as_ref());
        for h in workers {
            let _ = h.join();
        }
        // The spare buffers go before the reservation that counts them does (finishing may
        // still wait on the next stage).
        if let Some(b) = buffers.take() {
            while b.packed.1.try_recv().is_ok() || b.decoded.1.try_recv().is_ok() {}
        }
        drop(reserved);
        r?;
        w.finish()?;
        Ok(())
    });
    Ok(Box::new(r))
}

/// Memory reserved by the running 4x4 streams for their blocks in flight.
static FOUR_BY_FOUR_RESERVED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A share of `FOUR_BY_FOUR_RESERVED`, given back when dropped.
struct ReservedMemory(u64);

impl ReservedMemory {
    fn take(bytes: u64) -> ReservedMemory {
        FOUR_BY_FOUR_RESERVED.fetch_add(bytes, std::sync::atomic::Ordering::Relaxed);
        ReservedMemory(bytes)
    }
}

impl Drop for ReservedMemory {
    fn drop(&mut self) {
        FOUR_BY_FOUR_RESERVED.fetch_sub(self.0, std::sync::atomic::Ordering::Relaxed);
    }
}

/// What one 4x4 block in flight takes: its packed and decoded buffers here, plus what the
/// inner codec needs for it. The built-in LZMA needs its dictionary (at most the block). A codec
/// program or CLS DLL's needs aren't declared for decoding, so it gets four times the block (bcm,
/// a BWT decoder, takes about five times its block, counting our input buffer).
fn per_block_memory(block: u64, inner: &[Stage]) -> u64 {
    let foreign = inner.iter().any(|s| matches!(s.codec, Codec::External(_) | Codec::Cls { .. } | Codec::FourByFour(_)));
    2 * block + if foreign { 4 * block } else { block }
}

/// How many 4x4 blocks to decode at once: one per logical CPU (as FreeArc's own 4x4 does), as
/// far as half the free RAM (`available`, less what other 4x4 streams reserved) allows. With a
/// RAM limit: within an eighth of it, at most 1.5 GiB. (It used to be a fixed 1.5 GiB of buffers,
/// at most 16: 3 blocks at a time for 256 MB blocks, which held Batman: Arkham City's bcm
/// archive at 2.8 cores for 420 s.)
fn four_by_four_workers(block: u64, inner: &[Stage], available: u64, limit: Option<u64>, threads: usize) -> usize {
    let per = per_block_memory(block, inner).max(1);
    let budget = match limit {
        Some(l) => (l / 8).min(3 << 29),
        None => available / 2,
    };
    (budget / per).clamp(1, threads.max(1) as u64) as usize
}

/// A 4x4 stream's block buffers, used again: packed ones go back once the inner chain has read
/// them, decoded ones once they are written out. Fresh, each block's two buffers cost a page
/// fault per 4 KiB of the block, packed and decoded (4x4:b128mb:rzw, the commonest 4x4 chain in
/// the benchmark's coverage, 142 archives: 32,768 for each decoded block alone), plus a
/// VirtualAlloc and VirtualFree each (`replay` of 512 MB in 16 MB blocks, storing inside:
/// 282,000 page faults before, 30,000 now). At most `ahead` of each are kept (the stream's
/// `ReservedMemory` already counts a packed and a decoded buffer for each of `ahead` blocks),
/// and one is made only when none is free, so a stream holds no more buffers than it did.
#[derive(Clone)]
struct BlockBuffers {
    packed: (crossbeam_channel::Sender<Vec<u8>>, crossbeam_channel::Receiver<Vec<u8>>),
    decoded: (crossbeam_channel::Sender<Vec<u8>>, crossbeam_channel::Receiver<Vec<u8>>),
}

impl BlockBuffers {
    fn new(ahead: usize) -> BlockBuffers {
        BlockBuffers { packed: crossbeam_channel::bounded(ahead.max(1)), decoded: crossbeam_channel::bounded(ahead.max(1)) }
    }

    /// `len` zero bytes to read a packed block into. (One too small for it is let go.)
    fn packed(&self, len: usize) -> Vec<u8> {
        match self.packed.1.try_recv() {
            Ok(mut b) if b.capacity() >= len => {
                b.clear();
                b.resize(len, 0);
                b
            }
            _ => vec![0u8; len],
        }
    }

    /// An empty buffer with room for `len` decoded bytes.
    fn decoded(&self, len: usize) -> Vec<u8> {
        match self.decoded.1.try_recv() {
            Ok(mut b) if b.capacity() >= len => {
                b.clear();
                b
            }
            _ => Vec::with_capacity(len),
        }
    }

    /// A block written out (decoded, or stored as it was): free for another.
    fn give_decoded(&self, b: Vec<u8>) {
        let _ = self.decoded.0.try_send(b);
    }
}

/// A packed 4x4 block as its inner chain's input; the buffer goes back when the chain drops it.
struct PackedInput {
    data: io::Cursor<Vec<u8>>,
    back: crossbeam_channel::Sender<Vec<u8>>,
}

impl Read for PackedInput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.data.read(buf)
    }

    // The Cursor's own: a `storing` inner chain reads the block with one read_to_end, which
    // std's default would do in growing pieces, zero-filling each before copying into it.
    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.data.read_to_end(buf)
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.data.read_exact(buf)
    }
}

impl Drop for PackedInput {
    fn drop(&mut self) {
        let _ = self.back.try_send(std::mem::take(self.data.get_mut()));
    }
}

/// One 4x4 block through the inner chain; it must decode to exactly `size` bytes. (A reused
/// buffer is emptied first, so only what the chain decodes is in it.)
fn decode_block(inner: &[Stage], data: Vec<u8>, size: usize, ctx: &Ctx, buffers: &BlockBuffers) -> Result<Vec<u8>> {
    let mut out = buffers.decoded(size);
    let input = PackedInput { data: io::Cursor::new(data), back: buffers.packed.0.clone() };
    let mut s = build(inner, Box::new(input), Some(size as u64), ctx)?;
    s.read_to_end(&mut out).context("decoding a 4x4 block")?;
    ensure!(out.len() == size, "4x4 block decoded to {} bytes, expected {size}", out.len());
    Ok(out)
}

/// Copies `n` bytes through `buf`, the caller's, kept from record to record and grown to at most
/// 1 MiB: a fresh 1 MiB buffer per record or chunk was a VirtualAlloc, up to 256 demand-zero page
/// faults and a VirtualFree each. Only the bytes just read are written, so what an earlier record
/// left in `buf` never reaches `out`. `what` names the stream for the error if it ends early.
pub(crate) fn copy_n(input: &mut Stream, out: &mut impl Write, mut n: u64, buf: &mut Vec<u8>, what: &str) -> io::Result<()> {
    let want = (1usize << 20).min(n.max(1) as usize);
    if buf.len() < want {
        buf.resize(want, 0);
    }
    while n > 0 {
        let k = (n as usize).min(buf.len());
        let got = input.read(&mut buf[..k])?;
        if got == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, format!("{what} ends {n} bytes short")));
        }
        out.write_all(&buf[..got])?;
        n -= got as u64;
    }
    Ok(())
}

/// Fills `buf`; false at a clean end of stream before the first byte.
fn read_full(input: &mut Stream, buf: &mut [u8]) -> io::Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        match input.read(&mut buf[got..])? {
            0 if got == 0 => return Ok(false),
            0 => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "stream cut short")),
            n => got += n,
        }
    }
    Ok(true)
}

/// Picks cls-host-x86.exe or cls-host-x64.exe to match the DLL's architecture.
fn cls_host_for(dll: &Path, host_dir: &Path) -> Result<PathBuf> {
    let arch = pe_machine(dll).with_context(|| format!("read PE header of {}", dll.display()))?;
    let (name, native) = match arch {
        0x14c => ("cls-host-x86.exe", cfg!(target_arch = "x86")),
        0x8664 => ("cls-host-x64.exe", cfg!(target_arch = "x86_64")),
        m => bail!("{}: unsupported machine type {m:#x}", dll.display()),
    };
    let mut names = vec![name];
    if native {
        names.push("cls-host.exe");
    }
    helper_exe(&names, host_dir).with_context(|| format!("needed for {}", dll.display()))
}

/// Finds a helper program (cls-host-*, unarc-host-*): the copy a release build carries, or in a
/// development build, next to arc-unpack.exe or in ARC_UNPACK_HOST_DIR (`helpers::find`).
pub fn helper_exe(names: &[&str], host_dir: &Path) -> Result<PathBuf> {
    crate::helpers::find(names, host_dir)
}

pub fn pe_machine(path: &Path) -> Result<u16> {
    use std::io::Seek;
    let mut f = std::fs::File::open(path)?;
    let mut dos = [0u8; 64];
    f.read_exact(&mut dos)?;
    anyhow::ensure!(&dos[..2] == b"MZ", "not a PE file");
    let off = u32::from_le_bytes(dos[0x3c..0x40].try_into().unwrap()) as u64;
    f.seek(io::SeekFrom::Start(off))?;
    let mut pe = [0u8; 6];
    f.read_exact(&mut pe)?;
    anyhow::ensure!(&pe[..4] == b"PE\0\0", "bad PE signature");
    Ok(u16::from_le_bytes([pe[4], pe[5]]))
}

#[derive(Clone)]
struct ExtSpec {
    label: String,
    argv: Vec<String>,
    /// None: a fresh empty folder per process (see `config::External::workdir`).
    workdir: Option<PathBuf>,
    input_file: bool,
    output_file: bool,
    header: bool,
    performance_cores: bool,
    /// Position among this chain's codec processes in decode order (0 reads the archive).
    rank: usize,
    /// The output file the decoder creates in its working folder (see `config::External`).
    datafile: Option<String>,
}

fn command(spec: &ExtSpec, input_path: &Path, output_path: &Path, workdir: &Path, tune: bool) -> Command {
    let sub = |a: &str| a.replace("{input}", &input_path.to_string_lossy()).replace("{output}", &output_path.to_string_lossy());
    let mut cmd = Command::new(sub(&spec.argv[0]));
    cmd.args(spec.argv[1..].iter().map(|a| sub(a)));
    if !workdir.as_os_str().is_empty() {
        cmd.current_dir(workdir);
    }
    apply_child_flags(&mut cmd, tune);
    cmd
}

/// No console window for codec processes; above-normal priority when tuning.
pub fn apply_child_flags(cmd: &mut Command, tune: bool) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let prio = if tune { crate::perf::PRIORITY_FLAGS } else { 0 };
        cmd.creation_flags(CREATE_NO_WINDOW | prio);
    }
    #[cfg(not(windows))]
    let _ = (cmd, tune);
}

struct Spawned {
    child: Arc<Mutex<Child>>,
    stdin: Option<std::process::ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr_tail: Arc<StderrTail>,
}

fn spawn_child(spec: &ExtSpec, mut cmd: Command, ctx: &Ctx) -> Result<Spawned> {
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| {
        let what = format!("{}: failed to start {:?}", spec.label, spec.argv[0]);
        match crate::helpers::missing_hint(Path::new(&spec.argv[0])) {
            Some(hint) if e.kind() == std::io::ErrorKind::NotFound => anyhow::anyhow!("{what}: {hint}"),
            _ => anyhow::Error::new(e).context(what),
        }
    })?;
    let job = crate::perf::CpuJob::track(&child);
    if ctx.tune {
        crate::perf::tune_child(&child, spec.performance_cores);
        crate::perf::register_stage(child.id(), spec.rank);
    }
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let tail = Arc::new(StderrTail { command: command_line(&cmd), ..Default::default() });
    if let Some(mut err) = child.stderr.take() {
        let tail = tail.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = err.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let mut t = tail.buf.lock().unwrap();
                t.extend_from_slice(&buf[..n]);
                if t.len() > 8192 {
                    let cut = t.len() - 4096;
                    t.drain(..cut);
                }
            }
            tail.ended.store(true, std::sync::atomic::Ordering::Release);
        });
    } else {
        tail.ended.store(true, std::sync::atomic::Ordering::Release);
    }
    let child = Arc::new(Mutex::new(child));
    ctx.reg.children.lock().unwrap().push(ChildInfo { label: spec.label.clone(), child: child.clone(), started: Instant::now(), job });
    Ok(Spawned { child, stdin, stdout, stderr_tail: tail })
}

/// The last few KB a codec wrote to stderr, and whether its stderr has ended.
#[derive(Default)]
struct StderrTail {
    buf: Mutex<Vec<u8>>,
    ended: std::sync::atomic::AtomicBool,
    /// How the codec was started, for an exit it says nothing about.
    command: String,
}

/// A codec's command for a message: the program's name and its arguments.
fn command_line(cmd: &Command) -> String {
    let quoted = |s: String| if s.contains(char::is_whitespace) { format!("\"{s}\"") } else { s };
    let program = Path::new(cmd.get_program());
    let program = program.file_name().unwrap_or(program.as_os_str()).to_string_lossy().into_owned();
    std::iter::once(program).chain(cmd.get_args().map(|a| a.to_string_lossy().into_owned())).map(quoted).collect::<Vec<_>>().join(" ")
}

fn exit_error(label: &str, status: std::process::ExitStatus, tail: &StderrTail) -> anyhow::Error {
    // The codec has exited, but the thread reading its stderr may not have read its last line yet:
    // on GitHub's runners the test codec's "failing before reading" was missing from the error.
    // Its stderr ends once the codec (and anything it started) has exited; wait a little for that.
    let until = Instant::now() + std::time::Duration::from_secs(2);
    while !tail.ended.load(std::sync::atomic::Ordering::Acquire) && Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let t = tail.buf.lock().unwrap();
    let msg = String::from_utf8_lossy(&t);
    let msg = msg.trim();
    // (fogg says nothing when it can't open its scratch file: its arguments were the only clue.)
    if msg.is_empty() { anyhow!("{label} exited with {status} and no message; started as: {}", tail.command) } else { anyhow!("{label} exited with {status}: {msg}") }
}

/// Copies `input` into a child's stdin. A child that stops reading early (BrokenPipe) is not an
/// error by itself: if its output comes up short, the size/CRC checks downstream catch it.
fn feed(mut input: Stream, mut stdin: impl Write) -> Result<()> {
    let mut buf = vec![0u8; IO_BUF];
    loop {
        let n = input.read(&mut buf).context("reading stage input")?;
        if n == 0 {
            return Ok(());
        }
        match stdin.write_all(&buf[..n]) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => return Err(e).context("writing to codec stdin"),
        }
    }
}

/// Child stdout that checks the exit status when it reaches EOF.
struct ChildOut {
    out: ChildStdout,
    child: Arc<Mutex<Child>>,
    label: String,
    tail: Arc<StderrTail>,
    checked: bool,
    reg: Registry,
    /// The process's own working folder, removed with this stream.
    _own_dir: Option<RemoveDir>,
    /// Its scratch folder, if it was told to use one, also removed with this stream.
    _scratch: Option<RemoveDir>,
}

impl Read for ChildOut {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.out.read(buf)?;
        if n == 0 && !buf.is_empty() && !self.checked {
            self.checked = true;
            let status = self.child.lock().unwrap().wait()?;
            if !status.success() {
                // Its own status and last message also when another stage gave up first: an
                // in-process stage before it fails as soon as this one stops reading, so the
                // error that started it all would otherwise be lost (Pro Evolution Soccer 2017's
                // srep).
                let own = format!("{:#}", exit_error(&self.label, status, &self.tail));
                let msg = if self.reg.is_aborted() { format!("{} stopped after another stage failed ({own})", self.label) } else { own };
                self.reg.kill_all();
                return Err(io::Error::other(msg));
            }
        }
        Ok(n)
    }
}

/// Benchmarking aid (`tee_if_requested`): a stage's input also written to a file, so the stage
/// can be replayed on its own afterwards.
struct Tee {
    inner: Stream,
    copy: io::BufWriter<std::fs::File>,
}

impl Read for Tee {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 {
            self.copy.flush()?;
        } else {
            self.copy.write_all(&buf[..n])?;
        }
        Ok(n)
    }
}

/// The folder `--tee-dir` names (`set_tee_dir`).
static TEE_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// `--tee-dir <dir>` (`install`, `test`, `extract`): every codec's input is saved in `dir`
/// (`tee_if_requested`).
pub fn set_tee_dir(dir: PathBuf) {
    let _ = TEE_DIR.set(dir);
}

/// Where `tee_stage` saves a stage's input.
#[derive(Debug, PartialEq)]
enum TeeTo {
    /// A file of its own in this folder.
    Folder(PathBuf),
    /// This file (xtool's input).
    File(PathBuf),
}

/// Where a stage's input is saved, if anywhere: in the folder `--tee-dir` names (`dir_flag`),
/// else, only in a development build, ARC_UNPACK_TEE_DIR's folder or, for xtool (`is_xtool`),
/// ARC_UNPACK_TEE_XTOOL's file, as `env` looks them up. A development build is one that
/// carries no helpers (`carries_helpers`, `helpers::embedded`). A release build runs as
/// administrator with the user's environment, which any program of the user's can set
/// (HKCU\Environment): ARC_UNPACK_TEE_XTOOL=C:\Windows\System32\drivers\<a driver>.sys there,
/// set once, would have the next install with an xtool stage overwrite that file with the
/// stage's input, ARC_UNPACK_TEE_DIR=C:\Windows fill the system drive. It takes only `--tee-dir`
/// from its command line.
fn tee_target(dir_flag: Option<&Path>, env: impl Fn(&'static str) -> Option<std::ffi::OsString>, carries_helpers: bool, is_xtool: bool) -> Option<TeeTo> {
    let var = |name: &'static str| if carries_helpers { None } else { env(name) };
    if let Some(dir) = dir_flag.map(Path::to_path_buf).or_else(|| var("ARC_UNPACK_TEE_DIR").map(PathBuf::from)) {
        return Some(TeeTo::Folder(dir));
    }
    var("ARC_UNPACK_TEE_XTOOL").filter(|_| is_xtool).map(|file| TeeTo::File(PathBuf::from(file)))
}

/// Benchmarking aids: a copy of a codec's input, so the codec can be replayed alone.
/// `--tee-dir <dir>` (or, in a development build, `ARC_UNPACK_TEE_DIR=<dir>`): every codec's
/// input, and the built-in LZMA's, as `<dir>\<rank>-<label>-<id>.in` (rank: how many codec
/// processes decode before it in the chain, so 0 for the first); `ARC_UNPACK_TEE_ONLY=<text>`
/// limits that to stages whose label contains the text. An LZMA told its decoded size (the first
/// method of a block's chain or of a 4x4 block's: it decodes last and stops at that size) is
/// saved as `<rank>-<label>-<id>-size<bytes>.in`: `replay --size <bytes>` decodes it as the
/// install did. Without `-size`, the install's LZMA read up to its end marker, as replay does.
/// In a development build, `ARC_UNPACK_TEE_XTOOL=<file>`: xtool's input.
fn tee_if_requested(spec: &ExtSpec, input: Stream) -> Result<Stream> {
    let is_xtool = Path::new(&spec.argv[0]).file_name().is_some_and(|n| {
        let n = n.to_string_lossy().to_ascii_lowercase();
        n.starts_with("xtool") || n.starts_with("rtool")
    });
    Ok(tee_stage(&spec.label, spec.rank, is_xtool, None, input)?.0)
}

/// `tee_if_requested` for any stage, by its label, rank and the decoded size it is told (only
/// an LZMA is); true when it saves a copy.
fn tee_stage(label: &str, rank: usize, is_xtool: bool, size: Option<u64>, input: Stream) -> Result<(Stream, bool)> {
    let path = match tee_target(TEE_DIR.get().map(PathBuf::as_path), std::env::var_os, crate::helpers::embedded(), is_xtool) {
        // `ARC_UNPACK_TEE_ONLY=<text>`: only stages whose label contains it.
        Some(TeeTo::Folder(_)) if std::env::var("ARC_UNPACK_TEE_ONLY").is_ok_and(|only| !label.contains(only.as_str())) => return Ok((input, false)),
        Some(TeeTo::Folder(dir)) => {
            let name: String = label.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
            let size = size.map(|s| format!("-size{s}")).unwrap_or_default();
            dir.join(format!("{}-{}-{}-{}{size}.in", rank, name, std::process::id(), unique()))
        }
        Some(TeeTo::File(path)) => path,
        None => return Ok((input, false)),
    };
    let file = std::fs::File::create(&path).with_context(|| format!("create {}", path.display()))?;
    Ok((Box::new(Tee { inner: input, copy: io::BufWriter::with_capacity(IO_BUF, file) }), true))
}

fn external(spec: ExtSpec, input: Stream, ctx: &Ctx) -> Result<Stream> {
    let input = tee_if_requested(&spec, input)?;
    external_untee(spec, input, ctx)
}

/// `external` on a stream already tee'd.
fn external_untee(spec: ExtSpec, mut input: Stream, ctx: &Ctx) -> Result<Stream> {
    if !spec.header && !spec.input_file && !spec.output_file {
        // FitGirl's lzma2, the repack's 7-Zip 15.14 on an xz stream: decoded here (src/xz.rs).
        if crate::xz::known(&spec.argv) {
            match crate::xz::probe(input)? {
                crate::xz::Probe::Here(stream) => return Ok(xz_here(&spec.label, stream, ctx)),
                crate::xz::Probe::SevenZip { reason, replay } => {
                    eprintln!("note: {}: {reason}; the repack's 7-Zip decodes it", spec.label);
                    input = replay;
                }
            }
        }
        // zstdrec: done here with the repack's libzstd.dll, on every core.
        if let Some(dll) = crate::zstdrec::known(&spec.argv) {
            // (zstdrec.exe can't run without it either: it crashes on its first record.)
            ensure!(dll.is_file(), "{}: {} is missing (zstdrec.exe needs it)", spec.label, dll.display());
            match crate::zstdrec::open(&dll) {
                Ok(lib) => {
                    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
                    let (reg, native, label) = (ctx.reg.clone(), ctx.reg.native.clone(), format!("{} (in arc-unpack)", spec.label));
                    let report = move |cpu: f64, wall: f64| native.lock().unwrap().push((label.clone(), cpu, wall));
                    return Ok(crate::zstdrec::run(&lib, input, threads, move |l, f| reg.worker(l, f), report));
                }
                Err(e) => eprintln!("note: {}: {e:#}; zstdrec.exe decodes it", spec.label),
            }
        }
        // xtool restores one chunk at a time: give whole chunks to several xtool processes.
        let workers = crate::xtsplit::workers();
        if workers > 1 && crate::xtsplit::is_stream_decode(&spec.argv) {
            match crate::xtsplit::probe(input)? {
                crate::xtsplit::Plan::Split { header, rest } => return xtool_split(spec, header, rest, workers, ctx),
                crate::xtsplit::Plan::Single { reason, replay } => {
                    eprintln!("note: {}: not split ({reason}); one xtool decodes it", spec.label);
                    input = replay;
                }
            }
        }
        // The 2018 XTool: groups of whole records to several processes.
        if workers > 1 && crate::xtsplit::is_old_stream_decode(&spec.argv) {
            match crate::xtsplit::probe_old(input)? {
                crate::xtsplit::Plan::Split { header, rest } => return xtool_split_old(spec, header, rest, workers, ctx),
                crate::xtsplit::Plan::Single { reason, replay } => {
                    eprintln!("note: {}: not split ({reason}); one xtool decodes it", spec.label);
                    input = replay;
                }
            }
        }
        // pZLib v3 (NFS: Most Wanted): the same, its records in the same groups.
        let pz_workers = crate::xtsplit::pzlib_workers();
        if pz_workers > 1 && crate::xtsplit::is_pzlib_stream_decode(&spec.argv) {
            match crate::xtsplit::probe_pzlib(input)? {
                crate::xtsplit::Plan::Split { header, rest } => return pzlib_split(spec, header, rest, pz_workers, ctx),
                crate::xtsplit::Plan::Single { reason, replay } => {
                    eprintln!("note: {}: not split ({reason}); one pZLib decodes it", spec.label);
                    input = replay;
                }
            }
        }
        // Fast path: stdin -> codec -> stdout, read directly by the next stage.
        let (ahead_in, ahead_out) = if ctx.readahead { barrier_codec(&spec) } else { (0, 0) };
        if ahead_in > 0 {
            input = readahead(input, ahead_in, format!("read-ahead {}", spec.label), ctx);
        }
        let own_dir = own_workdir(&spec, ctx)?;
        let (spec, scratch) = own_scratch(spec, ctx)?;
        let mut cmd = command(&spec, Path::new(""), Path::new(""), workdir_of(&spec, &own_dir), ctx.tune);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        let sp = spawn_child(&spec, cmd, ctx)?;
        let stdin = sp.stdin.unwrap();
        ctx.reg.worker(format!("feed {}", spec.label), move || feed(input, stdin));
        let label = spec.label.clone();
        let out: Stream = Box::new(ChildOut {
            out: sp.stdout.unwrap(),
            child: sp.child,
            label: spec.label,
            tail: sp.stderr_tail,
            checked: false,
            reg: ctx.reg.clone(),
            _own_dir: own_dir,
            _scratch: scratch,
        });
        if ahead_out > 0 {
            return Ok(readahead(out, ahead_out, format!("write-behind {label}"), ctx));
        }
        return Ok(out);
    }

    let (mut w, r) = pipe(8);
    let ctx2 = ctx.clone();
    ctx.reg.worker(spec.label.clone(), move || {
        let mut input = input;
        if spec.header {
            // arc.ini `header=1`: one flag byte before the payload (C_External.cpp DeCompress).
            let mut flag = [0u8; 1];
            if input.read(&mut flag)? == 0 {
                w.finish()?;
                return Ok(());
            }
            match flag[0] {
                0 => {
                    io::copy(&mut input, &mut w).context("copying stored stage data")?;
                    w.finish()?;
                    return Ok(());
                }
                1 => {}
                // Archives from FreeArc versions without the flag: the byte is data.
                b => input = Box::new(io::Cursor::new(vec![b]).chain(input)),
            }
        }
        // FitGirl's bcm.exe on a 4x4 block: decoded here (src/bcm.rs), by it only if that fails.
        if !spec.header && spec.datafile.is_none() && crate::bcm::known(&spec.argv) {
            let mut packed = Vec::new();
            input.read_to_end(&mut packed).context("reading the bcm stage's input")?;
            match bcm_here(&spec.label, &packed, &ctx2) {
                Ok((spill, cleanup)) => {
                    io::copy(&mut BufReader::with_capacity(IO_BUF, spill), &mut w).context("passing on what bcm decoded")?;
                    drop(cleanup);
                    w.finish()?;
                    return Ok(());
                }
                Err(e) => {
                    eprintln!("note: {}: {e:#}; the repack's bcm.exe decodes it", spec.label);
                    input = Box::new(io::Cursor::new(packed));
                }
            }
        }
        run_process(&spec, input, &mut w, &ctx2)?;
        w.finish()?;
        Ok(())
    });
    Ok(Box::new(r))
}

/// FitGirl's bcm stage decoded on this stage's thread (`bcm::decode`), at the priority bcm.exe had
/// (`perf::raise_stage_thread`), into a temp file as bcm.exe writes one: that file, read from its
/// start, once the stream's CRC matched (the guard deletes it). The log line says "(in arc-unpack)".
fn bcm_here(label: &str, packed: &[u8], ctx: &Ctx) -> Result<(std::fs::File, Cleanup)> {
    use std::io::Seek;
    if ctx.tune {
        crate::perf::raise_stage_thread();
    }
    let path = ctx.temp_dir.join(format!("arcunp-{}-{}.bcm", std::process::id(), unique()));
    let cleanup = Cleanup(vec![path.clone()]);
    let file = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path).with_context(|| format!("create {}", path.display()))?;
    let (t0, c0) = (Instant::now(), crate::perf::thread_cpu_seconds());
    let mut out = io::BufWriter::with_capacity(IO_BUF, file);
    crate::bcm::decode(packed, &mut out)?;
    let mut file = out.into_inner().map_err(|e| e.into_error())?;
    file.seek(io::SeekFrom::Start(0))?;
    if let (Some(c0), Some(c1)) = (c0, crate::perf::thread_cpu_seconds()) {
        ctx.reg.native.lock().unwrap().push((format!("{label} (in arc-unpack)"), c1 - c0, t0.elapsed().as_secs_f64()));
    }
    Ok((file, cleanup))
}

/// FitGirl's lzma2 stage decoded on a thread of arc-unpack's (`xz::decode`), at the priority the
/// 7-Zip process had (`perf::raise_stage_thread`): with magic2 and a build script filling the CPU
/// beside it (FS22), a normal-priority thread would get less of it than that process did. The
/// log line says "(in arc-unpack)".
fn xz_here(label: &str, input: Stream, ctx: &Ctx) -> Stream {
    let (mut w, r) = pipe(8);
    let (native, report, tune) = (ctx.reg.native.clone(), format!("{label} (in arc-unpack)"), ctx.tune);
    ctx.reg.worker(report.clone(), move || {
        if tune {
            crate::perf::raise_stage_thread();
        }
        let (t0, c0) = (Instant::now(), crate::perf::thread_cpu_seconds());
        crate::xz::decode(&mut BufReader::with_capacity(IO_BUF, input), &mut w)?;
        w.finish()?;
        if let (Some(c0), Some(c1)) = (c0, crate::perf::thread_cpu_seconds()) {
            native.lock().unwrap().push((report, c1 - c0, t0.elapsed().as_secs_f64()));
        }
        Ok(())
    });
    Box::new(r)
}

/// Codecs that read a whole record, batch or chunk, work on it, write it, and read nothing
/// meanwhile (reverse-engineered): the stage before them stops as soon as the few MB of pipe
/// between are full. (MiB of read-ahead in front, MiB behind.) By SHA-256:
/// - ucrn.exe: a batch at a time, decoded in parallel, then written (448, 448: a batch and its
///   output each fit its 446 MiB budget);
/// - the 2018 XTool builds (`xt`): a full barrier per record (256, 0);
/// - cls-pzlib.dll: no read while a chunk is restored (512, 0).
/// `ARC_UNPACK_READAHEAD=<text>` gives (256, 0) to any codec whose label contains it, `=off`
/// turns this off. The same process gets the same bytes in the same order: only buffering.
fn barrier_codec(spec: &ExtSpec) -> (usize, usize) {
    const UCRN: &str = "0c19ea829bbd7b8fba706e4f3a6e25510263bccdea7909e31b376610e9d98716";
    const PZLIB: &str = "1b382ddcc9db8cf7f6edfa505201e9720d65dee400e8cd0ea80a36a9facafc60";
    match std::env::var("ARC_UNPACK_READAHEAD") {
        Ok(v) if v.eq_ignore_ascii_case("off") => return (0, 0),
        Ok(v) if !v.is_empty() && spec.label.contains(v.as_str()) => return (256, 0),
        _ => {}
    }
    let name = |p: &str| Path::new(p).file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let exe = spec.argv.first().map(String::as_str).unwrap_or("");
    if name(exe) == "ucrn.exe" && file_sha256(Path::new(exe)).as_deref() == Some(UCRN) {
        return (448, 448);
    }
    if name(exe).starts_with("xtool") && file_sha256(Path::new(exe)).is_some_and(|h| crate::xtsplit::OLD_XTOOL.contains(&h.as_str())) {
        return (256, 0);
    }
    if let Some(dll) = spec.argv.get(1)
        && name(dll) == "cls-pzlib.dll"
        && file_sha256(Path::new(dll)).as_deref() == Some(PZLIB)
    {
        return (512, 0);
    }
    (0, 0)
}

/// A file's SHA-256 in hex, once per path and size.
pub(crate) fn file_sha256(p: &Path) -> Option<String> {
    static SEEN: Mutex<Vec<(PathBuf, u64, Option<String>)>> = Mutex::new(Vec::new());
    let len = std::fs::metadata(p).ok()?.len();
    let mut seen = SEEN.lock().unwrap();
    if let Some((_, _, h)) = seen.iter().find(|(q, l, _)| q == p && *l == len) {
        return h.clone();
    }
    let h = crate::tools::sha256_file(p).ok().map(|d| crate::extract::hex(&d));
    seen.push((p.to_path_buf(), len, h.clone()));
    h
}

/// `input` read ahead into a pipe of up to `mib` MiB on its own thread: at most an eighth of
/// the free RAM (a sixteenth of a RAM limit), at least the usual 8 MiB. An error upstream
/// reaches the reader as an error, never as a short stream.
fn readahead(mut input: Stream, mib: usize, label: String, ctx: &Ctx) -> Stream {
    let (free, _) = crate::guard::memory();
    let mut cap = (free >> 20) / 8;
    if let Some(limit) = crate::memlimit::get() {
        cap = cap.min((limit >> 20) / 16);
    }
    let depth = (mib as u64).min(cap).max(8) as usize;
    let (mut w, r) = pipe(depth);
    ctx.reg.worker(label, move || {
        let mut buf = vec![0u8; crate::pipe::CHUNK];
        loop {
            let n = input.read(&mut buf).context("reading stage input")?;
            if n == 0 {
                break;
            }
            match w.write_all(&buf[..n]) {
                Ok(()) => {}
                // The next stage stopped reading early: as in `feed`, its checks tell.
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
                Err(e) => return Err(e).context("passing stage data on"),
            }
        }
        match w.finish() {
            Ok(()) => Ok(()),
            // The next stage stopped reading before the end: as above.
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(e) => Err(e).context("passing stage data on"),
        }
    });
    Box::new(r)
}

/// Restores a precomp.inside stream with several plain precomp.exe processes (see `pcfsplit`).
fn precomp_split(spec: ExtSpec, exe: PathBuf, input: Stream, ctx: &Ctx) -> Result<Stream> {
    if crate::guard::free_space(&ctx.temp_dir).is_some_and(|f| f < crate::pcfsplit::MIN_FREE) {
        return external(spec, input, ctx);
    }
    let input = tee_if_requested(&spec, input)?;
    let (header, rest) = match crate::pcfsplit::probe(input, crate::pcfsplit::Version::V043)? {
        crate::pcfsplit::Plan::Split { header, rest } => (header, rest),
        crate::pcfsplit::Plan::Single { reason, replay } => {
            eprintln!("note: {}: not split ({reason}); precomp.inside restores it", spec.label);
            return external_untee(spec, replay, ctx);
        }
    };
    let (label, rank, tune, reg) = (format!("{} (split)", spec.label), spec.rank, ctx.tune, ctx.reg.clone());
    let spawn: crate::pcfsplit::Spawn = Box::new(move |dir: &Path, pcf: &Path, out: &Path| {
        // (Absolute paths: the exe's hooks take names starting with "null" or "out" as its pipe.)
        let mut cmd = Command::new(&exe);
        cmd.arg("-r").arg(format!("-o{}", out.display())).arg(pcf).current_dir(dir);
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        apply_child_flags(&mut cmd, tune);
        let child = cmd.spawn().with_context(|| format!("{label}: failed to start {}", exe.display()))?;
        let job = crate::perf::CpuJob::track(&child);
        if tune {
            crate::perf::tune_child(&child, false);
            crate::perf::register_stage(child.id(), rank);
        }
        let child = Arc::new(Mutex::new(child));
        reg.children.lock().unwrap().push(ChildInfo { label: label.clone(), child: child.clone(), started: Instant::now(), job });
        Ok(child)
    });
    let (base, ctx2) = (spec.clone(), ctx.clone());
    let single: crate::pcfsplit::Single = Box::new(move |s: Stream| external_untee(base.clone(), s, &ctx2));
    let reg = ctx.reg.clone();
    let workers = crate::pcfsplit::workers(crate::pcfsplit::Version::V043);
    let aborted = ctx.reg.aborted.clone();
    crate::pcfsplit::run(crate::pcfsplit::Version::V043, header, rest, workers, Default::default(), &ctx.temp_dir, spawn, single, aborted, move |label, f| reg.worker(label, f), &spec.label)
}

/// Restores a pref stream (precomp 0.4.8, `precomp.exe -ostdout -r stdin`) with several copies of
/// that command, each on a part of the stream (see `pcfsplit`): its PCF on stdin, its output into
/// a file on stdout, in the part's own folder (precomp's temp files go there). Anything they
/// can't do goes through the stage's own command, as before.
fn pref_split(spec: ExtSpec, input: Stream, ctx: &Ctx) -> Result<Stream> {
    if crate::guard::free_space(&ctx.temp_dir).is_some_and(|f| f < crate::pcfsplit::MIN_FREE) {
        return external(spec, input, ctx);
    }
    let input = tee_if_requested(&spec, input)?;
    let (header, rest) = match crate::pcfsplit::probe(input, crate::pcfsplit::Version::V048)? {
        crate::pcfsplit::Plan::Split { header, rest } => (header, rest),
        crate::pcfsplit::Plan::Single { reason, replay } => {
            eprintln!("note: {}: not split ({reason}); precomp.exe restores it whole", spec.label);
            return external_untee(spec, replay, ctx);
        }
    };
    let (label, rank, tune, reg) = (format!("{} (split)", spec.label), spec.rank, ctx.tune, ctx.reg.clone());
    let (exe, args) = (PathBuf::from(&spec.argv[0]), spec.argv[1..].to_vec());
    let spawn: crate::pcfsplit::Spawn = Box::new(move |dir: &Path, pcf: &Path, out: &Path| {
        let mut cmd = Command::new(&exe);
        cmd.args(&args).current_dir(dir);
        let stdin = std::fs::File::open(pcf).with_context(|| format!("open {}", pcf.display()))?;
        let stdout = std::fs::File::create(out).with_context(|| format!("create {}", out.display()))?;
        cmd.stdin(stdin).stdout(stdout).stderr(Stdio::null());
        apply_child_flags(&mut cmd, tune);
        let child = cmd.spawn().with_context(|| format!("{label}: failed to start {}", exe.display()))?;
        let job = crate::perf::CpuJob::track(&child);
        if tune {
            crate::perf::tune_child(&child, false);
            crate::perf::register_stage(child.id(), rank);
        }
        let child = Arc::new(Mutex::new(child));
        reg.children.lock().unwrap().push(ChildInfo { label: label.clone(), child: child.clone(), started: Instant::now(), job });
        Ok(child)
    });
    let (base, ctx2) = (spec.clone(), ctx.clone());
    let single: crate::pcfsplit::Single = Box::new(move |s: Stream| external_untee(base.clone(), s, &ctx2));
    let reg = ctx.reg.clone();
    let workers = crate::pcfsplit::workers(crate::pcfsplit::Version::V048);
    let aborted = ctx.reg.aborted.clone();
    crate::pcfsplit::run(crate::pcfsplit::Version::V048, header, rest, workers, Default::default(), &ctx.temp_dir, spawn, single, aborted, move |label, f| reg.worker(label, f), &spec.label)
}

/// Decodes a cls-zstd.dll stream with several codec hosts, one group of whole videos each (see
/// `bikzsplit`).
fn bink_split(spec: ExtSpec, input: Stream, ctx: &Ctx) -> Result<Stream> {
    let input = tee_if_requested(&spec, input)?;
    let mut base = spec.clone();
    base.label = format!("{} (split)", spec.label);
    let ctx2 = ctx.clone();
    // (The DLL folder as working folder, as for one copy: it writes no files.)
    let spawn = move |_item: u64| -> Result<crate::bikzsplit::Worker> {
        let mut cmd = command(&base, Path::new(""), Path::new(""), workdir_of(&base, &None), ctx2.tune);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        let sp = spawn_child(&base, cmd, &ctx2)?;
        let (label, tail, child) = (base.label.clone(), sp.stderr_tail.clone(), sp.child);
        let mut stdin = sp.stdin.unwrap();
        Ok(crate::bikzsplit::Worker {
            input: Box::new(move |d| stdin.write_all(d)),
            output: Box::new(sp.stdout.unwrap()),
            wait: Box::new(move || {
                let status = child.lock().unwrap().wait()?;
                if status.success() { Ok(()) } else { Err(exit_error(&label, status, &tail)) }
            }),
        })
    };
    let (one, ctx3) = (spec.clone(), ctx.clone());
    let single: crate::bikzsplit::Single = Box::new(move |s: Stream| external_untee(one.clone(), s, &ctx3));
    let (reg, reg2) = (ctx.reg.clone(), ctx.reg.clone());
    let workers = crate::bikzsplit::workers();
    let stop = crate::bikzsplit::Stop { aborted: ctx.reg.aborted.clone(), stalled: ctx.reg.stalled.clone() };
    crate::bikzsplit::run(input, workers, spawn, single, stop, move || reg.kill_all(), move |label, f| reg2.worker(label, f), &spec.label)
}

/// Decodes a cls-lzo1xl.dll stream with several codec hosts, one part (whole records) each (see
/// `uelrsplit`).
fn uelr_split(spec: ExtSpec, input: Stream, ctx: &Ctx) -> Result<Stream> {
    let input = tee_if_requested(&spec, input)?;
    let mut base = spec.clone();
    base.label = format!("{} (split)", spec.label);
    let ctx2 = ctx.clone();
    // (The DLL folder as working folder, as for one copy: it writes no files.)
    let spawn = move |_item: u64| -> Result<crate::bikzsplit::Worker> {
        let mut cmd = command(&base, Path::new(""), Path::new(""), workdir_of(&base, &None), ctx2.tune);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        let sp = spawn_child(&base, cmd, &ctx2)?;
        let (label, tail, child) = (base.label.clone(), sp.stderr_tail.clone(), sp.child);
        let mut stdin = sp.stdin.unwrap();
        Ok(crate::bikzsplit::Worker {
            input: Box::new(move |d| stdin.write_all(d)),
            output: Box::new(sp.stdout.unwrap()),
            wait: Box::new(move || {
                let status = child.lock().unwrap().wait()?;
                if status.success() { Ok(()) } else { Err(exit_error(&label, status, &tail)) }
            }),
        })
    };
    let (one, ctx3) = (spec.clone(), ctx.clone());
    let single: crate::bikzsplit::Single = Box::new(move |s: Stream| external_untee(one.clone(), s, &ctx3));
    let (reg, reg2) = (ctx.reg.clone(), ctx.reg.clone());
    let workers = crate::uelrsplit::workers();
    let stop = crate::bikzsplit::Stop { aborted: ctx.reg.aborted.clone(), stalled: ctx.reg.stalled.clone() };
    crate::uelrsplit::run(input, workers, spawn, single, stop, move || reg.kill_all(), move |label, f| reg2.worker(label, f), &spec.label)
}

/// Decodes an xtool stream with up to `workers` xtool processes (see `xtsplit`).
fn xtool_split(spec: ExtSpec, header: Vec<u8>, rest: Stream, workers: usize, ctx: &Ctx) -> Result<Stream> {
    let (base, ctx2) = (spec.clone(), ctx.clone());
    let spawn = move |_chunk: u64| -> Result<crate::xtsplit::Worker> {
        let mut spec = base.clone();
        spec.label = format!("{} (split)", base.label);
        // Each its own folder, whatever a config says (xtool finds its plugins next to itself).
        spec.workdir = None;
        let own_dir = own_workdir(&spec, &ctx2)?;
        let mut cmd = command(&spec, Path::new(""), Path::new(""), workdir_of(&spec, &own_dir), ctx2.tune);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        let sp = spawn_child(&spec, cmd, &ctx2)?;
        let (label, tail) = (spec.label.clone(), sp.stderr_tail.clone());
        Ok(crate::xtsplit::Worker {
            stdin: sp.stdin.unwrap(),
            stdout: sp.stdout.unwrap(),
            child: sp.child,
            exit_error: Box::new(move |status| exit_error(&label, status, &tail)),
            keep: Box::new(own_dir),
        })
    };
    let (reg, reg2) = (ctx.reg.clone(), ctx.reg.clone());
    crate::xtsplit::run(header, rest, workers, spawn, move || reg.kill_all(), move |label, f| reg2.worker(label, f), &spec.label)
}

/// Decodes a 2018-XTool stream with up to `workers` processes (see `xtsplit::run_old`), each
/// with twice its share of the CPUs as its thread count (at least 2, so it restores the way the
/// original does with t100p): their threads wait at every record's end, and a short stream
/// with few groups still gets most of the CPUs.
fn xtool_split_old(spec: ExtSpec, header: Vec<u8>, rest: Stream, workers: usize, ctx: &Ctx) -> Result<Stream> {
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let mut k = (cpus * 2).div_ceil(workers.max(1)).clamp(2, cpus.max(2));
    // The 32-bit 0.9 build sees at most 32 CPUs (WOW64), so the original never runs it past t32
    // (about 15 MB of deflate state per thread in its 2 GB of address space).
    if file_sha256(Path::new(&spec.argv[0])).as_deref() == Some(crate::xtsplit::OLD_XTOOL[2]) {
        k = k.min(32);
    }
    let mut base = spec.clone();
    base.argv[1] = crate::xtsplit::old_threads_arg(&spec.argv[1], k);
    base.label = format!("{} (split)", spec.label);
    // Each its own folder, whatever a config says (0.9 works in its exe folder anyway).
    base.workdir = None;
    let ctx2 = ctx.clone();
    let spawn = move |_item: u64| -> Result<crate::xtsplit::Worker> {
        let own_dir = own_workdir(&base, &ctx2)?;
        let mut cmd = command(&base, Path::new(""), Path::new(""), workdir_of(&base, &own_dir), ctx2.tune);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        let sp = spawn_child(&base, cmd, &ctx2)?;
        let (label, tail) = (base.label.clone(), sp.stderr_tail.clone());
        Ok(crate::xtsplit::Worker {
            stdin: sp.stdin.unwrap(),
            stdout: sp.stdout.unwrap(),
            child: sp.child,
            exit_error: Box::new(move |status| exit_error(&label, status, &tail)),
            keep: Box::new(own_dir),
        })
    };
    let (reg, reg2) = (ctx.reg.clone(), ctx.reg.clone());
    crate::xtsplit::run_old(crate::xtsplit::Layout::OldXtool, header, rest, workers, spawn, move || reg.kill_all(), move |label, f| reg2.worker(label, f), &spec.label)
}

/// Decodes a pZLib v3 stream with up to `workers` processes (see `xtsplit::PZLIB_V3`), each with
/// twice its share of the CPUs as its thread count (at least 2, at most 32: it is 32-bit, so the
/// original's t100p never gives it more under WOW64), as for the 2018 XTool.
fn pzlib_split(spec: ExtSpec, header: Vec<u8>, rest: Stream, workers: usize, ctx: &Ctx) -> Result<Stream> {
    let cpus = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let k = (cpus * 2).div_ceil(workers.max(1)).clamp(2, cpus.max(2)).min(32);
    let mut base = spec.clone();
    base.argv = crate::xtsplit::pzlib_threads_args(&spec.argv, k);
    base.label = format!("{} (split)", spec.label);
    // Each its own folder, whatever a config says (it writes no files).
    base.workdir = None;
    let ctx2 = ctx.clone();
    let spawn = move |_item: u64| -> Result<crate::xtsplit::Worker> {
        let own_dir = own_workdir(&base, &ctx2)?;
        let mut cmd = command(&base, Path::new(""), Path::new(""), workdir_of(&base, &own_dir), ctx2.tune);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
        let sp = spawn_child(&base, cmd, &ctx2)?;
        let (label, tail) = (base.label.clone(), sp.stderr_tail.clone());
        Ok(crate::xtsplit::Worker {
            stdin: sp.stdin.unwrap(),
            stdout: sp.stdout.unwrap(),
            child: sp.child,
            exit_error: Box::new(move |status| exit_error(&label, status, &tail)),
            keep: Box::new(own_dir),
        })
    };
    let (reg, reg2) = (ctx.reg.clone(), ctx.reg.clone());
    crate::xtsplit::run_old(crate::xtsplit::Layout::PzlibV3, header, rest, workers, spawn, move || reg.kill_all(), move |label, f| reg2.worker(label, f), &spec.label)
}

/// The extension written right after a placeholder in a command ("{output}.mp3" -> ".mp3").
fn placeholder_ext(argv: &[String], ph: &str) -> String {
    argv.iter()
        .find_map(|a| a.find(ph).map(|i| a[i + ph.len()..].chars().take_while(|c| *c == '.' || c.is_ascii_alphanumeric()).collect()))
        .unwrap_or_default()
}

/// Runs one codec process to completion, writing its output into `w`. Handles every combination
/// of stdin/temp-file input and stdout/temp-file output.
fn run_process(spec: &ExtSpec, mut input: Stream, w: &mut PipeWriter, ctx: &Ctx) -> Result<()> {
    let id = format!("{}-{}", std::process::id(), unique());
    let tin = ctx.temp_dir.join(format!("arcunp-{id}.in"));
    let tout = ctx.temp_dir.join(format!("arcunp-{id}.out"));
    // "{input}.mpz" in the command: the file is the placeholder's path plus that extension.
    let with_ext = |base: &Path, ph: &str| {
        let ext = placeholder_ext(&spec.argv, ph);
        PathBuf::from(format!("{}{ext}", base.display()))
    };
    let own_dir = own_workdir(spec, ctx)?;
    let (spec, _scratch) = own_scratch(spec.clone(), ctx)?;
    let spec = &spec;
    let in_file = with_ext(&tin, "{input}");
    let out_file = match &spec.datafile {
        Some(name) => workdir_of(spec, &own_dir).join(name),
        None => with_ext(&tout, "{output}"),
    };
    let _cleanup = Cleanup(vec![tin.clone(), tout.clone(), in_file.clone(), out_file.clone()]);
    if spec.input_file {
        let mut f = io::BufWriter::with_capacity(IO_BUF, std::fs::File::create(&in_file).context("create input temp file")?);
        io::copy(&mut input, &mut f).context("writing codec input temp file")?;
        f.flush()?;
    }
    let mut cmd = command(spec, &tin, &tout, workdir_of(spec, &own_dir), ctx.tune);
    cmd.stdin(if spec.input_file { Stdio::null() } else { Stdio::piped() });
    cmd.stdout(if spec.output_file { Stdio::null() } else { Stdio::piped() });
    let sp = spawn_child(spec, cmd, ctx)?;
    let feeder = sp.stdin.map(|s| std::thread::spawn(move || feed(input, s)));
    // The output is read in pieces of up to 1 MiB: io::copy from a BufReader fills its buffer,
    // where on its own it reads 8 KiB at a time, a ReadFile each (16,384 for a 128 MB
    // 4x4:b128mb:rzw block's output file; `replay` of 512 MB through testfilter with an output
    // file: 66,055 read calls before, 1,031 after, the same through its stdout: 66,582 and 1,558).
    if let Some(out) = sp.stdout {
        io::copy(&mut BufReader::with_capacity(IO_BUF, out), w).context("reading codec stdout")?;
    }
    let status = sp.child.lock().unwrap().wait()?;
    if let Some(f) = feeder {
        f.join().map_err(|_| anyhow!("feeder panicked"))??;
    }
    if !status.success() {
        return Err(exit_error(&spec.label, status, &sp.stderr_tail));
    }
    if spec.output_file {
        let f = std::fs::File::open(&out_file).context("codec did not create its output file")?;
        io::copy(&mut BufReader::with_capacity(IO_BUF, f), w)?;
    }
    Ok(())
}

struct Cleanup(Vec<PathBuf>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

struct RemoveDir(PathBuf);
impl Drop for RemoveDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Like FreeArc, an external process without a configured working folder gets its own empty
/// one: some codecs keep fixed-name temp files there. Razor's stdio build (rz-1.03.7-stdio.exe
/// with razor.dll, "Razor Stdio Patch"; reverse-engineered) creates razor.tmp2 and razor.tmp1
/// (share mode 0) in its working folder and deletes them at the end: a second copy in the same
/// folder fails, and the first to finish deletes the other's files (Slime Rancher 2). xtool and
/// rtool spill to `<exe name>-vm.tmp` there.
fn own_workdir(spec: &ExtSpec, ctx: &Ctx) -> Result<Option<RemoveDir>> {
    if spec.workdir.is_some() {
        return Ok(None);
    }
    let dir = ctx.temp_dir.join(format!("arcunp-{}-{}.cwd", std::process::id(), unique()));
    std::fs::create_dir_all(&dir).with_context(|| format!("create working folder {}", dir.display()))?;
    Ok(Some(RemoveDir(dir)))
}

const SCRATCH: &str = "--scratch=";

/// The folder a codec is told to keep its scratch file in: fogg's `--scratch=<folder>`.
pub(crate) fn scratch_folder(arg: &str) -> Option<&str> {
    arg.get(..SCRATCH.len()).filter(|p| p.eq_ignore_ascii_case(SCRATCH)).map(|_| &arg[SCRATCH.len()..])
}

/// Gives a codec with `--scratch=<folder>` a new folder of its own there. FitGirl's scripts add
/// `--scratch="{app}\temp-fitgirl"` to fogg's command, the folder they also name as unarc.dll's
/// work folder (which makes it), and delete it after every archive. Nothing made it here, and
/// fogg can't open its file in a folder that isn't there: it exits with code 1 and no message
/// once its input needs one (Waltz and Jam, Castlevania: Lords of Shadow). The script's own
/// folder wouldn't do either: it deletes that one while another archive is extracted early.
fn own_scratch(mut spec: ExtSpec, ctx: &Ctx) -> Result<(ExtSpec, Option<RemoveDir>)> {
    let Some(i) = spec.argv.iter().skip(1).position(|a| scratch_folder(a).is_some()).map(|i| i + 1) else {
        return Ok((spec, None));
    };
    let name = format!("arcunp-{}-{}.scratch", std::process::id(), unique());
    // Beside the game folder that may not be allowed, where the game folder itself is.
    let dir = match ctx.scratch_dir.as_ref().map(|d| d.join(&name)) {
        Some(d) if std::fs::create_dir_all(&d).is_ok() => d,
        _ => {
            let d = ctx.temp_dir.join(&name);
            std::fs::create_dir_all(&d).with_context(|| format!("create scratch folder {}", d.display()))?;
            d
        }
    };
    let abs = std::path::absolute(&dir).unwrap_or_else(|_| dir.clone());
    spec.argv[i] = format!("{SCRATCH}{}", abs.display());
    Ok((spec, Some(RemoveDir(dir))))
}

fn workdir_of<'a>(spec: &'a ExtSpec, own: &'a Option<RemoveDir>) -> &'a Path {
    own.as_ref().map(|d| d.0.as_path()).or(spec.workdir.as_deref()).unwrap_or(Path::new(""))
}

pub(crate) fn unique() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A build that carries its helpers (a release, run as administrator) takes no file or folder
    /// to write codec inputs to from the environment, only from --tee-dir; a development build
    /// takes both.
    #[test]
    fn only_development_builds_tee_where_the_environment_says() {
        use std::ffi::OsString;
        // As a program of the user's could set them.
        let set = |name: &str| match name {
            "ARC_UNPACK_TEE_DIR" => Some(OsString::from(r"C:\Windows")),
            "ARC_UNPACK_TEE_XTOOL" => Some(OsString::from(r"C:\Windows\System32\drivers\x.sys")),
            _ => None,
        };
        let xtool_only = |name: &str| set(name).filter(|_| name == "ARC_UNPACK_TEE_XTOOL");
        let flag = Path::new(r"D:\tee");
        let (folder, file) = (|p: &str| Some(TeeTo::Folder(PathBuf::from(p))), Some(TeeTo::File(PathBuf::from(r"C:\Windows\System32\drivers\x.sys"))));
        for is_xtool in [false, true] {
            assert_eq!(tee_target(None, set, true, is_xtool), None);
            assert_eq!(tee_target(None, xtool_only, true, is_xtool), None);
            assert_eq!(tee_target(Some(flag), set, true, is_xtool), folder(r"D:\tee"));
            assert_eq!(tee_target(Some(flag), set, false, is_xtool), folder(r"D:\tee"));
            assert_eq!(tee_target(None, set, false, is_xtool), folder(r"C:\Windows"));
        }
        assert_eq!(tee_target(None, xtool_only, false, true), file);
        assert_eq!(tee_target(None, xtool_only, false, false), None);
        assert_eq!(tee_target(None, |_| None, false, true), None);
    }

    /// A reader that hands out at most 3 bytes per read, as a pipe may.
    struct Trickle(io::Cursor<Vec<u8>>);
    impl Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let k = buf.len().min(3);
            self.0.read(&mut buf[..k])
        }
    }

    #[test]
    fn copy_n_never_writes_what_an_earlier_record_left_in_its_buffer() {
        let data: Vec<u8> = (0..100u8).collect();
        let mut input: Stream = Box::new(Trickle(io::Cursor::new(data.clone())));
        let mut buf = vec![0xAA; 64]; // left over from an earlier, bigger record
        let mut out = Vec::new();
        for n in [10u64, 1, 40, 49] {
            copy_n(&mut input, &mut out, n, &mut buf, "test stream").unwrap();
            buf.fill(0xEE); // whatever the buffer holds between records must not matter
        }
        assert_eq!(out, data);
        let err = copy_n(&mut input, &mut out, 5, &mut buf, "test stream").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(out, data);
    }
    use crate::config::{Codec, Config};

    #[test]
    fn four_by_four_workers_follow_free_ram() {
        const MB: u64 = 1 << 20;
        const GB: u64 = 1 << 30;
        let cfg = Config::default();
        let native = match &cfg.resolve("4x4:b256mb:lzma:64mb").unwrap()[0].codec {
            Codec::FourByFour(inner) => inner.clone(),
            c => panic!("{c:?}"),
        };
        let foreign = vec![crate::config::Stage {
            method: crate::method::parse_chain("bcm").remove(0),
            codec: Codec::Cls { dll: "cls-bcm.dll".into(), method: "bcm".into(), performance_cores: false },
        }];
        // Batman: Arkham City's 4x4:b256mb:bcm with 24 GB free on 32 threads: 1.5 GB per block,
        // 8 at once (it was 3).
        assert_eq!(four_by_four_workers(256 * MB, &foreign, 24 * GB, None, 32), 8);
        // Small blocks: one per CPU (it was at most 16).
        assert_eq!(four_by_four_workers(16 * MB, &foreign, 24 * GB, None, 32), 32);
        // Native LZMA needs less per block.
        assert_eq!(four_by_four_workers(256 * MB, &native, 24 * GB, None, 32), 16);
        // Little free RAM: still one; a RAM limit keeps its old, smaller budget.
        assert_eq!(four_by_four_workers(256 * MB, &foreign, 512 * MB, None, 32), 1);
        assert_eq!(four_by_four_workers(64 * MB, &foreign, 24 * GB, Some(8 * GB), 32), 2);
    }

    #[test]
    fn four_by_four_resolves_its_inner_method() {
        let cfg = Config::default();
        let st = cfg.resolve("4x4:b16mb:t4:lzma:1mb").unwrap();
        match &st[0].codec {
            Codec::FourByFour(inner) => assert_eq!(inner[0].method.full(), "lzma:1mb"),
            c => panic!("{c:?}"),
        }
        // Tornado has no decoder here: the block still goes to unarc.dll.
        assert!(!cfg.missing("4x4:tor:16mb:c3").is_empty());
        assert!(cfg.missing("4x4:b128mb:storing").is_empty());
    }

    #[test]
    fn four_by_four_blocks_come_out_in_order() {
        let mut data = 0i32.to_le_bytes().to_vec();
        let mut expect = Vec::new();
        for i in 0..40u8 {
            let block: Vec<u8> = (0..(1000 + i as usize * 37)).map(|j| (j as u8).wrapping_mul(i)).collect();
            // Every third block stored as is (original size -1), the rest through the inner method.
            let orig = if i % 3 == 0 { -1 } else { block.len() as i32 };
            data.extend_from_slice(&orig.to_le_bytes());
            data.extend_from_slice(&(block.len() as i32).to_le_bytes());
            data.extend_from_slice(&block);
            expect.extend_from_slice(&block);
        }
        let stages = Config::default().resolve("4x4:b1mb:storing").unwrap();
        let ctx = Ctx { temp_dir: std::env::temp_dir(), scratch_dir: None, host_dir: std::env::temp_dir(), tune: false, reg: Registry::default(), readahead: true };
        let mut out = Vec::new();
        build(&stages, Box::new(io::Cursor::new(data)), Some(expect.len() as u64), &ctx).unwrap().read_to_end(&mut out).unwrap();
        assert!(ctx.reg.join().is_empty());
        assert_eq!(out, expect);
    }

    /// Reused 4x4 buffers hold an earlier block's bytes (0xEE here, a byte no block has): none of
    /// them reaches a block, and the buffers come back after use.
    #[test]
    fn reused_four_by_four_buffers_hold_only_their_block() {
        let ctx = Ctx { temp_dir: std::env::temp_dir(), scratch_dir: None, host_dir: std::env::temp_dir(), tune: false, reg: Registry::default(), readahead: false };
        let storing = Config::default().resolve("storing").unwrap();
        let b = BlockBuffers::new(2);
        for n in [9000, 3000] {
            b.packed.0.send(vec![0xEE; n]).unwrap();
            b.decoded.0.send(vec![0xEE; n]).unwrap();
        }
        // A packed buffer comes back zeroed at its new length; too small, a new one is made.
        assert_eq!(b.packed(5000), vec![0u8; 5000]);
        assert_eq!(b.packed(5000), vec![0u8; 5000]);
        for len in [4000, 2500, 1] {
            let data: Vec<u8> = (0..len).map(|i| (i % 0xEE) as u8).collect();
            let out = decode_block(&storing, data.clone(), len, &ctx, &b).unwrap();
            assert_eq!(out, data);
            // Its packed buffer went back once the chain was done with it.
            assert_eq!(b.packed.1.try_recv().unwrap().capacity(), len);
            b.give_decoded(out);
        }
        assert!(ctx.reg.join().is_empty());
    }

    /// Many 4x4 blocks of changing sizes, some stored, each its own bytes: reused buffers never
    /// let one block's bytes into another's.
    #[test]
    fn four_by_four_blocks_of_changing_sizes() {
        let mut data = 0i32.to_le_bytes().to_vec();
        let mut expect = Vec::new();
        for i in 0..300usize {
            let len = [70_000, 3, 65_536, 200_001, 0, 4096, 131_072][i % 7] + i * 13;
            let block: Vec<u8> = (0..len).map(|j| ((i * 7 + j % 251) % 250) as u8).collect();
            let orig = if i % 5 == 0 { -1 } else { block.len() as i32 };
            data.extend_from_slice(&orig.to_le_bytes());
            data.extend_from_slice(&(block.len() as i32).to_le_bytes());
            data.extend_from_slice(&block);
            expect.extend_from_slice(&block);
        }
        let stages = Config::default().resolve("4x4:b1mb:storing").unwrap();
        let ctx = Ctx { temp_dir: std::env::temp_dir(), scratch_dir: None, host_dir: std::env::temp_dir(), tune: false, reg: Registry::default(), readahead: true };
        let mut out = Vec::new();
        build(&stages, Box::new(io::Cursor::new(data)), Some(expect.len() as u64), &ctx).unwrap().read_to_end(&mut out).unwrap();
        assert!(ctx.reg.join().is_empty());
        assert!(out == expect, "4x4 output differs");
    }

    /// arc.ini `header=1` without unpackcmd, as FreeArc 0.67 decodes it: flag 1 or 0 is dropped,
    /// any other first byte is data, and a stage with nothing after its first byte fails.
    #[test]
    fn flag_only_stage_drops_the_flag_byte() {
        let cfg: Config = toml::from_str("[methods.woohoo]\ncmd = ''").unwrap();
        let stages = cfg.resolve("woohoo").unwrap();
        let ctx = Ctx { temp_dir: std::env::temp_dir(), scratch_dir: None, host_dir: std::env::temp_dir(), tune: false, reg: Registry::default(), readahead: false };
        let decode = |input: Vec<u8>| {
            let mut out = Vec::new();
            build(&stages, Box::new(io::Cursor::new(input)), None, &ctx).unwrap().read_to_end(&mut out).map(|_| out)
        };
        let data: Vec<u8> = (0..300_000usize).map(|i| (i * 31) as u8).collect();
        assert_eq!(decode([vec![1], data.clone()].concat()).unwrap(), data);
        assert_eq!(decode([vec![0], data.clone()].concat()).unwrap(), data);
        assert_eq!(decode(vec![1, 9]).unwrap(), vec![9]);
        // Archives from FreeArc versions without the flag: the first byte stays.
        assert_eq!(decode([vec![7], data.clone()].concat()).unwrap(), [vec![7], data.clone()].concat());
        for nothing_after in [vec![], vec![1], vec![0], vec![7]] {
            assert!(decode(nothing_after.clone()).is_err(), "{nothing_after:?}");
        }
        assert!(ctx.reg.join().is_empty());
    }

    #[test]
    fn readahead_passes_bytes_and_errors_on() {
        let ctx = Ctx { temp_dir: std::env::temp_dir(), scratch_dir: None, host_dir: std::env::temp_dir(), tune: false, reg: Registry::default(), readahead: true };
        let data: Vec<u8> = (0..(3usize << 20) + 17).map(|i| (i * 7) as u8).collect();
        let mut out = Vec::new();
        readahead(Box::new(io::Cursor::new(data.clone())), 16, "t".into(), &ctx).read_to_end(&mut out).unwrap();
        assert_eq!(out, data);
        // An upstream that fails halfway: the reader gets an error, not a short stream.
        struct Fails(usize);
        impl Read for Fails {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::Error::other("upstream failed"));
                }
                self.0 -= 1;
                let n = b.len().min(1000);
                b[..n].fill(1);
                Ok(n)
            }
        }
        let mut out = Vec::new();
        assert!(readahead(Box::new(Fails(5)), 16, "t".into(), &ctx).read_to_end(&mut out).is_err());
        assert_eq!(ctx.reg.join().len(), 1);
    }

    /// `--scratch=` gets a new folder each time, where the install wants it (or in the temp folder
    /// if that can't be made), and it is gone once the codec is done.
    #[test]
    fn every_codec_gets_its_own_scratch_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let (temp, beside) = (tmp.path().join("temp"), tmp.path().join("game.arc-unpack-staging").join("scratch"));
        let spec = |args: &[&str]| ExtSpec {
            label: "fogg".into(),
            argv: args.iter().map(|a| a.to_string()).collect(),
            workdir: None,
            input_file: false,
            output_file: false,
            header: false,
            performance_cores: false,
            rank: 0,
            datafile: None,
        };
        let ctx = |scratch_dir: PathBuf| Ctx {
            temp_dir: temp.clone(),
            scratch_dir: Some(scratch_dir),
            host_dir: temp.clone(),
            tune: false,
            reg: Registry::default(),
            readahead: false,
        };
        let used = |s: &ExtSpec| PathBuf::from(scratch_folder(&s.argv[2]).unwrap());
        let named = r"D:\Games\Waltz\temp-fitgirl";
        let fogg = spec(&["fogg.exe", "-m2g", &format!("--scratch={named}"), "-t4"]);

        let there = ctx(beside.clone());
        let (a, a_dir) = own_scratch(fogg.clone(), &there).unwrap();
        let (b, b_dir) = own_scratch(fogg.clone(), &there).unwrap();
        assert!(used(&a) != used(&b));
        assert!(used(&a).is_dir() && used(&b).is_dir() && used(&a).starts_with(&beside), "{:?}", a.argv);
        assert_eq!((a.argv[1].as_str(), a.argv[3].as_str()), ("-m2g", "-t4"));
        drop((a_dir, b_dir));
        assert!(!used(&a).exists() && !used(&b).exists());

        // A file is in the way of the folder beside the game.
        let blocked = tmp.path().join("file");
        std::fs::write(&blocked, b"").unwrap();
        let (c, _c_dir) = own_scratch(fogg, &ctx(blocked)).unwrap();
        assert!(used(&c).is_dir() && used(&c).starts_with(&temp));

        // Any other codec: as it is.
        let plain = spec(&["xtool.exe", "decode", "-"]);
        let (d, none) = own_scratch(plain.clone(), &there).unwrap();
        assert!(none.is_none() && d.argv == plain.argv);
    }

    /// FitGirl's lzma2 stage on a thread of its own: the xz decoder's bytes, a cpu/wall line
    /// under its label, and a stream cut short reaching the next stage as an error.
    #[test]
    fn xz_stage_runs_on_its_own_thread() {
        let data = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/xz/dict-4k-crc32.xz")).unwrap();
        let mut expect = Vec::new();
        crate::xz::decode(&mut &data[..], &mut expect).unwrap();
        let ctx = Ctx { temp_dir: std::env::temp_dir(), scratch_dir: None, host_dir: std::env::temp_dir(), tune: true, reg: Registry::default(), readahead: true };
        let mut out = Vec::new();
        xz_here("lzma2", Box::new(io::Cursor::new(data.clone())), &ctx).read_to_end(&mut out).unwrap();
        assert!(ctx.reg.join().is_empty());
        assert!(out == expect && out.len() == 100_000);
        if cfg!(windows) {
            assert_eq!(ctx.reg.native.lock().unwrap()[0].0, "lzma2 (in arc-unpack)");
        }
        let mut out = Vec::new();
        assert!(xz_here("lzma2", Box::new(io::Cursor::new(data[..data.len() / 2].to_vec())), &ctx).read_to_end(&mut out).is_err());
        assert_eq!(ctx.reg.join().len(), 1);
    }

    /// FitGirl's bcm stage on the stage's thread: bcm's bytes through a temp file that is gone
    /// afterwards, a cpu/wall line under its label, and a damaged stream an error (which leaves
    /// the block to bcm.exe), with no temp file left either.
    #[test]
    fn bcm_stage_decodes_into_a_temp_file() {
        let data = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/bcm/text-100k-b16k.bcm")).unwrap();
        let mut expect = Vec::new();
        crate::bcm::decode(&data, &mut expect).unwrap();
        let tmp = std::env::temp_dir().join(format!("arcunp-bcm-stage-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let ctx = Ctx { temp_dir: tmp.clone(), scratch_dir: None, host_dir: tmp.clone(), tune: false, reg: Registry::default(), readahead: true };
        let (mut spill, cleanup) = bcm_here("bcm", &data, &ctx).unwrap();
        let mut out = Vec::new();
        spill.read_to_end(&mut out).unwrap();
        assert!(out == expect && out.len() == 100_000);
        drop(spill);
        drop(cleanup);
        assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
        if cfg!(windows) {
            assert_eq!(ctx.reg.native.lock().unwrap()[0].0, "bcm (in arc-unpack)");
        }
        let mut bad = data.clone();
        let k = bad.len() / 2;
        bad[k] ^= 0x55;
        assert!(bcm_here("bcm", &bad, &ctx).is_err());
        assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
