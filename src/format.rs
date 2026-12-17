//! FreeArc container parsing: footer -> control blocks -> directory -> data blocks + file entries.
//!
//! Layout (verified against real archives, see README):
//!   [header block "ArC\x01" + version][descriptor]
//!   [data block 0][data block 1]...            (no descriptors of their own)
//!   [directory block][descriptor]
//!   [footer block][descriptor]                 (footer descriptor ends exactly at EOF)
//!
//! Every descriptor is: "ArC\x01", type (varint), compressor (C string),
//! origsize (varint), compsize (varint), crc (u32), descriptor crc (u32).
//! The block's bytes sit immediately *before* its descriptor.
//!
//! The footer lists the control blocks (header, directories) with positions stored as
//! `footer_data_pos - pos`. A directory lists its data blocks with positions stored as
//! `dir_data_pos - pos`.
//!
//! Stock FreeArc uses standard CRC-32 everywhere. FitGirl's modified unarc.dll uses a CRC-32
//! with another polynomial (`crate::fgcrc`) everywhere instead. `Archive::checksum` records which
//! one the directory blocks match; file CRCs are verified with it. An archive that matches
//! neither (another modified unarc) keeps its files unverified.

use anyhow::{Context, Result, ensure};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub const SIGNATURE: &[u8; 4] = b"ArC\x01";

pub const BLOCK_DIR: u64 = 3;
pub const BLOCK_FOOTER: u64 = 4;

/// Cursor over an in-memory block with FreeArc's primitive decoders.
pub struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.remaining() >= n, "block truncated (wanted {n} bytes at offset {})", self.pos);
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// FreeArc variable-length integer. The number of trailing 1-bits in the first byte gives
    /// the length: `xxxxxxx0` = 1 byte (value >> 1), `xxxxxx01` = 2 bytes (>> 2), ...,
    /// `x1111111` = 8 bytes (>> 8), `11111111` = marker followed by a plain 8-byte value.
    pub fn varint(&mut self) -> Result<u64> {
        let first = *self.buf.get(self.pos).context("block truncated (varint)")?;
        let len = first.trailing_ones() as usize + 1;
        if len == 9 {
            let b = self.take(9)?;
            return Ok(u64::from_le_bytes(b[1..9].try_into().unwrap()));
        }
        let b = self.take(len)?;
        let mut v = 0u64;
        for (i, &byte) in b.iter().enumerate() {
            v |= (byte as u64) << (8 * i);
        }
        Ok(v >> len)
    }

    pub fn cstr(&mut self) -> Result<String> {
        let rest = &self.buf[self.pos..];
        let end = rest.iter().position(|&b| b == 0).context("unterminated string")?;
        let s = String::from_utf8_lossy(&rest[..end]).into_owned();
        self.pos += end + 1;
        Ok(s)
    }

    pub fn u32le(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn skip(&mut self, n: usize) -> Result<()> {
        self.take(n).map(|_| ())
    }
}

#[derive(Debug, Clone)]
pub struct ControlBlock {
    pub kind: u64,
    pub method: String,
    pub pos: u64,
    pub origsize: u64,
    pub compsize: u64,
    pub crc: u32,
}

#[derive(Debug, Clone)]
pub struct DataBlock {
    pub method: String,
    pub pos: u64,
    pub compsize: u64,
    /// Indices into `Archive::entries`, in stream order.
    pub first_entry: usize,
    pub entry_count: usize,
    /// Sum of file sizes = size of the fully decoded block.
    pub origsize: u64,
}

impl DataBlock {
    pub fn entries(&self) -> std::ops::Range<usize> {
        self.first_entry..self.first_entry + self.entry_count
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    /// Relative path with '/' separators, as stored in the archive (untrusted).
    pub path: String,
    pub size: u64,
    pub mtime: u32,
    pub is_dir: bool,
    pub crc: u32,
}

/// Which CRC-32 an archive's checksums are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checksum {
    /// Stock FreeArc: standard CRC-32 (zlib's).
    Standard,
    /// FitGirl's unarc.dll: CRC-32 with the reflected polynomial 0x0895171B.
    FitGirl,
    /// Neither matched: file CRCs can't be checked.
    Unknown,
}

impl Checksum {
    pub fn verifies(self) -> bool {
        self != Checksum::Unknown
    }

    pub fn hash(self, data: &[u8]) -> u32 {
        let mut h = self.hasher();
        h.update(data);
        h.finalize()
    }

    pub fn hasher(self) -> Crc {
        match self {
            Checksum::FitGirl => Crc::FitGirl(crate::fgcrc::Hasher::new()),
            _ => Crc::Standard(crc32fast::Hasher::new()),
        }
    }

    /// For `arc-unpack list`.
    pub fn describe(self) -> &'static str {
        match self {
            Checksum::Standard => "standard CRC-32",
            Checksum::FitGirl => "FitGirl CRC-32",
            Checksum::Unknown => "unknown checksums",
        }
    }

    /// The kind whose CRC of `data` is `crc`.
    fn of(data: &[u8], crc: u32) -> Checksum {
        if crc32fast::hash(data) == crc {
            Checksum::Standard
        } else if crate::fgcrc::hash(data) == crc {
            Checksum::FitGirl
        } else {
            Checksum::Unknown
        }
    }
}

/// A running CRC of either kind.
pub enum Crc {
    Standard(crc32fast::Hasher),
    FitGirl(crate::fgcrc::Hasher),
}

impl Crc {
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Crc::Standard(h) => h.update(data),
            Crc::FitGirl(h) => h.update(data),
        }
    }

    pub fn finalize(self) -> u32 {
        match self {
            Crc::Standard(h) => h.finalize(),
            Crc::FitGirl(h) => h.finalize(),
        }
    }
}

#[derive(Debug)]
pub struct Archive {
    pub path: PathBuf,
    pub len: u64,
    pub blocks: Vec<DataBlock>,
    pub entries: Vec<Entry>,
    /// The CRC-32 the archive's checksums are (file CRCs are checked with it, unless Unknown).
    pub checksum: Checksum,
    /// Set when the footer or a directory block is compressed with a method chain arc-unpack
    /// doesn't decode itself (FreeArc decodes any chain there): why, e.g. "its directory is
    /// compressed with ...". `blocks` and `entries` are empty then, and only unarc.dll, which
    /// reads the directory itself, can extract the archive (whole).
    pub unlisted: Option<String>,
}

impl Archive {
    pub fn name(&self) -> String {
        self.path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
    }

    pub fn open(path: &Path) -> Result<Archive> {
        let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let len = f.metadata()?.len();
        let unlisted = |block: &str, cb: &ControlBlock| Archive {
            path: path.to_path_buf(),
            len,
            blocks: Vec::new(),
            entries: Vec::new(),
            checksum: Checksum::Unknown,
            unlisted: Some(format!("its {block} is compressed with '{}', which arc-unpack doesn't decode itself", cb.method)),
        };

        let footer = find_footer(&mut f, len).with_context(|| format!("{}: no FreeArc footer", path.display()))?;
        let Some(footer_bytes) = read_control_block(&mut f, &footer)? else { return Ok(unlisted("footer", &footer)) };
        let footer_pos = footer.pos;

        let mut c = Cursor::new(&footer_bytes);
        let n = c.varint()?;
        let mut controls = Vec::new();
        for _ in 0..n {
            let kind = c.varint()?;
            let method = c.cstr()?;
            let rel = c.varint()?;
            let origsize = c.varint()?;
            let compsize = c.varint()?;
            let crc = c.u32le()?;
            let pos = footer_pos.checked_sub(rel).context("control block position before start of file")?;
            ensure!(pos + compsize <= len, "control block past end of file");
            controls.push(ControlBlock { kind, method, pos, origsize, compsize, crc });
        }

        let mut archive = Archive {
            path: path.to_path_buf(),
            len,
            blocks: Vec::new(),
            entries: Vec::new(),
            checksum: Checksum::Unknown,
            unlisted: None,
        };
        let mut kinds = Vec::new();
        for cb in controls.iter().filter(|c| c.kind == BLOCK_DIR) {
            let Some(bytes) = read_control_block(&mut f, cb)? else { return Ok(unlisted("directory", cb)) };
            kinds.push(Checksum::of(&bytes, cb.crc));
            parse_directory(&bytes, cb.pos, &mut archive)
                .with_context(|| format!("{}: bad directory block at {}", path.display(), cb.pos))?;
        }
        ensure!(!kinds.is_empty(), "{}: footer lists no directory block", path.display());
        if kinds.iter().all(|k| *k == kinds[0]) {
            archive.checksum = kinds[0];
        }
        // unarc.dll: "control block failed CRC check".
        if archive.checksum.verifies() {
            ensure!(
                archive.checksum.hash(&footer_bytes) == footer.crc,
                "{}: the archive's footer failed its CRC check (the file is damaged)",
                path.display()
            );
        }
        Ok(archive)
    }

    pub fn total_size(&self) -> u64 {
        self.entries.iter().filter(|e| !e.is_dir).map(|e| e.size).sum()
    }

    /// Compressed bytes in the data blocks; the whole file when the directory isn't read.
    pub fn packed_size(&self) -> u64 {
        if self.unlisted.is_some() { self.len } else { self.blocks.iter().map(|b| b.compsize).sum() }
    }
}

/// Scan the tail of the file backwards for the footer descriptor.
fn find_footer(f: &mut File, len: u64) -> Result<ControlBlock> {
    let tail_len = len.min(1 << 16);
    f.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail)?;
    let base = len - tail_len;

    // The last candidate that ends exactly at EOF and whose own descriptor CRC is right (either
    // kind) wins; failing that, the best of the others (EOF first, then a right CRC).
    let mut best: Option<(u8, ControlBlock)> = None;
    let mut end = tail.len();
    while let Some(p) = find_last(&tail[..end], SIGNATURE) {
        end = p;
        let Ok((desc, desc_end, desc_ok)) = parse_descriptor(&tail[p..]) else { continue };
        if desc.kind != BLOCK_FOOTER || !is_method_name(&desc.method) {
            continue;
        }
        let desc_pos = base + p as u64;
        let Some(pos) = desc_pos.checked_sub(desc.compsize) else { continue };
        let found = ControlBlock { pos, ..desc };
        let score = 2 * (desc_pos + desc_end as u64 == len) as u8 + desc_ok as u8;
        if score == 3 {
            return Ok(found);
        }
        if best.as_ref().is_none_or(|(s, _)| score > *s) {
            best = Some((score, found));
        }
    }
    best.map(|(_, b)| b).context("footer descriptor not found in the last 64 KiB")
}

fn find_last(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}

fn is_method_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// Parses a descriptor starting at the signature. Returns the block info (pos = 0), its length,
/// and whether its own CRC (over everything before it, either kind) is right.
fn parse_descriptor(buf: &[u8]) -> Result<(ControlBlock, usize, bool)> {
    let mut c = Cursor::new(buf);
    ensure!(c.take(4)? == SIGNATURE, "no signature");
    let kind = c.varint()?;
    let method = c.cstr()?;
    let origsize = c.varint()?;
    let compsize = c.varint()?;
    let crc = c.u32le()?;
    let covered = c.pos;
    let desc_crc = c.u32le()?;
    let desc_ok = Checksum::of(&buf[..covered], desc_crc) != Checksum::Unknown;
    Ok((ControlBlock { kind, method, pos: 0, origsize, compsize, crc }, c.pos, desc_ok))
}

/// A control block's contents. FreeArc (0.67 Unarc/ArcStructure.h openCompressedCheckCRC, through
/// DecompressMem) decodes them with any method chain, as data blocks; None when the chain has a
/// method arc-unpack doesn't decode itself.
fn read_control_block(f: &mut File, cb: &ControlBlock) -> Result<Option<Vec<u8>>> {
    f.seek(SeekFrom::Start(cb.pos))?;
    let mut raw = vec![0u8; usize::try_from(cb.compsize)?];
    f.read_exact(&mut raw)?;
    // What every archive seen so far has: storing or one lzma.
    let chain = crate::method::parse_chain(&cb.method);
    match chain.as_slice() {
        [m] if m.name == "storing" => return Ok(Some(raw)),
        [m] if m.name == "lzma" => {
            let params = crate::lzma::LzmaParams::from_method(m)?;
            let mut out = Vec::with_capacity(cb.origsize as usize);
            crate::lzma::decode(&params, &mut &raw[..], &mut out, Some(cb.origsize))?;
            ensure!(out.len() as u64 == cb.origsize, "control block decoded to wrong size");
            return Ok(Some(out));
        }
        _ => {}
    }
    match crate::config::resolve_builtin(&cb.method) {
        Ok(stages) => decode_control_block(&stages, raw, cb.origsize).with_context(|| format!("control block ({})", cb.method)).map(Some),
        Err(_) => Ok(None),
    }
}

/// Any other chain of built-in methods (lzma+storing, 4x4:lzma, ...): through the same stages
/// as data blocks. As in DecompressMem, exactly `origsize` bytes must come out.
fn decode_control_block(stages: &[crate::config::Stage], raw: Vec<u8>, origsize: u64) -> Result<Vec<u8>> {
    use crate::stage::{Ctx, Registry};
    let reg = Registry::default();
    // (Built-in stages start no programs: the folders aren't used.)
    let ctx = Ctx { temp_dir: std::env::temp_dir(), scratch_dir: None, host_dir: PathBuf::new(), tune: false, reg: reg.clone(), readahead: false };
    let mut out = Vec::with_capacity(origsize.min(64 << 20) as usize);
    let read = crate::stage::build(stages, Box::new(std::io::Cursor::new(raw)), Some(origsize), &ctx)
        .and_then(|s| s.take(origsize.saturating_add(1)).read_to_end(&mut out).map_err(anyhow::Error::from));
    let errors = reg.join();
    ensure!(out.len() as u64 <= origsize, "decodes to more than its {origsize} bytes");
    if let Some(e) = errors.into_iter().next() {
        return Err(e);
    }
    read?;
    ensure!(out.len() as u64 == origsize, "decoded to {} bytes, expected {origsize}", out.len());
    Ok(out)
}

fn parse_directory(bytes: &[u8], dir_pos: u64, archive: &mut Archive) -> Result<()> {
    let mut c = Cursor::new(bytes);
    let nblocks = c.varint()? as usize;
    let mut files_per_block = Vec::with_capacity(nblocks);
    for _ in 0..nblocks {
        files_per_block.push(c.varint()? as usize);
    }
    let mut methods = Vec::with_capacity(nblocks);
    for _ in 0..nblocks {
        methods.push(c.cstr()?);
    }
    let mut positions = Vec::with_capacity(nblocks);
    for _ in 0..nblocks {
        let rel = c.varint()?;
        positions.push(dir_pos.checked_sub(rel).context("data block position before start of file")?);
    }
    let mut compsizes = Vec::with_capacity(nblocks);
    for _ in 0..nblocks {
        compsizes.push(c.varint()?);
    }

    let ndirs = c.varint()? as usize;
    let mut dirs = Vec::with_capacity(ndirs);
    for _ in 0..ndirs {
        dirs.push(c.cstr()?);
    }

    let nfiles: usize = files_per_block.iter().sum();
    let mut names = Vec::with_capacity(nfiles);
    for _ in 0..nfiles {
        names.push(c.cstr()?);
    }
    let mut dir_no = Vec::with_capacity(nfiles);
    for _ in 0..nfiles {
        dir_no.push(c.varint()? as usize);
    }
    let mut sizes = Vec::with_capacity(nfiles);
    for _ in 0..nfiles {
        sizes.push(c.varint()?);
    }
    let mut times = Vec::with_capacity(nfiles);
    for _ in 0..nfiles {
        times.push(c.u32le()?);
    }
    let mut isdir = Vec::with_capacity(nfiles);
    for _ in 0..nfiles {
        isdir.push(c.u8()? != 0);
    }
    let mut crcs = Vec::with_capacity(nfiles);
    for _ in 0..nfiles {
        crcs.push(c.u32le()?);
    }
    // Optional tagged fields: (tag, size, payload)* terminated by tag 0. Best effort.
    while c.remaining() > 0 {
        let tag = c.varint()?;
        if tag == 0 {
            break;
        }
        let size = c.varint()? as usize;
        c.skip(size)?;
    }

    let base = archive.entries.len();
    for i in 0..nfiles {
        let dir = dirs.get(dir_no[i]).with_context(|| format!("file {i} has bad directory index"))?;
        let path = if dir.is_empty() { names[i].clone() } else { format!("{dir}/{}", names[i]) };
        archive.entries.push(Entry { path, size: sizes[i], mtime: times[i], is_dir: isdir[i], crc: crcs[i] });
    }

    let mut first = base;
    for b in 0..nblocks {
        let range = first..first + files_per_block[b];
        let origsize = archive.entries[range.clone()].iter().filter(|e| !e.is_dir).map(|e| e.size).sum();
        ensure!(
            positions[b] + compsizes[b] <= dir_pos,
            "data block {b} ({}..+{}) overlaps the directory at {dir_pos}",
            positions[b],
            compsizes[b]
        );
        archive.blocks.push(DataBlock {
            method: methods[b].clone(),
            pos: positions[b],
            compsize: compsizes[b],
            first_entry: first,
            entry_count: files_per_block[b],
            origsize,
        });
        first = range.end;
    }
    Ok(())
}

/// Encoder for FreeArc varints (used by tests and the synthetic-archive writer).
pub fn encode_varint(v: u64) -> Vec<u8> {
    for len in 1..=8u32 {
        if v < (1u64 << (7 * len)) {
            let tag = (1u64 << (len - 1)) - 1; // len-1 trailing ones
            let x = (v << len) | tag;
            return x.to_le_bytes()[..len as usize].to_vec();
        }
    }
    let mut out = vec![0xFF];
    out.extend_from_slice(&v.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(v: u64) -> Vec<u8> {
        crate::format::encode_varint(v)
    }

    #[test]
    fn varint_roundtrip_all_lengths() {
        for v in [0u64, 1, 127, 128, 16383, 16384, (1 << 21) - 1, 1 << 21, 1 << 28, 36_554_469_692, (1 << 56) - 1, 1 << 56, u64::MAX] {
            let b = enc(v);
            let mut c = Cursor::new(&b);
            assert_eq!(c.varint().unwrap(), v, "value {v}");
            assert_eq!(c.remaining(), 0, "value {v} consumed wrong length");
        }
    }

    #[test]
    fn varint_matches_real_bytes() {
        // From a real archive's footer: 83 e5 3c = 498864, 55 06 = 405, b5 08 = 557.
        let mut c = Cursor::new(&[0x83, 0xe5, 0x3c, 0x55, 0x06, 0xb5, 0x08, 0x10]);
        assert_eq!(c.varint().unwrap(), 498864);
        assert_eq!(c.varint().unwrap(), 405);
        assert_eq!(c.varint().unwrap(), 557);
        assert_eq!(c.varint().unwrap(), 8);
    }

    #[test]
    fn checksum_kinds() {
        assert_eq!(Checksum::of(b"123456789", 0xCBF4_3926), Checksum::Standard);
        assert_eq!(Checksum::of(b"123456789", 0xF9CD_CB20), Checksum::FitGirl);
        assert_eq!(Checksum::of(b"123456789", 0x1234_5678), Checksum::Unknown);
        for kind in [Checksum::Standard, Checksum::FitGirl] {
            let mut h = kind.hasher();
            h.update(b"1234");
            h.update(b"56789");
            assert_eq!(h.finalize(), kind.hash(b"123456789"));
        }
    }

    /// Control blocks in other chains of built-in methods: exactly their recorded size must come
    /// out (DecompressMem's check), and a stage's error is reported.
    #[test]
    fn control_block_chains_decode_to_their_size() {
        let stored = crate::config::resolve_builtin("storing+storing").unwrap();
        assert_eq!(decode_control_block(&stored, b"abc".to_vec(), 3).unwrap(), b"abc");
        assert!(decode_control_block(&stored, b"abcd".to_vec(), 3).is_err());
        assert!(decode_control_block(&stored, b"ab".to_vec(), 3).is_err());
        // A damaged descriptor's size: an error, not an overflow.
        assert!(decode_control_block(&stored, b"abc".to_vec(), u64::MAX).is_err());
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8 ^ (i / 700) as u8).collect();
        let mut packed = 0i32.to_le_bytes().to_vec();
        for chunk in data.chunks(1500) {
            let mut lz = Vec::new();
            let opts = lzma_rs::compress::Options { unpacked_size: lzma_rs::compress::UnpackedSize::SkipWritingToHeader };
            lzma_rs::lzma_compress_with_options(&mut &chunk[..], &mut lz, &opts).unwrap();
            let lz = lz.split_off(5);
            packed.extend((chunk.len() as i32).to_le_bytes());
            packed.extend((lz.len() as i32).to_le_bytes());
            packed.extend(lz);
        }
        let four = crate::config::resolve_builtin("4x4:b1mb:lzma:d1m").unwrap();
        assert_eq!(decode_control_block(&four, packed.clone(), data.len() as u64).unwrap(), data);
        let cut = packed[..packed.len() - 10].to_vec();
        assert!(decode_control_block(&four, cut, data.len() as u64).is_err());
    }

    #[test]
    fn descriptor_crc_of_a_fitgirl_header() {
        // Every FitGirl archive's header descriptor: storing, 8 bytes, block CRC f664dce3,
        // descriptor CRC f6d0be5a (FitGirl CRC-32 of everything before it).
        let mut d = vec![0x41, 0x72, 0x43, 0x01, 0x02];
        d.extend_from_slice(b"storing\0");
        d.extend_from_slice(&[0x10, 0x10, 0xe3, 0xdc, 0x64, 0xf6]);
        d.extend_from_slice(&0xF6D0_BE5Au32.to_le_bytes());
        let (cb, len, ok) = parse_descriptor(&d).unwrap();
        assert_eq!((cb.method.as_str(), cb.origsize, cb.compsize, cb.crc, len, ok), ("storing", 8, 8, 0xF664_DCE3, d.len(), true));
        *d.last_mut().unwrap() ^= 1;
        assert!(!parse_descriptor(&d).unwrap().2);
    }
}
