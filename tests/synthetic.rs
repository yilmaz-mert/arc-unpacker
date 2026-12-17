//! End-to-end tests: build FreeArc archives byte-for-byte (same layout as the format docs in
//! src/format.rs), then run the real arc-unpack binary on them.

use arc_unpack::format::encode_varint as varint;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MTIME: u32 = 1_600_000_000;

struct F {
    path: &'static str,
    data: Vec<u8>,
    is_dir: bool,
    bad_crc: bool,
}

fn file(path: &'static str, data: Vec<u8>) -> F {
    F { path, data, is_dir: false, bad_crc: false }
}
fn dir(path: &'static str) -> F {
    F { path, data: Vec::new(), is_dir: true, bad_crc: false }
}

/// Turns a block's data into what is stored.
type Encode = fn(Vec<u8>) -> Vec<u8>;

struct B {
    method: &'static str,
    files: Vec<F>,
    /// Turns the block's concatenated file data into the stored payload.
    encode: Encode,
}

fn xor(mut d: Vec<u8>) -> Vec<u8> {
    d.iter_mut().for_each(|b| *b ^= 0x5A);
    d
}

fn lzma_raw(d: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    let opts = lzma_rs::compress::Options { unpacked_size: lzma_rs::compress::UnpackedSize::SkipWritingToHeader };
    lzma_rs::lzma_compress_with_options(&mut &d[..], &mut out, &opts).unwrap();
    out.split_off(5) // drop props + dict size: FreeArc stores the raw stream
}

/// A raw LZMA stream at any lc/lp/pb (lzma-rs writes only lc3:lp0:pb2; FitGirl uses up to
/// lc8:lp4:pb4), with or without the end marker FreeArc's encoder always writes
/// (C_LZMA.cpp: writeEndMark = 1).
fn lzma_raw_with(d: &[u8], lc: u32, lp: u32, pb: u32, end_marker: bool) -> Vec<u8> {
    use std::io::Write;
    let mut o = lzma_rust2::LzmaOptions::with_preset(6);
    (o.lc, o.lp, o.pb, o.dict_size) = (lc, lp, pb, 4 << 20);
    let mut w = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &o, end_marker).unwrap();
    w.write_all(d).unwrap();
    w.finish().unwrap()
}

fn pseudo_random(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2654435761).max(1);
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn cstr(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

fn descriptor(out: &mut Vec<u8>, kind: u64, method: &str, orig: usize, comp: usize, crc: u32, hash: fn(&[u8]) -> u32) {
    let start = out.len();
    out.extend_from_slice(b"ArC\x01");
    out.extend(varint(kind));
    cstr(out, method);
    out.extend(varint(orig as u64));
    out.extend(varint(comp as u64));
    out.extend(crc.to_le_bytes());
    let dcrc = hash(&out[start..]);
    out.extend(dcrc.to_le_bytes());
}

fn split_path(p: &str) -> (&str, &str) {
    p.rsplit_once('/').unwrap_or(("", p))
}

/// Builds a complete archive. `std_crc = false` stores bogus block CRCs, like a modified FreeArc
/// whose checksum arc-unpack doesn't know.
fn build(blocks: Vec<B>, std_crc: bool) -> Vec<u8> {
    build_with(blocks, crc32fast::hash, !std_crc)
}

/// Builds a complete archive whose checksums (files, blocks, descriptors) are `hash`; with
/// `bogus`, the block CRCs are wrong.
fn build_with(blocks: Vec<B>, hash: fn(&[u8]) -> u32, bogus: bool) -> Vec<u8> {
    // The directory with an end marker, as FreeArc writes it: unarc.dll decodes control blocks as
    // a stream (CompressionLibrary.cpp DecompressMem), which fails without one (C_LZMA.cpp).
    build_full(blocks, hash, bogus, ("lzma:mfbt4:d8m", |d| lzma_raw_with(&d, 3, 0, 2, true)), "storing")
}

/// `build_with`, with the directory block compressed by `dir.1` as method `dir.0`, and the
/// footer (stored as it is) described as `footer_method`.
fn build_full(blocks: Vec<B>, hash: fn(&[u8]) -> u32, bogus: bool, dir: (&str, Encode), footer_method: &str) -> Vec<u8> {
    let bogus = |c: u32| if bogus { !c } else { c };
    let mut out = Vec::new();
    let hdr = b"ArC\x01\x00\x00\x06\x07".to_vec();
    out.extend(&hdr);
    descriptor(&mut out, 1, "storing", 8, 8, bogus(hash(&hdr)), hash);

    let mut positions = Vec::new();
    let mut sizes = Vec::new();
    for b in &blocks {
        let raw: Vec<u8> = b.files.iter().flat_map(|f| f.data.clone()).collect();
        let payload = (b.encode)(raw);
        positions.push(out.len() as u64);
        sizes.push(payload.len() as u64);
        out.extend(payload);
    }

    let dir_pos = out.len() as u64;
    let mut d = Vec::new();
    d.extend(varint(blocks.len() as u64));
    for b in &blocks {
        d.extend(varint(b.files.len() as u64));
    }
    for b in &blocks {
        cstr(&mut d, b.method);
    }
    for p in &positions {
        d.extend(varint(dir_pos - p));
    }
    for s in &sizes {
        d.extend(varint(*s));
    }
    let all: Vec<&F> = blocks.iter().flat_map(|b| b.files.iter()).collect();
    let mut dirs: Vec<&str> = vec![""];
    for f in &all {
        let (dname, _) = split_path(f.path);
        if !dirs.contains(&dname) {
            dirs.push(dname);
        }
    }
    d.extend(varint(dirs.len() as u64));
    for dn in &dirs {
        cstr(&mut d, dn);
    }
    for f in &all {
        cstr(&mut d, split_path(f.path).1);
    }
    for f in &all {
        let idx = dirs.iter().position(|x| *x == split_path(f.path).0).unwrap();
        d.extend(varint(idx as u64));
    }
    for f in &all {
        d.extend(varint(f.data.len() as u64));
    }
    for _ in &all {
        d.extend(MTIME.to_le_bytes());
    }
    for f in &all {
        d.push(f.is_dir as u8);
    }
    for f in &all {
        let c = if f.is_dir { 0 } else { hash(&f.data) };
        d.extend((if f.bad_crc { c ^ 1 } else { c }).to_le_bytes());
    }
    d.extend(varint(0));
    let dcomp = (dir.1)(d.clone());
    out.extend(&dcomp);
    descriptor(&mut out, 3, dir.0, d.len(), dcomp.len(), bogus(hash(&d)), hash);

    let footer_pos = out.len() as u64;
    let mut ft = Vec::new();
    ft.extend(varint(2));
    ft.extend(varint(1));
    cstr(&mut ft, "storing");
    ft.extend(varint(footer_pos));
    ft.extend(varint(8));
    ft.extend(varint(8));
    ft.extend(bogus(hash(&hdr)).to_le_bytes());
    ft.extend(varint(3));
    cstr(&mut ft, dir.0);
    ft.extend(varint(footer_pos - dir_pos));
    ft.extend(varint(d.len() as u64));
    ft.extend(varint(dcomp.len() as u64));
    ft.extend(bogus(hash(&d)).to_le_bytes());
    ft.push(0); // locked
    ft.extend(varint(0)); // old comment
    cstr(&mut ft, ""); // recovery settings
    ft.extend(varint(0)); // comment
    out.extend(&ft);
    descriptor(&mut out, 4, footer_method, ft.len(), ft.len(), bogus(hash(&ft)), hash);
    out
}

/// FreeArc's 4x4 layout (C_4x4.cpp): version 0, then [original size i32, packed size i32, data]
/// per block, each block (100 bytes here, so there are several) packed with lzma.
fn four_by_four_lzma(d: Vec<u8>) -> Vec<u8> {
    let mut out = 0i32.to_le_bytes().to_vec();
    for chunk in d.chunks(100) {
        let packed = lzma_raw(chunk.to_vec());
        out.extend((chunk.len() as i32).to_le_bytes());
        out.extend((packed.len() as i32).to_le_bytes());
        out.extend(packed);
    }
    out
}

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Env {
        let env = Env { dir: tempfile::tempdir().unwrap() };
        let filter = env!("CARGO_BIN_EXE_testfilter").replace('\\', "/");
        let cfg = format!(
            r#"
codec_dir = "codecs"

[methods.xorpipe]
cmd = '"{filter}"'

[methods.xorfile]
cmd = '"{filter}" {{input}} {{output}}'
header = false

[methods.xorfail]
cmd = '"{filter}" --fail'
header = false

[methods.failnow]
cmd = '"{filter}" --fail-now'
header = false

[methods.hang]
cmd = '"{filter}" --hang'
header = false

[methods.dialog]
cmd = '"{filter}" --dialog'
header = false

[methods.scratch]
cmd = '"{filter}" --scratch="no such folder/temp-fitgirl"'
header = false

[methods.scratchfile]
cmd = '"{filter}" --scratch="no such folder/temp-fitgirl"'
header = true

[methods.failsilent]
cmd = '"{filter}" --fail-silent'
header = false

[methods.lockcwd]
cmd = '"{filter}" --lockcwd'
header = false
"#
        );
        std::fs::create_dir_all(env.p("codecs")).unwrap();
        std::fs::write(env.p("codecs.toml"), cfg).unwrap();
        env
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn write_archive(&self, name: &str, blocks: Vec<B>, std_crc: bool) -> PathBuf {
        let path = self.p(name);
        std::fs::write(&path, build(blocks, std_crc)).unwrap();
        path
    }

    /// An archive with FitGirl's CRC-32 (the checksum of FitGirl's modified unarc.dll) throughout.
    fn write_fitgirl_archive(&self, name: &str, blocks: Vec<B>) -> PathBuf {
        let path = self.p(name);
        std::fs::write(&path, build_with(blocks, arc_unpack::fgcrc::hash, false)).unwrap();
        path
    }

    fn run(&self, args: &[&str]) -> Output {
        let out = Command::new(env!("CARGO_BIN_EXE_arc-unpack"))
            .current_dir(self.dir.path())
            .args(args)
            .output()
            .unwrap();
        eprintln!(
            "--- arc-unpack {args:?} -> {:?}\nstdout:\n{}\nstderr:\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn assert_file(root: &Path, rel: &str, want: &[u8]) {
    let p = root.join(rel);
    let got = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    assert!(got == want, "{rel}: content differs ({} vs {} bytes)", got.len(), want.len());
    let mtime = std::fs::metadata(&p).unwrap().modified().unwrap();
    assert_eq!(mtime.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(), MTIME as u64, "{rel}: mtime");
}

fn main_blocks() -> Vec<B> {
    vec![
        B { method: "storing", files: vec![dir("emptydir"), file("plain.txt", b"stored as-is\n".to_vec())], encode: |d| d },
        B {
            method: "lzma:mfbt4:d8m",
            files: vec![
                file("sub/a.txt", b"hello from lzma\n".repeat(1000)),
                file("sub/b.bin", pseudo_random(3 << 20, 1)),
                file("zero.dat", Vec::new()),
            ],
            encode: lzma_raw,
        },
        // header=1 stage, flag byte 1: run the codec on the rest.
        B { method: "xorpipe", files: vec![file("x/one.bin", pseudo_random(1_500_000, 2))], encode: |d| [vec![1], xor(d)].concat() },
        // header=1 stage, flag byte 0: payload stored raw, codec not run.
        B { method: "xorpipe", files: vec![file("x/raw.bin", pseudo_random(70_000, 3))], encode: |d| [vec![0], d].concat() },
        // Two-stage chain: compressed by lzma, then by xorfile (temp-file codec).
        B { method: "lzma:d8m+xorfile", files: vec![file("y/c.bin", b"chain ".repeat(200_000))], encode: |d| xor(lzma_raw(d)) },
    ]
}

fn check_main_output(out: &Path) {
    assert!(out.join("emptydir").is_dir());
    assert_file(out, "plain.txt", b"stored as-is\n");
    assert_file(out, "sub/a.txt", &b"hello from lzma\n".repeat(1000));
    assert_file(out, "sub/b.bin", &pseudo_random(3 << 20, 1));
    assert_file(out, "zero.dat", b"");
    assert_file(out, "x/one.bin", &pseudo_random(1_500_000, 2));
    assert_file(out, "x/raw.bin", &pseudo_random(70_000, 3));
    assert_file(out, "y/c.bin", &b"chain ".repeat(200_000));
}

#[test]
fn list_parses_synthetic_archive() {
    let env = Env::new();
    env.write_archive("a.arc", main_blocks(), true);
    let o = env.run(&["list", "a.arc", "--files"]);
    assert!(o.status.success());
    let t = text(&o);
    assert!(t.contains("7 files + 1 dirs"), "{t}");
    assert!(t.contains("standard CRC-32"));
    assert!(t.contains("lzma:d8m+xorfile"));
}

#[test]
fn extract_all_codec_kinds() {
    let env = Env::new();
    env.write_archive("a.arc", main_blocks(), true);
    let o = env.run(&["extract", "a.arc", "-o", "out", "-c", "codecs.toml", "-j", "3", "--writers", "4"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("7 files CRC OK"), "{}", text(&o));
    check_main_output(&env.p("out"));

    // Existing files are refused without --overwrite, accepted with it.
    let o = env.run(&["extract", "a.arc", "-o", "out", "-c", "codecs.toml"]);
    assert_eq!(o.status.code(), Some(2));
    let o = env.run(&["extract", "a.arc", "-o", "out", "-c", "codecs.toml", "--overwrite"]);
    assert!(o.status.success());
    check_main_output(&env.p("out"));
}

#[test]
fn test_mode_writes_nothing() {
    let env = Env::new();
    env.write_archive("a.arc", main_blocks(), true);
    let o = env.run(&["test", "a.arc", "-c", "codecs.toml"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("7 files CRC OK"));
    assert!(!env.p("out").exists());
}

/// `replay` of a saved LZMA stage input (ARC_UNPACK_TEE_DIR): without --size it decodes up to
/// the stream's end marker, with --size exactly that much, and a stream it can't finish is an
/// error. (It used to tell the decoder the output was 0 bytes: it decoded nothing and passed.)
#[test]
fn replay_decodes_lzma_to_its_end() {
    let env = Env::new();
    let data = [b"replay me ".repeat(60_000), pseudo_random(200_000, 31)].concat();
    std::fs::write(env.p("marked.in"), lzma_raw_with(&data, 3, 0, 2, true)).unwrap();
    std::fs::write(env.p("unmarked.in"), lzma_raw_with(&data, 3, 0, 2, false)).unwrap();
    let replay = |file: &str, size: Option<usize>| {
        let size = size.map(|s| s.to_string());
        let mut args = vec!["replay", "-c", "codecs.toml", "-m", "lzma:d8m", file];
        if let Some(s) = &size {
            args.extend(["--size", s.as_str()]);
        }
        env.run(&args)
    };
    let want = format!("{} bytes in", data.len());
    let md5 = format!("md5 {:x}", md5::compute(&data));
    for size in [None, Some(data.len())] {
        let o = replay("marked.in", size);
        assert!(o.status.success() && text(&o).contains(&want) && text(&o).contains(&md5), "{}", text(&o));
    }
    // Without an end marker only the size says where the stream ends.
    let o = replay("unmarked.in", Some(data.len()));
    assert!(o.status.success() && text(&o).contains(&md5), "{}", text(&o));
    assert!(!replay("unmarked.in", None).status.success());
    assert!(!replay("marked.in", Some(data.len() + 1)).status.success());
}

/// --tee-dir saves the built-in LZMA's input too, whole and named like a codec's (ranked by the
/// codec processes that decode before it), plus `-size<bytes>` when the LZMA is told its decoded
/// size, and `replay` decodes the copy as the install did. (This development build takes
/// ARC_UNPACK_TEE_DIR from the environment as well.)
#[test]
fn tee_dir_saves_lzma_input() {
    let env = Env::new();
    let data = [b"tee ".repeat(100_000), pseudo_random(500_000, 41)].concat();
    let blocks = vec![
        B { method: "lzma:d8m", files: vec![file("a.bin", data.clone())], encode: |d| lzma_raw_with(&d, 3, 0, 2, true) },
        // Decode order: xorfile (a codec process), then the LZMA.
        B { method: "lzma:d4m+xorfile", files: vec![file("b.bin", b"chain".repeat(10_000))], encode: |d| xor(lzma_raw_with(&d, 3, 0, 2, true)) },
        // Decode order: the LZMA, then xorfile: the LZMA isn't told a size (its output is
        // xorfile's input, not the block), so it reads to its end marker.
        B { method: "xorfile+lzma:d2m", files: vec![file("c.bin", pseudo_random(100_000, 43))], encode: |d| lzma_raw_with(&xor(d), 3, 0, 2, true) },
    ];
    env.write_archive("t.arc", blocks, true);
    let saved = |only: Option<&str>| {
        let dir = env.p(if only.is_some() { "tee-only" } else { "tee-all" });
        std::fs::create_dir_all(&dir).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_arc-unpack"));
        cmd.current_dir(env.dir.path()).args(["test", "t.arc", "-c", "codecs.toml"]);
        match only {
            Some(o) => cmd.env("ARC_UNPACK_TEE_DIR", &dir).env("ARC_UNPACK_TEE_ONLY", o),
            None => cmd.arg("--tee-dir").arg(&dir).env_remove("ARC_UNPACK_TEE_DIR").env_remove("ARC_UNPACK_TEE_ONLY"),
        };
        let o = cmd.output().unwrap();
        assert!(o.status.success(), "{}", text(&o));
        let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        (dir, names)
    };
    let (dir, names) = saved(None);
    let find = |prefix: &str| names.iter().find(|n| n.starts_with(prefix)).unwrap_or_else(|| panic!("no {prefix}* in {names:?}")).clone();
    let size_in = |name: &str| name.rsplit_once("-size").and_then(|(_, s)| s.strip_suffix(".in")).map(|s| s.parse::<usize>().unwrap());
    let first = find("0-lzma_d8m-");
    assert_eq!(std::fs::read(dir.join(&first)).unwrap(), lzma_raw_with(&data, 3, 0, 2, true));
    assert_eq!(size_in(&first), Some(data.len()), "{first}");
    assert_eq!(size_in(&find("1-lzma_d4m-")), Some(50_000), "{names:?}");
    let middle = find("0-lzma_d2m-");
    assert_eq!(size_in(&middle), None, "{middle}");
    assert_eq!(names.iter().filter(|n| n.starts_with("0-xorfile-")).count(), 2, "{names:?}");
    assert_eq!(names.len(), 5, "{names:?}");
    // Replayed with the size its name gives, and without: the same output.
    let md5 = format!("md5 {:x}", md5::compute(&data));
    let path = dir.join(&first).to_string_lossy().into_owned();
    let o = env.run(&["replay", "-c", "codecs.toml", "-m", "lzma:d8m", &path]);
    assert!(o.status.success() && text(&o).contains(&md5), "{}", text(&o));
    let o = env.run(&["replay", "-c", "codecs.toml", "-m", "lzma:d8m", &path, "--size", &data.len().to_string()]);
    assert!(o.status.success() && text(&o).contains(&md5), "{}", text(&o));
    let o = env.run(&["replay", "-c", "codecs.toml", "-m", "lzma:d2m", &dir.join(&middle).to_string_lossy()]);
    assert!(o.status.success() && text(&o).contains(&format!("md5 {:x}", md5::compute(xor(pseudo_random(100_000, 43))))), "{}", text(&o));
    // ARC_UNPACK_TEE_ONLY applies to it as to the codecs.
    let (_, names) = saved(Some("lzma:d4m"));
    assert!(names.len() == 1 && names[0].starts_with("1-lzma_d4m-"), "{names:?}");
}

/// An arc.ini method with header=1 and no unpackcmd (codecs.toml `cmd = ''`): as in FreeArc 0.67,
/// its flag byte is dropped and the rest is copied through, alone or inside a chain.
#[test]
fn flag_only_method_drops_its_flag_byte() {
    let env = Env::new();
    let cfg = std::fs::read_to_string(env.p("codecs.toml")).unwrap() + "\n[methods.buffered]\ncmd = ''\n";
    std::fs::write(env.p("codecs.toml"), cfg).unwrap();
    env.write_archive(
        "flag.arc",
        vec![
            B { method: "buffered", files: vec![file("f/one.bin", pseudo_random(200_000, 5))], encode: |d| [vec![1], d].concat() },
            B { method: "lzma:d8m+buffered", files: vec![file("f/two.txt", b"two ".repeat(50_000))], encode: |d| [vec![1], lzma_raw(d)].concat() },
        ],
        true,
    );
    let o = env.run(&["extract", "flag.arc", "-o", "out"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("2 files CRC OK"), "{}", text(&o));
    assert_file(&env.p("out"), "f/one.bin", &pseudo_random(200_000, 5));
    assert_file(&env.p("out"), "f/two.txt", &b"two ".repeat(50_000));
}

#[test]
fn crc_mismatch_is_reported() {
    let env = Env::new();
    let mut f = file("bad.bin", pseudo_random(10_000, 9));
    f.bad_crc = true;
    env.write_archive("bad.arc", vec![B { method: "lzma:d8m", files: vec![file("good.bin", vec![7; 5000]), f], encode: lzma_raw }], true);
    let o = env.run(&["extract", "bad.arc", "-o", "out"]);
    assert_eq!(o.status.code(), Some(2));
    let t = text(&o);
    assert!(t.contains("bad.bin") && t.contains("CRC mismatch"), "{t}");
    assert!(t.contains("1 files CRC OK"), "{t}");
}

#[test]
fn nonstandard_checksums_are_detected_not_misreported() {
    let env = Env::new();
    env.write_archive("mod.arc", vec![B { method: "storing", files: vec![file("f.bin", vec![1, 2, 3])], encode: |d| d }], false);
    let o = env.run(&["list", "mod.arc"]);
    assert!(text(&o).contains("unknown checksums"));
    let o = env.run(&["extract", "mod.arc", "-o", "out"]);
    assert!(o.status.success(), "{}", text(&o));
    let t = text(&o);
    assert!(t.contains("neither standard nor FitGirl CRC-32") && t.contains("1 complete but not CRC-checked"), "{t}");
    assert_file(&env.p("out"), "f.bin", &[1, 2, 3]);
}

/// FitGirl's archives use another CRC-32 throughout: files are verified with it, and a damaged
/// file is caught.
#[test]
fn fitgirl_checksums_are_verified() {
    let env = Env::new();
    let mut bad = file("bad.bin", pseudo_random(10_000, 4));
    bad.bad_crc = true;
    env.write_fitgirl_archive("fg.arc", vec![B { method: "lzma:d8m", files: vec![file("a.bin", vec![5; 3000]), file("b.bin", pseudo_random(20_000, 3))], encode: lzma_raw }]);
    env.write_fitgirl_archive("fgbad.arc", vec![B { method: "lzma:d8m", files: vec![file("good.bin", vec![7; 5000]), bad], encode: lzma_raw }]);
    let o = env.run(&["list", "fg.arc"]);
    assert!(text(&o).contains("FitGirl CRC-32"), "{}", text(&o));
    let o = env.run(&["extract", "fg.arc", "-o", "out"]);
    assert!(o.status.success(), "{}", text(&o));
    let t = text(&o);
    assert!(!t.contains("not CRC-checked") && !t.contains("cannot be verified"), "{t}");
    assert_file(&env.p("out"), "b.bin", &pseudo_random(20_000, 3));
    let o = env.run(&["extract", "fgbad.arc", "-o", "outbad"]);
    assert_eq!(o.status.code(), Some(2));
    let t = text(&o);
    assert!(t.contains("bad.bin") && t.contains("CRC mismatch"), "{t}");
}

/// FreeArc's 4x4 layout (C_4x4.cpp): int32 version 0, then per block [original size int32 (-1:
/// stored as is), packed size int32, data], each block packed on its own. Blocks of `block`
/// bytes; those numbered in `stored` are kept as is. (FreeArc sizes its buffers from the first
/// block, so no later block may be larger.)
fn four_by_four(d: &[u8], block: usize, stored: &[usize], inner: fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut out = 0i32.to_le_bytes().to_vec();
    for (i, chunk) in d.chunks(block).enumerate() {
        let (orig, data) = if stored.contains(&i) { (-1, chunk.to_vec()) } else { (chunk.len() as i32, inner(chunk)) };
        out.extend(orig.to_le_bytes());
        out.extend((data.len() as i32).to_le_bytes());
        out.extend(data);
    }
    out
}

/// unarc-host for `same_output_as_fitgirls_unarc_dll`: unarc-host-x86.exe in ARC_UNPACK_HOST_DIR
/// (where arc-unpack looks for it too), else the newest 32-bit build in this target folder.
fn unarc_host() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("ARC_UNPACK_HOST_DIR") {
        let p = Path::new(&dir).join("unarc-host-x86.exe");
        if p.is_file() {
            return Some(p);
        }
    }
    // <target>\debug\arc-unpack.exe -> <target>\i686-pc-windows-msvc\<profile>\unarc-host.exe
    let i686 = Path::new(env!("CARGO_BIN_EXE_arc-unpack")).parent()?.parent()?.join("i686-pc-windows-msvc");
    ["debug", "release"]
        .iter()
        .map(|p| i686.join(p).join("unarc-host.exe"))
        .filter(|p| p.is_file())
        .max_by_key(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok())
}

/// Every file and folder under `root` by relative path, with its content (None: a folder).
fn tree(root: &Path) -> std::collections::BTreeMap<String, Option<Vec<u8>>> {
    fn walk(root: &Path, dir: &Path, out: &mut std::collections::BTreeMap<String, Option<Vec<u8>>>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            if p.is_dir() {
                out.insert(rel, None);
                walk(root, &p, out);
            } else {
                out.insert(rel, Some(std::fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = Default::default();
    walk(root, root, &mut out);
    out
}

/// The repacks' own decoder as the reference, without downloads: archives with FitGirl's CRC-32
/// and method chains from FitGirl repacks that arc-unpack decodes itself (storing, LZMA with the
/// repacks' parameters, 4x4:lzma; the strings are from the benchmark's coverage records) are extracted by
/// arc-unpack and by FitGirl's unarc.dll through unarc-host, and the outputs compared byte for byte.
/// Needs ARC_UNPACK_TEST_UNARC_DLL (a repack's unarc.dll; it is copied, not changed) and the
/// 32-bit unarc-host (`cargo build --target i686-pc-windows-msvc --bin unarc-host`):
///   $env:ARC_UNPACK_TEST_UNARC_DLL = '...\unarc.dll'; cargo test --test synthetic unarc -- --ignored
#[test]
#[ignore = "needs FitGirl's unarc.dll (ARC_UNPACK_TEST_UNARC_DLL) and the 32-bit unarc-host"]
fn same_output_as_fitgirls_unarc_dll() {
    let chains: [Chain; 7] = [
        ("storing", |d| d),
        ("lzma:512m:a2:mfbt4:d512m:fb1024:mc10000:lc8", |d| lzma_raw_with(&d, 8, 0, 2, true)),
        ("lzma:ultra:512m:a2:mfbt4:fb1024:mc10000:lc8:lp4:pb4", |d| lzma_raw_with(&d, 8, 4, 4, true)),
        ("lzma:ultra:512m:a2:mfbt4:fb1024:mc10000:lc8:lp3:pb3", |d| lzma_raw_with(&d, 8, 3, 3, true)),
        ("lzma:512m:a1:mfbt4:fb273:mc10000:lc8:lp2:pb3", |d| lzma_raw_with(&d, 8, 2, 3, true)),
        // A bare number is the fast bytes, not the dictionary (Cricket 19).
        ("lzma:d512m:a2:bt4:1024:mc1000000000:lc8", |d| lzma_raw_with(&d, 8, 0, 2, true)),
        // FitGirl's 4x4:b256mb:lzma:... with 1 MiB blocks, as FreeArc writes them (b-sized, the
        // last shorter); the third stored, as FreeArc stores a block it can't shrink. (Blocks
        // smaller than the method's b, which FreeArc never writes, crash unarc.dll: 0xc0000374
        // with b256mb and 1 MiB blocks, 2026-11-29.)
        ("4x4:b1mb:lzma:ultra:128m:a2:mfbt4:fb1024:mc100000:lc8", |d| four_by_four(&d, 1 << 20, &[2], |b| lzma_raw_with(b, 8, 0, 2, true))),
    ];
    if let Some(failed) = differences_from_unarc_dll(&chains) {
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }
}

/// A block's method chain and how its data is packed for it.
type Chain = (&'static str, fn(Vec<u8>) -> Vec<u8>);

/// `same_output_as_fitgirls_unarc_dll` for these chains: what differs (None: skipped).
fn differences_from_unarc_dll(chains: &[Chain]) -> Option<Vec<String>> {
    let Some(dll) = std::env::var_os("ARC_UNPACK_TEST_UNARC_DLL").map(PathBuf::from) else {
        eprintln!("SKIP: set ARC_UNPACK_TEST_UNARC_DLL to a FitGirl repack's unarc.dll");
        return None;
    };
    assert!(dll.is_file(), "ARC_UNPACK_TEST_UNARC_DLL: no file {}", dll.display());
    let host = unarc_host().expect("no 32-bit unarc-host: cargo build --target i686-pc-windows-msvc --bin unarc-host");
    let env = Env::new();
    // unarc.dll alone in a folder: unarc-host also loads the CLS proxies next to it.
    let unarc_dir = env.p("unarc");
    std::fs::create_dir_all(&unarc_dir).unwrap();
    std::fs::copy(&dll, unarc_dir.join("unarc.dll")).unwrap();

    // Text with long-range repeats, incompressible runs, an empty file and an empty folder.
    let files = || {
        let mut text = Vec::new();
        for i in 0..40_000u32 {
            text.extend(format!("line {} of the synthetic install, {}\n", i % 977, i % 13).as_bytes());
        }
        let mixed: Vec<u8> = (0..6u32).flat_map(|i| [pseudo_random(150_000, 70 + i % 2), b"0123456789abcdef".repeat(4000)].concat()).collect();
        vec![
            dir("emptydir"),
            file("data/text.txt", text),
            file("data/random.bin", pseudo_random(700_000, 61)),
            file("data/zero.dat", Vec::new()),
            file("data/mixed.bin", mixed),
            file("top.txt", b"top level\n".to_vec()),
        ]
    };
    let mut failed = Vec::new();
    for (i, &(method, encode)) in chains.iter().enumerate() {
        let name = format!("c{i}.arc");
        let arc = env.write_fitgirl_archive(&name, vec![B { method, files: files(), encode }]);
        let (native, theirs, work) = (env.p(&format!("native{i}")), env.p(&format!("unarc{i}")), env.p(&format!("work{i}")));
        std::fs::create_dir_all(&work).unwrap();
        let o = env.run(&["extract", &name, "-o", &native.to_string_lossy()]);
        assert!(o.status.success(), "{method}: arc-unpack failed: {}", text(&o));
        // As arc-unpack runs it (extract.rs run_unarc).
        let o = Command::new(&host)
            .current_dir(&unarc_dir)
            .arg(unarc_dir.join("unarc.dll"))
            .arg("x")
            .arg(&arc)
            .arg("-o+")
            .arg(format!("-dp{}", theirs.display()))
            .arg(format!("-w{}", work.display()))
            .output()
            .unwrap();
        if !o.status.success() || String::from_utf8_lossy(&o.stderr).contains("unarc error") {
            failed.push(format!("{method}: unarc.dll failed ({}): {}", o.status, text(&o).trim()));
            continue;
        }
        let (ours, reference) = (tree(&native), tree(&theirs));
        let names = |t: &std::collections::BTreeMap<String, Option<Vec<u8>>>| t.keys().cloned().collect::<Vec<_>>();
        if names(&ours) != names(&reference) {
            failed.push(format!("{method}: different files: arc-unpack {:?}, unarc.dll {:?}", names(&ours), names(&reference)));
            continue;
        }
        for (path, data) in &ours {
            if *data != reference[path] {
                let len = |d: &Option<Vec<u8>>| d.as_ref().map_or(0, Vec::len);
                failed.push(format!("{method}: {path} differs ({} bytes from arc-unpack, {} from unarc.dll)", len(data), len(&reference[path])));
            }
        }
        eprintln!("{method}: {} files and folders, the same from both", ours.len());
    }
    Some(failed)
}

#[test]
fn path_traversal_is_refused() {
    let env = Env::new();
    env.write_archive(
        "evil.arc",
        vec![B { method: "storing", files: vec![file("../evil.txt", b"x".to_vec()), file("ok.txt", b"y".to_vec())], encode: |d| d }],
        true,
    );
    let o = env.run(&["extract", "evil.arc", "-o", "out"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o).contains("refusing path with '..'"), "{}", text(&o));
    assert!(!env.p("evil.txt").exists());
}

/// Codec processes running at once each get their own working folder, as under FreeArc: the
/// Razor stdio build keeps a fixed-name temp file there and crashes when two share one.
#[test]
fn concurrent_codecs_get_separate_working_folders() {
    let env = Env::new();
    let blocks = (0..4u32)
        .map(|i| B { method: "lockcwd", files: vec![file(["l/0.bin", "l/1.bin", "l/2.bin", "l/3.bin"][i as usize], pseudo_random(400_000, 10 + i))], encode: xor })
        .collect();
    env.write_archive("lock.arc", blocks, true);
    let o = env.run(&["extract", "lock.arc", "-o", "out", "-c", "codecs.toml", "-j", "4"]);
    assert!(o.status.success(), "{}", text(&o));
    for i in 0..4u32 {
        assert_file(&env.p("out"), &format!("l/{i}.bin"), &pseudo_random(400_000, 10 + i));
    }
    assert!(!env.p("codecs/testfilter.lock").exists());
}

#[test]
fn failing_codec_is_reported() {
    let env = Env::new();
    env.write_archive("fail.arc", vec![B { method: "xorfail", files: vec![file("f.bin", vec![0; 100_000])], encode: xor }], true);
    let o = env.run(&["extract", "fail.arc", "-o", "out", "-c", "codecs.toml"]);
    assert_eq!(o.status.code(), Some(2));
    let t = text(&o);
    assert!(t.contains("simulated codec failure") || t.contains("exit code: 3"), "{t}");
}

#[test]
fn missing_decoder_fails_fast_and_skip_missing_works() {
    let env = Env::new();
    env.write_archive(
        "m.arc",
        vec![
            B { method: "storing", files: vec![file("have.txt", b"ok".to_vec())], encode: |d| d },
            B { method: "magic9:x", files: vec![file("nope.bin", vec![1; 10])], encode: |d| d },
        ],
        true,
    );
    let o = env.run(&["extract", "m.arc", "-o", "out"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("magic9:x: no decoder"), "{}", text(&o));
    assert!(!env.p("out/have.txt").exists());

    let o = env.run(&["extract", "m.arc", "-o", "out", "--skip-missing"]);
    assert!(o.status.success(), "{}", text(&o));
    assert_file(&env.p("out"), "have.txt", b"ok");

    let o = env.run(&["check", "m.arc"]);
    assert_eq!(o.status.code(), Some(1));
}

/// FreeArc decodes the directory with any method chain (0.67 Unarc/ArcStructure.h, through
/// DecompressMem): chains of arc-unpack's own methods are read here too, not only storing or a
/// single lzma.
#[test]
fn directory_in_another_builtin_chain_is_read() {
    let env = Env::new();
    let dirs: [(&str, Encode); 2] = [("4x4:b1mb:lzma:d1m", four_by_four_lzma), ("lzma:d1m+storing", lzma_raw)];
    for (i, dir) in dirs.into_iter().enumerate() {
        let name = format!("d{i}.arc");
        std::fs::write(env.p(&name), build_full(main_blocks(), crc32fast::hash, false, dir, "storing")).unwrap();
        let o = env.run(&["list", &name]);
        assert!(o.status.success() && text(&o).contains("7 files + 1 dirs") && text(&o).contains("standard CRC-32"), "{}", text(&o));
        let o = env.run(&["extract", &name, "-o", &format!("out{i}")]);
        assert!(o.status.success() && text(&o).contains("7 files CRC OK"), "{}", text(&o));
        check_main_output(&env.p(&format!("out{i}")));
    }
}

/// A directory or footer in a chain with a method arc-unpack doesn't have (tor): the archive
/// still opens, without a file list. Only unarc.dll can extract it then: without one that is
/// a clear error, and with one the archive goes to it whole.
#[test]
fn unreadable_directory_goes_to_unarc() {
    let env = Env::new();
    let blocks = || vec![B { method: "storing", files: vec![file("f.bin", vec![1, 2, 3])], encode: |d| d }];
    std::fs::write(env.p("dir.arc"), build_full(blocks(), crc32fast::hash, false, ("tor:3", |d| d), "storing")).unwrap();
    std::fs::write(env.p("footer.arc"), build_full(blocks(), crc32fast::hash, false, ("storing", |d| d), "4x4:tor:16mb:c3")).unwrap();
    for (name, block, method) in [("dir.arc", "directory", "tor:3"), ("footer.arc", "footer", "4x4:tor:16mb:c3")] {
        let why = format!("its {block} is compressed with '{method}', which arc-unpack doesn't decode itself");
        let a = arc_unpack::format::Archive::open(&env.p(name)).unwrap();
        assert_eq!(a.unlisted.as_deref(), Some(why.as_str()));
        assert!(a.blocks.is_empty() && a.entries.is_empty());
        let o = env.run(&["list", name]);
        assert!(o.status.success() && text(&o).contains(&why), "{}", text(&o));

        let o = env.run(&["extract", name, "-o", "out"]);
        assert_eq!(o.status.code(), Some(1));
        assert!(text(&o).contains(&format!("{name}: {why}, and no unarc.dll is configured to read it")), "{}", text(&o));
        // Skipped, without a word about its checksums (not known, as the directory isn't read).
        let o = env.run(&["extract", name, "-o", "out", "--skip-missing"]);
        assert!(o.status.success() && text(&o).contains(&format!("skipping {name}: {why}")), "{}", text(&o));
        assert!(!text(&o).contains("checksums"), "{}", text(&o));
        let o = env.run(&["check", name]);
        assert_eq!(o.status.code(), Some(1), "{}", text(&o));

        let unarc = arc_unpack::config::Config { codec_dir: Some(env.p("codecs")), unarc: Some("unarc.dll".into()), ..Default::default() };
        assert!(!arc_unpack::extract::goes_to_unarc(&a, &unarc), "no unarc.dll file yet");
        std::fs::write(env.p("codecs/unarc.dll"), b"").unwrap();
        assert!(arc_unpack::extract::goes_to_unarc(&a, &unarc));
        std::fs::write(env.p("unarc.toml"), "codec_dir = 'codecs'\nunarc = 'unarc.dll'\n").unwrap();
        let o = env.run(&["check", name, "-c", "unarc.toml"]);
        assert!(o.status.success() && text(&o).contains("whole archive via"), "{}", text(&o));
        std::fs::remove_file(env.p("codecs/unarc.dll")).unwrap();
    }
    // An archive arc-unpack reads in full still stays here.
    env.write_archive("ok.arc", blocks(), true);
    std::fs::write(env.p("codecs/unarc.dll"), b"").unwrap();
    let unarc = arc_unpack::config::Config { codec_dir: Some(env.p("codecs")), unarc: Some("unarc.dll".into()), ..Default::default() };
    assert!(!arc_unpack::extract::goes_to_unarc(&arc_unpack::format::Archive::open(&env.p("ok.arc")).unwrap(), &unarc));
}

/// Builds testdata/cls-xortest for `target` and returns the DLL path, or None if it can't.
fn build_cls_dll(target: &str) -> Option<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/cls-xortest");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    // Built where it's looked for below (not in an inherited CARGO_TARGET_DIR), and with the
    // dynamic C runtime like the codec DLLs repacks ship (an empty CARGO_ENCODED_RUSTFLAGS
    // replaces .cargo/config.toml's static one): the static hosts are tested against that mix.
    let ok = Command::new(cargo)
        .args(["build", "--release", "--target", target, "--manifest-path"])
        .arg(root.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(root.join("target"))
        .env("CARGO_ENCODED_RUSTFLAGS", "")
        .status()
        .ok()?
        .success();
    let dll = root.join("target").join(target).join("release/cls_xortest.dll");
    (ok && dll.is_file()).then_some(dll)
}

fn cls_roundtrip(target: &str, host: &Path, host_name: &str) {
    let Some(dll) = build_cls_dll(target) else {
        eprintln!("SKIP: couldn't build the test CLS dll for {target}");
        return;
    };
    let env = Env::new();
    std::fs::copy(&dll, env.p("codecs/cls-xortest.dll")).unwrap();
    let hosts = env.p("hosts");
    std::fs::create_dir_all(&hosts).unwrap();
    std::fs::copy(host, hosts.join(host_name)).unwrap();

    let data = pseudo_random(2_000_000, 5);
    env.write_archive(
        "c.arc",
        vec![
            // "xortest:k51" -> the DLL reads "k51" through CLS_GET_PARAMSTR.
            B { method: "xortest:k51", files: vec![file("cls/a.bin", data.clone()), file("cls/b.txt", b"tail".to_vec())], encode: |d| {
                d.into_iter().map(|b| b ^ 0x33).collect()
            } },
            B { method: "xortest:fail", files: vec![file("cls/never.bin", vec![1; 10])], encode: |d| d },
        ],
        true,
    );
    let out = Command::new(env!("CARGO_BIN_EXE_arc-unpack"))
        .current_dir(env.dir.path())
        .env("ARC_UNPACK_HOST_DIR", &hosts)
        .args(["extract", "c.arc", "-o", "out", "-c", "codecs.toml"])
        .output()
        .unwrap();
    let t = text(&out);
    eprintln!("{t}");
    assert_eq!(out.status.code(), Some(2), "the 'fail' block must be reported: {t}");
    assert!(t.contains("ClsMain returned -7 (bad compressed data)"), "{t}");
    assert!(t.contains("2 files CRC OK"), "{t}");
    assert_file(&env.p("out"), "cls/a.bin", &data);
    assert_file(&env.p("out"), "cls/b.txt", b"tail");
}

#[test]
fn cls_dll_x64() {
    cls_roundtrip("x86_64-pc-windows-msvc", Path::new(env!("CARGO_BIN_EXE_cls-host")), "cls-host-x64.exe");
}

#[test]
fn cls_dll_x86() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/i686-pc-windows-msvc");
    let Some(host) = ["release", "debug"].iter().map(|p| root.join(p).join("cls-host.exe")).find(|p| p.is_file()) else {
        eprintln!("SKIP: no 32-bit cls-host built (run build.ps1 first)");
        return;
    };
    cls_roundtrip("i686-pc-windows-msvc", &host, "cls-host-x86.exe");
}

/// A stage that dies without reading while the stage before it is still producing must fail
/// the block promptly (it used to leave the upstream codec blocked on a full pipe forever).
#[test]
fn dead_downstream_stage_does_not_hang() {
    let env = Env::new();
    // Decode order: xorpipe (big output) first, then failnow (exits without reading).
    env.write_archive(
        "dd.arc",
        vec![B { method: "failnow+xorpipe", files: vec![file("big.bin", pseudo_random(20 << 20, 7))], encode: |d| [vec![1], xor(d)].concat() }],
        true,
    );
    let t = std::time::Instant::now();
    let o = env.run(&["test", "dd.arc", "-c", "codecs.toml"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(t.elapsed().as_secs() < 60, "took {:?}", t.elapsed());
    assert!(text(&o).contains("failing before reading"), "{}", text(&o));
}

/// When the stage that dies comes after an in-process one, its own exit code and message are
/// reported, not only "stopped after another stage failed": the in-process stage fails as soon
/// as it can't write, and may get there first.
#[test]
fn dead_stage_after_an_in_process_one_says_why() {
    let env = Env::new();
    // Decode order: lzma (in arc-unpack) first, then failnow (exits without reading).
    env.write_archive("dl.arc", vec![B { method: "failnow+lzma:d8m", files: vec![file("big.bin", vec![0; 20 << 20])], encode: lzma_raw }], true);
    let o = env.run(&["test", "dl.arc", "-c", "codecs.toml"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("failing before reading") && text(&o).contains("exit code: 3"), "{}", text(&o));
}

#[test]
fn hung_codec_is_stopped_by_watchdog() {
    let env = Env::new();
    env.write_archive("h.arc", vec![B { method: "hang", files: vec![file("f.bin", vec![1; 1000])], encode: |d| d }], true);
    let t = std::time::Instant::now();
    let o = env.run(&["test", "h.arc", "-c", "codecs.toml", "--stall-timeout", "3"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(t.elapsed().as_secs() < 30, "took {:?}", t.elapsed());
    assert!(text(&o).contains("no progress for 3 s"), "{}", text(&o));
}

/// Codecs that report errors with a MessageBox must not wait for a human to click OK.
#[cfg(windows)]
#[test]
fn codec_error_dialog_is_dismissed_and_reported() {
    let env = Env::new();
    env.write_archive("dlg.arc", vec![B { method: "dialog", files: vec![file("f.bin", vec![1; 1000])], encode: |d| d }], true);
    let t = std::time::Instant::now();
    let o = env.run(&["test", "dlg.arc", "-c", "codecs.toml", "--stall-timeout", "60"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(t.elapsed().as_secs() < 20, "dialog was not dismissed: took {:?}", t.elapsed());
    assert!(text(&o).contains("codec error dialog") && text(&o).contains("Can't create read mapping!"), "{}", text(&o));
}

/// The GUI's Cancel button: setting the flag must stop a running block promptly (here, a codec
/// that would otherwise hang forever) and report the run as cancelled.
#[test]
fn cancel_stops_a_running_block() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let env = Env::new();
    let path = env.write_archive("c.arc", vec![B { method: "hang", files: vec![file("f.bin", vec![1; 1000])], encode: |d| d }], true);
    let cfg = arc_unpack::config::Config::load(&env.p("codecs.toml")).unwrap();
    let archive = arc_unpack::format::Archive::open(&path).unwrap();
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let opts = arc_unpack::extract::Options {
        out_dir: None,
        jobs: 1,
        writers: 1,
        overwrite: false,
        skip_missing: false,
        tune: false,
        temp_dir: std::env::temp_dir(),
        scratch_dir: None,
        host_dir: Path::new(env!("CARGO_BIN_EXE_arc-unpack")).parent().unwrap().to_path_buf(),
        stall_timeout: 0,
        cancel: cancel.clone(),
        heavy_jobs: 1,
        done_dir: None,
        md5: None,
        md5_prefix: String::new(),
        first_job_started: None,
        publish: None,
    };
    let c2 = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(1));
        c2.store(true, Ordering::Relaxed);
    });
    let t = std::time::Instant::now();
    let s = arc_unpack::extract::run(vec![archive], &cfg, &opts, &arc_unpack::events::null_sink()).unwrap();
    assert!(s.cancelled);
    assert!(t.elapsed().as_secs() < 10, "took {:?}", t.elapsed());
    assert!(s.problems.iter().any(|p| p.contains("cancelled")), "{:?}", s.problems);
}

/// fogg's `--scratch=<folder>`, as FitGirl's scripts set it: the folder isn't there (unarc.dll
/// would have made it), and archives run at once. Each codec process gets one of its own, through
/// both ways a codec is started, and nothing is left of them.
#[test]
fn concurrent_codecs_get_separate_scratch_folders() {
    let env = Env::new();
    let names = ["s/0.bin", "s/1.bin", "s/2.bin", "s/3.bin"];
    let flagged = |d: Vec<u8>| [vec![1], xor(d)].concat();
    let blocks = (0..4u32)
        .map(|i| {
            let files = vec![file(names[i as usize], pseudo_random(400_000, 20 + i))];
            if i < 2 { B { method: "scratch", files, encode: xor } } else { B { method: "scratchfile", files, encode: flagged } }
        })
        .collect();
    env.write_archive("scratch.arc", blocks, true);
    std::fs::create_dir(env.p("tmp")).unwrap();
    let o = env.run(&["extract", "scratch.arc", "-o", "out", "-c", "codecs.toml", "-j", "4", "--temp-dir", "tmp"]);
    assert!(o.status.success(), "{}", text(&o));
    for i in 0..4u32 {
        assert_file(&env.p("out"), names[i as usize], &pseudo_random(400_000, 20 + i));
    }
    assert!(!env.p("no such folder").exists());
    assert_eq!(std::fs::read_dir(env.p("tmp")).unwrap().count(), 0);
}

/// A codec that exits without a word: the error says how it was started.
#[test]
fn a_silent_codec_failure_names_its_command() {
    let env = Env::new();
    env.write_archive("q.arc", vec![B { method: "failsilent", files: vec![file("f.bin", vec![1; 1000])], encode: |d| d }], true);
    let o = env.run(&["extract", "q.arc", "-o", "out", "-c", "codecs.toml"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o).contains("no message; started as: testfilter.exe --fail-silent"), "{}", text(&o));
}

/// Resume: with a done_dir, finished jobs leave markers and a second run skips them.
#[test]
fn resume_skips_finished_jobs() {
    let env = Env::new();
    let path = env.write_archive("r.arc", main_blocks(), true);
    let cfg = arc_unpack::config::Config::load(&env.p("codecs.toml")).unwrap();
    let opts = |overwrite| arc_unpack::extract::Options {
        out_dir: Some(env.p("out")),
        jobs: 2,
        writers: 2,
        overwrite,
        skip_missing: false,
        tune: false,
        temp_dir: std::env::temp_dir(),
        scratch_dir: None,
        host_dir: Path::new(env!("CARGO_BIN_EXE_arc-unpack")).parent().unwrap().to_path_buf(),
        stall_timeout: 0,
        cancel: Default::default(),
        heavy_jobs: 1,
        done_dir: Some(env.p("progress")),
        md5: None,
        md5_prefix: String::new(),
        first_job_started: None,
        publish: None,
    };
    let sink = arc_unpack::events::null_sink();
    let s1 = arc_unpack::extract::run(vec![arc_unpack::format::Archive::open(&path).unwrap()], &cfg, &opts(false), &sink).unwrap();
    assert!(s1.problems.is_empty(), "{:?}", s1.problems);
    assert_eq!(s1.skipped, 0);
    let markers = std::fs::read_dir(env.p("progress")).unwrap().count();
    assert_eq!(markers, 5, "one marker per data block");
    check_main_output(&env.p("out"));
    // Second run: everything is skipped (no "file exists" errors even without overwrite).
    let s2 = arc_unpack::extract::run(vec![arc_unpack::format::Archive::open(&path).unwrap()], &cfg, &opts(false), &sink).unwrap();
    assert!(s2.problems.is_empty(), "{:?}", s2.problems);
    assert_eq!(s2.skipped, 5);
}

/// Blocks whose files are all empty, as FreeArc 0.67's unarc treats them (Unarc/ArcProcess.h,
/// PROCESS::ExtractFiles): it creates a block's folders and empty files first, and decodes the
/// block only if one of its files has data. So such a block's files are made, and its method
/// never runs, whatever bytes are stored for it.
fn empty_blocks() -> Vec<B> {
    vec![
        // Nothing stored for it, as FreeArc writes a block without data.
        B { method: "storing", files: vec![file("e/first.txt", Vec::new()), dir("e/sub"), file("e/sub/second", Vec::new())], encode: |d| d },
        // Empty files before, between and after the files with data.
        B {
            method: "lzma:d8m",
            files: vec![
                file("m/0.txt", Vec::new()),
                file("m/1.bin", pseudo_random(50_000, 21)),
                file("m/2.txt", Vec::new()),
                file("m/3.bin", pseudo_random(30_000, 22)),
                file("m/4.txt", Vec::new()),
            ],
            encode: lzma_raw,
        },
        // Bytes stored, but no file with data: not decoded (there is no decoder for magic9, and
        // xorfail would fail).
        B { method: "magic9:x", files: vec![file("n/never-decoded", Vec::new())], encode: |_| vec![1, 2, 3, 4] },
        B { method: "xorfail", files: vec![dir("n/dir-only")], encode: |_| vec![5; 100] },
    ]
}

fn check_empty_blocks_output(out: &Path) {
    for f in ["e/first.txt", "e/sub/second", "m/0.txt", "m/2.txt", "m/4.txt", "n/never-decoded"] {
        assert_file(out, f, b"");
    }
    assert_file(out, "m/1.bin", &pseudo_random(50_000, 21));
    assert_file(out, "m/3.bin", &pseudo_random(30_000, 22));
    assert!(out.join("e/sub").is_dir() && out.join("n/dir-only").is_dir());
}

#[test]
fn empty_files_of_blocks_without_data_are_made_without_decoding() {
    let env = Env::new();
    env.write_archive("e.arc", empty_blocks(), true);
    let o = env.run(&["extract", "e.arc", "-o", "out", "-c", "codecs.toml"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("8 files CRC OK"), "{}", text(&o));
    check_empty_blocks_output(&env.p("out"));
    // Made like any other file: refused when it exists, unless overwriting.
    let o = env.run(&["extract", "e.arc", "-o", "out", "-c", "codecs.toml"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o).contains("first.txt"), "{}", text(&o));
    let o = env.run(&["extract", "e.arc", "-o", "out", "-c", "codecs.toml", "--overwrite"]);
    assert!(o.status.success(), "{}", text(&o));
    check_empty_blocks_output(&env.p("out"));
    // Test mode checks their CRCs too (FreeArc does), and writes nothing.
    let o = env.run(&["test", "e.arc", "-c", "codecs.toml"]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("8 files CRC OK"), "{}", text(&o));
    let mut bad = file("bad-empty", Vec::new());
    bad.bad_crc = true;
    env.write_archive("bad.arc", vec![B { method: "storing", files: vec![bad], encode: |d| d }], true);
    let o = env.run(&["test", "bad.arc", "-c", "codecs.toml"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("bad-empty") && text(&o).contains("CRC mismatch"), "{}", text(&o));
}

/// Resume: a block without data leaves a marker like the others, so a second run doesn't make
/// its empty files again (a later archive may have replaced them since).
#[test]
fn resume_skips_finished_blocks_without_data() {
    let env = Env::new();
    let path = env.write_archive("r.arc", empty_blocks(), true);
    let cfg = arc_unpack::config::Config::load(&env.p("codecs.toml")).unwrap();
    let opts = arc_unpack::extract::Options {
        out_dir: Some(env.p("out")),
        jobs: 2,
        writers: 2,
        overwrite: false,
        skip_missing: false,
        tune: false,
        temp_dir: std::env::temp_dir(),
        scratch_dir: None,
        host_dir: Path::new(env!("CARGO_BIN_EXE_arc-unpack")).parent().unwrap().to_path_buf(),
        stall_timeout: 0,
        cancel: Default::default(),
        heavy_jobs: 1,
        done_dir: Some(env.p("progress")),
        md5: None,
        md5_prefix: String::new(),
        first_job_started: None,
        publish: None,
    };
    let sink = arc_unpack::events::null_sink();
    let s1 = arc_unpack::extract::run(vec![arc_unpack::format::Archive::open(&path).unwrap()], &cfg, &opts, &sink).unwrap();
    assert!(s1.problems.is_empty(), "{:?}", s1.problems);
    assert_eq!(s1.files_ok, 8);
    check_empty_blocks_output(&env.p("out"));
    // Blocks 0 and 2 (empty files) and 1 (data); block 3 holds only a folder.
    assert_eq!(std::fs::read_dir(env.p("progress")).unwrap().count(), 3);
    let s2 = arc_unpack::extract::run(vec![arc_unpack::format::Archive::open(&path).unwrap()], &cfg, &opts, &sink).unwrap();
    assert!(s2.problems.is_empty(), "{:?}", s2.problems);
    assert_eq!(s2.skipped, 3);
}
