//! Runs a repack installer's own install procedure (`CurStepChanged` in its compiled `[Code]`
//! section) with arc-unpack providing the Inno Setup and ISDone functions it calls. Archive
//! extraction goes through arc-unpack's engine; the repack's post-processing tools run exactly
//! as its script says, in the same order, so the result matches what the installer produces.
//!
//! Safety: the script can only write, delete or start programs inside the game folder and the
//! run's own temp folder (plus `cmd.exe`); the repack folder is read-only to it. UI calls are
//! accepted and ignored.

use crate::inno::Setup;
use crate::pascal::{Host, Script, Value, Vm};
use anyhow::{Context, Result, bail, ensure};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// One thing the script asks for that does real work.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Extract `archive` into `out`, with the FreeArc config `cfg` (the script's `arc.ini`).
    /// With `base`, only that folder inside the archive, its prefix stripped (FreeArc `-ap`).
    Extract { archive: PathBuf, out: PathBuf, cfg: PathBuf, base: Option<String> },
    /// Run `program` with the command-line tail `args` in `dir`; without `wait`, carry on while
    /// it runs (Inno's `Exec` with `ewNoWait`).
    Exec { program: PathBuf, args: String, dir: PathBuf, wait: bool },
    /// Extract the RAR archive `archive` into `out` with the installer's `unrar` (Unrar.dll), as
    /// ISDone's ISRarExtract does (older repacks rebuild a RAR file and unpack it).
    Rar { archive: PathBuf, out: PathBuf, unrar: PathBuf, password: String },
    /// Unpack the 7z archive `archive` into `out`, as ISDone's IS7zipExtract does (Farming
    /// Simulator 17 rebuilds `{app}\inner.pack` and unpacks it that way).
    SevenZip { archive: PathBuf, out: PathBuf, password: String },
}

impl std::fmt::Display for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Step::Extract { archive, out, base, .. } => {
                let part = base.as_ref().map(|b| format!(" [{b}]")).unwrap_or_default();
                write!(f, "extract {}{part} -> {}", archive.display(), out.display())
            }
            Step::Exec { program, args, dir, wait } => {
                let name = program.file_name().map(|n| n.to_string_lossy()).unwrap_or_default();
                let background = if *wait { "" } else { ", without waiting" };
                write!(f, "run {name}{args} (in {}{background})", dir.display())
            }
            Step::Rar { archive, out, .. } => write!(f, "unrar {} -> {}", archive.display(), out.display()),
            Step::SevenZip { archive, out, .. } => write!(f, "un7z {} -> {}", archive.display(), out.display()),
        }
    }
}

/// Carries out steps. Returns whether a step succeeded; the script decides what to do then.
pub trait Runner {
    fn run(&mut self, step: &Step) -> Result<bool>;
    /// The script changed a file itself (e.g. an INI value in the codec config).
    fn file_written(&mut self, _path: &Path) {}
    /// The script is about to look at or change files itself: programs still running from
    /// earlier steps must be done first.
    fn barrier(&mut self) -> Result<()> {
        Ok(())
    }
}

/// The folders behind Inno's constants.
#[derive(Debug, Clone)]
pub struct Folders {
    /// `{app}`: the game folder.
    pub app: PathBuf,
    /// `{tmp}`: this run's copy of the installer's temporary files.
    pub tmp: PathBuf,
    /// `{src}`: the repack folder.
    pub src: PathBuf,
    /// `{srcexe}`: setup.exe.
    pub setup_exe: PathBuf,
}

/// Inno's TSetupStep values.
pub const SS_INSTALL: i64 = 1;
pub const SS_POST_INSTALL: i64 = 2;
pub const SS_DONE: i64 = 3;

/// Components a default silent install selects (the first setup type's, plus fixed ones), plus
/// optional components whose archive was downloaded (FitGirl names them
/// `fg-optional-<component>...bin`, and language packs `fg-selective-<language>.bin`; having
/// downloaded one means wanting it).
pub fn default_components(setup: &Setup, repack_files: &[String]) -> BTreeSet<String> {
    let default_type = setup.types.first().map(|t| t.name.to_ascii_lowercase());
    let mut out = BTreeSet::new();
    for c in &setup.components {
        let name = c.name.to_ascii_lowercase();
        let in_type = default_type
            .as_ref()
            .is_some_and(|d| c.types.split(',').any(|t| t.trim().eq_ignore_ascii_case(d)));
        // A downloaded optional archive ticks its part, but not in a "pick one" group: there the
        // installer's default stays (the first choice, see `with_exclusive_choices`). Left 4 Dead
        // 2 with several voice packs downloaded installs English by default, not the first pack.
        if c.fixed || in_type || (!c.exclusive && downloaded_part(c, repack_files)) {
            out.insert(name);
        }
    }
    with_exclusive_choices(setup, out)
}

/// Inno Setup keeps exactly one choice of a "pick one" group (components with the exclusive
/// flag, such as FitGirl's game language) ticked whenever the group's parent is ticked: the first
/// one, unless another is ticked already, and of several ticked ones the first. Both measured:
/// `/COMPONENTS=text,local` installs the first language (Ancient Wars: Sparta HD), and
/// `/COMPONENTS=text,local,local\eng,local\rus,...` installs only English (Call of Duty: Black Ops).
pub fn with_exclusive_choices(setup: &Setup, selected: BTreeSet<String>) -> BTreeSet<String> {
    exclusive_choices_of(&setup.components, selected)
}

fn exclusive_choices_of(components: &[crate::inno::Component], mut selected: BTreeSet<String>) -> BTreeSet<String> {
    let components: Vec<(String, bool)> = components
        .iter()
        .filter(|c| crate::install::english_or_neutral(&c.languages))
        .map(|c| (c.name.to_ascii_lowercase(), c.exclusive))
        .collect();
    // In definition order, so a choice ticked here can tick a group below it in turn.
    for (parent, _) in &components {
        if !selected.contains(parent) {
            continue;
        }
        let prefix = format!("{parent}\\");
        let group: Vec<&String> = components
            .iter()
            .filter(|(name, exclusive)| *exclusive && name.strip_prefix(&prefix).is_some_and(|rest| !rest.contains('\\')))
            .map(|(name, _)| name)
            .collect();
        let ticked: Vec<&String> = group.iter().copied().filter(|name| selected.contains(*name)).collect();
        match ticked.as_slice() {
            [] => {
                if let Some(first) = group.first() {
                    selected.insert((*first).clone());
                }
            }
            [_] => {}
            [_keep, rest @ ..] => {
                for name in rest {
                    selected.remove(*name);
                }
            }
        }
    }
    selected
}

/// Whether the repack folder has an optional/selective archive for this component, e.g.
/// `bonus` -> `fg-optional-bonus-content.bin`, `local\esp` ("Spanish") -> `fg-selective-spanish.bin`.
fn downloaded_part(component: &crate::inno::Component, repack_files: &[String]) -> bool {
    repack_files.iter().any(|f| part_file_matches(component, f))
}

/// Whether `file` is the optional/selective archive of `component`: by the last part of its
/// name (`voice\french` -> `...french...`), or by its description when that is one word, as
/// FitGirl's language names are (`local\esp` "Spanish" -> `...spanish...`), or by the words of
/// the archive's part name: their initials (`le` -> `fg-optional-limited-edition.bin`) or as a
/// phrase in the description ("Install Limited Edition as well").
fn part_file_matches(component: &crate::inno::Component, file: &str) -> bool {
    if !is_optional_archive(file) {
        return false;
    }
    let file = file.to_ascii_lowercase();
    let leaf = component.name.rsplit('\\').next().unwrap_or(&component.name).to_ascii_lowercase();
    let word: String = component.description.trim().to_ascii_lowercase();
    let one_word = !word.starts_with('{') && word.len() >= 4 && word.chars().all(|c| c.is_ascii_alphabetic());
    if (leaf.len() >= 3 && file.contains(&leaf)) || (one_word && file.contains(&word)) {
        return true;
    }
    // "fg-optional-limited-edition.bin" -> ["limited", "edition"].
    let stem = file.rsplit_once('.').map_or(file.as_str(), |(s, _)| s);
    let part = ["optional-", "selective-"].iter().find_map(|k| stem.split_once(k).map(|(_, rest)| rest)).unwrap_or("");
    let words: Vec<&str> = part.split(['-', '_', ' ']).filter(|w| !w.is_empty()).collect();
    // A soundtrack goes by several names: "Bonus OST (OGG)" is `fg-optional-soundtrack.bin`.
    let music = |w: &str| matches!(w, "ost" | "soundtrack" | "soundtracks" | "music");
    if words.iter().any(|w| music(w)) && (music(&leaf) || word.split(|c: char| !c.is_ascii_alphanumeric()).any(music)) {
        return true;
    }
    // Every telling word of the part found in the description, a prefix being enough:
    // `...-selective-speech-brazilian.bin` is "Portuguese-Brazil", while
    // `...-chinese-simplified.bin` is not "Chinese Traditional". A word with a number matches
    // that number in the component's name or description: `...-videos-720p.bin` is `p720`,
    // "Videos ... for 1280x720 Resolution", not "... 1920x1080 ...".
    let generic = |w: &str| matches!(w, "speech" | "voice" | "voices" | "vo" | "audio" | "sound" | "sounds" | "language" | "lang" | "pack");
    let telling: Vec<&str> = words.iter().copied().filter(|w| w.len() >= 3 && !generic(w)).collect();
    let described: Vec<&str> = word.split(|c: char| !c.is_ascii_alphanumeric()).filter(|d| d.len() >= 4).collect();
    let numbers = |s: &str| -> Vec<String> { s.split(|c: char| !c.is_ascii_digit()).filter(|n| !n.is_empty()).map(str::to_string).collect() };
    let component_numbers: Vec<String> = numbers(&leaf).into_iter().chain(numbers(&word)).collect();
    let found = |w: &&str| {
        let n = numbers(w);
        described.iter().any(|d| w.starts_with(d) || d.starts_with(*w)) || (!n.is_empty() && n.iter().all(|x| component_numbers.contains(x)))
    };
    if !telling.is_empty() && telling.iter().all(found) {
        return true;
    }
    if words.len() < 2 {
        return false;
    }
    let initials: String = words.iter().filter_map(|w| w.chars().next()).collect();
    let phrase = words.join(" ");
    (leaf.len() >= 2 && initials == leaf) || (phrase.len() >= 6 && word.contains(&phrase))
}

/// Inno Setup's uninstaller (`unins000.exe`, `unins001.exe`, ...).
fn is_uninstaller(program: &str) -> bool {
    let name = Path::new(program.trim_matches('"')).file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    name.strip_prefix("unins").and_then(|r| r.strip_suffix(".exe")).is_some_and(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
}

/// `taskkill /f /im <name>`: FitGirl's scripts kill leftover decoder processes by name after an
/// archive (Call of Duty: Black Ops 2: `taskkill.exe /f /im cls-lolzx_x64.exe`).
fn is_kill_by_name(program: &str, args: &str) -> bool {
    let name = Path::new(program.trim_matches('"')).file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    matches!(name.as_str(), "taskkill.exe" | "taskkill") && args.split_whitespace().any(|a| a.eq_ignore_ascii_case("/im"))
}

/// Whether a repack file is an optional part (FitGirl: `fg-optional-*.bin`, language packs
/// `fg-selective-*.bin`) rather than part of the base game.
pub fn is_optional_archive(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("optional") || n.contains("selective")
}

/// Which of a repack's archives an install takes. FitGirl's scripts extract every archive that
/// is in the repack folder, so this is decided here: a normal install leaves out the optional
/// parts the user unticked; adding parts to an installed game takes only the ticked parts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parts {
    /// Optional-part archives (lower-case file names) to leave out.
    pub skip: BTreeSet<String>,
    /// Add parts to a game that is already installed: leave out every archive that isn't an
    /// optional part.
    pub only_optional: bool,
}

impl Parts {
    /// Whether the install leaves this repack archive out (with the steps that process it).
    pub fn skips(&self, archive_name: &str) -> bool {
        let n = archive_name.to_ascii_lowercase();
        if is_optional_archive(&n) { self.skip.contains(&n) } else { self.only_optional }
    }
}

/// The components that make up the base game: the installer's fixed ones (FitGirl's "Main game
/// files"). Installers without a fixed component have no base game to leave out.
pub fn base_components(setup: &Setup) -> BTreeSet<String> {
    base_of(&setup.components)
}

fn base_of(components: &[crate::inno::Component]) -> BTreeSet<String> {
    components
        .iter()
        .filter(|c| c.fixed && crate::install::english_or_neutral(&c.languages))
        .map(|c| c.name.to_ascii_lowercase())
        .collect()
}

/// The archives a selection takes: an optional part whose components are all unticked is left
/// out; with no base-game component selected, only the selected parts are added, to a game
/// that is already installed.
pub fn parts_for(setup: &Setup, repack_files: &[String], selected: &BTreeSet<String>) -> Parts {
    parts_of(&setup.components, repack_files, selected)
}

fn parts_of(components: &[crate::inno::Component], repack_files: &[String], selected: &BTreeSet<String>) -> Parts {
    let base = base_of(components);
    let mut skip = BTreeSet::new();
    for f in repack_files.iter().filter(|f| is_optional_archive(f)) {
        let owners: Vec<String> = components.iter().filter(|c| part_file_matches(c, f)).map(|c| c.name.to_ascii_lowercase()).collect();
        // An archive no component claims is installed, as the installer would.
        if !owners.is_empty() && owners.iter().all(|o| !selected.contains(o)) {
            skip.insert(f.to_ascii_lowercase());
        }
    }
    Parts { skip, only_optional: !base.is_empty() && base.is_disjoint(selected) }
}

/// Evaluates an Inno component expression ("a", "a\b", "a or not (b and c)").
pub fn eval_components(expr: &str, selected: &BTreeSet<String>) -> Result<bool> {
    let spaced = expr.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<String> = spaced.split_whitespace().map(|t| t.to_ascii_lowercase()).collect();
    fn or(t: &[String], i: &mut usize, s: &BTreeSet<String>) -> Result<bool> {
        let mut v = and(t, i, s)?;
        while t.get(*i).is_some_and(|x| x == "or") {
            *i += 1;
            v |= and(t, i, s)?;
        }
        Ok(v)
    }
    fn and(t: &[String], i: &mut usize, s: &BTreeSet<String>) -> Result<bool> {
        let mut v = not(t, i, s)?;
        while t.get(*i).is_some_and(|x| x == "and") {
            *i += 1;
            v &= not(t, i, s)?;
        }
        Ok(v)
    }
    fn not(t: &[String], i: &mut usize, s: &BTreeSet<String>) -> Result<bool> {
        let tok = t.get(*i).context("incomplete component expression")?.clone();
        *i += 1;
        Ok(match tok.as_str() {
            "not" => !not(t, i, s)?,
            "(" => {
                let v = or(t, i, s)?;
                ensure!(t.get(*i).is_some_and(|x| x == ")"), "unbalanced parentheses");
                *i += 1;
                v
            }
            name => s.contains(name),
        })
    }
    let mut i = 0;
    let v = or(&tokens, &mut i, selected)?;
    ensure!(i == tokens.len(), "unexpected '{}' in component expression", tokens[i]);
    Ok(v)
}

pub struct InnoHost<'a> {
    pub folders: Folders,
    setup: &'a Setup,
    selected: BTreeSet<String>,
    runner: &'a mut dyn Runner,
    /// Messages the script showed (MsgBox) and refusals; shown to the user afterwards.
    pub messages: Vec<String>,
    /// Every step taken, in order.
    pub steps: Vec<Step>,
    /// Plan only: file changes outside the temp folder are reported as done but not made.
    pub dry: bool,
    /// Files the script changed itself (INI writes), with the number of steps taken before.
    pub writes: Vec<(usize, PathBuf)>,
    /// Component names the script asked about (IsComponentSelected), lowercase.
    pub queried: BTreeSet<String>,
    /// Which repack archives to take (see `Parts`).
    pub parts: Parts,
    /// Inside a left-out part: from a skipped repack archive to the next repack archive, the
    /// steps process the skipped archive's files, so they are left out too.
    skipping: bool,
    /// Steps left out this way, in order.
    pub skipped: Vec<Step>,
    /// The component masks the script gave ISDoneInit (Comp1..Comp3), if it called it.
    isdone_components: Option<[u64; 3]>,
    /// ISDoneInit found no records file ({tmp}\records.inf): calls with PctOfTotal 0 always run.
    isdone_no_records: bool,
    /// ISDone's srep memory (SrepInit's VirtMem; 4096 until set).
    isdone_srep_mem: i64,
    /// Running InitializeWizard on its own (`wizard_checks`): calls arc-unpack doesn't provide
    /// (window and DLL functions) do nothing instead of stopping the script.
    tolerant: bool,
    /// What the script set `WizardForm.ComponentsList.Checked[i]` to, in order: (item, value).
    wizard_checks: Vec<(i64, bool)>,
}

/// The object handle the script gets for WizardForm.ComponentsList.
const COMPONENTS_LIST: u32 = 10;

impl<'a> InnoHost<'a> {
    pub fn new(folders: Folders, setup: &'a Setup, selected: BTreeSet<String>, runner: &'a mut dyn Runner) -> InnoHost<'a> {
        InnoHost {
            folders,
            setup,
            selected,
            runner,
            messages: Vec::new(),
            steps: Vec::new(),
            dry: false,
            writes: Vec::new(),
            queried: BTreeSet::new(),
            parts: Parts::default(),
            skipping: false,
            skipped: Vec::new(),
            isdone_components: None,
            isdone_no_records: false,
            isdone_srep_mem: 4096,
            tolerant: false,
            wizard_checks: Vec::new(),
        }
    }

    fn expand(&self, s: &str) -> Result<String> {
        let mut out = String::new();
        let mut rest = s;
        while let Some(i) = rest.find('{') {
            out.push_str(&rest[..i]);
            rest = &rest[i..];
            if let Some(r) = rest.strip_prefix("{{") {
                out.push('{');
                rest = r;
                continue;
            }
            let end = rest.find('}').with_context(|| format!("unterminated constant in '{s}'"))?;
            let name = &rest[1..end];
            out.push_str(&self.constant(name)?);
            rest = &rest[end + 1..];
        }
        out.push_str(rest);
        Ok(out)
    }

    fn constant(&self, name: &str) -> Result<String> {
        let p = |p: &Path| p.to_string_lossy().into_owned();
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("cm:") {
            return Ok(String::new()); // custom messages: only used for labels
        }
        if let Some(var) = name.strip_prefix('%') {
            let (k, default) = var.split_once('|').unwrap_or((var, ""));
            return Ok(std::env::var(k).unwrap_or_else(|_| default.to_string()));
        }
        // Windows' folders from Windows, as Inno takes them, not from the environment (which a
        // program of the user's can set; see `sysdirs`): {cmd} is the one program the script may
        // start from outside its folders (`runnable`).
        let win = p(&crate::sysdirs::windows());
        Ok(match lower.as_str() {
            "app" => p(&self.folders.app),
            "tmp" => p(&self.folders.tmp),
            "src" => p(&self.folders.src),
            "srcexe" => p(&self.folders.setup_exe),
            "uninstallexe" => p(&self.folders.app.join("unins000.exe")),
            "cmd" => format!("{win}\\System32\\cmd.exe"),
            "win" => win,
            "sys" | "sysnative" => format!("{win}\\System32"),
            "syswow64" => format!("{win}\\SysWOW64"),
            "sd" => env("SystemDrive"),
            "pf" | "pf64" | "commonpf" | "commonpf64" => env("ProgramFiles"),
            "pf32" | "commonpf32" => env("ProgramFiles(x86)"),
            "cf" | "cf64" | "commoncf" => env("CommonProgramFiles"),
            "cf32" => env("CommonProgramFiles(x86)"),
            "localappdata" => env("LOCALAPPDATA"),
            "userappdata" => env("APPDATA"),
            "commonappdata" => env("ProgramData"),
            "userdocs" => format!("{}\\Documents", env("USERPROFILE")),
            "commondocs" => format!("{}\\Documents", env("PUBLIC")),
            "language" => "en".into(),
            "computername" => env("COMPUTERNAME"),
            "username" => env("USERNAME"),
            "\\" => "\\".into(),
            _ => bail!("the script uses the constant {{{name}}}, which arc-unpack does not provide"),
        })
    }

    /// Normalized absolute path, if it is inside the game folder or the temp folder.
    fn writable(&self, path: &str) -> Option<PathBuf> {
        let p = normalize(Path::new(path))?;
        let inside = |root: &Path| normalize(root).is_some_and(|r| starts_with_ci(&p, &r));
        (inside(&self.folders.app) || inside(&self.folders.tmp)).then_some(p)
    }

    fn runnable(&self, program: &str) -> Option<PathBuf> {
        let p = normalize(Path::new(program))?;
        let cmd = normalize(Path::new(&self.constant("cmd").ok()?))?;
        let inside = |root: &Path| normalize(root).is_some_and(|r| starts_with_ci(&p, &r));
        (p == cmd || inside(&self.folders.app) || inside(&self.folders.tmp) || inside(&self.folders.src)).then_some(p)
    }

    fn refuse(&mut self, what: String) {
        self.messages.push(format!("refused: {what}"));
    }

    /// ISDone's CurComponent gate (ISArcExtract, ISRarExtract, IS7zipExtract, ISExec): the call
    /// for component n runs if n is 0, or if its bit in the masks given to ISDoneInit is set:
    /// 1-32 Comp1 bit n-1, 33-64 Comp2 bit n-33, 65 and up Comp3 bit (n-65) & 31 (so above 96 it
    /// wraps). Without a records file, a call with PctOfTotal 0 always runs. A skipped call
    /// reports success.
    fn isdone_skips(&self, n: i64, pct: f64) -> bool {
        isdone_gate_skips(self.isdone_components, self.isdone_no_records, n, pct)
    }

    fn step(&mut self, step: Step) -> Result<bool> {
        // Each repack archive starts a part: its extraction and the steps after it, up to the
        // next repack archive, which process its files.
        if let Step::Extract { archive, .. } = &step {
            let src = normalize(&self.folders.src).unwrap_or_default();
            if normalize(archive).is_some_and(|a| starts_with_ci(&a, &src)) {
                self.skipping = archive.file_name().is_some_and(|n| self.parts.skips(&n.to_string_lossy()));
            }
        }
        if self.skipping {
            self.skipped.push(step);
            return Ok(true);
        }
        let ok = self.runner.run(&step)?;
        self.steps.push(step);
        Ok(ok)
    }

    fn exec(&mut self, program: &str, args: &str, dir: &str, wait: bool) -> Result<bool> {
        // FitGirl's installers flush the system file cache to free RAM first: it only costs time.
        if Path::new(program).file_name().is_some_and(|n| n.eq_ignore_ascii_case("FlushFileCache.exe")) {
            return Ok(true);
        }
        // Killing leftover decoders by name: arc-unpack's own end with their step, and a kill by
        // name could hit archives extracting beside this step. The script fails if it reports
        // failure (Black Ops 2 went to its clean-up after fg-02).
        if is_kill_by_name(program, args) {
            return Ok(true);
        }
        // FitGirl's scripts run `{uninstallexe} /VERYSILENT` to clean up after a failed step. In
        // a game folder the original installer made, that would remove the whole game.
        if is_uninstaller(program) || args.split(['"', ' ', '&', '|']).any(is_uninstaller) {
            self.refuse(format!("running the uninstaller {program} (the script's clean-up after a failure)"));
            return Ok(false);
        }
        let Some(program) = self.runnable(program) else {
            self.refuse(format!("running {program} (outside the game, temp and repack folders)"));
            return Ok(false);
        };
        // A working folder that doesn't exist yet may come from a step still running.
        if !Path::new(dir).is_dir() {
            self.runner.barrier()?;
        }
        let Some(dir) = self.writable(dir).or_else(|| normalize(Path::new(dir)).filter(|d| d.is_dir())) else {
            bail!("bad working folder '{dir}'");
        };
        let args = if args.is_empty() || args.starts_with(' ') { args.to_string() } else { format!(" {args}") };
        self.step(Step::Exec { program, args, dir, wait })
    }

    fn ini(&mut self, write: bool, section: &str, key: &str, value: &str, file: &str) -> Result<Value> {
        if write {
            let Some(path) = self.writable(file) else {
                self.refuse(format!("writing {file}"));
                return Ok(Value::Int(0));
            };
            let ok = ini_write(&path, section, key, value);
            if ok {
                self.runner.file_written(&path);
                self.writes.push((self.steps.len(), path));
            }
            return Ok(Value::Int(ok as i64));
        }
        Ok(Value::Str(ini_read(Path::new(file), section, key, value)))
    }
}

impl Host for InnoHost<'_> {
    fn signature(&self, key: &str) -> Option<(usize, bool)> {
        if let Some(member) = key.strip_prefix("CLASS:") {
            // The components list's Checked[i] (set: list, index, value; read: list, index).
            let mut parts = member.split('|');
            let (class, m) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            if class == "TNEWCHECKLISTBOX" && (m == "CHECKED@" || m == "ITEMENABLED@") {
                return Some((3, false));
            }
            if class == "TNEWCHECKLISTBOX" && m == "CHECKED" {
                return Some((2, true));
            }
            // Window/control members: accepted and ignored. Setters (`@`) and a few methods
            // return nothing; everything else is a getter/function returning a default.
            const PROCEDURES: &[&str] =
                &["HIDE", "SHOW", "BRINGTOFRONT", "SENDTOBACK", "FREE", "SETFOCUS", "REFRESH", "REPAINT", "UPDATE", "INVALIDATE", "CLEAR", "CLOSE", "SETBOUNDS"];
            return Some((0, !(m.ends_with('@') || PROCEDURES.contains(&m))));
        }
        Some(match key {
            "EXPANDCONSTANT" | "ISCOMPONENTSELECTED" | "ISTASKSELECTED" | "FILEEXISTS" | "DIREXISTS" | "DELETEFILE"
            | "FORCEDIRECTORIES" | "CREATEDIR" | "REMOVEDIR" | "ADDQUOTES" | "REMOVEQUOTES" | "EXTRACTFILEPATH"
            | "EXTRACTFILEDIR" | "EXTRACTFILENAME" | "EXTRACTFILEEXT" | "ADDBACKSLASH" | "REMOVEBACKSLASH"
            | "REMOVEBACKSLASHUNLESSROOT" | "INTTOSTR" | "STRTOINT" | "UPPERCASE" | "LOWERCASE" | "TRIM" | "LENGTH"
            | "SETUPMESSAGE" | "SCALEX" | "SCALEY" | "WIZARDSILENT" => (1, true),
            "STRTOINTDEF" | "RENAMEFILE" | "POS" => (2, true),
            "COPY" | "FILECOPY" | "MINIMIZEPATHNAME" | "MSGBOX" => (3, true),
            "SUPPRESSIBLEMSGBOX" | "SETINISTRING" | "GETINISTRING" | "DELTREE" => (4, true),
            "EXEC" => (6, true),
            "WIZARDFORM" | "MAINFORM" | "GETCMDTAIL" => (0, true),
            "EXTRACTTEMPORARYFILE" => (1, false),
            "dll:ISARCEXTRACT" => (10, true),
            "dll:ISRAREXTRACT" | "dll:IS7ZIPEXTRACT" => (6, true),
            "dll:ISEXEC" => (8, true),
            "dll:ISDONEINIT" => (8, true),
            "dll:ISDONESTOP" => (0, true),
            "dll:CHANGELANGUAGE" | "dll:FILESEARCHINIT" => (1, true),
            "dll:SREPINIT" | "dll:PRECOMPINIT" | "dll:EXEC2" => (3, true),
            "dll:WRAPCALLBACK" => (2, true),
            "dll:SUSPENDPROC" | "dll:RESUMEPROC" => (0, false),
            "dll:SETTASKBARPROGRESSVALUE" | "dll:SETTASKBARPROGRESSSTATE" => (1, false),
            // (Arguments are read, not popped, so "none, no result" is safe for any call.)
            _ if self.tolerant => (0, false),
            _ => return None,
        })
    }

    fn call(&mut self, key: &str, a: &[Value], out: &mut Vec<(usize, Value)>) -> Result<Option<Value>> {
        let s = |i: usize| a.get(i).map(Value::as_str).unwrap_or_default();
        let int = |i: usize| a.get(i).map(Value::as_int).unwrap_or(0);
        let float = |i: usize| a.get(i).map(Value::as_float).unwrap_or(0.0);
        let yes = |b: bool| Some(Value::Int(b as i64));
        if let Some(member) = key.strip_prefix("CLASS:") {
            let mut parts = member.split('|');
            let (class, m) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let list = matches!(a.first(), Some(Value::Obj(COMPONENTS_LIST)));
            return Ok(match (class, m) {
                ("TWIZARDFORM", "COMPONENTSLIST") => Some(Value::Obj(COMPONENTS_LIST)),
                ("TNEWCHECKLISTBOX", "CHECKED@") if list => {
                    self.wizard_checks.push((int(1), int(2) != 0));
                    None
                }
                ("TNEWCHECKLISTBOX", "CHECKED") if list => {
                    self.wizard_checks.iter().rev().find(|c| c.0 == int(1)).map(|c| Value::Int(c.1 as i64))
                }
                _ => None,
            });
        }
        // Tool steps may run beside the next steps (install.rs, `step_touches`): anything that
        // looks at or changes files first waits for them. Exec steps decide that themselves.
        const PURE: &[&str] = &[
            "EXPANDCONSTANT", "ISCOMPONENTSELECTED", "ISTASKSELECTED", "WIZARDSILENT", "ADDQUOTES", "REMOVEQUOTES",
            "EXTRACTFILEPATH", "EXTRACTFILEDIR", "EXTRACTFILENAME", "EXTRACTFILEEXT", "ADDBACKSLASH", "REMOVEBACKSLASH",
            "REMOVEBACKSLASHUNLESSROOT", "INTTOSTR", "STRTOINT", "STRTOINTDEF", "UPPERCASE", "LOWERCASE", "TRIM", "LENGTH",
            "POS", "COPY", "MINIMIZEPATHNAME", "SETUPMESSAGE", "GETCMDTAIL", "SCALEX", "SCALEY", "WIZARDFORM", "MAINFORM",
            "MSGBOX", "SUPPRESSIBLEMSGBOX", "EXEC", "dll:ISEXEC", "dll:EXEC2", "dll:WRAPCALLBACK", "dll:SUSPENDPROC",
            "dll:RESUMEPROC", "dll:SETTASKBARPROGRESSVALUE", "dll:SETTASKBARPROGRESSSTATE", "dll:CHANGELANGUAGE",
        ];
        if !PURE.contains(&key) {
            self.runner.barrier()?;
        }
        // Dry run, or inside a left-out part: pretend file changes in the game folder worked
        // (the temp folder is real: its codec settings still apply to later parts).
        const CHANGES: &[&str] = &["DELETEFILE", "DELTREE", "FORCEDIRECTORIES", "CREATEDIR", "REMOVEDIR", "RENAMEFILE", "FILECOPY"];
        if (self.dry || self.skipping) && CHANGES.contains(&key) {
            let tmp = normalize(&self.folders.tmp).unwrap_or_default();
            let target = if key == "FILECOPY" { s(1) } else { s(0) };
            if !normalize(Path::new(&target)).is_some_and(|p| starts_with_ci(&p, &tmp)) {
                return Ok(yes(true));
            }
        }
        Ok(match key {
            "EXPANDCONSTANT" => Some(Value::Str(self.expand(&s(0))?)),
            "ISCOMPONENTSELECTED" => {
                let expr = s(0);
                for w in expr.replace(['(', ')'], " ").split_whitespace() {
                    let w = w.to_ascii_lowercase();
                    if !matches!(w.as_str(), "and" | "or" | "not") {
                        self.queried.insert(w);
                    }
                }
                yes(eval_components(&expr, &self.selected)?)
            }
            "ISTASKSELECTED" => yes(false),
            "WIZARDSILENT" => yes(true),
            "FILEEXISTS" => {
                let path = s(0);
                // A plan doesn't extract or run anything, so files a successful install makes in
                // the game folder don't exist yet. Scripts that check their own results (FitGirl's
                // "_Redist\QuickSFV.good" self-check in older repacks) would take their failure
                // path, and the plan would end there: no early extraction at all.
                let inside = |root: &Path| normalize(Path::new(&path)).zip(normalize(root)).is_some_and(|(p, r)| starts_with_ci(&p, &r));
                let in_app = self.dry && inside(&self.folders.app);
                // FitGirl's "Checking folder name..." step: check.bat writes {src}\fg-99.bin, the
                // script fails without it (Max Payne 3). Only that name: other files a script looks
                // for in the repack folder are downloaded archives, which really may be missing.
                let sentinel = self.dry
                    && inside(&self.folders.src)
                    && Path::new(&path).file_name().is_some_and(|n| n.eq_ignore_ascii_case("fg-99.bin"));
                yes(in_app || sentinel || Path::new(&path).is_file())
            }
            "DIREXISTS" => yes(Path::new(&s(0)).is_dir()),
            "DELETEFILE" => match self.writable(&s(0)) {
                Some(p) => yes(std::fs::remove_file(p).is_ok()),
                None => match check_file(&self.folders.src, &s(0), self.dry) {
                    Some(p) => yes(self.dry || std::fs::remove_file(p).is_ok()),
                    None => {
                        self.refuse(format!("deleting {}", s(0)));
                        yes(false)
                    }
                },
            },
            "DELTREE" => {
                let (path, is_dir, files, subdirs) = (s(0), int(1) != 0, int(2) != 0, int(3) != 0);
                match self.writable(&path) {
                    Some(p) if p == normalize(&self.folders.app).unwrap_or_default() => {
                        self.refuse(format!("deleting the whole game folder {path}"));
                        yes(false)
                    }
                    Some(p) => yes(deltree(&p, is_dir, files, subdirs)),
                    None => {
                        self.refuse(format!("deleting {path}"));
                        yes(false)
                    }
                }
            }
            "FORCEDIRECTORIES" | "CREATEDIR" => match self.writable(&s(0)) {
                Some(p) => yes(std::fs::create_dir_all(p).is_ok()),
                None => yes(false),
            },
            "REMOVEDIR" => match self.writable(&s(0)) {
                Some(p) => yes(std::fs::remove_dir(p).is_ok()),
                None => yes(false),
            },
            "RENAMEFILE" => match (self.writable(&s(0)), self.writable(&s(1))) {
                (Some(x), Some(y)) => yes(std::fs::rename(x, y).is_ok()),
                _ => yes(false),
            },
            "FILECOPY" => match self.writable(&s(1)) {
                Some(dst) if int(2) == 0 || !dst.exists() => yes(std::fs::copy(s(0), dst).is_ok()),
                _ => yes(false),
            },
            "ADDQUOTES" => {
                let v = s(0);
                Some(Value::Str(if v.contains(' ') && !v.starts_with('"') { format!("\"{v}\"") } else { v }))
            }
            "REMOVEQUOTES" => Some(Value::Str(s(0).trim_matches('"').to_string())),
            "EXTRACTFILEPATH" => {
                let v = s(0);
                Some(Value::Str(v[..v.rfind(['\\', ':']).map(|i| i + 1).unwrap_or(0)].to_string()))
            }
            "EXTRACTFILEDIR" => {
                let v = s(0);
                let cut = v.rfind(['\\', ':']).unwrap_or(0);
                let keep = if cut > 0 && v.as_bytes()[cut] == b':' { cut + 1 } else { cut };
                Some(Value::Str(v[..keep].to_string()))
            }
            "EXTRACTFILENAME" => Some(Value::Str(s(0).rsplit(['\\', ':']).next().unwrap_or("").to_string())),
            "EXTRACTFILEEXT" => {
                let name = s(0).rsplit(['\\', ':']).next().unwrap_or("").to_string();
                Some(Value::Str(name.rfind('.').map(|i| name[i..].to_string()).unwrap_or_default()))
            }
            "ADDBACKSLASH" => {
                let v = s(0);
                Some(Value::Str(if v.is_empty() || v.ends_with('\\') { v } else { v + "\\" }))
            }
            "REMOVEBACKSLASH" | "REMOVEBACKSLASHUNLESSROOT" => {
                let v = s(0);
                let root = key == "REMOVEBACKSLASHUNLESSROOT" && v.len() == 3 && v.ends_with(":\\");
                Some(Value::Str(if root { v } else { v.trim_end_matches('\\').to_string() }))
            }
            "INTTOSTR" => Some(Value::Str(int(0).to_string())),
            "STRTOINT" => Some(Value::Int(s(0).trim().parse().context("StrToInt")?)),
            "STRTOINTDEF" => Some(Value::Int(s(0).trim().parse().unwrap_or(int(1)))),
            "UPPERCASE" => Some(Value::Str(s(0).to_uppercase())),
            "LOWERCASE" => Some(Value::Str(s(0).to_lowercase())),
            "TRIM" => Some(Value::Str(s(0).trim().to_string())),
            "LENGTH" => Some(Value::Int(s(0).chars().count() as i64)),
            "POS" => Some(Value::Int(s(1).find(&s(0)).map(|i| s(1)[..i].chars().count() as i64 + 1).unwrap_or(0))),
            "COPY" => {
                let v: Vec<char> = s(0).chars().collect();
                let start = (int(1).max(1) - 1) as usize;
                let n = int(2).max(0) as usize;
                Some(Value::Str(v.iter().skip(start).take(n).collect()))
            }
            "MINIMIZEPATHNAME" => Some(Value::Str(s(0))),
            "SETUPMESSAGE" | "GETCMDTAIL" => Some(Value::Str(String::new())),
            "SCALEX" | "SCALEY" => Some(Value::Int(int(0))),
            "WIZARDFORM" => Some(Value::Obj(1)),
            "MAINFORM" => Some(Value::Obj(2)),
            "MSGBOX" | "SUPPRESSIBLEMSGBOX" => {
                self.messages.push(format!("installer message: {}", s(0).trim()));
                // Silent installs answer with the default button: OK / Yes.
                let default = if key == "SUPPRESSIBLEMSGBOX" { int(3) } else { 0 };
                Some(Value::Int(if default != 0 {
                    default
                } else {
                    match int(2) & 0xF {
                        3 | 4 => 6, // IDYES
                        2 => 3,     // IDABORT
                        5 => 4,     // IDRETRY
                        _ => 1,     // IDOK
                    }
                }))
            }
            "SETINISTRING" => Some(self.ini(true, &s(0), &s(1), &s(2), &s(3))?),
            "GETINISTRING" => Some(self.ini(false, &s(0), &s(1), &s(2), &s(3))?),
            "EXTRACTTEMPORARYFILE" => {
                let name = s(0);
                let dest = self.folders.tmp.join(&name);
                if !dest.exists() {
                    let f = self
                        .setup
                        .files
                        .iter()
                        .find(|f| f.has_data() && f.dest.strip_prefix("{tmp}\\").is_some_and(|n| n.eq_ignore_ascii_case(&name)))
                        .with_context(|| format!("the installer has no temporary file {name}"))?;
                    std::fs::write(&dest, self.setup.read(f)?)?;
                }
                None
            }
            "EXEC" => {
                // Exec(Filename, Params, WorkingDir, ShowCmd, Wait, ResultCode): Wait 0 is
                // ewNoWait. 007 First Light starts w01.bat that way: it works through files the
                // next archive unpacks, and waiting for it there never ends.
                let ok = self.exec(&s(0), &s(1), &s(2), int(4) != 0)?;
                out.push((5, Value::Int(if ok { 0 } else { 1 })));
                yes(ok)
            }
            "dll:ISEXEC" => {
                // CurComponent, as for ISArcExtract: Kerbal Space Program ties rus.bat, esp.bat, ...
                // to their language's component, and ISDone skips the others.
                if self.isdone_skips(int(0), float(1)) {
                    return Ok(yes(true));
                }
                // A missing working folder: ISDone only calls SetCurrentDirectoryA (failure ignored,
                // nothing created), so the program runs in whatever folder was current. Sleeping
                // Dogs runs build01.bat in {app}\temp\04\, which only its optional part creates;
                // without it every line of the bat finds nothing. Here it runs in an empty folder
                // of the run's own, outside the game folder.
                let mut dir = s(5);
                let missing = |d: &str| normalize(Path::new(d)).is_some_and(|p| !p.is_dir());
                // (A step still running may be about to create it.)
                if !self.dry && missing(&dir) {
                    self.runner.barrier()?;
                }
                if !self.dry && missing(&dir) {
                    let elsewhere = self.folders.tmp.with_file_name("cwd-missing");
                    let _ = std::fs::create_dir_all(&elsewhere);
                    dir = elsewhere.to_string_lossy().into_owned();
                }
                yes(self.exec(&s(3), &s(4), &dir, true)?)
            }
            "dll:EXEC2" => {
                let tmp = self.folders.tmp.to_string_lossy().into_owned();
                yes(self.exec(&s(0), &s(1), &tmp, true)?)
            }
            "dll:IS7ZIPEXTRACT" => {
                // IS7zipExtract(CurComponent, PctOfTotal, InName, OutPath, DeleteInFile, Password).
                // Farming Simulator 17: ('{app}\inner.pack', '{app}', True, '').
                if self.isdone_skips(int(0), float(1)) {
                    return Ok(yes(true));
                }
                let (archive, dest, password) = (s(2), s(3), s(5));
                if dest.chars().count() < 2 {
                    // ISDone: ERROR_PARSE_OUTPUTPATH.
                    self.messages.push(format!("IS7zipExtract: no output folder for {archive}"));
                    return Ok(yes(false));
                }
                ensure!(
                    !archive.rsplit(['\\', '/']).next().unwrap_or("").contains('*'),
                    "IS7zipExtract with a file mask ({archive}) is not supported"
                );
                let Some(out_dir) = self.writable(&dest) else {
                    self.refuse(format!("unpacking into {dest}"));
                    return Ok(yes(false));
                };
                // (No check that the archive exists here: in a dry run it doesn't yet, and the
                // plan must go on to the archives after it.)
                let ok = self.step(Step::SevenZip { archive: PathBuf::from(&archive), out: out_dir, password })?;
                if ok && int(4) != 0 {
                    match self.writable(&archive) {
                        Some(p) => {
                            let _ = std::fs::remove_file(p);
                        }
                        None => self.messages.push(format!("kept {archive} (the script asked to delete it after unpacking)")),
                    }
                }
                yes(ok)
            }
            "dll:ISRAREXTRACT" => {
                // ISRarExtract(CurComponent, PctOfTotal, InName, OutPath, DeleteInFile, Password).
                if self.isdone_skips(int(0), float(1)) {
                    return Ok(yes(true));
                }
                let (archive, dest, password) = (s(2), s(3), s(5));
                let Some(out_dir) = self.writable(&dest) else {
                    self.refuse(format!("unpacking into {dest}"));
                    return Ok(yes(false));
                };
                let unrar = self.folders.tmp.join("Unrar.dll");
                let ok = self.step(Step::Rar { archive: PathBuf::from(&archive), out: out_dir, unrar, password })?;
                if ok && int(4) != 0 {
                    // DeleteInFile: only files the install itself produced, never the downloads.
                    match self.writable(&archive) {
                        Some(p) => {
                            let _ = std::fs::remove_file(p);
                        }
                        None => self.messages.push(format!("kept {archive} (the script asked to delete it after unpacking)")),
                    }
                }
                yes(ok)
            }
            "dll:ISARCEXTRACT" => {
                if self.isdone_skips(int(0), float(1)) {
                    return Ok(yes(true));
                }
                let (archive, dest, inner, password, cfg) = (s(2), s(3), s(4), s(6), s(7));
                // ExtractedPath "*" is ISDone's flatten mode (every file straight into OutPath).
                ensure!(inner != "*", "ISArcExtract with ExtractedPath '*' (flatten) is not supported");
                let base = inner.trim_matches(['\\', '/']).to_string();
                ensure!(!base.split(['\\', '/']).any(|p| p == ".."), "bad path inside archive '{inner}'");
                // FitGirl passes the unarc.dll path in the password slot; real passwords aren't supported.
                ensure!(password.is_empty() || password.to_ascii_lowercase().ends_with(".dll"), "password-protected archives are not supported");
                let Some(out_dir) = self.writable(&dest) else {
                    self.refuse(format!("extracting into {dest}"));
                    return Ok(yes(false));
                };
                let cfg = if cfg.is_empty() { self.folders.tmp.join("arc.ini") } else { PathBuf::from(cfg) };
                let base = (!base.is_empty()).then_some(base);
                let ok = self.step(Step::Extract { archive: PathBuf::from(&archive), out: out_dir, cfg, base })?;
                if ok && int(5) != 0 {
                    // DeleteInFile: only archives the install itself produced, never the downloads.
                    match self.writable(&archive) {
                        Some(p) => {
                            // Not before the extraction has read it: an archive the script made
                            // extracts beside the next steps (Deus Ex GO, REPLACED, Call of Duty:
                            // Modern Warfare 3 lost their inner.fgpack before it was opened).
                            self.runner.barrier()?;
                            let _ = std::fs::remove_file(p);
                        }
                        None => self.messages.push(format!("kept {archive} (the script asked to delete it after extraction)")),
                    }
                }
                yes(ok)
            }
            "dll:ISDONEINIT" => {
                // ISDoneInit(RecordFileName, TimeType, Comp1, Comp2, Comp3, ...): which
                // components' archives ISArcExtract extracts. ISDone looks for the records file
                // next to itself ({tmp}), whatever folder the script names.
                self.isdone_components = Some([int(2) as u32 as u64, int(3) as u32 as u64, int(4) as u32 as u64]);
                let records = s(0).rsplit(['\\', '/', ':']).next().unwrap_or("").to_string();
                self.isdone_no_records = records.is_empty() || !self.folders.tmp.join(&records).is_file();
                self.isdone_srep_mem = 4096;
                yes(true)
            }
            "dll:SREPINIT" => {
                // SrepInit(TmpPath, VirtMem, MaxSave): ISDone writes srep's memory and temp folder
                // to {tmp}\CLS.ini [Srep] (Call of Duty: Black Ops: Memory=484, TempPath=<app>\).
                // VirtMem 0 means 4096; above 4096 it warns and keeps the previous value.
                let mem = int(1) as u32 as i64;
                match mem {
                    0 => self.isdone_srep_mem = 4096,
                    1..=4096 => self.isdone_srep_mem = mem,
                    _ => self.messages.push(format!("installer message: SrepInit: memory {mem} is too large (ISDone keeps {})", self.isdone_srep_mem)),
                }
                let cls = self.folders.tmp.join("CLS.ini").to_string_lossy().into_owned();
                let temp = isdone_temp_path(&s(0), &self.folders.tmp);
                self.ini(true, "Srep", "Memory", &self.isdone_srep_mem.to_string(), &cls)?;
                self.ini(true, "Srep", "TempPath", &temp, &cls)?;
                yes(true)
            }
            "dll:PRECOMPINIT" => {
                // PrecompInit(TmpPath, VirtMem, PrecompVers): ISDone gives the precomp CLS codec
                // its memory and temp folder in {tmp}\CLS.ini, [Precomp]. Without them it keeps
                // CLS.ini's "{app}" placeholder and fails (Pro Evolution Soccer 2017). FitGirl
                // passes version 0 (automatic); other versions must be 0.38, 0.40, 0.41 or 0.42.
                let v = float(2);
                let known = [(-0.01, 0.01), (0.375, 0.385), (0.395, 0.405), (0.405, 0.415), (0.415, 0.425)];
                if !known.iter().any(|&(lo, hi)| lo < v && v < hi) {
                    self.messages.push(format!("installer message: PrecompInit: unknown precomp version {v}"));
                    return Ok(yes(false));
                }
                let mem = int(1) as u32 as i64;
                let mem = if (1..=4096).contains(&mem) { mem } else { 4096 };
                let cls = self.folders.tmp.join("CLS.ini").to_string_lossy().into_owned();
                let temp = isdone_temp_path(&s(0), &self.folders.tmp);
                self.ini(true, "Precomp", "Memory", &mem.to_string(), &cls)?;
                self.ini(true, "Precomp", "TempPath", &temp, &cls)?;
                yes(true)
            }
            "dll:ISDONESTOP" | "dll:CHANGELANGUAGE" | "dll:FILESEARCHINIT" => yes(true),
            "dll:WRAPCALLBACK" => Some(Value::Int(0)),
            "dll:SUSPENDPROC" | "dll:RESUMEPROC" | "dll:SETTASKBARPROGRESSVALUE" | "dll:SETTASKBARPROGRESSSTATE" => None,
            _ if self.tolerant => None,
            _ => bail!("{key} is declared but not implemented"),
        })
    }
}

/// Runs the install procedure for one setup step. Steps without script code are no-ops.
pub fn run_step(script: &Script, vm: &mut Vm, host: &mut InnoHost, step: i64) -> Result<()> {
    if script.find("CURSTEPCHANGED").is_none() {
        return Ok(());
    }
    vm.call("CURSTEPCHANGED", &[Value::Int(step)], host)
}

/// See `InnoHost::isdone_skips` (reverse-engineered from ISDone 0.6).
fn isdone_gate_skips(masks: Option<[u64; 3]>, no_records: bool, n: i64, pct: f64) -> bool {
    let Some(masks) = masks else { return false };
    if pct == 0.0 && no_records {
        return false;
    }
    let n = n as u32; // a Cardinal
    let (mask, bit) = match n {
        0 => return false,
        1..=32 => (masks[0], n - 1),
        33..=64 => (masks[1], n - 33),
        _ => (masks[2], (n - 65) & 31),
    };
    mask & (1 << bit) == 0
}

/// ISDone's temp folder for srep and precomp (SrepInit, PrecompInit): the folder given, with a
/// trailing backslash, or ISDone's own folder ({tmp}) when none is given.
fn isdone_temp_path(path: &str, tmp: &Path) -> String {
    let p = if path.is_empty() { tmp.to_string_lossy().into_owned() } else { path.to_string() };
    if p.ends_with('\\') { p } else { format!("{p}\\") }
}

/// Absolute path without `.`/`..` (purely lexical), or None for relative/odd paths.
fn normalize(p: &Path) -> Option<PathBuf> {
    if !p.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Prefix(_) | Component::RootDir => out.push(c),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(n) => out.push(n),
        }
    }
    Some(out)
}

/// FitGirl's "Checking folder name..." step: check.bat writes `{src}\fg-99.bin` ("FitGirl Test")
/// and the script deletes it again once it has seen it. That one file may be deleted from the
/// repack folder, or every install leaves it behind (Prototype, Max Payne 3): only right in the
/// repack folder, only a small one that isn't a FreeArc archive, so a real 99th archive is never
/// touched. A plan (`dry`) deletes nothing.
fn check_file(src: &Path, path: &str, dry: bool) -> Option<PathBuf> {
    let p = normalize(Path::new(path))?;
    let src = normalize(src)?;
    let lower = |p: &Path| p.to_string_lossy().to_lowercase().trim_end_matches('\\').to_string();
    let in_src = p.parent().is_some_and(|d| lower(d) == lower(&src));
    if !in_src || !p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("fg-99.bin")) {
        return None;
    }
    if dry {
        return Some(p);
    }
    let meta = std::fs::symlink_metadata(&p).ok()?;
    let small = meta.is_file() && meta.len() <= 1024;
    (small && !std::fs::read(&p).ok()?.starts_with(b"ArC\x01")).then_some(p)
}

fn starts_with_ci(p: &Path, root: &Path) -> bool {
    let (p, r) = (p.to_string_lossy().to_lowercase(), root.to_string_lossy().to_lowercase());
    let r = r.trim_end_matches('\\');
    p == r || p.starts_with(&format!("{r}\\"))
}

fn deltree(p: &Path, is_dir: bool, files: bool, subdirs: bool) -> bool {
    if is_dir {
        if !p.is_dir() {
            return false;
        }
        if files && subdirs {
            return std::fs::remove_dir_all(p).is_ok();
        }
        if files {
            for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
                if e.path().is_file() {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        return std::fs::remove_dir(p).is_ok() || files;
    }
    // A file name or wildcard pattern: delete matching files in that folder.
    let (dir, pattern) = (p.parent().unwrap_or(Path::new(".")), p.file_name().map(|n| n.to_string_lossy().to_lowercase()));
    let Some(pattern) = pattern else { return false };
    let mut any = false;
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().to_lowercase();
        if wildcard(&pattern, &name) {
            let path = e.path();
            any |= if path.is_dir() { subdirs && std::fs::remove_dir_all(&path).is_ok() } else { files && std::fs::remove_file(&path).is_ok() };
        }
    }
    any
}

fn wildcard(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    fn go(p: &[char], n: &[char]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some('*'), _) => go(&p[1..], n) || (!n.is_empty() && go(p, &n[1..])),
            (Some('?'), Some(_)) => go(&p[1..], &n[1..]),
            (Some(a), Some(b)) => a == b && go(&p[1..], &n[1..]),
            _ => false,
        }
    }
    go(&p, &n)
}

#[cfg(windows)]
fn ini_write(path: &Path, section: &str, key: &str, value: &str) -> bool {
    use windows_sys::Win32::System::WindowsProgramming::WritePrivateProfileStringW;
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (sec, k, v, f) = (w(section), w(key), w(value), w(&path.to_string_lossy()));
    unsafe { WritePrivateProfileStringW(sec.as_ptr(), k.as_ptr(), v.as_ptr(), f.as_ptr()) != 0 }
}

#[cfg(windows)]
fn ini_read(path: &Path, section: &str, key: &str, default: &str) -> String {
    use windows_sys::Win32::System::WindowsProgramming::GetPrivateProfileStringW;
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (sec, k, d, f) = (w(section), w(key), w(default), w(&path.to_string_lossy()));
    let mut buf = vec![0u16; 4096];
    let n = unsafe { GetPrivateProfileStringW(sec.as_ptr(), k.as_ptr(), d.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, f.as_ptr()) };
    String::from_utf16_lossy(&buf[..n as usize])
}

#[cfg(not(windows))]
fn ini_write(_: &Path, _: &str, _: &str, _: &str) -> bool {
    false
}

#[cfg(not(windows))]
fn ini_read(_: &Path, _: &str, _: &str, default: &str) -> String {
    default.to_string()
}

/// Records steps without doing them (for `--dry-run`): extraction "succeeds", programs "run".
pub struct PlanOnly;

impl Runner for PlanOnly {
    fn run(&mut self, _: &Step) -> Result<bool> {
        Ok(true)
    }
}

/// Writes the installer's `{tmp}` files into `dir` (Inno extracts these before the script runs).
pub fn prepare_tmp(setup: &Setup, dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    setup.extract_with(|f| match f.dest.strip_prefix("{tmp}\\") {
        Some(rel) if !rel.is_empty() => Ok(Some(dir.join(crate::inno::safe_dest(rel)?))),
        _ => Ok(None),
    })?;
    Ok(())
}

/// A plan needs the installer's `{tmp}` files (scripts check for them and edit its INI files).
/// Unpacking them takes a moment, so one copy per installer is kept and copied for each plan.
fn fill_plan_tmp(setup: &Setup, dir: &Path) -> Result<()> {
    let template = std::env::temp_dir().join(format!("arc-unpack-plan-{}", setup.fingerprint()));
    if !template.join(".ready").is_file() {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let part = template.with_extension(format!("part-{}-{n}", std::process::id()));
        prepare_tmp(setup, &part)?;
        std::fs::write(part.join(".ready"), "")?;
        if std::fs::rename(&part, &template).is_err() {
            // Another plan finished first (fine), or a crashed one left a half-made copy.
            if !template.join(".ready").is_file() {
                let _ = std::fs::remove_dir_all(&template);
                if std::fs::rename(&part, &template).is_ok() {
                    return copy_tree(&template, dir);
                }
            }
            let _ = std::fs::remove_dir_all(&part);
        }
    }
    copy_tree(&template, dir)
}

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let dst = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_tree(&e.path(), &dst)?;
        } else if e.file_name() != ".ready" {
            std::fs::copy(e.path(), &dst)?;
        }
    }
    Ok(())
}

/// Names of the files in the repack folder (for optional-component detection).
pub fn repack_files(repack: &Path) -> Vec<String> {
    std::fs::read_dir(repack)
        .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default()
}

/// What a repack's install script would do, without doing it.
pub struct Plan {
    /// Every component with whether a default install (plus downloaded optional parts) selects it.
    pub components: Vec<(String, String, bool)>,
    pub steps: Vec<Step>,
    /// Files the script changes itself, with the number of steps taken before (see InnoHost).
    pub writes: Vec<(usize, PathBuf)>,
    /// Components the script asked about (the ones worth offering as choices).
    pub queried: BTreeSet<String>,
    pub messages: Vec<String>,
    /// Set if the script stopped (e.g. it calls something arc-unpack doesn't provide).
    pub error: Option<String>,
    /// The scratch `{tmp}` the plan ran with (deleted again); step paths inside it map to the
    /// real run's `{tmp}`.
    pub tmp: PathBuf,
    /// Which repack archives the selection takes.
    pub parts: Parts,
    /// Steps left out with the archives the selection doesn't take.
    pub skipped: Vec<Step>,
    /// The script's own InitializeWizard choices (`wizard_checks`); empty when the selection
    /// was given.
    pub wizard: Vec<(i64, bool)>,
}

/// What the install script's InitializeWizard does to the components list itself, by item
/// index: 28 of 74 saved FitGirl setups tick a part there when its archive was downloaded
/// (`if FileExists('{src}\fg-optional-useless-video.bin') then ComponentsList.Checked[1] :=
/// True`, Mad Max), which wins over Setup's command line. Runs it on its own against a scratch
/// temp folder, changing nothing; window and DLL calls arc-unpack doesn't provide do nothing.
/// Empty when the script has no InitializeWizard or it fails.
pub fn wizard_checks(setup: &Setup, script: &Script, setup_exe: &Path, repack: &Path) -> Vec<(i64, bool)> {
    let run = || -> Result<Vec<(i64, bool)>> {
        if script.find("INITIALIZEWIZARD").is_none() {
            return Ok(Default::default());
        }
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = std::env::temp_dir().join(format!("arcunp-wizard-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        fill_plan_tmp(setup, &tmp)?;
        let folders = Folders {
            app: std::env::temp_dir().join(format!("arcunp-wizard-app-{}-{n}", std::process::id())),
            tmp: tmp.clone(),
            src: std::path::absolute(repack)?,
            setup_exe: std::path::absolute(setup_exe)?,
        };
        let mut runner = PlanOnly;
        let mut host = InnoHost::new(folders, setup, BTreeSet::new(), &mut runner);
        host.dry = true;
        host.tolerant = true;
        let mut vm = Vm::new(script);
        let r = vm.call("INITIALIZEWIZARD", &[], &mut host);
        let checks = std::mem::take(&mut host.wizard_checks);
        drop(host);
        let _ = std::fs::remove_dir_all(&tmp);
        r?;
        Ok(checks)
    };
    run().unwrap_or_default()
}

/// `selected` with the script's own InitializeWizard choices (`wizard_checks`) applied in the
/// script's order: item i of the components list is the i-th component shown for the language.
/// Ticking one choice of a pick-one group unticks the others, as Inno's list does with its radio
/// buttons (Resident Evil 2 ticks "Recoded" and then "Original" when both archives are there:
/// Original is installed).
pub fn apply_wizard_checks(setup: &Setup, selected: BTreeSet<String>, checks: &[(i64, bool)]) -> BTreeSet<String> {
    if checks.is_empty() {
        return selected;
    }
    with_exclusive_choices(setup, apply_checks_to(&setup.components, selected, checks))
}

fn apply_checks_to(components: &[crate::inno::Component], mut selected: BTreeSet<String>, checks: &[(i64, bool)]) -> BTreeSet<String> {
    let shown: Vec<(String, bool, bool)> = components
        .iter()
        .filter(|c| crate::install::english_or_neutral(&c.languages))
        .map(|c| (c.name.to_ascii_lowercase(), c.fixed, c.exclusive))
        .collect();
    let parent = |name: &str| name.rsplit_once('\\').map(|(p, _)| p.to_string());
    // Inno's list links items to their sub-items: unticking one unticks the sub-items it may
    // untick, and a ticked sub-item leaves its parent ticked (or greyed, which counts).
    let untick_tree = |selected: &mut BTreeSet<String>, top: &str| {
        let below = format!("{top}\\");
        selected.remove(top);
        for (n, f, _) in &shown {
            if !*f && n.starts_with(&below) {
                selected.remove(n);
            }
        }
    };
    for &(i, checked) in checks {
        let Some((name, fixed, exclusive)) = usize::try_from(i).ok().and_then(|i| shown.get(i)) else { continue };
        if checked {
            if *exclusive {
                let group = parent(name);
                for (other, other_fixed, other_exclusive) in &shown {
                    if *other_exclusive && !*other_fixed && other != name && parent(other) == group {
                        untick_tree(&mut selected, other);
                    }
                }
            }
            selected.insert(name.clone());
            let mut up = parent(name);
            while let Some(p) = up {
                if shown.iter().any(|(n, _, _)| *n == p) {
                    selected.insert(p.clone());
                }
                up = parent(&p);
            }
        } else if !fixed {
            // (Inno doesn't let a fixed component be unticked.)
            untick_tree(&mut selected, name);
        }
    }
    selected
}

/// Runs the install script against a scratch temp folder with nothing extracted or run.
/// Extraction "succeeds" without producing files, so steps that check for extracted files may
/// be missing from the listing.
pub fn plan(setup_exe: &Path, repack: &Path, target: &Path, selected: Option<BTreeSet<String>>) -> Result<Plan> {
    let setup = Setup::open(setup_exe)?;
    ensure!(!setup.code.is_empty(), "this installer has no install script");
    let script = Script::load(&setup.code)?;
    plan_with(&setup, &script, setup_exe, repack, target, selected)
}

/// `plan` for an installer that is already open.
pub fn plan_with(
    setup: &Setup,
    script: &Script,
    setup_exe: &Path,
    repack: &Path,
    target: &Path,
    selected: Option<BTreeSet<String>>,
) -> Result<Plan> {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!("arcunp-plan-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    fill_plan_tmp(setup, &tmp)?;
    let files = repack_files(repack);
    // (The script's own ticks only matter for the default choice.)
    let (selected, wizard) = match selected {
        Some(chosen) => (with_exclusive_choices(setup, chosen), Vec::new()),
        None => {
            let wizard = wizard_checks(setup, script, setup_exe, repack);
            (apply_wizard_checks(setup, default_components(setup, &files), &wizard), wizard)
        }
    };
    let parts = parts_for(setup, &files, &selected);
    let components = setup
        .components
        .iter()
        .filter(|c| crate::install::english_or_neutral(&c.languages))
        .map(|c| (c.name.clone(), c.description.clone(), selected.contains(&c.name.to_ascii_lowercase())))
        .collect();
    let folders = Folders {
        app: std::path::absolute(target)?,
        tmp: tmp.clone(),
        src: std::path::absolute(repack)?,
        setup_exe: std::path::absolute(setup_exe)?,
    };
    let mut runner = PlanOnly;
    let mut host = InnoHost::new(folders, setup, selected, &mut runner);
    host.dry = true;
    host.parts = parts.clone();
    let mut vm = Vm::new(script);
    let mut error = None;
    for step in [SS_INSTALL, SS_POST_INSTALL, SS_DONE] {
        if let Err(e) = run_step(script, &mut vm, &mut host, step) {
            error = Some(format!("{e:#}"));
            break;
        }
    }
    let plan = Plan {
        components,
        steps: std::mem::take(&mut host.steps),
        writes: std::mem::take(&mut host.writes),
        queried: std::mem::take(&mut host.queried),
        messages: std::mem::take(&mut host.messages),
        error,
        tmp: tmp.clone(),
        parts,
        skipped: std::mem::take(&mut host.skipped),
        wizard,
    };
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(plan)
}

/// A component the user can choose, as the window shows it.
#[derive(Debug, Clone)]
pub struct Choice {
    /// Inno component name, lowercase (what `--components` takes).
    pub name: String,
    /// The installer's description (or the name if it only has a message reference).
    pub label: String,
    /// Always installed.
    pub fixed: bool,
    /// One of a group where only one may be chosen (e.g. a language).
    pub exclusive: bool,
    /// Selected by default.
    pub default: bool,
    /// The optional/selective archive found for it in the repack folder.
    pub file: Option<String>,
}

/// The components worth offering: fixed ones (shown as required) and the ones the install
/// script asks about. Components that only drive redistributable installers (DirectX, VC++),
/// which arc-unpack doesn't run, are left out.
pub fn choices(setup: &Setup, plan: &Plan, repack: &Path) -> Vec<Choice> {
    let files = repack_files(repack);
    let defaults = apply_wizard_checks(setup, default_components(setup, &files), &plan.wizard);
    let parent = |name: &str| name.rsplit_once('\\').map(|(p, _)| p.to_string());
    let components = || setup.components.iter().filter(|c| crate::install::english_or_neutral(&c.languages));
    // A pick-one group is offered whole once the script asks about one of it: the default
    // (often English, in the main archives) is never asked about, but is one of the choices.
    let groups: BTreeSet<String> =
        components().filter(|c| c.exclusive && plan.queried.contains(&c.name.to_ascii_lowercase())).filter_map(|c| parent(&c.name.to_ascii_lowercase())).collect();
    let mut out: Vec<Choice> = Vec::new();
    for c in components() {
        let name = c.name.to_ascii_lowercase();
        let in_group = c.exclusive && parent(&name).is_some_and(|p| groups.contains(&p));
        if out.iter().any(|x| x.name == name) || !(c.fixed || in_group || plan.queried.contains(&name)) {
            continue;
        }
        let file = files.iter().find(|f| part_file_matches(c, f)).cloned();
        let label = if c.description.trim().is_empty() || c.description.starts_with("{cm:") { c.name.clone() } else { c.description.clone() };
        out.push(Choice { name: name.clone(), label, fixed: c.fixed, exclusive: c.exclusive, default: defaults.contains(&name), file });
    }
    out
}

/// What a plan needs from the repack folder.
#[derive(Debug, Clone, Default)]
pub struct Preflight {
    /// Repack archives the script extracts, in order of first use.
    pub needed: Vec<PathBuf>,
    /// Of those, the ones that aren't there.
    pub missing: Vec<String>,
}

/// Archives in the repack folder that no plan takes: neither the default one nor one with any of
/// `chosen` (the components the user can choose). DODI's installers pick such parts with
/// checkboxes of their own window, which isn't here: unticked, the script leaves the archive
/// out and reports success, so the install would lack it without a word.
pub fn unclaimed_archives(archives: &[PathBuf], default: &Plan, chosen: impl Iterator<Item = Plan>) -> Vec<String> {
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let mut left: Vec<String> = archives.iter().map(|a| name(a)).collect();
    let mut claim = |plan: &Plan| {
        for step in plan.steps.iter().chain(&plan.skipped) {
            if let Step::Extract { archive, .. } = step {
                let taken = name(archive);
                left.retain(|a| *a != taken);
            }
        }
        left.is_empty()
    };
    if !claim(default) {
        for plan in chosen {
            if claim(&plan) {
                break;
            }
        }
    }
    left
}

pub fn preflight(plan: &Plan, repack: &Path) -> Preflight {
    let src = std::path::absolute(repack).unwrap_or_else(|_| repack.to_path_buf());
    let mut out = Preflight::default();
    for step in &plan.steps {
        if let Step::Extract { archive, .. } = step
            && starts_with_ci(archive, &src)
            && !out.needed.contains(archive)
        {
            if !archive.is_file() {
                out.missing.push(archive.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
            }
            out.needed.push(archive.clone());
        }
    }
    out
}

/// A desktop shortcut the installer would create.
#[derive(Debug, Clone, PartialEq)]
pub struct Shortcut {
    /// File name without `.lnk`, e.g. "Some Game".
    pub name: String,
    pub target: PathBuf,
    pub args: String,
    pub working_dir: PathBuf,
}

/// The installer's desktop shortcuts for this selection, pointing into `app`.
pub fn desktop_shortcuts(setup: &Setup, selected: &BTreeSet<String>, app: &Path) -> Vec<Shortcut> {
    let on_desktop = |n: &str| n.starts_with("{commondesktop}") || n.starts_with("{userdesktop}") || n.starts_with("{desktop}");
    icon_shortcuts(setup, selected, app, on_desktop, |tasks| tasks.is_empty() || tasks.contains("desktop"))
}

/// The installer's Start menu shortcuts (`{group}\...`) for this selection, pointing into `app`.
/// Its uninstaller and web-link entries don't point into the game folder and are left out.
pub fn start_menu_shortcuts(setup: &Setup, selected: &BTreeSet<String>, app: &Path) -> Vec<Shortcut> {
    icon_shortcuts(setup, selected, app, |n| n.starts_with("{group}\\"), |tasks| tasks.is_empty())
}

/// `[Icons]` entries whose name (lower case) and tasks pass the filters, as shortcuts into `app`.
fn icon_shortcuts(setup: &Setup, selected: &BTreeSet<String>, app: &Path, place: impl Fn(&str) -> bool, tasks_ok: impl Fn(&str) -> bool) -> Vec<Shortcut> {
    let expand = |s: &str| -> Option<PathBuf> {
        let rest = s.strip_prefix("{app}")?;
        Some(app.join(rest.trim_start_matches('\\')))
    };
    setup
        .icons
        .iter()
        .filter(|i| {
            place(&i.name.to_ascii_lowercase())
                && crate::install::english_or_neutral(&i.languages)
                && (i.components.is_empty() || eval_components(&i.components, selected).unwrap_or(false))
                && tasks_ok(&i.tasks.to_ascii_lowercase())
        })
        .filter_map(|i| {
            let target = expand(&i.filename)?;
            let working_dir = if i.working_dir.is_empty() { target.parent()?.to_path_buf() } else { expand(&i.working_dir)? };
            let name = i.name.rsplit('\\').next()?.to_string();
            Some(Shortcut { name, target, args: i.parameters.clone(), working_dir })
        })
        .collect()
}

/// Characters a file or folder name can't have.
fn file_name_safe(s: &str) -> String {
    s.trim().replace(['\\', '/', ':', '*', '?', '"', '<', '>', '|'], "_")
}

/// Creates the shortcuts on the current user's desktop. Returns the .lnk paths.
#[cfg(windows)]
pub fn create_desktop_shortcuts(shortcuts: &[Shortcut]) -> Result<Vec<PathBuf>> {
    create_shortcuts(shortcuts, None)
}

/// Creates Start menu shortcuts in the folder `group` (such as `Games\Stray`): for all users
/// when running as administrator (as the repack's installer does), else for this user. Returns
/// the .lnk paths and the folders it made.
#[cfg(windows)]
pub fn create_start_menu_shortcuts(group: &str, shortcuts: &[Shortcut]) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let root = special_folder(if crate::guard::is_elevated() { "CommonPrograms" } else { "Programs" })?;
    let mut dir = root.clone();
    let mut made = Vec::new();
    for part in group.split(['\\', '/']).map(file_name_safe).filter(|p| !p.is_empty() && p != "." && p != "..") {
        dir.push(part);
        if !dir.exists() {
            std::fs::create_dir(&dir).with_context(|| format!("create {}", dir.display()))?;
            made.push(dir.clone());
        }
    }
    let links = create_shortcuts(shortcuts, Some(&dir))?;
    Ok((links, made))
}

/// Creates the shortcuts in `dir` (None: the current user's desktop). Returns the .lnk paths.
#[cfg(windows)]
pub fn create_shortcuts(shortcuts: &[Shortcut], dir: Option<&Path>) -> Result<Vec<PathBuf>> {
    let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let dir = match dir {
        Some(d) => d.to_path_buf(),
        None => special_folder("Desktop")?,
    };
    // New-Object by its module's name: PowerShell then loads that module, not first every module
    // on its path to find the one that has the command (most of the second this took).
    let mut script = String::from(r"$ErrorActionPreference='Stop'; $w = Microsoft.PowerShell.Utility\New-Object -ComObject WScript.Shell; ");
    let mut out = Vec::new();
    for sc in shortcuts {
        let file = dir.join(format!("{}.lnk", file_name_safe(&sc.name)));
        script.push_str(&format!(
            "$s = $w.CreateShortcut({}); $s.TargetPath = {}; $s.Arguments = {}; $s.WorkingDirectory = {}; $s.Save(); ",
            q(&file.to_string_lossy()),
            q(&sc.target.to_string_lossy()),
            q(&sc.args),
            q(&sc.working_dir.to_string_lossy())
        ));
        out.push(file);
    }
    // (Nothing of the user's environment that PowerShell takes code from: see `powershell_command`.)
    let status = crate::sysdirs::powershell_command()
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .status()
        .context("start PowerShell")?;
    ensure!(status.success(), "creating the shortcut failed");
    Ok(out)
}

/// One of Windows' special folders by its .NET name ("Desktop", "Programs", "CommonPrograms");
/// they can be redirected, e.g. to OneDrive. From Windows itself (SHGetKnownFolderPath, which
/// .NET's [Environment]::GetFolderPath asks through SHGetFolderPath), not from a PowerShell that
/// would take code from the user's environment (`sysdirs::powershell_command`).
#[cfg(windows)]
fn special_folder(name: &str) -> Result<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_CommonPrograms, FOLDERID_Desktop, FOLDERID_Programs, SHGetKnownFolderPath};
    let id = match name {
        "Desktop" => FOLDERID_Desktop,
        "Programs" => FOLDERID_Programs,
        "CommonPrograms" => FOLDERID_CommonPrograms,
        _ => bail!("no special folder named {name}"),
    };
    let mut path: *mut u16 = std::ptr::null_mut();
    // SAFETY: `id` and `path` outlive the call; flags 0 (a folder that isn't there is an error,
    // as GetFolderPath gives none for it), no token (this user).
    let hr = unsafe { SHGetKnownFolderPath(&id, 0, std::ptr::null_mut(), &mut path) };
    let mut dir = std::ffi::OsString::new();
    if hr >= 0 && !path.is_null() {
        use std::os::windows::ffi::OsStringExt;
        // SAFETY: Windows gave a NUL-terminated string.
        let len = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
        dir = std::ffi::OsString::from_wide(unsafe { std::slice::from_raw_parts(path, len) });
    }
    // SAFETY: the string Windows allocated (freed also when the call failed, as it says).
    unsafe { CoTaskMemFree(path as *const _) };
    ensure!(!dir.is_empty(), "no {name} folder");
    Ok(PathBuf::from(dir))
}

#[cfg(not(windows))]
pub fn create_desktop_shortcuts(_: &[Shortcut]) -> Result<Vec<PathBuf>> {
    bail!("shortcuts are only supported on Windows")
}

#[cfg(not(windows))]
pub fn create_start_menu_shortcuts(_: &str, _: &[Shortcut]) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    bail!("shortcuts are only supported on Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shortcuts' folders are the ones PowerShell's [Environment]::GetFolderPath gave.
    #[cfg(windows)]
    #[test]
    fn special_folders_are_the_ones_dotnet_gives() {
        for name in ["Desktop", "Programs", "CommonPrograms"] {
            let out = std::process::Command::new(crate::sysdirs::powershell())
                .args(["-NoProfile", "-NonInteractive", "-Command", &format!("[Environment]::GetFolderPath('{name}')")])
                .output()
                .unwrap();
            let dotnet = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let ours = special_folder(name).ok().map(|p| p.to_string_lossy().into_owned());
            assert_eq!(ours, (!dotnet.is_empty()).then_some(dotnet), "{name}");
        }
        assert!(special_folder("Startup").is_err());
    }

    #[test]
    fn component_expressions() {
        let sel: BTreeSet<String> = ["text", "bonus", "voice\\eng"].iter().map(|s| s.to_string()).collect();
        assert!(eval_components("bonus", &sel).unwrap());
        assert!(eval_components("Voice\\Eng", &sel).unwrap());
        assert!(!eval_components("voice\\rus", &sel).unwrap());
        assert!(eval_components("voice\\rus or (text and not directx)", &sel).unwrap());
        assert!(eval_components("(bonus)", &sel).is_ok());
        assert!(eval_components("bonus and", &sel).is_err());
    }

    #[test]
    fn downloaded_optional_parts() {
        let files: Vec<String> = ["fg-01.bin", "fg-optional-bonus-content.bin", "fg-selective-french.bin", "fg-optional-spanish-vo.bin", "setup.exe"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let c = |name: &str, description: &str| crate::inno::Component { description: description.into(), ..component(name, false) };
        assert!(downloaded_part(&c("bonus", "Bonus Content"), &files));
        assert!(downloaded_part(&c(r"voice\french", ""), &files));
        assert!(!downloaded_part(&c(r"voice\german", "German"), &files));
        assert!(!downloaded_part(&c("text", "Main game files"), &files), "main parts aren't 'downloaded optional parts'");
        assert!(!downloaded_part(&c("fr", ""), &files), "names this short would match too much");
        // FitGirl's short codes don't always appear in the file name; the language does.
        assert!(downloaded_part(&c(r"local\fra", "French"), &files));
        assert!(downloaded_part(&c(r"local\esp", "Spanish"), &files));
        assert!(!downloaded_part(&c(r"local\ita", "Italian"), &files));
        assert!(!downloaded_part(&c("credits", "Credits Video"), &files), "only one-word descriptions are matched");
        // Sleeping Dogs: component "le", archive fg-optional-limited-edition.bin.
        let sd: Vec<String> = ["fg-01.bin", "fg-optional-limited-edition.bin"].iter().map(|s| s.to_string()).collect();
        assert!(downloaded_part(&c("le", "Install Limited Edition as well"), &sd));
        assert!(downloaded_part(&c("lim", "Install Limited Edition as well"), &sd), "the phrase alone");
        assert!(downloaded_part(&c("le", ""), &sd), "the initials alone");
        assert!(!downloaded_part(&c("text", "Definitive Edition"), &sd));
        // Civilization 6: component "bonus" "Bonus OST (OGG)", archive fg-optional-soundtrack.bin.
        let civ: Vec<String> = ["fg-01.bin", "fg-optional-soundtrack.bin"].iter().map(|s| s.to_string()).collect();
        assert!(downloaded_part(&c("bonus", "Bonus OST (OGG)"), &civ));
        assert!(downloaded_part(&c("ost", ""), &civ));
        assert!(!downloaded_part(&c("bonus", "Bonus Content"), &civ));
        assert!(!downloaded_part(&c("ost", "Bonus OST (OGG)"), &files), "no soundtrack downloaded");
        // Splinter Cell: Blacklist: "Portuguese-Brazil" is setup-fitgirl-selective-speech-brazilian.bin.
        let scb: Vec<String> = ["setup-fitgirl-01.bin", "setup-fitgirl-selective-speech-brazilian.bin", "fg-selective-chinese-simplified.bin"].iter().map(|s| s.to_string()).collect();
        assert!(downloaded_part(&c(r"local\por", "Portuguese-Brazil"), &scb));
        assert!(downloaded_part(&c(r"local\chi", "Chinese Simplified"), &scb));
        assert!(!downloaded_part(&c(r"local\cht", "Chinese Traditional"), &scb));
        assert!(!downloaded_part(&c(r"local\eng", "English"), &scb));
        assert!(!downloaded_part(&c("text", "Main game files"), &scb));
        // Hades: p720/p1080 "Videos and GUI support for 1280x720 / 1920x1080 Resolution".
        let hades: Vec<String> = ["fg-01.bin", "fg-selective-videos-720p.bin"].iter().map(|s| s.to_string()).collect();
        assert!(downloaded_part(&c("p720", "Videos and GUI support for 1280x720 Resolution"), &hades));
        assert!(!downloaded_part(&c("p1080", "Videos and GUI support for 1920x1080 Resolution"), &hades));
        assert!(!downloaded_part(&c("text", "Main game files"), &hades));
    }

    #[test]
    fn the_folder_checks_file_is_cleaned_up() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("Prototype [FitGirl Repack]");
        std::fs::create_dir_all(src.join("MD5")).unwrap();
        let f = src.join("fg-99.bin");
        let path = f.to_string_lossy().into_owned();
        std::fs::write(&f, b"FitGirl Test\r\n").unwrap();
        assert_eq!(check_file(&src, &path, false), Some(f.clone()));
        assert_eq!(check_file(&src, &path.to_uppercase(), false).map(|p| p.to_string_lossy().to_lowercase()), Some(path.to_lowercase()));
        // A real archive by that name stays: a FreeArc one, or anything bigger than a check file.
        std::fs::write(&f, b"ArC\x01 tiny archive").unwrap();
        assert_eq!(check_file(&src, &path, false), None);
        std::fs::write(&f, vec![b'x'; 4096]).unwrap();
        assert_eq!(check_file(&src, &path, false), None);
        // Only that name, only right in the repack folder; a plan deletes nothing.
        std::fs::write(src.join("fg-01.bin"), b"FitGirl Test\r\n").unwrap();
        assert_eq!(check_file(&src, &src.join("fg-01.bin").to_string_lossy(), false), None);
        std::fs::write(src.join("MD5").join("fg-99.bin"), b"FitGirl Test\r\n").unwrap();
        assert_eq!(check_file(&src, &src.join("MD5").join("fg-99.bin").to_string_lossy(), false), None);
        assert_eq!(check_file(&src, &dir.path().join("fg-99.bin").to_string_lossy(), false), None);
        assert_eq!(check_file(&src, &src.join("missing").join("..").join("fg-99.bin").to_string_lossy(), true), Some(f.clone()));
        assert_eq!(check_file(&src, "fg-99.bin", false), None, "relative paths aren't taken");
    }

    fn component(name: &str, fixed: bool) -> crate::inno::Component {
        crate::inno::Component { name: name.into(), description: String::new(), types: "full".into(), languages: String::new(), fixed, exclusive: false }
    }

    #[test]
    fn parts_follow_the_selection() {
        let comps = [component("text", true), component("bonus", false), component(r"voice\french", false), component("directx", false)];
        let files: Vec<String> = ["fg-01.bin", "fg-optional-bonus-content.bin", "fg-selective-french.bin", "fg-optional-extra.bin"].iter().map(|s| s.to_string()).collect();
        let sel = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
        // Everything ticked: nothing left out, a normal install.
        let p = parts_of(&comps, &files, &sel(&["text", "bonus", r"voice\french"]));
        assert_eq!(p, Parts::default());
        // An unticked part's archive is left out; an archive no component claims stays in.
        let p = parts_of(&comps, &files, &sel(&["text", r"voice\french"]));
        assert_eq!(p.skip, sel(&["fg-optional-bonus-content.bin"]));
        assert!(!p.only_optional);
        assert!(p.skips("FG-OPTIONAL-BONUS-CONTENT.BIN") && !p.skips("fg-01.bin") && !p.skips("fg-optional-extra.bin"));
        // Base game unticked: only the ticked parts are added; the base game's archives are left out.
        let p = parts_of(&comps, &files, &sel(&["bonus"]));
        assert!(p.only_optional);
        assert!(p.skips("fg-01.bin") && !p.skips("fg-optional-bonus-content.bin") && p.skips("fg-selective-french.bin"));
        // An installer without a fixed component has no base game to leave out.
        let p = parts_of(&[component("text", false), component("bonus", false)], &files, &sel(&["bonus"]));
        assert!(!p.only_optional);
    }

    #[test]
    fn a_ticked_group_gets_its_first_choice() {
        let pick = |name: &str| crate::inno::Component { exclusive: true, ..component(name, false) };
        let comps = [component("text", true), component("local", false), pick(r"local\eng"), pick(r"local\rus"), component("directx", false)];
        let sel = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
        // Ancient Wars: Sparta HD with /COMPONENTS=text,local: Inno Setup installs English.
        assert_eq!(exclusive_choices_of(&comps, sel(&["text", "local"])), sel(&["text", "local", r"local\eng"]));
        // Of several ticked choices only the first stays, like Inno's radio buttons.
        assert_eq!(exclusive_choices_of(&comps, sel(&["text", "local", r"local\rus", r"local\eng"])), sel(&["text", "local", r"local\eng"]));
        // A choice already made stays; an unticked group stays empty.
        assert_eq!(exclusive_choices_of(&comps, sel(&["text", "local", r"local\rus"])), sel(&["text", "local", r"local\rus"]));
        assert_eq!(exclusive_choices_of(&comps, sel(&["text"])), sel(&["text"]));
        // Ordinary (non-exclusive) children aren't ticked by their parent.
        let comps = [component("voice", false), component(r"voice\french", false)];
        assert_eq!(exclusive_choices_of(&comps, sel(&["voice"])), sel(&["voice"]));
    }

    #[test]
    fn the_scripts_own_component_choices() {
        let pick = |name: &str| crate::inno::Component { exclusive: true, ..component(name, false) };
        // Resident Evil 2's list: text, bonus, unused, video, video\recoded, video\original.
        let comps = [component("text", true), component("bonus", false), component("unused", false), component("video", false), pick(r"video\recoded"), pick(r"video\original")];
        let sel = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
        // Its InitializeWizard: untick 1-5, then with both video archives there tick recoded (4)
        // and video (3), then original (5) and video (3), then unused (2): original wins.
        let checks = [(1, false), (2, false), (3, false), (4, false), (5, false), (4, true), (3, true), (5, true), (3, true), (2, true)];
        assert_eq!(apply_checks_to(&comps, sel(&["text", "bonus", "video", r"video\original"]), &checks), sel(&["text", "unused", "video", r"video\original"]));
        // Mad Max: credits (item 1) unticked, then ticked because its archive is there; a fixed
        // component is never unticked.
        let comps = [component("text", true), component("credits", false)];
        assert_eq!(apply_checks_to(&comps, sel(&["text"]), &[(1, false), (1, true)]), sel(&["text", "credits"]));
        assert_eq!(apply_checks_to(&comps, sel(&["text"]), &[(0, false), (7, true)]), sel(&["text"]));
    }

    #[test]
    fn an_archive_no_choice_takes_is_named() {
        let plan = |steps: &[&str], skipped: &[&str]| {
            let extract = |names: &[&str]| -> Vec<Step> {
                let step = |n: &&str| Step::Extract { archive: Path::new(r"D:\Repack").join(n), out: PathBuf::new(), cfg: PathBuf::new(), base: None };
                names.iter().map(step).collect()
            };
            Plan {
                components: Vec::new(),
                steps: extract(steps),
                writes: Vec::new(),
                queried: BTreeSet::new(),
                messages: Vec::new(),
                error: None,
                tmp: PathBuf::new(),
                parts: Parts::default(),
                skipped: extract(skipped),
                wizard: Vec::new(),
            }
        };
        let folder = |names: &[&str]| -> Vec<PathBuf> { names.iter().map(|n| Path::new(r"D:\Repack").join(n)).collect() };
        let none = || std::iter::empty();
        assert!(unclaimed_archives(&folder(&["Data1.doi", "data2.doi"]), &plan(&["data1.doi", "data2.doi"], &[]), none()).is_empty());
        // A checkbox of the installer's own window decides about it.
        let french = folder(&["data1.doi", "data-french.doi"]);
        assert_eq!(unclaimed_archives(&french, &plan(&["data1.doi"], &[]), none()), ["data-french.doi"]);
        // One of the installer's components takes it, or the default choice leaves it out knowingly.
        assert!(unclaimed_archives(&french, &plan(&["data1.doi"], &[]), [plan(&["data-french.doi"], &[])].into_iter()).is_empty());
        assert!(unclaimed_archives(&french, &plan(&["data1.doi"], &["data-french.doi"]), none()).is_empty());
    }

    #[test]
    fn isdone_component_gate() {
        // Components 1 and 3 (Comp1 bits 0 and 2), 33 (Comp2 bit 0), 66 (Comp3 bit 1).
        let m = Some([0b101, 0b1, 0b10]);
        let skips = |n, pct| isdone_gate_skips(m, false, n, pct);
        assert!(!skips(0, 0.0), "0 = always");
        assert!(!skips(1, 0.0) && skips(2, 0.0) && !skips(3, 0.0));
        assert!(!skips(33, 0.0) && skips(34, 0.0));
        assert!(skips(65, 0.0) && !skips(66, 0.0));
        assert!(!skips(98, 0.0), "above 96 it wraps: 98 is Comp3 bit 1 again");
        assert!(skips(97, 0.0));
        // Without ISDoneInit nothing is skipped; without a records file, calls with Pct 0 run.
        assert!(!isdone_gate_skips(None, false, 2, 0.0));
        assert!(!isdone_gate_skips(m, true, 2, 0.0));
        assert!(isdone_gate_skips(m, true, 2, 5.0));
    }

    #[test]
    fn isdone_temp_folders_end_in_a_backslash() {
        let tmp = Path::new(r"C:\run\tmp");
        assert_eq!(isdone_temp_path(r"C:\Games\Game", tmp), r"C:\Games\Game\");
        assert_eq!(isdone_temp_path(r"C:\Games\Game\", tmp), r"C:\Games\Game\");
        assert_eq!(isdone_temp_path("", tmp), r"C:\run\tmp\");
    }

    #[test]
    fn uninstaller_is_recognised() {
        for yes in [r"C:\Games\X\unins000.exe", "unins001.exe", r#""C:\Games\X\UNINS000.EXE""#] {
            assert!(is_uninstaller(yes), "{yes}");
        }
        for no in ["uninstall.exe", "unins.exe", "unins000.dat", "x2.exe", r"C:\Games\unins000\game.exe"] {
            assert!(!is_uninstaller(no), "{no}");
        }
    }

    #[test]
    fn kill_by_name_is_recognised() {
        assert!(is_kill_by_name("taskkill.exe", " /f /im cls-lolzx_x64.exe"));
        assert!(is_kill_by_name(r"C:\Windows\System32\TASKKILL.EXE", "/IM x.exe /F"));
        assert!(!is_kill_by_name("taskkill.exe", " /f /pid 1234"));
        assert!(!is_kill_by_name("killer.exe", " /f /im x.exe"));
    }

    #[cfg(windows)]
    #[test]
    fn shortcut_files_are_created() {
        let dir = std::env::temp_dir().join(format!("arcunp-lnk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = std::env::current_exe().unwrap();
        let sc = Shortcut {
            name: "Game's \"Test\": 2".into(),
            target: target.clone(),
            args: "-x 'quoted'".into(),
            working_dir: target.parent().unwrap().to_path_buf(),
        };
        let made = create_shortcuts(&[sc], Some(&dir)).unwrap();
        assert_eq!(made.len(), 1);
        assert!(made[0].is_file(), "{} missing", made[0].display());
        assert!(made[0].file_name().unwrap().to_string_lossy().ends_with(".lnk"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn path_rules() {
        assert!(starts_with_ci(Path::new(r"C:\Games\X\a.txt"), Path::new(r"c:\games\x")));
        assert!(!starts_with_ci(Path::new(r"C:\Games\Xy\a.txt"), Path::new(r"C:\Games\X")));
        assert_eq!(normalize(Path::new(r"C:\Games\X\..\Y")), Some(PathBuf::from(r"C:\Games\Y")));
        assert_eq!(normalize(Path::new(r"relative\x")), None);
        assert!(wildcard("*.addon", "bonus.addon"));
        assert!(!wildcard("*.addon", "bonus.addon2"));
        assert!(wildcard("0?.fgpack", "01.fgpack"));
    }
}
