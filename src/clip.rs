//! Clipboard text sync and file transfer: wire format, a sender that streams files from
//! disk, and a receiver that writes them under one folder after validating every name.
//! The receiver never writes outside its root and never overwrites an existing file.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

pub const MAX_CLIP_TEXT: usize = 256 * 1024;
pub const CHUNK: usize = 256 * 1024;
pub const MAX_FILES: usize = 10_000;
pub const MAX_TOTAL: u64 = 512 << 20;
const MAX_COMPONENT: usize = 240;
const MAX_PATH_BYTES: usize = 400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Clip {
    Text(String),
    /// The files that follow, in order, as `(relative path with '/', size)`.
    Begin {
        id: u64,
        files: Vec<(String, u64)>,
    },
    /// The next bytes of the current file; files and sizes come from `Begin`.
    Chunk {
        id: u64,
        data: Vec<u8>,
    },
    Cancel {
        id: u64,
    },
}

/// `%USERPROFILE%\\Downloads\\RemoteDesk`, or a folder in the temp directory.
#[cfg(windows)]
pub fn default_root() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join("Downloads")
        .join("RemoteDesk")
}

pub fn human(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 30 => format!("{:.1} GB", b as f64 / f64::from(1 << 30)),
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / f64::from(1 << 20)),
        b if b >= 1 << 10 => format!("{:.0} KB", b as f64 / 1024.0),
        b => format!("{b} B"),
    }
}

// ---------- wire format ----------

fn take<const N: usize>(r: &mut impl Read) -> Result<[u8; N]> {
    let mut buf = [0; N];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn write_clip(w: &mut impl Write, clip: Option<&Clip>) -> Result<()> {
    match clip {
        None => w.write_all(&[0])?,
        Some(Clip::Text(text)) => {
            ensure!(
                text.len() <= MAX_CLIP_TEXT && !text.contains('\0'),
                "Clipboard text is too large or has a NUL"
            );
            w.write_all(&[1])?;
            w.write_all(&(text.len() as u32).to_le_bytes())?;
            w.write_all(text.as_bytes())?;
        }
        Some(Clip::Begin { id, files }) => {
            check_manifest(files)?;
            w.write_all(&[2])?;
            w.write_all(&id.to_le_bytes())?;
            w.write_all(&(files.len() as u32).to_le_bytes())?;
            for (name, size) in files {
                w.write_all(&(name.len() as u16).to_le_bytes())?;
                w.write_all(name.as_bytes())?;
                w.write_all(&size.to_le_bytes())?;
            }
        }
        Some(Clip::Chunk { id, data }) => {
            ensure!(
                (1..=CHUNK).contains(&data.len()),
                "File chunk has an invalid size"
            );
            w.write_all(&[3])?;
            w.write_all(&id.to_le_bytes())?;
            w.write_all(&(data.len() as u32).to_le_bytes())?;
            w.write_all(data)?;
        }
        Some(Clip::Cancel { id }) => {
            w.write_all(&[4])?;
            w.write_all(&id.to_le_bytes())?;
        }
    }
    Ok(())
}

pub fn read_clip(r: &mut impl Read) -> Result<Option<Clip>> {
    Ok(match take::<1>(r)?[0] {
        0 => None,
        1 => {
            let len = u32::from_le_bytes(take(r)?) as usize;
            ensure!(len <= MAX_CLIP_TEXT, "Clipboard text is too large");
            let mut text = vec![0; len];
            r.read_exact(&mut text)?;
            ensure!(!text.contains(&0), "Invalid clipboard text");
            Some(Clip::Text(String::from_utf8(text)?))
        }
        2 => {
            let id = u64::from_le_bytes(take(r)?);
            let count = u32::from_le_bytes(take(r)?) as usize;
            ensure!((1..=MAX_FILES).contains(&count), "Invalid file count");
            let mut files = Vec::with_capacity(count);
            for _ in 0..count {
                let len = usize::from(u16::from_le_bytes(take(r)?));
                ensure!(len <= MAX_PATH_BYTES, "File name is too long");
                let mut name = vec![0; len];
                r.read_exact(&mut name)?;
                files.push((String::from_utf8(name)?, u64::from_le_bytes(take(r)?)));
            }
            check_manifest(&files)?;
            Some(Clip::Begin { id, files })
        }
        3 => {
            let id = u64::from_le_bytes(take(r)?);
            let len = u32::from_le_bytes(take(r)?) as usize;
            ensure!((1..=CHUNK).contains(&len), "File chunk has an invalid size");
            let mut data = vec![0; len];
            r.read_exact(&mut data)?;
            Some(Clip::Chunk { id, data })
        }
        4 => Some(Clip::Cancel {
            id: u64::from_le_bytes(take(r)?),
        }),
        other => bail!("Unknown clipboard message {other}"),
    })
}

// ---------- name and manifest validation ----------

fn reserved(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit())
}

/// A relative path made of safe Windows components joined by `/`.
pub fn check_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= MAX_PATH_BYTES,
        "Invalid file name length"
    );
    for part in name.split('/') {
        ensure!(
            !part.is_empty() && part.len() <= MAX_COMPONENT && part != "." && part != "..",
            "Unsafe path component in {name:?}"
        );
        ensure!(
            !part.ends_with('.') && !part.ends_with(' ') && !reserved(part),
            "Name not allowed on Windows: {part:?}"
        );
        ensure!(
            !part
                .chars()
                .any(|c| c < ' ' || matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')),
            "Illegal character in {part:?}"
        );
    }
    Ok(())
}

/// Validates every name, rejects duplicates and sums sizes against `MAX_TOTAL`.
pub fn check_manifest(files: &[(String, u64)]) -> Result<u64> {
    ensure!((1..=MAX_FILES).contains(&files.len()), "Invalid file count");
    let mut seen = HashSet::new();
    let mut total = 0u64;
    for (name, size) in files {
        check_name(name)?;
        ensure!(
            seen.insert(name.to_lowercase()),
            "Duplicate file name {name:?}"
        );
        total = total
            .checked_add(*size)
            .filter(|t| *t <= MAX_TOTAL)
            .with_context(|| format!("Transfer exceeds {} MiB", MAX_TOTAL >> 20))?;
    }
    Ok(total)
}

// ---------- sender ----------

pub struct Outbox {
    id: u64,
    files: Vec<(PathBuf, String, u64)>,
    total: u64,
    sent: u64,
    index: usize,
    open: Option<(File, u64)>,
    begun: bool,
}

fn collect(path: &Path, name: &str, out: &mut Vec<(PathBuf, String, u64)>) -> Result<()> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("Cannot read {path:?}"))?;
    if meta.is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path)
            .with_context(|| format!("Cannot list {path:?}"))?
            .collect::<std::io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let child = entry.file_name().to_string_lossy().into_owned();
            collect(&entry.path(), &format!("{name}/{child}"), out)?;
            ensure!(out.len() <= MAX_FILES, "More than {MAX_FILES} files");
        }
    } else if meta.is_file() {
        out.push((path.to_path_buf(), name.to_owned(), meta.len()));
    }
    Ok(())
}

impl Outbox {
    pub fn new(id: u64, paths: &[PathBuf]) -> Result<Self> {
        let mut files = Vec::new();
        for path in paths {
            let name = path
                .file_name()
                .context("Choose a file or folder, not a drive")?
                .to_string_lossy()
                .into_owned();
            collect(path, &name, &mut files)?;
        }
        let manifest: Vec<_> = files.iter().map(|(_, n, s)| (n.clone(), *s)).collect();
        let total = check_manifest(&manifest)?;
        Ok(Self {
            id,
            files,
            total,
            sent: 0,
            index: 0,
            open: None,
            begun: false,
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn count(&self) -> usize {
        self.files.len()
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn sent(&self) -> u64 {
        self.sent
    }

    /// The next message to send, or `None` once everything has been sent.
    pub fn next(&mut self) -> Result<Option<Clip>> {
        if !self.begun {
            self.begun = true;
            return Ok(Some(Clip::Begin {
                id: self.id,
                files: self.files.iter().map(|(_, n, s)| (n.clone(), *s)).collect(),
            }));
        }
        loop {
            if self.open.is_none() {
                let Some((path, _, size)) = self.files.get(self.index) else {
                    return Ok(None);
                };
                if *size == 0 {
                    self.index += 1;
                    continue;
                }
                let file = File::open(path).with_context(|| format!("Cannot open {path:?}"))?;
                self.open = Some((file, *size));
            }
            let (file, left) = self.open.as_mut().expect("opened above");
            let n = (*left).min(CHUNK as u64) as usize;
            let mut data = vec![0; n];
            file.read_exact(&mut data)
                .context("A file changed while it was being sent")?;
            *left -= n as u64;
            self.sent += n as u64;
            if *left == 0 {
                self.open = None;
                self.index += 1;
            }
            return Ok(Some(Clip::Chunk { id: self.id, data }));
        }
    }
}

// ---------- receiver ----------

pub enum Event {
    Started { count: usize, total: u64 },
    Progress { done: u64, total: u64 },
    Finished { count: usize, root: PathBuf },
    Cancelled,
}

struct Receiving {
    id: u64,
    files: Vec<(String, u64)>,
    targets: Vec<PathBuf>,
    index: usize,
    left: u64,
    out: Option<(File, PathBuf)>,
    total: u64,
    done: u64,
    reported: u64,
}

pub struct Inbox {
    root: PathBuf,
    state: Option<Receiving>,
}

fn part(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".part");
    path.with_file_name(name)
}

impl Inbox {
    pub fn new(root: PathBuf) -> Self {
        Self { root, state: None }
    }

    /// Deletes any half-written file and forgets the transfer.
    pub fn abort(&mut self) {
        if let Some(state) = self.state.take()
            && let Some((file, path)) = state.out
        {
            drop(file);
            let _ = fs::remove_file(path);
        }
    }

    pub fn handle(&mut self, clip: Clip) -> Result<Option<Event>> {
        match clip {
            Clip::Begin { id, files } => self.begin(id, files),
            Clip::Chunk { id, data } => self.chunk(id, &data),
            Clip::Cancel { id } => {
                if self.state.as_ref().is_some_and(|s| s.id == id) {
                    self.abort();
                    return Ok(Some(Event::Cancelled));
                }
                Ok(None)
            }
            Clip::Text(_) => bail!("Text is not a file transfer message"),
        }
    }

    fn begin(&mut self, id: u64, files: Vec<(String, u64)>) -> Result<Option<Event>> {
        self.abort();
        let total = check_manifest(&files)?;
        fs::create_dir_all(&self.root).with_context(|| format!("Cannot create {:?}", self.root))?;
        // Each top-level file or folder gets one unused name; nothing is overwritten.
        let mut tops: Vec<(String, String)> = Vec::new();
        let mut targets = Vec::with_capacity(files.len());
        for (name, _) in &files {
            let (top, rest) = name
                .split_once('/')
                .map_or((name.as_str(), None), |(t, r)| (t, Some(r)));
            let unique = match tops.iter().find(|(original, _)| original == top) {
                Some((_, unique)) => unique.clone(),
                None => {
                    let unique = self.unused(top, &tops);
                    tops.push((top.to_owned(), unique.clone()));
                    unique
                }
            };
            let mut target = self.root.join(unique);
            if let Some(rest) = rest {
                target.extend(rest.split('/'));
            }
            targets.push(target);
        }
        self.state = Some(Receiving {
            id,
            files,
            targets,
            index: 0,
            left: 0,
            out: None,
            total,
            done: 0,
            reported: 0,
        });
        let count = self.state.as_ref().map_or(0, |s| s.files.len());
        if let Some(event) = self.advance()? {
            return Ok(Some(event));
        }
        Ok(Some(Event::Started { count, total }))
    }

    fn unused(&self, name: &str, taken: &[(String, String)]) -> String {
        let (stem, ext) = match name.rfind('.') {
            Some(dot) if dot > 0 => (&name[..dot], &name[dot..]),
            _ => (name, ""),
        };
        let mut candidate = name.to_owned();
        let mut n = 0;
        while self.root.join(&candidate).exists()
            || part(&self.root.join(&candidate)).exists()
            || taken
                .iter()
                .any(|(_, u)| u.eq_ignore_ascii_case(&candidate))
        {
            n += 1;
            candidate = format!("{stem} ({n}){ext}");
        }
        candidate
    }

    /// Opens the next non-empty file, creating empty ones on the way.
    fn advance(&mut self) -> Result<Option<Event>> {
        let state = self.state.as_mut().expect("transfer in progress");
        while state.index < state.files.len() {
            let target = state.targets[state.index].clone();
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let size = state.files[state.index].1;
            if size == 0 {
                File::create_new(&target).with_context(|| format!("Cannot create {target:?}"))?;
                state.index += 1;
                continue;
            }
            let temporary = part(&target);
            let file = File::create_new(&temporary)
                .with_context(|| format!("Cannot create {temporary:?}"))?;
            state.out = Some((file, temporary));
            state.left = size;
            return Ok(None);
        }
        let count = state.files.len();
        self.state = None;
        Ok(Some(Event::Finished {
            count,
            root: self.root.clone(),
        }))
    }

    fn chunk(&mut self, id: u64, data: &[u8]) -> Result<Option<Event>> {
        let Some(state) = self.state.as_mut().filter(|s| s.id == id) else {
            return Ok(None);
        };
        ensure!(
            state.out.is_some() && data.len() as u64 <= state.left,
            "File data does not match the announced sizes"
        );
        let (file, _) = state.out.as_mut().expect("checked above");
        file.write_all(data)
            .context("Cannot write the received file")?;
        state.left -= data.len() as u64;
        state.done += data.len() as u64;
        if state.left == 0 {
            let (file, temporary) = state.out.take().expect("checked above");
            file.sync_all().ok();
            drop(file);
            let target = state.targets[state.index].clone();
            fs::rename(&temporary, &target).with_context(|| format!("Cannot finish {target:?}"))?;
            state.index += 1;
            return match self.advance()? {
                Some(event) => Ok(Some(event)),
                None => Ok(None),
            };
        }
        let step = state.total / 10;
        if step > 0 && state.done - state.reported >= step {
            state.reported = state.done;
            return Ok(Some(Event::Progress {
                done: state.done,
                total: state.total,
            }));
        }
        Ok(None)
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        self.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn scratch(label: &str) -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "remote-desk-test-{}-{}-{label}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn sample(bytes: usize, seed: u8) -> Vec<u8> {
        (0..bytes)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn transfer(paths: &[PathBuf], root: &Path) -> Result<Vec<Event>> {
        let mut outbox = Outbox::new(7, paths)?;
        let mut inbox = Inbox::new(root.to_path_buf());
        let mut events = Vec::new();
        while let Some(clip) = outbox.next()? {
            // Through the wire format, so framing is covered too.
            let mut wire = Vec::new();
            write_clip(&mut wire, Some(&clip))?;
            let clip = read_clip(&mut wire.as_slice())?.unwrap();
            if let Some(event) = inbox.handle(clip)? {
                events.push(event);
            }
        }
        Ok(events)
    }

    #[test]
    fn files_and_folders_arrive_byte_for_byte_and_empty_files_too() -> Result<()> {
        let src = scratch("src");
        let dst = scratch("dst");
        let big = sample(CHUNK * 2 + 12_345, 3);
        fs::write(src.join("big.bin"), &big)?;
        fs::write(src.join("empty.txt"), b"")?;
        fs::create_dir_all(src.join("tree/sub"))?;
        fs::write(src.join("tree/a.txt"), b"alpha")?;
        fs::write(src.join("tree/sub/b.txt"), sample(1000, 9))?;
        let events = transfer(
            &[src.join("big.bin"), src.join("empty.txt"), src.join("tree")],
            &dst,
        )?;
        assert!(matches!(
            events.first(),
            Some(Event::Started { count: 4, .. })
        ));
        assert!(matches!(
            events.last(),
            Some(Event::Finished { count: 4, .. })
        ));
        assert_eq!(fs::read(dst.join("big.bin"))?, big);
        assert_eq!(fs::read(dst.join("empty.txt"))?, b"");
        assert_eq!(fs::read(dst.join("tree/a.txt"))?, b"alpha");
        assert_eq!(fs::read(dst.join("tree/sub/b.txt"))?, sample(1000, 9));
        assert!(
            fs::read_dir(&dst)?.all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".part"))
        );
        Ok(())
    }

    #[test]
    fn an_existing_name_is_never_overwritten() -> Result<()> {
        let src = scratch("src");
        let dst = scratch("dst");
        fs::write(src.join("note.txt"), b"new")?;
        fs::write(dst.join("note.txt"), b"precious")?;
        transfer(&[src.join("note.txt")], &dst)?;
        transfer(&[src.join("note.txt")], &dst)?;
        assert_eq!(fs::read(dst.join("note.txt"))?, b"precious");
        assert_eq!(fs::read(dst.join("note (1).txt"))?, b"new");
        assert_eq!(fs::read(dst.join("note (2).txt"))?, b"new");
        Ok(())
    }

    #[test]
    fn cancel_and_replacement_remove_the_partial_file() -> Result<()> {
        let src = scratch("src");
        let dst = scratch("dst");
        fs::write(src.join("a.bin"), sample(CHUNK * 3, 1))?;
        let mut outbox = Outbox::new(1, &[src.join("a.bin")])?;
        let mut inbox = Inbox::new(dst.clone());
        inbox.handle(outbox.next()?.unwrap())?;
        inbox.handle(outbox.next()?.unwrap())?;
        assert!(dst.join("a.bin.part").exists());
        assert!(matches!(
            inbox.handle(Clip::Cancel { id: 1 })?,
            Some(Event::Cancelled)
        ));
        assert!(!dst.join("a.bin.part").exists() && !dst.join("a.bin").exists());
        // A stale chunk from the cancelled transfer is ignored.
        assert!(
            inbox
                .handle(Clip::Chunk {
                    id: 1,
                    data: vec![1]
                })?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn dangerous_names_are_rejected_before_anything_is_written() {
        for bad in [
            "../evil.txt",
            "a/../../evil",
            "/abs.txt",
            "C:evil.txt",
            "a\\b.txt",
            "con.txt",
            "NUL",
            "dir/aux.log",
            "trail.",
            "space ",
            "q?.txt",
            "a//b",
            "",
            ".",
            "x/./y",
            "tab\t.txt",
        ] {
            assert!(check_name(bad).is_err(), "{bad:?} must be rejected");
        }
        for good in [
            "a.txt",
            "dir/sub/файл.txt",
            "My File (1).tar.gz",
            "COM10.txt",
        ] {
            assert!(check_name(good).is_ok(), "{good:?} must be accepted");
        }
        let dst = scratch("dst");
        let mut inbox = Inbox::new(dst.clone());
        let hostile = Clip::Begin {
            id: 1,
            files: vec![("../evil.txt".into(), 1)],
        };
        assert!(inbox.handle(hostile).is_err());
        assert!(!dst.parent().unwrap().join("evil.txt").exists());
    }

    #[test]
    fn manifests_with_duplicates_or_excess_size_are_rejected() {
        let one = |n: &str, s| (n.to_owned(), s);
        assert!(check_manifest(&[one("a", 1), one("A", 1)]).is_err());
        assert!(check_manifest(&[one("a", MAX_TOTAL), one("b", 1)]).is_err());
        assert!(check_manifest(&[one("a", u64::MAX), one("b", 2)]).is_err());
        assert!(check_manifest(&[]).is_err());
        assert_eq!(check_manifest(&[one("a", 5), one("b", 6)]).unwrap(), 11);
    }

    #[test]
    fn chunks_that_exceed_the_announced_size_are_rejected() -> Result<()> {
        let dst = scratch("dst");
        let mut inbox = Inbox::new(dst);
        inbox.handle(Clip::Begin {
            id: 5,
            files: vec![("x.bin".into(), 4)],
        })?;
        assert!(
            inbox
                .handle(Clip::Chunk {
                    id: 5,
                    data: vec![0; 5]
                })
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn wire_round_trips_and_rejects_malformed_messages() -> Result<()> {
        let messages = [
            None,
            Some(Clip::Text("héllo\nwörld".into())),
            Some(Clip::Begin {
                id: 9,
                files: vec![("a/b.txt".into(), 3), ("c.txt".into(), 0)],
            }),
            Some(Clip::Chunk {
                id: 9,
                data: vec![1, 2, 3],
            }),
            Some(Clip::Cancel { id: 9 }),
        ];
        for message in &messages {
            let mut wire = Vec::new();
            write_clip(&mut wire, message.as_ref())?;
            assert_eq!(&read_clip(&mut wire.as_slice())?, message);
        }
        assert!(write_clip(&mut Vec::new(), Some(&Clip::Text("a\0b".into()))).is_err());
        assert!(read_clip(&mut [9u8].as_slice()).is_err());
        assert!(read_clip(&mut [3u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0].as_slice()).is_err());
        let mut truncated = Vec::new();
        write_clip(&mut truncated, Some(&Clip::Text("hello".into())))?;
        truncated.pop();
        assert!(read_clip(&mut truncated.as_slice()).is_err());
        Ok(())
    }

    #[test]
    fn the_sender_accepts_files_and_refuses_a_drive_root() {
        let dst = scratch("many");
        for i in 0..3 {
            fs::write(dst.join(format!("f{i}")), b"x").unwrap();
        }
        assert!(Outbox::new(1, &[dst.join("f0"), dst.join("f1"), dst.join("f2")]).is_ok());
        assert!(Outbox::new(1, &[PathBuf::from("/")]).is_err());
    }
}
