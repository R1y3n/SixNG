//! The game executable of the user's install, read as a file. It is never
//! started, so this works on every platform. Only one game build is
//! supported: the addresses used elsewhere belong to it.
// Parts of this are only used by `gamecipher`, which is Windows x64 only.
#![cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
use anyhow::{anyhow, bail, ensure, Context, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// The supported build (PE header time stamp and image size).
pub(crate) const BUILD_STAMP: u32 = 0x6af7_83d4;
pub(crate) const BUILD_IMAGE_SIZE: u32 = 0x0b06_d000;
/// Enough of the file for the headers and the section table.
const HEAD: u64 = 0x1_0000;

pub(crate) fn u16le(b: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as usize)
}
pub(crate) fn u32le(b: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize)
}
pub(crate) fn u64le(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

pub(crate) struct Pe<'a> {
    file: &'a [u8],
    opt: usize,
    pub image_base: u64,
    pub image_size: usize,
    pub stamp: u32,
    /// (virtual address, virtual size, file offset, file size)
    pub sections: Vec<(usize, usize, usize, usize)>,
}

impl<'a> Pe<'a> {
    pub fn parse(file: &'a [u8]) -> Option<Pe<'a>> {
        let pe = u32le(file, 0x3c)?;
        if file.get(..2)? != b"MZ" || file.get(pe..pe + 4)? != b"PE\0\0" || u16le(file, pe + 4)? != 0x8664 {
            return None;
        }
        let opt = pe + 24;
        if u16le(file, opt)? != 0x20b {
            return None;
        }
        let table = opt + u16le(file, pe + 20)?;
        let sections = (0..u16le(file, pe + 6)?)
            .map(|i| {
                let o = table + i * 40;
                Some((u32le(file, o + 12)?, u32le(file, o + 8)?, u32le(file, o + 20)?, u32le(file, o + 16)?))
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Pe { file, opt, image_base: u64le(file, opt + 24)?, image_size: u32le(file, opt + 56)?, stamp: u32le(file, pe + 8)? as u32, sections })
    }
    pub fn is_supported_build(&self) -> bool {
        self.stamp == BUILD_STAMP && self.image_size == BUILD_IMAGE_SIZE as usize
    }
    /// File offset of a relative virtual address.
    pub fn off(&self, rva: usize) -> Option<usize> {
        self.sections.iter().find(|s| s.0 <= rva && rva < s.0 + s.3).map(|s| s.2 + rva - s.0)
    }
    pub fn dir(&self, i: usize) -> Option<(usize, usize)> {
        Some((u32le(self.file, self.opt + 112 + i * 8)?, u32le(self.file, self.opt + 116 + i * 8)?))
    }
}

/// Whether the file at `path` is the supported game executable, judged by
/// its header alone.
fn is_supported_build(path: &Path) -> bool {
    let mut head = vec![0u8; 0x1000];
    let Ok(n) = File::open(path).and_then(|mut f| f.read(&mut head)) else { return false };
    head.truncate(n);
    // Sections may lie past the first page; only the fixed fields are needed.
    let Some(pe) = u32le(&head, 0x3c) else { return false };
    head.get(pe..pe + 4) == Some(b"PE\0\0") && u32le(&head, pe + 8) == Some(BUILD_STAMP as usize) && u32le(&head, pe + 24 + 56) == Some(BUILD_IMAGE_SIZE as usize)
}

/// The supported game executable in the folder `game`.
pub fn find(game: &Path) -> Result<PathBuf> {
    let mut exes: Vec<_> = std::fs::read_dir(game)
        .with_context(|| format!("read {}", game.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")))
        .collect();
    exes.sort();
    match exes.iter().find(|p| is_supported_build(p)) {
        Some(exe) => Ok(exe.clone()),
        None => bail!(
            "no supported game executable in {}: this version of SixNG works with one game build only (found {} .exe file(s), none of that build)",
            game.display(),
            exes.len()
        ),
    }
}

/// The supported executable, opened for reading bytes by address.
pub struct GameExe {
    path: PathBuf,
    file: File,
    sections: Vec<(usize, usize, usize, usize)>,
}

impl GameExe {
    /// Find and open the supported executable in the folder `game`.
    pub fn open(game: &Path) -> Result<GameExe> {
        let path = find(game)?;
        let mut file = File::open(&path).with_context(|| format!("open {}", path.display()))?;
        let mut head = Vec::new();
        file.by_ref().take(HEAD).read_to_end(&mut head).with_context(|| format!("read {}", path.display()))?;
        let pe = Pe::parse(&head).ok_or_else(|| anyhow!("{}: not a 64-bit Windows executable", path.display()))?;
        ensure!(pe.is_supported_build(), "{}: a different game build than the one this version of SixNG supports", path.display());
        let sections = pe.sections;
        Ok(GameExe { path, file, sections })
    }

    /// `len` bytes at a relative virtual address, as stored in the file.
    pub fn read(&mut self, rva: usize, len: usize) -> Result<Vec<u8>> {
        let damaged = || format!("{}: the executable is damaged (can't read {len} bytes at {rva:#x})", self.path.display());
        let end = rva.checked_add(len).with_context(damaged)?;
        let s = self.sections.iter().find(|s| s.0 <= rva && end <= s.0 + s.3).with_context(damaged)?;
        let mut b = vec![0u8; len];
        self.file.seek(SeekFrom::Start((s.2 + rva - s.0) as u64)).and_then(|_| self.file.read_exact(&mut b)).with_context(damaged)?;
        Ok(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A made-up executable: headers and one section at RVA 0x1000.
    fn exe(stamp: u32, image_size: u32) -> Vec<u8> {
        let mut d = vec![0u8; 0x400];
        d[..2].copy_from_slice(b"MZ");
        let mut put = |o: usize, b: &[u8]| d[o..o + b.len()].copy_from_slice(b);
        put(0x3c, &0x80u32.to_le_bytes());
        put(0x80, b"PE\0\0");
        put(0x84, &0x8664u16.to_le_bytes());
        put(0x86, &1u16.to_le_bytes());
        put(0x88, &stamp.to_le_bytes());
        put(0x94, &0xf0u16.to_le_bytes());
        put(0x98, &0x20bu16.to_le_bytes());
        put(0x98 + 56, &image_size.to_le_bytes());
        for (o, v) in [(8, 4u32), (12, 0x1000), (16, 4), (20, 0x400)] {
            put(0x98 + 0xf0 + o, &v.to_le_bytes());
        }
        d.extend([1, 2, 3, 4]);
        d
    }

    #[test]
    fn finds_and_reads_only_the_supported_build() {
        let dir = std::env::temp_dir().join(format!("sixng_gameexe_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let err = |d: &Path| format!("{:#}", GameExe::open(d).err().unwrap());
        assert!(err(&dir.join("missing")).contains("read "));
        assert!(err(&dir).contains("found 0 .exe"));
        for (stamp, size) in [(BUILD_STAMP + 1, BUILD_IMAGE_SIZE), (BUILD_STAMP, BUILD_IMAGE_SIZE + 1)] {
            std::fs::write(dir.join("a.exe"), exe(stamp, size)).unwrap();
            assert!(err(&dir).contains("found 1 .exe file(s), none of that build"));
        }
        std::fs::write(dir.join("b.exe"), exe(BUILD_STAMP, BUILD_IMAGE_SIZE)).unwrap();
        let mut e = GameExe::open(&dir).unwrap();
        assert_eq!(e.read(0x1001, 3).unwrap(), [2, 3, 4]);
        assert!(format!("{:#}", e.read(0x1002, 3).unwrap_err()).contains("damaged"));
        assert!(e.read(usize::MAX, 3).is_err());
        drop(e);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
