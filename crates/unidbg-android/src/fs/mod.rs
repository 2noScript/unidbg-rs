use std::any::Any;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use unidbg_api::error::Result;
use unidbg_api::file::{FileIO, FileSystem, IOResolver, SliceFileIO};
use unidbg_api::memory::MemoryMap;

/// Shared capture buffer for guest `stdout` / `stderr`.
#[derive(Clone, Default)]
pub struct StdBuffer {
    inner: Rc<RefCell<Vec<u8>>>,
}

impl StdBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn take_string(&self) -> String {
        let bytes = std::mem::take(&mut *self.inner.borrow_mut());
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub fn as_string(&self) -> String {
        String::from_utf8_lossy(&self.inner.borrow()).into_owned()
    }
}

pub struct StdOutIO {
    buf: StdBuffer,
}

impl StdOutIO {
    pub fn new(buf: StdBuffer) -> Self {
        Self { buf }
    }
}

impl FileIO for StdOutIO {
    fn read(&mut self, _buf: &mut [u8]) -> Result<usize> {
        Ok(0)
    }

    fn write(&mut self, data: &[u8]) -> Result<usize> {
        self.buf.inner.borrow_mut().extend_from_slice(data);
        Ok(data.len())
    }

    fn lseek(&mut self, _offset: i64, _whence: i32) -> Result<i64> {
        Ok(-1)
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// Real host file backed [`FileIO`].
pub struct SimpleFileIO {
    file: File,
}

impl SimpleFileIO {
    pub fn open(path: impl AsRef<Path>, oflags: u32) -> Result<Self> {
        const O_WRONLY: u32 = 1;
        const O_RDWR: u32 = 2;
        const O_CREAT: u32 = 0o100;
        const O_TRUNC: u32 = 0o1000;
        const O_APPEND: u32 = 0o2000;

        let acc = oflags & 3;
        let read = acc == 0 || acc == O_RDWR;
        let write = acc == O_WRONLY || acc == O_RDWR;
        let file = OpenOptions::new()
            .read(read)
            .write(write)
            .create((oflags & O_CREAT) != 0)
            .truncate((oflags & O_TRUNC) != 0)
            .append((oflags & O_APPEND) != 0)
            .open(path)?;
        Ok(Self { file })
    }
}

impl FileIO for SimpleFileIO {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        Ok(self.file.read(buf)?)
    }

    fn write(&mut self, data: &[u8]) -> Result<usize> {
        Ok(self.file.write(data)?)
    }

    fn lseek(&mut self, offset: i64, whence: i32) -> Result<i64> {
        let pos = match whence {
            0 => SeekFrom::Start(offset as u64),
            1 => SeekFrom::Current(offset),
            2 => SeekFrom::End(offset),
            _ => return Ok(-1),
        };
        Ok(self.file.seek(pos)? as i64)
    }

    fn available(&mut self) -> Result<Option<i32>> {
        let cur = self.file.stream_position()?;
        let end = self.file.seek(SeekFrom::End(0))?;
        self.file.seek(SeekFrom::Start(cur))?;
        let rem = (end as i64).saturating_sub(cur as i64);
        Ok(Some(rem.clamp(i32::MIN as i64, i32::MAX as i64) as i32))
    }

    fn dup_handle(&self) -> Option<Box<dyn FileIO>> {
        self.file
            .try_clone()
            .ok()
            .map(|file| Box::new(SimpleFileIO { file }) as Box<dyn FileIO>)
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// `/dev/urandom` & `/dev/random` deterministic-or-PRNG source.
pub struct RandomFileIO {
    state: u64,
}

impl RandomFileIO {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }
}

impl FileIO for RandomFileIO {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(buf.len())
    }

    fn write(&mut self, data: &[u8]) -> Result<usize> {
        Ok(data.len())
    }

    fn lseek(&mut self, _offset: i64, _whence: i32) -> Result<i64> {
        Ok(0)
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// `/dev/null` and `/dev/zero`.
pub struct NullZeroFileIO {
    is_zero: bool,
}

impl FileIO for NullZeroFileIO {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.is_zero {
            buf.fill(0);
            Ok(buf.len())
        } else {
            Ok(0)
        }
    }

    fn write(&mut self, data: &[u8]) -> Result<usize> {
        Ok(data.len())
    }

    fn lseek(&mut self, _offset: i64, _whence: i32) -> Result<i64> {
        Ok(0)
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// Shared in-memory pipe (`pipe2`).
pub struct PipeFileIO {
    buf: Rc<RefCell<VecDeque<u8>>>,
    is_write_end: bool,
}

impl PipeFileIO {
    pub fn pair() -> (Self, Self) {
        let buf = Rc::new(RefCell::new(VecDeque::new()));
        (
            Self {
                buf: buf.clone(),
                is_write_end: false,
            },
            Self {
                buf,
                is_write_end: true,
            },
        )
    }
}

impl FileIO for PipeFileIO {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.is_write_end {
            return Ok(0);
        }
        let mut q = self.buf.borrow_mut();
        let n = out.len().min(q.len());
        for slot in out.iter_mut().take(n) {
            *slot = q.pop_front().unwrap();
        }
        Ok(n)
    }

    fn write(&mut self, data: &[u8]) -> Result<usize> {
        if !self.is_write_end {
            return Ok(0);
        }
        self.buf.borrow_mut().extend(data);
        Ok(data.len())
    }

    fn lseek(&mut self, _offset: i64, _whence: i32) -> Result<i64> {
        Ok(-29) // -ESPIPE
    }

    fn available(&mut self) -> Result<Option<i32>> {
        Ok(Some(self.buf.borrow().len().min(i32::MAX as usize) as i32))
    }

    fn dup_handle(&self) -> Option<Box<dyn FileIO>> {
        Some(Box::new(PipeFileIO {
            buf: self.buf.clone(),
            is_write_end: self.is_write_end,
        }))
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// Host directory backed [`FileIO`] supporting `getdents64`, `lseek`, and `fstat`.
pub struct DirectoryFileIO {
    entries: Vec<(String, bool)>,
    pos: usize,
}

impl DirectoryFileIO {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut entries = vec![(".".to_string(), true), ("..".to_string(), true)];
        if let Ok(rd) = std::fs::read_dir(path) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                let is_dir = ent.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
                entries.push((name, is_dir));
            }
        }
        Ok(Self { entries, pos: 0 })
    }

    pub(crate) fn remaining_entries(&self) -> (usize, &[(String, bool)]) {
        let start = self.pos.min(self.entries.len());
        (start, &self.entries[start..])
    }

    pub(crate) fn advance(&mut self, count: usize) {
        self.pos = self.pos.saturating_add(count).min(self.entries.len());
    }
}

impl FileIO for DirectoryFileIO {
    fn read(&mut self, _buf: &mut [u8]) -> Result<usize> {
        Ok(0)
    }

    fn write(&mut self, _data: &[u8]) -> Result<usize> {
        Ok(0)
    }

    fn lseek(&mut self, offset: i64, whence: i32) -> Result<i64> {
        let base = match whence {
            0 => 0i64,
            1 => self.pos as i64,
            2 => self.entries.len() as i64,
            _ => return Ok(-22), // -EINVAL
        };
        let next = base.saturating_add(offset).clamp(0, self.entries.len() as i64) as usize;
        self.pos = next;
        Ok(next as i64)
    }

    fn is_dir(&self) -> bool {
        true
    }

    fn read_dir_entries(&self) -> Vec<(String, bool)> {
        self.entries.clone()
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// Android Linux Virtual File System (`LinuxFileSystem`).
pub struct LinuxFileSystem {
    root_dir: Option<PathBuf>,
    fds: HashMap<i32, Box<dyn FileIO>>,
    next_fd: i32,
    resolvers: Vec<Box<dyn IOResolver>>,
    pub stdout: StdBuffer,
    pub stderr: StdBuffer,
    maps_snapshot: Vec<(MemoryMap, Option<String>)>,
    auxv_snapshot: Vec<u8>,
    environ_snapshot: Vec<u8>,
    proc_name: String,
}

impl LinuxFileSystem {
    pub fn new(root_dir: Option<PathBuf>, proc_name: impl Into<String>) -> Self {
        let stdout = StdBuffer::new();
        let stderr = StdBuffer::new();
        let mut fds: HashMap<i32, Box<dyn FileIO>> = HashMap::new();
        fds.insert(0, Box::new(SliceFileIO::new(Vec::new())));
        fds.insert(1, Box::new(StdOutIO::new(stdout.clone())));
        fds.insert(2, Box::new(StdOutIO::new(stderr.clone())));
        Self {
            root_dir,
            fds,
            next_fd: 3,
            resolvers: Vec::new(),
            stdout,
            stderr,
            maps_snapshot: Vec::new(),
            auxv_snapshot: Vec::new(),
            environ_snapshot: Vec::new(),
            proc_name: proc_name.into(),
        }
    }

    pub fn update_auxv(&mut self, bytes: Vec<u8>) {
        self.auxv_snapshot = bytes;
    }

    pub fn update_environ(&mut self, bytes: Vec<u8>) {
        self.environ_snapshot = bytes;
    }

    pub fn add_resolver(&mut self, resolver: Box<dyn IOResolver>) {
        self.resolvers.push(resolver);
    }

    pub fn update_maps(&mut self, maps: Vec<MemoryMap>) {
        self.maps_snapshot = maps.into_iter().map(|m| (m, None)).collect();
    }

    pub fn update_labeled_maps(&mut self, maps: Vec<(MemoryMap, Option<String>)>) {
        self.maps_snapshot = maps;
    }

    pub fn insert_fd(&mut self, io: Box<dyn FileIO>) -> i32 {
        let fd = self.next_fd;
        self.next_fd += 1;
        self.fds.insert(fd, io);
        fd
    }

    pub fn create_pipe(&mut self) -> (i32, i32) {
        let (r, w) = PipeFileIO::pair();
        let rfd = self.insert_fd(Box::new(r));
        let wfd = self.insert_fd(Box::new(w));
        (rfd, wfd)
    }

    pub fn format_maps(&self) -> Vec<u8> {
        let mut out = String::new();
        for (m, label) in &self.maps_snapshot {
            let r = if m.perm.bits() & 1 != 0 { 'r' } else { '-' };
            let w = if m.perm.bits() & 2 != 0 { 'w' } else { '-' };
            let x = if m.perm.bits() & 4 != 0 { 'x' } else { '-' };
            if let Some(lbl) = label {
                out.push_str(&format!(
                    "{:08x}-{:08x} {r}{w}{x}p 00000000 00:00 0  {lbl}\n",
                    m.base,
                    m.base + m.size as u64
                ));
            } else {
                out.push_str(&format!(
                    "{:08x}-{:08x} {r}{w}{x}p 00000000 00:00 0\n",
                    m.base,
                    m.base + m.size as u64
                ));
            }
        }
        out.into_bytes()
    }

    /// Resolve a guest path strictly inside `root`, rejecting `..` traversal
    /// or symlink escapes outside `root` (mirrors upstream unidbg #795).
    fn resolve_contained_path(root: &Path, guest_path: &str) -> Option<PathBuf> {
        use std::path::Component;
        let mut normalized = PathBuf::new();
        for comp in Path::new(guest_path).components() {
            match comp {
                Component::Normal(s) => normalized.push(s),
                Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
                Component::ParentDir => {
                    if !normalized.pop() {
                        return None;
                    }
                }
            }
        }
        let host_path = root.join(&normalized);
        if let Ok(canon_root) = root.canonicalize() {
            if let Ok(canon_target) = host_path.canonicalize() {
                if !canon_target.starts_with(&canon_root) {
                    return None;
                }
            } else if let Some(parent) = host_path.parent() {
                if let Ok(canon_parent) = parent.canonicalize() {
                    if !canon_parent.starts_with(&canon_root) {
                        return None;
                    }
                }
            }
        }
        Some(host_path)
    }
    pub fn dup_fd(&mut self, oldfd: i32, newfd: Option<i32>) -> i32 {
        let Some(old_io) = self.fds.get(&oldfd) else {
            return -9; // -EBADF
        };
        let dup_io = old_io
            .dup_handle()
            .unwrap_or_else(|| Box::new(NullZeroFileIO { is_zero: false }));
        if let Some(target) = newfd {
            if target < 0 {
                return -9;
            }
            if target == oldfd {
                return target;
            }
            self.fds.insert(target, dup_io);
            return target;
        }
        self.insert_fd(dup_io)
    }

    /// Snapshot/duplicate open file descriptors for a forked child process.
    pub fn clone_fds(&self) -> HashMap<i32, Box<dyn FileIO>> {
        let mut out = HashMap::new();
        for (&fd, io) in &self.fds {
            if fd == 0 {
                out.insert(0, Box::new(SliceFileIO::new(Vec::new())) as Box<dyn FileIO>);
            } else if fd == 1 {
                out.insert(1, Box::new(StdOutIO::new(self.stdout.clone())) as Box<dyn FileIO>);
            } else if fd == 2 {
                out.insert(2, Box::new(StdOutIO::new(self.stderr.clone())) as Box<dyn FileIO>);
            } else if let Some(cloned) = io.dup_handle() {
                out.insert(fd, cloned);
            }
        }
        out
    }

    pub fn swap_fds(&mut self, fds: &mut HashMap<i32, Box<dyn FileIO>>) {
        std::mem::swap(&mut self.fds, fds);
    }

    pub fn proc_name(&self) -> &str {
        &self.proc_name
    }

    pub fn root_dir(&self) -> Option<&PathBuf> {
        self.root_dir.as_ref()
    }

    pub(crate) fn contained_path(&self, guest_path: &str) -> Option<PathBuf> {
        let root = self.root_dir.as_ref()?;
        Self::resolve_contained_path(root, guest_path)
    }
}

impl FileSystem for LinuxFileSystem {
    fn open(&mut self, path: &str, oflags: u32) -> Result<i32> {
        for resolver in &mut self.resolvers {
            if let Some(io) = resolver.resolve(path, oflags)? {
                return Ok(self.insert_fd(io));
            }
        }

        let io: Box<dyn FileIO> = match path {
            "/dev/urandom" | "/dev/random" => Box::new(RandomFileIO::new(0x1234_5678)),
            "/dev/null" => Box::new(NullZeroFileIO { is_zero: false }),
            "/dev/zero" => Box::new(NullZeroFileIO { is_zero: true }),
            "/proc/self/maps" => Box::new(SliceFileIO::new(self.format_maps())),
            "/proc/self/auxv" => Box::new(SliceFileIO::new(self.auxv_snapshot.clone())),
            "/proc/self/environ" => Box::new(SliceFileIO::new(self.environ_snapshot.clone())),
            "/proc/self/cmdline" => {
                let mut v = self.proc_name.as_bytes().to_vec();
                v.push(0);
                Box::new(SliceFileIO::new(v))
            }
            "/proc/cpuinfo" => Box::new(SliceFileIO::new(
                b"processor\t: 0\nFeatures\t: fp asimd evtstrm aes pmull sha1 sha2 crc32\n"
                    .to_vec(),
            )),
            "/proc/meminfo" => Box::new(SliceFileIO::new(
                b"MemTotal:        4096000 kB\nMemFree:         2048000 kB\n".to_vec(),
            )),
            _ => {
                if let Some(root) = &self.root_dir {
                    let Some(host_path) = Self::resolve_contained_path(root, path) else {
                        return Ok(-13); // -EACCES
                    };
                    let wants_write = (oflags & 3) != 0 || (oflags & 0o1000) != 0;
                    if wants_write && host_path.is_file() {
                        if let Ok(meta) = std::fs::metadata(&host_path) {
                            if meta.permissions().readonly() {
                                return Ok(-13); // -EACCES (non-root write on read-only file)
                            }
                        }
                    }
                    if path.starts_with("/dev/log/") {
                        if let Some(parent) = host_path.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        Box::new(SimpleFileIO::open(host_path, oflags | 0o100)?)
                    } else if host_path.is_dir() {
                        Box::new(DirectoryFileIO::open(&host_path)?)
                    } else if host_path.is_file() || (oflags & 0o100) != 0 {
                        Box::new(SimpleFileIO::open(host_path, oflags)?)
                    } else {
                        return Ok(-2); // -ENOENT
                    }
                } else {
                    return Ok(-2); // -ENOENT
                }
            }
        };
        Ok(self.insert_fd(io))
    }

    fn close(&mut self, fd: i32) -> Result<()> {
        if fd > 2 {
            self.fds.remove(&fd);
        }
        Ok(())
    }

    fn get(&mut self, fd: i32) -> Option<&mut Box<dyn FileIO>> {
        self.fds.get_mut(&fd)
    }

    fn add_io_resolver(&mut self, resolver: Box<dyn IOResolver>) {
        self.resolvers.push(resolver);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unidbg_api::arm::backend::MemoryPerm;

    #[test]
    fn vfs_maps_urandom_and_pipe() {
        let mut fs = LinuxFileSystem::new(None, "com.example.app");
        fs.update_maps(vec![MemoryMap {
            base: 0x4000_0000,
            size: 0x2000,
            perm: MemoryPerm::READ | MemoryPerm::EXEC,
        }]);

        let maps_fd = fs.open("/proc/self/maps", 0).unwrap();
        assert!(maps_fd >= 3);
        let mut buf = [0u8; 128];
        let n = fs.get(maps_fd).unwrap().read(&mut buf).unwrap();
        let s = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(s.contains("40000000-40002000 r-xp"));

        let rand_fd = fs.open("/dev/urandom", 0).unwrap();
        let mut rbuf = [0u8; 16];
        assert_eq!(fs.get(rand_fd).unwrap().read(&mut rbuf).unwrap(), 16);
        assert!(rbuf.iter().any(|&b| b != 0));

        let (rfd, wfd) = fs.create_pipe();
        assert_eq!(fs.get(wfd).unwrap().write(b"ping").unwrap(), 4);
        let mut pbuf = [0u8; 8];
        assert_eq!(fs.get(rfd).unwrap().read(&mut pbuf).unwrap(), 4);
        assert_eq!(&pbuf[..4], b"ping");
    }

    #[test]
    fn root_dir_containment_blocks_traversal_and_allows_logcat() {
        let root = std::env::temp_dir().join(format!("unidbg_rs_fs_contain_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let mut fs = LinuxFileSystem::new(Some(root.clone()), "com.example.app");
        // Traversal outside root_dir must fail with -EACCES (-13)
        assert_eq!(fs.open("/dev/log/../../../etc/passwd", 0).unwrap(), -13);
        assert_eq!(fs.open("/../../../tmp/escape", 0o100 | 0o2).unwrap(), -13);

        // Normal LogCat path under root_dir succeeds
        let log_fd = fs.open("/dev/log/main", 0o2).unwrap();
        assert!(log_fd >= 3);
        assert!(root.join("dev/log/main").is_file());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn directory_file_io_tracks_cursor_and_lseek_rewinds() {
        let root = std::env::temp_dir().join(format!("unidbg_rs_dir_cursor_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("alpha.txt"), b"a").unwrap();

        let mut dir = DirectoryFileIO::open(&root).unwrap();
        let (start, rem) = dir.remaining_entries();
        assert_eq!(start, 0);
        assert_eq!(rem.len(), 3);
        dir.advance(2);
        assert_eq!(dir.remaining_entries().0, 2);
        assert_eq!(dir.remaining_entries().1.len(), 1);
        dir.advance(1);
        assert_eq!(dir.remaining_entries().1.len(), 0);
        assert_eq!(dir.lseek(0, 0).unwrap(), 0);
        assert_eq!(dir.remaining_entries().1.len(), 3);

        let _ = std::fs::remove_dir_all(&root);
    }
}
