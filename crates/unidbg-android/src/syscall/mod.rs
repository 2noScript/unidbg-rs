pub mod arm32;
pub mod arm64;

use crate::fs::{DirectoryFileIO, LinuxFileSystem};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{Duration, Instant};
use unidbg_api::arm::backend::{Arm64Reg, ArmReg, Backend, BackendContext, MemoryPerm};
use unidbg_api::arm::Arch;
use unidbg_api::debugger::HardwareDebugController;
use unidbg_api::error::{Result, UnidbgError};
use unidbg_api::file::{FileIO, FileSystem};
use unidbg_api::memory::{align_up, Memory, MemoryManager, ProcessMemoryImage, PAGE_SIZE};
use unidbg_api::pointer::UnidbgPointer;
use unidbg_api::signal::SigSet;
use unidbg_api::spi::SyscallHandler;

pub const WAIT_MAGIC_STOP: i64 = 0x5741_4954;

#[derive(Debug, Clone)]
pub enum TaskWait {
    Futex {
        uaddr: u64,
        wake_at: Option<Instant>,
    },
    Sleep {
        wake_at: Instant,
        resume_x0: Option<u64>,
    },
    WaitChild {
        target_pid: i64,
        wstatus_addr: u64,
        options: i32,
    },
}

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_SHARED: u64 = 0x01;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const FIONREAD: u64 = 0x541B;
const MADV_DONTNEED: i32 = 4;
const AT_FDCWD: i32 = -100;

/// Active `MAP_SHARED` region tracking file-backed sync and cross-process visibility.
pub struct SharedMapping {
    pub base: u64,
    pub size: usize,
    pub file_offset: u64,
    pub writable: bool,
    pub io: Option<Box<dyn FileIO>>,
    pub last_synced: Vec<u8>,
}

impl SharedMapping {
    pub fn sync_to_file(&mut self, backend: &dyn Backend) -> Result<()> {
        let Some(io) = self.io.as_mut() else {
            return Ok(());
        };
        if !self.writable {
            return Ok(());
        }
        let mut mem = vec![0u8; self.size];
        if backend.mem_read(self.base, &mut mem).is_err() {
            return Ok(());
        }
        let max_len = match io.file_len()? {
            Some(flen) => flen.saturating_sub(self.file_offset).min(self.size as u64) as usize,
            None => self.size,
        };
        let mut i = 0;
        while i < max_len {
            while i < max_len && mem[i] == self.last_synced[i] {
                i += 1;
            }
            if i >= max_len {
                break;
            }
            let start = i;
            while i < max_len && mem[i] != self.last_synced[i] {
                i += 1;
            }
            io.write_at(self.file_offset + start as u64, &mem[start..i])?;
        }
        self.last_synced = mem;
        Ok(())
    }
}

/// Forked/vforked child process state queued for cooperative execution.
pub struct ForkedChild {
    pub pid: u32,
    pub ppid: u32,
    pub is_vfork: bool,
    pub resume_pc: u64,
    pub child_sp: u64,
    pub tls: u64,
    pub ctid: u64,
    pub clear_child_tid: u64,
    pub context: Box<dyn BackendContext>,
    pub memory_image: Option<ProcessMemoryImage>,
    pub fds: Option<HashMap<i32, Box<dyn FileIO>>>,
    pub sig_mask: SigSet,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SigAction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

/// A queued thread created via `clone` (`pthread_create`).
#[derive(Debug, Clone)]
pub struct ClonedThread {
    pub tid: u32,
    pub fn_addr: u64,
    pub arg: u64,
    pub ctid: u64,
    pub tls: u64,
}

/// Shared Android Linux syscall handler (`AndroidSyscallHandler`).
pub struct AndroidSyscallHandler {
    arch: Arch,
    fs: Rc<RefCell<LinuxFileSystem>>,
    pub(crate) pid: Rc<Cell<u32>>,
    pub(crate) ppid: Rc<Cell<u32>>,
    pub(crate) tid: u32,
    pub(crate) pending_threads: Rc<RefCell<Vec<ClonedThread>>>,
    pub(crate) in_spawned_thread: Rc<RefCell<bool>>,
    pub(crate) pending_wait: Rc<RefCell<Option<TaskWait>>>,
    pub(crate) futex_wakes: Rc<RefCell<HashMap<u64, u32>>>,
    pub(crate) thread_deadline: Rc<RefCell<Option<Instant>>>,
    pub(crate) pending_forks: Rc<RefCell<Vec<ForkedChild>>>,
    pub(crate) child_statuses: Rc<RefCell<HashMap<u32, Option<i32>>>>,
    pub(crate) shared_mappings: Rc<RefCell<Vec<SharedMapping>>>,
    pub(crate) hw_debug: Option<Rc<RefCell<HardwareDebugController>>>,
    dir_eof_fds: HashSet<i32>,
    dumpable: i64,
    no_new_privs: bool,
    pub(crate) sig_mask: Rc<Cell<SigSet>>,
    pub(crate) sig_actions: HashMap<i32, SigAction>,
}

impl AndroidSyscallHandler {
    pub fn new(arch: Arch, fs: Rc<RefCell<LinuxFileSystem>>, pid: u32) -> Self {
        Self::with_scheduler_state(
            arch,
            fs,
            pid,
            Rc::new(RefCell::new(Vec::new())),
            Rc::new(RefCell::new(false)),
            Rc::new(RefCell::new(None)),
            Rc::new(RefCell::new(HashMap::new())),
            Rc::new(RefCell::new(None)),
        )
    }

    pub fn with_thread_state(
        arch: Arch,
        fs: Rc<RefCell<LinuxFileSystem>>,
        pid: u32,
        pending_threads: Rc<RefCell<Vec<ClonedThread>>>,
        in_spawned_thread: Rc<RefCell<bool>>,
    ) -> Self {
        Self::with_scheduler_state(
            arch,
            fs,
            pid,
            pending_threads,
            in_spawned_thread,
            Rc::new(RefCell::new(None)),
            Rc::new(RefCell::new(HashMap::new())),
            Rc::new(RefCell::new(None)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_scheduler_state(
        arch: Arch,
        fs: Rc<RefCell<LinuxFileSystem>>,
        pid: u32,
        pending_threads: Rc<RefCell<Vec<ClonedThread>>>,
        in_spawned_thread: Rc<RefCell<bool>>,
        pending_wait: Rc<RefCell<Option<TaskWait>>>,
        futex_wakes: Rc<RefCell<HashMap<u64, u32>>>,
        thread_deadline: Rc<RefCell<Option<Instant>>>,
    ) -> Self {
        Self {
            arch,
            fs,
            pid: Rc::new(Cell::new(pid)),
            ppid: Rc::new(Cell::new(pid)),
            tid: pid,
            pending_threads,
            in_spawned_thread,
            pending_wait,
            futex_wakes,
            thread_deadline,
            pending_forks: Rc::new(RefCell::new(Vec::new())),
            child_statuses: Rc::new(RefCell::new(HashMap::new())),
            shared_mappings: Rc::new(RefCell::new(Vec::new())),
            hw_debug: None,
            dir_eof_fds: HashSet::new(),
            dumpable: 1,
            no_new_privs: false,
            sig_mask: Rc::new(Cell::new(SigSet::default())),
            sig_actions: HashMap::new(),
        }
    }

    pub fn with_signal_mask(mut self, sig_mask: Rc<Cell<SigSet>>) -> Self {
        self.sig_mask = sig_mask;
        self
    }

    pub fn with_process_state(
        mut self,
        pid: Rc<Cell<u32>>,
        ppid: Rc<Cell<u32>>,
        pending_forks: Rc<RefCell<Vec<ForkedChild>>>,
        child_statuses: Rc<RefCell<HashMap<u32, Option<i32>>>>,
        shared_mappings: Rc<RefCell<Vec<SharedMapping>>>,
        hw_debug: Option<Rc<RefCell<HardwareDebugController>>>,
    ) -> Self {
        self.pid = pid;
        self.ppid = ppid;
        self.pending_forks = pending_forks;
        self.child_statuses = child_statuses;
        self.shared_mappings = shared_mappings;
        self.hw_debug = hw_debug;
        self
    }

    fn ptr_size(&self) -> usize {
        if self.arch == Arch::Arm64 { 8 } else { 4 }
    }

    fn prot_to_perm(prot: u64) -> MemoryPerm {
        let mut perm = MemoryPerm::NONE;
        if prot & PROT_READ != 0 {
            perm |= MemoryPerm::READ;
        }
        if prot & PROT_WRITE != 0 {
            perm |= MemoryPerm::WRITE;
        }
        if prot & PROT_EXEC != 0 {
            perm |= MemoryPerm::EXEC;
        }
        perm
    }

    pub(crate) fn sys_read(&mut self, backend: &mut dyn Backend, fd: i32, buf_addr: u64, count: usize) -> Result<i64> {
        let mut fs = self.fs.borrow_mut();
        let Some(io) = fs.get(fd) else {
            return Ok(-9); // -EBADF
        };
        let mut tmp = vec![0u8; count];
        let n = io.read(&mut tmp)?;
        if n > 0 {
            backend.mem_write(buf_addr, &tmp[..n])?;
        }
        Ok(n as i64)
    }

    pub(crate) fn sys_write(&mut self, backend: &dyn Backend, fd: i32, buf_addr: u64, count: usize) -> Result<i64> {
        let mut tmp = vec![0u8; count];
        backend.mem_read(buf_addr, &mut tmp)?;
        let mut fs = self.fs.borrow_mut();
        let Some(io) = fs.get(fd) else {
            return Ok(-9); // -EBADF
        };
        let n = io.write(&tmp)?;
        Ok(n as i64)
    }

    pub(crate) fn sys_openat(&mut self, backend: &dyn Backend, memory: &MemoryManager, dirfd: i32, path_addr: u64, oflags: u32) -> Result<i64> {
        let mut path = UnidbgPointer::new(path_addr, self.ptr_size()).read_cstr(backend)?;
        if !path.starts_with('/') && dirfd != AT_FDCWD {
            return Ok(-9); // -EBADF
        }
        if path.is_empty() {
            path = ".".to_string();
        }
        let mut fs = self.fs.borrow_mut();
        if (oflags & 0o100) != 0 && path.starts_with("/data/") {
            if let Some(host) = fs.contained_path(&path) {
                if let Some(parent) = host.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
        }
        fs.update_labeled_maps(memory.labeled_memory_maps());
        let fd = fs.open(&path, oflags)?;
        Ok(fd as i64)
    }

    pub(crate) fn sys_faccessat(
        &mut self,
        backend: &dyn Backend,
        dirfd: i32,
        path_addr: u64,
        mode: u32,
    ) -> Result<i64> {
        if path_addr == 0 {
            return Ok(-14); // -EFAULT
        }
        let path = UnidbgPointer::new(path_addr, self.ptr_size()).read_cstr(backend)?;
        if !path.starts_with('/') && dirfd != AT_FDCWD {
            return Ok(-9); // -EBADF
        }
        if matches!(
            path.as_str(),
            "/dev/urandom"
                | "/dev/random"
                | "/dev/null"
                | "/dev/zero"
                | "/proc/self/maps"
                | "/proc/self/auxv"
                | "/proc/self/environ"
                | "/proc/self/cmdline"
                | "/proc/cpuinfo"
                | "/proc/meminfo"
        ) {
            return Ok(if (mode & 2) != 0 && path.starts_with("/proc/") {
                -13 // -EACCES
            } else {
                0
            });
        }
        let fs = self.fs.borrow();
        if fs.root_dir().is_none() {
            return Ok(-2); // -ENOENT
        }
        let Some(host) = fs.contained_path(&path) else {
            return Ok(-13); // -EACCES
        };
        if !host.exists() {
            return Ok(-2); // -ENOENT
        }
        if (mode & 2 /* W_OK */) != 0 && host.is_file() {
            if let Ok(meta) = std::fs::metadata(&host) {
                if meta.permissions().readonly() {
                    return Ok(-13); // -EACCES
                }
            }
        }
        Ok(0)
    }

    pub(crate) fn sys_close(&mut self, fd: i32) -> Result<i64> {
        self.dir_eof_fds.remove(&fd);
        self.fs.borrow_mut().close(fd)?;
        Ok(0)
    }

    pub(crate) fn sys_lseek(&mut self, fd: i32, offset: i64, whence: i32) -> Result<i64> {
        if offset == 0 && whence == 0 {
            self.dir_eof_fds.remove(&fd);
        }
        let mut fs = self.fs.borrow_mut();
        let Some(io) = fs.get(fd) else {
            return Ok(-9);
        };
        io.lseek(offset, whence)
    }

    pub(crate) fn sys_mkdirat(&mut self, backend: &dyn Backend, dirfd: i32, path_addr: u64) -> Result<i64> {
        if dirfd != AT_FDCWD || path_addr == 0 {
            return Ok(0);
        }
        let path = UnidbgPointer::new(path_addr, self.ptr_size()).read_cstr(backend)?;
        let fs = self.fs.borrow();
        if fs.root_dir().is_some() {
            let Some(host) = fs.contained_path(&path) else {
                return Ok(-13); // -EACCES
            };
            let _ = std::fs::create_dir_all(host);
        }
        Ok(0)
    }

    pub(crate) fn sys_unlinkat(&mut self, backend: &dyn Backend, dirfd: i32, path_addr: u64, flags: u32) -> Result<i64> {
        if dirfd != AT_FDCWD || path_addr == 0 {
            return Ok(0);
        }
        let path = UnidbgPointer::new(path_addr, self.ptr_size()).read_cstr(backend)?;
        let fs = self.fs.borrow();
        if fs.root_dir().is_some() {
            let Some(host) = fs.contained_path(&path) else {
                return Ok(-13); // -EACCES
            };
            if (flags & 0x200) != 0 {
                let _ = std::fs::remove_dir(host);
            } else {
                let _ = std::fs::remove_file(host);
            }
        }
        Ok(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_mmap(
        &mut self,
        backend: &mut dyn Backend,
        memory: &mut MemoryManager,
        addr: u64,
        len: usize,
        prot: u64,
        flags: u64,
        fd: i32,
        offset: u64,
    ) -> Result<i64> {
        if len == 0 || (offset & (PAGE_SIZE as u64 - 1)) != 0 {
            return Ok(-22); // -EINVAL
        }
        let perm = Self::prot_to_perm(prot);
        let mapped = if (flags & MAP_FIXED_NOREPLACE) != 0 {
            if addr == 0 || (addr & (PAGE_SIZE as u64 - 1)) != 0 {
                return Ok(-22); // -EINVAL
            }
            match memory.try_mmap_noreplace(backend, addr, len, perm)? {
                Some(m) => m,
                None => return Ok(-17), // -EEXIST
            }
        } else {
            let fixed = (flags & MAP_FIXED) != 0;
            if fixed && (addr & (PAGE_SIZE as u64 - 1)) != 0 {
                return Ok(-22); // -EINVAL
            }
            memory.mmap_with_flags(backend, addr, len, perm, fixed)?
        };
        let is_anon = (flags & MAP_ANONYMOUS) != 0 || fd < 0;
        let aligned_len = align_up(len as u64, PAGE_SIZE as u64) as usize;
        let is_shared = (flags & MAP_SHARED) != 0;
        let mut shared_io: Option<Box<dyn FileIO>> = None;
        let mut init_snapshot = if is_shared { vec![0u8; aligned_len] } else { Vec::new() };
        if !is_anon {
            let mut fs = self.fs.borrow_mut();
            if let Some(io) = fs.get(fd) {
                let mut buf = vec![0u8; len];
                let n = io.read_at(offset, &mut buf)?;
                if n > 0 {
                    backend.mem_write(mapped, &buf[..n])?;
                    if is_shared {
                        init_snapshot[..n].copy_from_slice(&buf[..n]);
                    }
                }
                if is_shared {
                    shared_io = io.dup_handle();
                }
            }
        }
        if is_shared {
            self.shared_mappings.borrow_mut().push(SharedMapping {
                base: mapped,
                size: aligned_len,
                file_offset: offset,
                writable: (prot & PROT_WRITE) != 0,
                io: shared_io,
                last_synced: init_snapshot,
            });
        }
        Ok(mapped as i64)
    }

    pub(crate) fn sys_msync(&mut self, backend: &dyn Backend, addr: u64, len: usize, flags: i32) -> Result<i64> {
        const MS_ASYNC: i32 = 1;
        const MS_INVALIDATE: i32 = 2;
        const MS_SYNC: i32 = 4;
        if (addr & (PAGE_SIZE as u64 - 1)) != 0 || (flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC)) != 0 {
            return Ok(-22); // -EINVAL
        }
        if (flags & (MS_ASYNC | MS_SYNC)) == (MS_ASYNC | MS_SYNC) {
            return Ok(-22);
        }
        if len == 0 {
            return Ok(0);
        }
        let end = addr.saturating_add(align_up(len as u64, PAGE_SIZE as u64));
        let mut mappings = self.shared_mappings.borrow_mut();
        for m in mappings.iter_mut() {
            let m_end = m.base + m.size as u64;
            if addr < m_end && m.base < end {
                m.sync_to_file(backend)?;
            }
        }
        Ok(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_mremap(
        &mut self,
        backend: &mut dyn Backend,
        memory: &mut MemoryManager,
        old_addr: u64,
        old_size: usize,
        new_size: usize,
        flags: u64,
        new_addr: u64,
    ) -> Result<i64> {
        const MREMAP_MAYMOVE: u64 = 1;
        const MREMAP_FIXED: u64 = 2;
        const MREMAP_DONTUNMAP: u64 = 4;

        if old_size == 0 || new_size == 0 || (old_addr & (PAGE_SIZE as u64 - 1)) != 0 {
            return Ok(-22); // -EINVAL
        }
        if (flags & MREMAP_FIXED) != 0 && (flags & MREMAP_MAYMOVE) == 0 {
            return Ok(-22); // -EINVAL
        }
        if (flags & MREMAP_DONTUNMAP) != 0 && ((flags & MREMAP_MAYMOVE) == 0 || old_size != new_size) {
            return Ok(-22); // -EINVAL
        }
        if (flags & MREMAP_FIXED) != 0 {
            if (new_addr & (PAGE_SIZE as u64 - 1)) != 0 {
                return Ok(-22); // -EINVAL
            }
            let old_end = old_addr.saturating_add(old_size as u64);
            let new_end = new_addr.saturating_add(new_size as u64);
            if new_addr < old_end && old_addr < new_end {
                return Ok(-22); // -EINVAL: overlapping fixed ranges
            }
        }

        let mut old_data = vec![0u8; old_size];
        if backend.mem_read(old_addr, &mut old_data).is_err() {
            return Ok(-14); // -EFAULT
        }
        let perm = memory
            .memory_maps()
            .into_iter()
            .find(|m| old_addr >= m.base && old_addr < m.base + m.size as u64)
            .map(|m| m.perm)
            .unwrap_or(MemoryPerm::READ | MemoryPerm::WRITE);

        // Try in-place grow/shrink when neither MREMAP_FIXED nor MREMAP_DONTUNMAP is requested
        if (flags & (MREMAP_FIXED | MREMAP_DONTUNMAP)) == 0 {
            let aligned_old = align_up(old_size as u64, PAGE_SIZE as u64) as usize;
            let aligned_new = align_up(new_size as u64, PAGE_SIZE as u64) as usize;
            if aligned_new <= aligned_old {
                if aligned_old > aligned_new {
                    memory.munmap(backend, old_addr + aligned_new as u64, aligned_old - aligned_new)?;
                }
                return Ok(old_addr as i64);
            }
            if memory.try_grow_in_place(backend, old_addr, aligned_old, aligned_new, perm)? {
                return Ok(old_addr as i64);
            }
            if (flags & MREMAP_MAYMOVE) == 0 {
                return Ok(-12); // -ENOMEM
            }
        }

        let target = if (flags & MREMAP_FIXED) != 0 {
            memory.mmap_with_flags(backend, new_addr, new_size, perm, true)?
        } else {
            memory.mmap_with_flags(backend, 0, new_size, perm, false)?
        };
        let copy_len = old_size.min(new_size);
        backend.mem_write(target, &old_data[..copy_len])?;

        if (flags & MREMAP_DONTUNMAP) != 0 {
            let zeros = vec![0u8; old_size];
            let _ = backend.mem_write(old_addr, &zeros);
        } else {
            memory.munmap(backend, old_addr, old_size)?;
        }
        Ok(target as i64)
    }

    pub(crate) fn sys_madvise(
        &self,
        backend: &mut dyn Backend,
        memory: &MemoryManager,
        addr: u64,
        len: usize,
        advice: i32,
    ) -> Result<i64> {
        if (addr & (PAGE_SIZE as u64 - 1)) != 0 {
            return Ok(-22); // -EINVAL
        }
        if len == 0 {
            return Ok(0);
        }
        if advice == MADV_DONTNEED {
            let aligned_len = align_up(len as u64, PAGE_SIZE as u64) as usize;
            let end = addr.saturating_add(aligned_len as u64);
            for map in memory.memory_maps() {
                let s = map.base.max(addr);
                let e = (map.base + map.size as u64).min(end);
                if s < e && map.perm.contains(MemoryPerm::WRITE) {
                    let zeros = vec![0u8; (e - s) as usize];
                    let _ = backend.mem_write(s, &zeros);
                }
            }
        }
        Ok(0)
    }

    pub(crate) fn sys_ioctl(&mut self, backend: &mut dyn Backend, fd: i32, req: u64, arg: u64) -> Result<i64> {
        if req == FIONREAD {
            let mut fs = self.fs.borrow_mut();
            let Some(io) = fs.get(fd) else {
                return Ok(-9); // -EBADF
            };
            if let Some(avail) = io.available()? {
                if arg != 0 {
                    backend.mem_write(arg, &avail.to_le_bytes())?;
                }
                return Ok(0);
            }
        }
        Ok(-25) // -ENOTTY
    }

    pub(crate) fn sys_writev(&mut self, backend: &dyn Backend, fd: i32, iov_addr: u64, iovcnt: usize) -> Result<i64> {
        let ptr_sz = self.ptr_size();
        let mut total = 0usize;
        for i in 0..iovcnt.min(1024) {
            let entry = iov_addr + (i * ptr_sz * 2) as u64;
            let base = UnidbgPointer::new(entry, ptr_sz).read_pointer(backend)?.addr();
            let len = UnidbgPointer::new(entry + ptr_sz as u64, ptr_sz)
                .read_pointer(backend)?
                .addr() as usize;
            if len > 0 && base != 0 {
                let mut tmp = vec![0u8; len];
                backend.mem_read(base, &mut tmp)?;
                let mut fs = self.fs.borrow_mut();
                let Some(io) = fs.get(fd) else {
                    return Ok(-9);
                };
                total += io.write(&tmp)?;
            }
        }
        Ok(total as i64)
    }

    pub(crate) fn sys_readlinkat(&mut self, backend: &mut dyn Backend, dirfd: i32, path_addr: u64, buf_addr: u64, bufsiz: usize) -> Result<i64> {
        if dirfd != AT_FDCWD {
            return Ok(-9);
        }
        let path = UnidbgPointer::new(path_addr, self.ptr_size()).read_cstr(backend)?;
        let resolved = match path.as_str() {
            "/proc/self/exe" => {
                format!("/data/app/{}-1/base.apk", self.fs.borrow().proc_name())
            }
            p if p.starts_with("/proc/self/fd/") => p.to_string(),
            _ => return Ok(-22), // -EINVAL (not a symlink)
        };
        let bytes = resolved.as_bytes();
        let n = bytes.len().min(bufsiz);
        if n > 0 && buf_addr != 0 {
            backend.mem_write(buf_addr, &bytes[..n])?;
        }
        Ok(n as i64)
    }

    pub(crate) fn sys_getcwd(&self, backend: &mut dyn Backend, buf_addr: u64, size: usize) -> Result<i64> {
        let cwd = b"/\0";
        if size < cwd.len() || buf_addr == 0 {
            return Ok(-34); // -ERANGE
        }
        backend.mem_write(buf_addr, cwd)?;
        Ok(buf_addr as i64)
    }

    pub(crate) fn sys_statfs64(&self, backend: &mut dyn Backend, buf_addr: u64) -> Result<i64> {
        if buf_addr == 0 {
            return Ok(-14);
        }
        let sz = if self.arch == Arch::Arm64 { 120 } else { 84 };
        let mut buf = vec![0u8; sz];
        // f_type = EXT4_SUPER_MAGIC (0xef53), f_bsize = 4096
        buf[0..4].copy_from_slice(&0xef53u32.to_le_bytes());
        if self.arch == Arch::Arm64 {
            buf[8..16].copy_from_slice(&4096u64.to_le_bytes());
            buf[16..24].copy_from_slice(&1_024_000_u64.to_le_bytes());
            buf[24..32].copy_from_slice(&512_000u64.to_le_bytes());
            buf[32..40].copy_from_slice(&512_000u64.to_le_bytes());
        } else {
            buf[4..8].copy_from_slice(&4096u32.to_le_bytes());
        }
        backend.mem_write(buf_addr, &buf)?;
        Ok(0)
    }

    pub(crate) fn sys_getdents64(&mut self, backend: &mut dyn Backend, fd: i32, dirp: u64, count: usize) -> Result<i64> {
        let (is_concrete_dir, start_idx, entries) = {
            let mut fs = self.fs.borrow_mut();
            let Some(io) = fs.get(fd) else {
                return Ok(-9);
            };
            if !io.is_dir() {
                return Ok(-20); // -ENOTDIR
            }
            if let Some(dir) = io.as_any_mut().downcast_mut::<DirectoryFileIO>() {
                let (start, slice) = dir.remaining_entries();
                (true, start, slice.to_vec())
            } else if self.dir_eof_fds.contains(&fd) {
                return Ok(0);
            } else {
                (false, 0, io.read_dir_entries())
            }
        };
        if entries.is_empty() {
            return Ok(0);
        }
        let mut out = Vec::new();
        let mut emitted = 0usize;
        for (idx, (name, is_dir)) in entries.into_iter().enumerate() {
            let reclen = ((19 + name.len() + 1 + 7) & !7) as u16;
            if out.len() + (reclen as usize) > count {
                if emitted == 0 {
                    return Ok(-22); // -EINVAL: buffer too small for next dirent
                }
                break;
            }
            let abs_idx = start_idx + idx;
            let d_ino = (abs_idx as u64) + 1;
            let d_off = (abs_idx as u64) + 1;
            let d_type: u8 = if is_dir { 4 } else { 8 };
            let mut rec = vec![0u8; reclen as usize];
            rec[0..8].copy_from_slice(&d_ino.to_le_bytes());
            rec[8..16].copy_from_slice(&d_off.to_le_bytes());
            rec[16..18].copy_from_slice(&reclen.to_le_bytes());
            rec[18] = d_type;
            rec[19..19 + name.len()].copy_from_slice(name.as_bytes());
            out.extend_from_slice(&rec);
            emitted += 1;
        }
        if !out.is_empty() && dirp != 0 {
            backend.mem_write(dirp, &out)?;
        }
        if is_concrete_dir {
            if let Some(io) = self.fs.borrow_mut().get(fd) {
                if let Some(dir) = io.as_any_mut().downcast_mut::<DirectoryFileIO>() {
                    dir.advance(emitted);
                }
            }
        } else if emitted > 0 {
            self.dir_eof_fds.insert(fd);
        }
        Ok(out.len() as i64)
    }

    pub(crate) fn sys_dup(&mut self, oldfd: i32, newfd: Option<i32>) -> i64 {
        self.fs.borrow_mut().dup_fd(oldfd, newfd) as i64
    }

    pub(crate) fn sys_fcntl(&mut self, fd: i32, cmd: i32, arg: u64) -> i64 {
        match cmd {
            0 /* F_DUPFD */ | 1030 /* F_DUPFD_CLOEXEC */ => {
                self.fs.borrow_mut().dup_fd(fd, None) as i64
            }
            1 /* F_GETFD */ | 3 /* F_GETFL */ => 0,
            2 /* F_SETFD */ | 4 /* F_SETFL */ => 0,
            _ => {
                let _ = arg;
                0
            }
        }
    }

    pub(crate) fn sys_rt_sigaction(&mut self, backend: &mut dyn Backend, signum: i32, act_addr: u64, oldact_addr: u64) -> Result<i64> {
        if !(1..=64).contains(&signum) {
            return Ok(-22);
        }
        let ptr_sz = self.ptr_size();
        if oldact_addr != 0 {
            let prev = self.sig_actions.get(&signum).copied().unwrap_or_default();
            if ptr_sz == 8 {
                let mut buf = [0u8; 32];
                buf[0..8].copy_from_slice(&prev.handler.to_le_bytes());
                buf[8..16].copy_from_slice(&prev.flags.to_le_bytes());
                buf[16..24].copy_from_slice(&prev.restorer.to_le_bytes());
                buf[24..32].copy_from_slice(&prev.mask.to_le_bytes());
                backend.mem_write(oldact_addr, &buf)?;
            } else {
                let mut buf = [0u8; 20];
                buf[0..4].copy_from_slice(&(prev.handler as u32).to_le_bytes());
                buf[12..16].copy_from_slice(&(prev.flags as u32).to_le_bytes());
                buf[16..20].copy_from_slice(&(prev.restorer as u32).to_le_bytes());
                backend.mem_write(oldact_addr, &buf)?;
            }
        }
        if act_addr != 0 {
            let action = if ptr_sz == 8 {
                let mut buf = [0u8; 32];
                backend.mem_read(act_addr, &mut buf)?;
                SigAction {
                    handler: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
                    flags: u64::from_le_bytes(buf[8..16].try_into().unwrap()),
                    restorer: u64::from_le_bytes(buf[16..24].try_into().unwrap()),
                    mask: u64::from_le_bytes(buf[24..32].try_into().unwrap()),
                }
            } else {
                let mut buf = [0u8; 20];
                backend.mem_read(act_addr, &mut buf)?;
                SigAction {
                    handler: u32::from_le_bytes(buf[0..4].try_into().unwrap()) as u64,
                    flags: u32::from_le_bytes(buf[12..16].try_into().unwrap()) as u64,
                    restorer: u32::from_le_bytes(buf[16..20].try_into().unwrap()) as u64,
                    mask: 0,
                }
            };
            self.sig_actions.insert(signum, action);
        }
        Ok(0)
    }

    pub(crate) fn sys_rt_sigprocmask(&mut self, backend: &mut dyn Backend, how: i32, set_addr: u64, oldset_addr: u64) -> Result<i64> {
        if oldset_addr != 0 {
            backend.mem_write(oldset_addr, &self.sig_mask.get().0.to_le_bytes())?;
        }
        if set_addr != 0 {
            let mut b = [0u8; 8];
            backend.mem_read(set_addr, &mut b)?;
            let mask = u64::from_le_bytes(b);
            let mut cur = self.sig_mask.get();
            match how {
                0 => cur.0 |= mask,  // SIG_BLOCK
                1 => cur.0 &= !mask, // SIG_UNBLOCK
                2 => cur.0 = mask,   // SIG_SETMASK
                _ => {}
            }
            self.sig_mask.set(cur);
        }
        Ok(0)
    }

    pub(crate) fn sys_mprotect(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager, addr: u64, len: usize, prot: u64) -> Result<i64> {
        if (addr & (PAGE_SIZE as u64 - 1)) != 0 {
            return Ok(-22); // -EINVAL
        }
        if len == 0 {
            return Ok(0);
        }
        memory.mprotect(backend, addr, len, Self::prot_to_perm(prot))?;
        Ok(0)
    }

    pub(crate) fn sys_munmap(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager, addr: u64, len: usize) -> Result<i64> {
        if len == 0 || (addr & (PAGE_SIZE as u64 - 1)) != 0 {
            return Ok(-22); // -EINVAL
        }
        let aligned_len = align_up(len as u64, PAGE_SIZE as u64) as usize;
        let end = addr.saturating_add(aligned_len as u64);
        {
            let mut mappings = self.shared_mappings.borrow_mut();
            let mut i = 0;
            while i < mappings.len() {
                let m_end = mappings[i].base + mappings[i].size as u64;
                if addr < m_end && mappings[i].base < end {
                    mappings[i].sync_to_file(backend)?;
                    if addr <= mappings[i].base && end >= m_end {
                        mappings.swap_remove(i);
                        continue;
                    }
                }
                i += 1;
            }
        }
        memory.munmap(backend, addr, len)?;
        Ok(0)
    }

    pub(crate) fn sys_brk(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager, addr: u64) -> Result<i64> {
        Ok(memory.brk(backend, addr)? as i64)
    }

    pub(crate) fn sys_uname(&self, backend: &mut dyn Backend, buf_addr: u64) -> Result<i64> {
        // struct utsname: 5 fields * 65 bytes = 325 (plus domainname 65 = 390)
        let mut uts = [0u8; 390];
        let fields: [(&str, usize); 5] = [
            ("Linux", 0),
            ("localhost", 65),
            ("5.15.0-android", 130),
            ("#1 SMP PREEMPT", 195),
            (if self.arch == Arch::Arm64 { "aarch64" } else { "armv7l" }, 260),
        ];
        for (val, off) in fields {
            let bytes = val.as_bytes();
            uts[off..off + bytes.len()].copy_from_slice(bytes);
        }
        backend.mem_write(buf_addr, &uts)?;
        Ok(0)
    }

    pub(crate) fn sys_clock_gettime(&self, backend: &mut dyn Backend, tp_addr: u64) -> Result<i64> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        if self.arch == Arch::Arm64 {
            backend.mem_write(tp_addr, &now.as_secs().to_le_bytes())?;
            backend.mem_write(tp_addr + 8, &(now.subsec_nanos() as u64).to_le_bytes())?;
        } else {
            backend.mem_write(tp_addr, &(now.as_secs() as u32).to_le_bytes())?;
            backend.mem_write(tp_addr + 4, &now.subsec_nanos().to_le_bytes())?;
        }
        Ok(0)
    }

    pub(crate) fn sys_gettimeofday(&self, backend: &mut dyn Backend, tv_addr: u64) -> Result<i64> {
        if tv_addr != 0 {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            if self.arch == Arch::Arm64 {
                backend.mem_write(tv_addr, &now.as_secs().to_le_bytes())?;
                backend.mem_write(tv_addr + 8, &(now.subsec_micros() as u64).to_le_bytes())?;
            } else {
                backend.mem_write(tv_addr, &(now.as_secs() as u32).to_le_bytes())?;
                backend.mem_write(tv_addr + 4, &now.subsec_micros().to_le_bytes())?;
            }
        }
        Ok(0)
    }

    pub(crate) fn sys_fstat(&mut self, backend: &mut dyn Backend, fd: i32, stat_addr: u64) -> Result<i64> {
        let mut fs = self.fs.borrow_mut();
        let Some(io) = fs.get(fd) else {
            return Ok(-9); // -EBADF
        };
        let is_dir = io.is_dir();
        let st_size = if is_dir {
            4096
        } else {
            match io.lseek(0, 1) {
                Ok(cur) if cur >= 0 => {
                    let end = io.lseek(0, 2).unwrap_or(0).max(0) as u64;
                    let _ = io.lseek(cur, 0);
                    end
                }
                _ => 0,
            }
        };
        let st_mode = if is_dir { 0o040755 } else { 0o100644 };
        self.write_stat(backend, stat_addr, st_size, st_mode)?;
        Ok(0)
    }

    pub(crate) fn sys_newfstatat(&mut self, backend: &mut dyn Backend, dirfd: i32, path_addr: u64, stat_addr: u64) -> Result<i64> {
        let mut path = UnidbgPointer::new(path_addr, self.ptr_size()).read_cstr(backend)?;
        if !path.starts_with('/') && dirfd != AT_FDCWD {
            return Ok(-9);
        }
        if path.is_empty() {
            path = ".".to_string();
        }
        let mut fs = self.fs.borrow_mut();
        let fd = fs.open(&path, 0)?;
        if fd < 0 {
            return Ok(fd as i64);
        }
        let (is_dir, st_size) = if let Some(io) = fs.get(fd) {
            let d = io.is_dir();
            let sz = if d { 4096 } else { io.lseek(0, 2).unwrap_or(0).max(0) as u64 };
            (d, sz)
        } else {
            (false, 0)
        };
        let _ = fs.close(fd);
        let st_mode = if is_dir { 0o040755 } else { 0o100644 };
        self.write_stat(backend, stat_addr, st_size, st_mode)?;
        Ok(0)
    }

    fn write_stat(&self, backend: &mut dyn Backend, stat_addr: u64, st_size: u64, st_mode: u32) -> Result<()> {
        if stat_addr == 0 {
            return Ok(());
        }
        let blocks = st_size.div_ceil(512);
        if self.arch == Arch::Arm64 {
            let mut buf = [0u8; 128];
            buf[0x00..0x08].copy_from_slice(&1u64.to_le_bytes()); // st_dev
            buf[0x08..0x10].copy_from_slice(&1u64.to_le_bytes()); // st_ino
            buf[0x10..0x14].copy_from_slice(&st_mode.to_le_bytes()); // st_mode
            buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // st_nlink
            buf[0x18..0x1c].copy_from_slice(&1000u32.to_le_bytes()); // st_uid
            buf[0x1c..0x20].copy_from_slice(&1000u32.to_le_bytes()); // st_gid
            buf[0x30..0x38].copy_from_slice(&st_size.to_le_bytes()); // st_size
            buf[0x38..0x3c].copy_from_slice(&4096i32.to_le_bytes()); // st_blksize
            buf[0x40..0x48].copy_from_slice(&blocks.to_le_bytes()); // st_blocks
            backend.mem_write(stat_addr, &buf)
        } else {
            // ARM32 EABI struct stat64 (104 bytes)
            let mut buf = [0u8; 104];
            buf[0x00..0x08].copy_from_slice(&1u64.to_le_bytes()); // st_dev
            buf[0x10..0x14].copy_from_slice(&st_mode.to_le_bytes()); // st_mode
            buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // st_nlink
            buf[0x18..0x1c].copy_from_slice(&1000u32.to_le_bytes()); // st_uid
            buf[0x1c..0x20].copy_from_slice(&1000u32.to_le_bytes()); // st_gid
            buf[0x30..0x38].copy_from_slice(&st_size.to_le_bytes()); // st_size
            buf[0x38..0x3c].copy_from_slice(&4096u32.to_le_bytes()); // st_blksize
            buf[0x40..0x48].copy_from_slice(&blocks.to_le_bytes()); // st_blocks
            buf[0x60..0x68].copy_from_slice(&1u64.to_le_bytes()); // st_ino
            backend.mem_write(stat_addr, &buf)
        }
    }

    pub(crate) fn next_tid(&mut self) -> u32 {
        self.tid = self.tid.saturating_add(1);
        self.tid
    }

    pub(crate) fn sys_getrandom(&mut self, backend: &mut dyn Backend, buf_addr: u64, len: usize) -> Result<i64> {
        let mut fs = self.fs.borrow_mut();
        let fd = fs.open("/dev/urandom", 0)?;
        let mut buf = vec![0u8; len];
        let n = fs.get(fd).unwrap().read(&mut buf)?;
        fs.close(fd)?;
        backend.mem_write(buf_addr, &buf[..n])?;
        Ok(n as i64)
    }

    pub(crate) fn sys_pipe2(&mut self, backend: &mut dyn Backend, fds_addr: u64) -> Result<i64> {
        let (rfd, wfd) = self.fs.borrow_mut().create_pipe();
        backend.mem_write(fds_addr, &rfd.to_le_bytes())?;
        backend.mem_write(fds_addr + 4, &wfd.to_le_bytes())?;
        Ok(0)
    }

    pub(crate) fn sys_set_tls(&mut self, backend: &mut dyn Backend, tls: u64) -> Result<i64> {
        match self.arch {
            Arch::Arm64 => backend.reg_write(Arm64Reg::TpidrEl0 as u32, tls)?,
            Arch::Arm32 => backend.reg_write(ArmReg::C13C0_3 as u32, tls)?,
        }
        Ok(0)
    }

    pub(crate) fn sys_socket(&self, domain: u64) -> i64 {
        if domain == 2 || domain == 10 {
            -97 // -EAFNOSUPPORT
        } else {
            -38 // -ENOSYS
        }
    }

    pub(crate) fn sys_prctl(&mut self, opt: i32, arg2: u64) -> i64 {
        match opt {
            3 => self.dumpable, // PR_GET_DUMPABLE
            4 => {
                if arg2 != 0 && arg2 != 1 {
                    -22 // -EINVAL
                } else {
                    self.dumpable = arg2 as i64;
                    0
                }
            }
            38 => {
                if arg2 != 1 {
                    -22
                } else {
                    self.no_new_privs = true;
                    0
                }
            }
            39 => i64::from(self.no_new_privs),
            _ => 0,
        }
    }

    pub(crate) fn sys_process_vm_readv(
        &self,
        backend: &mut dyn Backend,
        local_iov: u64,
        local_cnt: u64,
        remote_iov: u64,
        remote_cnt: u64,
    ) -> i64 {
        if local_iov == 0 || remote_iov == 0 || local_cnt == 0 || remote_cnt == 0 {
            return 0;
        }
        let ptr_sz = self.ptr_size();
        let stride = (ptr_sz * 2) as u64;
        let read_word = |b: &dyn Backend, addr: u64| -> Option<u64> {
            if ptr_sz == 8 {
                let mut bytes = [0u8; 8];
                b.mem_read(addr, &mut bytes).ok()?;
                Some(u64::from_le_bytes(bytes))
            } else {
                let mut bytes = [0u8; 4];
                b.mem_read(addr, &mut bytes).ok()?;
                Some(u32::from_le_bytes(bytes) as u64)
            }
        };
        let mut copied: i64 = 0;
        let (mut li, mut ri, mut lo, mut ro) = (0u64, 0u64, 0u64, 0u64);
        while li < local_cnt && ri < remote_cnt {
            let Some(l_len) = read_word(backend, local_iov + li * stride + ptr_sz as u64) else {
                return if copied > 0 { copied } else { -14 };
            };
            let Some(r_len) = read_word(backend, remote_iov + ri * stride + ptr_sz as u64) else {
                return if copied > 0 { copied } else { -14 };
            };
            if lo == l_len {
                li += 1;
                lo = 0;
                continue;
            }
            if ro == r_len {
                ri += 1;
                ro = 0;
                continue;
            }
            let Some(r_base) = read_word(backend, remote_iov + ri * stride) else {
                return if copied > 0 { copied } else { -14 };
            };
            let Some(l_base) = read_word(backend, local_iov + li * stride) else {
                return if copied > 0 { copied } else { -14 };
            };
            let chunk = 4096usize.min((l_len - lo) as usize).min((r_len - ro) as usize);
            let mut buf = vec![0u8; chunk];
            if backend.mem_read(r_base + ro, &mut buf).is_err()
                || backend.mem_write(l_base + lo, &buf).is_err()
            {
                return if copied > 0 { copied } else { -14 };
            }
            copied += chunk as i64;
            lo += chunk as u64;
            ro += chunk as u64;
        }
        copied
    }

    fn read_timespec(&self, backend: &dyn Backend, ptr: u64) -> Option<(i64, i64)> {
        if ptr == 0 {
            return None;
        }
        if self.arch == Arch::Arm64 {
            let mut buf = [0u8; 16];
            backend.mem_read(ptr, &mut buf).ok()?;
            let sec = i64::from_le_bytes(buf[0..8].try_into().ok()?);
            let nsec = i64::from_le_bytes(buf[8..16].try_into().ok()?);
            Some((sec, nsec))
        } else {
            let mut buf = [0u8; 8];
            backend.mem_read(ptr, &mut buf).ok()?;
            let sec = i32::from_le_bytes(buf[0..4].try_into().ok()?) as i64;
            let nsec = i32::from_le_bytes(buf[4..8].try_into().ok()?) as i64;
            Some((sec, nsec))
        }
    }

    pub(crate) fn sys_futex(
        &mut self,
        backend: &dyn Backend,
        uaddr: u64,
        raw_op: u32,
        val: i32,
        timeout_addr: u64,
    ) -> Result<i64> {
        let op = raw_op & 0x7f;
        let in_thread = *self.in_spawned_thread.borrow();
        if op == 0 || op == 9 {
            let mut cur_buf = [0u8; 4];
            if backend.mem_read(uaddr, &mut cur_buf).is_ok() {
                let cur = i32::from_le_bytes(cur_buf);
                if cur != val {
                    return Ok(-11); // -EAGAIN
                }
            }
            let mut wake_at = None;
            if let Some((sec, nsec)) = self.read_timespec(backend, timeout_addr) {
                if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                    return Ok(-22); // -EINVAL
                }
                if op == 0 && sec == 0 && nsec < 1_000_000 {
                    if in_thread {
                        *self.pending_wait.borrow_mut() = Some(TaskWait::Futex {
                            uaddr,
                            wake_at: Some(Instant::now() + Duration::from_millis(1)),
                        });
                        return Err(UnidbgError::StopEmulator(WAIT_MAGIC_STOP));
                    }
                    return Ok(-110); // -ETIMEDOUT
                }
                wake_at = if op == 0 {
                    Instant::now().checked_add(Duration::new(sec as u64, nsec as u32))
                } else {
                    Some(Instant::now() + Duration::from_millis(20))
                };
            }
            if in_thread {
                *self.pending_wait.borrow_mut() = Some(TaskWait::Futex { uaddr, wake_at });
                return Err(UnidbgError::StopEmulator(WAIT_MAGIC_STOP));
            }
            return Ok(0);
        }
        if op == 1 || op == 10 {
            let count = (val as u32).max(1);
            let mut wakes = self.futex_wakes.borrow_mut();
            let entry = wakes.entry(uaddr).or_insert(0);
            *entry = entry.saturating_add(count);
            return Ok(count.min(1) as i64);
        }
        Ok(0)
    }

    pub(crate) fn sys_sleep(&mut self, backend: &dyn Backend, ts_ptr: u64, is_abstime: bool) -> Result<i64> {
        if !*self.in_spawned_thread.borrow() {
            return Ok(0);
        }
        let ms = if is_abstime {
            5
        } else {
            self.read_timespec(backend, ts_ptr)
                .map(|(s, n)| {
                    (s.max(0) as u64)
                        .saturating_mul(1000)
                        .saturating_add((n.max(0) as u64) / 1_000_000)
                        .min(200)
                })
                .unwrap_or(5)
        };
        *self.pending_wait.borrow_mut() = Some(TaskWait::Sleep {
            wake_at: Instant::now() + Duration::from_millis(ms),
            resume_x0: Some(0),
        });
        Err(UnidbgError::StopEmulator(WAIT_MAGIC_STOP))
    }

    pub(crate) fn sys_ptrace(
        &mut self,
        backend: &mut dyn Backend,
        req: u64,
        _pid: u64,
        addr: u64,
        data: u64,
    ) -> Result<i64> {
        const PTRACE_GETREGSET: u64 = 0x4204;
        const PTRACE_SETREGSET: u64 = 0x4205;
        const NT_ARM_HW_BREAK: u64 = 0x402;
        const NT_ARM_HW_WATCH: u64 = 0x403;

        if req != PTRACE_GETREGSET && req != PTRACE_SETREGSET {
            return Ok(-3); // -ESRCH / unsupported ptrace request
        }
        if addr != NT_ARM_HW_BREAK && addr != NT_ARM_HW_WATCH {
            return Ok(-22); // -EINVAL
        }
        let Some(hw_rc) = self.hw_debug.as_ref() else {
            return Ok(-38); // -ENOSYS
        };
        if data == 0 {
            return Ok(-14); // -EFAULT
        }
        let ptr_sz = self.ptr_size();
        let (iov_base, iov_len) = if ptr_sz == 8 {
            let mut b = [0u8; 16];
            backend.mem_read(data, &mut b)?;
            (
                u64::from_le_bytes(b[0..8].try_into().unwrap()),
                u64::from_le_bytes(b[8..16].try_into().unwrap()) as usize,
            )
        } else {
            let mut b = [0u8; 8];
            backend.mem_read(data, &mut b)?;
            (
                u32::from_le_bytes(b[0..4].try_into().unwrap()) as u64,
                u32::from_le_bytes(b[4..8].try_into().unwrap()) as usize,
            )
        };
        if iov_base == 0 {
            return Ok(-14);
        }
        let is_watch = addr == NT_ARM_HW_WATCH;
        let mut ctrl = hw_rc.borrow_mut();
        if req == PTRACE_GETREGSET {
            let raw = ctrl.registers().to_user_hwdebug_state(is_watch);
            let n = iov_len.min(raw.len());
            backend.mem_write(iov_base, &raw[..n])?;
            if ptr_sz == 8 {
                backend.mem_write(data + 8, &(n as u64).to_le_bytes())?;
            } else {
                backend.mem_write(data + 4, &(n as u32).to_le_bytes())?;
            }
            return Ok(0);
        }
        let n = iov_len.min(264);
        let mut buf = vec![0u8; n];
        backend.mem_read(iov_base, &mut buf)?;
        ctrl.registers_mut().apply_user_hwdebug_state(is_watch, &buf);
        ctrl.sync_hooks(backend)?;
        Ok(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_forked_child(
        &mut self,
        backend: &dyn Backend,
        memory: &MemoryManager,
        is_vfork: bool,
        child_sp: u64,
        tls: u64,
        ctid: u64,
        clear_child_tid: u64,
    ) -> Result<u32> {
        let new_pid = self.next_tid();
        let mut ctx = backend.context_alloc()?;
        backend.context_save(ctx.as_mut())?;
        let resume_pc = match self.arch {
            Arch::Arm64 => backend.reg_read(Arm64Reg::PC as u32)?,
            Arch::Arm32 => {
                let pc = backend.reg_read(ArmReg::PC as u32)?;
                let cpsr = backend.reg_read(ArmReg::CPSR as u32).unwrap_or(0);
                if (cpsr & (1 << 5)) != 0 { pc | 1 } else { pc }
            }
        };
        let (memory_image, fds) = if is_vfork {
            (None, None)
        } else {
            let shared_ranges: Vec<(u64, u64)> = self
                .shared_mappings
                .borrow()
                .iter()
                .map(|m| (m.base, m.base + m.size as u64))
                .collect();
            let img = memory.capture_process_image(backend, &shared_ranges)?;
            let cloned_fds = self.fs.borrow().clone_fds();
            (Some(img), Some(cloned_fds))
        };
        self.child_statuses.borrow_mut().insert(new_pid, None);
        self.pending_forks.borrow_mut().push(ForkedChild {
            pid: new_pid,
            ppid: self.pid.get(),
            is_vfork,
            resume_pc,
            child_sp,
            tls,
            ctid,
            clear_child_tid,
            context: ctx,
            memory_image,
            fds,
            sig_mask: self.sig_mask.get(),
        });
        Ok(new_pid)
    }

    pub(crate) fn sys_wait4(
        &mut self,
        backend: &mut dyn Backend,
        target_pid: i64,
        wstatus_addr: u64,
        options: i32,
    ) -> Result<i64> {
        const WNOHANG: i32 = 1;
        let matches = |pid: u32| -> bool {
            target_pid == -1 || target_pid == 0 || target_pid == pid as i64
        };
        let reaped = {
            let mut statuses = self.child_statuses.borrow_mut();
            let exited_pid = statuses
                .iter()
                .find(|(&pid, st)| matches(pid) && st.is_some())
                .map(|(&pid, st)| (pid, st.unwrap()));
            if let Some((pid, code)) = exited_pid {
                statuses.remove(&pid);
                Some((pid, code))
            } else if !statuses.keys().any(|&pid| matches(pid)) {
                return Ok(-10); // -ECHILD
            } else {
                None
            }
        };
        if let Some((pid, code)) = reaped {
            if wstatus_addr != 0 {
                let wstatus = (code & 0xff) << 8;
                backend.mem_write(wstatus_addr, &wstatus.to_le_bytes())?;
            }
            return Ok(pid as i64);
        }
        if (options & WNOHANG) != 0 {
            return Ok(0);
        }
        *self.pending_wait.borrow_mut() = Some(TaskWait::WaitChild {
            target_pid,
            wstatus_addr,
            options,
        });
        Err(UnidbgError::StopEmulator(WAIT_MAGIC_STOP))
    }

    pub(crate) fn sys_sched_yield(&mut self) -> Result<i64> {
        if *self.in_spawned_thread.borrow() {
            *self.pending_wait.borrow_mut() = Some(TaskWait::Sleep {
                wake_at: Instant::now(),
                resume_x0: Some(0),
            });
            return Err(UnidbgError::StopEmulator(WAIT_MAGIC_STOP));
        }
        Ok(0)
    }
}

impl SyscallHandler for AndroidSyscallHandler {
    fn handle(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager) -> Result<()> {
        let dispatch_res = match self.arch {
            Arch::Arm64 => arm64::dispatch(self, backend, memory),
            Arch::Arm32 => arm32::dispatch(self, backend, memory),
        };
        match dispatch_res {
            Ok(()) => {}
            Err(UnidbgError::Io(ref e)) => {
                let errno: i64 = match e.kind() {
                    std::io::ErrorKind::NotFound => -2,          // -ENOENT
                    std::io::ErrorKind::PermissionDenied => -13, // -EACCES
                    std::io::ErrorKind::AlreadyExists => -17,    // -EEXIST
                    std::io::ErrorKind::InvalidInput => -22,     // -EINVAL
                    _ => return dispatch_res,
                };
                let ret_reg = match self.arch {
                    Arch::Arm64 => Arm64Reg::X0 as u32,
                    Arch::Arm32 => ArmReg::R0 as u32,
                };
                backend.reg_write(ret_reg, errno as u64)?;
            }
            Err(e) => return Err(e),
        }
        if *self.in_spawned_thread.borrow() {
            if let Some(d) = *self.thread_deadline.borrow() {
                if Instant::now() >= d {
                    // Park after the syscall finishes so its return register stays intact on resume.
                    *self.pending_wait.borrow_mut() = Some(TaskWait::Sleep {
                        wake_at: d + Duration::from_millis(1),
                        resume_x0: None,
                    });
                    return Err(UnidbgError::StopEmulator(WAIT_MAGIC_STOP));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unidbg_api::arm::ArmMode;
    use unidbg_unicorn2::unicorn_backend::UnicornBackend;

    #[test]
    fn syscalls_munmap_mprotect_noreplace_mremap_madvise_and_fionread() {
        let mut backend = UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap();
        let mut memory = MemoryManager::new(Arch::Arm64);
        let fs = Rc::new(RefCell::new(LinuxFileSystem::new(None, "com.example.test")));
        let mut h = AndroidSyscallHandler::new(Arch::Arm64, fs.clone(), 1234);

        // 1. munmap / mprotect edge cases (#6fb21626)
        let p = h.sys_mmap(&mut backend, &mut memory, 0, 0x2000, PROT_READ | PROT_WRITE, MAP_ANONYMOUS, -1, 0).unwrap() as u64;
        assert_eq!(h.sys_munmap(&mut backend, &mut memory, p, 0).unwrap(), -22); // -EINVAL on len=0
        assert_eq!(h.sys_munmap(&mut backend, &mut memory, p + 1, 0x1000).unwrap(), -22); // -EINVAL on unaligned
        assert_eq!(h.sys_mprotect(&mut backend, &mut memory, p, 0, PROT_READ).unwrap(), 0); // no-op on len=0
        assert_eq!(h.sys_mprotect(&mut backend, &mut memory, p + 8, 0, PROT_READ).unwrap(), -22); // -EINVAL on unaligned

        // 2. MAP_FIXED_NOREPLACE returns -EEXIST (-17)
        assert_eq!(
            h.sys_mmap(&mut backend, &mut memory, p, 0x1000, PROT_READ, MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0).unwrap(),
            -17
        );

        // 3. mremap MREMAP_DONTUNMAP preserves old mapping zeroed + copies to new mapping
        backend.mem_write(p, b"hello_mremap").unwrap();
        let p2 = h.sys_mremap(&mut backend, &mut memory, p, 0x2000, 0x2000, 1 | 4 /* MAYMOVE | DONTUNMAP */, 0).unwrap() as u64;
        assert!(p2 != p);
        let mut buf = [0u8; 12];
        backend.mem_read(p2, &mut buf).unwrap();
        assert_eq!(&buf, b"hello_mremap");
        backend.mem_read(p, &mut buf).unwrap();
        assert_eq!(&buf, &[0u8; 12]);

        // 4. madvise(MADV_DONTNEED) zeroes pages
        h.sys_madvise(&mut backend, &memory, p2, 0x1000, MADV_DONTNEED).unwrap();
        backend.mem_read(p2, &mut buf).unwrap();
        assert_eq!(&buf, &[0u8; 12]);

        // 5. ioctl FIONREAD on pipe and unknown ioctl -> -ENOTTY (-25)
        let (rfd, wfd) = fs.borrow_mut().create_pipe();
        fs.borrow_mut().get(wfd).unwrap().write(b"abcde").unwrap();
        let mut out_avail = [0u8; 4];
        assert_eq!(h.sys_ioctl(&mut backend, rfd, FIONREAD, p).unwrap(), 0);
        backend.mem_read(p, &mut out_avail).unwrap();
        assert_eq!(i32::from_le_bytes(out_avail), 5);
        assert_eq!(h.sys_ioctl(&mut backend, rfd, 0x1234, p).unwrap(), -25);
    }

    #[test]
    fn stack_maps_mprotect_and_file_permissions_parity() {
        let tmp = std::env::temp_dir().join(format!("unidbg_rs_perm_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let ro_file = tmp.join("ro.dex");
        std::fs::write(&ro_file, b"dex").unwrap();
        let mut perms = std::fs::metadata(&ro_file).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&ro_file, perms).unwrap();

        let mut backend = UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap();
        let mut memory = MemoryManager::new(Arch::Arm64);
        let sp = memory.allocate_stack(&mut backend, 0x4000).unwrap();
        let stack_low = sp - 0x4000;
        // Guest protects lowest stack page as read-only -> [stack] splits in /proc/self/maps
        memory.mprotect(&mut backend, stack_low, 0x1000, MemoryPerm::READ).unwrap();

        let fs = Rc::new(RefCell::new(LinuxFileSystem::new(Some(tmp.clone()), "com.example.perm")));
        fs.borrow_mut().update_labeled_maps(memory.labeled_memory_maps());
        let maps_text = String::from_utf8(fs.borrow().format_maps()).unwrap();
        assert!(maps_text.contains("r--p 00000000 00:00 0  [stack]"));
        assert!(maps_text.contains("rw-p 00000000 00:00 0  [stack]"));

        // Write open & W_OK access on read-only file refused with -EACCES (-13)
        let mut h = AndroidSyscallHandler::new(Arch::Arm64, fs.clone(), 1234);
        let path_addr = memory.mmap(&mut backend, 0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
        backend.mem_write(path_addr, b"/ro.dex\0").unwrap();
        assert!(h.sys_openat(&backend, &memory, AT_FDCWD, path_addr, 0).unwrap() >= 3);
        assert_eq!(h.sys_openat(&backend, &memory, AT_FDCWD, path_addr, 1 /* O_WRONLY */).unwrap(), -13);
        assert_eq!(h.sys_faccessat(&backend, AT_FDCWD, path_addr, 4 /* R_OK */).unwrap(), 0);
        assert_eq!(h.sys_faccessat(&backend, AT_FDCWD, path_addr, 2 /* W_OK */).unwrap(), -13);

        backend.mem_write(path_addr, b"/missing.dex\0").unwrap();
        assert_eq!(h.sys_faccessat(&backend, AT_FDCWD, path_addr, 0 /* F_OK */).unwrap(), -2);

        let mut rw_perms = std::fs::metadata(&ro_file).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        rw_perms.set_readonly(false);
        let _ = std::fs::set_permissions(&ro_file, rw_perms);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
