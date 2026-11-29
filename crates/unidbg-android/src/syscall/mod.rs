pub mod arm32;
pub mod arm64;

use crate::fs::{DirectoryFileIO, LinuxFileSystem};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{Duration, Instant};
use unidbg_api::arm::backend::{Arm64Reg, ArmReg, Backend, MemoryPerm};
use unidbg_api::arm::Arch;
use unidbg_api::error::{Result, UnidbgError};
use unidbg_api::file::FileSystem;
use unidbg_api::memory::{Memory, MemoryManager};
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
}

const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const PROT_EXEC: u64 = 4;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const AT_FDCWD: i32 = -100;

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
    pid: u32,
    tid: u32,
    pub(crate) pending_threads: Rc<RefCell<Vec<ClonedThread>>>,
    pub(crate) in_spawned_thread: Rc<RefCell<bool>>,
    pub(crate) pending_wait: Rc<RefCell<Option<TaskWait>>>,
    pub(crate) futex_wakes: Rc<RefCell<HashMap<u64, u32>>>,
    pub(crate) thread_deadline: Rc<RefCell<Option<Instant>>>,
    dir_eof_fds: HashSet<i32>,
    dumpable: i64,
    no_new_privs: bool,
    pub(crate) sig_mask: SigSet,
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
            pid,
            tid: pid,
            pending_threads,
            in_spawned_thread,
            pending_wait,
            futex_wakes,
            thread_deadline,
            dir_eof_fds: HashSet::new(),
            dumpable: 1,
            no_new_privs: false,
            sig_mask: SigSet::default(),
            sig_actions: HashMap::new(),
        }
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
        let fixed = (flags & MAP_FIXED) != 0;
        let mapped = memory.mmap_with_flags(backend, addr, len, Self::prot_to_perm(prot), fixed)?;
        let is_anon = (flags & MAP_ANONYMOUS) != 0 || fd < 0;
        if !is_anon {
            let mut fs = self.fs.borrow_mut();
            if let Some(io) = fs.get(fd) {
                let saved = io.lseek(0, 1).unwrap_or(0);
                let _ = io.lseek(offset as i64, 0);
                let mut buf = vec![0u8; len];
                let n = io.read(&mut buf)?;
                if n > 0 {
                    backend.mem_write(mapped, &buf[..n])?;
                }
                if saved >= 0 {
                    let _ = io.lseek(saved, 0);
                }
            }
        }
        Ok(mapped as i64)
    }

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
        if old_size == 0 || new_size == 0 {
            return Ok(-22); // -EINVAL
        }
        const MREMAP_FIXED: u64 = 2;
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
        memory.munmap(backend, old_addr, old_size)?;
        let target = if (flags & MREMAP_FIXED) != 0 {
            memory.mmap_with_flags(backend, new_addr, new_size, perm, true)?
        } else {
            memory.mmap_with_flags(backend, 0, new_size, perm, false)?
        };
        let copy_len = old_size.min(new_size);
        backend.mem_write(target, &old_data[..copy_len])?;
        Ok(target as i64)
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
            buf[16..24].copy_from_slice(&1024_000u64.to_le_bytes());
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
            backend.mem_write(oldset_addr, &self.sig_mask.0.to_le_bytes())?;
        }
        if set_addr != 0 {
            let mut b = [0u8; 8];
            backend.mem_read(set_addr, &mut b)?;
            let mask = u64::from_le_bytes(b);
            match how {
                0 => self.sig_mask.0 |= mask,  // SIG_BLOCK
                1 => self.sig_mask.0 &= !mask, // SIG_UNBLOCK
                2 => self.sig_mask.0 = mask,   // SIG_SETMASK
                _ => {}
            }
        }
        Ok(0)
    }

    pub(crate) fn sys_mprotect(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager, addr: u64, len: usize, prot: u64) -> Result<i64> {
        memory.mprotect(backend, addr, len, Self::prot_to_perm(prot))?;
        Ok(0)
    }

    pub(crate) fn sys_munmap(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager, addr: u64, len: usize) -> Result<i64> {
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
            backend.mem_write(tp_addr, &(now.as_secs() as u64).to_le_bytes())?;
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
                backend.mem_write(tv_addr, &(now.as_secs() as u64).to_le_bytes())?;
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
        let blocks = (st_size + 511) / 512;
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
                if sec < 0 || nsec < 0 || nsec >= 1_000_000_000 {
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
