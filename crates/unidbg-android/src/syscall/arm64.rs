use crate::syscall::AndroidSyscallHandler;
use unidbg_api::arm::backend::{Arm64Reg, Backend};
use unidbg_api::error::{Result, UnidbgError};
use unidbg_api::memory::MemoryManager;

pub fn dispatch(
    h: &mut AndroidSyscallHandler,
    backend: &mut dyn Backend,
    memory: &mut MemoryManager,
) -> Result<()> {
    let nr = backend.reg_read(Arm64Reg::X8 as u32)?;
    let x0 = backend.reg_read(Arm64Reg::X0 as u32)?;
    let x1 = backend.reg_read(Arm64Reg::X1 as u32)?;
    let x2 = backend.reg_read(Arm64Reg::X2 as u32)?;
    let x3 = backend.reg_read(Arm64Reg::X3 as u32)?;
    let x4 = backend.reg_read(Arm64Reg::X4 as u32)?;
    let x5 = backend.reg_read(Arm64Reg::X5 as u32)?;

    let ret: i64 = match nr {
        17 => h.sys_getcwd(backend, x0, x1 as usize)?,   // getcwd
        24 => h.sys_dup(x0 as i32, Some(x1 as i32)),     // dup3
        25 => h.sys_fcntl(x0 as i32, x1 as i32, x2),     // fcntl
        29 => h.sys_ioctl(backend, x0 as i32, x1, x2)?,  // ioctl
        34 => h.sys_mkdirat(backend, x0 as i32, x1)?,    // mkdirat
        35 => h.sys_unlinkat(backend, x0 as i32, x1, x2 as u32)?, // unlinkat
        38 => 0,                                         // renameat
        43 => h.sys_statfs64(backend, x1)?,              // statfs64
        48 => h.sys_faccessat(backend, x0 as i32, x1, x2 as u32)?, // faccessat
        439 => h.sys_faccessat(backend, x0 as i32, x1, x2 as u32)?, // faccessat2
        56 => h.sys_openat(backend, memory, x0 as i32, x1, x2 as u32)?, // openat
        57 => h.sys_close(x0 as i32)?,                   // close
        59 => h.sys_pipe2(backend, x0)?,                 // pipe2
        61 => h.sys_getdents64(backend, x0 as i32, x1, x2 as usize)?, // getdents64
        62 => h.sys_lseek(x0 as i32, x1 as i64, x2 as i32)?, // lseek
        63 => h.sys_read(backend, x0 as i32, x1, x2 as usize)?, // read
        64 => h.sys_write(backend, x0 as i32, x1, x2 as usize)?, // write
        66 => h.sys_writev(backend, x0 as i32, x1, x2 as usize)?, // writev
        78 => h.sys_readlinkat(backend, x0 as i32, x1, x2, x3 as usize)?, // readlinkat
        79 => h.sys_newfstatat(backend, x0 as i32, x1, x2)?, // newfstatat
        80 => h.sys_fstat(backend, x0 as i32, x1)?,      // fstat
        93 | 94 => return Err(UnidbgError::StopEmulator(x0 as i64)), // exit / exit_group
        96 => h.tid as i64,                              // set_tid_address
        98 => h.sys_futex(backend, x0, x1 as u32, x2 as i32, x3)?, // futex
        99 => 0,                                         // set_robust_list
        101 => h.sys_sleep(backend, x0, false)?,         // nanosleep
        113 => h.sys_clock_gettime(backend, x1)?,        // clock_gettime
        115 => h.sys_sleep(backend, x2, (x1 & 1) != 0)?, // clock_nanosleep
        117 => h.sys_ptrace(backend, x0, x1, x2, x3)?,   // ptrace
        123 => {                                         // sched_getaffinity
            if x2 != 0 && x1 >= 8 {
                backend.mem_write(x2, &0xffu64.to_le_bytes())?;
            }
            8
        }
        124 => h.sys_sched_yield()?,                     // sched_yield
        131 => 0,                                        // tgkill
        132 => 0,                                        // sigaltstack
        134 => h.sys_rt_sigaction(backend, x0 as i32, x1, x2)?, // rt_sigaction
        135 => h.sys_rt_sigprocmask(backend, x0 as i32, x1, x2)?, // rt_sigprocmask
        143..=149 => 0,                                  // setregid / setgid / setreuid / setuid / setresuid / setresgid
        160 => h.sys_uname(backend, x0)?,                // uname
        163 | 261 => 0,                                  // getrlimit / prlimit64
        167 => h.sys_prctl(x0 as i32, x1),               // prctl
        169 => h.sys_gettimeofday(backend, x0)?,         // gettimeofday
        172 => h.pid.get() as i64,                       // getpid
        173 => h.ppid.get() as i64,                      // getppid
        174 | 175 | 176 | 177 => 1000,                   // getuid/geteuid/getgid/getegid
        178 => h.tid as i64,                             // gettid
        198 => h.sys_socket(x0),                         // socket
        214 => h.sys_brk(backend, memory, x0)?,          // brk
        215 => h.sys_munmap(backend, memory, x0, x1 as usize)?, // munmap
        216 => h.sys_mremap(backend, memory, x0, x1 as usize, x2 as usize, x3, x4)?, // mremap
        220 => {                                         // clone (threads + fork/vfork)
            const CLONE_VM: u64 = 0x0000_0100;
            const CLONE_VFORK: u64 = 0x0000_4000;
            const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
            const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
            const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
            let x6 = backend.reg_read(Arm64Reg::X6 as u32)?;
            if (x0 & CLONE_VM) == 0 || (x0 & CLONE_VFORK) != 0 {
                let is_vfork = (x0 & CLONE_VFORK) != 0;
                let clear_ctid = if (x0 & CLONE_CHILD_CLEARTID) != 0 { x4 } else { 0 };
                let child_pid = h.spawn_forked_child(backend, memory, is_vfork, x1, x3, x4, clear_ctid)?;
                if (x0 & CLONE_PARENT_SETTID) != 0 && x2 != 0 {
                    backend.mem_write(x2, &child_pid.to_le_bytes())?;
                }
                child_pid as i64
            } else {
                let new_tid = h.next_tid();
                if (x0 & CLONE_PARENT_SETTID) != 0 && x2 != 0 {
                    backend.mem_write(x2, &new_tid.to_le_bytes())?;
                }
                if ((x0 & CLONE_CHILD_SETTID) != 0 || x4 != 0) && x4 != 0 {
                    backend.mem_write(x4, &new_tid.to_le_bytes())?;
                }
                if x5 != 0 {
                    h.pending_threads.borrow_mut().push(crate::syscall::ClonedThread {
                        tid: new_tid,
                        fn_addr: x5,
                        arg: x6,
                        ctid: x4,
                        tls: x3,
                    });
                }
                new_tid as i64
            }
        }
        222 => h.sys_mmap(backend, memory, x0, x1 as usize, x2, x3, x4 as i32, x5)?, // mmap
        226 => h.sys_mprotect(backend, memory, x0, x1 as usize, x2)?, // mprotect
        227 => h.sys_msync(backend, x0, x1 as usize, x2 as i32)?, // msync
        233 => h.sys_madvise(backend, memory, x0, x1 as usize, x2 as i32)?, // madvise
        260 => h.sys_wait4(backend, x0 as i64, x1, x2 as i32)?, // wait4
        270 => h.sys_process_vm_readv(backend, x1, x2, x3, x4), // process_vm_readv
        278 => h.sys_getrandom(backend, x0, x1 as usize)?, // getrandom
        _ => {
            tracing::warn!(nr, x0, x1, x2, x3, "unhandled ARM64 syscall -> -ENOSYS");
            -38 // -ENOSYS
        }
    };

    backend.reg_write(Arm64Reg::X0 as u32, ret as u64)?;
    Ok(())
}
