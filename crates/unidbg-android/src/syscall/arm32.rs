use crate::syscall::AndroidSyscallHandler;
use unidbg_api::arm::backend::{ArmReg, Backend};
use unidbg_api::error::{Result, UnidbgError};
use unidbg_api::memory::MemoryManager;

pub fn dispatch(
    h: &mut AndroidSyscallHandler,
    backend: &mut dyn Backend,
    memory: &mut MemoryManager,
) -> Result<()> {
    let nr = backend.reg_read(ArmReg::R7 as u32)?;
    let r0 = backend.reg_read(ArmReg::R0 as u32)?;
    let r1 = backend.reg_read(ArmReg::R1 as u32)?;
    let r2 = backend.reg_read(ArmReg::R2 as u32)?;
    let r3 = backend.reg_read(ArmReg::R3 as u32)?;
    let r4 = backend.reg_read(ArmReg::R4 as u32)?;
    let r5 = backend.reg_read(ArmReg::R5 as u32)?;

    let ret: i64 = match nr {
        1 => return Err(UnidbgError::StopEmulator(r0 as i64)), // exit
        2 => h.spawn_forked_child(backend, memory, false, 0, 0, 0, 0)? as i64, // fork
        248 => return Err(UnidbgError::StopEmulator(r0 as i64)), // exit_group
        3 => h.sys_read(backend, r0 as i32, r1, r2 as usize)?,       // read
        4 => h.sys_write(backend, r0 as i32, r1, r2 as usize)?,      // write
        5 => h.sys_openat(backend, memory, -100, r0, r1 as u32)?,    // open
        6 => h.sys_close(r0 as i32)?,                                // close
        10 => h.sys_unlinkat(backend, -100, r0, 0)?,                 // unlink
        19 => h.sys_lseek(r0 as i32, r1 as i64, r2 as i32)?,         // lseek
        20 => h.pid.get() as i64,                                    // getpid
        64 => h.ppid.get() as i64,                                   // getppid
        26 => h.sys_ptrace(backend, r0, r1, r2, r3)?,                // ptrace
        23 | 46 | 70 | 71 | 208 | 210 | 213 | 214 => 0,              // setuid / setgid / setre* / set*32
        24 | 47 | 49 | 50 | 199 | 200 | 201 | 202 => 1000,           // getuid/getgid/geteuid/getegid (16 & 32)
        38 => 0,                                                     // rename
        39 => h.sys_mkdirat(backend, -100, r0)?,                     // mkdir
        45 => h.sys_brk(backend, memory, r0)?,                       // brk
        54 => h.sys_ioctl(backend, r0 as i32, r1, r2)?,              // ioctl
        63 => h.sys_dup(r0 as i32, Some(r1 as i32)),                 // dup2
        76 | 191 => 0,                                               // getrlimit / ugetrlimit
        85 => h.sys_readlinkat(backend, -100, r0, r1, r2 as usize)?, // readlink
        91 => h.sys_munmap(backend, memory, r0, r1 as usize)?,       // munmap
        114 => h.sys_wait4(backend, r0 as i32 as i64, r1, r2 as i32)?, // wait4
        122 => h.sys_uname(backend, r0)?,                            // uname
        125 => h.sys_mprotect(backend, memory, r0, r1 as usize, r2)?,// mprotect
        144 => h.sys_msync(backend, r0, r1 as usize, r2 as i32)?,    // msync
        146 => h.sys_writev(backend, r0 as i32, r1, r2 as usize)?,   // writev
        158 => h.sys_sched_yield()?,                                 // sched_yield
        162 => h.sys_sleep(backend, r0, false)?,                     // nanosleep
        172 => h.sys_prctl(r0 as i32, r1),                           // prctl
        186 => 0,                                                    // sigaltstack
        190 => h.spawn_forked_child(backend, memory, true, 0, 0, 0, 0)? as i64, // vfork
        220 => h.sys_madvise(backend, memory, r0, r1 as usize, r2 as i32)?, // madvise
        174 => h.sys_rt_sigaction(backend, r0 as i32, r1, r2)?,      // rt_sigaction
        175 => h.sys_rt_sigprocmask(backend, r0 as i32, r1, r2)?,    // rt_sigprocmask
        183 => h.sys_getcwd(backend, r0, r1 as usize)?,              // getcwd
        192 => h.sys_mmap(backend, memory, r0, r1 as usize, r2, r3, r4 as i32, r5 << 12)?, // mmap2 (pgoffset in 4K pages)
        195 | 196 => h.sys_newfstatat(backend, -100, r0, r1)?,       // stat64 / lstat64
        197 => h.sys_fstat(backend, r0 as i32, r1)?,                 // fstat64
        217 => h.sys_getdents64(backend, r0 as i32, r1, r2 as usize)?, // getdents64
        221 => h.sys_fcntl(r0 as i32, r1 as i32, r2),                // fcntl64
        224 => h.tid as i64,                                         // gettid
        240 => h.sys_futex(backend, r0, r1 as u32, r2 as i32, r3)?,  // futex
        256 => h.tid as i64,                                         // set_tid_address
        263 => h.sys_clock_gettime(backend, r1)?,                    // clock_gettime
        265 => h.sys_sleep(backend, r2, (r1 & 1) != 0)?,             // clock_nanosleep
        266 => h.sys_statfs64(backend, r2)?,                         // statfs64
        281 => h.sys_socket(r0),                                     // socket
        322 => h.sys_openat(backend, memory, r0 as i32, r1, r2 as u32)?, // openat
        323 => h.sys_mkdirat(backend, r0 as i32, r1)?,               // mkdirat
        327 => h.sys_newfstatat(backend, r0 as i32, r1, r2)?,        // fstatat64
        328 => h.sys_unlinkat(backend, r0 as i32, r1, r2 as u32)?,   // unlinkat
        332 => h.sys_readlinkat(backend, r0 as i32, r1, r2, r3 as usize)?, // readlinkat
        334 => h.sys_faccessat(backend, r0 as i32, r1, r2 as u32)?, // faccessat
        358 => h.sys_dup(r0 as i32, Some(r1 as i32)),                // dup3
        359 => h.sys_pipe2(backend, r0)?,                            // pipe2
        376 => h.sys_process_vm_readv(backend, r1, r2, r3, r4),      // process_vm_readv
        384 => h.sys_getrandom(backend, r0, r1 as usize)?,           // getrandom
        0xf0005 => h.sys_set_tls(backend, r0)?,                      // ARM_NR_set_tls
        _ => {
            tracing::warn!(nr, r0, r1, r2, "unhandled ARM32 syscall -> -ENOSYS");
            -38 // -ENOSYS
        }
    };

    backend.reg_write(ArmReg::R0 as u32, ret as u64)?;
    Ok(())
}
