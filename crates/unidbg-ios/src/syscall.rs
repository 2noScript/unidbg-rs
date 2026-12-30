use unidbg_api::arm::backend::{Arm64Reg, ArmReg, Backend, MemoryPerm};
use unidbg_api::arm::Arch;
use unidbg_api::error::{Result, UnidbgError};
use unidbg_api::memory::{Memory, MemoryManager, PAGE_SIZE};
use unidbg_api::spi::SyscallHandler;

/// Darwin (iOS/macOS) BSD & Mach trap syscall handler (`DarwinSyscallHandler`).
pub struct DarwinSyscallHandler {
    arch: Arch,
    pid: u32,
}

impl DarwinSyscallHandler {
    pub fn new(arch: Arch, pid: u32) -> Self {
        Self { arch, pid }
    }

    fn prot_to_perm(prot: u64) -> MemoryPerm {
        let mut perm = MemoryPerm::NONE;
        if prot & 1 != 0 {
            perm |= MemoryPerm::READ;
        }
        if prot & 2 != 0 {
            perm |= MemoryPerm::WRITE;
        }
        if prot & 4 != 0 {
            perm |= MemoryPerm::EXEC;
        }
        perm
    }

    fn sys_munmap(memory: &mut MemoryManager, backend: &mut dyn Backend, addr: u64, len: usize) -> Result<i64> {
        if len == 0 || (addr & (PAGE_SIZE as u64 - 1)) != 0 {
            return Ok(-22); // -EINVAL
        }
        memory.munmap(backend, addr, len)?;
        Ok(0)
    }

    fn sys_mprotect(memory: &mut MemoryManager, backend: &mut dyn Backend, addr: u64, len: usize, prot: u64) -> Result<i64> {
        if (addr & (PAGE_SIZE as u64 - 1)) != 0 {
            return Ok(-22); // -EINVAL
        }
        if len == 0 {
            return Ok(0);
        }
        memory.mprotect(backend, addr, len, Self::prot_to_perm(prot))?;
        Ok(0)
    }
}

impl SyscallHandler for DarwinSyscallHandler {
    fn handle(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager) -> Result<()> {
        match self.arch {
            Arch::Arm64 => {
                let nr = backend.reg_read(Arm64Reg::X16 as u32)? as i64;
                let x0 = backend.reg_read(Arm64Reg::X0 as u32)?;
                let x1 = backend.reg_read(Arm64Reg::X1 as u32)?;
                let x2 = backend.reg_read(Arm64Reg::X2 as u32)?;
                let ret: i64 = match nr {
                    1 => return Err(UnidbgError::StopEmulator(x0 as i64)), // exit
                    20 => self.pid as i64,                                 // getpid
                    24 | 25 => 501,                                        // getuid / geteuid (mobile)
                    73 => Self::sys_munmap(memory, backend, x0, x1 as usize)?, // munmap
                    74 => Self::sys_mprotect(memory, backend, x0, x1 as usize, x2)?, // mprotect
                    -26 | -27 | -28 | -29 => 1,                            // mach_reply_port / thread_self / task_self / host_self
                    _ => {
                        tracing::debug!(nr, "unhandled Darwin ARM64 syscall -> 0");
                        0
                    }
                };
                backend.reg_write(Arm64Reg::X0 as u32, ret as u64)?;
            }
            Arch::Arm32 => {
                let nr = backend.reg_read(ArmReg::R12 as u32)? as i32 as i64;
                let r0 = backend.reg_read(ArmReg::R0 as u32)?;
                let r1 = backend.reg_read(ArmReg::R1 as u32)?;
                let r2 = backend.reg_read(ArmReg::R2 as u32)?;
                let ret: i64 = match nr {
                    1 => return Err(UnidbgError::StopEmulator(r0 as i64)),
                    20 => self.pid as i64,
                    24 | 25 => 501,
                    73 => Self::sys_munmap(memory, backend, r0, r1 as usize)?,
                    74 => Self::sys_mprotect(memory, backend, r0, r1 as usize, r2)?,
                    -26 | -27 | -28 | -29 => 1,
                    _ => 0,
                };
                backend.reg_write(ArmReg::R0 as u32, ret as u64)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unidbg_api::arm::ArmMode;
    use unidbg_api::memory::{Memory, PAGE_SIZE};
    use unidbg_unicorn2::unicorn_backend::UnicornBackend;

    #[test]
    fn darwin_munmap_and_mprotect_edge_cases() {
        let mut backend = UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap();
        let mut memory = MemoryManager::new(Arch::Arm64);
        let mut handler = DarwinSyscallHandler::new(Arch::Arm64, 1234);

        let page = memory
            .mmap(&mut backend, 0, PAGE_SIZE * 2, MemoryPerm::READ | MemoryPerm::WRITE)
            .unwrap();

        // munmap(len=0) -> -EINVAL (-22)
        backend.reg_write(Arm64Reg::X16 as u32, 73).unwrap();
        backend.reg_write(Arm64Reg::X0 as u32, page).unwrap();
        backend.reg_write(Arm64Reg::X1 as u32, 0).unwrap();
        handler.handle(&mut backend, &mut memory).unwrap();
        assert_eq!(backend.reg_read(Arm64Reg::X0 as u32).unwrap() as i64, -22);

        // munmap(unaligned) -> -EINVAL (-22)
        backend.reg_write(Arm64Reg::X16 as u32, 73).unwrap();
        backend.reg_write(Arm64Reg::X0 as u32, page + 16).unwrap();
        backend.reg_write(Arm64Reg::X1 as u32, PAGE_SIZE as u64).unwrap();
        handler.handle(&mut backend, &mut memory).unwrap();
        assert_eq!(backend.reg_read(Arm64Reg::X0 as u32).unwrap() as i64, -22);

        // mprotect(len=0, aligned) -> 0 (no-op)
        backend.reg_write(Arm64Reg::X16 as u32, 74).unwrap();
        backend.reg_write(Arm64Reg::X0 as u32, page).unwrap();
        backend.reg_write(Arm64Reg::X1 as u32, 0).unwrap();
        backend.reg_write(Arm64Reg::X2 as u32, 1).unwrap();
        handler.handle(&mut backend, &mut memory).unwrap();
        assert_eq!(backend.reg_read(Arm64Reg::X0 as u32).unwrap() as i64, 0);

        // mprotect(unaligned) -> -EINVAL (-22)
        backend.reg_write(Arm64Reg::X16 as u32, 74).unwrap();
        backend.reg_write(Arm64Reg::X0 as u32, page + 8).unwrap();
        backend.reg_write(Arm64Reg::X1 as u32, PAGE_SIZE as u64).unwrap();
        backend.reg_write(Arm64Reg::X2 as u32, 1).unwrap();
        handler.handle(&mut backend, &mut memory).unwrap();
        assert_eq!(backend.reg_read(Arm64Reg::X0 as u32).unwrap() as i64, -22);

        // mprotect(valid) -> 0, munmap(valid) -> 0
        backend.reg_write(Arm64Reg::X16 as u32, 74).unwrap();
        backend.reg_write(Arm64Reg::X0 as u32, page).unwrap();
        backend.reg_write(Arm64Reg::X1 as u32, PAGE_SIZE as u64).unwrap();
        backend.reg_write(Arm64Reg::X2 as u32, 1).unwrap();
        handler.handle(&mut backend, &mut memory).unwrap();
        assert_eq!(backend.reg_read(Arm64Reg::X0 as u32).unwrap() as i64, 0);
        assert_eq!(
            memory.memory_maps().iter().find(|m| m.base == page).unwrap().perm,
            MemoryPerm::READ
        );

        backend.reg_write(Arm64Reg::X16 as u32, 73).unwrap();
        backend.reg_write(Arm64Reg::X0 as u32, page).unwrap();
        backend.reg_write(Arm64Reg::X1 as u32, (PAGE_SIZE * 2) as u64).unwrap();
        handler.handle(&mut backend, &mut memory).unwrap();
        assert_eq!(backend.reg_read(Arm64Reg::X0 as u32).unwrap() as i64, 0);
        assert!(memory.memory_maps().iter().all(|m| !(m.base <= page && page < m.base + m.size as u64)));
    }
}
