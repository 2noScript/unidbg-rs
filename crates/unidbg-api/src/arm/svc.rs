use crate::arm::backend::{Arm64Reg, ArmReg, Backend, MemoryPerm};
use crate::arm::{Arch, ArmMode};
use crate::error::{Result, UnidbgError};
use crate::memory::{Memory, MemoryManager};
use crate::svc::{Svc, SvcResult};
use std::collections::HashMap;

pub const SVC_BASE: u64 = 0xfffe_0000;
pub const SVC_SIZE: usize = 0x10000;

/// Allocates and dispatches synthetic `SVC #imm` trampolines (replaces `ARMSvcMemory`).
pub struct ArmSvcMemory {
    arch: Arch,
    mode: ArmMode,
    base: u64,
    cursor: u64,
    end: u64,
    next_svc_num: u32,
    next_thumb_svc_num: u32,
    mapped: bool,
    handlers: HashMap<u32, Box<dyn Svc>>,
    pc_handlers: HashMap<u64, u32>,
}

impl ArmSvcMemory {
    pub fn new(arch: Arch, mode: ArmMode) -> Self {
        Self {
            arch,
            mode,
            base: SVC_BASE,
            cursor: SVC_BASE,
            end: SVC_BASE + SVC_SIZE as u64,
            next_svc_num: 0x100,
            next_thumb_svc_num: 1,
            mapped: false,
            handlers: HashMap::new(),
            pc_handlers: HashMap::new(),
        }
    }

    pub fn ensure_mapped(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager) -> Result<()> {
        if !self.mapped {
            memory.mmap(backend, self.base, SVC_SIZE, MemoryPerm::READ | MemoryPerm::EXEC)?;
            self.mapped = true;
        }
        Ok(())
    }

    /// Allocate `size` bytes inside the synthetic SVC executable region.
    pub fn alloc_code(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager, size: usize) -> Result<u64> {
        self.ensure_mapped(backend, memory)?;
        let aligned = ((size as u64) + 3) & !3;
        if self.cursor + aligned > self.end {
            return Err(UnidbgError::Backend("SVC memory exhausted".into()));
        }
        let addr = self.cursor;
        self.cursor += aligned;
        Ok(addr)
    }

    /// Reserve a new `Svc` handler slot and return `(svc_id, imm_for_insn)` while recording `pc_after_svc`.
    pub fn register_svc_custom(
        &mut self,
        pc_after_svc: u64,
        svc: Box<dyn Svc>,
    ) -> u32 {
        let svc_id = self.next_svc_num;
        self.next_svc_num += 1;
        self.handlers.insert(svc_id, svc);
        self.pc_handlers.insert(pc_after_svc, svc_id);
        svc_id
    }

    /// Register a [`Svc`] handler and emit a stub (`SVC #imm; RET` / `BX LR`) in guest memory.
    pub fn register_svc(
        &mut self,
        backend: &mut dyn Backend,
        memory: &mut MemoryManager,
        svc: Box<dyn Svc>,
    ) -> Result<u64> {
        self.ensure_mapped(backend, memory)?;
        let svc_num = self.next_svc_num;
        self.next_svc_num += 1;

        let addr = self.cursor;
        match (self.arch, self.mode) {
            (Arch::Arm64, _) => {
                if addr + 8 > self.end {
                    return Err(UnidbgError::Backend("SVC memory exhausted".into()));
                }
                // SVC #svc_num (0xd4000001 | (imm16 << 5)) ; RET (0xd65f03c0)
                let svc_insn: u32 = 0xd400_0001 | ((svc_num & 0xffff) << 5);
                let ret_insn: u32 = 0xd65f_03c0;
                backend.mem_write(addr, &svc_insn.to_le_bytes())?;
                backend.mem_write(addr + 4, &ret_insn.to_le_bytes())?;
                self.cursor += 8;
                self.handlers.insert(svc_num, svc);
                self.pc_handlers.insert(addr + 4, svc_num);
                Ok(addr)
            }
            (Arch::Arm32, ArmMode::Arm32) => {
                if addr + 8 > self.end {
                    return Err(UnidbgError::Backend("SVC memory exhausted".into()));
                }
                // SVC #svc_num (0xef000000 | imm24) ; BX LR (0xe12fff1e)
                let svc_insn: u32 = 0xef00_0000 | (svc_num & 0x00ff_ffff);
                let bx_lr: u32 = 0xe12f_ff1e;
                backend.mem_write(addr, &svc_insn.to_le_bytes())?;
                backend.mem_write(addr + 4, &bx_lr.to_le_bytes())?;
                self.cursor += 8;
                self.handlers.insert(svc_num, svc);
                self.pc_handlers.insert(addr + 4, svc_num);
                Ok(addr)
            }
            (Arch::Arm32, ArmMode::Thumb) => {
                if addr + 4 > self.end {
                    return Err(UnidbgError::Backend("SVC memory exhausted".into()));
                }
                // Thumb SVC takes an 8-bit immediate; reserve 0 for Linux syscalls and use 1..=255
                // (with `pc_handlers` disambiguating if >254 stubs are registered).
                let imm8 = (self.next_thumb_svc_num.min(0xff)) as u16;
                if self.next_thumb_svc_num < 0xff {
                    self.next_thumb_svc_num += 1;
                }
                let svc_insn: u16 = 0xdf00 | imm8;
                let bx_lr: u16 = 0x4770;
                backend.mem_write(addr, &svc_insn.to_le_bytes())?;
                backend.mem_write(addr + 2, &bx_lr.to_le_bytes())?;
                self.cursor += 4;
                self.handlers.insert(svc_num, svc);
                self.pc_handlers.insert(addr + 2, svc_num);
                Ok(addr | 1)
            }
            _ => Err(UnidbgError::Backend("unsupported arch/mode for SVC".into())),
        }
    }

    /// Dispatch a synthetic `SVC #svc_num` if registered. Returns `Ok(Some(res))` if handled.
    pub fn dispatch(
        &mut self,
        svc_num: u32,
        backend: &mut dyn Backend,
        memory: &mut MemoryManager,
    ) -> Result<Option<SvcResult>> {
        self.dispatch_at(svc_num, 0, backend, memory)
    }

    /// Dispatch a synthetic `SVC` using `pc_after_svc` first (disambiguates Thumb >254 SVCs) then `svc_num`.
    pub fn dispatch_at(
        &mut self,
        svc_num: u32,
        pc_after_svc: u64,
        backend: &mut dyn Backend,
        memory: &mut MemoryManager,
    ) -> Result<Option<SvcResult>> {
        let resolved_id = self
            .pc_handlers
            .get(&pc_after_svc)
            .copied()
            .unwrap_or(svc_num);
        let Some(handler) = self.handlers.get_mut(&resolved_id) else {
            return Ok(None);
        };
        let res = handler.handle(backend, memory)?;
        if let SvcResult::Return(val) = res {
            let ret_reg = match self.arch {
                Arch::Arm64 => Arm64Reg::X0 as u32,
                Arch::Arm32 => ArmReg::R0 as u32,
            };
            backend.reg_write(ret_reg, val)?;
        }
        Ok(Some(res))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arm::backend::tests::MockBackend;

    struct ConstSvc(u64);
    impl Svc for ConstSvc {
        fn name(&self) -> &str { "const" }
        fn handle(&mut self, _: &mut dyn Backend, _: &mut MemoryManager) -> Result<SvcResult> {
            Ok(SvcResult::Return(self.0))
        }
    }

    #[test]
    fn thumb_svc_avoids_imm0_and_disambiguates_pc_after_overflow() {
        let mut backend = MockBackend::new();
        let mut memory = MemoryManager::new(Arch::Arm32);
        let mut svc_mem = ArmSvcMemory::new(Arch::Arm32, ArmMode::Thumb);

        let a1 = svc_mem.register_svc(&mut backend, &mut memory, Box::new(ConstSvc(111))).unwrap();
        assert_eq!(a1 & 1, 1);
        let mut first_insn = [0u8; 2];
        backend.mem_read(a1 & !1, &mut first_insn).unwrap();
        assert_eq!(first_insn[1], 0xdf);
        assert_eq!(first_insn[0], 1, "Thumb SVC imm8 must never start at 0");

        let mut addrs = vec![a1];
        for i in 2..=260u64 {
            let a = svc_mem.register_svc(&mut backend, &mut memory, Box::new(ConstSvc(i))).unwrap();
            addrs.push(a);
        }

        // Address #260 wrapped 8-bit imm8 to 5, so dispatch_at uses pc_after_svc to return 260
        let last = addrs[259] & !1;
        let mut insn260 = [0u8; 2];
        backend.mem_read(last, &mut insn260).unwrap();
        let res = svc_mem
            .dispatch_at(insn260[0] as u32, last + 2, &mut backend, &mut memory)
            .unwrap();
        assert!(matches!(res, Some(SvcResult::Return(260))));
        assert_eq!(backend.reg_read(ArmReg::R0 as u32).unwrap(), 260);
    }
}
