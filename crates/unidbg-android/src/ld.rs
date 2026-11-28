use crate::elf_loader::{AndroidElfLoader, ElfLibraryFile};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use unidbg_api::arm::backend::{Arm64Reg, ArmReg, Backend};
use unidbg_api::arm::Arch;
use unidbg_api::emulator::{Emulator, EmulatorCore};
use unidbg_api::error::Result;
use unidbg_api::memory::{Memory, MemoryManager};
use unidbg_api::pointer::UnidbgPointer;
use unidbg_api::svc::{Svc, SvcResult};

/// Emulated `dlsym(handle, symbol)` SVC handler (replaces `ArmLD` / `ArmLD64` dlsym).
pub struct DlSymSvc {
    arch: Arch,
    loader: Rc<RefCell<AndroidElfLoader>>,
}

impl DlSymSvc {
    pub fn new(arch: Arch, loader: Rc<RefCell<AndroidElfLoader>>) -> Self {
        Self { arch, loader }
    }
}

impl Svc for DlSymSvc {
    fn name(&self) -> &str {
        "dlsym"
    }

    fn handle(&mut self, backend: &mut dyn Backend, _memory: &mut MemoryManager) -> Result<SvcResult> {
        let ptr_sz = if self.arch == Arch::Arm64 { 8 } else { 4 };
        let (handle, sym_addr) = match self.arch {
            Arch::Arm64 => (
                backend.reg_read(Arm64Reg::X0 as u32)?,
                backend.reg_read(Arm64Reg::X1 as u32)?,
            ),
            Arch::Arm32 => (
                backend.reg_read(ArmReg::R0 as u32)?,
                backend.reg_read(ArmReg::R1 as u32)?,
            ),
        };
        let name = UnidbgPointer::new(sym_addr, ptr_sz).read_cstr(backend)?;
        let loader = self.loader.borrow();
        let is_global = handle == 0
            || handle == 1
            || handle == u64::MAX
            || handle == 0xffff_ffff;
        let addr = if is_global {
            loader.find_symbol(&name).unwrap_or(0)
        } else {
            loader.find_symbol_in_module(handle, &name).unwrap_or(0)
        };
        Ok(SvcResult::Return(addr))
    }
}

/// Emulated `dlopen(filename, flag)` SVC handler.
pub struct DlOpenSvc {
    arch: Arch,
    loader: Rc<RefCell<AndroidElfLoader>>,
    search_dirs: Vec<PathBuf>,
}

impl DlOpenSvc {
    pub fn new(arch: Arch, loader: Rc<RefCell<AndroidElfLoader>>) -> Self {
        Self {
            arch,
            loader,
            search_dirs: Vec::new(),
        }
    }

    pub fn with_search_dirs(
        arch: Arch,
        loader: Rc<RefCell<AndroidElfLoader>>,
        search_dirs: Vec<PathBuf>,
    ) -> Self {
        Self {
            arch,
            loader,
            search_dirs,
        }
    }
}

impl Svc for DlOpenSvc {
    fn name(&self) -> &str {
        "dlopen"
    }

    fn handle(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager) -> Result<SvcResult> {
        let ptr_sz = if self.arch == Arch::Arm64 { 8 } else { 4 };
        let name_addr = match self.arch {
            Arch::Arm64 => backend.reg_read(Arm64Reg::X0 as u32)?,
            Arch::Arm32 => backend.reg_read(ArmReg::R0 as u32)?,
        };
        if name_addr == 0 {
            let lr = match self.arch {
                Arch::Arm64 => backend.reg_read(Arm64Reg::X30 as u32)?,
                Arch::Arm32 => backend.reg_read(ArmReg::LR as u32)?,
            };
            let base = self
                .loader
                .borrow()
                .find_module_by_address(lr)
                .map(|m| m.base)
                .unwrap_or(1);
            return Ok(SvcResult::Return(base));
        }
        let name = UnidbgPointer::new(name_addr, ptr_sz).read_cstr(backend)?;
        if let Some(m) = self.loader.borrow().find_module(&name) {
            return Ok(SvcResult::Return(m.base));
        }
        let base_name = Path::new(&name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&name);
        for dir in &self.search_dirs {
            let candidate = dir.join(base_name);
            if candidate.is_file() {
                let file = ElfLibraryFile::new(candidate, self.search_dirs.clone());
                let module = self.loader.borrow_mut().load(&file, backend, memory, true)?;
                return Ok(SvcResult::Return(module.base));
            }
        }
        Ok(SvcResult::Return(0))
    }
}

/// Emulated `dladdr(addr, Dl_info *info)` SVC handler (matches `ArmLD` / `ArmLD64` dladdr).
pub struct DlAddrSvc {
    arch: Arch,
    loader: Rc<RefCell<AndroidElfLoader>>,
    cstr_cache: HashMap<String, u64>,
}

impl DlAddrSvc {
    pub fn new(arch: Arch, loader: Rc<RefCell<AndroidElfLoader>>) -> Self {
        Self {
            arch,
            loader,
            cstr_cache: HashMap::new(),
        }
    }

    fn alloc_cstr(
        &mut self,
        backend: &mut dyn Backend,
        memory: &mut MemoryManager,
        s: &str,
        ptr_sz: usize,
    ) -> Result<u64> {
        if let Some(&addr) = self.cstr_cache.get(s) {
            return Ok(addr);
        }
        let blk = memory.malloc(backend, s.len() + 1, true)?;
        UnidbgPointer::new(blk.addr, ptr_sz).write_cstr(backend, s)?;
        self.cstr_cache.insert(s.to_string(), blk.addr);
        Ok(blk.addr)
    }
}

impl Svc for DlAddrSvc {
    fn name(&self) -> &str {
        "dladdr"
    }

    fn handle(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager) -> Result<SvcResult> {
        let ptr_sz = if self.arch == Arch::Arm64 { 8 } else { 4 };
        let (addr, info_addr) = match self.arch {
            Arch::Arm64 => (
                backend.reg_read(Arm64Reg::X0 as u32)?,
                backend.reg_read(Arm64Reg::X1 as u32)?,
            ),
            Arch::Arm32 => (
                backend.reg_read(ArmReg::R0 as u32)?,
                backend.reg_read(ArmReg::R1 as u32)?,
            ),
        };
        if info_addr == 0 {
            return Ok(SvcResult::Return(0));
        }

        let found = {
            let loader = self.loader.borrow();
            loader.find_module_by_address(addr).map(|m| {
                let fname = m.path.clone().unwrap_or_else(|| m.name.clone());
                let mut best: Option<(String, u64)> = None;
                for (sname, &saddr) in &m.symbols {
                    let raw = saddr & !1;
                    if raw <= addr {
                        let dist = addr - raw;
                        if best.as_ref().map_or(true, |(_, baddr)| addr - (*baddr & !1) > dist) {
                            best = Some((sname.clone(), saddr));
                        }
                    }
                }
                (fname, m.base, best)
            })
        };

        let Some((fname, fbase, best_sym)) = found else {
            return Ok(SvcResult::Return(0));
        };

        let fname_ptr = self.alloc_cstr(backend, memory, &fname, ptr_sz)?;
        let (sname_ptr, saddr) = match best_sym {
            Some((sname, sa)) => (self.alloc_cstr(backend, memory, &sname, ptr_sz)?, sa),
            None => (0, 0),
        };

        let p = UnidbgPointer::new(info_addr, ptr_sz);
        p.write_pointer(backend, fname_ptr)?;
        p.share(ptr_sz as i64).write_pointer(backend, fbase)?;
        p.share((ptr_sz * 2) as i64).write_pointer(backend, sname_ptr)?;
        p.share((ptr_sz * 3) as i64).write_pointer(backend, saddr)?;
        Ok(SvcResult::Return(1))
    }
}

pub struct DlErrorSvc;
impl Svc for DlErrorSvc {
    fn name(&self) -> &str { "dlerror" }
    fn handle(&mut self, _backend: &mut dyn Backend, _memory: &mut MemoryManager) -> Result<SvcResult> {
        Ok(SvcResult::Return(0))
    }
}

pub struct DlCloseSvc;
impl Svc for DlCloseSvc {
    fn name(&self) -> &str { "dlclose" }
    fn handle(&mut self, _backend: &mut dyn Backend, _memory: &mut MemoryManager) -> Result<SvcResult> {
        Ok(SvcResult::Return(0))
    }
}

struct DlIteratePhdrSvc {
    loader: Rc<RefCell<AndroidElfLoader>>,
    scratch: Option<(u64, usize)>,
    name_cache: HashMap<String, u64>,
}

impl DlIteratePhdrSvc {
    fn new(loader: Rc<RefCell<AndroidElfLoader>>) -> Self {
        Self {
            loader,
            scratch: None,
            name_cache: HashMap::new(),
        }
    }

    fn alloc_name(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager, s: &str) -> Result<u64> {
        if let Some(&addr) = self.name_cache.get(s) {
            return Ok(addr);
        }
        let blk = memory.malloc(backend, s.len() + 1, true)?;
        UnidbgPointer::new(blk.addr, 8).write_cstr(backend, s)?;
        self.name_cache.insert(s.to_string(), blk.addr);
        Ok(blk.addr)
    }
}

impl Svc for DlIteratePhdrSvc {
    fn name(&self) -> &str { "dl_iterate_phdr" }

    fn handle(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager) -> Result<SvcResult> {
        let cb = backend.reg_read(Arm64Reg::X0 as u32)?;
        let data = backend.reg_read(Arm64Reg::X1 as u32)?;
        let mut sp = backend.reg_read(Arm64Reg::SP as u32)?;

        let mods: Vec<(u64, String, u64, u16)> = {
            let l = self.loader.borrow();
            l.modules()
                .iter()
                .filter(|m| m.phdr_addr != 0)
                .rev()
                .map(|m| (m.base, m.path.clone().unwrap_or_else(|| m.name.clone()), m.phdr_addr, m.phnum))
                .collect()
        };

        // struct dl_phdr_info64: dlpi_addr(8) + dlpi_name(8) + dlpi_phdr(8) + dlpi_phnum(2) + pad(6) = 32 bytes
        const INFO_SIZE: usize = 32;
        let need = (mods.len().max(1)) * INFO_SIZE;
        let buf_base = match self.scratch {
            Some((addr, cap)) if cap >= need => addr,
            _ => {
                let blk = memory.malloc(backend, need, true)?;
                self.scratch = Some((blk.addr, blk.size));
                blk.addr
            }
        };

        // Push NULL terminator first so stack pops modules in forward load order
        sp -= 8;
        backend.mem_write(sp, &0u64.to_le_bytes())?;

        for (i, (base, name, phdr, phnum)) in mods.iter().enumerate() {
            let info_ptr = buf_base + (i * INFO_SIZE) as u64;
            let name_ptr = self.alloc_name(backend, memory, name)?;
            let mut rec = [0u8; INFO_SIZE];
            rec[0..8].copy_from_slice(&base.to_le_bytes());
            rec[8..16].copy_from_slice(&name_ptr.to_le_bytes());
            rec[16..24].copy_from_slice(&phdr.to_le_bytes());
            rec[24..26].copy_from_slice(&phnum.to_le_bytes());
            backend.mem_write(info_ptr, &rec)?;

            sp -= 8;
            backend.mem_write(sp, &data.to_le_bytes())?;
            sp -= 8;
            backend.mem_write(sp, &(INFO_SIZE as u64).to_le_bytes())?;
            sp -= 8;
            backend.mem_write(sp, &info_ptr.to_le_bytes())?;
            sp -= 8;
            backend.mem_write(sp, &cb.to_le_bytes())?;
        }

        backend.reg_write(Arm64Reg::SP as u32, sp)?;
        // Return 0 so if list is empty X0 is 0; if non-empty, callbacks overwrite X0.
        Ok(SvcResult::Return(0))
    }
}

/// Register `dl_iterate_phdr` trampoline + SVC handler on `EmulatorCore`.
pub fn register_dl_iterate_phdr(
    core: &mut EmulatorCore,
    arch: Arch,
    loader: Rc<RefCell<AndroidElfLoader>>,
) -> Result<u64> {
    if arch == Arch::Arm32 {
        return core.register_svc(Box::new(DlErrorSvc));
    }
    const CODE_LEN: usize = 25 * 4;
    let stub = core.alloc_svc_code(CODE_LEN)?;
    let svc_num = core.register_svc_at(stub + 12, Box::new(DlIteratePhdrSvc::new(loader)));
    let svc_insn: u32 = 0xd400_0001 | ((svc_num & 0xffff) << 5);
    let insns: [u32; 25] = [
        0xd100_43ff, // 0x00: sub sp, sp, #0x10
        0xa900_7bfd, // 0x04: stp x29, x30, [sp]
        svc_insn,    // 0x08: svc #svc_num
        0xf940_03ed, // 0x0c: ldr x13, [sp]
        0x9100_23ff, // 0x10: add sp, sp, #8
        0xf100_01bf, // 0x14: cmp x13, #0
        0x5400_0200, // 0x18: b.eq 0x58
        0xf940_03e0, // 0x1c: ldr x0, [sp]
        0x9100_23ff, // 0x20: add sp, sp, #8
        0xf940_03e1, // 0x24: ldr x1, [sp]
        0x9100_23ff, // 0x28: add sp, sp, #8
        0xf940_03e2, // 0x2c: ldr x2, [sp]
        0x9100_23ff, // 0x30: add sp, sp, #8
        0xd63f_01a0, // 0x34: blr x13
        0x7100_001f, // 0x38: cmp w0, #0
        0x54ff_fe80, // 0x3c: b.eq 0x0c
        0xf940_03ed, // 0x40: ldr x13, [sp]
        0x9100_23ff, // 0x44: add sp, sp, #8
        0xf100_01bf, // 0x48: cmp x13, #0
        0x5400_0060, // 0x4c: b.eq 0x58
        0x9100_63ff, // 0x50: add sp, sp, #0x18
        0x17ff_fffb, // 0x54: b 0x40
        0xa940_7bfd, // 0x58: ldp x29, x30, [sp]
        0x9100_43ff, // 0x5c: add sp, sp, #0x10
        0xd65f_03c0, // 0x60: ret
    ];
    let mut bytes = Vec::with_capacity(CODE_LEN);
    for insn in insns {
        bytes.extend_from_slice(&insn.to_le_bytes());
    }
    core.backend_mut().mem_write(stub, &bytes)?;
    Ok(stub)
}

pub struct MallocSvc(pub Arch);
impl Svc for MallocSvc {
    fn name(&self) -> &str { "malloc" }
    fn handle(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager) -> Result<SvcResult> {
        let size = match self.0 {
            Arch::Arm64 => backend.reg_read(Arm64Reg::X0 as u32)? as usize,
            Arch::Arm32 => backend.reg_read(ArmReg::R0 as u32)? as usize,
        };
        let block = memory.malloc(backend, size.max(1), true)?;
        Ok(SvcResult::Return(block.addr))
    }
}

pub struct CallocSvc(pub Arch);
impl Svc for CallocSvc {
    fn name(&self) -> &str { "calloc" }
    fn handle(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager) -> Result<SvcResult> {
        let (nmemb, size) = match self.0 {
            Arch::Arm64 => (
                backend.reg_read(Arm64Reg::X0 as u32)? as usize,
                backend.reg_read(Arm64Reg::X1 as u32)? as usize,
            ),
            Arch::Arm32 => (
                backend.reg_read(ArmReg::R0 as u32)? as usize,
                backend.reg_read(ArmReg::R1 as u32)? as usize,
            ),
        };
        let total = nmemb.saturating_mul(size).max(1);
        let block = memory.malloc(backend, total, true)?;
        let zeros = vec![0u8; total];
        backend.mem_write(block.addr, &zeros)?;
        Ok(SvcResult::Return(block.addr))
    }
}

pub struct FreeSvc;
impl Svc for FreeSvc {
    fn name(&self) -> &str { "free" }
    fn handle(&mut self, _backend: &mut dyn Backend, _memory: &mut MemoryManager) -> Result<SvcResult> {
        Ok(SvcResult::Void)
    }
}

pub struct ReallocSvc(pub Arch);
impl Svc for ReallocSvc {
    fn name(&self) -> &str { "realloc" }
    fn handle(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager) -> Result<SvcResult> {
        let (ptr, size) = match self.0 {
            Arch::Arm64 => (
                backend.reg_read(Arm64Reg::X0 as u32)?,
                backend.reg_read(Arm64Reg::X1 as u32)? as usize,
            ),
            Arch::Arm32 => (
                backend.reg_read(ArmReg::R0 as u32)?,
                backend.reg_read(ArmReg::R1 as u32)? as usize,
            ),
        };
        if size == 0 {
            return Ok(SvcResult::Return(0));
        }
        let block = memory.malloc(backend, size, true)?;
        if ptr != 0 {
            let old_sz = memory.alloc_size(ptr).unwrap_or(size);
            let copy_len = old_sz.min(size);
            if copy_len > 0 {
                let mut tmp = vec![0u8; copy_len];
                if backend.mem_read(ptr, &mut tmp).is_ok() {
                    backend.mem_write(block.addr, &tmp)?;
                }
            }
        }
        Ok(SvcResult::Return(block.addr))
    }
}
