use crate::elf_loader::AndroidElfLoader;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use unidbg_api::arm::backend::{Arm64Reg, ArmReg, Backend, MemoryPerm};
use unidbg_api::arm::Arch;
use unidbg_api::emulator::EmulatorCore;
use unidbg_api::error::Result;
use unidbg_api::memory::MemoryManager;
use unidbg_api::pointer::UnidbgPointer;
use unidbg_api::svc::{Svc, SvcResult};

/// Provides Android system properties (`__system_property_get` / `find` / `read`).
#[derive(Clone)]
pub struct SystemPropertyProvider {
    props: HashMap<String, String>,
}

impl SystemPropertyProvider {
    pub fn with_defaults(sdk: u32) -> Self {
        let mut props = HashMap::new();
        props.insert("ro.build.version.sdk".into(), sdk.to_string());
        props.insert("ro.build.version.release".into(), "6.0.1".into());
        props.insert("ro.product.model".into(), "Pixel".into());
        props.insert("ro.product.brand".into(), "google".into());
        props.insert("ro.product.manufacturer".into(), "Google".into());
        Self { props }
    }

    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.props.insert(key.into(), value.into());
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.props.get(key).map(|s| s.as_str())
    }
}

pub struct SystemPropertyGetSvc {
    arch: Arch,
    provider: SystemPropertyProvider,
}

impl SystemPropertyGetSvc {
    pub fn new(arch: Arch, provider: SystemPropertyProvider) -> Self {
        Self { arch, provider }
    }
}

impl Svc for SystemPropertyGetSvc {
    fn name(&self) -> &str {
        "__system_property_get"
    }

    fn handle(&mut self, backend: &mut dyn Backend, _memory: &mut MemoryManager) -> Result<SvcResult> {
        let ptr_sz = if self.arch == Arch::Arm64 { 8 } else { 4 };
        let (key_addr, val_addr) = match self.arch {
            Arch::Arm64 => (
                backend.reg_read(Arm64Reg::X0 as u32)?,
                backend.reg_read(Arm64Reg::X1 as u32)?,
            ),
            Arch::Arm32 => (
                backend.reg_read(ArmReg::R0 as u32)?,
                backend.reg_read(ArmReg::R1 as u32)?,
            ),
        };
        let key = UnidbgPointer::new(key_addr, ptr_sz).read_cstr(backend)?;
        let len = if let Some(val) = self.provider.get(&key) {
            UnidbgPointer::new(val_addr, ptr_sz).write_cstr(backend, val)?;
            val.len() as u64
        } else {
            UnidbgPointer::new(val_addr, ptr_sz).write_u8(backend, 0)?;
            0
        };
        Ok(SvcResult::Return(len))
    }
}

struct PropInfoStore {
    provider: SystemPropertyProvider,
    base_addr: u64,
    next_offset: u64,
    by_name: HashMap<String, u64>,
    by_addr: HashMap<u64, (String, String)>,
}

/// Hook for Bionic `__system_property_find(const char *name) -> const prop_info *`.
pub struct SystemPropertyFindSvc {
    arch: Arch,
    store: Rc<RefCell<PropInfoStore>>,
}

impl Svc for SystemPropertyFindSvc {
    fn name(&self) -> &str {
        "__system_property_find"
    }

    fn handle(&mut self, backend: &mut dyn Backend, _memory: &mut MemoryManager) -> Result<SvcResult> {
        let ptr_sz = if self.arch == Arch::Arm64 { 8 } else { 4 };
        let name_addr = match self.arch {
            Arch::Arm64 => backend.reg_read(Arm64Reg::X0 as u32)?,
            Arch::Arm32 => backend.reg_read(ArmReg::R0 as u32)?,
        };
        if name_addr == 0 {
            return Ok(SvcResult::Return(0));
        }
        let name = UnidbgPointer::new(name_addr, ptr_sz).read_cstr(backend)?;
        let mut store = self.store.borrow_mut();
        if let Some(&addr) = store.by_name.get(&name) {
            return Ok(SvcResult::Return(addr));
        }
        let Some(val) = store.provider.get(&name).map(str::to_string) else {
            return Ok(SvcResult::Return(0));
        };
        if store.next_offset + 0x100 > 0x4000 {
            return Ok(SvcResult::Return(0));
        }
        let addr = store.base_addr + store.next_offset;
        store.next_offset += 0x100;
        let _ = UnidbgPointer::new(addr + 4, ptr_sz).write_cstr(backend, &val);
        store.by_name.insert(name.clone(), addr);
        store.by_addr.insert(addr, (name, val));
        Ok(SvcResult::Return(addr))
    }
}

/// Hook for Bionic `__system_property_read(const prop_info *pi, char *name, char *value) -> int`.
pub struct SystemPropertyReadSvc {
    arch: Arch,
    store: Rc<RefCell<PropInfoStore>>,
}

impl Svc for SystemPropertyReadSvc {
    fn name(&self) -> &str {
        "__system_property_read"
    }

    fn handle(&mut self, backend: &mut dyn Backend, _memory: &mut MemoryManager) -> Result<SvcResult> {
        let ptr_sz = if self.arch == Arch::Arm64 { 8 } else { 4 };
        let (pi_addr, name_out, val_out) = match self.arch {
            Arch::Arm64 => (
                backend.reg_read(Arm64Reg::X0 as u32)?,
                backend.reg_read(Arm64Reg::X1 as u32)?,
                backend.reg_read(Arm64Reg::X2 as u32)?,
            ),
            Arch::Arm32 => (
                backend.reg_read(ArmReg::R0 as u32)?,
                backend.reg_read(ArmReg::R1 as u32)?,
                backend.reg_read(ArmReg::R2 as u32)?,
            ),
        };
        let store = self.store.borrow();
        if let Some((name, val)) = store.by_addr.get(&pi_addr) {
            if name_out != 0 {
                UnidbgPointer::new(name_out, ptr_sz).write_cstr(backend, name)?;
            }
            if val_out != 0 {
                UnidbgPointer::new(val_out, ptr_sz).write_cstr(backend, val)?;
            }
            return Ok(SvcResult::Return(val.len() as u64));
        }
        if val_out != 0 {
            UnidbgPointer::new(val_out, ptr_sz).write_u8(backend, 0)?;
        }
        Ok(SvcResult::Return(0))
    }
}

/// Registers `__system_property_find` and `__system_property_read` against `provider`.
pub fn register_system_property_find_read(
    core: &mut EmulatorCore,
    loader: &mut AndroidElfLoader,
    arch: Arch,
    provider: SystemPropertyProvider,
) -> Result<(u64, u64)> {
    let base_addr = core.mmap(0, 0x4000, MemoryPerm::READ | MemoryPerm::WRITE)?;
    let store = Rc::new(RefCell::new(PropInfoStore {
        provider,
        base_addr,
        next_offset: 0,
        by_name: HashMap::new(),
        by_addr: HashMap::new(),
    }));
    let find_addr = core.register_svc(Box::new(SystemPropertyFindSvc {
        arch,
        store: store.clone(),
    }))?;
    let read_addr = core.register_svc(Box::new(SystemPropertyReadSvc { arch, store }))?;
    loader.register_hook_symbol("__system_property_find", find_addr);
    loader.register_hook_symbol("__system_property_read", read_addr);
    Ok((find_addr, read_addr))
}
