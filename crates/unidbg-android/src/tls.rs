use crate::elf_loader::{AndroidElfLoader, ElfLibraryFile};
use crate::module::LinuxModule;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use unidbg_api::arm::backend::{Arm64Reg, ArmReg, Backend, MemoryPerm};
use unidbg_api::arm::Arch;
use unidbg_api::emulator::{Emulator, EmulatorCore};
use unidbg_api::error::{Result, UnidbgError};
use unidbg_api::memory::{align_up, Memory, MemoryManager};
use unidbg_api::svc::{Svc, SvcResult};

pub const BIONIC_SDK_BAKLAVA: u32 = 36;
pub const BIONIC_LINKER_NAME: &str = "ld-android.so";

const TLS_SLOTS_COUNT: u64 = 8;
const PROGRAM_SEGMENT_ID: u32 = 1;

// Android 16 (Baklava / SDK 36) Bionic constants from BionicLinker.java
const SLOTS_BEFORE: u64 = 3 * 8;
const TLS_SLOT_BIONIC_TLS: i64 = -8;
const TLS_SLOT_DTV: i64 = 0;
const TLS_SLOT_THREAD_ID: i64 = 8;

const THREAD_SIZE: u64 = 0x338;
const THREAD_TID: u64 = 0x10;
const THREAD_CACHED_PID: u64 = 0x14;
const THREAD_ATTR_FLAGS: u64 = 0x18;
const THREAD_SHADOW_CALL_STACK: u64 = 0x88;
const THREAD_STACK_TOP: u64 = 0x90;
const THREAD_MMAP_BASE: u64 = 0xa8;
const THREAD_MMAP_SIZE: u64 = 0xb0;
const THREAD_MMAP_BASE_UNGUARDED: u64 = 0xb8;
const THREAD_MMAP_SIZE_UNGUARDED: u64 = 0xc0;
const THREAD_BIONIC_TLS: u64 = 0x2f8;
const THREAD_ERRNO: u64 = 0x300;
const THREAD_BIONIC_TCB: u64 = 0x308;
const PTHREAD_ATTR_FLAG_INHERIT: u32 = 4;

const BIONIC_TLS_SIZE: u64 = 0x2fa8;
const SHADOW_CALL_STACK_SIZE: u64 = 0x2000;

const GLOBALS_SIZE: u64 = 0x6e0;
const GLOBALS_AUXV: u64 = 0x418;
const GLOBALS_STATIC_TLS_LAYOUT: u64 = 0x450;
const GLOBALS_TLS_MODULES: u64 = 0x478;
const GLOBALS_TLS_MODULE_COUNT: u64 = 0x4c0;
const GLOBALS_TLS_MODULE_TABLE: u64 = 0x4d0;
const GLOBALS_INIT_PROGNAME: u64 = 0x630;
const GLOBALS_INIT_ENVIRON: u64 = 0x638;

const TLS_MODULE_SIZE: u64 = 0x40;
const TLS_DTV_GENERATION: u64 = 0x10;

pub const LINKER_BASE_ADDR: u64 = 0x1100_0000;
const PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP: u64 = 0x4000;
const JUMP_SIZE: usize = 16;

const LOADER_FUNCTIONS: [&str; 24] = [
    "dlopen",
    "android_dlopen_ext",
    "dlsym",
    "dlvsym",
    "dlclose",
    "dlerror",
    "dladdr",
    "dl_iterate_phdr",
    "cfi_fail",
    "shared_globals",
    "add_thread_local_dtor",
    "remove_thread_local_dtor",
    "android_get_application_target_sdk_version",
    "android_set_application_target_sdk_version",
    "android_get_LD_LIBRARY_PATH",
    "android_update_LD_LIBRARY_PATH",
    "android_dlwarning",
    "android_handle_signal",
    "android_init_anonymous_namespace",
    "android_create_namespace",
    "android_link_namespaces",
    "android_link_namespaces_all_libs",
    "android_get_exported_namespace",
    "android_set_16kb_appcompat_mode",
];

#[derive(Debug, Clone)]
pub struct TlsSegment {
    pub id: u32,
    pub image_addr: u64,
    pub image_size: usize,
    pub size: usize,
    pub alignment: u64,
    pub thread_offset: Option<u64>,
    pub is_program: bool,
}

impl TlsSegment {
    pub fn initialize(&self, backend: &mut dyn Backend, dest_addr: u64) -> Result<()> {
        if self.size > 0 {
            let zeros = vec![0u8; self.size];
            backend.mem_write(dest_addr, &zeros)?;
        }
        if self.image_size > 0 && self.image_addr != 0 {
            let mut img = vec![0u8; self.image_size];
            backend.mem_read(self.image_addr, &mut img)?;
            backend.mem_write(dest_addr, &img)?;
        }
        Ok(())
    }
}

/// Manages ELF `PT_TLS` segments and runtime TLS access (`ThreadLocals`).
pub struct ThreadLocals {
    arch: Arch,
    last_id: u32,
    segments: HashMap<u32, TlsSegment>,
    thread_segments: Vec<u32>,
    thread_size: u64,
    starting: bool,
    blocks: HashMap<u64, HashMap<u32, u64>>,
    descriptor_resolver: Option<u64>,
}

impl ThreadLocals {
    pub fn new(arch: Arch) -> Self {
        let ptr_sz = if arch == Arch::Arm64 { 8 } else { 4 };
        Self {
            arch,
            last_id: PROGRAM_SEGMENT_ID,
            segments: HashMap::new(),
            thread_segments: Vec::new(),
            thread_size: TLS_SLOTS_COUNT * ptr_sz,
            starting: true,
            blocks: HashMap::new(),
            descriptor_resolver: None,
        }
    }

    pub fn set_descriptor_resolver(&mut self, addr: u64) {
        self.descriptor_resolver = Some(addr);
    }

    pub fn descriptor_resolver(&self) -> Option<u64> {
        self.descriptor_resolver
    }

    pub fn add_segment(
        &mut self,
        is_program: bool,
        image_addr: u64,
        image_size: usize,
        size: usize,
        alignment: u64,
    ) -> u32 {
        let id = if is_program {
            PROGRAM_SEGMENT_ID
        } else {
            self.last_id += 1;
            self.last_id
        };
        let align = alignment.max(1);
        let thread_offset = if is_program {
            let ptr_sz = if self.arch == Arch::Arm64 { 8 } else { 4 };
            let min_off = align_up(2 * ptr_sz, align);
            let off = min_off.max(TLS_SLOTS_COUNT * ptr_sz);
            self.thread_size = self.thread_size.max(off + size as u64);
            if !self.thread_segments.contains(&id) {
                self.thread_segments.push(id);
            }
            Some(off)
        } else {
            None
        };
        self.segments.insert(
            id,
            TlsSegment {
                id,
                image_addr,
                image_size,
                size,
                alignment: align,
                thread_offset,
                is_program,
            },
        );
        id
    }

    pub fn get_or_assign_thread_offset(&mut self, id: u32) -> Result<u64> {
        let Some(seg) = self.segments.get(&id) else {
            return Err(UnidbgError::ElfLoad(format!("missing TLS segment id={id}")));
        };
        if let Some(off) = seg.thread_offset {
            return Ok(off);
        }
        if !self.starting {
            return Err(UnidbgError::ElfLoad(format!(
                "dlopen library segment {id} cannot use static TLS after main thread start"
            )));
        }
        let off = align_up(self.thread_size, seg.alignment);
        let size = seg.size as u64;
        self.thread_size = off + size;
        if let Some(seg_mut) = self.segments.get_mut(&id) {
            seg_mut.thread_offset = Some(off);
        }
        self.thread_segments.push(id);
        Ok(off)
    }

    pub fn get_address(
        &mut self,
        backend: &mut dyn Backend,
        memory: &mut MemoryManager,
        seg_id: u32,
        offset: u64,
    ) -> Result<u64> {
        let thread_ptr = match self.arch {
            Arch::Arm64 => backend.reg_read(Arm64Reg::TpidrEl0 as u32)?,
            Arch::Arm32 => backend.reg_read(ArmReg::C13C0_3 as u32)?,
        };
        let Some(seg) = self.segments.get(&seg_id).cloned() else {
            return Err(UnidbgError::ElfLoad(format!("missing TLS segment id={seg_id}")));
        };
        if let Some(off) = seg.thread_offset {
            return Ok(thread_ptr + off + offset);
        }
        let thread_map = self.blocks.entry(thread_ptr).or_default();
        if let Some(&block_addr) = thread_map.get(&seg_id) {
            return Ok(block_addr + offset);
        }
        let block_addr = memory.mmap(backend, 0, seg.size.max(1), MemoryPerm::READ | MemoryPerm::WRITE)?;
        seg.initialize(backend, block_addr)?;
        thread_map.insert(seg_id, block_addr);
        Ok(block_addr + offset)
    }

    pub fn static_segments(&self) -> Vec<TlsSegment> {
        self.thread_segments
            .iter()
            .filter_map(|id| self.segments.get(id).cloned())
            .collect()
    }

    pub fn thread_size(&self) -> u64 {
        self.thread_size
    }

    pub fn mark_started(&mut self) {
        self.starting = false;
    }

    pub fn is_started(&self) -> bool {
        !self.starting
    }
}

/// SVC for AArch64 `TLSDESC` resolver (`x0 = pointer to descriptor`).
pub struct TlsDescResolverSvc {
    tls: Rc<RefCell<ThreadLocals>>,
}

impl TlsDescResolverSvc {
    pub fn new(tls: Rc<RefCell<ThreadLocals>>) -> Self {
        Self { tls }
    }
}

impl Svc for TlsDescResolverSvc {
    fn name(&self) -> &str {
        "tlsdesc_resolver"
    }

    fn handle(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager) -> Result<SvcResult> {
        let desc_addr = backend.reg_read(Arm64Reg::X0 as u32)?;
        let mut buf = [0u8; 8];
        backend.mem_read(desc_addr + 8, &mut buf)?;
        let arg = u64::from_le_bytes(buf);
        let seg_id = (arg >> 32) as u32;
        let offset = (arg & 0xffff_ffff) as i32 as i64;
        let tp = backend.reg_read(Arm64Reg::TpidrEl0 as u32)?;
        let res = if seg_id == 0 {
            offset as u64
        } else {
            let var_addr = self.tls.borrow_mut().get_address(backend, memory, seg_id, 0)?;
            ((var_addr as i64 + offset) - tp as i64) as u64
        };
        Ok(SvcResult::Return(res))
    }
}

struct SharedGlobalsSvc(Rc<Cell<u64>>);
impl Svc for SharedGlobalsSvc {
    fn name(&self) -> &str {
        "__loader_shared_globals"
    }
    fn handle(&mut self, _: &mut dyn Backend, _: &mut MemoryManager) -> Result<SvcResult> {
        Ok(SvcResult::Return(self.0.get()))
    }
}

struct TargetSdkSvc(Rc<Cell<u32>>);
impl Svc for TargetSdkSvc {
    fn name(&self) -> &str {
        "__loader_android_get_application_target_sdk_version"
    }
    fn handle(&mut self, _: &mut dyn Backend, _: &mut MemoryManager) -> Result<SvcResult> {
        Ok(SvcResult::Return(self.0.get() as u64))
    }
}

struct SetTargetSdkSvc(Rc<Cell<u32>>);
impl Svc for SetTargetSdkSvc {
    fn name(&self) -> &str {
        "__loader_android_set_application_target_sdk_version"
    }
    fn handle(&mut self, backend: &mut dyn Backend, _: &mut MemoryManager) -> Result<SvcResult> {
        let sdk = backend.reg_read(Arm64Reg::X0 as u32)? as u32;
        self.0.set(sdk);
        Ok(SvcResult::Return(0))
    }
}

struct EmptyWriteSvc(&'static str);
impl Svc for EmptyWriteSvc {
    fn name(&self) -> &str {
        self.0
    }
    fn handle(&mut self, backend: &mut dyn Backend, _: &mut MemoryManager) -> Result<SvcResult> {
        let buf = backend.reg_read(Arm64Reg::X0 as u32)?;
        if buf != 0 {
            let _ = backend.mem_write(buf, &[0u8]);
        }
        Ok(SvcResult::Return(0))
    }
}

struct LinkerStubSvc(&'static str, u64);
impl Svc for LinkerStubSvc {
    fn name(&self) -> &str {
        self.0
    }
    fn handle(&mut self, _: &mut dyn Backend, _: &mut MemoryManager) -> Result<SvcResult> {
        Ok(SvcResult::Return(self.1))
    }
}

/// Emulated Android 16 (`sdk36`) `linker64` / `ld-android.so` runtime bridge (`BionicLinker`).
pub struct BionicLinker {
    linker_module: LinuxModule,
    globals_addr: Rc<Cell<u64>>,
    target_sdk: Rc<Cell<u32>>,
    main_started: bool,
}

impl BionicLinker {
    /// Load `linker64` at `0x1100_0000`, register `ld-android.so` alias, and patch `__loader_*`.
    pub fn initialize(
        core: &mut EmulatorCore,
        loader: &Rc<RefCell<AndroidElfLoader>>,
        linker64_path: PathBuf,
        hook_addrs: &HashMap<&'static str, u64>,
    ) -> Result<Self> {
        let linker_file = ElfLibraryFile::new(linker64_path, Vec::new());
        let linker_module = {
            let (backend, memory) = core.parts_mut();
            loader.borrow_mut().load_at(
                &linker_file,
                backend,
                memory,
                false,
                Some(LINKER_BASE_ADDR),
            )?
        };
        loader
            .borrow_mut()
            .register_module_alias(BIONIC_LINKER_NAME, &linker_module.name);

        let globals_addr = Rc::new(Cell::new(0u64));
        let target_sdk = Rc::new(Cell::new(BIONIC_SDK_BAKLAVA));

        // Find the EXEC region of linker64 so we can place branch trampolines at its tail
        let exec_region = core
            .memory()
            .memory_maps()
            .into_iter()
            .find(|m| {
                m.base >= linker_module.base
                    && m.base < linker_module.base + linker_module.size as u64
                    && m.perm.contains(MemoryPerm::EXEC)
            })
            .ok_or_else(|| UnidbgError::ElfLoad("linker64 missing EXEC segment".into()))?;

        let exec_end = exec_region.base + exec_region.size as u64;
        let mut jump_cursor = exec_end - (LOADER_FUNCTIONS.len() * JUMP_SIZE) as u64;

        // Register custom __loader_* SVCs
        let shared_globals_svc = core.register_svc(Box::new(SharedGlobalsSvc(globals_addr.clone())))?;
        let get_sdk_svc = core.register_svc(Box::new(TargetSdkSvc(target_sdk.clone())))?;
        let set_sdk_svc = core.register_svc(Box::new(SetTargetSdkSvc(target_sdk.clone())))?;
        let get_ld_path_svc =
            core.register_svc(Box::new(EmptyWriteSvc("__loader_android_get_LD_LIBRARY_PATH")))?;
        let ret0_svc = core.register_svc(Box::new(LinkerStubSvc("__loader_ret0", 0)))?;
        let ret1_svc = core.register_svc(Box::new(LinkerStubSvc("__loader_ret1", 1)))?;

        // Make EXEC region temporarily RWX while patching trampolines
        core.mprotect(
            exec_region.base,
            exec_region.size,
            MemoryPerm::READ | MemoryPerm::WRITE | MemoryPerm::EXEC,
        )?;

        for &func in &LOADER_FUNCTIONS {
            let svc_addr = match func {
                "shared_globals" => shared_globals_svc,
                "android_get_application_target_sdk_version" => get_sdk_svc,
                "android_set_application_target_sdk_version" => set_sdk_svc,
                "android_get_LD_LIBRARY_PATH" => get_ld_path_svc,
                "android_link_namespaces" => ret1_svc,
                "dlopen" | "dlsym" | "dladdr" | "dlerror" | "dlclose" | "dl_iterate_phdr" => {
                    hook_addrs.get(func).copied().unwrap_or(ret0_svc)
                }
                _ => ret0_svc,
            };

            let sym_name = format!("__loader_{func}");
            if let Some(entry_addr) = linker_module.find_symbol_addr(&sym_name) {
                // Write `ldr x17, #8; br x17; .quad svc_addr` at jump_cursor
                let b = core.backend_mut();
                b.mem_write(jump_cursor, &0x5800_0051u32.to_le_bytes())?;
                b.mem_write(jump_cursor + 4, &0xd61f_0220u32.to_le_bytes())?;
                b.mem_write(jump_cursor + 8, &svc_addr.to_le_bytes())?;

                // Write `b jump_cursor` at __loader_<func>
                let delta = ((jump_cursor as i64 - entry_addr as i64) >> 2) as i32;
                let branch = 0x1400_0000u32 | ((delta as u32) & 0x03ff_ffff);
                b.mem_write(entry_addr, &branch.to_le_bytes())?;

                // Ensure any direct lookup via hooked_symbols also sees the patched entry
                loader.borrow_mut().register_hook_symbol(sym_name, svc_addr);
                jump_cursor += JUMP_SIZE as u64;
            }
        }

        core.mprotect(
            exec_region.base,
            exec_region.size,
            MemoryPerm::READ | MemoryPerm::EXEC,
        )?;

        Ok(Self {
            linker_module,
            globals_addr,
            target_sdk,
            main_started: false,
        })
    }

    pub fn base(&self) -> u64 {
        self.linker_module.base
    }

    pub fn target_sdk(&self) -> u32 {
        self.target_sdk.get()
    }

    pub fn is_main_started(&self) -> bool {
        self.main_started
    }

    /// Initialize Android 16 Bionic `libc_shared_globals`, `pthread_internal_t`, `bionic_tls`,
    /// static TLS blocks, `TPIDR_EL0`, and `X18` (ShadowCallStack) before running constructors.
    pub fn start_main_thread(
        &mut self,
        core: &mut EmulatorCore,
        tls: &mut ThreadLocals,
        arguments_ptr: u64,
    ) -> Result<u64> {
        if self.main_started {
            return core.backend().reg_read(Arm64Reg::TpidrEl0 as u32);
        }
        self.main_started = true;
        tls.mark_started();

        let segments = tls.static_segments();
        let thread_end = tls.thread_size();
        let mut alignment = 16u64;
        for seg in &segments {
            alignment = alignment.max(seg.alignment);
        }

        let pointer_offset = align_up(SLOTS_BEFORE, alignment);
        let bionic_tls_offset = align_up(pointer_offset + thread_end, 16);
        let total_tls_size = align_up(bionic_tls_offset + BIONIC_TLS_SIZE, alignment) as usize;
        let static_tls = core.mmap(0, total_tls_size, MemoryPerm::READ | MemoryPerm::WRITE)?;
        let thread_pointer = static_tls + pointer_offset;

        let block_size = (SHADOW_CALL_STACK_SIZE * 2
            + GLOBALS_SIZE
            + THREAD_SIZE
            + TLS_DTV_GENERATION
            + 8
            + TLS_MODULE_SIZE * (segments.len() as u64)) as usize;
        let block = core.mmap(0, block_size, MemoryPerm::READ | MemoryPerm::WRITE)?;
        let shadow_call_stack = align_up(block, SHADOW_CALL_STACK_SIZE);
        let globals = shadow_call_stack + SHADOW_CALL_STACK_SIZE;
        let thread = globals + GLOBALS_SIZE;
        let dtv = thread + THREAD_SIZE;
        let modules = dtv + TLS_DTV_GENERATION + 8;

        self.globals_addr.set(globals);

        let pid = core.pid();
        let read_u64 = |b: &dyn Backend, addr: u64| -> Result<u64> {
            let mut bytes = [0u8; 8];
            b.mem_read(addr, &mut bytes)?;
            Ok(u64::from_le_bytes(bytes))
        };

        let argv_ptr = read_u64(core.backend(), arguments_ptr + 8)?;
        let environ_ptr = read_u64(core.backend(), arguments_ptr + 16)?;
        let auxv_ptr = read_u64(core.backend(), arguments_ptr + 24)?;
        let progname_ptr = read_u64(core.backend(), argv_ptr)?;

        {
            let b = core.backend_mut();
            // Zero-init key blocks (already zeroed on mmap, write explicit fields)
            b.mem_write(globals + GLOBALS_AUXV, &auxv_ptr.to_le_bytes())?;
            b.mem_write(globals + GLOBALS_INIT_PROGNAME, &progname_ptr.to_le_bytes())?;
            b.mem_write(globals + GLOBALS_INIT_ENVIRON, &environ_ptr.to_le_bytes())?;

            let mut program_offset = u64::MAX; // SIZE_MAX when no program TLS
            for (i, seg) in segments.iter().enumerate() {
                let Some(toff) = seg.thread_offset else {
                    continue;
                };
                let mod_addr = modules + (i as u64) * TLS_MODULE_SIZE;
                b.mem_write(mod_addr, &(seg.size as u64).to_le_bytes())?;
                b.mem_write(mod_addr + 8, &seg.alignment.to_le_bytes())?;
                b.mem_write(mod_addr + 24, &seg.image_addr.to_le_bytes())?;
                b.mem_write(mod_addr + 32, &(seg.image_size as u64).to_le_bytes())?;
                b.mem_write(mod_addr + 40, &(pointer_offset + toff).to_le_bytes())?;
                b.mem_write(mod_addr + 48, &((i as u64) + 2).to_le_bytes())?;
                if seg.is_program {
                    program_offset = pointer_offset + toff;
                }
            }

            let layout = globals + GLOBALS_STATIC_TLS_LAYOUT;
            b.mem_write(layout, &(total_tls_size as u64).to_le_bytes())?;
            b.mem_write(layout + 8, &alignment.to_le_bytes())?;
            b.mem_write(layout + 16, &(pointer_offset - SLOTS_BEFORE).to_le_bytes())?;
            b.mem_write(layout + 24, &bionic_tls_offset.to_le_bytes())?;
            b.mem_write(layout + 32, &program_offset.to_le_bytes())?;

            b.mem_write(globals + GLOBALS_TLS_MODULES, &((segments.len() as u64) + 1).to_le_bytes())?;
            b.mem_write(globals + GLOBALS_TLS_MODULE_COUNT, &(segments.len() as u64).to_le_bytes())?;
            b.mem_write(
                globals + GLOBALS_TLS_MODULE_COUNT + 8,
                &(segments.len() as u64).to_le_bytes(),
            )?;
            b.mem_write(globals + GLOBALS_TLS_MODULE_TABLE, &modules.to_le_bytes())?;

            let bionic_tls = static_tls + bionic_tls_offset;
            b.mem_write(thread + THREAD_TID, &pid.to_le_bytes())?;
            b.mem_write(thread + THREAD_CACHED_PID, &pid.to_le_bytes())?;
            b.mem_write(thread + THREAD_ATTR_FLAGS, &PTHREAD_ATTR_FLAG_INHERIT.to_le_bytes())?;
            b.mem_write(thread + THREAD_SHADOW_CALL_STACK, &shadow_call_stack.to_le_bytes())?;
            b.mem_write(thread + THREAD_STACK_TOP, &arguments_ptr.to_le_bytes())?;
            b.mem_write(thread + THREAD_MMAP_BASE, &static_tls.to_le_bytes())?;
            b.mem_write(thread + THREAD_MMAP_SIZE, &(total_tls_size as u64).to_le_bytes())?;
            b.mem_write(thread + THREAD_MMAP_BASE_UNGUARDED, &static_tls.to_le_bytes())?;
            b.mem_write(
                thread + THREAD_MMAP_SIZE_UNGUARDED,
                &(total_tls_size as u64).to_le_bytes(),
            )?;
            b.mem_write(thread + THREAD_BIONIC_TLS, &bionic_tls.to_le_bytes())?;
            b.mem_write(
                thread + THREAD_BIONIC_TCB,
                &(thread_pointer - SLOTS_BEFORE).to_le_bytes(),
            )?;

            // Thread pointer slots
            b.mem_write(
                (thread_pointer as i64 + TLS_SLOT_BIONIC_TLS) as u64,
                &bionic_tls.to_le_bytes(),
            )?;
            b.mem_write(
                (thread_pointer as i64 + TLS_SLOT_DTV) as u64,
                &(dtv + TLS_DTV_GENERATION).to_le_bytes(),
            )?;
            b.mem_write(
                (thread_pointer as i64 + TLS_SLOT_THREAD_ID) as u64,
                &thread.to_le_bytes(),
            )?;

            for seg in &segments {
                if let Some(toff) = seg.thread_offset {
                    seg.initialize(b, thread_pointer + toff)?;
                }
            }

            b.reg_write(Arm64Reg::X18 as u32, shadow_call_stack)?;
            b.reg_write(Arm64Reg::TpidrEl0 as u32, thread_pointer)?;
        }

        // Write `thread + THREAD_ERRNO` check
        let _ = THREAD_ERRNO;
        Ok(thread_pointer)
    }

    /// Update `globals->auxv` when `call_entry` pushes a program `auxv` block onto the stack.
    pub fn update_auxv_ptr(&self, backend: &mut dyn Backend, auxv_ptr: u64) -> Result<()> {
        let g = self.globals_addr.get();
        if g != 0 {
            backend.mem_write(g + GLOBALS_AUXV, &auxv_ptr.to_le_bytes())?;
        }
        Ok(())
    }

    /// Reset `libc.so` `_ZL12g_exit_mutex` after `exit()`/`exit_group()` so subsequent calls do not hang.
    pub fn on_exit(&self, loader: &AndroidElfLoader, backend: &mut dyn Backend) {
        if let Some(libc) = loader.find_module("libc.so") {
            if let Some(mutex_addr) = libc.find_symbol_addr("_ZL12g_exit_mutex") {
                let _ = backend.mem_write(
                    mutex_addr,
                    &PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP.to_le_bytes(),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::emulator::AndroidEmulatorBuilder;
    use crate::resolver::AndroidResolver;
    use std::path::Path;
    use unidbg_api::arm::backend::Arm64Reg;
    use unidbg_api::arm::{Arch, ArmMode};
    use unidbg_api::emulator::Emulator;
    use unidbg_unicorn2::unicorn_backend::UnicornBackend;

    #[test]
    fn sdk36_busybox_runs_echo() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let res_dir = root.join("unidbg/unidbg-android/src/main/resources/android");
        let busybox = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/busybox");
        let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());

        let mut emu = AndroidEmulatorBuilder::for_64_bit()
            .resolver(AndroidResolver::new(36, Arch::Arm64, res_dir))
            .build(backend)
            .unwrap();
        let module = emu.load_library(busybox, true).unwrap();
        let res = emu.call_entry(&module, &["echo", "hello-sdk36"]);
        if let Err(ref e) = res {
            let b = emu.core().backend();
            let pc = b.reg_read(Arm64Reg::PC as u32).unwrap_or(0);
            let lr = b.reg_read(Arm64Reg::X30 as u32).unwrap_or(0);
            let sp = b.reg_read(Arm64Reg::SP as u32).unwrap_or(0);
            let x0 = b.reg_read(Arm64Reg::X0 as u32).unwrap_or(0);
            let x1 = b.reg_read(Arm64Reg::X1 as u32).unwrap_or(0);
            let x18 = b.reg_read(Arm64Reg::X18 as u32).unwrap_or(0);
            let tp = b.reg_read(Arm64Reg::TpidrEl0 as u32).unwrap_or(0);
            let loader = emu.loader().borrow();
            let pc_mod = loader.find_module_by_address(pc).map(|m| (m.name.clone(), pc - m.base));
            let lr_mod = loader.find_module_by_address(lr).map(|m| (m.name.clone(), lr - m.base));
            eprintln!("ERR={e}\nPC={pc:#x} ({pc_mod:?}) LR={lr:#x} ({lr_mod:?}) SP={sp:#x} X0={x0:#x} X1={x1:#x} X18={x18:#x} TP={tp:#x}");
            for m in loader.modules() {
                eprintln!("MOD {} base={:#x} end={:#x}", m.name, m.base, m.base + m.size as u64);
            }
        }
        let code = res.unwrap();
        assert_eq!(code, 0);
        assert_eq!(emu.fs().borrow().stdout.as_string(), "hello-sdk36\n");
    }
}
