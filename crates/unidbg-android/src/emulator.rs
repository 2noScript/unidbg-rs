use crate::elf_loader::{AndroidElfLoader, ElfLibraryFile};
use crate::fs::LinuxFileSystem;
use crate::ld::{
    register_dl_iterate_phdr, CallocSvc, DlAddrSvc, DlCloseSvc, DlErrorSvc, DlOpenSvc, DlSymSvc,
    FreeSvc, MallocSvc, ReallocSvc,
};
use crate::module::LinuxModule;
use crate::resolver::AndroidResolver;
use crate::syscall::{AndroidSyscallHandler, ClonedThread, TaskWait};
use crate::system_property::{
    register_system_property_find_read, SystemPropertyGetSvc, SystemPropertyProvider,
};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};
use unidbg_api::arm::backend::{Arm64Reg, ArmReg, Backend, BackendContext, MemoryPerm};
use unidbg_api::arm::{Arch, ArmMode};
use unidbg_api::emulator::{Emulator, EmulatorCore, Family};
use unidbg_api::error::{Result, UnidbgError};
use unidbg_api::pointer::UnidbgPointer;
use unidbg_api::spi::LibraryFile;

struct ManagedTask {
    fn_addr: u64,
    arg: u64,
    ctid: u64,
    tls: u64,
    context: Option<Box<dyn BackendContext>>,
    wait: Option<TaskWait>,
    pending_x0: Option<u64>,
    finished: bool,
}

/// High-level Android emulator (`AndroidEmulator` + `AndroidEmulatorBuilder`).
pub struct AndroidEmulator {
    core: EmulatorCore,
    loader: Rc<RefCell<AndroidElfLoader>>,
    fs: Rc<RefCell<LinuxFileSystem>>,
    resolver: Option<AndroidResolver>,
    sys_props: SystemPropertyProvider,
    lr_stop_addr: u64,
    initialized_modules: HashSet<String>,
    pending_threads: Rc<RefCell<Vec<ClonedThread>>>,
    in_spawned_thread: Rc<RefCell<bool>>,
    pending_wait: Rc<RefCell<Option<TaskWait>>>,
    futex_wakes: Rc<RefCell<HashMap<u64, u32>>>,
    thread_deadline: Rc<RefCell<Option<Instant>>>,
    managed_tasks: Vec<ManagedTask>,
}

impl AndroidEmulator {
    pub fn builder(arch: Arch) -> AndroidEmulatorBuilder {
        AndroidEmulatorBuilder::new(arch)
    }

    pub fn from_parts(
        arch: Arch,
        proc_name: impl Into<String>,
        root_dir: Option<PathBuf>,
        resolver: Option<AndroidResolver>,
        backend: Box<dyn Backend>,
        sys_props: SystemPropertyProvider,
    ) -> Result<Self> {
        let name = proc_name.into();
        let family = match arch {
            Arch::Arm32 => Family::Android32,
            Arch::Arm64 => Family::Android64,
        };
        let mode = match arch {
            Arch::Arm32 => ArmMode::Arm32,
            Arch::Arm64 => ArmMode::Arm64,
        };
        let mut core = EmulatorCore::new(family, mode, name.clone(), backend)?;
        let fs = Rc::new(RefCell::new(LinuxFileSystem::new(root_dir, name.clone())));
        let pending_threads = Rc::new(RefCell::new(Vec::new()));
        let in_spawned_thread = Rc::new(RefCell::new(false));
        let pending_wait = Rc::new(RefCell::new(None));
        let futex_wakes = Rc::new(RefCell::new(HashMap::new()));
        let thread_deadline = Rc::new(RefCell::new(None));
        let syscall_handler = AndroidSyscallHandler::with_scheduler_state(
            arch,
            fs.clone(),
            core.pid(),
            pending_threads.clone(),
            in_spawned_thread.clone(),
            pending_wait.clone(),
            futex_wakes.clone(),
            thread_deadline.clone(),
        );
        core.set_syscall_handler(Box::new(syscall_handler));

        let loader = Rc::new(RefCell::new(AndroidElfLoader::new(arch)));

        let search_dirs = resolver
            .as_ref()
            .map(|r| r.search_dirs().to_vec())
            .unwrap_or_default();

        // Register virtual linker & system property SVC hooks
        let dlsym_addr = core.register_svc(Box::new(DlSymSvc::new(arch, loader.clone())))?;
        let dlopen_addr = core.register_svc(Box::new(DlOpenSvc::with_search_dirs(
            arch,
            loader.clone(),
            search_dirs,
        )))?;
        let dladdr_addr = core.register_svc(Box::new(DlAddrSvc::new(arch, loader.clone())))?;
        let dlerror_addr = core.register_svc(Box::new(DlErrorSvc))?;
        let dlclose_addr = core.register_svc(Box::new(DlCloseSvc))?;
        let dl_iterate_phdr_addr = register_dl_iterate_phdr(&mut core, arch, loader.clone())?;
        let prop_get_addr =
            core.register_svc(Box::new(SystemPropertyGetSvc::new(arch, sys_props.clone())))?;
        let (prop_find_addr, prop_read_addr) = {
            let mut l = loader.borrow_mut();
            register_system_property_find_read(&mut core, &mut l, arch, sys_props.clone())?
        };
        let malloc_addr = core.register_svc(Box::new(MallocSvc(arch)))?;
        let calloc_addr = core.register_svc(Box::new(CallocSvc(arch)))?;
        let free_addr = core.register_svc(Box::new(FreeSvc))?;
        let realloc_addr = core.register_svc(Box::new(ReallocSvc(arch)))?;

        {
            let mut l = loader.borrow_mut();
            l.register_hook_symbol("dlsym", dlsym_addr);
            l.register_hook_symbol("dlopen", dlopen_addr);
            l.register_hook_symbol("dladdr", dladdr_addr);
            l.register_hook_symbol("dlerror", dlerror_addr);
            l.register_hook_symbol("dlclose", dlclose_addr);
            l.register_hook_symbol("dl_iterate_phdr", dl_iterate_phdr_addr);
            l.register_hook_symbol("__system_property_get", prop_get_addr);
            l.register_hook_symbol("__system_property_find", prop_find_addr);
            l.register_hook_symbol("__system_property_read", prop_read_addr);
            l.register_hook_symbol("malloc", malloc_addr);
            l.register_hook_symbol("calloc", calloc_addr);
            l.register_hook_symbol("free", free_addr);
            l.register_hook_symbol("realloc", realloc_addr);
        }

        // Dedicated LR stop address so `call_function` returns cleanly
        let lr_stop_addr = core.mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::EXEC)?;

        // Map a 12 KiB TLS + preinit page (bionic libc reads TPIDR_EL0 / C13_C0_3)
        let tls_addr = core.mmap(0, 0x3000, MemoryPerm::READ | MemoryPerm::WRITE)?;
        let tls_base = tls_addr + 0x200;
        let pthread_ptr = tls_base + 0x200;
        let pid = core.pid();

        // Build KernelArgumentBlock for TLS_SLOT_BIONIC_PREINIT:
        // struct KernelArgumentBlock { uintptr_t argc; char** argv; char** envp; ElfW(auxv_t)* auxv; }
        let prog_name_ptr = tls_addr + 0x2000;
        let mut prog_bytes = name.as_bytes().to_vec();
        prog_bytes.push(0);
        core.backend_mut().mem_write(prog_name_ptr, &prog_bytes)?;

        let random_ptr = tls_addr + 0x2200;
        core.backend_mut().mem_write(random_ptr, &[0x11u8; 16])?;

        let argv_ptr = tls_addr + 0x2300;
        let envp_ptr = tls_addr + 0x2380;
        let auxv_ptr = tls_addr + 0x2400;
        let preinit_ptr = tls_addr + 0x2500;
        let env_str_base = tls_addr + 0x2600;
        let envs = [
            "ANDROID_DATA=/data",
            "ANDROID_ROOT=/system",
            "PATH=/sbin:/vendor/bin:/system/sbin:/system/bin:/system/xbin",
        ];
        let ptr_sz = if arch == Arch::Arm64 { 8usize } else { 4usize };
        let mut env_str_cursor = env_str_base;
        let mut env_ptrs = Vec::with_capacity(envs.len());
        for env in envs {
            UnidbgPointer::new(env_str_cursor, ptr_sz).write_cstr(core.backend_mut(), env)?;
            env_ptrs.push(env_str_cursor);
            env_str_cursor += (env.len() + 1) as u64;
        }
        let hwcap: u64 = if arch == Arch::Arm64 { 0xff } else { 0x1fb };
        let aux_entries: [(u64, u64); 8] = [
            (6, 4096),        // AT_PAGESZ
            (16, hwcap),      // AT_HWCAP
            (25, random_ptr), // AT_RANDOM
            (11, 1000),       // AT_UID
            (12, 1000),       // AT_EUID
            (13, 1000),       // AT_GID
            (14, 1000),       // AT_EGID
            (0, 0),           // AT_NULL
        ];

        match arch {
            Arch::Arm64 => {
                // TLS_SLOT_SELF (0), TLS_SLOT_THREAD_ID (1), TLS_SLOT_BIONIC_PREINIT (3)
                core.backend_mut().mem_write(tls_base, &tls_base.to_le_bytes())?;
                core.backend_mut().mem_write(tls_base + 8, &pthread_ptr.to_le_bytes())?;
                core.backend_mut().mem_write(tls_base + 24, &preinit_ptr.to_le_bytes())?;
                core.backend_mut().mem_write(pthread_ptr + 0x10, &pid.to_le_bytes())?;

                core.backend_mut().mem_write(argv_ptr, &prog_name_ptr.to_le_bytes())?;
                core.backend_mut().mem_write(argv_ptr + 8, &0u64.to_le_bytes())?;
                for (i, p) in env_ptrs.iter().enumerate() {
                    core.backend_mut().mem_write(envp_ptr + (i as u64) * 8, &p.to_le_bytes())?;
                }
                core.backend_mut().mem_write(envp_ptr + (env_ptrs.len() as u64) * 8, &0u64.to_le_bytes())?;
                for (i, (k, v)) in aux_entries.iter().enumerate() {
                    let off = (i as u64) * 16;
                    core.backend_mut().mem_write(auxv_ptr + off, &k.to_le_bytes())?;
                    core.backend_mut().mem_write(auxv_ptr + off + 8, &v.to_le_bytes())?;
                }
                for (i, w) in [1u64, argv_ptr, envp_ptr, auxv_ptr].iter().enumerate() {
                    core.backend_mut().mem_write(preinit_ptr + (i as u64) * 8, &w.to_le_bytes())?;
                }
                core.backend_mut().reg_write(Arm64Reg::TpidrEl0 as u32, tls_base)?;
            }
            Arch::Arm32 => {
                core.backend_mut().mem_write(tls_base, &(tls_base as u32).to_le_bytes())?;
                core.backend_mut().mem_write(tls_base + 4, &(pthread_ptr as u32).to_le_bytes())?;
                core.backend_mut().mem_write(tls_base + 12, &(preinit_ptr as u32).to_le_bytes())?;
                core.backend_mut().mem_write(pthread_ptr + 0x0c, &pid.to_le_bytes())?;

                core.backend_mut().mem_write(argv_ptr, &(prog_name_ptr as u32).to_le_bytes())?;
                core.backend_mut().mem_write(argv_ptr + 4, &0u32.to_le_bytes())?;
                for (i, p) in env_ptrs.iter().enumerate() {
                    core.backend_mut().mem_write(envp_ptr + (i as u64) * 4, &(*p as u32).to_le_bytes())?;
                }
                core.backend_mut().mem_write(envp_ptr + (env_ptrs.len() as u64) * 4, &0u32.to_le_bytes())?;
                for (i, (k, v)) in aux_entries.iter().enumerate() {
                    let off = (i as u64) * 8;
                    core.backend_mut().mem_write(auxv_ptr + off, &(*k as u32).to_le_bytes())?;
                    core.backend_mut().mem_write(auxv_ptr + off + 4, &(*v as u32).to_le_bytes())?;
                }
                for (i, w) in [1u32, argv_ptr as u32, envp_ptr as u32, auxv_ptr as u32].iter().enumerate() {
                    core.backend_mut().mem_write(preinit_ptr + (i as u64) * 4, &w.to_le_bytes())?;
                }
                core.backend_mut().reg_write(ArmReg::C13C0_3 as u32, tls_base)?;
            }
        }

        Ok(Self {
            core,
            loader,
            fs,
            resolver,
            sys_props,
            lr_stop_addr,
            initialized_modules: HashSet::new(),
            pending_threads,
            in_spawned_thread,
            pending_wait,
            futex_wakes,
            thread_deadline,
            managed_tasks: Vec::new(),
        })
    }

    pub fn load_library(&mut self, path: impl AsRef<Path>, load_needed: bool) -> Result<LinuxModule> {
        let search_dirs = self
            .resolver
            .as_ref()
            .map(|r| r.search_dirs().to_vec())
            .unwrap_or_default();
        let file = ElfLibraryFile::new(path, search_dirs);
        self.load_library_file(&file, load_needed)
    }

    pub fn load_library_file(&mut self, file: &dyn LibraryFile, load_needed: bool) -> Result<LinuxModule> {
        let module = {
            let (backend, memory) = self.core.parts_mut();
            self.loader.borrow_mut().load(file, backend, memory, load_needed)?
        };
        Ok(module)
    }

    pub fn call_init_functions(&mut self, module: &LinuxModule) -> Result<()> {
        let arch = self.core.arch();
        let pending: Vec<(String, Vec<(u64, u64)>, Vec<u64>)> = {
            let loader = self.loader.borrow();
            loader
                .modules()
                .iter()
                .filter(|m| {
                    !self.initialized_modules.contains(&m.name)
                        && (m.name == module.name || !loader.has_unresolved_symbols(&m.name))
                })
                .map(|m| {
                    (
                        m.name.clone(),
                        m.irelative_relocs.clone(),
                        m.init_functions.clone(),
                    )
                })
                .collect()
        };
        for (name, irels, inits) in pending {
            self.initialized_modules.insert(name);
            for (slot, resolver) in irels {
                if resolver != 0 {
                    let resolved = self.call_function(resolver, &[])?;
                    if arch == Arch::Arm64 {
                        self.core.backend_mut().mem_write(slot, &resolved.to_le_bytes())?;
                    } else {
                        self.core.backend_mut().mem_write(slot, &(resolved as u32).to_le_bytes())?;
                    }
                }
            }
            for init_addr in inits {
                if init_addr != 0 {
                    let _ = self.call_function(init_addr, &[])?;
                }
            }
        }
        if self.initialized_modules.insert(module.name.clone()) {
            for &(slot, resolver) in &module.irelative_relocs {
                if resolver != 0 {
                    let resolved = self.call_function(resolver, &[])?;
                    if arch == Arch::Arm64 {
                        self.core.backend_mut().mem_write(slot, &resolved.to_le_bytes())?;
                    } else {
                        self.core.backend_mut().mem_write(slot, &(resolved as u32).to_le_bytes())?;
                    }
                }
            }
            for &init_addr in &module.init_functions {
                if init_addr != 0 {
                    let _ = self.call_function(init_addr, &[])?;
                }
            }
        }
        Ok(())
    }

    /// Cooperatively run threads spawned via `clone` (`pthread_create`) up to 2 seconds.
    pub fn run_threads(&mut self) -> Result<usize> {
        self.run_threads_with_timeout(Duration::from_secs(2))
    }

    /// Cooperatively run threads spawned via `clone` (`pthread_create`) until all finish or `timeout` elapses.
    pub fn run_threads_with_timeout(&mut self, timeout: Duration) -> Result<usize> {
        let arch = self.core.arch();
        let deadline = Instant::now() + timeout;
        *self.thread_deadline.borrow_mut() = Some(deadline);
        let mut ran = 0usize;
        let mut cursor = 0usize;

        let drain_spawned = |pending: &Rc<RefCell<Vec<ClonedThread>>>, tasks: &mut Vec<ManagedTask>| {
            let new_threads: Vec<ClonedThread> = pending.borrow_mut().drain(..).collect();
            for t in new_threads {
                tasks.push(ManagedTask {
                    fn_addr: t.fn_addr,
                    arg: t.arg,
                    ctid: t.ctid,
                    tls: t.tls,
                    context: None,
                    wait: None,
                    pending_x0: None,
                    finished: false,
                });
            }
        };

        drain_spawned(&self.pending_threads, &mut self.managed_tasks);

        let mut main_ctx = self.core.backend().context_alloc()?;
        self.core.backend().context_save(main_ctx.as_mut())?;
        let main_tls = match arch {
            Arch::Arm64 => self.core.backend().reg_read(Arm64Reg::TpidrEl0 as u32)?,
            Arch::Arm32 => self.core.backend().reg_read(ArmReg::C13C0_3 as u32)?,
        };

        let run_res: Result<()> = (|| {
            loop {
                drain_spawned(&self.pending_threads, &mut self.managed_tasks);

                {
                    let mut wakes = self.futex_wakes.borrow_mut();
                    for (uaddr, mut count) in wakes.drain() {
                        for task in &mut self.managed_tasks {
                            if count == 0 {
                                break;
                            }
                            if !task.finished {
                                if let Some(TaskWait::Futex { uaddr: wu, .. }) = &task.wait {
                                    if *wu == uaddr {
                                        task.wait = None;
                                        task.pending_x0 = Some(0);
                                        count -= 1;
                                    }
                                }
                            }
                        }
                    }
                }

                let now = Instant::now();
                let mut earliest_wake: Option<Instant> = None;
                for task in &mut self.managed_tasks {
                    if task.finished {
                        continue;
                    }
                    match &task.wait {
                        Some(TaskWait::Futex { wake_at: Some(t), .. }) => {
                            if now >= *t {
                                task.wait = None;
                                task.pending_x0 = Some((-110i64) as u64);
                            } else {
                                earliest_wake = Some(earliest_wake.map_or(*t, |e| e.min(*t)));
                            }
                        }
                        Some(TaskWait::Sleep { wake_at, resume_x0 }) => {
                            if now >= *wake_at {
                                let rx0 = *resume_x0;
                                task.wait = None;
                                task.pending_x0 = rx0;
                            } else {
                                earliest_wake = Some(earliest_wake.map_or(*wake_at, |e| e.min(*wake_at)));
                            }
                        }
                        _ => {}
                    }
                }

                let len = self.managed_tasks.len();
                let mut picked = None;
                for offset in 0..len {
                    let idx = (cursor + offset) % len;
                    let t = &self.managed_tasks[idx];
                    if !t.finished && t.wait.is_none() {
                        picked = Some(idx);
                        break;
                    }
                }

                let Some(idx) = picked else {
                    if let Some(next_t) = earliest_wake {
                        let now = Instant::now();
                        if now < deadline && next_t <= deadline {
                            let sleep_dur = next_t
                                .saturating_duration_since(now)
                                .min(Duration::from_millis(10));
                            if !sleep_dur.is_zero() {
                                std::thread::sleep(sleep_dur);
                            }
                            continue;
                        }
                    }
                    break;
                };

                cursor = (idx + 1) % len.max(1);
                ran += 1;

                let (fn_addr, arg, tls, ctid, prev_ctx, pending_x0) = {
                    let t = &mut self.managed_tasks[idx];
                    (t.fn_addr, t.arg, t.tls, t.ctid, t.context.take(), t.pending_x0.take())
                };

                let entry_pc = if let Some(ctx) = prev_ctx {
                    let b = self.core.backend_mut();
                    b.context_restore(ctx.as_ref())?;
                    if let Some(x0) = pending_x0 {
                        let ret_reg = match arch {
                            Arch::Arm64 => Arm64Reg::X0 as u32,
                            Arch::Arm32 => ArmReg::R0 as u32,
                        };
                        b.reg_write(ret_reg, x0)?;
                    }
                    let pc_reg = match arch {
                        Arch::Arm64 => Arm64Reg::PC as u32,
                        Arch::Arm32 => ArmReg::PC as u32,
                    };
                    b.reg_read(pc_reg)?
                } else {
                    let stack_base = self.core.mmap(0, 0x40000, MemoryPerm::READ | MemoryPerm::WRITE)?;
                    let stack_top = (stack_base + 0x40000) & !0xf;
                    match arch {
                        Arch::Arm64 => {
                            let eff_tls = if tls != 0 { tls } else { arg + 0xb0 };
                            let b = self.core.backend_mut();
                            b.reg_write(Arm64Reg::X0 as u32, arg)?;
                            b.reg_write(Arm64Reg::SP as u32, stack_top)?;
                            b.reg_write(Arm64Reg::TpidrEl0 as u32, eff_tls)?;
                            b.reg_write(Arm64Reg::X30 as u32, self.lr_stop_addr)?;
                        }
                        Arch::Arm32 => {
                            let eff_tls = if tls != 0 { tls } else { arg + 0x48 };
                            let b = self.core.backend_mut();
                            b.reg_write(ArmReg::R0 as u32, arg)?;
                            b.reg_write(ArmReg::SP as u32, stack_top)?;
                            b.reg_write(ArmReg::C13C0_3 as u32, eff_tls)?;
                            b.reg_write(ArmReg::LR as u32, self.lr_stop_addr)?;
                        }
                    }
                    fn_addr
                };

                *self.in_spawned_thread.borrow_mut() = true;
                let res = self.core.emulate(entry_pc, self.lr_stop_addr);
                *self.in_spawned_thread.borrow_mut() = false;

                if let Some(wait_req) = self.pending_wait.borrow_mut().take() {
                    let b = self.core.backend();
                    let mut ctx = b.context_alloc()?;
                    b.context_save(ctx.as_mut())?;
                    let t = &mut self.managed_tasks[idx];
                    t.context = Some(ctx);
                    t.wait = Some(wait_req);
                } else {
                    self.managed_tasks[idx].finished = true;
                    if ctid != 0 {
                        let _ = self.core.backend_mut().mem_write(ctid, &0u32.to_le_bytes());
                    }
                    match res {
                        Ok(_) | Err(UnidbgError::StopEmulator(_)) => {}
                        Err(e) => {
                            tracing::warn!(err = %e, "spawned thread exited with error");
                        }
                    }
                }

                if Instant::now() >= deadline {
                    break;
                }
            }
            Ok(())
        })();

        let b = self.core.backend_mut();
        let _ = b.context_restore(main_ctx.as_ref());
        match arch {
            Arch::Arm64 => {
                let _ = b.reg_write(Arm64Reg::TpidrEl0 as u32, main_tls);
            }
            Arch::Arm32 => {
                let _ = b.reg_write(ArmReg::C13C0_3 as u32, main_tls);
            }
        }
        *self.thread_deadline.borrow_mut() = None;
        self.managed_tasks.retain(|t| !t.finished);

        run_res?;
        Ok(ran)
    }

    /// Execute an ELF executable (`ET_EXEC` / PIE) from `module.entry_point` with `argc/argv/envp/auxv` on stack.
    pub fn call_entry(&mut self, module: &LinuxModule, args: &[&str]) -> Result<i64> {
        use unidbg_api::error::UnidbgError;
        use unidbg_api::memory::Memory;
        use unidbg_api::pointer::UnidbgPointer;

        if module.entry_point == 0 {
            return Err(UnidbgError::ElfLoad(format!("{} has no entry point", module.name)));
        }

        let arch = self.core.arch();
        let ptr_sz = if arch == Arch::Arm64 { 8usize } else { 4usize };
        let mut sp = self.core.memory().stack_point();

        // Write 16 random bytes for AT_RANDOM
        sp -= 16;
        let at_random_addr = sp;
        self.core
            .backend_mut()
            .mem_write(at_random_addr, &[0x11u8; 16])?;

        // Write argv strings on stack
        let mut argv_ptrs = Vec::with_capacity(args.len());
        for &arg in args {
            let len = arg.len() + 1;
            sp -= len as u64;
            UnidbgPointer::new(sp, ptr_sz).write_cstr(self.core.backend_mut(), arg)?;
            argv_ptrs.push(sp);
        }

        // Align stack to 16 bytes
        sp &= !0xf;

        // Build auxv pairs
        let hwcap: u64 = if arch == Arch::Arm64 { 0xff } else { 0x1fb };
        let auxv: [(u64, u64); 8] = [
            (3, module.phdr_addr),           // AT_PHDR
            (4, module.phentsize as u64),    // AT_PHENT
            (5, module.phnum as u64),        // AT_PHNUM
            (6, 0x1000),                     // AT_PAGESZ
            (9, module.entry_point),         // AT_ENTRY
            (16, hwcap),                     // AT_HWCAP
            (25, at_random_addr),            // AT_RANDOM
            (0, 0),                          // AT_NULL
        ];

        // Compute total words to push so final SP is 16-byte aligned:
        // 1 (argc) + argv_ptrs.len() + 1 (NULL) + 1 (envp NULL) + auxv.len() * 2
        let word_count = 1 + argv_ptrs.len() + 1 + 1 + auxv.len() * 2;
        if (word_count * ptr_sz) % 16 != 0 {
            sp -= ptr_sz as u64;
        }

        let push_word = |backend: &mut dyn Backend, sp: &mut u64, val: u64| -> Result<()> {
            *sp -= ptr_sz as u64;
            UnidbgPointer::new(*sp, ptr_sz).write_pointer(backend, val)
        };

        let b = self.core.backend_mut();
        for &(k, v) in auxv.iter().rev() {
            push_word(b, &mut sp, v)?;
            push_word(b, &mut sp, k)?;
        }
        push_word(b, &mut sp, 0)?; // envp NULL
        push_word(b, &mut sp, 0)?; // argv NULL
        for &p in argv_ptrs.iter().rev() {
            push_word(b, &mut sp, p)?;
        }
        push_word(b, &mut sp, args.len() as u64)?;

        let (backend, memory) = self.core.parts_mut();
        memory.set_stack_point(backend, sp)?;

        match self.core.emulate(module.entry_point, self.lr_stop_addr) {
            Ok(v) => Ok(v as i64),
            Err(UnidbgError::StopEmulator(code)) => Ok(code),
            Err(e) => Err(e),
        }
    }

    pub fn find_symbol(&self, name: &str) -> Option<u64> {
        self.loader.borrow().find_symbol(name)
    }

    /// Call a C function at `addr` with integer/pointer arguments (AAPCS32/64).
    pub fn call_function(&mut self, addr: u64, args: &[u64]) -> Result<u64> {
        let arch = self.core.arch();
        match arch {
            Arch::Arm64 => {
                let regs = [
                    Arm64Reg::X0,
                    Arm64Reg::X1,
                    Arm64Reg::X2,
                    Arm64Reg::X3,
                    Arm64Reg::X4,
                    Arm64Reg::X5,
                    Arm64Reg::X6,
                    Arm64Reg::X7,
                ];
                for (i, &val) in args.iter().take(8).enumerate() {
                    self.core.backend_mut().reg_write(regs[i] as u32, val)?;
                }
                if args.len() > 8 {
                    let sp = self.core.backend().reg_read(Arm64Reg::SP as u32)?;
                    let extra = args.len() - 8;
                    let new_sp = (sp - (extra as u64) * 8) & !0xf;
                    for (i, &val) in args[8..].iter().enumerate() {
                        self.core
                            .backend_mut()
                            .mem_write(new_sp + (i as u64) * 8, &val.to_le_bytes())?;
                    }
                    self.core
                        .backend_mut()
                        .reg_write(Arm64Reg::SP as u32, new_sp)?;
                }
                self.core
                    .backend_mut()
                    .reg_write(Arm64Reg::X30 as u32, self.lr_stop_addr)?;
            }
            Arch::Arm32 => {
                let regs = [ArmReg::R0, ArmReg::R1, ArmReg::R2, ArmReg::R3];
                for (i, &val) in args.iter().take(4).enumerate() {
                    self.core.backend_mut().reg_write(regs[i] as u32, val)?;
                }
                if args.len() > 4 {
                    let sp = self.core.backend().reg_read(ArmReg::SP as u32)?;
                    let extra = args.len() - 4;
                    let new_sp = (sp - (extra as u64) * 4) & !0x7;
                    for (i, &val) in args[4..].iter().enumerate() {
                        self.core
                            .backend_mut()
                            .mem_write(new_sp + (i as u64) * 4, &(val as u32).to_le_bytes())?;
                    }
                    self.core
                        .backend_mut()
                        .reg_write(ArmReg::SP as u32, new_sp)?;
                }
                self.core
                    .backend_mut()
                    .reg_write(ArmReg::LR as u32, self.lr_stop_addr)?;
            }
        }
        self.core.emulate(addr, self.lr_stop_addr)
    }

    pub fn core(&self) -> &EmulatorCore {
        &self.core
    }

    pub fn core_mut(&mut self) -> &mut EmulatorCore {
        &mut self.core
    }

    pub fn fs(&self) -> &Rc<RefCell<LinuxFileSystem>> {
        &self.fs
    }

    pub fn loader(&self) -> &Rc<RefCell<AndroidElfLoader>> {
        &self.loader
    }

    pub fn sys_props(&self) -> &SystemPropertyProvider {
        &self.sys_props
    }
}

pub struct AndroidEmulatorBuilder {
    arch: Arch,
    proc_name: String,
    root_dir: Option<PathBuf>,
    resolver: Option<AndroidResolver>,
    sys_props: SystemPropertyProvider,
}

impl AndroidEmulatorBuilder {
    pub fn new(arch: Arch) -> Self {
        Self {
            arch,
            proc_name: "com.example.app".to_string(),
            root_dir: None,
            resolver: None,
            sys_props: SystemPropertyProvider::with_defaults(23),
        }
    }

    pub fn for_32_bit() -> Self {
        Self::new(Arch::Arm32)
    }

    pub fn for_64_bit() -> Self {
        Self::new(Arch::Arm64)
    }

    pub fn process_name(mut self, name: impl Into<String>) -> Self {
        self.proc_name = name.into();
        self
    }

    pub fn root_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.root_dir = Some(dir.into());
        self
    }

    pub fn resolver(mut self, resolver: AndroidResolver) -> Self {
        self.sys_props = SystemPropertyProvider::with_defaults(resolver.sdk());
        self.resolver = Some(resolver);
        self
    }

    pub fn build(self, backend: Box<dyn Backend>) -> Result<AndroidEmulator> {
        AndroidEmulator::from_parts(
            self.arch,
            self.proc_name,
            self.root_dir,
            self.resolver,
            backend,
            self.sys_props,
        )
    }
}
