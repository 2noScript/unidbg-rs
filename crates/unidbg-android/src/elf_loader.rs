use crate::module::LinuxModule;
use crate::tls::ThreadLocals;
use goblin::elf::dynamic::{DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ};
use goblin::elf::program_header::{PF_R, PF_W, PF_X, PT_DYNAMIC, PT_LOAD, PT_PHDR};
use goblin::elf::reloc::{
    R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_IRELATIVE, R_AARCH64_JUMP_SLOT,
    R_AARCH64_RELATIVE, R_ARM_ABS32, R_ARM_GLOB_DAT, R_ARM_IRELATIVE, R_ARM_JUMP_SLOT,
    R_ARM_RELATIVE,
};
use goblin::elf::Elf;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use unidbg_api::arm::backend::{Backend, MemoryPerm};
use unidbg_api::arm::Arch;
use unidbg_api::error::{Result, UnidbgError};
use unidbg_api::memory::{align_down, align_up, Memory, MemoryManager, PAGE_SIZE};
use unidbg_api::spi::LibraryFile;

const DT_RELR: u64 = 36;
const DT_RELRSZ: u64 = 35;
const PT_TLS: u32 = 7;
const STT_TLS: u8 = 6;
const STT_GNU_IFUNC: u8 = 10;
const R_AARCH64_TLS_TPREL64: u32 = 1030;
const R_AARCH64_TLSDESC: u32 = 1031;
const R_ARM_TLS_DTPMOD32: u32 = 17;
const R_ARM_TLS_DTPOFF32: u32 = 18;
const R_ARM_TLS_TPOFF32: u32 = 19;

pub type IreLocs = Vec<(u64, u64)>;
pub type PendingIfuncSlots = Vec<(u64, u64, i64)>;

/// ELF file backed by a host filesystem path.
pub struct ElfLibraryFile {
    path: PathBuf,
    name: String,
    search_dirs: Vec<PathBuf>,
}

impl ElfLibraryFile {
    pub fn new(path: impl AsRef<Path>, search_dirs: Vec<PathBuf>) -> Self {
        let p = path.as_ref().to_path_buf();
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown.so".to_string());
        Self {
            path: p,
            name,
            search_dirs,
        }
    }
}

impl LibraryFile for ElfLibraryFile {
    fn name(&self) -> &str {
        &self.name
    }

    fn read_bytes(&self) -> Result<Vec<u8>> {
        Ok(std::fs::read(&self.path)?)
    }

    fn resolve_library(&self, so_name: &str) -> Option<Box<dyn LibraryFile>> {
        // Prefer AndroidResolver search_dirs for core Bionic libraries so a device-dumped
        // libc.so/libm.so/libdl.so sitting beside an app .so does not shadow the SDK runtime (#807).
        let prefer_resolver = matches!(
            so_name,
            "libc.so" | "libm.so" | "libdl.so" | "liblog.so" | "libz.so" | "libstdc++.so"
        );
        let resolve_from_dirs = || {
            for dir in &self.search_dirs {
                let candidate = dir.join(so_name);
                if candidate.is_file() {
                    return Some(Box::new(ElfLibraryFile::new(
                        candidate,
                        self.search_dirs.clone(),
                    )) as Box<dyn LibraryFile>);
                }
            }
            None
        };
        let resolve_sibling = || {
            if let Some(parent) = self.path.parent() {
                let sibling = parent.join(so_name);
                if sibling.is_file() {
                    return Some(Box::new(ElfLibraryFile::new(
                        sibling,
                        self.search_dirs.clone(),
                    )) as Box<dyn LibraryFile>);
                }
            }
            None
        };
        if prefer_resolver {
            resolve_from_dirs().or_else(resolve_sibling)
        } else {
            resolve_sibling().or_else(resolve_from_dirs)
        }
    }
}

#[derive(Debug, Clone)]
struct UnresolvedReloc {
    module_name: String,
    target: u64,
    sym_name: String,
    addend: i64,
    r_type: u32,
}

/// Loads Android ELF32 and ELF64 binaries & shared objects (`AndroidElfLoader`).
pub struct AndroidElfLoader {
    arch: Arch,
    modules: Vec<LinuxModule>,
    module_aliases: HashMap<String, String>,
    global_symbols: HashMap<String, (u64, bool)>,
    tls_symbols: HashMap<String, (u32, u64)>,
    ifunc_resolvers: std::collections::HashSet<u64>,
    pending_ifunc_slots: Vec<(u64, u64, i64)>,
    picked_ifuncs: HashMap<u64, u64>,
    hooked_symbols: HashMap<String, u64>,
    unresolved_relocs: Vec<UnresolvedReloc>,
    tls_locals: Rc<RefCell<ThreadLocals>>,
}

impl AndroidElfLoader {
    pub fn new(arch: Arch) -> Self {
        Self {
            arch,
            modules: Vec::new(),
            module_aliases: HashMap::new(),
            global_symbols: HashMap::new(),
            tls_symbols: HashMap::new(),
            ifunc_resolvers: std::collections::HashSet::new(),
            pending_ifunc_slots: Vec::new(),
            picked_ifuncs: HashMap::new(),
            hooked_symbols: HashMap::new(),
            unresolved_relocs: Vec::new(),
            tls_locals: Rc::new(RefCell::new(ThreadLocals::new(arch))),
        }
    }

    pub fn take_pending_ifunc_work(&mut self) -> (IreLocs, PendingIfuncSlots) {
        let mut irels = Vec::new();
        for m in &self.modules {
            irels.extend(m.irelative_relocs.iter().copied());
        }
        let slots = std::mem::take(&mut self.pending_ifunc_slots);
        (irels, slots)
    }

    pub fn cached_ifunc(&self, resolver: u64) -> Option<u64> {
        self.picked_ifuncs.get(&resolver).copied()
    }

    pub fn record_picked_ifunc(&mut self, resolver: u64, picked: u64) {
        self.picked_ifuncs.insert(resolver, picked);
        for (addr, _) in self.global_symbols.values_mut() {
            if *addr == resolver {
                *addr = picked;
            }
        }
        for m in &mut self.modules {
            for addr in m.symbols.values_mut() {
                if *addr == resolver {
                    *addr = picked;
                }
            }
        }
    }

    pub fn tls_locals(&self) -> &Rc<RefCell<ThreadLocals>> {
        &self.tls_locals
    }

    pub fn register_module_alias(&mut self, alias: impl Into<String>, target: impl Into<String>) {
        self.module_aliases.insert(alias.into(), target.into());
    }

    pub fn register_hook_symbol(&mut self, name: impl Into<String>, addr: u64) {
        self.hooked_symbols.insert(name.into(), addr);
    }

    pub fn modules(&self) -> &[LinuxModule] {
        &self.modules
    }

    pub fn find_module(&self, name: &str) -> Option<&LinuxModule> {
        let resolved = self.module_aliases.get(name).map(|s| s.as_str()).unwrap_or(name);
        let base = Path::new(resolved)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(resolved);
        self.modules
            .iter()
            .find(|m| m.name == name || m.name == resolved || m.name == base)
    }

    pub fn find_module_by_address(&self, addr: u64) -> Option<&LinuxModule> {
        self.modules
            .iter()
            .find(|m| addr >= m.base && addr < m.base + m.size as u64)
    }

    pub fn find_symbol(&self, name: &str) -> Option<u64> {
        self.hooked_symbols
            .get(name)
            .copied()
            .or_else(|| self.global_symbols.get(name).map(|&(addr, _)| addr))
    }

    pub fn find_symbol_in_module(&self, handle: u64, name: &str) -> Option<u64> {
        if let Some(&hook) = self.hooked_symbols.get(name) {
            return Some(hook);
        }
        self.modules
            .iter()
            .find(|m| m.base == handle)
            .and_then(|m| m.symbols.get(name).copied())
    }

    fn find_external_symbol(&self, name: &str, needed: &[String]) -> Option<u64> {
        if let Some(&hook) = self.hooked_symbols.get(name) {
            return Some(hook);
        }
        for dep in needed {
            if let Some(m) = self.find_module(dep) {
                if let Some(&addr) = m.symbols.get(name) {
                    return Some(addr);
                }
            }
        }
        self.global_symbols.get(name).map(|&(addr, _)| addr)
    }

    pub fn has_unresolved_symbols(&self, module_name: &str) -> bool {
        self.unresolved_relocs
            .iter()
            .any(|r| r.module_name == module_name)
    }

    pub fn resolve_pending_relocs(&mut self, backend: &mut dyn Backend) -> Result<()> {
        let mut remaining = Vec::new();
        let pending = std::mem::take(&mut self.unresolved_relocs);
        for rel in pending {
            if let Some(sym_addr) = self.find_symbol(&rel.sym_name) {
                match (self.arch, rel.r_type) {
                    (Arch::Arm64, R_AARCH64_GLOB_DAT)
                    | (Arch::Arm64, R_AARCH64_JUMP_SLOT)
                    | (Arch::Arm64, R_AARCH64_ABS64) => {
                        let val = (sym_addr as i64 + rel.addend) as u64;
                        self.write_ptr(backend, rel.target, val)?;
                    }
                    (Arch::Arm32, R_ARM_GLOB_DAT)
                    | (Arch::Arm32, R_ARM_JUMP_SLOT)
                    | (Arch::Arm32, R_ARM_ABS32) => {
                        let val = (sym_addr as i64 + rel.addend) as u64;
                        self.write_ptr(backend, rel.target, val)?;
                    }
                    _ => {}
                }
            } else {
                remaining.push(rel);
            }
        }
        self.unresolved_relocs = remaining;
        Ok(())
    }

    /// Load an ELF file (and optionally its `DT_NEEDED` dependencies) into guest memory.
    pub fn load(
        &mut self,
        file: &dyn LibraryFile,
        backend: &mut dyn Backend,
        memory: &mut MemoryManager,
        load_needed: bool,
    ) -> Result<LinuxModule> {
        self.load_at(file, backend, memory, load_needed, None)
    }

    /// Load an ELF file, optionally pinning its base address (`fixed_base`).
    pub fn load_at(
        &mut self,
        file: &dyn LibraryFile,
        backend: &mut dyn Backend,
        memory: &mut MemoryManager,
        load_needed: bool,
        fixed_base: Option<u64>,
    ) -> Result<LinuxModule> {
        if let Some(existing) = self.find_module(file.name()) {
            return Ok(existing.clone());
        }

        let raw = file.read_bytes()?;
        let elf = Elf::parse(&raw)
            .map_err(|e| UnidbgError::ElfLoad(format!("goblin parse {}: {e}", file.name())))?;

        let expected_64 = self.arch == Arch::Arm64;
        if elf.is_64 != expected_64 {
            return Err(UnidbgError::ElfLoad(format!(
                "{} bitness mismatch: elf.is_64={}, expected={expected_64}",
                file.name(),
                elf.is_64
            )));
        }

        // Compute virtual address span of PT_LOAD segments
        let mut min_vaddr = u64::MAX;
        let mut max_vaddr = 0u64;
        for ph in &elf.program_headers {
            if ph.p_type == PT_LOAD {
                min_vaddr = min_vaddr.min(ph.p_vaddr);
                max_vaddr = max_vaddr.max(ph.p_vaddr + ph.p_memsz);
            }
        }
        if min_vaddr == u64::MAX {
            return Err(UnidbgError::ElfLoad(format!("{}: no PT_LOAD segments", file.name())));
        }

        let aligned_min = align_down(min_vaddr, PAGE_SIZE as u64);
        let aligned_max = align_up(max_vaddr, PAGE_SIZE as u64);
        let total_size = (aligned_max - aligned_min) as usize;

        // Resolve DT_NEEDED dependencies before mapping this module so dependency addresses don't collide
        let needed: Vec<String> = elf.libraries.iter().map(|s| (*s).to_string()).collect();
        if load_needed {
            for lib_name in &needed {
                if self.find_module(lib_name).is_none() {
                    if let Some(dep) = file.resolve_library(lib_name) {
                        let _ = self.load(dep.as_ref(), backend, memory, true)?;
                    } else {
                        tracing::debug!(lib = %lib_name, "DT_NEEDED library not found, skipping");
                    }
                }
            }
        }

        // Use fixed base when requested or for ET_EXEC (non-PIE); otherwise auto-allocate
        let is_pie_or_so = elf.header.e_type == goblin::elf::header::ET_DYN;
        let load_bias = if let Some(req_base) = fixed_base {
            memory.mmap_with_flags(
                backend,
                req_base,
                total_size,
                MemoryPerm::READ | MemoryPerm::WRITE,
                true,
            )?;
            req_base - aligned_min
        } else if is_pie_or_so {
            let base = memory.mmap(backend, 0, total_size, MemoryPerm::READ | MemoryPerm::WRITE)?;
            base - aligned_min
        } else {
            memory.mmap(backend, aligned_min, total_size, MemoryPerm::READ | MemoryPerm::WRITE)?;
            0
        };
        let module_base = aligned_min + load_bias;
        memory.set_region_label(module_base, total_size, file.name());

        // Copy PT_LOAD segments while pages are RW
        for ph in &elf.program_headers {
            if ph.p_type != PT_LOAD {
                continue;
            }
            let file_off = ph.p_offset as usize;
            let file_sz = ph.p_filesz as usize;
            if file_off + file_sz > raw.len() {
                return Err(UnidbgError::ElfLoad(format!("{}: PT_LOAD out of bounds", file.name())));
            }
            if file_sz > 0 {
                backend.mem_write(ph.p_vaddr + load_bias, &raw[file_off..file_off + file_sz])?;
            }
        }

        // Register PT_TLS segment if present so TLS relocations can reference its ID & image
        let cur_tls_seg = elf
            .program_headers
            .iter()
            .find(|ph| ph.p_type == PT_TLS)
            .map(|ph| {
                let image_addr = ph.p_vaddr + load_bias;
                self.tls_locals.borrow_mut().add_segment(
                    false,
                    image_addr,
                    ph.p_filesz as usize,
                    ph.p_memsz as usize,
                    ph.p_align.max(1),
                )
            });

        // Collect exported symbols (strong STB_GLOBAL=1 overrides weak STB_WEAK=2)
        const STB_LOCAL: u8 = 0;
        const STB_WEAK: u8 = 2;
        let mut symbols = HashMap::new();
        for sym in &elf.dynsyms {
            if sym.st_shndx != 0 {
                if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                    if !name.is_empty() {
                        if sym.st_type() == STT_TLS {
                            if let Some(seg_id) = cur_tls_seg {
                                self.tls_symbols.insert(name.to_string(), (seg_id, sym.st_value));
                            }
                        } else if sym.st_value != 0 {
                            let addr = sym.st_value + load_bias;
                            if sym.st_type() == STT_GNU_IFUNC {
                                self.ifunc_resolvers.insert(addr);
                            }
                            let final_addr = self.picked_ifuncs.get(&addr).copied().unwrap_or(addr);
                            symbols.insert(name.to_string(), final_addr);
                            if sym.st_bind() != STB_LOCAL {
                                let is_weak = sym.st_bind() == STB_WEAK;
                                match self.global_symbols.get_mut(name) {
                                    Some(existing) => {
                                        if existing.1 && !is_weak {
                                            *existing = (final_addr, false);
                                        }
                                    }
                                    None => {
                                        self.global_symbols.insert(name.to_string(), (final_addr, is_weak));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for sym in &elf.syms {
            if sym.st_shndx != 0 && sym.st_value != 0 && sym.st_type() != STT_TLS {
                if let Some(name) = elf.strtab.get_at(sym.st_name) {
                    if !name.is_empty() {
                        symbols.entry(name.to_string()).or_insert(sym.st_value + load_bias);
                    }
                }
            }
        }

        // Process relocations (dynrelas, dynrels, pltrelocs) before setting final segment protections
        let (plt_got, irelative_relocs) =
            self.apply_relocs(&elf, load_bias, &needed, file.name(), cur_tls_seg, backend)?;

        // Process DT_RELR if present
        self.apply_dt_relr(&elf, load_bias, backend)?;

        // Compute per-page union of PT_LOAD permissions so inter-segment gaps are NONE (not RWX)
        let num_pages = total_size / PAGE_SIZE;
        let mut page_perms = vec![MemoryPerm::NONE; num_pages];
        for ph in &elf.program_headers {
            if ph.p_type != PT_LOAD {
                continue;
            }
            let seg_start = align_down(ph.p_vaddr + load_bias, PAGE_SIZE as u64);
            let seg_end = align_up(ph.p_vaddr + ph.p_memsz + load_bias, PAGE_SIZE as u64);
            let mut perm = MemoryPerm::NONE;
            if ph.p_flags & PF_R != 0 {
                perm |= MemoryPerm::READ;
            }
            if ph.p_flags & PF_W != 0 {
                perm |= MemoryPerm::WRITE;
            }
            if ph.p_flags & PF_X != 0 {
                perm |= MemoryPerm::EXEC;
            }
            let first_pg = ((seg_start - module_base) as usize) / PAGE_SIZE;
            let last_pg = (((seg_end - module_base) as usize) / PAGE_SIZE).min(num_pages);
            for p in &mut page_perms[first_pg..last_pg] {
                *p |= perm;
            }
        }
        let mut idx = 0;
        while idx < num_pages {
            let perm = page_perms[idx];
            let mut end_idx = idx + 1;
            while end_idx < num_pages && page_perms[end_idx] == perm {
                end_idx += 1;
            }
            let run_addr = module_base + (idx * PAGE_SIZE) as u64;
            let run_size = (end_idx - idx) * PAGE_SIZE;
            memory.mprotect(backend, run_addr, run_size, perm)?;
            idx = end_idx;
        }

        // Collect init functions (.preinit_array, .init, .init_array)
        let init_functions = self.collect_init_functions(&elf, load_bias, backend)?;

        let phdr_addr = elf
            .program_headers
            .iter()
            .find(|ph| ph.p_type == PT_PHDR)
            .map(|ph| ph.p_vaddr + load_bias)
            .unwrap_or(module_base + elf.header.e_phoff);

        let entry_point = if elf.header.e_entry != 0 {
            elf.header.e_entry + load_bias
        } else {
            0
        };

        let sys_dir = if self.arch == Arch::Arm64 { "/system/lib64" } else { "/system/lib" };
        let module = LinuxModule {
            name: file.name().to_string(),
            base: module_base,
            size: total_size,
            entry_point,
            phdr_addr,
            phnum: elf.header.e_phnum,
            phentsize: elf.header.e_phentsize,
            needed,
            init_functions,
            irelative_relocs,
            symbols,
            plt_got,
            path: Some(format!("{sys_dir}/{}", file.name())),
        };
        self.modules.push(module.clone());
        self.resolve_pending_relocs(backend)?;
        Ok(module)
    }

    fn write_ptr(&self, backend: &mut dyn Backend, addr: u64, val: u64) -> Result<()> {
        if self.arch == Arch::Arm64 {
            backend.mem_write(addr, &val.to_le_bytes())
        } else {
            backend.mem_write(addr, &(val as u32).to_le_bytes())
        }
    }

    fn read_ptr(&self, backend: &dyn Backend, addr: u64) -> Result<u64> {
        if self.arch == Arch::Arm64 {
            let mut b = [0u8; 8];
            backend.mem_read(addr, &mut b)?;
            Ok(u64::from_le_bytes(b))
        } else {
            let mut b = [0u8; 4];
            backend.mem_read(addr, &mut b)?;
            Ok(u32::from_le_bytes(b) as u64)
        }
    }

    fn apply_relocs(
        &mut self,
        elf: &Elf<'_>,
        load_bias: u64,
        needed: &[String],
        module_name: &str,
        cur_tls_seg: Option<u32>,
        backend: &mut dyn Backend,
    ) -> Result<(HashMap<String, u64>, IreLocs)> {
        let mut plt_got = HashMap::new();
        let mut irelative_relocs = Vec::new();
        let all_relocs = elf
            .dynrelas
            .iter()
            .chain(elf.dynrels.iter())
            .chain(elf.pltrelocs.iter());

        for reloc in all_relocs {
            let target = reloc.r_offset + load_bias;
            let sym_opt = if reloc.r_sym != 0 {
                elf.dynsyms.get(reloc.r_sym)
            } else {
                None
            };
            let sym_name = sym_opt.and_then(|sym| elf.dynstrtab.get_at(sym.st_name));
            if let Some(name) = sym_name {
                if reloc.r_type == R_AARCH64_JUMP_SLOT || reloc.r_type == R_ARM_JUMP_SLOT {
                    plt_got.insert(name.to_string(), target);
                }
            }

            // Precedence matches AndroidElfLoader.java:
            // 1. Registered virtual/SVC hooks
            // 2. Symbol defined in THIS module (!is_undef -> st_shndx != 0)
            // 3. External symbol (UND -> needed deps, then global_symbols)
            let sym_addr = match sym_opt {
                Some(sym) => {
                    if let Some(hook) = sym_name.and_then(|n| self.hooked_symbols.get(n).copied()) {
                        hook
                    } else if sym.st_shndx != 0 && sym.st_value != 0 {
                        sym.st_value + load_bias
                    } else {
                        sym_name
                            .and_then(|n| self.find_external_symbol(n, needed))
                            .unwrap_or(0)
                    }
                }
                None => 0,
            };

            let addend = reloc.r_addend.unwrap_or(0);
            match (self.arch, reloc.r_type) {
                (Arch::Arm64, R_AARCH64_RELATIVE) => {
                    let val = (load_bias as i64 + addend) as u64;
                    self.write_ptr(backend, target, val)?;
                }
                (Arch::Arm64, R_AARCH64_GLOB_DAT)
                | (Arch::Arm64, R_AARCH64_JUMP_SLOT)
                | (Arch::Arm64, R_AARCH64_ABS64) => {
                    if sym_addr != 0 {
                        if self.ifunc_resolvers.contains(&sym_addr) {
                            let resolved = self.picked_ifuncs.get(&sym_addr).copied();
                            if let Some(picked) = resolved {
                                let val = (picked as i64 + addend) as u64;
                                self.write_ptr(backend, target, val)?;
                            } else {
                                self.pending_ifunc_slots.push((target, sym_addr, addend));
                                let val = (sym_addr as i64 + addend) as u64;
                                self.write_ptr(backend, target, val)?;
                            }
                        } else {
                            let val = (sym_addr as i64 + addend) as u64;
                            self.write_ptr(backend, target, val)?;
                        }
                    } else if let Some(name) = sym_name {
                        self.unresolved_relocs.push(UnresolvedReloc {
                            module_name: module_name.to_string(),
                            target,
                            sym_name: name.to_string(),
                            addend,
                            r_type: reloc.r_type,
                        });
                    }
                }
                (Arch::Arm64, R_AARCH64_IRELATIVE) => {
                    let resolver = (load_bias as i64 + addend) as u64;
                    self.write_ptr(backend, target, resolver)?;
                    irelative_relocs.push((target, resolver));
                }
                (Arch::Arm64, R_AARCH64_TLS_TPREL64) | (Arch::Arm64, R_AARCH64_TLSDESC) => {
                    let tls_target = match sym_opt {
                        Some(sym) if sym.st_shndx != 0 => {
                            cur_tls_seg.map(|id| (id, (sym.st_value as i64 + addend) as u64))
                        }
                        _ => {
                            if let Some(name) = sym_name {
                                self.tls_symbols
                                    .get(name)
                                    .map(|&(id, off)| (id, (off as i64 + addend) as u64))
                            } else {
                                cur_tls_seg.map(|id| (id, addend as u64))
                            }
                        }
                    };
                    if let Some((seg_id, tls_off)) = tls_target {
                        let mut tls = self.tls_locals.borrow_mut();
                        if reloc.r_type == R_AARCH64_TLS_TPREL64 {
                            let tp_off = tls.get_or_assign_thread_offset(seg_id)?;
                            self.write_ptr(backend, target, tp_off.wrapping_add(tls_off))?;
                        } else if let Some(resolver) = tls.descriptor_resolver() {
                            self.write_ptr(backend, target, resolver)?;
                            let packed = ((seg_id as u64) << 32) | (tls_off & 0xffff_ffff);
                            self.write_ptr(backend, target + 8, packed)?;
                        }
                    }
                }
                (Arch::Arm32, R_ARM_TLS_DTPMOD32)
                | (Arch::Arm32, R_ARM_TLS_DTPOFF32)
                | (Arch::Arm32, R_ARM_TLS_TPOFF32) => {
                    let orig = self.read_ptr(backend, target)? as i32 as i64;
                    let tls_target = match sym_opt {
                        Some(sym) if sym.st_shndx != 0 => {
                            cur_tls_seg.map(|id| (id, (sym.st_value as i64 + orig) as u64))
                        }
                        _ => sym_name
                            .and_then(|n| self.tls_symbols.get(n))
                            .map(|&(id, off)| (id, (off as i64 + orig) as u64))
                            .or_else(|| cur_tls_seg.map(|id| (id, orig as u64))),
                    };
                    if let Some((seg_id, tls_off)) = tls_target {
                        let mut tls = self.tls_locals.borrow_mut();
                        match reloc.r_type {
                            R_ARM_TLS_DTPMOD32 => self.write_ptr(backend, target, seg_id as u64)?,
                            R_ARM_TLS_DTPOFF32 => self.write_ptr(backend, target, tls_off)?,
                            R_ARM_TLS_TPOFF32 => {
                                let tp_off = tls.get_or_assign_thread_offset(seg_id)?;
                                self.write_ptr(backend, target, tp_off.wrapping_add(tls_off))?;
                            }
                            _ => {}
                        }
                    }
                }
                (Arch::Arm32, R_ARM_RELATIVE) => {
                    let orig = self.read_ptr(backend, target)? as i64;
                    self.write_ptr(backend, target, (load_bias as i64 + orig) as u64)?;
                }
                (Arch::Arm32, R_ARM_GLOB_DAT)
                | (Arch::Arm32, R_ARM_JUMP_SLOT)
                | (Arch::Arm32, R_ARM_ABS32) => {
                    let orig = if reloc.r_type == R_ARM_ABS32 {
                        self.read_ptr(backend, target)? as i64
                    } else {
                        0
                    };
                    if sym_addr != 0 {
                        if self.ifunc_resolvers.contains(&sym_addr) {
                            if let Some(&picked) = self.picked_ifuncs.get(&sym_addr) {
                                self.write_ptr(backend, target, (picked as i64 + orig) as u64)?;
                            } else {
                                self.pending_ifunc_slots.push((target, sym_addr, orig));
                                self.write_ptr(backend, target, (sym_addr as i64 + orig) as u64)?;
                            }
                        } else {
                            self.write_ptr(backend, target, (sym_addr as i64 + orig) as u64)?;
                        }
                    } else if let Some(name) = sym_name {
                        self.unresolved_relocs.push(UnresolvedReloc {
                            module_name: module_name.to_string(),
                            target,
                            sym_name: name.to_string(),
                            addend: orig,
                            r_type: reloc.r_type,
                        });
                    }
                }
                (Arch::Arm32, R_ARM_IRELATIVE) => {
                    let orig = self.read_ptr(backend, target)? as i64;
                    let resolver = (load_bias as i64 + orig) as u64;
                    self.write_ptr(backend, target, resolver)?;
                    irelative_relocs.push((target, resolver));
                }
                _ => {}
            }
        }
        Ok((plt_got, irelative_relocs))
    }

    fn apply_dt_relr(&self, elf: &Elf<'_>, load_bias: u64, backend: &mut dyn Backend) -> Result<()> {
        let Some(dyn_info) = &elf.dynamic else {
            return Ok(());
        };
        let mut relr_addr = 0u64;
        let mut relr_sz = 0u64;
        for d in &dyn_info.dyns {
            if d.d_tag == DT_RELR {
                relr_addr = d.d_val + load_bias;
            } else if d.d_tag == DT_RELRSZ {
                relr_sz = d.d_val;
            }
        }
        if relr_addr == 0 || relr_sz == 0 {
            return Ok(());
        }
        let ptr_sz = if self.arch == Arch::Arm64 { 8u64 } else { 4u64 };
        let bits_per_word = ptr_sz * 8 - 1;
        let count = relr_sz / ptr_sz;
        let mut where_addr = 0u64;
        for i in 0..count {
            let entry = self.read_ptr(backend, relr_addr + i * ptr_sz)?;
            if entry & 1 == 0 {
                where_addr = entry + load_bias;
                let cur = self.read_ptr(backend, where_addr)?;
                self.write_ptr(backend, where_addr, cur + load_bias)?;
                where_addr += ptr_sz;
            } else {
                let mut bitmap = entry >> 1;
                for bit in 0..bits_per_word {
                    if bitmap & 1 != 0 {
                        let target = where_addr + bit * ptr_sz;
                        let cur = self.read_ptr(backend, target)?;
                        self.write_ptr(backend, target, cur + load_bias)?;
                    }
                    bitmap >>= 1;
                }
                where_addr += bits_per_word * ptr_sz;
            }
        }
        Ok(())
    }

    fn collect_init_functions(
        &self,
        elf: &Elf<'_>,
        load_bias: u64,
        backend: &dyn Backend,
    ) -> Result<Vec<u64>> {
        let mut inits = Vec::new();
        let Some(dyn_info) = &elf.dynamic else {
            return Ok(inits);
        };
        let ptr_sz = if self.arch == Arch::Arm64 { 8u64 } else { 4u64 };
        let mut preinit_arr = 0u64;
        let mut preinit_sz = 0u64;
        let mut init_fn = 0u64;
        let mut init_arr = 0u64;
        let mut init_sz = 0u64;

        for d in &dyn_info.dyns {
            match d.d_tag {
                DT_PREINIT_ARRAY => preinit_arr = d.d_val + load_bias,
                DT_PREINIT_ARRAYSZ => preinit_sz = d.d_val,
                DT_INIT => init_fn = d.d_val + load_bias,
                DT_INIT_ARRAY => init_arr = d.d_val + load_bias,
                DT_INIT_ARRAYSZ => init_sz = d.d_val,
                _ => {}
            }
        }

        let push_array = |inits: &mut Vec<u64>, arr: u64, sz: u64| -> Result<()> {
            if arr != 0 && sz != 0 {
                let n = sz / ptr_sz;
                for i in 0..n {
                    let f = self.read_ptr(backend, arr + i * ptr_sz)?;
                    if f != 0 && f != u64::MAX && (self.arch == Arch::Arm64 || f != u32::MAX as u64) {
                        inits.push(f);
                    }
                }
            }
            Ok(())
        };

        push_array(&mut inits, preinit_arr, preinit_sz)?;
        if init_fn != 0 {
            inits.push(init_fn);
        }
        push_array(&mut inits, init_arr, init_sz)?;
        let _ = elf.program_headers.iter().any(|p| p.p_type == PT_DYNAMIC);
        Ok(inits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use unidbg_api::arm::ArmMode;
    use unidbg_api::module::Module;
    use unidbg_unicorn2::unicorn_backend::UnicornBackend;

    fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn load_real_arm64_so_and_sdk23_libc() {
        let root = repo_root();
        let sdk_lib64 = root.join("unidbg/unidbg-android/src/main/resources/android/sdk23/lib64");
        let target_so = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/arm64-v8a/libtmessages.29.so");

        let mut backend = UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap();
        let mut memory = MemoryManager::new(Arch::Arm64);
        let mut loader = AndroidElfLoader::new(Arch::Arm64);

        let file = ElfLibraryFile::new(target_so, vec![sdk_lib64]);
        let module = loader.load(&file, &mut backend, &mut memory, true).unwrap();

        assert_eq!(module.name(), "libtmessages.29.so");
        assert!(module.size() > 0);
        assert!(loader.find_module("libc.so").is_some());
        assert!(loader.find_symbol("malloc").is_some());
        assert!(module.find_symbol("JNI_OnLoad").is_some());
        assert!(!memory.memory_maps().is_empty());
    }

    #[test]
    fn load_real_arm32_executable_and_so() {
        let root = repo_root();
        let sdk_lib32 = root.join("unidbg/unidbg-android/src/main/resources/android/sdk23/lib");
        let target_so = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/armeabi-v7a/libnative-lib.so");

        let mut backend = UnicornBackend::new(Arch::Arm32, ArmMode::Arm32).unwrap();
        let mut memory = MemoryManager::new(Arch::Arm32);
        let mut loader = AndroidElfLoader::new(Arch::Arm32);

        let file = ElfLibraryFile::new(target_so, vec![sdk_lib32]);
        let module = loader.load(&file, &mut backend, &mut memory, true).unwrap();

        assert_eq!(module.name(), "libnative-lib.so");
        assert!(loader.find_module("libc.so").is_some());
        assert!(loader.find_symbol("strlen").is_some());
    }

    #[test]
    fn resolve_library_prefers_resolver_for_system_libs_over_sibling() {
        let tmp = std::env::temp_dir().join(format!("unidbg_rs_elf_resolve_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let app_dir = tmp.join("app");
        let sdk_dir = tmp.join("sdk");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(&sdk_dir).unwrap();

        let app_so = app_dir.join("libfoo.so");
        std::fs::write(&app_so, b"app").unwrap();
        std::fs::write(app_dir.join("libc.so"), b"device_libc").unwrap();
        std::fs::write(sdk_dir.join("libc.so"), b"sdk_libc").unwrap();
        std::fs::write(app_dir.join("libcrypto.so"), b"app_crypto").unwrap();
        std::fs::write(sdk_dir.join("libcrypto.so"), b"sdk_crypto").unwrap();

        let file = ElfLibraryFile::new(&app_so, vec![sdk_dir]);
        // System Bionic lib comes from resolver search_dirs
        assert_eq!(file.resolve_library("libc.so").unwrap().read_bytes().unwrap(), b"sdk_libc");
        // App library still resolves beside target .so first
        assert_eq!(file.resolve_library("libcrypto.so").unwrap().read_bytes().unwrap(), b"app_crypto");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
