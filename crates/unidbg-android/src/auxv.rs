use crate::module::LinuxModule;
use unidbg_api::arm::backend::Backend;
use unidbg_api::arm::Arch;
use unidbg_api::error::Result;
use unidbg_api::pointer::UnidbgPointer;

pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_PLATFORM: u64 = 15;
pub const AT_HWCAP: u64 = 16;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
pub const AT_HWCAP2: u64 = 26;
pub const AT_EXECFN: u64 = 31;

const USER_HZ: u64 = 100;

/// Linux kernel auxiliary vector (`auxv` on stack and `/proc/self/auxv`).
pub struct AuxiliaryVector {
    arch: Arch,
    guest_addr: u64,
    entries: Vec<(u64, u64)>,
    executable: String,
    string_cursor: u64,
}

impl AuxiliaryVector {
    pub fn new(
        arch: Arch,
        sdk: u32,
        guest_addr: u64,
        string_pool_addr: u64,
        random_ptr: u64,
        backend: &mut dyn Backend,
    ) -> Result<Self> {
        let hwcap: u64 = if arch == Arch::Arm64 { 0xff } else { 0x1fb };
        let hwcap2: u64 = if sdk == 36 { 0xff } else { 0x3f };
        let entries = vec![
            (AT_HWCAP, hwcap),
            (AT_PAGESZ, 4096),
            (AT_CLKTCK, USER_HZ),
            (AT_FLAGS, 0),
            (AT_UID, 1000),
            (AT_EUID, 1000),
            (AT_GID, 1000),
            (AT_EGID, 1000),
            (AT_SECURE, 0),
            (AT_RANDOM, random_ptr),
            (AT_HWCAP2, hwcap2),
        ];
        let mut auxv = Self {
            arch,
            guest_addr,
            entries,
            executable: String::new(),
            string_cursor: string_pool_addr,
        };
        let platform = if arch == Arch::Arm64 {
            "aarch64"
        } else if sdk == 19 {
            "v7l"
        } else {
            "v8l"
        };
        auxv.set_string(AT_PLATFORM, platform, backend)?;
        let app_proc = if sdk < 21 {
            "/system/bin/app_process"
        } else if arch == Arch::Arm64 {
            "/system/bin/app_process64"
        } else {
            "/system/bin/app_process32"
        };
        auxv.executable = app_proc.to_string();
        auxv.set_string(AT_EXECFN, app_proc, backend)?;
        auxv.flush(backend)?;
        Ok(auxv)
    }

    fn alloc_string(&mut self, value: &str, backend: &mut dyn Backend) -> Result<u64> {
        let addr = self.string_cursor;
        let ptr_sz = if self.arch == Arch::Arm64 { 8 } else { 4 };
        UnidbgPointer::new(addr, ptr_sz).write_cstr(backend, value)?;
        self.string_cursor += (value.len() + 1) as u64;
        Ok(addr)
    }

    pub fn set(&mut self, key: u64, value: u64, backend: &mut dyn Backend) -> Result<()> {
        if let Some((_, v)) = self.entries.iter_mut().find(|(k, _)| *k == key) {
            *v = value;
        } else {
            self.entries.push((key, value));
        }
        self.flush(backend)
    }

    pub fn set_string(&mut self, key: u64, value: &str, backend: &mut dyn Backend) -> Result<()> {
        let addr = self.alloc_string(value, backend)?;
        self.set(key, addr, backend)
    }

    pub fn set_program(
        &mut self,
        module: &LinuxModule,
        exec_path: &str,
        backend: &mut dyn Backend,
    ) -> Result<()> {
        self.executable = exec_path.to_string();
        let addr = self.alloc_string(exec_path, backend)?;
        self.upsert_in_mem(AT_PHDR, module.phdr_addr);
        self.upsert_in_mem(AT_PHENT, module.phentsize as u64);
        self.upsert_in_mem(AT_PHNUM, module.phnum as u64);
        self.upsert_in_mem(AT_ENTRY, module.entry_point);
        self.upsert_in_mem(AT_EXECFN, addr);
        self.flush(backend)
    }

    fn upsert_in_mem(&mut self, key: u64, value: u64) {
        if let Some((_, v)) = self.entries.iter_mut().find(|(k, _)| *k == key) {
            *v = value;
        } else {
            self.entries.push((key, value));
        }
    }

    pub fn pairs_with_null(&self) -> Vec<(u64, u64)> {
        let mut out = self.entries.clone();
        out.push((AT_NULL, 0));
        out
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let word_sz = if self.arch == Arch::Arm64 { 8 } else { 4 };
        let pairs = self.pairs_with_null();
        let mut buf = Vec::with_capacity(pairs.len() * 2 * word_sz);
        for (k, v) in pairs {
            if self.arch == Arch::Arm64 {
                buf.extend_from_slice(&k.to_le_bytes());
                buf.extend_from_slice(&v.to_le_bytes());
            } else {
                buf.extend_from_slice(&(k as u32).to_le_bytes());
                buf.extend_from_slice(&(v as u32).to_le_bytes());
            }
        }
        buf
    }

    pub fn flush(&self, backend: &mut dyn Backend) -> Result<()> {
        backend.mem_write(self.guest_addr, &self.to_bytes())
    }

    pub fn executable(&self) -> &str {
        &self.executable
    }

    pub fn guest_addr(&self) -> u64 {
        self.guest_addr
    }
}
