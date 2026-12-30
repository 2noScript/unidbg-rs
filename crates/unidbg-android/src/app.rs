use crate::dvm::apk::ApkLibraryFile;
use crate::dvm::jni::Jni;
use crate::dvm::vm::DalvikVM;
use crate::emulator::{AndroidEmulator, AndroidEmulatorBuilder};
use crate::module::LinuxModule;
use crate::resolver::AndroidResolver;
use crate::virtual_module::{AndroidModule, JniGraphics, MediaNdkModule, SystemProperties};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use unidbg_api::arm::backend::Backend;
use unidbg_api::arm::{Arch, ArmMode};
use unidbg_api::error::{Result, UnidbgError};

const ZIP_MAGIC: u32 = 0x0403_4b50; // "PK\x03\x04" in LE
const ELF_MAGIC: u32 = 0x464c_457f; // "\x7fELF" in LE

/// Fluent builder for [`AndroidApp`] mirroring upstream `AndroidApp.Builder`.
pub struct AndroidAppBuilder {
    file: PathBuf,
    sdk: Option<u32>,
    is_64_bit: Option<bool>,
    res_dir: Option<PathBuf>,
    root_dir: Option<PathBuf>,
    proc_name: Option<String>,
}

impl AndroidAppBuilder {
    pub fn new(file: impl AsRef<Path>) -> Self {
        Self {
            file: file.as_ref().to_path_buf(),
            sdk: None,
            is_64_bit: None,
            res_dir: None,
            root_dir: None,
            proc_name: None,
        }
    }

    pub fn sdk(mut self, sdk: u32) -> Self {
        self.sdk = Some(sdk);
        self
    }

    pub fn is_64_bit(mut self, is_64_bit: bool) -> Self {
        self.is_64_bit = Some(is_64_bit);
        self
    }

    pub fn res_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.res_dir = Some(dir.into());
        self
    }

    pub fn root_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.root_dir = Some(dir.into());
        self
    }

    pub fn process_name(mut self, name: impl Into<String>) -> Self {
        self.proc_name = Some(name.into());
        self
    }

    pub fn build<F>(self, backend_factory: F) -> Result<AndroidApp>
    where
        F: FnOnce(Arch, ArmMode) -> Result<Box<dyn Backend>>,
    {
        let (is_apk, detected_64) = detect_target(&self.file, self.is_64_bit)?;
        let arch = if detected_64 { Arch::Arm64 } else { Arch::Arm32 };
        let mode = if detected_64 { ArmMode::Arm64 } else { ArmMode::Arm32 };

        let default_sdk = if detected_64 {
            let has_sdk36 = self
                .res_dir
                .as_ref()
                .is_some_and(|d| d.join("sdk36/lib64/libc.so").is_file());
            if has_sdk36 { 36 } else { 23 }
        } else {
            23
        };
        let sdk = self.sdk.unwrap_or(default_sdk);

        let proc_name = self.proc_name.unwrap_or_else(|| {
            self.file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "com.example.app".to_string())
        });

        let backend = backend_factory(arch, mode)?;
        let mut builder = AndroidEmulatorBuilder::new(arch).process_name(proc_name);
        if let Some(root) = self.root_dir {
            builder = builder.root_dir(root);
        }
        if let Some(res) = self.res_dir {
            builder = builder.resolver(AndroidResolver::new(sdk, arch, res));
        }
        let mut emu = builder.build(backend)?;
        let vm = DalvikVM::init(&mut emu)?;
        AndroidModule::register(&mut emu)?;
        JniGraphics::register(&mut emu)?;
        MediaNdkModule::register(&mut emu)?;
        SystemProperties::register(&mut emu)?;

        Ok(AndroidApp {
            file: self.file,
            is_apk,
            arch,
            sdk,
            emu,
            vm,
            opened: None,
        })
    }
}

fn detect_target(path: &Path, explicit_64: Option<bool>) -> Result<(bool, bool)> {
    if path.is_dir() {
        let is_64 = explicit_64.unwrap_or_else(|| path.join("lib/arm64-v8a").is_dir());
        return Ok((true, is_64));
    }
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 6];
    let n = f.read(&mut hdr)?;
    if n < 5 {
        return Err(UnidbgError::ElfLoad(format!(
            "file too small to inspect header: {}",
            path.display()
        )));
    }
    let magic = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    match magic {
        ZIP_MAGIC => {
            if let Some(b) = explicit_64 {
                return Ok((true, b));
            }
            let apk = ApkLibraryFile::new(path, "", Arch::Arm64);
            let libs = apk.list_libraries()?;
            if libs.iter().any(|p| p.starts_with("lib/arm64-v8a/")) {
                Ok((true, true))
            } else if libs.iter().any(|p| p.starts_with("lib/armeabi")) {
                Ok((true, false))
            } else {
                Err(UnidbgError::ElfLoad(format!(
                    "{} has no ARM native libraries",
                    path.display()
                )))
            }
        }
        ELF_MAGIC => {
            let is_64 = explicit_64.unwrap_or(hdr[4] == 2);
            Ok((false, is_64))
        }
        other => Err(UnidbgError::ElfLoad(format!(
            "neither APK nor ELF ({other:#x}): {}",
            path.display()
        ))),
    }
}

/// High-level facade over [`AndroidEmulator`] + [`DalvikVM`] mirroring upstream `AndroidApp`.
pub struct AndroidApp {
    file: PathBuf,
    is_apk: bool,
    arch: Arch,
    sdk: u32,
    emu: AndroidEmulator,
    vm: DalvikVM,
    opened: Option<LinuxModule>,
}

impl AndroidApp {
    pub fn builder(file: impl AsRef<Path>) -> AndroidAppBuilder {
        AndroidAppBuilder::new(file)
    }

    pub fn open<F>(file: impl AsRef<Path>, backend_factory: F) -> Result<Self>
    where
        F: FnOnce(Arch, ArmMode) -> Result<Box<dyn Backend>>,
    {
        Self::builder(file).build(backend_factory)
    }

    pub fn set_jni(&self, jni: Box<dyn Jni>) {
        self.vm.set_jni(jni);
    }

    pub fn set_verbose(&self, verbose: bool) {
        self.vm.set_verbose(verbose);
    }

    /// Load a named library (`"foo"` -> `libfoo.so`) from the APK (or alongside a directory/ELF) and run `JNI_OnLoad`.
    pub fn load_library(&mut self, name: &str) -> Result<LinuxModule> {
        let so_name = if name.starts_with("lib") && name.ends_with(".so") {
            name.to_string()
        } else {
            format!("lib{name}.so")
        };
        let module = if self.is_apk && self.file.is_file() {
            let apk_lib = ApkLibraryFile::new(&self.file, &so_name, self.arch);
            self.emu.load_library_file(&apk_lib, true)?
        } else if self.file.is_dir() {
            let abi = if self.arch == Arch::Arm64 {
                "arm64-v8a"
            } else {
                "armeabi-v7a"
            };
            self.emu.load_library(self.file.join("lib").join(abi).join(so_name), true)?
        } else {
            let sibling = self
                .file
                .parent()
                .map(|p| p.join(&so_name))
                .unwrap_or_else(|| PathBuf::from(&so_name));
            self.emu.load_library(sibling, true)?
        };
        self.emu.call_init_functions(&module)?;
        let _ = self.vm.call_jni_onload(&mut self.emu, &module)?;
        self.opened = Some(module.clone());
        Ok(module)
    }

    /// Load an ELF binary or `.so` path and run its constructors (`JNI_OnLoad` if exported).
    pub fn load_library_path(&mut self, path: impl AsRef<Path>) -> Result<LinuxModule> {
        let module = self.emu.load_library(path, true)?;
        self.emu.call_init_functions(&module)?;
        if module.symbols.contains_key("JNI_OnLoad") {
            let _ = self.vm.call_jni_onload(&mut self.emu, &module)?;
        }
        self.opened = Some(module.clone());
        Ok(module)
    }

    /// Load the target ELF (without calling `JNI_OnLoad`) and invoke its entry point with `args`.
    pub fn run_main(&mut self, args: &[&str]) -> Result<i64> {
        if self.opened.is_none() {
            let m = self.emu.load_library(&self.file, true)?;
            self.opened = Some(m);
        }
        let module = self.opened.as_ref().unwrap().clone();
        self.emu.call_entry(&module, args)
    }

    pub fn emulator(&self) -> &AndroidEmulator {
        &self.emu
    }

    pub fn emulator_mut(&mut self) -> &mut AndroidEmulator {
        &mut self.emu
    }

    pub fn vm(&self) -> &DalvikVM {
        &self.vm
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    pub fn sdk(&self) -> u32 {
        self.sdk
    }
}
