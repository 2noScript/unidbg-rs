use crate::elf_loader::ElfLibraryFile;
use std::path::{Path, PathBuf};
use unidbg_api::arm::Arch;
use unidbg_api::spi::LibraryFile;

/// Resolves Android system libraries for a given SDK level (e.g. 19, 23, 36).
pub struct AndroidResolver {
    sdk: u32,
    arch: Arch,
    root_dir: PathBuf,
    search_dirs: Vec<PathBuf>,
}

impl AndroidResolver {
    pub fn new(sdk: u32, arch: Arch, root_dir: impl Into<PathBuf>) -> Self {
        let root = root_dir.into();
        let lib_sub = if arch == Arch::Arm64 { "lib64" } else { "lib" };
        let sdk_dir = root.join(format!("sdk{sdk}")).join(lib_sub);
        Self {
            sdk,
            arch,
            root_dir: root,
            search_dirs: vec![sdk_dir],
        }
    }

    pub fn sdk(&self) -> u32 {
        self.sdk
    }

    pub fn arch(&self) -> Arch {
        self.arch
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn search_dirs(&self) -> &[PathBuf] {
        &self.search_dirs
    }

    /// Path to Android 16 (`sdk36`) `linker64` if present under `root_dir`.
    pub fn linker64_path(&self) -> Option<PathBuf> {
        let p = self
            .root_dir
            .join(format!("sdk{}", self.sdk))
            .join("apex/com.android.runtime/bin/linker64");
        p.is_file().then_some(p)
    }

    /// Path to Android 16 (`sdk36`) `app_process64` if present under `root_dir`.
    pub fn app_process64_path(&self) -> Option<PathBuf> {
        let p = self
            .root_dir
            .join(format!("sdk{}", self.sdk))
            .join("system/bin/app_process64");
        p.is_file().then_some(p)
    }

    pub fn resolve(&self, name: &str) -> Option<Box<dyn LibraryFile>> {
        for dir in &self.search_dirs {
            let p = dir.join(name);
            if p.is_file() {
                return Some(Box::new(ElfLibraryFile::new(p, self.search_dirs.clone())));
            }
        }
        None
    }
}
