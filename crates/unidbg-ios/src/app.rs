use crate::emulator::DarwinEmulator;
use crate::firmware::DarwinFirmware;
use crate::ipa::IpaLoader;
use crate::macho_loader::MachOModule;
use crate::shared_cache::DyldSharedCache;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use unidbg_api::arm::backend::Backend;
use unidbg_api::arm::{Arch, ArmMode};
use unidbg_api::error::{Result, UnidbgError};
use zip::ZipArchive;

const ZIP_MAGIC: u32 = 0x0403_4b50;

/// Fluent builder for [`DarwinApp`] mirroring upstream `DarwinApp.Builder`.
pub struct DarwinAppBuilder {
    file: PathBuf,
    firmware: Option<DarwinFirmware>,
    shared_cache_path: Option<PathBuf>,
    proc_name: Option<String>,
    arch: Arch,
}

impl DarwinAppBuilder {
    pub fn new(file: impl AsRef<Path>) -> Self {
        Self {
            file: file.as_ref().to_path_buf(),
            firmware: None,
            shared_cache_path: None,
            proc_name: None,
            arch: Arch::Arm64,
        }
    }

    pub fn firmware(mut self, firmware: DarwinFirmware) -> Self {
        self.firmware = Some(firmware);
        self
    }

    pub fn firmware_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.firmware = Some(DarwinFirmware::new(dir));
        self
    }

    pub fn shared_cache(mut self, path: impl Into<PathBuf>) -> Self {
        self.shared_cache_path = Some(path.into());
        self
    }

    pub fn process_name(mut self, name: impl Into<String>) -> Self {
        self.proc_name = Some(name.into());
        self
    }

    pub fn arch(mut self, arch: Arch) -> Self {
        self.arch = arch;
        self
    }

    pub fn build<F>(self, backend_factory: F) -> Result<DarwinApp>
    where
        F: FnOnce(Arch, ArmMode) -> Result<Box<dyn Backend>>,
    {
        let mode = match self.arch {
            Arch::Arm64 => ArmMode::Arm64,
            Arch::Arm32 => ArmMode::Arm32,
        };
        let proc_name = self.proc_name.unwrap_or_else(|| {
            self.file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "DarwinApp".to_string())
        });

        let backend = backend_factory(self.arch, mode)?;
        let mut emu = DarwinEmulator::new(self.arch, proc_name, backend)?;

        let shared_cache = if let Some(ref sc_path) = self.shared_cache_path {
            Some(DyldSharedCache::open(sc_path)?)
        } else if let Some(ref fw) = self.firmware {
            let cache = fw.open_shared_cache()?;
            Some(cache)
        } else {
            None
        };

        if let Some(ref cache) = shared_cache {
            let (backend_mut, memory_mut) = emu.core_mut().parts_mut();
            let _ = cache.map_into_emulator(backend_mut, memory_mut)?;
        }

        let target_kind = detect_target_kind(&self.file)?;

        Ok(DarwinApp {
            file: self.file,
            target_kind,
            emu,
            shared_cache,
            loaded: None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DarwinTargetKind {
    MachO,
    Ipa,
    AppBundle,
}

fn detect_target_kind(path: &Path) -> Result<DarwinTargetKind> {
    if path.is_dir() {
        return Ok(DarwinTargetKind::AppBundle);
    }
    let mut f = File::open(path)?;
    let mut hdr = [0u8; 4];
    let n = f.read(&mut hdr)?;
    if n < 4 {
        return Err(UnidbgError::ElfLoad(format!("file too small: {}", path.display())));
    }
    let magic = u32::from_le_bytes(hdr);
    if magic == ZIP_MAGIC {
        Ok(DarwinTargetKind::Ipa)
    } else {
        Ok(DarwinTargetKind::MachO)
    }
}

/// High-level facade over [`DarwinEmulator`], `.ipa`, Mach-O, `.app` bundles, and [`DyldSharedCache`].
pub struct DarwinApp {
    file: PathBuf,
    target_kind: DarwinTargetKind,
    emu: DarwinEmulator,
    shared_cache: Option<DyldSharedCache>,
    loaded: Option<MachOModule>,
}

impl DarwinApp {
    pub fn builder(file: impl AsRef<Path>) -> DarwinAppBuilder {
        DarwinAppBuilder::new(file)
    }

    pub fn open<F>(file: impl AsRef<Path>, backend_factory: F) -> Result<Self>
    where
        F: FnOnce(Arch, ArmMode) -> Result<Box<dyn Backend>>,
    {
        Self::builder(file).build(backend_factory)
    }

    pub fn target_kind(&self) -> DarwinTargetKind {
        self.target_kind
    }

    pub fn shared_cache(&self) -> Option<&DyldSharedCache> {
        self.shared_cache.as_ref()
    }

    /// Parse `Info.plist` for an `.ipa` or `.app` bundle.
    pub fn read_info_plist(&self) -> Result<plist::Dictionary> {
        match self.target_kind {
            DarwinTargetKind::Ipa => IpaLoader::new(&self.file).read_info_plist(),
            DarwinTargetKind::AppBundle => {
                let candidates = [
                    self.file.join("Info.plist"),
                    self.file.join("Contents/Info.plist"),
                ];
                let plist_path = candidates
                    .into_iter()
                    .find(|p| p.is_file())
                    .ok_or_else(|| UnidbgError::ElfLoad("Info.plist not found in .app bundle".into()))?;
                let val = plist::Value::from_file(plist_path)
                    .map_err(|e| UnidbgError::ElfLoad(format!("parse Info.plist: {e}")))?;
                val.into_dictionary()
                    .ok_or_else(|| UnidbgError::ElfLoad("Info.plist root is not dict".into()))
            }
            DarwinTargetKind::MachO => Err(UnidbgError::ElfLoad(
                "raw Mach-O binary has no Info.plist".into(),
            )),
        }
    }

    /// Load the target Mach-O binary (or `.app`/`.ipa` executable).
    pub fn load(&mut self) -> Result<MachOModule> {
        if let Some(ref m) = self.loaded {
            return Ok(m.clone());
        }
        let module = match self.target_kind {
            DarwinTargetKind::MachO => self.emu.load_macho(&self.file)?,
            DarwinTargetKind::AppBundle => {
                let info = self.read_info_plist()?;
                let exe = info
                    .get("CFBundleExecutable")
                    .and_then(|v| v.as_string())
                    .ok_or_else(|| UnidbgError::ElfLoad("CFBundleExecutable missing".into()))?;
                let candidates = [
                    self.file.join(exe),
                    self.file.join("Contents/MacOS").join(exe),
                ];
                let bin = candidates
                    .into_iter()
                    .find(|p| p.is_file())
                    .ok_or_else(|| UnidbgError::ElfLoad(format!("executable {exe} not found")))?;
                self.emu.load_macho(bin)?
            }
            DarwinTargetKind::Ipa => {
                let info = self.read_info_plist()?;
                let exe = info
                    .get("CFBundleExecutable")
                    .and_then(|v| v.as_string())
                    .ok_or_else(|| UnidbgError::ElfLoad("CFBundleExecutable missing".into()))?;
                let file = File::open(&self.file)?;
                let mut archive = ZipArchive::new(file)
                    .map_err(|e| UnidbgError::ElfLoad(format!("open ipa: {e}")))?;
                let suffix = format!(".app/{exe}");
                let mut found_entry = None;
                for i in 0..archive.len() {
                    if let Ok(e) = archive.by_index(i) {
                        if e.name().starts_with("Payload/") && e.name().ends_with(&suffix) {
                            found_entry = Some(e.name().to_string());
                            break;
                        }
                    }
                }
                let entry_name = found_entry
                    .ok_or_else(|| UnidbgError::ElfLoad(format!("IPA binary {exe} not found")))?;
                let mut entry = archive
                    .by_name(&entry_name)
                    .map_err(|e| UnidbgError::ElfLoad(format!("read {entry_name}: {e}")))?;
                let tmp = std::env::temp_dir().join(format!("unidbg_rs_ipa_{}_{exe}", std::process::id()));
                let mut bytes = Vec::with_capacity(entry.size() as usize);
                entry.read_to_end(&mut bytes)?;
                std::fs::write(&tmp, &bytes)?;
                let res = self.emu.load_macho(&tmp);
                let _ = std::fs::remove_file(&tmp);
                res?
            }
        };
        self.loaded = Some(module.clone());
        Ok(module)
    }

    pub fn emulator(&self) -> &DarwinEmulator {
        &self.emu
    }

    pub fn emulator_mut(&mut self) -> &mut DarwinEmulator {
        &mut self.emu
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firmware::IpswArchive;
    use std::io::Write;
    use unidbg_api::emulator::Emulator;
    use unidbg_unicorn2::unicorn_backend::UnicornBackend;
    use zip::write::SimpleFileOptions;

    #[test]
    fn parses_synthetic_dyld_shared_cache_and_maps_into_emulator() {
        // Build a synthetic dyld_v1 arm64 shared cache buffer in memory (1 page)
        let mut buf = vec![0u8; 0x2000];
        buf[0..16].copy_from_slice(b"dyld_v1   arm64\0");
        buf[0x10..0x14].copy_from_slice(&0x80u32.to_le_bytes()); // mappingOffset = 0x80 (headerSize)
        buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());    // mappingCount = 1
        buf[0x18..0x1c].copy_from_slice(&0xa0u32.to_le_bytes()); // imagesOffset = 0xa0
        buf[0x1c..0x20].copy_from_slice(&1u32.to_le_bytes());    // imagesCount = 1
        buf[0x58..0x68].copy_from_slice(&[0xABu8; 16]);          // uuid

        let base_vaddr = 0x1_8000_0000u64;
        // mapping[0] at 0x80
        buf[0x80..0x88].copy_from_slice(&base_vaddr.to_le_bytes());
        buf[0x88..0x90].copy_from_slice(&0x2000u64.to_le_bytes());
        buf[0x90..0x98].copy_from_slice(&0u64.to_le_bytes()); // fileOffset
        buf[0x98..0x9c].copy_from_slice(&5u32.to_le_bytes()); // maxProt RX
        buf[0x9c..0xa0].copy_from_slice(&5u32.to_le_bytes()); // initProt RX

        // image[0] at 0xa0
        buf[0xa0..0xa8].copy_from_slice(&(base_vaddr + 0x1000).to_le_bytes());
        buf[0xb8..0xbc].copy_from_slice(&0x100u32.to_le_bytes()); // pathFileOffset = 0x100
        let img_path = b"/usr/lib/libSystem.B.dylib\0";
        buf[0x100..0x100 + img_path.len()].copy_from_slice(img_path);
        buf[0x1000..0x1004].copy_from_slice(&0xfeed_facfu32.to_le_bytes());

        let sc = DyldSharedCache::parse(buf).unwrap();
        assert_eq!(sc.magic, "dyld_v1   arm64");
        assert_eq!(sc.uuid, [0xABu8; 16]);
        let found = sc.find_image("libSystem.B.dylib").unwrap();
        assert_eq!(found.address, base_vaddr + 0x1000);
        assert_eq!(
            sc.read_bytes_at(found.address, 4).unwrap(),
            0xfeed_facfu32.to_le_bytes()
        );

        let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());
        let mut emu = DarwinEmulator::new(Arch::Arm64, "cache_test", backend).unwrap();
        let (b, m) = emu.core_mut().parts_mut();
        assert_eq!(sc.map_into_emulator(b, m).unwrap(), 1);
        let mut hdr = [0u8; 4];
        emu.core().backend().mem_read(found.address, &mut hdr).unwrap();
        assert_eq!(hdr, 0xfeed_facfu32.to_le_bytes());
    }

    #[test]
    fn parses_synthetic_ipsw_build_manifest_and_opens_darwin_app() {
        let tmp = std::env::temp_dir().join(format!("unidbg_rs_ipsw_{}.ipsw", std::process::id()));
        {
            let f = File::create(&tmp).unwrap();
            let mut z = zip::ZipWriter::new(f);
            z.start_file("BuildManifest.plist", SimpleFileOptions::default()).unwrap();
            let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>ProductVersion</key><string>18.2</string>
  <key>ProductBuildVersion</key><string>22C152</string>
  <key>BuildIdentities</key><array><dict><key>Manifest</key><dict>
    <key>OS</key><dict><key>Info</key><dict><key>Path</key><string>090-12345.dmg</string></dict></dict>
  </dict></dict></array>
</dict></plist>"#;
            z.write_all(plist_xml.as_bytes()).unwrap();
            z.finish().unwrap();
        }

        let ipsw = IpswArchive::open(&tmp).unwrap();
        assert_eq!(ipsw.product_version(), Some("18.2"));
        assert_eq!(ipsw.product_build_version(), Some("22C152"));
        assert_eq!(ipsw.manifest_image_path("OS"), Some("090-12345.dmg"));
        let _ = std::fs::remove_file(&tmp);

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let dylib = root.join("unidbg/unidbg-ios/src/test/resources/example_binaries/libsubstrate_arm64.dylib");
        let mut app = DarwinApp::open(&dylib, |arch, mode| {
            Ok(Box::new(UnicornBackend::new(arch, mode)?))
        })
        .unwrap();
        assert_eq!(app.target_kind(), DarwinTargetKind::MachO);
        let loaded = app.load().unwrap();
        assert!(loaded.size > 0);
    }
}
