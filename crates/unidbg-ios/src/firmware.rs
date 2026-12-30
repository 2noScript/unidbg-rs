use crate::shared_cache::DyldSharedCache;
use std::io::Read;
use std::path::{Path, PathBuf};
use unidbg_api::error::{Result, UnidbgError};
use zip::ZipArchive;

/// Reader for Apple `.ipsw` restore archives (`BuildManifest.plist` + OS / Cryptex entries).
pub struct IpswArchive {
    path: PathBuf,
    manifest: plist::Dictionary,
}

impl IpswArchive {
    pub const MANIFEST_NAME: &'static str = "BuildManifest.plist";
    pub const SYSTEM_OS_KEY: &'static str = "OS";
    pub const CRYPTEX_OS_KEY: &'static str = "Cryptex1,SystemOS";

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref().to_path_buf();
        let file = std::fs::File::open(&p)?;
        let mut archive = ZipArchive::new(file)
            .map_err(|e| UnidbgError::ElfLoad(format!("open ipsw {}: {e}", p.display())))?;
        let mut entry = archive
            .by_name(Self::MANIFEST_NAME)
            .map_err(|e| UnidbgError::ElfLoad(format!("{} missing: {e}", Self::MANIFEST_NAME)))?;
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut bytes)?;
        let val = plist::Value::from_reader(std::io::Cursor::new(&bytes))
            .map_err(|e| UnidbgError::ElfLoad(format!("parse {}: {e}", Self::MANIFEST_NAME)))?;
        let manifest = val
            .into_dictionary()
            .ok_or_else(|| UnidbgError::ElfLoad("BuildManifest.plist root is not dict".into()))?;
        Ok(Self { path: p, manifest })
    }

    pub fn product_version(&self) -> Option<&str> {
        self.manifest.get("ProductVersion").and_then(|v| v.as_string())
    }

    pub fn product_build_version(&self) -> Option<&str> {
        self.manifest
            .get("ProductBuildVersion")
            .and_then(|v| v.as_string())
    }

    /// Look up image filename inside the first `BuildIdentities[0].Manifest.<key>.Info.Path`.
    pub fn manifest_image_path(&self, key: &str) -> Option<&str> {
        let identities = self.manifest.get("BuildIdentities")?.as_array()?;
        let first = identities.first()?.as_dictionary()?;
        let man = first.get("Manifest")?.as_dictionary()?;
        let item = man.get(key)?.as_dictionary()?;
        let info = item.get("Info")?.as_dictionary()?;
        info.get("Path")?.as_string()
    }

    pub fn read_entry(&self, entry_name: &str) -> Result<Vec<u8>> {
        let file = std::fs::File::open(&self.path)?;
        let mut archive = ZipArchive::new(file)
            .map_err(|e| UnidbgError::ElfLoad(format!("open ipsw: {e}")))?;
        let mut entry = archive
            .by_name(entry_name)
            .map_err(|e| UnidbgError::ElfLoad(format!("ipsw entry {entry_name} missing: {e}")))?;
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

/// Directory-backed iOS/Darwin system firmware tree providing [`DyldSharedCache`].
#[derive(Debug, Clone)]
pub struct DarwinFirmware {
    root_dir: PathBuf,
}

impl DarwinFirmware {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn open_shared_cache(&self) -> Result<DyldSharedCache> {
        DyldSharedCache::find_in_firmware(&self.root_dir)
    }
}
