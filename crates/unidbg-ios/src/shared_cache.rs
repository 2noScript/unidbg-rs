use std::collections::HashMap;
use std::path::{Path, PathBuf};
use unidbg_api::arm::backend::{Backend, MemoryPerm};
use unidbg_api::error::{Result, UnidbgError};
use unidbg_api::memory::{align_down, align_up, Memory, MemoryManager, PAGE_SIZE};

const CACHE_SUBPATH: &str = "System/Library/Caches/com.apple.dyld/dyld_shared_cache_";
const ARCHS: [&str; 2] = ["arm64", "arm64e"];

const HEADER_SUBCACHE_ARRAY_OFF: usize = 0x188;
const HEADER_IMAGES_SPLIT_OFF: usize = 0x1c0;
const HEADER_OBJC_OPTS_OFF: usize = 0x1d0;
const HEADER_MAPPING_WITH_SLIDE_OFF: usize = 0x138;

#[derive(Debug, Clone)]
pub struct CacheMapping {
    pub address: u64,
    pub size: u64,
    pub file_offset: u64,
    pub max_prot: u32,
    pub init_prot: u32,
    pub flags: u64,
    pub file_index: usize,
}

#[derive(Debug, Clone)]
pub struct CacheImage {
    pub address: u64,
    pub mod_time: u64,
    pub inode: u64,
    pub path: String,
}

/// Parser & mapper for Apple `dyld_shared_cache` (`arm64` / `arm64e`, iOS 7–27 / macOS split caches).
pub struct DyldSharedCache {
    pub magic: String,
    pub uuid: [u8; 16],
    pub header_size: usize,
    pub objc_opts_offset: Option<u64>,
    pub mappings: Vec<CacheMapping>,
    pub images: Vec<CacheImage>,
    image_by_path: HashMap<String, usize>,
    files: Vec<Vec<u8>>,
}

impl DyldSharedCache {
    /// Locate `dyld_shared_cache_arm64` or `dyld_shared_cache_arm64e` inside an unpacked firmware directory.
    pub fn find_in_firmware(firmware_dir: impl AsRef<Path>) -> Result<Self> {
        let root = firmware_dir.as_ref();
        for arch in ARCHS {
            let rel = format!("{CACHE_SUBPATH}{arch}");
            let candidate = root.join(&rel);
            if candidate.is_file() {
                return Self::open(candidate);
            }
        }
        Err(UnidbgError::ElfLoad(format!(
            "dyld_shared_cache_{{arm64,arm64e}} not found under {}",
            root.display()
        )))
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let main_path = path.as_ref();
        let main_bytes = std::fs::read(main_path)?;
        let header_size = read_u32(&main_bytes, 0x10)? as usize;

        let mut extra_files: Vec<Vec<u8>> = Vec::new();
        if header_size > HEADER_IMAGES_SPLIT_OFF {
            let array_off = read_u32(&main_bytes, HEADER_SUBCACHE_ARRAY_OFF)? as usize;
            let count = read_u32(&main_bytes, HEADER_SUBCACHE_ARRAY_OFF + 4)? as usize;
            let has_named = header_size > HEADER_OBJC_OPTS_OFF;
            for i in 0..count {
                let suffix = if has_named {
                    read_cstr(&main_bytes, array_off + i * 56 + 24)
                } else {
                    format!(".{}", i + 1)
                };
                let sub_path = PathBuf::from(format!("{}{suffix}", main_path.display()));
                if sub_path.is_file() {
                    extra_files.push(std::fs::read(sub_path)?);
                }
            }
        }
        Self::parse_parts(main_bytes, extra_files)
    }

    pub fn parse(data: Vec<u8>) -> Result<Self> {
        Self::parse_parts(data, Vec::new())
    }

    pub fn parse_parts(main_bytes: Vec<u8>, extra_files: Vec<Vec<u8>>) -> Result<Self> {
        if main_bytes.len() < 0x68 || !main_bytes.starts_with(b"dyld_v1") {
            return Err(UnidbgError::ElfLoad(
                "invalid dyld_shared_cache magic (expected dyld_v1...)".into(),
            ));
        }

        let magic = String::from_utf8_lossy(&main_bytes[0..16])
            .trim_end_matches('\0')
            .trim()
            .to_string();
        let header_size = read_u32(&main_bytes, 0x10)? as usize;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&main_bytes[0x58..0x68]);

        let mut files = Vec::with_capacity(1 + extra_files.len());
        files.push(main_bytes);
        files.extend(extra_files);

        let mut mappings = Vec::new();
        for (file_idx, buf) in files.iter().enumerate() {
            let hsz = read_u32(buf, 0x10)? as usize;
            let moff = hsz; // in Apple dyld_shared_cache formats, mappingOffset is header_size or 0x10..0x18
            let actual_moff = read_u32(buf, 0x10)? as usize;
            let count = read_u32(buf, 0x14)? as usize;
            let _ = moff;
            let slide_arr_off = if hsz > HEADER_MAPPING_WITH_SLIDE_OFF {
                read_u32(buf, HEADER_MAPPING_WITH_SLIDE_OFF)? as usize
            } else {
                0
            };
            for i in 0..count {
                let entry = actual_moff + i * 32;
                if entry + 32 > buf.len() {
                    break;
                }
                let flags = if slide_arr_off != 0 && slide_arr_off + i * 56 + 48 <= buf.len() {
                    read_u64(buf, slide_arr_off + i * 56 + 40)?
                } else {
                    0
                };
                mappings.push(CacheMapping {
                    address: read_u64(buf, entry)?,
                    size: read_u64(buf, entry + 8)?,
                    file_offset: read_u64(buf, entry + 16)?,
                    max_prot: read_u32(buf, entry + 24)?,
                    init_prot: read_u32(buf, entry + 28)?,
                    flags,
                    file_index: file_idx,
                });
            }
        }

        let main = &files[0];
        let is_split = header_size > HEADER_IMAGES_SPLIT_OFF;
        let (images_off, images_cnt) = if is_split {
            (
                read_u32(main, HEADER_IMAGES_SPLIT_OFF)? as usize,
                read_u32(main, HEADER_IMAGES_SPLIT_OFF + 4)? as usize,
            )
        } else {
            (read_u32(main, 0x18)? as usize, read_u32(main, 0x1c)? as usize)
        };

        let mut images = Vec::with_capacity(images_cnt);
        let mut image_by_path = HashMap::with_capacity(images_cnt);
        for i in 0..images_cnt {
            let entry = images_off + i * 32;
            if entry + 32 > main.len() {
                break;
            }
            let address = read_u64(main, entry)?;
            let mod_time = read_u64(main, entry + 8)?;
            let inode = read_u64(main, entry + 16)?;
            let path_off = read_u32(main, entry + 24)? as usize;
            let path = read_cstr(main, path_off);
            image_by_path.insert(path.clone(), images.len());
            images.push(CacheImage {
                address,
                mod_time,
                inode,
                path,
            });
        }

        let objc_opts_offset = if header_size > HEADER_OBJC_OPTS_OFF {
            let v = read_u64(main, HEADER_OBJC_OPTS_OFF)?;
            (v != 0).then_some(v)
        } else {
            None
        };

        Ok(Self {
            magic,
            uuid,
            header_size,
            objc_opts_offset,
            mappings,
            images,
            image_by_path,
            files,
        })
    }

    pub fn find_image(&self, path_or_name: &str) -> Option<&CacheImage> {
        if let Some(&idx) = self.image_by_path.get(path_or_name) {
            return self.images.get(idx);
        }
        self.images.iter().find(|img| {
            img.path == path_or_name
                || Path::new(&img.path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    == Some(path_or_name)
        })
    }

    pub fn read_bytes_at(&self, vaddr: u64, len: usize) -> Option<Vec<u8>> {
        let map = self
            .mappings
            .iter()
            .find(|m| vaddr >= m.address && vaddr < m.address + m.size)?;
        let file = self.files.get(map.file_index)?;
        let off = (map.file_offset + (vaddr - map.address)) as usize;
        let end = off.checked_add(len)?.min(file.len());
        (off < end).then(|| file[off..end].to_vec())
    }

    /// Map `dyld_shared_cache` segments into guest virtual memory.
    pub fn map_into_emulator(
        &self,
        backend: &mut dyn Backend,
        memory: &mut MemoryManager,
    ) -> Result<usize> {
        let mut mapped_count = 0usize;
        for m in &self.mappings {
            if m.size == 0 {
                continue;
            }
            let base = align_down(m.address, PAGE_SIZE as u64);
            let end = align_up(m.address + m.size, PAGE_SIZE as u64);
            let total = (end - base) as usize;
            let mut perm = MemoryPerm::NONE;
            if m.init_prot & 1 != 0 {
                perm |= MemoryPerm::READ;
            }
            if m.init_prot & 2 != 0 {
                perm |= MemoryPerm::WRITE;
            }
            if m.init_prot & 4 != 0 {
                perm |= MemoryPerm::EXEC;
            }
            if perm.is_empty() {
                perm = MemoryPerm::READ;
            }
            memory.mmap_with_flags(backend, base, total, MemoryPerm::READ | MemoryPerm::WRITE, true)?;
            if let Some(buf) = self.files.get(m.file_index) {
                let start = m.file_offset as usize;
                let avail = buf.len().saturating_sub(start).min(m.size as usize);
                if avail > 0 {
                    backend.mem_write(m.address, &buf[start..start + avail])?;
                }
            }
            memory.mprotect(backend, base, total, perm)?;
            memory.set_region_label(base, total, "dyld_shared_cache");
            mapped_count += 1;
        }
        Ok(mapped_count)
    }
}

fn read_u32(data: &[u8], off: usize) -> Result<u32> {
    data.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| UnidbgError::ElfLoad(format!("dyld_shared_cache read_u32 OOB at {off:#x}")))
}

fn read_u64(data: &[u8], off: usize) -> Result<u64> {
    data.get(off..off + 8)
        .map(|s| {
            u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
        })
        .ok_or_else(|| UnidbgError::ElfLoad(format!("dyld_shared_cache read_u64 OOB at {off:#x}")))
}

fn read_cstr(data: &[u8], off: usize) -> String {
    if off >= data.len() {
        return String::new();
    }
    let mut end = off;
    while end < data.len() && data[end] != 0 {
        end += 1;
    }
    String::from_utf8_lossy(&data[off..end]).into_owned()
}
