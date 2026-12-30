use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use unidbg_api::error::{Result, UnidbgError};
use zip::ZipArchive;

pub const ACC_PUBLIC: u32 = 0x0001;
pub const ACC_NATIVE: u32 = 0x0100;
pub const ACC_STATIC: u32 = 0x0008;

#[derive(Debug, Clone)]
pub struct DexProto {
    pub shorty: String,
    pub return_type: String,
    pub params: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DexFieldId {
    pub class_name: String,
    pub type_name: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct DexMethodId {
    pub class_name: String,
    pub proto_idx: usize,
    pub name: String,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct DexTryItem {
    pub start_addr: u32,
    pub insn_count: u16,
    pub handlers: Vec<(Option<String>, u32)>,
}

#[derive(Debug, Clone)]
pub struct DexCodeItem {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub insns: Vec<u16>,
    pub tries: Vec<DexTryItem>,
}

#[derive(Debug, Clone)]
pub struct DexField {
    pub name: String,
    pub type_name: String,
    pub access_flags: u32,
}

#[derive(Debug, Clone)]
pub struct DexMethod {
    pub method_idx: usize,
    pub name: String,
    pub signature: String,
    pub params: Vec<String>,
    pub return_type: String,
    pub access_flags: u32,
    pub code: Option<DexCodeItem>,
}

#[derive(Debug, Clone)]
pub struct DexClass {
    pub descriptor: String,
    pub superclass: Option<String>,
    pub interfaces: Vec<String>,
    pub access_flags: u32,
    pub static_fields: Vec<DexField>,
    pub instance_fields: Vec<DexField>,
    pub methods: Vec<DexMethod>,
}

/// Parsed Android `.dex` file (`dex\n035..039`).
#[derive(Debug, Clone)]
pub struct DexFile {
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub protos: Vec<DexProto>,
    pub fields: Vec<DexFieldId>,
    pub methods: Vec<DexMethodId>,
    pub classes: HashMap<String, DexClass>,
}

impl DexFile {
    /// Load all `classes*.dex` entries from an `.apk`/`.jar`, or a raw `.dex` file.
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Vec<Self>> {
        let p = path.as_ref();
        let bytes = std::fs::read(p)?;
        if bytes.starts_with(b"dex\n") {
            return Ok(vec![Self::parse(&bytes)?]);
        }
        if bytes.starts_with(b"PK\x03\x04") {
            let file = std::fs::File::open(p)?;
            let mut archive = ZipArchive::new(file)
                .map_err(|e| UnidbgError::ElfLoad(format!("open archive {}: {e}", p.display())))?;
            let mut dex_names = Vec::new();
            for i in 0..archive.len() {
                if let Ok(entry) = archive.by_index(i) {
                    let name = entry.name();
                    if name.ends_with(".dex") && !name.contains('/') {
                        dex_names.push(name.to_string());
                    }
                }
            }
            dex_names.sort();
            let mut out = Vec::with_capacity(dex_names.len());
            for name in dex_names {
                let mut entry = archive
                    .by_name(&name)
                    .map_err(|e| UnidbgError::ElfLoad(format!("read {name}: {e}")))?;
                let mut dex_bytes = Vec::with_capacity(entry.size() as usize);
                entry.read_to_end(&mut dex_bytes)?;
                out.push(Self::parse(&dex_bytes)?);
            }
            return Ok(out);
        }
        Err(UnidbgError::ElfLoad(format!(
            "unsupported DEX/APK/JAR format: {}",
            p.display()
        )))
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 0x70 || !data.starts_with(b"dex\n") {
            return Err(UnidbgError::ElfLoad("invalid DEX header magic".into()));
        }

        let string_ids_size = read_u32(data, 0x38)? as usize;
        let string_ids_off = read_u32(data, 0x3c)? as usize;
        let type_ids_size = read_u32(data, 0x40)? as usize;
        let type_ids_off = read_u32(data, 0x44)? as usize;
        let proto_ids_size = read_u32(data, 0x48)? as usize;
        let proto_ids_off = read_u32(data, 0x4c)? as usize;
        let field_ids_size = read_u32(data, 0x50)? as usize;
        let field_ids_off = read_u32(data, 0x54)? as usize;
        let method_ids_size = read_u32(data, 0x58)? as usize;
        let method_ids_off = read_u32(data, 0x5c)? as usize;
        let class_defs_size = read_u32(data, 0x60)? as usize;
        let class_defs_off = read_u32(data, 0x64)? as usize;

        // 1. Strings
        let mut strings = Vec::with_capacity(string_ids_size);
        for i in 0..string_ids_size {
            let str_data_off = read_u32(data, string_ids_off + i * 4)? as usize;
            let mut cur = str_data_off;
            let _utf16_len = read_uleb128(data, &mut cur)?;
            let mut end = cur;
            while end < data.len() && data[end] != 0 {
                end += 1;
            }
            strings.push(decode_mutf8(&data[cur..end]));
        }

        // 2. Types
        let mut types = Vec::with_capacity(type_ids_size);
        for i in 0..type_ids_size {
            let idx = read_u32(data, type_ids_off + i * 4)? as usize;
            types.push(strings.get(idx).cloned().unwrap_or_default());
        }

        // 3. Protos
        let mut protos = Vec::with_capacity(proto_ids_size);
        for i in 0..proto_ids_size {
            let base = proto_ids_off + i * 12;
            let shorty_idx = read_u32(data, base)? as usize;
            let ret_idx = read_u32(data, base + 4)? as usize;
            let params_off = read_u32(data, base + 8)? as usize;
            let mut params = Vec::new();
            if params_off != 0 && params_off + 4 <= data.len() {
                let count = read_u32(data, params_off)? as usize;
                for p in 0..count {
                    let tid = read_u16(data, params_off + 4 + p * 2)? as usize;
                    params.push(types.get(tid).cloned().unwrap_or_default());
                }
            }
            protos.push(DexProto {
                shorty: strings.get(shorty_idx).cloned().unwrap_or_default(),
                return_type: types.get(ret_idx).cloned().unwrap_or_default(),
                params,
            });
        }

        // 4. Fields
        let mut fields = Vec::with_capacity(field_ids_size);
        for i in 0..field_ids_size {
            let base = field_ids_off + i * 8;
            let class_idx = read_u16(data, base)? as usize;
            let type_idx = read_u16(data, base + 2)? as usize;
            let name_idx = read_u32(data, base + 4)? as usize;
            fields.push(DexFieldId {
                class_name: types.get(class_idx).cloned().unwrap_or_default(),
                type_name: types.get(type_idx).cloned().unwrap_or_default(),
                name: strings.get(name_idx).cloned().unwrap_or_default(),
            });
        }

        // 5. Methods
        let mut methods = Vec::with_capacity(method_ids_size);
        for i in 0..method_ids_size {
            let base = method_ids_off + i * 8;
            let class_idx = read_u16(data, base)? as usize;
            let proto_idx = read_u16(data, base + 2)? as usize;
            let name_idx = read_u32(data, base + 4)? as usize;
            let proto = protos.get(proto_idx);
            let sig = if let Some(p) = proto {
                format!("({}){}", p.params.concat(), p.return_type)
            } else {
                "()V".to_string()
            };
            methods.push(DexMethodId {
                class_name: types.get(class_idx).cloned().unwrap_or_default(),
                proto_idx,
                name: strings.get(name_idx).cloned().unwrap_or_default(),
                signature: sig,
            });
        }

        // 6. Classes
        let mut classes = HashMap::with_capacity(class_defs_size);
        for i in 0..class_defs_size {
            let base = class_defs_off + i * 32;
            let class_idx = read_u32(data, base)? as usize;
            let access_flags = read_u32(data, base + 4)?;
            let super_idx = read_u32(data, base + 8)?;
            let interfaces_off = read_u32(data, base + 12)? as usize;
            let class_data_off = read_u32(data, base + 24)? as usize;

            let descriptor = types.get(class_idx).cloned().unwrap_or_default();
            let superclass = if super_idx == u32::MAX {
                None
            } else {
                types.get(super_idx as usize).cloned()
            };
            let mut interfaces = Vec::new();
            if interfaces_off != 0 && interfaces_off + 4 <= data.len() {
                let count = read_u32(data, interfaces_off)? as usize;
                for idx in 0..count {
                    let tid = read_u16(data, interfaces_off + 4 + idx * 2)? as usize;
                    if let Some(t) = types.get(tid) {
                        interfaces.push(t.clone());
                    }
                }
            }

            let mut static_fields = Vec::new();
            let mut instance_fields = Vec::new();
            let mut class_methods = Vec::new();

            if class_data_off != 0 && class_data_off < data.len() {
                let mut cur = class_data_off;
                let static_cnt = read_uleb128(data, &mut cur)? as usize;
                let instance_cnt = read_uleb128(data, &mut cur)? as usize;
                let direct_cnt = read_uleb128(data, &mut cur)? as usize;
                let virtual_cnt = read_uleb128(data, &mut cur)? as usize;

                let mut fidx = 0usize;
                for _ in 0..static_cnt {
                    fidx += read_uleb128(data, &mut cur)? as usize;
                    let flags = read_uleb128(data, &mut cur)?;
                    if let Some(fid) = fields.get(fidx) {
                        static_fields.push(DexField {
                            name: fid.name.clone(),
                            type_name: fid.type_name.clone(),
                            access_flags: flags,
                        });
                    }
                }

                fidx = 0;
                for _ in 0..instance_cnt {
                    fidx += read_uleb128(data, &mut cur)? as usize;
                    let flags = read_uleb128(data, &mut cur)?;
                    if let Some(fid) = fields.get(fidx) {
                        instance_fields.push(DexField {
                            name: fid.name.clone(),
                            type_name: fid.type_name.clone(),
                            access_flags: flags,
                        });
                    }
                }

                for count in [direct_cnt, virtual_cnt] {
                    let mut midx = 0usize;
                    for _ in 0..count {
                        midx += read_uleb128(data, &mut cur)? as usize;
                        let flags = read_uleb128(data, &mut cur)?;
                        let code_off = read_uleb128(data, &mut cur)? as usize;
                        let code = if code_off != 0 {
                            Some(parse_code_item(data, code_off, &types)?)
                        } else {
                            None
                        };
                        if let Some(mid) = methods.get(midx) {
                            let proto = &protos[mid.proto_idx];
                            class_methods.push(DexMethod {
                                method_idx: midx,
                                name: mid.name.clone(),
                                signature: mid.signature.clone(),
                                params: proto.params.clone(),
                                return_type: proto.return_type.clone(),
                                access_flags: flags,
                                code,
                            });
                        }
                    }
                }
            }

            classes.insert(
                descriptor.clone(),
                DexClass {
                    descriptor,
                    superclass,
                    interfaces,
                    access_flags,
                    static_fields,
                    instance_fields,
                    methods: class_methods,
                },
            );
        }

        Ok(Self {
            strings,
            types,
            protos,
            fields,
            methods,
            classes,
        })
    }
}

fn parse_code_item(data: &[u8], off: usize, types: &[String]) -> Result<DexCodeItem> {
    let registers_size = read_u16(data, off)?;
    let ins_size = read_u16(data, off + 2)?;
    let outs_size = read_u16(data, off + 4)?;
    let tries_size = read_u16(data, off + 6)? as usize;
    let insns_size = read_u32(data, off + 12)? as usize;

    let mut insns = Vec::with_capacity(insns_size);
    let insns_off = off + 16;
    for i in 0..insns_size {
        insns.push(read_u16(data, insns_off + i * 2)?);
    }

    let mut tries = Vec::new();
    if tries_size > 0 {
        let mut tries_off = insns_off + insns_size * 2;
        if insns_size % 2 == 1 {
            tries_off += 2; // 4-byte alignment padding
        }
        let handlers_base = tries_off + tries_size * 8;
        for t in 0..tries_size {
            let entry = tries_off + t * 8;
            let start_addr = read_u32(data, entry)?;
            let insn_count = read_u16(data, entry + 4)?;
            let handler_off = read_u16(data, entry + 6)? as usize;

            let mut cur = handlers_base + handler_off;
            let size = read_sleb128(data, &mut cur)?;
            let count = size.unsigned_abs() as usize;
            let mut handlers = Vec::with_capacity(count + 1);
            for _ in 0..count {
                let type_idx = read_uleb128(data, &mut cur)? as usize;
                let addr = read_uleb128(data, &mut cur)?;
                handlers.push((types.get(type_idx).cloned(), addr));
            }
            if size <= 0 {
                let catch_all = read_uleb128(data, &mut cur)?;
                handlers.push((None, catch_all));
            }
            tries.push(DexTryItem {
                start_addr,
                insn_count,
                handlers,
            });
        }
    }

    Ok(DexCodeItem {
        registers_size,
        ins_size,
        outs_size,
        insns,
        tries,
    })
}

fn read_u16(data: &[u8], off: usize) -> Result<u16> {
    data.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or_else(|| UnidbgError::ElfLoad(format!("DEX read_u16 out of bounds at {off:#x}")))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32> {
    data.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| UnidbgError::ElfLoad(format!("DEX read_u32 out of bounds at {off:#x}")))
}

fn read_uleb128(data: &[u8], cur: &mut usize) -> Result<u32> {
    let mut result = 0u32;
    for shift in (0..35).step_by(7) {
        let b = *data
            .get(*cur)
            .ok_or_else(|| UnidbgError::ElfLoad("DEX uleb128 EOF".into()))?;
        *cur += 1;
        result |= ((b & 0x7f) as u32) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
    }
    Err(UnidbgError::ElfLoad("invalid DEX uleb128".into()))
}

fn read_sleb128(data: &[u8], cur: &mut usize) -> Result<i32> {
    let mut result = 0i32;
    let mut shift = 0;
    loop {
        let b = *data
            .get(*cur)
            .ok_or_else(|| UnidbgError::ElfLoad("DEX sleb128 EOF".into()))?;
        *cur += 1;
        result |= ((b & 0x7f) as i32) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 32 && (b & 0x40) != 0 {
                result |= !0 << shift;
            }
            return Ok(result);
        }
        if shift >= 35 {
            return Err(UnidbgError::ElfLoad("invalid DEX sleb128".into()));
        }
    }
}

fn decode_mutf8(bytes: &[u8]) -> String {
    if bytes.is_ascii() {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut units = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        if (b0 & 0x80) == 0 {
            units.push(b0 as u16);
            i += 1;
        } else if (b0 & 0xe0) == 0xc0 && i + 1 < bytes.len() {
            let c = (((b0 & 0x1f) as u16) << 6) | ((bytes[i + 1] & 0x3f) as u16);
            units.push(c);
            i += 2;
        } else if (b0 & 0xf0) == 0xe0 && i + 2 < bytes.len() {
            let c = (((b0 & 0x0f) as u16) << 12)
                | (((bytes[i + 1] & 0x3f) as u16) << 6)
                | ((bytes[i + 2] & 0x3f) as u16);
            units.push(c);
            i += 3;
        } else {
            units.push(b0 as u16);
            i += 1;
        }
    }
    String::from_utf16_lossy(&units)
}
