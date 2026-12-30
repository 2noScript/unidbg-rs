use crate::dex::{DexClass, DexFile, DexMethod, ACC_NATIVE, ACC_STATIC};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use unidbg_android::dvm::apk::ApkLibraryFile;
use unidbg_android::dvm::jni::Jni;
use unidbg_android::dvm::vm::DalvikVM;
use unidbg_android::emulator::{AndroidEmulator, AndroidEmulatorBuilder};
use unidbg_android::module::LinuxModule;
use unidbg_android::resolver::AndroidResolver;
use unidbg_api::arm::backend::Backend;
use unidbg_api::arm::{Arch, ArmMode};
use unidbg_api::emulator::Emulator;
use unidbg_api::error::{Result, UnidbgError};

/// Runtime value in the `unidbg-art` DEX interpreter.
#[derive(Debug, Clone, PartialEq)]
pub enum ArtValue {
    Void,
    Null,
    Bool(bool),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    String(String),
    Object(usize),
    Array(usize),
}

impl ArtValue {
    pub fn as_i32(&self) -> i32 {
        match self {
            ArtValue::Int(v) => *v,
            ArtValue::Bool(b) => i32::from(*b),
            ArtValue::Long(l) => *l as i32,
            ArtValue::Null => 0,
            _ => 0,
        }
    }

    pub fn as_i64(&self) -> i64 {
        match self {
            ArtValue::Long(v) => *v,
            ArtValue::Int(v) => *v as i64,
            ArtValue::Bool(b) => i64::from(*b),
            ArtValue::Null => 0,
            _ => 0,
        }
    }

    pub fn as_f32(&self) -> f32 {
        match self {
            ArtValue::Float(v) => *v,
            ArtValue::Int(bits) => f32::from_bits(*bits as u32),
            _ => 0.0,
        }
    }

    pub fn as_f64(&self) -> f64 {
        match self {
            ArtValue::Double(v) => *v,
            ArtValue::Long(bits) => f64::from_bits(*bits as u64),
            _ => 0.0,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            ArtValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, ArtValue::Null | ArtValue::Void)
    }

    fn is_wide_type(desc: &str) -> bool {
        desc == "J" || desc == "D"
    }
}

#[derive(Debug, Clone)]
pub enum HeapEntry {
    Instance {
        class: String,
        fields: HashMap<String, ArtValue>,
    },
    Array {
        elem_type: String,
        elements: Vec<ArtValue>,
    },
    StringBuilder(String),
    ArrayList(Vec<ArtValue>),
}

/// Callback for Xposed-style method replacement (`ArtMethod` hook).
pub type ArtHookCallback =
    Box<dyn FnMut(&mut ArtRuntime, Option<&ArtValue>, &[ArtValue]) -> Result<ArtValue>>;

/// Executes Dalvik DEX bytecode classes & bridges `native` methods into [`AndroidEmulator`].
pub struct ArtRuntime {
    dexes: Vec<DexFile>,
    class_index: HashMap<String, (usize, DexClass)>,
    static_fields: HashMap<String, ArtValue>,
    initialized_classes: HashSet<String>,
    heap: Vec<HeapEntry>,
    hooks: HashMap<(String, String, String), ArtHookCallback>,
    emulator: Option<(AndroidEmulator, DalvikVM)>,
    last_result: ArtValue,
    last_exception: Option<ArtValue>,
}

impl ArtRuntime {
    pub fn new(dexes: Vec<DexFile>) -> Self {
        let mut class_index = HashMap::new();
        for (dex_idx, dex) in dexes.iter().enumerate() {
            for (desc, cls) in &dex.classes {
                class_index
                    .entry(desc.clone())
                    .or_insert_with(|| (dex_idx, cls.clone()));
            }
        }
        Self {
            dexes,
            class_index,
            static_fields: HashMap::new(),
            initialized_classes: HashSet::new(),
            heap: Vec::new(),
            hooks: HashMap::new(),
            emulator: None,
            last_result: ArtValue::Void,
            last_exception: None,
        }
    }

    pub fn attach_emulator(&mut self, emu: AndroidEmulator, vm: DalvikVM) {
        self.emulator = Some((emu, vm));
    }

    pub fn emulator(&self) -> Option<&AndroidEmulator> {
        self.emulator.as_ref().map(|(e, _)| e)
    }

    pub fn emulator_mut(&mut self) -> Option<&mut AndroidEmulator> {
        self.emulator.as_mut().map(|(e, _)| e)
    }

    pub fn dex_files(&self) -> &[DexFile] {
        &self.dexes
    }

    pub fn find_class(&self, name: &str) -> Option<&DexClass> {
        let desc = normalize_descriptor(name);
        self.class_index.get(&desc).map(|(_, c)| c)
    }

    /// Replace any static/virtual/direct DEX method (Xposed-style hook).
    pub fn hook_method(
        &mut self,
        class_name: &str,
        method_name: &str,
        signature: &str,
        cb: ArtHookCallback,
    ) {
        let desc = normalize_descriptor(class_name);
        self.hooks
            .insert((desc, method_name.to_string(), signature.to_string()), cb);
    }

    pub fn new_instance(&mut self, class_desc: &str) -> Result<ArtValue> {
        let desc = normalize_descriptor(class_desc);
        if desc == "Ljava/lang/StringBuilder;" {
            let handle = self.alloc_heap(HeapEntry::StringBuilder(String::new()));
            return Ok(ArtValue::Object(handle));
        }
        if desc == "Ljava/util/ArrayList;" {
            let handle = self.alloc_heap(HeapEntry::ArrayList(Vec::new()));
            return Ok(ArtValue::Object(handle));
        }
        self.ensure_clinit(&desc)?;
        let handle = self.alloc_heap(HeapEntry::Instance {
            class: desc,
            fields: HashMap::new(),
        });
        Ok(ArtValue::Object(handle))
    }

    fn alloc_heap(&mut self, entry: HeapEntry) -> usize {
        self.heap.push(entry);
        self.heap.len() // 1-based handles
    }

    pub fn heap_get(&self, handle: usize) -> Option<&HeapEntry> {
        handle.checked_sub(1).and_then(|i| self.heap.get(i))
    }

    pub fn heap_get_mut(&mut self, handle: usize) -> Option<&mut HeapEntry> {
        handle.checked_sub(1).and_then(|i| self.heap.get_mut(i))
    }

    fn ensure_clinit(&mut self, class_desc: &str) -> Result<()> {
        if !self.initialized_classes.insert(class_desc.to_string()) {
            return Ok(());
        }
        if let Some((dex_idx, cls)) = self.class_index.get(class_desc).cloned() {
            if let Some(sup) = &cls.superclass {
                let _ = self.ensure_clinit(sup);
            }
            if cls.methods.iter().any(|m| m.name == "<clinit>" && m.signature == "()V") {
                let _ = self.invoke_method(dex_idx, class_desc, "<clinit>", "()V", &[]);
            }
        }
        Ok(())
    }

    pub fn call_static(
        &mut self,
        class_name: &str,
        method_name: &str,
        signature: &str,
        args: &[ArtValue],
    ) -> Result<ArtValue> {
        let desc = normalize_descriptor(class_name);
        self.ensure_clinit(&desc)?;
        let dex_idx = self
            .class_index
            .get(&desc)
            .map(|&(idx, _)| idx)
            .ok_or_else(|| UnidbgError::Jni(format!("ART class not found: {desc}")))?;
        self.invoke_method(dex_idx, &desc, method_name, signature, args)
    }

    fn resolve_method(
        &self,
        class_desc: &str,
        name: &str,
        sig: &str,
    ) -> Option<(usize, String, DexMethod)> {
        let mut cur = Some(class_desc.to_string());
        while let Some(desc) = cur {
            if let Some((dex_idx, cls)) = self.class_index.get(&desc) {
                if let Some(m) = cls
                    .methods
                    .iter()
                    .find(|m| m.name == name && m.signature == sig)
                {
                    return Some((*dex_idx, desc, m.clone()));
                }
                cur = cls.superclass.clone();
            } else {
                break;
            }
        }
        None
    }

    fn invoke_method(
        &mut self,
        caller_dex: usize,
        class_desc: &str,
        name: &str,
        sig: &str,
        args: &[ArtValue],
    ) -> Result<ArtValue> {
        let key = (class_desc.to_string(), name.to_string(), sig.to_string());
        if let Some(mut cb) = self.hooks.remove(&key) {
            let res = cb(self, None, args);
            self.hooks.insert(key, cb);
            return res;
        }

        if let Some(builtin) = self.try_builtin(class_desc, name, sig, args)? {
            return Ok(builtin);
        }

        let Some((dex_idx, owner_desc, method)) = self.resolve_method(class_desc, name, sig) else {
            // Gracefully ignore missing framework methods like Object.<init>
            if name == "<init>" {
                return Ok(ArtValue::Void);
            }
            return Err(UnidbgError::Jni(format!(
                "ART method not found: {class_desc}->{name}{sig}"
            )));
        };

        // Check hook on resolved owner class too
        let owner_key = (owner_desc.clone(), name.to_string(), sig.to_string());
        if let Some(mut cb) = self.hooks.remove(&owner_key) {
            let res = cb(self, None, args);
            self.hooks.insert(owner_key, cb);
            return res;
        }

        if (method.access_flags & ACC_NATIVE) != 0 {
            return self.invoke_native(&owner_desc, &method, args);
        }

        let Some(code) = &method.code else {
            return Ok(ArtValue::Void);
        };
        let target_dex = if dex_idx < self.dexes.len() {
            dex_idx
        } else {
            caller_dex
        };
        self.execute_code(target_dex, &owner_desc, &method, code, args)
    }

    fn invoke_native(
        &mut self,
        owner_desc: &str,
        method: &DexMethod,
        args: &[ArtValue],
    ) -> Result<ArtValue> {
        let Some((ref mut emu, ref vm)) = self.emulator else {
            return Err(UnidbgError::Jni(format!(
                "native method {owner_desc}->{} called without attached AndroidEmulator",
                method.name
            )));
        };
        let pkg_class = owner_desc
            .trim_start_matches('L')
            .trim_end_matches(';')
            .replace('_', "_1")
            .replace('/', "_");
        let sym_short = format!("Java_{pkg_class}_{}", method.name.replace('_', "_1"));
        let sym_long = format!(
            "{sym_short}__{}",
            method
                .params
                .concat()
                .replace('_', "_1")
                .replace('/', "_")
                .replace(';', "_2")
                .replace('[', "_3")
        );
        let addr = emu
            .find_symbol(&sym_long)
            .or_else(|| emu.find_symbol(&sym_short))
            .ok_or_else(|| UnidbgError::Jni(format!("native JNI symbol {sym_short} not found")))?;

        let is_static = (method.access_flags & ACC_STATIC) != 0;
        let cls_or_obj = if is_static {
            vm.resolve_class(owner_desc.trim_start_matches('L').trim_end_matches(';'))
        } else {
            vm.resolve_class(owner_desc.trim_start_matches('L').trim_end_matches(';'))
        };
        let param_start = if is_static { 0 } else { 1 };
        let mut call_args = vec![vm.jni_env_ptr(), cls_or_obj as u64];
        for (idx, ptype) in method.params.iter().enumerate() {
            let v = args.get(param_start + idx).unwrap_or(&ArtValue::Null);
            let encoded = match ptype.as_str() {
                "Ljava/lang/String;" => {
                    let s = v.as_str().unwrap_or("");
                    vm.add_local_string(s) as u64
                }
                "J" => v.as_i64() as u64,
                _ => v.as_i32() as u64,
            };
            call_args.push(encoded);
        }
        let raw = emu.call_function(addr, &call_args)?;
        Ok(match method.return_type.as_str() {
            "V" => ArtValue::Void,
            "Z" => ArtValue::Bool(raw != 0),
            "I" | "S" | "B" | "C" => ArtValue::Int(raw as i32),
            "J" => ArtValue::Long(raw as i64),
            "Ljava/lang/String;" => {
                let s = vm
                    .get_object(raw as i64)
                    .and_then(|o| o.as_str().map(str::to_string))
                    .unwrap_or_default();
                ArtValue::String(s)
            }
            _ => ArtValue::Int(raw as i32),
        })
    }

    fn try_builtin(
        &mut self,
        class_desc: &str,
        name: &str,
        sig: &str,
        args: &[ArtValue],
    ) -> Result<Option<ArtValue>> {
        match (class_desc, name, sig) {
            ("Ljava/lang/Object;", "<init>", "()V") => Ok(Some(ArtValue::Void)),
            ("Ljava/lang/StringBuilder;", "<init>", "()V") => Ok(Some(ArtValue::Void)),
            ("Ljava/lang/StringBuilder;", "<init>", "(Ljava/lang/String;)V") => {
                if let (Some(ArtValue::Object(h)), Some(s)) = (args.first(), args.get(1)) {
                    let text = self.format_val(s);
                    if let Some(HeapEntry::StringBuilder(sb)) = self.heap_get_mut(*h) {
                        *sb = text;
                    }
                }
                Ok(Some(ArtValue::Void))
            }
            ("Ljava/lang/StringBuilder;", "append", _) => {
                if let (Some(ArtValue::Object(h)), Some(arg)) = (args.first(), args.get(1)) {
                    let piece = self.format_val(arg);
                    if let Some(HeapEntry::StringBuilder(sb)) = self.heap_get_mut(*h) {
                        sb.push_str(&piece);
                    }
                    return Ok(Some(ArtValue::Object(*h)));
                }
                Ok(Some(ArtValue::Null))
            }
            ("Ljava/lang/StringBuilder;", "toString", "()Ljava/lang/String;") => {
                if let Some(ArtValue::Object(h)) = args.first() {
                    if let Some(HeapEntry::StringBuilder(sb)) = self.heap_get(*h) {
                        return Ok(Some(ArtValue::String(sb.clone())));
                    }
                }
                Ok(Some(ArtValue::String(String::new())))
            }
            ("Ljava/lang/String;", "length", "()I") => {
                let len = args.first().and_then(|v| v.as_str()).map_or(0, |s| s.encode_utf16().count() as i32);
                Ok(Some(ArtValue::Int(len)))
            }
            ("Ljava/lang/String;", "charAt", "(I)C") => {
                let idx = args.get(1).map_or(0, |v| v.as_i32()) as usize;
                let ch = args
                    .first()
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.encode_utf16().nth(idx))
                    .unwrap_or(0) as i32;
                Ok(Some(ArtValue::Int(ch)))
            }
            ("Ljava/lang/String;", "equals", "(Ljava/lang/Object;)Z") => {
                let eq = matches!((args.first(), args.get(1)), (Some(ArtValue::String(a)), Some(ArtValue::String(b))) if a == b);
                Ok(Some(ArtValue::Bool(eq)))
            }
            ("Ljava/lang/String;", "substring", "(II)Ljava/lang/String;") => {
                let s = args.first().and_then(|v| v.as_str()).unwrap_or("");
                let b = args.get(1).map_or(0, |v| v.as_i32()).max(0) as usize;
                let e = args.get(2).map_or(s.len() as i32, |v| v.as_i32()).max(0) as usize;
                let sub: String = s.chars().skip(b).take(e.saturating_sub(b)).collect();
                Ok(Some(ArtValue::String(sub)))
            }
            ("Ljava/lang/String;", "valueOf", "(I)Ljava/lang/String;") => {
                Ok(Some(ArtValue::String(args.first().map_or(0, |v| v.as_i32()).to_string())))
            }
            ("Ljava/lang/Integer;", "valueOf", "(I)Ljava/lang/Integer;") => {
                Ok(Some(ArtValue::Int(args.first().map_or(0, |v| v.as_i32()))))
            }
            ("Ljava/lang/Integer;", "intValue", "()I") => {
                Ok(Some(ArtValue::Int(args.first().map_or(0, |v| v.as_i32()))))
            }
            ("Ljava/lang/Integer;", "parseInt", "(Ljava/lang/String;)I") => {
                let n = args.first().and_then(|v| v.as_str()).and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
                Ok(Some(ArtValue::Int(n)))
            }
            ("Ljava/lang/Math;", "max", "(II)I") => {
                let a = args.first().map_or(0, |v| v.as_i32());
                let b = args.get(1).map_or(0, |v| v.as_i32());
                Ok(Some(ArtValue::Int(a.max(b))))
            }
            ("Ljava/lang/Math;", "min", "(II)I") => {
                let a = args.first().map_or(0, |v| v.as_i32());
                let b = args.get(1).map_or(0, |v| v.as_i32());
                Ok(Some(ArtValue::Int(a.min(b))))
            }
            ("Ljava/lang/Math;", "abs", "(I)I") => {
                Ok(Some(ArtValue::Int(args.first().map_or(0, |v| v.as_i32()).wrapping_abs())))
            }
            ("Ljava/lang/System;", "arraycopy", "(Ljava/lang/Object;ILjava/lang/Object;II)V") => {
                if let (
                    Some(ArtValue::Array(src_h)),
                    Some(src_pos),
                    Some(ArtValue::Array(dst_h)),
                    Some(dst_pos),
                    Some(len),
                ) = (
                    args.first(),
                    args.get(1).map(|v| v.as_i32().max(0) as usize),
                    args.get(2),
                    args.get(3).map(|v| v.as_i32().max(0) as usize),
                    args.get(4).map(|v| v.as_i32().max(0) as usize),
                ) {
                    let slice = if let Some(HeapEntry::Array { elements, .. }) = self.heap_get(*src_h) {
                        elements.get(src_pos..src_pos + len).map(|s| s.to_vec())
                    } else {
                        None
                    };
                    if let (Some(elems), Some(HeapEntry::Array { elements, .. })) =
                        (slice, self.heap_get_mut(*dst_h))
                    {
                        for (i, item) in elems.into_iter().enumerate() {
                            if let Some(slot) = elements.get_mut(dst_pos + i) {
                                *slot = item;
                            }
                        }
                    }
                }
                Ok(Some(ArtValue::Void))
            }
            ("Ljava/util/ArrayList;", "<init>", "()V") => Ok(Some(ArtValue::Void)),
            ("Ljava/util/ArrayList;", "add", "(Ljava/lang/Object;)Z") => {
                if let (Some(ArtValue::Object(h)), Some(val)) = (args.first(), args.get(1)) {
                    if let Some(HeapEntry::ArrayList(list)) = self.heap_get_mut(*h) {
                        list.push(val.clone());
                    }
                    return Ok(Some(ArtValue::Bool(true)));
                }
                Ok(Some(ArtValue::Bool(false)))
            }
            ("Ljava/util/ArrayList;", "size", "()I") => {
                let sz = if let Some(ArtValue::Object(h)) = args.first() {
                    if let Some(HeapEntry::ArrayList(list)) = self.heap_get(*h) {
                        list.len() as i32
                    } else { 0 }
                } else { 0 };
                Ok(Some(ArtValue::Int(sz)))
            }
            ("Ljava/util/ArrayList;", "get", "(I)Ljava/lang/Object;") => {
                let idx = args.get(1).map_or(0, |v| v.as_i32()) as usize;
                let item = if let Some(ArtValue::Object(h)) = args.first() {
                    if let Some(HeapEntry::ArrayList(list)) = self.heap_get(*h) {
                        list.get(idx).cloned().unwrap_or(ArtValue::Null)
                    } else { ArtValue::Null }
                } else { ArtValue::Null };
                Ok(Some(item))
            }
            _ => Ok(None),
        }
    }

    fn format_val(&self, v: &ArtValue) -> String {
        match v {
            ArtValue::String(s) => s.clone(),
            ArtValue::Int(i) => i.to_string(),
            ArtValue::Long(l) => l.to_string(),
            ArtValue::Bool(b) => b.to_string(),
            ArtValue::Float(f) => f.to_string(),
            ArtValue::Double(d) => d.to_string(),
            ArtValue::Null => "null".to_string(),
            ArtValue::Object(h) => match self.heap_get(*h) {
                Some(HeapEntry::StringBuilder(sb)) => sb.clone(),
                _ => format!("obj@{h}"),
            },
            ArtValue::Array(h) => format!("arr@{h}"),
            ArtValue::Void => String::new(),
        }
    }

    fn execute_code(
        &mut self,
        dex_idx: usize,
        _owner: &str,
        method: &DexMethod,
        code: &crate::dex::DexCodeItem,
        args: &[ArtValue],
    ) -> Result<ArtValue> {
        let mut regs = vec![ArtValue::Int(0); code.registers_size.max(1) as usize];
        let param_base = (code.registers_size as usize).saturating_sub(code.ins_size as usize);
        let is_static = (method.access_flags & ACC_STATIC) != 0;
        let mut r = param_base;
        let mut arg_i = 0usize;
        if !is_static {
            if let Some(this_val) = args.get(arg_i) {
                if r < regs.len() {
                    regs[r] = this_val.clone();
                }
            }
            r += 1;
            arg_i += 1;
        }
        for ptype in &method.params {
            if let Some(val) = args.get(arg_i) {
                if r < regs.len() {
                    regs[r] = val.clone();
                }
            }
            r += if ArtValue::is_wide_type(ptype) { 2 } else { 1 };
            arg_i += 1;
        }

        let insns = &code.insns;
        let mut pc: usize = 0;
        let mut steps = 0usize;
        const MAX_STEPS: usize = 2_000_000;

        while pc < insns.len() {
            steps += 1;
            if steps > MAX_STEPS {
                return Err(UnidbgError::Jni("ART interpreter exceeded instruction limit".into()));
            }
            let word0 = insns[pc];
            let op = (word0 & 0xff) as u8;
            let hi = (word0 >> 8) as usize;

            match op {
                0x00 => pc += 1, // nop (or data pseudo-op if reached)
                // move / move-object (12x)
                0x01 | 0x07 => {
                    let dst = hi & 0x0f;
                    let src = (hi >> 4) & 0x0f;
                    regs[dst] = regs[src].clone();
                    pc += 1;
                }
                // move/from16 / move-object/from16 (22x)
                0x02 | 0x08 => {
                    let src = insns[pc + 1] as usize;
                    regs[hi] = regs[src].clone();
                    pc += 2;
                }
                // move/16 / move-object/16 (32x)
                0x03 | 0x09 => {
                    let dst = insns[pc + 1] as usize;
                    let src = insns[pc + 2] as usize;
                    regs[dst] = regs[src].clone();
                    pc += 3;
                }
                // move-wide (12x)
                0x04 => {
                    let dst = hi & 0x0f;
                    let src = (hi >> 4) & 0x0f;
                    regs[dst] = regs[src].clone();
                    if dst + 1 < regs.len() && src + 1 < regs.len() {
                        regs[dst + 1] = regs[src + 1].clone();
                    }
                    pc += 1;
                }
                // move-wide/from16 (22x)
                0x05 => {
                    let src = insns[pc + 1] as usize;
                    regs[hi] = regs[src].clone();
                    if hi + 1 < regs.len() && src + 1 < regs.len() {
                        regs[hi + 1] = regs[src + 1].clone();
                    }
                    pc += 2;
                }
                // move-result / move-result-wide / move-result-object
                0x0a..=0x0c => {
                    regs[hi] = self.last_result.clone();
                    pc += 1;
                }
                // move-exception
                0x0d => {
                    regs[hi] = self.last_exception.take().unwrap_or(ArtValue::Null);
                    pc += 1;
                }
                // return-void
                0x0e => return Ok(ArtValue::Void),
                // return / return-wide / return-object
                0x0f..=0x11 => return Ok(regs[hi].clone()),
                // const/4 (11n)
                0x12 => {
                    let dst = hi & 0x0f;
                    let val = (((hi >> 4) as i32) << 28) >> 28;
                    regs[dst] = ArtValue::Int(val);
                    pc += 1;
                }
                // const/16 (21s)
                0x13 => {
                    let val = insns[pc + 1] as i16 as i32;
                    regs[hi] = ArtValue::Int(val);
                    pc += 2;
                }
                // const (31i)
                0x14 => {
                    let val = ((insns[pc + 2] as u32) << 16 | insns[pc + 1] as u32) as i32;
                    regs[hi] = ArtValue::Int(val);
                    pc += 3;
                }
                // const/high16 (21h)
                0x15 => {
                    let val = ((insns[pc + 1] as u32) << 16) as i32;
                    regs[hi] = ArtValue::Int(val);
                    pc += 2;
                }
                // const-wide/16 (21s)
                0x16 => {
                    let val = insns[pc + 1] as i16 as i64;
                    regs[hi] = ArtValue::Long(val);
                    pc += 2;
                }
                // const-wide/32 (31i)
                0x17 => {
                    let val = (((insns[pc + 2] as u32) << 16 | insns[pc + 1] as u32) as i32) as i64;
                    regs[hi] = ArtValue::Long(val);
                    pc += 3;
                }
                // const-wide (51l)
                0x18 => {
                    let val = (insns[pc + 1] as u64)
                        | ((insns[pc + 2] as u64) << 16)
                        | ((insns[pc + 3] as u64) << 32)
                        | ((insns[pc + 4] as u64) << 48);
                    regs[hi] = ArtValue::Long(val as i64);
                    pc += 5;
                }
                // const-wide/high16 (21h)
                0x19 => {
                    let val = ((insns[pc + 1] as u64) << 48) as i64;
                    regs[hi] = ArtValue::Long(val);
                    pc += 2;
                }
                // const-string (21c)
                0x1a => {
                    let sidx = insns[pc + 1] as usize;
                    let s = self.dexes[dex_idx].strings.get(sidx).cloned().unwrap_or_default();
                    regs[hi] = ArtValue::String(s);
                    pc += 2;
                }
                // const-string/jumbo (31c)
                0x1b => {
                    let sidx = ((insns[pc + 2] as u32) << 16 | insns[pc + 1] as u32) as usize;
                    let s = self.dexes[dex_idx].strings.get(sidx).cloned().unwrap_or_default();
                    regs[hi] = ArtValue::String(s);
                    pc += 3;
                }
                // const-class (21c)
                0x1c => {
                    let tidx = insns[pc + 1] as usize;
                    let t = self.dexes[dex_idx].types.get(tidx).cloned().unwrap_or_default();
                    regs[hi] = ArtValue::String(t);
                    pc += 2;
                }
                // monitor-enter / monitor-exit
                0x1d | 0x1e => pc += 1,
                // check-cast (21c)
                0x1f => pc += 2,
                // instance-of (22c)
                0x20 => {
                    let dst = hi & 0x0f;
                    let src = (hi >> 4) & 0x0f;
                    let tidx = insns[pc + 1] as usize;
                    let target = &self.dexes[dex_idx].types[tidx];
                    let matches = match (&regs[src], target.as_str()) {
                        (ArtValue::String(_), "Ljava/lang/String;" | "Ljava/lang/Object;") => true,
                        (ArtValue::Object(h), t) => matches!(self.heap_get(*h), Some(HeapEntry::Instance { class, .. }) if class == t || t == "Ljava/lang/Object;"),
                        _ => false,
                    };
                    regs[dst] = ArtValue::Int(i32::from(matches));
                    pc += 2;
                }
                // array-length (12x)
                0x21 => {
                    let dst = hi & 0x0f;
                    let arr = (hi >> 4) & 0x0f;
                    let len = match regs[arr] {
                        ArtValue::Array(h) => match self.heap_get(h) {
                            Some(HeapEntry::Array { elements, .. }) => elements.len() as i32,
                            _ => 0,
                        },
                        _ => 0,
                    };
                    regs[dst] = ArtValue::Int(len);
                    pc += 1;
                }
                // new-instance (21c)
                0x22 => {
                    let tidx = insns[pc + 1] as usize;
                    let tdesc = self.dexes[dex_idx].types[tidx].clone();
                    regs[hi] = self.new_instance(&tdesc)?;
                    pc += 2;
                }
                // new-array (22c)
                0x23 => {
                    let dst = hi & 0x0f;
                    let size_reg = (hi >> 4) & 0x0f;
                    let tidx = insns[pc + 1] as usize;
                    let tdesc = self.dexes[dex_idx].types[tidx].clone();
                    let len = regs[size_reg].as_i32().max(0) as usize;
                    let handle = self.alloc_heap(HeapEntry::Array {
                        elem_type: tdesc,
                        elements: vec![ArtValue::Int(0); len],
                    });
                    regs[dst] = ArtValue::Array(handle);
                    pc += 2;
                }
                // filled-new-array (35c)
                0x24 => {
                    let tidx = insns[pc + 1] as usize;
                    let tdesc = self.dexes[dex_idx].types[tidx].clone();
                    let vals = decode_35c_args(insns[pc], insns[pc + 2], &regs);
                    let handle = self.alloc_heap(HeapEntry::Array {
                        elem_type: tdesc,
                        elements: vals,
                    });
                    self.last_result = ArtValue::Array(handle);
                    pc += 3;
                }
                // fill-array-data (31t)
                0x26 => {
                    let rel = ((insns[pc + 2] as u32) << 16 | insns[pc + 1] as u32) as i32;
                    let data_pc = (pc as isize + rel as isize) as usize;
                    if let ArtValue::Array(h) = regs[hi] {
                        if data_pc + 4 <= insns.len() && insns[data_pc] == 0x0300 {
                            let elem_w = insns[data_pc + 1] as usize;
                            let count = ((insns[data_pc + 3] as u32) << 16 | insns[data_pc + 2] as u32) as usize;
                            let mut elems = Vec::with_capacity(count);
                            let raw_base = data_pc + 4;
                            for i in 0..count {
                                let v = match elem_w {
                                    1 => {
                                        let w = insns[raw_base + i / 2];
                                        let b = if i % 2 == 0 { (w & 0xff) as i8 } else { (w >> 8) as i8 };
                                        ArtValue::Int(b as i32)
                                    }
                                    2 => ArtValue::Int(insns[raw_base + i] as i16 as i32),
                                    4 => {
                                        let w = (insns[raw_base + i * 2 + 1] as u32) << 16
                                            | insns[raw_base + i * 2] as u32;
                                        ArtValue::Int(w as i32)
                                    }
                                    8 => {
                                        let w = (insns[raw_base + i * 4] as u64)
                                            | ((insns[raw_base + i * 4 + 1] as u64) << 16)
                                            | ((insns[raw_base + i * 4 + 2] as u64) << 32)
                                            | ((insns[raw_base + i * 4 + 3] as u64) << 48);
                                        ArtValue::Long(w as i64)
                                    }
                                    _ => ArtValue::Int(0),
                                };
                                elems.push(v);
                            }
                            if let Some(HeapEntry::Array { elements, .. }) = self.heap_get_mut(h) {
                                *elements = elems;
                            }
                        }
                    }
                    pc += 3;
                }
                // throw (11x)
                0x27 => {
                    let exc = regs[hi].clone();
                    if let Some(target_pc) = find_catch_handler(&code.tries, pc as u32) {
                        self.last_exception = Some(exc);
                        pc = target_pc as usize;
                    } else {
                        return Err(UnidbgError::Jni(format!(
                            "uncaught DEX exception in {}->{}: {:?}",
                            method.name, method.signature, exc
                        )));
                    }
                }
                // goto (10t)
                0x28 => {
                    let off = (hi as i8) as isize;
                    pc = (pc as isize + off) as usize;
                }
                // goto/16 (20t)
                0x29 => {
                    let off = (insns[pc + 1] as i16) as isize;
                    pc = (pc as isize + off) as usize;
                }
                // goto/32 (30t)
                0x2a => {
                    let off = (((insns[pc + 2] as u32) << 16) | insns[pc + 1] as u32) as i32 as isize;
                    pc = (pc as isize + off) as usize;
                }
                // packed-switch / sparse-switch (31t)
                0x2b | 0x2c => {
                    let rel = ((insns[pc + 2] as u32) << 16 | insns[pc + 1] as u32) as i32;
                    let tbl_pc = (pc as isize + rel as isize) as usize;
                    let key = regs[hi].as_i32();
                    let mut jumped = false;
                    if tbl_pc + 2 <= insns.len() {
                        let size = insns[tbl_pc + 1] as usize;
                        if op == 0x2b && insns[tbl_pc] == 0x0100 {
                            let first_key = ((insns[tbl_pc + 3] as u32) << 16 | insns[tbl_pc + 2] as u32) as i32;
                            if key >= first_key && ((key - first_key) as usize) < size {
                                let idx = (key - first_key) as usize;
                                let off = ((insns[tbl_pc + 4 + idx * 2 + 1] as u32) << 16
                                    | insns[tbl_pc + 4 + idx * 2] as u32) as i32;
                                pc = (pc as isize + off as isize) as usize;
                                jumped = true;
                            }
                        } else if op == 0x2c && insns[tbl_pc] == 0x0200 {
                            for i in 0..size {
                                let k = ((insns[tbl_pc + 2 + i * 2 + 1] as u32) << 16
                                    | insns[tbl_pc + 2 + i * 2] as u32) as i32;
                                if k == key {
                                    let tgt_base = tbl_pc + 2 + size * 2;
                                    let off = ((insns[tgt_base + i * 2 + 1] as u32) << 16
                                        | insns[tgt_base + i * 2] as u32) as i32;
                                    pc = (pc as isize + off as isize) as usize;
                                    jumped = true;
                                    break;
                                }
                            }
                        }
                    }
                    if !jumped {
                        pc += 3;
                    }
                }
                // cmpl-float / cmpg-float / cmpl-double / cmpg-double / cmp-long (23x)
                0x2d..=0x31 => {
                    let w1 = insns[pc + 1];
                    let b = (w1 & 0xff) as usize;
                    let c = (w1 >> 8) as usize;
                    let res = match op {
                        0x2d | 0x2e => {
                            let (x, y) = (regs[b].as_f32(), regs[c].as_f32());
                            if x.is_nan() || y.is_nan() { if op == 0x2d { -1 } else { 1 } }
                            else if x < y { -1 } else if x > y { 1 } else { 0 }
                        }
                        0x2f | 0x30 => {
                            let (x, y) = (regs[b].as_f64(), regs[c].as_f64());
                            if x.is_nan() || y.is_nan() { if op == 0x2f { -1 } else { 1 } }
                            else if x < y { -1 } else if x > y { 1 } else { 0 }
                        }
                        _ => regs[b].as_i64().cmp(&regs[c].as_i64()) as i32,
                    };
                    regs[hi] = ArtValue::Int(res);
                    pc += 2;
                }
                // if-eq..if-le (22t)
                0x32..=0x37 => {
                    let va = hi & 0x0f;
                    let vb = (hi >> 4) & 0x0f;
                    let a = regs[va].as_i32();
                    let b = regs[vb].as_i32();
                    let taken = match op {
                        0x32 => a == b,
                        0x33 => a != b,
                        0x34 => a < b,
                        0x35 => a >= b,
                        0x36 => a > b,
                        _ => a <= b,
                    };
                    pc = if taken {
                        (pc as isize + (insns[pc + 1] as i16) as isize) as usize
                    } else {
                        pc + 2
                    };
                }
                // if-eqz..if-lez (21t)
                0x38..=0x3d => {
                    let v = if regs[hi].is_null() { 0 } else if matches!(regs[hi], ArtValue::Object(_) | ArtValue::Array(_) | ArtValue::String(_)) { 1 } else { regs[hi].as_i32() };
                    let taken = match op {
                        0x38 => v == 0,
                        0x39 => v != 0,
                        0x3a => v < 0,
                        0x3b => v >= 0,
                        0x3c => v > 0,
                        _ => v <= 0,
                    };
                    pc = if taken {
                        (pc as isize + (insns[pc + 1] as i16) as isize) as usize
                    } else {
                        pc + 2
                    };
                }
                // aget* (23x)
                0x44..=0x4a => {
                    let w1 = insns[pc + 1];
                    let arr_r = (w1 & 0xff) as usize;
                    let idx_r = (w1 >> 8) as usize;
                    let idx = regs[idx_r].as_i32() as usize;
                    let val = if let ArtValue::Array(h) = regs[arr_r] {
                        if let Some(HeapEntry::Array { elements, .. }) = self.heap_get(h) {
                            elements.get(idx).cloned().unwrap_or(ArtValue::Int(0))
                        } else { ArtValue::Int(0) }
                    } else { ArtValue::Int(0) };
                    regs[hi] = val;
                    pc += 2;
                }
                // aput* (23x)
                0x4b..=0x51 => {
                    let w1 = insns[pc + 1];
                    let arr_r = (w1 & 0xff) as usize;
                    let idx_r = (w1 >> 8) as usize;
                    let idx = regs[idx_r].as_i32() as usize;
                    let val = regs[hi].clone();
                    if let ArtValue::Array(h) = regs[arr_r] {
                        if let Some(HeapEntry::Array { elements, .. }) = self.heap_get_mut(h) {
                            if let Some(slot) = elements.get_mut(idx) {
                                *slot = val;
                            }
                        }
                    }
                    pc += 2;
                }
                // iget* (22c)
                0x52..=0x58 => {
                    let dst = hi & 0x0f;
                    let obj_r = (hi >> 4) & 0x0f;
                    let fidx = insns[pc + 1] as usize;
                    let fname = self.dexes[dex_idx].fields[fidx].name.clone();
                    let val = if let ArtValue::Object(h) = regs[obj_r] {
                        if let Some(HeapEntry::Instance { fields, .. }) = self.heap_get(h) {
                            fields.get(&fname).cloned().unwrap_or(ArtValue::Int(0))
                        } else { ArtValue::Int(0) }
                    } else { ArtValue::Int(0) };
                    regs[dst] = val;
                    pc += 2;
                }
                // iput* (22c)
                0x59..=0x5f => {
                    let src = hi & 0x0f;
                    let obj_r = (hi >> 4) & 0x0f;
                    let fidx = insns[pc + 1] as usize;
                    let fname = self.dexes[dex_idx].fields[fidx].name.clone();
                    let val = regs[src].clone();
                    if let ArtValue::Object(h) = regs[obj_r] {
                        if let Some(HeapEntry::Instance { fields, .. }) = self.heap_get_mut(h) {
                            fields.insert(fname, val);
                        }
                    }
                    pc += 2;
                }
                // sget* (21c)
                0x60..=0x66 => {
                    let fidx = insns[pc + 1] as usize;
                    let fid = &self.dexes[dex_idx].fields[fidx];
                    let fclass = fid.class_name.clone();
                    let key = format!("{}->{}", fid.class_name, fid.name);
                    self.ensure_clinit(&fclass)?;
                    regs[hi] = self.static_fields.get(&key).cloned().unwrap_or(ArtValue::Int(0));
                    pc += 2;
                }
                // sput* (21c)
                0x67..=0x6d => {
                    let fidx = insns[pc + 1] as usize;
                    let fid = &self.dexes[dex_idx].fields[fidx];
                    let fclass = fid.class_name.clone();
                    let key = format!("{}->{}", fid.class_name, fid.name);
                    self.ensure_clinit(&fclass)?;
                    self.static_fields.insert(key, regs[hi].clone());
                    pc += 2;
                }
                // invoke-{virtual,super,direct,static,interface} (35c) and /range (3rc)
                0x6e..=0x72 | 0x74..=0x78 => {
                    let midx = insns[pc + 1] as usize;
                    let mid = self.dexes[dex_idx].methods[midx].clone();
                    let raw_regs = if op <= 0x72 {
                        decode_35c_reg_indices(insns[pc], insns[pc + 2])
                    } else {
                        let count = hi;
                        let start = insns[pc + 2] as usize;
                        (start..start + count).collect()
                    };
                    let params = &self.dexes[dex_idx].protos[mid.proto_idx].params;
                    let is_static_call = op == 0x71 || op == 0x77;
                    let mut call_args = Vec::new();
                    let mut ri = 0usize;
                    if !is_static_call && ri < raw_regs.len() {
                        call_args.push(regs[raw_regs[ri]].clone());
                        ri += 1;
                    }
                    for p in params {
                        if ri < raw_regs.len() {
                            call_args.push(regs[raw_regs[ri]].clone());
                        }
                        ri += if ArtValue::is_wide_type(p) { 2 } else { 1 };
                    }
                    self.last_result = self.invoke_method(
                        dex_idx,
                        &mid.class_name,
                        &mid.name,
                        &mid.signature,
                        &call_args,
                    )?;
                    pc += 3;
                }
                // unary ops (12x)
                0x7b..=0x8f => {
                    let dst = hi & 0x0f;
                    let src = (hi >> 4) & 0x0f;
                    regs[dst] = eval_unop(op, &regs[src]);
                    pc += 1;
                }
                // binary ops (23x)
                0x90..=0xaf => {
                    let w1 = insns[pc + 1];
                    let b = (w1 & 0xff) as usize;
                    let c = (w1 >> 8) as usize;
                    regs[hi] = eval_binop(op - 0x90, &regs[b], &regs[c]);
                    pc += 2;
                }
                // binary ops /2addr (12x)
                0xb0..=0xcf => {
                    let dst = hi & 0x0f;
                    let src = (hi >> 4) & 0x0f;
                    regs[dst] = eval_binop(op - 0xb0, &regs[dst], &regs[src]);
                    pc += 1;
                }
                // binary ops /lit16 (22s)
                0xd0..=0xd7 => {
                    let dst = hi & 0x0f;
                    let src = (hi >> 4) & 0x0f;
                    let lit = insns[pc + 1] as i16 as i32;
                    regs[dst] = eval_lit_op(op - 0xd0, regs[src].as_i32(), lit);
                    pc += 2;
                }
                // binary ops /lit8 (22b)
                0xd8..=0xe2 => {
                    let w1 = insns[pc + 1];
                    let src = (w1 & 0xff) as usize;
                    let lit = ((w1 >> 8) as i8) as i32;
                    regs[hi] = eval_lit_op(op - 0xd8, regs[src].as_i32(), lit);
                    pc += 2;
                }
                other => {
                    return Err(UnidbgError::Jni(format!(
                        "unsupported Dalvik opcode {other:#04x} at pc={pc} in {}->{}",
                        method.name, method.signature
                    )));
                }
            }
        }
        Ok(ArtValue::Void)
    }
}

fn find_catch_handler(tries: &[crate::dex::DexTryItem], pc: u32) -> Option<u32> {
    for t in tries {
        if pc >= t.start_addr && pc < t.start_addr + t.insn_count as u32 {
            if let Some((_, addr)) = t.handlers.first() {
                return Some(*addr);
            }
        }
    }
    None
}

fn decode_35c_reg_indices(w0: u16, w2: u16) -> Vec<usize> {
    let count = ((w0 >> 12) & 0x0f) as usize;
    let g = ((w0 >> 8) & 0x0f) as usize;
    let c = (w2 & 0x0f) as usize;
    let d = ((w2 >> 4) & 0x0f) as usize;
    let e = ((w2 >> 8) & 0x0f) as usize;
    let f = ((w2 >> 12) & 0x0f) as usize;
    [c, d, e, f, g].into_iter().take(count).collect()
}

fn decode_35c_args(w0: u16, w2: u16, regs: &[ArtValue]) -> Vec<ArtValue> {
    decode_35c_reg_indices(w0, w2)
        .into_iter()
        .map(|i| regs.get(i).cloned().unwrap_or(ArtValue::Int(0)))
        .collect()
}

fn eval_unop(op: u8, v: &ArtValue) -> ArtValue {
    match op {
        0x7b => ArtValue::Int(v.as_i32().wrapping_neg()),
        0x7c => ArtValue::Int(!v.as_i32()),
        0x7d => ArtValue::Long(v.as_i64().wrapping_neg()),
        0x7e => ArtValue::Long(!v.as_i64()),
        0x7f => ArtValue::Float(-v.as_f32()),
        0x80 => ArtValue::Double(-v.as_f64()),
        0x81 => ArtValue::Long(v.as_i32() as i64),
        0x82 => ArtValue::Float(v.as_i32() as f32),
        0x83 => ArtValue::Double(v.as_i32() as f64),
        0x84 => ArtValue::Int(v.as_i64() as i32),
        0x85 => ArtValue::Float(v.as_i64() as f32),
        0x86 => ArtValue::Double(v.as_i64() as f64),
        0x87 => ArtValue::Int(v.as_f32() as i32),
        0x88 => ArtValue::Long(v.as_f32() as i64),
        0x89 => ArtValue::Double(v.as_f32() as f64),
        0x8a => ArtValue::Int(v.as_f64() as i32),
        0x8b => ArtValue::Long(v.as_f64() as i64),
        0x8c => ArtValue::Float(v.as_f64() as f32),
        0x8d => ArtValue::Int((v.as_i32() as i8) as i32),
        0x8e => ArtValue::Int((v.as_i32() as u16) as i32),
        _ => ArtValue::Int((v.as_i32() as i16) as i32),
    }
}

fn eval_binop(sub: u8, lhs: &ArtValue, rhs: &ArtValue) -> ArtValue {
    match sub {
        0x00..=0x0a => {
            let (a, b) = (lhs.as_i32(), rhs.as_i32());
            let r = match sub {
                0x00 => a.wrapping_add(b),
                0x01 => a.wrapping_sub(b),
                0x02 => a.wrapping_mul(b),
                0x03 => a.checked_div(b).unwrap_or(0),
                0x04 => a.checked_rem(b).unwrap_or(0),
                0x05 => a & b,
                0x06 => a | b,
                0x07 => a ^ b,
                0x08 => a.wrapping_shl((b & 0x1f) as u32),
                0x09 => a.wrapping_shr((b & 0x1f) as u32),
                _ => ((a as u32).wrapping_shr((b & 0x1f) as u32)) as i32,
            };
            ArtValue::Int(r)
        }
        0x0b..=0x15 => {
            let (a, b) = (lhs.as_i64(), rhs.as_i64());
            let s = (rhs.as_i32() & 0x3f) as u32;
            let r = match sub - 0x0b {
                0x00 => a.wrapping_add(b),
                0x01 => a.wrapping_sub(b),
                0x02 => a.wrapping_mul(b),
                0x03 => a.checked_div(b).unwrap_or(0),
                0x04 => a.checked_rem(b).unwrap_or(0),
                0x05 => a & b,
                0x06 => a | b,
                0x07 => a ^ b,
                0x08 => a.wrapping_shl(s),
                0x09 => a.wrapping_shr(s),
                _ => ((a as u64).wrapping_shr(s)) as i64,
            };
            ArtValue::Long(r)
        }
        0x16..=0x1a => {
            let (a, b) = (lhs.as_f32(), rhs.as_f32());
            let r = match sub - 0x16 {
                0 => a + b,
                1 => a - b,
                2 => a * b,
                3 => a / b,
                _ => a % b,
            };
            ArtValue::Float(r)
        }
        _ => {
            let (a, b) = (lhs.as_f64(), rhs.as_f64());
            let r = match sub - 0x1b {
                0 => a + b,
                1 => a - b,
                2 => a * b,
                3 => a / b,
                _ => a % b,
            };
            ArtValue::Double(r)
        }
    }
}

fn eval_lit_op(sub: u8, a: i32, b: i32) -> ArtValue {
    let r = match sub {
        0 => a.wrapping_add(b),
        1 => b.wrapping_sub(a), // rsub-int
        2 => a.wrapping_mul(b),
        3 => a.checked_div(b).unwrap_or(0),
        4 => a.checked_rem(b).unwrap_or(0),
        5 => a & b,
        6 => a | b,
        7 => a ^ b,
        8 => a.wrapping_shl((b & 0x1f) as u32),
        9 => a.wrapping_shr((b & 0x1f) as u32),
        _ => ((a as u32).wrapping_shr((b & 0x1f) as u32)) as i32,
    };
    ArtValue::Int(r)
}

fn normalize_descriptor(name: &str) -> String {
    if name.starts_with('L') && name.ends_with(';') {
        name.to_string()
    } else {
        format!("L{};", name.replace('.', "/"))
    }
}

/// Fluent builder for [`ArtApp`] mirroring upstream `ArtApp.Builder`.
pub struct ArtAppBuilder {
    path: std::path::PathBuf,
    res_dir: Option<std::path::PathBuf>,
    sdk: u32,
    is_64_bit: bool,
}

impl ArtAppBuilder {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            res_dir: None,
            sdk: 36,
            is_64_bit: true,
        }
    }

    pub fn res_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.res_dir = Some(dir.into());
        self
    }

    pub fn sdk(mut self, sdk: u32) -> Self {
        self.sdk = sdk;
        self
    }

    pub fn build<F>(self, backend_factory: F) -> Result<ArtApp>
    where
        F: FnOnce(Arch, ArmMode) -> Result<Box<dyn Backend>>,
    {
        let dexes = DexFile::load_from_path(&self.path)?;
        let mut runtime = ArtRuntime::new(dexes);
        let arch = if self.is_64_bit { Arch::Arm64 } else { Arch::Arm32 };
        let mode = if self.is_64_bit { ArmMode::Arm64 } else { ArmMode::Arm32 };
        let backend = backend_factory(arch, mode)?;
        let mut emu_b = AndroidEmulatorBuilder::new(arch).process_name("com.example.art");
        if let Some(ref res) = self.res_dir {
            emu_b = emu_b.resolver(AndroidResolver::new(self.sdk, arch, res));
        }
        let mut emu = emu_b.build(backend)?;
        let vm = DalvikVM::init(&mut emu)?;
        runtime.attach_emulator(emu, vm);
        let is_apk = self.path.extension().and_then(|e| e.to_str()) == Some("apk");
        Ok(ArtApp {
            file: self.path,
            is_apk,
            runtime,
        })
    }
}

/// High-level facade for executing Java/DEX code and native JNI methods (`ArtApp`).
pub struct ArtApp {
    file: std::path::PathBuf,
    is_apk: bool,
    runtime: ArtRuntime,
}

impl ArtApp {
    pub fn builder(path: impl AsRef<Path>) -> ArtAppBuilder {
        ArtAppBuilder::new(path)
    }

    pub fn open<F>(path: impl AsRef<Path>, backend_factory: F) -> Result<Self>
    where
        F: FnOnce(Arch, ArmMode) -> Result<Box<dyn Backend>>,
    {
        Self::builder(path).build(backend_factory)
    }

    pub fn set_jni(&self, jni: Box<dyn Jni>) {
        if let Some((_, ref vm)) = self.runtime.emulator {
            vm.set_jni(jni);
        }
    }

    pub fn load_library(&mut self, name: &str) -> Result<LinuxModule> {
        let so_name = if name.starts_with("lib") && name.ends_with(".so") {
            name.to_string()
        } else {
            format!("lib{name}.so")
        };
        let (ref mut emu, ref vm) = self
            .runtime
            .emulator
            .as_mut()
            .ok_or_else(|| UnidbgError::Jni("no emulator attached".into()))?;
        let module = if self.is_apk {
            let apk = ApkLibraryFile::new(&self.file, &so_name, emu.core().arch());
            emu.load_library_file(&apk, true)?
        } else {
            let path = self.file.parent().unwrap_or(Path::new(".")).join(so_name);
            emu.load_library(path, true)?
        };
        emu.call_init_functions(&module)?;
        let _ = vm.call_jni_onload(emu, &module)?;
        Ok(module)
    }

    pub fn hook_method(
        &mut self,
        class_name: &str,
        method_name: &str,
        signature: &str,
        cb: ArtHookCallback,
    ) {
        self.runtime.hook_method(class_name, method_name, signature, cb);
    }

    pub fn call_static(
        &mut self,
        class_name: &str,
        method_name: &str,
        signature: &str,
        args: &[ArtValue],
    ) -> Result<ArtValue> {
        self.runtime.call_static(class_name, method_name, signature, args)
    }

    pub fn runtime(&self) -> &ArtRuntime {
        &self.runtime
    }

    pub fn runtime_mut(&mut self) -> &mut ArtRuntime {
        &mut self.runtime
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dex::{DexCodeItem, DexFieldId, DexMethodId, DexProto, ACC_PUBLIC};
    use std::path::PathBuf;
    use unidbg_unicorn2::unicorn_backend::UnicornBackend;

    #[test]
    fn parses_real_unidbg_art_apks_and_jars() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let host_dex = root.join("unidbg/unidbg-art/src/main/resources/com/github/unidbg/art/host.dex");
        let parsed = DexFile::load_from_path(&host_dex).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(!parsed[0].classes.is_empty());

        let dex_jar = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/dex.jar");
        let jar_dexes = DexFile::load_from_path(&dex_jar).unwrap();
        assert!(!jar_dexes.is_empty());
        assert!(!jar_dexes[0].methods.is_empty());

        let guest_apk = root.join("unidbg/unidbg-art/src/test/resources/guest.apk");
        let app = ArtApp::open(&guest_apk, |arch, mode| {
            Ok(Box::new(UnicornBackend::new(arch, mode)?))
        })
        .unwrap();
        assert!(!app.runtime().dex_files().is_empty());
        assert!(app.runtime().find_class("android/app/Application").is_some()
            || !app.runtime().dex_files()[0].classes.is_empty());
        let _ = PathBuf::new();
    }

    #[test]
    fn executes_dalvik_bytecode_loops_strings_and_hooks() {
        // Synthesize a minimal DexFile containing a class `Lcom/example/Calc;` with:
        //   static int sumLoop(int n): sum = 0; for (i = 1..=n) sum += i; return sum;
        //   static String greet(String name): return "hi," + name;
        let strings = vec![
            "I".into(),
            "Lcom/example/Calc;".into(),
            "Ljava/lang/Object;".into(),
            "Ljava/lang/String;".into(),
            "Ljava/lang/StringBuilder;".into(),
            "<init>".into(),
            "append".into(),
            "greet".into(),
            "hi,".into(),
            "sumLoop".into(),
            "toString".into(),
            "L".into(),
        ];
        let types = vec![
            "I".into(),
            "Lcom/example/Calc;".into(),
            "Ljava/lang/Object;".into(),
            "Ljava/lang/String;".into(),
            "Ljava/lang/StringBuilder;".into(),
        ];
        let protos = vec![
            DexProto { shorty: "V".into(), return_type: "V".into(), params: vec![] },
            DexProto { shorty: "II".into(), return_type: "I".into(), params: vec!["I".into()] },
            DexProto { shorty: "LL".into(), return_type: "Ljava/lang/String;".into(), params: vec!["Ljava/lang/String;".into()] },
            DexProto { shorty: "LL".into(), return_type: "Ljava/lang/StringBuilder;".into(), params: vec!["Ljava/lang/String;".into()] },
            DexProto { shorty: "L".into(), return_type: "Ljava/lang/String;".into(), params: vec![] },
        ];
        let methods = vec![
            DexMethodId { class_name: "Ljava/lang/StringBuilder;".into(), proto_idx: 0, name: "<init>".into(), signature: "()V".into() },
            DexMethodId { class_name: "Ljava/lang/StringBuilder;".into(), proto_idx: 3, name: "append".into(), signature: "(Ljava/lang/String;)Ljava/lang/StringBuilder;".into() },
            DexMethodId { class_name: "Ljava/lang/StringBuilder;".into(), proto_idx: 4, name: "toString".into(), signature: "()Ljava/lang/String;".into() },
            DexMethodId { class_name: "Lcom/example/Calc;".into(), proto_idx: 1, name: "sumLoop".into(), signature: "(I)I".into() },
            DexMethodId { class_name: "Lcom/example/Calc;".into(), proto_idx: 2, name: "greet".into(), signature: "(Ljava/lang/String;)Ljava/lang/String;".into() },
        ];

        // sumLoop(v3 = n):
        //   0: const/4 v0, 0      (0x0012)  ; sum
        //   1: const/4 v1, 1      (0x1012)  ; i
        //   2: if-gt v1, v3, +4   (0x3136, 4) -> pc=6
        //   4: add-int/2addr v0, v1 (0x10b0)
        //   5: add-int/lit8 v1, v1, 1 (0x01d8, 0x0101)
        //   7: goto -5            (0xfb28) -> pc=2
        //   6/8: return v0        (0x000f)
        // Let's lay out exact offsets carefully:
        //   0: const/4 v0, 0         [0x0012]
        //   1: const/4 v1, 1         [0x1012]
        // loop (pc=2):
        //   2: if-gt v1, v3, +6      [0x3136, 0x0006] -> pc = 2 + 6 = 8
        //   4: add-int/2addr v0, v1  [0x10b0]
        //   5: add-int/lit8 v1, v1,1 [0x01d8, 0x0101]
        //   7: goto -5               [0xfb28] -> pc = 7 + (-5) = 2
        // exit (pc=8):
        //   8: return v0             [0x000f]
        let sum_insns = vec![0x0012, 0x1112, 0x3136, 0x0006, 0x10b0, 0x01d8, 0x0101, 0xfb28, 0x000f];

        // greet(v2 = name):
        //   new-instance v0, StringBuilder (type 4) [0x0022, 4]
        //   invoke-direct {v0}, method 0             [0x1070, 0, 0]
        //   const-string v1, str 8 ("hi,")           [0x011a, 8]
        //   invoke-virtual {v0, v1}, method 1        [0x206e, 1, 0x0010]
        //   invoke-virtual {v0, v2}, method 1        [0x206e, 1, 0x0020]
        //   invoke-virtual {v0}, method 2            [0x106e, 2, 0x0000]
        //   move-result-object v0                    [0x000c]
        //   return-object v0                         [0x0011]
        let greet_insns = vec![
            0x0022, 4,
            0x1070, 0, 0x0000,
            0x011a, 8,
            0x206e, 1, 0x0010,
            0x206e, 1, 0x0020,
            0x106e, 2, 0x0000,
            0x000c,
            0x0011,
        ];

        let cls = DexClass {
            descriptor: "Lcom/example/Calc;".into(),
            superclass: Some("Ljava/lang/Object;".into()),
            interfaces: vec![],
            access_flags: ACC_PUBLIC,
            static_fields: vec![],
            instance_fields: vec![],
            methods: vec![
                DexMethod {
                    method_idx: 3,
                    name: "sumLoop".into(),
                    signature: "(I)I".into(),
                    params: vec!["I".into()],
                    return_type: "I".into(),
                    access_flags: ACC_STATIC,
                    code: Some(DexCodeItem {
                        registers_size: 4,
                        ins_size: 1,
                        outs_size: 0,
                        insns: sum_insns,
                        tries: vec![],
                    }),
                },
                DexMethod {
                    method_idx: 4,
                    name: "greet".into(),
                    signature: "(Ljava/lang/String;)Ljava/lang/String;".into(),
                    params: vec!["Ljava/lang/String;".into()],
                    return_type: "Ljava/lang/String;".into(),
                    access_flags: ACC_STATIC,
                    code: Some(DexCodeItem {
                        registers_size: 3,
                        ins_size: 1,
                        outs_size: 2,
                        insns: greet_insns,
                        tries: vec![],
                    }),
                },
            ],
        };

        let mut classes = HashMap::new();
        classes.insert(cls.descriptor.clone(), cls);
        let dex = DexFile {
            strings,
            types,
            protos,
            fields: Vec::<DexFieldId>::new(),
            methods,
            classes,
        };

        let mut rt = ArtRuntime::new(vec![dex]);
        assert_eq!(
            rt.call_static("com.example.Calc", "sumLoop", "(I)I", &[ArtValue::Int(10)])
                .unwrap(),
            ArtValue::Int(55)
        );
        assert_eq!(
            rt.call_static(
                "com.example.Calc",
                "greet",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[ArtValue::String("unidbg-rs".into())]
            )
            .unwrap(),
            ArtValue::String("hi,unidbg-rs".into())
        );

        // Xposed-style method replacement
        rt.hook_method(
            "com.example.Calc",
            "sumLoop",
            "(I)I",
            Box::new(|_rt, _this, args| Ok(ArtValue::Int(args[0].as_i32() * 100))),
        );
        assert_eq!(
            rt.call_static("com.example.Calc", "sumLoop", "(I)I", &[ArtValue::Int(7)])
                .unwrap(),
            ArtValue::Int(700)
        );
    }
}
