use crate::emulator::AndroidEmulator;
use crate::module::LinuxModule;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;
use unidbg_api::error::Result;
use unidbg_api::file::{FileIO, IOResolver, SliceFileIO};

const FRIDA_BRIDGE_PREFIX: &str = "/frida/bridges/";
const FRIDA_BRIDGE_NAMES: [&str; 3] = ["Java", "ObjC", "Swift"];
const FRIDA_BUNDLE_PREFIX: &str = "\u{1F4E6}";
const FRIDA_QJS_BYTECODE_MAGIC: u8 = 2;

/// Target platform artifact metadata for Frida Gadget (`FridaGadget`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FridaGadgetPlatform {
    AndroidArm64,
    Ios,
    MacOs,
}

impl FridaGadgetPlatform {
    pub fn artifact_name(self) -> &'static str {
        match self {
            FridaGadgetPlatform::AndroidArm64 => "android-arm64.so",
            FridaGadgetPlatform::Ios => "ios-universal.dylib",
            FridaGadgetPlatform::MacOs => "macos-universal.dylib",
        }
    }

    pub fn library_filename(self) -> &'static str {
        match self {
            FridaGadgetPlatform::AndroidArm64 => "libfrida-gadget.so",
            FridaGadgetPlatform::Ios | FridaGadgetPlatform::MacOs => "FridaGadget.dylib",
        }
    }

    pub fn download_url(self, version: &str) -> String {
        format!(
            "https://github.com/frida/frida/releases/download/{version}/frida-gadget-{version}-{}.xz",
            self.artifact_name()
        )
    }
}

/// Interaction mode written to `<gadget>.config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FridaInteraction {
    Script { path: String },
    Listen { address: String, port: u16 },
}

impl FridaInteraction {
    pub fn to_config_json(&self) -> String {
        match self {
            FridaInteraction::Script { path } => format!(
                "{{\"interaction\":{{\"type\":\"script\",\"path\":\"{}\"}}}}",
                escape_json(path)
            ),
            FridaInteraction::Listen { address, port } => format!(
                "{{\"interaction\":{{\"type\":\"listen\",\"address\":\"{}\",\"port\":{port}}}}}",
                escape_json(address)
            ),
        }
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Injects lazy `Java`/`ObjC`/`Swift` bridge loaders (Frida 17+) & setup prelude into JS source.
pub fn inject_bridges_prelude(script: &[u8], setup: &str) -> Vec<u8> {
    if script.first().copied() == Some(FRIDA_QJS_BYTECODE_MAGIC) {
        return script.to_vec();
    }
    let src = String::from_utf8_lossy(script);
    if src.starts_with(FRIDA_BUNDLE_PREFIX) {
        return script.to_vec();
    }
    let getters = format!(
        "for (const name of [\"{}\"].filter(name => !(name in globalThis))) {{ \
         Object.defineProperty(globalThis, name, {{ enumerable: true, configurable: true, get() {{ \
         const path = \"{FRIDA_BRIDGE_PREFIX}\" + name.toLowerCase() + \".js\"; \
         return Script.evaluate(path, `(function () {{ ${{File.readAllText(path)}}\\n\
         Object.defineProperty(globalThis, \"${{name}}\", {{ value: bridge }});\\nreturn bridge; }})();`); \
         }} }}); }} ",
        FRIDA_BRIDGE_NAMES.join("\", \"")
    );
    let mut out = Vec::with_capacity(getters.len() + setup.len() + script.len());
    out.extend_from_slice(getters.as_bytes());
    out.extend_from_slice(setup.as_bytes());
    out.extend_from_slice(script);
    out
}

/// VFS [`IOResolver`] serving `<gadget>.config`, injected `<script>.js`, and `/frida/bridges/*.js`.
pub struct FridaVfsOverlay {
    files: Rc<RefCell<HashMap<String, Vec<u8>>>>,
    bridges: Rc<RefCell<HashMap<String, Vec<u8>>>>,
}

impl FridaVfsOverlay {
    pub fn new(
        files: Rc<RefCell<HashMap<String, Vec<u8>>>>,
        bridges: Rc<RefCell<HashMap<String, Vec<u8>>>>,
    ) -> Self {
        Self { files, bridges }
    }
}

impl IOResolver for FridaVfsOverlay {
    fn resolve(&mut self, path: &str, _oflags: u32) -> Result<Option<Box<dyn FileIO>>> {
        if let Some(bridge_name) = path.strip_prefix(FRIDA_BRIDGE_PREFIX) {
            if let Some(bytes) = self.bridges.borrow().get(bridge_name) {
                return Ok(Some(Box::new(SliceFileIO::new(bytes.clone()))));
            }
        }
        let base_name = Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(path);
        if let Some(bytes) = self.files.borrow().get(base_name) {
            return Ok(Some(Box::new(SliceFileIO::new(bytes.clone()))));
        }
        Ok(None)
    }
}

/// High-level Frida Gadget & script bridge runner for [`AndroidEmulator`].
pub struct FridaRunner {
    platform: FridaGadgetPlatform,
    gadget_path: Option<PathBuf>,
    files: Rc<RefCell<HashMap<String, Vec<u8>>>>,
    bridges: Rc<RefCell<HashMap<String, Vec<u8>>>>,
    loaded: Option<LinuxModule>,
}

impl FridaRunner {
    pub fn new(platform: FridaGadgetPlatform) -> Self {
        let mut bridges = HashMap::new();
        for name in FRIDA_BRIDGE_NAMES {
            let file = format!("{}.js", name.to_ascii_lowercase());
            // Built-in minimal bridge shim when host bridges haven't been customized.
            let shim = format!("const bridge = globalThis.{name} || {{ available: false, name: \"{name}\" }};\n");
            bridges.insert(file, shim.into_bytes());
        }
        Self {
            platform,
            gadget_path: None,
            files: Rc::new(RefCell::new(HashMap::new())),
            bridges: Rc::new(RefCell::new(bridges)),
            loaded: None,
        }
    }

    pub fn set_gadget_path(&mut self, path: impl AsRef<Path>) {
        self.gadget_path = Some(path.as_ref().to_path_buf());
    }

    pub fn set_bridge(&mut self, name: &str, js_source: impl Into<Vec<u8>>) {
        let key = if name.ends_with(".js") {
            name.to_ascii_lowercase()
        } else {
            format!("{}.js", name.to_ascii_lowercase())
        };
        self.bridges.borrow_mut().insert(key, js_source.into());
    }

    pub fn gadget_config_filename(&self) -> String {
        let lib_name = self
            .gadget_path
            .as_ref()
            .and_then(|p| p.file_stem())
            .and_then(|s| s.to_str())
            .unwrap_or_else(|| {
                Path::new(self.platform.library_filename())
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("libfrida-gadget")
            });
        format!("{lib_name}.config")
    }

    /// Stage a JS hook script + config into the emulator's VFS and optionally load `libfrida-gadget.so`.
    pub fn prepare_script(
        &mut self,
        emu: &mut AndroidEmulator,
        script_name: &str,
        script_bytes: &[u8],
        setup: &str,
    ) -> Result<()> {
        let injected = inject_bridges_prelude(script_bytes, setup);
        let base_script = Path::new(script_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(script_name)
            .to_string();
        let interaction = FridaInteraction::Script {
            path: base_script.clone(),
        };
        self.stage_config_and_overlay(emu, &interaction, Some((base_script, injected)));
        Ok(())
    }

    /// Stage a listening TCP gadget configuration (`127.0.0.1:<port>`) into VFS.
    pub fn prepare_listen(&mut self, emu: &mut AndroidEmulator, port: u16) -> Result<()> {
        let interaction = FridaInteraction::Listen {
            address: "127.0.0.1".to_string(),
            port,
        };
        self.stage_config_and_overlay(emu, &interaction, None);
        Ok(())
    }

    /// Load the configured `libfrida-gadget.so`, execute its constructors, and step gadget threads briefly.
    pub fn start_gadget(&mut self, emu: &mut AndroidEmulator) -> Result<Option<LinuxModule>> {
        let Some(ref path) = self.gadget_path else {
            return Ok(None);
        };
        let module = emu.load_library(path, true)?;
        emu.call_init_functions(&module)?;
        let _ = emu.run_threads_with_timeout(Duration::from_millis(100));
        self.loaded = Some(module.clone());
        Ok(Some(module))
    }

    pub fn loaded_module(&self) -> Option<&LinuxModule> {
        self.loaded.as_ref()
    }

    fn stage_config_and_overlay(
        &mut self,
        emu: &mut AndroidEmulator,
        interaction: &FridaInteraction,
        script: Option<(String, Vec<u8>)>,
    ) {
        let mut files = self.files.borrow_mut();
        files.insert(
            self.gadget_config_filename(),
            interaction.to_config_json().into_bytes(),
        );
        if let Some((name, bytes)) = script {
            files.insert(name, bytes);
        }
        drop(files);

        emu.fs().borrow_mut().add_resolver(Box::new(FridaVfsOverlay::new(
            self.files.clone(),
            self.bridges.clone(),
        )));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unidbg_api::arm::{Arch, ArmMode};
    use unidbg_api::file::FileSystem;
    use unidbg_unicorn2::unicorn_backend::UnicornBackend;

    #[test]
    fn frida_runner_stages_config_script_and_bridges_in_vfs() {
        let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());
        let mut emu = AndroidEmulator::builder(Arch::Arm64).build(backend).unwrap();

        let mut frida = FridaRunner::new(FridaGadgetPlatform::AndroidArm64);
        frida.set_bridge("Java", b"const bridge = { perform(fn) { fn(); } };".to_vec());
        frida
            .prepare_script(
                &mut emu,
                "/tmp/hooks.js",
                b"console.log('hook ready');",
                "const TARGET = 1;",
            )
            .unwrap();

        let mut fs = emu.fs().borrow_mut();
        let cfg_fd = fs.open("/data/local/tmp/libfrida-gadget.config", 0).unwrap();
        assert!(cfg_fd >= 3);
        let mut cfg_buf = [0u8; 256];
        let cfg_n = fs.get(cfg_fd).unwrap().read(&mut cfg_buf).unwrap();
        let cfg = std::str::from_utf8(&cfg_buf[..cfg_n]).unwrap();
        assert_eq!(cfg, "{\"interaction\":{\"type\":\"script\",\"path\":\"hooks.js\"}}");

        let js_fd = fs.open("/data/local/tmp/hooks.js", 0).unwrap();
        let mut js_buf = [0u8; 1024];
        let js_n = fs.get(js_fd).unwrap().read(&mut js_buf).unwrap();
        let js = std::str::from_utf8(&js_buf[..js_n]).unwrap();
        assert!(js.contains("Java"));
        assert!(js.contains("const TARGET = 1;console.log('hook ready');"));

        let bridge_fd = fs.open("/frida/bridges/java.js", 0).unwrap();
        let mut br_buf = [0u8; 128];
        let br_n = fs.get(bridge_fd).unwrap().read(&mut br_buf).unwrap();
        assert!(std::str::from_utf8(&br_buf[..br_n]).unwrap().contains("perform(fn)"));
    }

    #[test]
    fn frida_preserves_qjs_bytecode_without_prelude() {
        let bytecode = vec![FRIDA_QJS_BYTECODE_MAGIC, 0x01, 0x02, 0x03];
        assert_eq!(inject_bridges_prelude(&bytecode, "let x = 1;"), bytecode);
    }
}
