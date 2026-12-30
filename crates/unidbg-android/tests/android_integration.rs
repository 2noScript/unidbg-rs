use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use unidbg_android::dvm::vm::DalvikVM;
use unidbg_android::emulator::AndroidEmulatorBuilder;
use unidbg_android::resolver::AndroidResolver;
use unidbg_android::unwind::AndroidUnwinder;
use unidbg_android::xhook::XHook;
use unidbg_api::arm::backend::{Arm64Reg, ArmReg, Backend, MemoryPerm};
use unidbg_api::arm::{Arch, ArmMode};
use unidbg_api::emulator::Emulator;
use unidbg_api::error::UnidbgError;
use unidbg_api::hook::InlineHook;
use unidbg_api::memory::{Memory, MemoryManager};
use unidbg_api::pointer::UnidbgPointer;
use unidbg_api::svc::{Svc, SvcResult};
use unidbg_unicorn2::unicorn_backend::UnicornBackend;

fn android_resources_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("unidbg/unidbg-android/src/main/resources/android")
}

#[test]
fn real_arm64_libc_strlen_and_atoi() {
    let res_dir = android_resources_dir();
    let libc_path = res_dir.join("sdk23/lib64/libc.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_64_bit()
        .resolver(AndroidResolver::new(23, Arch::Arm64, res_dir))
        .build(backend)
        .unwrap();

    let libc = emu.load_library(libc_path, true).unwrap();
    let strlen_addr = libc.find_symbol_addr("strlen").unwrap();
    let atoi_addr = libc.find_symbol_addr("atoi").unwrap();

    // Allocate guest memory for test strings
    let buf = emu.core_mut().mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
    let ptr = UnidbgPointer::new(buf, 8);
    ptr.write_cstr(emu.core_mut().backend_mut(), "hello unidbg-rs!").unwrap();

    let len = emu.call_function(strlen_addr, &[buf]).unwrap();
    assert_eq!(len, 16);

    let num_addr = buf + 64;
    UnidbgPointer::new(num_addr, 8)
        .write_cstr(emu.core_mut().backend_mut(), "-12345")
        .unwrap();
    let val = emu.call_function(atoi_addr, &[num_addr]).unwrap();
    assert_eq!(val as i32, -12345);
}

#[test]
fn real_arm32_libc_strlen() {
    let res_dir = android_resources_dir();
    let libc_path = res_dir.join("sdk23/lib/libc.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm32, ArmMode::Arm32).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_32_bit()
        .resolver(AndroidResolver::new(23, Arch::Arm32, res_dir))
        .build(backend)
        .unwrap();

    let libc = emu.load_library(libc_path, true).unwrap();
    let strlen_addr = libc.find_symbol_addr("strlen").unwrap();

    let buf = emu.core_mut().mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
    UnidbgPointer::new(buf, 4)
        .write_cstr(emu.core_mut().backend_mut(), "unidbg32")
        .unwrap();

    let len = emu.call_function(strlen_addr, &[buf]).unwrap();
    assert_eq!(len, 8);
}

#[test]
fn real_arm64_syscalls_write_and_exit_group() {
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());
    let mut emu = AndroidEmulatorBuilder::for_64_bit().build(backend).unwrap();

    let code_base = emu.core_mut().mmap(0, 0x1000, MemoryPerm::ALL).unwrap();
    let msg_addr = emu.core_mut().mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
    let msg = b"hi from arm64\n";
    emu.core_mut().backend_mut().mem_write(msg_addr, msg).unwrap();

    // X0 = 1 (stdout), X1 = msg_addr, X2 = msg.len(), X8 = 64 (write), SVC #0
    // X0 = 7, X8 = 94 (exit_group), SVC #0
    emu.core_mut().backend_mut().reg_write(Arm64Reg::X1 as u32, msg_addr).unwrap();
    let mut code = Vec::new();
    code.extend_from_slice(&0xd280_0020u32.to_le_bytes()); // mov x0, #1
    code.extend_from_slice(&0xd280_01c2u32.to_le_bytes()); // mov x2, #14
    code.extend_from_slice(&0xd280_0808u32.to_le_bytes()); // mov x8, #64 (write)
    code.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    code.extend_from_slice(&0xd280_00e0u32.to_le_bytes()); // mov x0, #7
    code.extend_from_slice(&0xd280_0bc8u32.to_le_bytes()); // mov x8, #94 (exit_group)
    code.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    emu.core_mut().backend_mut().mem_write(code_base, &code).unwrap();

    let err = emu
        .core_mut()
        .emulate(code_base, code_base + code.len() as u64)
        .unwrap_err();
    assert!(matches!(err, UnidbgError::StopEmulator(7)));
    assert_eq!(emu.fs().borrow().stdout.as_string(), "hi from arm64\n");
}

#[test]
fn real_dlsym_and_system_property_get() {
    let res_dir = android_resources_dir();
    let libc_path = res_dir.join("sdk23/lib64/libc.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_64_bit()
        .resolver(AndroidResolver::new(23, Arch::Arm64, res_dir))
        .build(backend)
        .unwrap();

    let libc = emu.load_library(libc_path, true).unwrap();
    let expected_strlen = libc.find_symbol_addr("strlen").unwrap();

    let buf = emu.core_mut().mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
    let sym_name = buf;
    let prop_key = buf + 64;
    let prop_val = buf + 128;

    let ptr_sym = UnidbgPointer::new(sym_name, 8);
    let ptr_key = UnidbgPointer::new(prop_key, 8);
    let ptr_val = UnidbgPointer::new(prop_val, 8);
    ptr_sym.write_cstr(emu.core_mut().backend_mut(), "strlen").unwrap();
    ptr_key.write_cstr(emu.core_mut().backend_mut(), "ro.build.version.sdk").unwrap();

    let dlsym_addr = emu.find_symbol("dlsym").unwrap();
    let resolved = emu.call_function(dlsym_addr, &[0, sym_name]).unwrap();
    assert_eq!(resolved, expected_strlen);

    let prop_get_addr = emu.find_symbol("__system_property_get").unwrap();
    let len = emu.call_function(prop_get_addr, &[prop_key, prop_val]).unwrap();
    assert_eq!(len, 2);
    assert_eq!(ptr_val.read_cstr(emu.core().backend()).unwrap(), "23");
}

#[test]
fn real_arm32_jni_string_from_jni() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let res_dir = android_resources_dir();
    let so_path = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/armeabi-v7a/libnative-lib.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm32, ArmMode::Arm32).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_32_bit()
        .resolver(AndroidResolver::new(19, Arch::Arm32, res_dir))
        .build(backend)
        .unwrap();

    let vm = DalvikVM::init(&mut emu).unwrap();
    let module = emu.load_library(so_path, true).unwrap();
    emu.call_init_functions(&module).unwrap();
    let fn_addr = module
        .find_symbol_addr("Java_com_kanxue_test2_MainActivity_stringFromJNI")
        .unwrap();

    let env_ptr = vm.jni_env_ptr();
    let thiz = vm.add_local_string("MainActivity") as u64;
    let jstr_handle = match emu.call_function(fn_addr, &[env_ptr, thiz]) {
        Ok(v) => v as i32 as i64,
        Err(e) => {
            use unidbg_api::arm::backend::ArmReg;
            let b = emu.core().backend();
            let pc = b.reg_read(ArmReg::PC as u32).unwrap();
            let sp = b.reg_read(ArmReg::SP as u32).unwrap();
            let lr = b.reg_read(ArmReg::LR as u32).unwrap();
            let r0 = b.reg_read(ArmReg::R0 as u32).unwrap();
            let r1 = b.reg_read(ArmReg::R1 as u32).unwrap();
            let r2 = b.reg_read(ArmReg::R2 as u32).unwrap();
            let r3 = b.reg_read(ArmReg::R3 as u32).unwrap();
            panic!("call_function failed: {e:?} | pc={pc:#x} sp={sp:#x} lr={lr:#x} r0={r0:#x} r1={r1:#x} r2={r2:#x} r3={r3:#x}");
        }
    };
    let obj = vm.get_object(jstr_handle).expect("expected jstring object");
    assert_eq!(obj.as_str().unwrap(), "Hello from C++");
}

#[test]
fn real_arm64_jni_ffmpeg_get_version() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let res_dir = android_resources_dir();
    let so_path = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/arm64-v8a/libtmessages.29.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_64_bit()
        .resolver(AndroidResolver::new(23, Arch::Arm64, res_dir))
        .build(backend)
        .unwrap();

    let vm = DalvikVM::init(&mut emu).unwrap();
    let module = emu.load_library(so_path, true).unwrap();
    let fn_addr = module
        .find_symbol_addr("Java_com_google_android_exoplayer2_ext_ffmpeg_FfmpegLibrary_ffmpegGetVersion")
        .unwrap();

    let env_ptr = vm.jni_env_ptr();
    let cls_h = vm.resolve_class("com/google/android/exoplayer2/ext/ffmpeg/FfmpegLibrary") as u64;
    let jstr_handle = emu.call_function(fn_addr, &[env_ptr, cls_h]).unwrap() as i64;
    let obj = vm.get_object(jstr_handle).expect("expected ffmpeg version jstring");
    let ver = obj.as_str().unwrap();
    assert!(!ver.is_empty(), "ffmpeg version string should not be empty");
}

struct CountingMallocSvc(Rc<Cell<usize>>);
impl Svc for CountingMallocSvc {
    fn name(&self) -> &str { "counting_malloc" }
    fn handle(&mut self, backend: &mut dyn Backend, memory: &mut MemoryManager) -> unidbg_api::error::Result<SvcResult> {
        self.0.set(self.0.get() + 1);
        let size = backend.reg_read(ArmReg::R0 as u32)? as usize;
        let blk = memory.malloc(backend, size.max(1), true)?;
        Ok(SvcResult::Return(blk.addr))
    }
}

#[test]
fn real_xhook_patches_got_and_intercepts_call() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let res_dir = android_resources_dir();
    let so_path = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/armeabi-v7a/libnative-lib.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm32, ArmMode::Arm32).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_32_bit()
        .resolver(AndroidResolver::new(19, Arch::Arm32, res_dir))
        .build(backend)
        .unwrap();

    let vm = DalvikVM::init(&mut emu).unwrap();
    let module = emu.load_library(so_path, true).unwrap();
    emu.call_init_functions(&module).unwrap();

    let hits = Rc::new(Cell::new(0usize));
    let hook_addr = emu.core_mut().register_svc(Box::new(CountingMallocSvc(hits.clone()))).unwrap();

    let mut xhook = XHook::new(Arch::Arm32);
    xhook.register("libnative-lib.so", "malloc", hook_addr);
    let loader = emu.loader().clone();
    let patched = xhook.refresh(&loader.borrow(), emu.core_mut().backend_mut()).unwrap();
    assert_eq!(patched, 1);

    let fn_addr = module.find_symbol_addr("Java_com_kanxue_test2_MainActivity_stringFromJNI").unwrap();
    let thiz = vm.add_local_string("MainActivity") as u64;
    let _ = emu.call_function(fn_addr, &[vm.jni_env_ptr(), thiz]).unwrap();
    assert!(hits.get() >= 1, "expected XHook malloc callback to fire at least once");
}

struct Return999Svc;
impl Svc for Return999Svc {
    fn name(&self) -> &str { "ret_999" }
    fn handle(&mut self, _: &mut dyn Backend, _: &mut MemoryManager) -> unidbg_api::error::Result<SvcResult> {
        Ok(SvcResult::Return(999))
    }
}

#[test]
fn real_inline_hook_replaces_libc_strlen() {
    let res_dir = android_resources_dir();
    let libc_path = res_dir.join("sdk23/lib64/libc.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_64_bit()
        .resolver(AndroidResolver::new(23, Arch::Arm64, res_dir))
        .build(backend)
        .unwrap();

    let libc = emu.load_library(libc_path, true).unwrap();
    let strlen_addr = libc.find_symbol_addr("strlen").unwrap();

    let insns = InlineHook::inspect(Arch::Arm64, emu.core().backend(), strlen_addr, 4).unwrap();
    assert_eq!(insns.len(), 4);

    let hook_svc = emu.core_mut().register_svc(Box::new(Return999Svc)).unwrap();
    let orig = InlineHook::replace(Arch::Arm64, emu.core_mut().backend_mut(), strlen_addr, hook_svc).unwrap();
    assert_eq!(orig.len(), 16);

    let s = emu.core_mut().mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
    UnidbgPointer::new(s, 8).write_cstr(emu.core_mut().backend_mut(), "hello").unwrap();

    let res = emu.call_function(strlen_addr, &[s]).unwrap();
    assert_eq!(res, 999);
}

#[test]
fn real_unwinder_resolves_3_frames_and_demangles_cpp() {
    assert_eq!(
        AndroidUnwinder::demangle("_ZN7android7String8C1EPKc").as_deref(),
        Some("android::String8::String8(char const*)")
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let res_dir = android_resources_dir();
    let so_path = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/arm64-v8a/libtmessages.29.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_64_bit()
        .resolver(AndroidResolver::new(23, Arch::Arm64, res_dir))
        .build(backend)
        .unwrap();

    let module = emu.load_library(so_path, true).unwrap();
    let f1 = module.find_symbol_addr("JNI_OnLoad").unwrap() + 8;
    let f2 = module.find_symbol_addr("Java_com_google_android_exoplayer2_ext_ffmpeg_FfmpegLibrary_ffmpegGetVersion").unwrap() + 4;
    let f3 = module.find_symbol_addr("Java_com_google_android_exoplayer2_ext_ffmpeg_FfmpegLibrary_ffmpegHasDecoder").unwrap() + 4;

    // Build a 3-frame FP chain in guest stack memory: fp0 -> fp1 -> fp2 -> 0
    let stack = emu.core_mut().mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
    let fp0 = stack + 0x100;
    let fp1 = stack + 0x200;
    let fp2 = stack + 0x300;
    let b = emu.core_mut().backend_mut();
    b.reg_write(Arm64Reg::PC as u32, f1).unwrap();
    b.reg_write(Arm64Reg::X29 as u32, fp0).unwrap();
    UnidbgPointer::new(fp0, 8).write_u64(b, fp1).unwrap();
    UnidbgPointer::new(fp0 + 8, 8).write_u64(b, f2).unwrap();
    UnidbgPointer::new(fp1, 8).write_u64(b, fp2).unwrap();
    UnidbgPointer::new(fp1 + 8, 8).write_u64(b, f3).unwrap();
    UnidbgPointer::new(fp2, 8).write_u64(b, 0).unwrap();

    let loader = emu.loader().borrow();
    let unwinder = AndroidUnwinder::new(Arch::Arm64, &loader);
    let frames = unwinder.unwind(emu.core().backend(), 8).unwrap();
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0].symbol.as_deref(), Some("JNI_OnLoad"));
    assert_eq!(frames[0].offset, 8);
    assert_eq!(frames[1].module.as_deref(), Some("libtmessages.29.so"));
    assert_eq!(frames[2].offset, 4);
}

#[test]
fn real_worker_pool_runs_arm64_libc_strlen_in_parallel() {
    use std::sync::Arc;
    use unidbg_api::worker::{Worker, WorkerFactory, WorkerPool};

    struct LibcWorker {
        emu: unidbg_android::emulator::AndroidEmulator,
        strlen_addr: u64,
        buf_addr: u64,
    }

    impl Worker for LibcWorker {
        type Input = String;
        type Output = u64;

        fn handle(&mut self, input: Self::Input) -> Self::Output {
            UnidbgPointer::new(self.buf_addr, 8)
                .write_cstr(self.emu.core_mut().backend_mut(), &input)
                .unwrap();
            self.emu.call_function(self.strlen_addr, &[self.buf_addr]).unwrap()
        }
    }

    struct LibcFactory(PathBuf);
    impl WorkerFactory<LibcWorker> for LibcFactory {
        fn create(&self) -> LibcWorker {
            let libc_path = self.0.join("sdk23/lib64/libc.so");
            let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());
            let mut emu = AndroidEmulatorBuilder::for_64_bit()
                .resolver(AndroidResolver::new(23, Arch::Arm64, &self.0))
                .build(backend)
                .unwrap();
            let libc = emu.load_library(libc_path, true).unwrap();
            let strlen_addr = libc.find_symbol_addr("strlen").unwrap();
            let buf_addr = emu
                .core_mut()
                .mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE)
                .unwrap();
            LibcWorker {
                emu,
                strlen_addr,
                buf_addr,
            }
        }
    }

    let pool = WorkerPool::new(4, Arc::new(LibcFactory(android_resources_dir())));
    let jobs: Vec<_> = (1..=20usize)
        .map(|i| {
            let s = "a".repeat(i);
            (i as u64, pool.submit(s))
        })
        .collect();

    for (expected, rx) in jobs {
        assert_eq!(rx.recv().unwrap(), expected);
    }
}

#[test]
fn real_virtual_modules_resolve_and_execute() {
    use unidbg_android::virtual_module::{AndroidModule, JniGraphics, MediaNdkModule, SystemProperties};

    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());
    let mut emu = AndroidEmulatorBuilder::for_64_bit().build(backend).unwrap();

    AndroidModule::register(&mut emu).unwrap();
    JniGraphics::register(&mut emu).unwrap();
    MediaNdkModule::register(&mut emu).unwrap();
    SystemProperties::register(&mut emu).unwrap();

    let asset_from_java = emu.find_symbol("AAssetManager_fromJava").unwrap();
    let bitmap_info = emu.find_symbol("AndroidBitmap_getInfo").unwrap();
    let drm_create = emu.find_symbol("AMediaDrm_createByUUID").unwrap();

    assert_eq!(emu.call_function(asset_from_java, &[0, 0]).unwrap(), 0x1000);
    assert_eq!(emu.call_function(bitmap_info, &[0, 0, 0]).unwrap(), 0);
    assert_eq!(emu.call_function(drm_create, &[0]).unwrap(), 0x2000);
}

#[test]
fn real_arm32_tt_encrypt() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let res_dir = android_resources_dir();
    let so_path = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/libttEncrypt.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm32, ArmMode::Arm32).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_32_bit()
        .resolver(AndroidResolver::new(19, Arch::Arm32, res_dir))
        .build(backend)
        .unwrap();

    let vm = DalvikVM::init(&mut emu).unwrap();
    let module = emu.load_library(so_path, true).unwrap();
    emu.call_init_functions(&module).unwrap();

    let fn_addr = module
        .find_symbol_addr("Java_com_bytedance_frameworks_core_encrypt_TTEncryptUtils_ttEncrypt")
        .unwrap();

    let cls = vm.resolve_class("com/bytedance/frameworks/core/encrypt/TTEncryptUtils") as u64;
    let input = vm.add_local_bytes(vec![0u8; 16]) as u64;

    let out_handle = emu
        .call_function(fn_addr, &[vm.jni_env_ptr(), cls, input, 16])
        .unwrap() as i32 as i64;
    let out_obj = vm.get_object(out_handle).expect("expected encrypted jbyteArray");
    let encrypted = out_obj.as_bytes().expect("expected ByteArray payload");
    assert!(encrypted.len() > 16, "encrypted output should be > 16 bytes, got {}", encrypted.len());
}

#[test]
fn real_arm64_busybox_echo() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let res_dir = android_resources_dir();
    let busybox = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/busybox");
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_64_bit()
        .resolver(AndroidResolver::new(36, Arch::Arm64, res_dir))
        .build(backend)
        .unwrap();
    let module = emu.load_library(busybox, true).unwrap();
    let code = emu.call_entry(&module, &["echo", "hello-from-busybox"]).unwrap();
    let out = emu.fs().borrow().stdout.as_string();
    let err_out = emu.fs().borrow().stderr.as_string();
    assert_eq!(code, 0, "busybox exit={code}, stdout={out:?}, stderr={err_out:?}");
    assert_eq!(out, "hello-from-busybox\n");
}

#[test]
fn real_android_app_auto_detects_sdk36_and_executes() {
    use unidbg_android::app::AndroidApp;

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let res_dir = android_resources_dir();
    let busybox = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/busybox");

    let mut app = AndroidApp::builder(&busybox)
        .res_dir(&res_dir)
        .build(|arch, mode| Ok(Box::new(UnicornBackend::new(arch, mode)?)))
        .unwrap();

    assert_eq!(app.arch(), Arch::Arm64);
    assert_eq!(app.sdk(), 36);
    let code = app.run_main(&["echo", "hello-from-android-app"]).unwrap();
    assert_eq!(code, 0);
    assert_eq!(app.emulator().fs().borrow().stdout.as_string(), "hello-from-android-app\n");
}

#[test]
fn java_parity_crackme1() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let res_dir = android_resources_dir();
    let crackme = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/crackme1");
    let backend = Box::new(UnicornBackend::new(Arch::Arm32, ArmMode::Arm32).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_32_bit()
        .process_name("crackme1")
        .resolver(AndroidResolver::new(19, Arch::Arm32, res_dir))
        .build(backend)
        .unwrap();

    let module = emu.load_library(crackme, true).unwrap();
    let code = emu.call_entry(&module, &["crackme1", "password"]).unwrap();
    let out = emu.fs().borrow().stdout.as_string();
    // crackme1 prints "no\n" or "yes\n" and exits cleanly
    assert!(code == 0 || code == 1, "unexpected exit code {code}");
    assert!(!out.is_empty(), "expected crackme1 output on stdout, got empty");
}

#[test]
fn java_parity_main_activity_jnitest() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let res_dir = android_resources_dir();
    let so_path = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/armeabi-v7a/libnative-lib.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm32, ArmMode::Arm32).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_32_bit()
        .resolver(AndroidResolver::new(19, Arch::Arm32, res_dir))
        .build(backend)
        .unwrap();

    let vm = DalvikVM::init(&mut emu).unwrap();
    let module = emu.load_library(so_path, true).unwrap();
    emu.call_init_functions(&module).unwrap();

    let fn_addr = module
        .find_symbol_addr("Java_com_kanxue_test2_MainActivity_jnitest")
        .unwrap();
    let thiz = vm.add_local_string("MainActivity") as u64;
    let wrong = vm.add_local_string("AAA") as u64;
    let res = emu.call_function(fn_addr, &[vm.jni_env_ptr(), thiz, wrong]).unwrap() & 0xff;
    assert_eq!(res, 0);
}

#[test]
fn real_arm64_libtmessages_jni_onload_and_register_natives() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let res_dir = android_resources_dir();
    let so_path = root.join("unidbg/unidbg-android/src/test/resources/example_binaries/arm64-v8a/libtmessages.29.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_64_bit()
        .resolver(AndroidResolver::new(23, Arch::Arm64, res_dir))
        .build(backend)
        .unwrap();

    let vm = DalvikVM::init(&mut emu).unwrap();
    let module = emu.load_library(so_path, true).unwrap();
    let jni_ver = vm.call_jni_onload(&mut emu, &module).unwrap();
    assert_eq!(jni_ver, 0x0001_0006);
    assert!(
        !vm.state.borrow().registered_natives.is_empty(),
        "expected libtmessages.29.so JNI_OnLoad to call RegisterNatives"
    );
}

#[test]
fn real_arm64_dladdr_dl_iterate_phdr_and_labeled_maps() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use unidbg_api::emulator::Emulator;

    let res_dir = android_resources_dir();
    let libc_path = res_dir.join("sdk23/lib64/libc.so");
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());

    let mut emu = AndroidEmulatorBuilder::for_64_bit()
        .resolver(AndroidResolver::new(23, Arch::Arm64, res_dir))
        .build(backend)
        .unwrap();

    let libc = emu.load_library(libc_path, true).unwrap();
    let strlen_addr = libc.find_symbol_addr("strlen").unwrap();

    let labeled = emu.core().memory().labeled_memory_maps();
    emu.fs().borrow_mut().update_labeled_maps(labeled);
    let maps_raw = emu.fs().borrow().format_maps();
    let maps = String::from_utf8_lossy(&maps_raw);
    assert!(maps.contains("libc.so"), "expected labeled libc.so in /proc/self/maps:\n{maps}");

    let scratch = emu.core_mut().mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
    let info_ptr = scratch;
    let sym_ptr = scratch + 0x100;
    UnidbgPointer::new(sym_ptr, 8)
        .write_cstr(emu.core_mut().backend_mut(), "strlen")
        .unwrap();

    // Handle-scoped dlsym(libc.base, "strlen") works; nonexistent symbol returns 0
    let dlsym_addr = emu.find_symbol("dlsym").unwrap();
    assert_eq!(emu.call_function(dlsym_addr, &[libc.base, sym_ptr]).unwrap(), strlen_addr);
    let missing_ptr = scratch + 0x140;
    UnidbgPointer::new(missing_ptr, 8)
        .write_cstr(emu.core_mut().backend_mut(), "__nonexistent_symbol__")
        .unwrap();
    assert_eq!(emu.call_function(dlsym_addr, &[libc.base, missing_ptr]).unwrap(), 0);

    // dladdr(strlen_addr, &Dl_info) resolves fname + fbase + saddr
    let dladdr_addr = emu.find_symbol("dladdr").unwrap();
    let ok = emu.call_function(dladdr_addr, &[strlen_addr, info_ptr]).unwrap();
    assert_eq!(ok, 1);
    let fbase = UnidbgPointer::new(info_ptr + 8, 8)
        .read_pointer(emu.core().backend())
        .unwrap()
        .addr();
    let fname_ptr = UnidbgPointer::new(info_ptr, 8)
        .read_pointer(emu.core().backend())
        .unwrap()
        .addr();
    let fname = UnidbgPointer::new(fname_ptr, 8)
        .read_cstr(emu.core().backend())
        .unwrap();
    assert_eq!(fbase, libc.base);
    assert!(fname.contains("libc.so"), "unexpected dladdr fname={fname}");

    // dlerror() -> NULL, dlclose() -> 0
    let dlerror_addr = emu.find_symbol("dlerror").unwrap();
    let dlclose_addr = emu.find_symbol("dlclose").unwrap();
    assert_eq!(emu.call_function(dlerror_addr, &[]).unwrap(), 0);
    assert_eq!(emu.call_function(dlclose_addr, &[libc.base]).unwrap(), 0);

    // dl_iterate_phdr iterates loaded modules and calls callback with dl_phdr_info64
    let cb_page = emu.core_mut().mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::EXEC).unwrap();
    // mov w0, #0; ret
    let mut cb_code = Vec::new();
    cb_code.extend_from_slice(&0x5280_0000u32.to_le_bytes());
    cb_code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());
    emu.core_mut().backend_mut().mem_write(cb_page, &cb_code).unwrap();

    let count = Arc::new(AtomicUsize::new(0));
    let count_clone = count.clone();
    emu.core_mut()
        .backend_mut()
        .hook_add_code(
            cb_page,
            cb_page + 4,
            Box::new(move |_addr, _sz| {
                count_clone.fetch_add(1, Ordering::SeqCst);
            }),
        )
        .unwrap();

    let dl_iter_addr = emu.find_symbol("dl_iterate_phdr").unwrap();
    let iter_ret = emu.call_function(dl_iter_addr, &[cb_page, 0x1234]).unwrap();
    assert_eq!(iter_ret, 0);
    assert!(count.load(Ordering::SeqCst) >= 2, "expected callback for each loaded module");
}

#[test]
fn real_arm64_system_property_find_read_getdents_eof_and_cooperative_threads() {
    use std::time::Duration;
    use unidbg_android::system_property::SystemPropertyProvider;
    use unidbg_android::virtual_module::SystemProperties;

    let root = std::env::temp_dir().join(format!("unidbg_rs_fixes_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("data/testdir")).unwrap();
    std::fs::write(root.join("data/testdir/item.txt"), b"ok").unwrap();

    let mut props = SystemPropertyProvider::with_defaults(34);
    props.set("ro.build.version.sdk", "34");
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());
    let mut emu = unidbg_android::emulator::AndroidEmulator::from_parts(
        Arch::Arm64,
        "com.example.test",
        Some(root.clone()),
        None,
        backend,
        props,
    )
    .unwrap();
    SystemProperties::register(&mut emu).unwrap();

    // 1. __system_property_find + __system_property_read return real property values
    let page = emu
        .core_mut()
        .mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE)
        .unwrap();
    let key_addr = page;
    let val_addr = page + 0x100;
    UnidbgPointer::new(key_addr, 8)
        .write_cstr(emu.core_mut().backend_mut(), "ro.build.version.sdk")
        .unwrap();
    let find_addr = emu.find_symbol("__system_property_find").unwrap();
    let read_addr = emu.find_symbol("__system_property_read").unwrap();
    let pi = emu.call_function(find_addr, &[key_addr]).unwrap();
    assert_ne!(pi, 0);
    let len = emu.call_function(read_addr, &[pi, 0, val_addr]).unwrap();
    assert_eq!(len, 2);
    assert_eq!(
        UnidbgPointer::new(val_addr, 8)
            .read_cstr(emu.core().backend())
            .unwrap(),
        "34"
    );

    // 2. getdents64 reaches EOF (0) instead of looping infinitely, and socket(AF_INET) returns -EAFNOSUPPORT
    let path_addr = page + 0x200;
    let dirents_addr = page + 0x300;
    let first_n_addr = page + 0x700;
    let second_n_addr = page + 0x708;
    UnidbgPointer::new(path_addr, 8)
        .write_cstr(emu.core_mut().backend_mut(), "/data/testdir")
        .unwrap();

    let code_base = emu.core_mut().mmap(0, 0x1000, MemoryPerm::ALL).unwrap();
    let mut code = Vec::new();
    // openat(AT_FDCWD=-100, path_addr, O_RDONLY=0) -> x19=fd
    code.extend_from_slice(&0x9280_0c60u32.to_le_bytes()); // mov x0, #-100
    code.extend_from_slice(&0xd280_0002u32.to_le_bytes()); // mov x2, #0
    code.extend_from_slice(&0xd280_0708u32.to_le_bytes()); // mov x8, #56 (openat)
    code.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    code.extend_from_slice(&0xaa00_03f3u32.to_le_bytes()); // mov x19, x0
    // first getdents64(fd, dirents_addr, 512) -> store to [x20]
    code.extend_from_slice(&0xaa13_03e0u32.to_le_bytes()); // mov x0, x19
    code.extend_from_slice(&0xaa15_03e1u32.to_le_bytes()); // mov x1, x21
    code.extend_from_slice(&0xd280_4002u32.to_le_bytes()); // mov x2, #512
    code.extend_from_slice(&0xd280_07a8u32.to_le_bytes()); // mov x8, #61 (getdents64)
    code.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    code.extend_from_slice(&0xf900_0280u32.to_le_bytes()); // str x0, [x20]
    // second getdents64(fd, dirents_addr, 512) -> store to [x22] (must be 0 EOF!)
    code.extend_from_slice(&0xaa13_03e0u32.to_le_bytes()); // mov x0, x19
    code.extend_from_slice(&0xaa15_03e1u32.to_le_bytes()); // mov x1, x21
    code.extend_from_slice(&0xd280_4002u32.to_le_bytes()); // mov x2, #512
    code.extend_from_slice(&0xd280_07a8u32.to_le_bytes()); // mov x8, #61 (getdents64)
    code.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    code.extend_from_slice(&0xf900_02c0u32.to_le_bytes()); // str x0, [x22]
    // close(fd)
    code.extend_from_slice(&0xaa13_03e0u32.to_le_bytes()); // mov x0, x19
    code.extend_from_slice(&0xd280_0728u32.to_le_bytes()); // mov x8, #57 (close)
    code.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    // socket(AF_INET=2, SOCK_STREAM=1, 0) -> returns -97 (-EAFNOSUPPORT)
    code.extend_from_slice(&0xd280_0040u32.to_le_bytes()); // mov x0, #2
    code.extend_from_slice(&0xd280_0021u32.to_le_bytes()); // mov x1, #1
    code.extend_from_slice(&0xd280_0002u32.to_le_bytes()); // mov x2, #0
    code.extend_from_slice(&0xd280_18c8u32.to_le_bytes()); // mov x8, #198 (socket)
    code.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret

    let b = emu.core_mut().backend_mut();
    b.mem_write(code_base, &code).unwrap();
    b.reg_write(Arm64Reg::X1 as u32, path_addr).unwrap();
    b.reg_write(Arm64Reg::X20 as u32, first_n_addr).unwrap();
    b.reg_write(Arm64Reg::X21 as u32, dirents_addr).unwrap();
    b.reg_write(Arm64Reg::X22 as u32, second_n_addr).unwrap();

    let sock_ret = emu.call_function(code_base, &[]).unwrap() as i64;
    assert_eq!(sock_ret, -97);

    let mut buf = [0u8; 8];
    emu.core().backend().mem_read(first_n_addr, &mut buf).unwrap();
    let first_n = i64::from_le_bytes(buf);
    emu.core().backend().mem_read(second_n_addr, &mut buf).unwrap();
    let second_n = i64::from_le_bytes(buf);
    assert!(first_n > 0, "expected initial getdents64 bytes > 0, got {first_n}");
    assert_eq!(second_n, 0, "expected second getdents64 call to return EOF (0)");

    // 3. openat(O_CREAT) in missing parent directory returns -ENOENT (-2) rather than Io error
    let missing_path_addr = page + 0x280;
    UnidbgPointer::new(missing_path_addr, 8)
        .write_cstr(emu.core_mut().backend_mut(), "/system/missing_dir/file.txt")
        .unwrap();
    let mut enoent_code = Vec::new();
    enoent_code.extend_from_slice(&0x9280_0c60u32.to_le_bytes()); // mov x0, #-100
    enoent_code.extend_from_slice(&0xd280_0842u32.to_le_bytes()); // mov x2, #0x42 (O_CREAT | O_RDWR = 0o102)
    enoent_code.extend_from_slice(&0xd280_0708u32.to_le_bytes()); // mov x8, #56 (openat)
    enoent_code.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    enoent_code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
    let enoent_base = emu.core_mut().mmap(0, 0x1000, MemoryPerm::ALL).unwrap();
    let b = emu.core_mut().backend_mut();
    b.mem_write(enoent_base, &enoent_code).unwrap();
    b.reg_write(Arm64Reg::X1 as u32, missing_path_addr).unwrap();
    let open_ret = emu.call_function(enoent_base, &[]).unwrap() as i64;
    assert_eq!(open_ret, -2);

    // 4. Cooperative scheduler handles yield/nanosleep and returns cleanly within timeout
    let ran = emu.run_threads_with_timeout(Duration::from_millis(50)).unwrap();
    assert_eq!(ran, 0);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn phase3_hardware_breakpoints_watchpoints_and_ptrace() {
    use unidbg_api::arm::backend::MemAccessType;
    use unidbg_api::debugger::{DebugRegisters, WatchKind};

    let res_dir = android_resources_dir();
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());
    let mut emu = AndroidEmulatorBuilder::for_64_bit()
        .resolver(AndroidResolver::new(23, Arch::Arm64, res_dir))
        .build(backend)
        .unwrap();

    let code_base = emu.core_mut().mmap(0, 0x1000, MemoryPerm::ALL).unwrap();
    let data_buf = emu.core_mut().mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
    let mut code = Vec::new();
    code.extend_from_slice(&0xd280_0020u32.to_le_bytes()); // mov x0, #1
    code.extend_from_slice(&0xb900_0040u32.to_le_bytes()); // str w0, [x2]
    code.extend_from_slice(&0x9100_a400u32.to_le_bytes()); // add x0, x0, #41
    code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
    emu.core_mut().backend_mut().mem_write(code_base, &code).unwrap();

    // 1. Hardware breakpoint stops at `add x0, x0, #41` after `str w0, [x2]`
    emu.core_mut().add_hw_breakpoint(code_base + 8).unwrap();
    let err = emu.call_function(code_base, &[0, 0, data_buf]).unwrap_err();
    assert!(matches!(err, UnidbgError::HardwareBreakpoint(a) if a == code_base + 8), "got {err:?}");
    let mut w = [0u8; 4];
    emu.core().backend().mem_read(data_buf, &mut w).unwrap();
    assert_eq!(u32::from_le_bytes(w), 1);

    // 2. Remove breakpoint & set write watchpoint on `data_buf`
    emu.core_mut().remove_hw_breakpoint(code_base + 8).unwrap();
    emu.core_mut().add_watchpoint(data_buf, 4, WatchKind::Write).unwrap();
    emu.core_mut().backend_mut().mem_write(data_buf, &0u32.to_le_bytes()).unwrap();
    let wp_err = emu.call_function(code_base, &[0, 0, data_buf]).unwrap_err();
    assert!(
        matches!(
            wp_err,
            UnidbgError::HardwareWatchpoint {
                addr,
                access: MemAccessType::Write,
                ..
            } if addr == data_buf
        ),
        "got {wp_err:?}"
    );

    // 3. Remove watchpoint -> execution finishes returning 42
    emu.core_mut().remove_watchpoint(data_buf).unwrap();
    assert_eq!(emu.call_function(code_base, &[0, 0, data_buf]).unwrap(), 42);

    // 4. Test guest syscall ptrace(PTRACE_SETREGSET / PTRACE_GETREGSET, NT_ARM_HW_BREAK)
    let mut regs = DebugRegisters::default();
    regs.enable_breakpoint(code_base + 8);
    let raw = regs.to_user_hwdebug_state(false);
    let io_page = emu.core_mut().mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
    let iov_addr = io_page;
    let buf_addr = io_page + 64;
    let b = emu.core_mut().backend_mut();
    b.mem_write(buf_addr, &raw).unwrap();
    b.mem_write(iov_addr, &buf_addr.to_le_bytes()).unwrap();
    b.mem_write(iov_addr + 8, &(raw.len() as u64).to_le_bytes()).unwrap();

    // ptrace(PTRACE_SETREGSET=0x4205, 1000, NT_ARM_HW_BREAK=0x402, iov_addr)
    let pt_code = emu.core_mut().mmap(0, 0x1000, MemoryPerm::ALL).unwrap();
    let mut pt_insns = Vec::new();
    pt_insns.extend_from_slice(&0xd280_0ea8u32.to_le_bytes()); // mov x8, #117 (ptrace)
    pt_insns.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    pt_insns.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
    emu.core_mut().backend_mut().mem_write(pt_code, &pt_insns).unwrap();
    assert_eq!(emu.call_function(pt_code, &[0x4205, 1000, 0x402, iov_addr]).unwrap(), 0);
    assert!(emu.core().debug_registers().breaks_at(code_base + 8));
}

#[test]
fn phase3_map_shared_file_mmap_and_msync() {
    let root = std::env::temp_dir().join(format!("unidbg_rs_map_shared_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let shared_file = root.join("shared.bin");
    std::fs::write(&shared_file, b"INIT_DATA_123456").unwrap();

    let res_dir = android_resources_dir();
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());
    let mut emu = AndroidEmulatorBuilder::for_64_bit()
        .root_dir(&root)
        .resolver(AndroidResolver::new(23, Arch::Arm64, res_dir))
        .build(backend)
        .unwrap();

    let page = emu.core_mut().mmap(0, 0x1000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
    let code = emu.core_mut().mmap(0, 0x1000, MemoryPerm::ALL).unwrap();
    let path_addr = page;
    UnidbgPointer::new(path_addr, 8)
        .write_cstr(emu.core_mut().backend_mut(), "/shared.bin")
        .unwrap();

    // Generic SVC wrapper: syscall_fn(nr, x0, x1, x2, x3, x4, x5) -> invokes svc #0 via x8=arg0, shifting args
    // Simpler: invoke x8=x6 wrapper: pass (x0,x1,x2,x3,x4,x5,nr) -> mov x8, x6; svc #0; ret
    let mut svc_insns = Vec::new();
    svc_insns.extend_from_slice(&0xaa06_03e8u32.to_le_bytes()); // mov x8, x6
    svc_insns.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    svc_insns.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
    emu.core_mut().backend_mut().mem_write(code, &svc_insns).unwrap();

    // openat(AT_FDCWD=-100, "/shared.bin", O_RDWR=2, 0)
    let fd = emu.call_function(code, &[(-100i64) as u64, path_addr, 2, 0, 0, 0, 56]).unwrap() as i64;
    assert!(fd >= 3, "openat failed: {fd}");

    // mmap(0, 4096, PROT_READ|PROT_WRITE=3, MAP_SHARED=1, fd, 0)
    let mapped = emu.call_function(code, &[0, 4096, 3, 1, fd as u64, 0, 222]).unwrap();
    let mut initial = [0u8; 9];
    emu.core().backend().mem_read(mapped, &mut initial).unwrap();
    assert_eq!(&initial, b"INIT_DATA");

    // Mutate memory and flush via msync(mapped, 4096, MS_SYNC=4) -> immediate disk sync
    emu.core_mut().backend_mut().mem_write(mapped, b"SYNC").unwrap();
    assert_eq!(emu.call_function(code, &[mapped, 4096, 4, 0, 0, 0, 227]).unwrap(), 0);
    assert_eq!(&std::fs::read(&shared_file).unwrap()[..9], b"SYNC_DATA");

    // Mutate memory again and munmap -> unmap flushes back to disk
    emu.core_mut().backend_mut().mem_write(mapped, b"UNMP").unwrap();
    assert_eq!(emu.call_function(code, &[mapped, 4096, 0, 0, 0, 0, 215]).unwrap(), 0);
    assert_eq!(&std::fs::read(&shared_file).unwrap()[..9], b"UNMP_DATA");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn phase3_fork_wait4_and_shared_memory_isolation() {
    let res_dir = android_resources_dir();
    let backend = Box::new(UnicornBackend::new(Arch::Arm64, ArmMode::Arm64).unwrap());
    let mut emu = AndroidEmulatorBuilder::for_64_bit()
        .resolver(AndroidResolver::new(23, Arch::Arm64, res_dir))
        .build(backend)
        .unwrap();

    let svc_wrap = emu.core_mut().mmap(0, 0x1000, MemoryPerm::ALL).unwrap();
    let mut svc_insns = Vec::new();
    svc_insns.extend_from_slice(&0xaa06_03e8u32.to_le_bytes()); // mov x8, x6
    svc_insns.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    svc_insns.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
    emu.core_mut().backend_mut().mem_write(svc_wrap, &svc_insns).unwrap();

    // Anonymous MAP_SHARED page via mmap syscall & private page via mmap
    let shared_addr = emu
        .call_function(svc_wrap, &[0, 4096, 3, 0x21 /* MAP_SHARED|MAP_ANON */, u64::MAX, 0, 222])
        .unwrap();
    let priv_addr = emu
        .call_function(svc_wrap, &[0, 4096, 3, 0x22 /* MAP_PRIVATE|MAP_ANON */, u64::MAX, 0, 222])
        .unwrap();
    let status_addr = priv_addr + 64;

    emu.core_mut().backend_mut().mem_write(shared_addr, &11u32.to_le_bytes()).unwrap();
    emu.core_mut().backend_mut().mem_write(priv_addr, &11u32.to_le_bytes()).unwrap();

    let code_base = emu.core_mut().mmap(0, 0x1000, MemoryPerm::ALL).unwrap();
    let mut code = Vec::new();
    // clone(SIGCHLD=17, 0, 0, 0, 0)
    code.extend_from_slice(&0xd280_0220u32.to_le_bytes()); // mov x0, #17
    code.extend_from_slice(&0xd280_0001u32.to_le_bytes()); // mov x1, #0
    code.extend_from_slice(&0xd280_0002u32.to_le_bytes()); // mov x2, #0
    code.extend_from_slice(&0xd280_0003u32.to_le_bytes()); // mov x3, #0
    code.extend_from_slice(&0xd280_0004u32.to_le_bytes()); // mov x4, #0
    code.extend_from_slice(&0xd280_1b88u32.to_le_bytes()); // mov x8, #220 (clone)
    code.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    code.extend_from_slice(&0xb500_00e0u32.to_le_bytes()); // cbnz x0, +28 (parent)
    // child:
    code.extend_from_slice(&0x5280_0c69u32.to_le_bytes()); // mov w9, #99
    code.extend_from_slice(&0xb900_0289u32.to_le_bytes()); // str w9, [x20] (shared)
    code.extend_from_slice(&0xb900_02a9u32.to_le_bytes()); // str w9, [x21] (private)
    code.extend_from_slice(&0xd280_0540u32.to_le_bytes()); // mov x0, #42
    code.extend_from_slice(&0xd280_0bc8u32.to_le_bytes()); // mov x8, #94 (exit_group)
    code.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    // parent:
    code.extend_from_slice(&0xaa16_03e1u32.to_le_bytes()); // mov x1, x22 (&status)
    code.extend_from_slice(&0xd280_0002u32.to_le_bytes()); // mov x2, #0
    code.extend_from_slice(&0xd280_0003u32.to_le_bytes()); // mov x3, #0
    code.extend_from_slice(&0xd280_2088u32.to_le_bytes()); // mov x8, #260 (wait4)
    code.extend_from_slice(&0xd400_0001u32.to_le_bytes()); // svc #0
    code.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret

    let b = emu.core_mut().backend_mut();
    b.mem_write(code_base, &code).unwrap();
    b.reg_write(Arm64Reg::X20 as u32, shared_addr).unwrap();
    b.reg_write(Arm64Reg::X21 as u32, priv_addr).unwrap();
    b.reg_write(Arm64Reg::X22 as u32, status_addr).unwrap();

    let reaped_pid = emu.call_function(code_base, &[]).unwrap();
    assert!(reaped_pid > 1000, "expected child PID > 1000, got {reaped_pid}");

    let mut w = [0u8; 4];
    emu.core().backend().mem_read(status_addr, &mut w).unwrap();
    assert_eq!(i32::from_le_bytes(w), 42 << 8);

    emu.core().backend().mem_read(shared_addr, &mut w).unwrap();
    assert_eq!(u32::from_le_bytes(w), 99);

    emu.core().backend().mem_read(priv_addr, &mut w).unwrap();
    assert_eq!(u32::from_le_bytes(w), 11);
}
