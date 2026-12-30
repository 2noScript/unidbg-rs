# Changelog

All notable changes to `unidbg-rs` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.5] - 2026-12-30

### Added
- **Android 16 (`sdk36`) Linker, TLS & IFUNC Parity (`unidbg-android`)**:
  - Added `BionicLinker` (`ld-android.so` / `linker64`), `ThreadLocals` (`PT_TLS`, `R_AARCH64_TLS_TPREL64`, `R_AARCH64_TLSDESC`, `R_ARM_TLS_*`), `STT_GNU_IFUNC` resolution with `__ifunc_arg_t`, `AuxiliaryVector` (`/proc/self/auxv`, `/proc/self/environ`), and `_ZL12g_exit_mutex` reset on exit.
  - Added high-level `AndroidApp` / `AndroidAppBuilder` facade auto-detecting APK/ELF arch and SDK.
- **Hardware Debug, Multi-Process & `MAP_SHARED` (`unidbg-api`, `unidbg-android`, `unidbg-unicorn2`)**:
  - Added `DebugRegisters` (ARMv8 `DBGBVR`/`DBGBCR` & `DBGWVR`/`DBGWCR`), `HardwareDebugController`, GDB RSP `Z1`–`Z4`/`z1`–`z4`, and `ptrace(PTRACE_GETREGSET/SETREGSET, NT_ARM_HW_BREAK/WATCH)` with Unicorn2 inline code-hook guard.
  - Added `ProcessMemoryImage`, `clone`/`fork`/`vfork`, and `wait4` process isolation/reaping with `dup_fd` handle duplication.
  - Added `MAP_SHARED` file-backed & anonymous shared mappings (`SharedMapping`, `sys_msync`, `munmap` sync-back).
- **Frida Bridge, `unidbg-art`, & iOS 18+ Modules (`unidbg-android`, `unidbg-art`, `unidbg-ios`)**:
  - Added `FridaRunner` & `FridaVfsOverlay` with Frida 17 lazy `Java`/`ObjC`/`Swift` bridge injection.
  - Added workspace crate `unidbg-art` (`DexFile` parser, Dalvik bytecode `ArtRuntime`, Xposed-style `hook_method`, `ArtApp`, native JNI bridge).
  - Added `DyldSharedCache`, `IpswArchive` / `DarwinFirmware`, and `DarwinApp` in `unidbg-ios`.

### Fixed
- **Upstream `unidbg 1.0.0` Compatibility Fixes (`unidbg-api`, `unidbg-android`, `unidbg-ios`)**:
  - Preferred `AndroidResolver` search dirs over sibling copies for core Bionic libraries (`#807`).
  - Added `munmap`/`mprotect` page-alignment and `len == 0` checks on Android and Darwin (`#6fb21626`), `MAP_FIXED_NOREPLACE` (`-EEXIST`), `mremap` (`MREMAP_DONTUNMAP` + in-place grow), `madvise(MADV_DONTNEED)`, `ioctl(FIONREAD)` + `-ENOTTY`, `[stack]` label splitting in `/proc/self/maps`, `faccessat`/read-only write refusal (`-EACCES`), and `sig_mask` unwind on call failure.

## [0.1.4] - 2026-11-29

### Fixed
- **Syscall `io::Error` -> `-errno` Translation & Thread Resilience (`unidbg-android`)**:
  - Mapped host `std::io::ErrorKind` (`NotFound` -> `-ENOENT`, `PermissionDenied` -> `-EACCES`, `AlreadyExists` -> `-EEXIST`, `InvalidInput` -> `-EINVAL`) in `AndroidSyscallHandler::handle` into guest return registers instead of propagating emulator errors.
  - Logged individual spawned thread faults in `AndroidEmulator::run_threads_with_timeout` instead of aborting sibling worker threads.

## [0.1.3] - 2026-11-29

### Fixed
- **Directory EOF & `getdents64` Cursor (`unidbg-android`)**:
  - Tracked per-handle read cursor (`pos`) and `lseek` (`SEEK_SET`/`SEEK_CUR`/`SEEK_END`) on `DirectoryFileIO`, plus `dir_eof_fds` fallback in `AndroidSyscallHandler::sys_getdents64`, preventing infinite `readdir()` loops.
- **System Properties (`unidbg-android`)**:
  - Registered real `__system_property_find` and `__system_property_read` hooks (`SystemPropertyFindSvc` / `SystemPropertyReadSvc`) in `AndroidEmulator::from_parts` and `SystemProperties::register` instead of `0`-returning stubs.
- **Cooperative Thread Scheduler & Linux Syscalls (`unidbg-android`)**:
  - Added `AndroidEmulator::run_threads_with_timeout` (and cooperative `run_threads` default) supporting `futex` wait/wake, `nanosleep` / `clock_nanosleep` (`TIMER_ABSTIME`), `sched_yield`, and post-syscall deadline parking (`WAIT_MAGIC_STOP`) with `resume_x0: None` so syscall return registers stay intact.
  - Added real contained `mkdirat`/`mkdir`/`unlinkat`/`unlink`, `/data/` `O_CREAT` parent directory creation, `socket` (`-EAFNOSUPPORT` for `AF_INET`/`AF_INET6`), `process_vm_readv`, and `prctl` (`PR_GET/SET_DUMPABLE`, `PR_GET/SET_NO_NEW_PRIVS`) for both ARM64 and ARM32.

## [0.1.2] - 2026-11-29

### Fixed
- **ELF Relocation & Dynamic Linker (`unidbg-android`)**:
  - Fixed `AndroidElfLoader::apply_relocs` precedence so defined symbols in the current module resolve locally before falling back to dependencies/globals, preventing cross-library symbol collisions (e.g. `JNI_OnLoad`).
  - Distinguished `STB_GLOBAL` vs `STB_WEAK`, ignored `STB_LOCAL` in `global_symbols`, tracked `R_AARCH64_IRELATIVE` / `R_ARM_IRELATIVE` resolvers, resolved sibling `.so` files relative to module path, and computed per-page `PT_LOAD` permission unions.
  - Scoped `dlsym` to the requested module handle; implemented `dladdr`, `dlerror`, `dlclose`, `dlopen(NULL)`, and `dl_iterate_phdr`; passed default Android `envp` and `AT_HWCAP`; skipped init functions on dependencies with unresolved symbols.
- **ARM/Thumb SVC, Memory & Hypervisor (`unidbg-api`, `unidbg-hypervisor`)**:
  - Started Thumb SVC numbering at `1` with PC-based `dispatch_at` disambiguation, detected runtime Thumb `CPSR.T` transitions during `emulate`, honored `MAP_FIXED` in `mmap_with_flags`, tracked labeled memory maps, and fixed ARM64 Hypervisor system register IDs (`SP_EL0`, `TPIDR_EL0`, `CPACR_EL1`) + FP/SIMD enablement.
- **Syscalls, VFS & DalvikVM/JNI (`unidbg-android`)**:
  - Added/fixed `sys_mmap` (`MAP_FIXED` and file-backed), `sys_mremap`, `sys_writev`, `sys_readlinkat`, `sys_getcwd`, `sys_statfs64`, `sys_getdents64`, `sys_dup`, `sys_fcntl`, `sys_rt_sigaction`, `sys_rt_sigprocmask`, `sys_fstat` / `sys_newfstatat` (including directories and ARM32 `struct stat64`), `DirectoryFileIO`, and `/proc/self/maps` labels.
  - Added JNI variadic/`va_list`/`jvalue*` method argument decoding, field getters/setters, exception handling (`Throw`, `ThrowNew`, `ExceptionOccurred`, `ExceptionClear`, `ExceptionCheck`), `ToReflectedMethod`, `GetStringLength`, and `GetStringChars`.

## [0.1.1] - 2026-11-18

### Added
- **VFS Security & LogCat Containment (`unidbg-android`)**:
  - Synced with upstream `unidbg` `#795` (`d94dba1`): `LinuxFileSystem::resolve_contained_path` now enforces `rootDir` containment (blocking `..` traversal and symlink escapes with `-EACCES`) and supports `/dev/log/*` LogCat files under `rootDir`.
- **CI/CD & Crates.io Packaging**:
  - Added `.github/workflows/ci.yml` (Linux + macOS workspace tests) and `.github/workflows/publish.yml` (automated `crates.io` release on `v*` tags).
  - Updated `Cargo.toml` package metadata and internal crate versions to `0.1.1`.

## [0.1.0] - 2026-11-17

### Added
- **Core Framework (`unidbg-api`)**:
  - `Backend` trait, `EmulatorCore`, `MemoryManager` (`rangemap`-backed `mmap`/`munmap`/`mprotect`/`brk`/`malloc`/`free`), `UnidbgPointer`, and `RegisterContext` (`Arm32Context`, `Arm64Context`).
  - `ArmSvcMemory` with ARM64 (`SVC #imm; RET`) and ARM32/Thumb (`SVC #0; BX LR`) trampolines.
  - `AssemblyCodeDumper` (`capstone`), `TraceMemoryHook`, `RegAccessPrinter`, `InlineHook`, `SimpleArmUnwinder`/`SimpleArm64Unwinder` (`cpp_demangle`).
  - `GdbServer` (RSP over TCP), `WorkerPool`, `UniThreadDispatcher`, `SignalOps`, and `FileSystem`/`FileIO`/`IOResolver`.
- **Android Emulation (`unidbg-android`)**:
  - `AndroidElfLoader` (`goblin`) supporting ELF32/ELF64, `PT_LOAD`, ARM32/ARM64 relocations (`RELATIVE`, `GLOB_DAT`, `JUMP_SLOT`, `ABS*`, `IRELATIVE`, `DT_RELR`), `.init_array` dependency ordering, and `call_entry`.
  - `Arm32SyscallHandler` & `Arm64SyscallHandler` (`openat`, `read`, `write`, `fstat`, `newfstatat`, `mmap`, `brk`, `pipe2`, `uname`, `clock_gettime`, `gettimeofday`, `getrandom`, `clone` + `run_threads()`, `futex`, `exit`/`exit_group`, etc.) + `LinuxFileSystem` VFS.
  - `DalvikVM` (32/64-bit) with `JavaVM` + 233-entry `JNIEnv` table, `VaList`, `Jni` trait (`AbstractJni` defaults), `RegisterNatives`, `ApkLibraryFile`, `XHook`, and virtual modules (`AndroidModule`, `JniGraphics`, `MediaNdkModule`, `SystemProperties`).
- **iOS Emulation (`unidbg-ios`)**:
  - `MachOLoader` (32/64-bit & Fat/Universal Mach-O), `FixupChains`, Darwin BSD/Mach syscalls (`svc #0x80`), `IpaLoader` (`zip` + `plist`), `ObjcRuntime`, `FishHook`, and `Substrate`.
- **CLI & Backends**:
  - `unidbg-cli` (`exec`, `jni`, `gdb`).
  - `backend/unicorn2` (`UnicornBackend` for ARM32, Thumb, ARM64).
  - `backend/hypervisor` (`HypervisorBackend` for macOS Apple Silicon ARM64).
  - `backend/dynarmic` (C-ABI wrapper + `build.rs` for `DYNARMIC_HOME`) and `backend/kvm` (Linux AArch64 `/dev/kvm` ioctl backend).
- **Documentation & Licensing**:
  - `README.md`, `LICENSE` (`Apache-2.0`), and English architecture/mapping/roadmap docs in `docs/`.

### Notes
- `cargo test --workspace` passes all **41/41** tests with 0 warnings on macOS Apple Silicon (`UnicornBackend` + `HypervisorBackend`).
- Runtime execution tests for `DynarmicBackend` (requires `DYNARMIC_HOME`) and `KvmBackend` (requires Linux AArch64 `/dev/kvm`) remain pending on those target environments.
