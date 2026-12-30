pub mod gdb;

use crate::arm::backend::{Backend, HookId, MemAccessType};
use crate::error::Result;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

/// Maximum architectural ARMv8 debug breakpoint / watchpoint slots.
pub const MAX_HW_DEBUG_SLOTS: usize = 16;

/// Watchpoint trigger mode matching ARM `DBGWCR.LSC` bits `[4:3]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WatchKind {
    Read = 1,
    Write = 2,
    ReadWrite = 3,
}

impl WatchKind {
    pub fn matches_access(self, access: MemAccessType) -> bool {
        match (self, access) {
            (WatchKind::Read, MemAccessType::Read) => true,
            (WatchKind::Write, MemAccessType::Write) => true,
            (WatchKind::ReadWrite, MemAccessType::Read | MemAccessType::Write) => true,
            _ => false,
        }
    }
}

/// Software breakpoint metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakPoint {
    pub addr: u64,
    pub temporary: bool,
    pub enabled: bool,
}

/// Hardware watchpoint metadata (`DBGWVR` / `DBGWCR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareWatchpoint {
    pub slot: usize,
    pub addr: u64,
    pub size: usize,
    pub kind: WatchKind,
    pub wcr: u32,
}

/// Recorded hardware breakpoint or watchpoint hit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareDebugHit {
    pub addr: u64,
    pub pc: u64,
    pub access: Option<MemAccessType>,
}

/// ARMv8-A `DBGBVR`/`DBGBCR` & `DBGWVR`/`DBGWCR` register state (`NT_ARM_HW_BREAK` / `NT_ARM_HW_WATCH`).
#[derive(Debug, Clone, Default)]
pub struct DebugRegisters {
    pub dbgbvr: [u64; MAX_HW_DEBUG_SLOTS],
    pub dbgbcr: [u32; MAX_HW_DEBUG_SLOTS],
    pub dbgwvr: [u64; MAX_HW_DEBUG_SLOTS],
    pub dbgwcr: [u32; MAX_HW_DEBUG_SLOTS],
}

impl DebugRegisters {
    pub fn enable_breakpoint(&mut self, addr: u64) -> Option<usize> {
        let masked = addr & !0x3;
        if let Some(i) = (0..MAX_HW_DEBUG_SLOTS).find(|&i| (self.dbgbcr[i] & 1) != 0 && self.dbgbvr[i] == masked) {
            return Some(i);
        }
        let slot = (0..MAX_HW_DEBUG_SLOTS).find(|&i| (self.dbgbcr[i] & 1) == 0)?;
        self.dbgbvr[slot] = masked;
        self.dbgbcr[slot] = 1 | (0xf << 5); // E=1, BAS=0xf
        Some(slot)
    }

    pub fn disable_breakpoint(&mut self, addr: u64) -> bool {
        let masked = addr & !0x3;
        for i in 0..MAX_HW_DEBUG_SLOTS {
            if (self.dbgbcr[i] & 1) != 0 && self.dbgbvr[i] == masked {
                self.dbgbcr[i] = 0;
                self.dbgbvr[i] = 0;
                return true;
            }
        }
        false
    }

    pub fn enable_watchpoint(&mut self, addr: u64, size: usize, kind: WatchKind) -> Option<usize> {
        let len = size.clamp(1, 8);
        let bas = ((1u32 << len) - 1) & 0xff;
        let wcr = 1 | ((kind as u32) << 3) | (bas << 5);
        if let Some(i) = (0..MAX_HW_DEBUG_SLOTS)
            .find(|&i| (self.dbgwcr[i] & 1) != 0 && self.dbgwvr[i] == addr && self.dbgwcr[i] == wcr)
        {
            return Some(i);
        }
        let slot = (0..MAX_HW_DEBUG_SLOTS).find(|&i| (self.dbgwcr[i] & 1) == 0)?;
        self.dbgwvr[slot] = addr;
        self.dbgwcr[slot] = wcr;
        Some(slot)
    }

    pub fn disable_watchpoint(&mut self, addr: u64) -> bool {
        let mut removed = false;
        for i in 0..MAX_HW_DEBUG_SLOTS {
            if (self.dbgwcr[i] & 1) != 0 && self.dbgwvr[i] == addr {
                self.dbgwcr[i] = 0;
                self.dbgwvr[i] = 0;
                removed = true;
            }
        }
        removed
    }

    pub fn active_breakpoints(&self) -> Vec<(usize, u64)> {
        (0..MAX_HW_DEBUG_SLOTS)
            .filter(|&i| (self.dbgbcr[i] & 1) != 0)
            .map(|i| (i, self.dbgbvr[i] & !0x3))
            .collect()
    }

    pub fn active_watchpoints(&self) -> Vec<HardwareWatchpoint> {
        (0..MAX_HW_DEBUG_SLOTS)
            .filter_map(|i| {
                let wcr = self.dbgwcr[i];
                if (wcr & 1) == 0 {
                    return None;
                }
                let lsc = (wcr >> 3) & 0x3;
                let kind = match lsc {
                    1 => WatchKind::Read,
                    2 => WatchKind::Write,
                    3 => WatchKind::ReadWrite,
                    _ => return None,
                };
                let bas = ((wcr >> 5) & 0xff).max(1);
                let size = (bas.count_ones() as usize).clamp(1, 8);
                Some(HardwareWatchpoint {
                    slot: i,
                    addr: self.dbgwvr[i],
                    size,
                    kind,
                    wcr,
                })
            })
            .collect()
    }

    pub fn breaks_at(&self, addr: u64) -> bool {
        let masked = addr & !0x3;
        (0..MAX_HW_DEBUG_SLOTS).any(|i| (self.dbgbcr[i] & 1) != 0 && (self.dbgbvr[i] & !0x3) == masked)
    }

    pub fn watches(&self, addr: u64, access_size: usize, access: MemAccessType) -> bool {
        let access_end = addr.saturating_add(access_size.max(1) as u64);
        self.active_watchpoints().into_iter().any(|w| {
            w.kind.matches_access(access)
                && addr < w.addr.saturating_add(w.size as u64)
                && w.addr < access_end
        })
    }

    /// Encode Linux `struct user_hwdebug_state` (8-byte header + 16 * (u64 addr, u32 ctrl, u32 pad)).
    pub fn to_user_hwdebug_state(&self, is_watch: bool) -> [u8; 264] {
        let mut out = [0u8; 264];
        let dbg_info: u32 = 0x0610; // ARMv8 debug arch 6, 16 slots
        out[0..4].copy_from_slice(&dbg_info.to_le_bytes());
        for i in 0..MAX_HW_DEBUG_SLOTS {
            let off = 8 + i * 16;
            let (addr, ctrl) = if is_watch {
                (self.dbgwvr[i], self.dbgwcr[i])
            } else {
                (self.dbgbvr[i], self.dbgbcr[i])
            };
            out[off..off + 8].copy_from_slice(&addr.to_le_bytes());
            out[off + 8..off + 12].copy_from_slice(&ctrl.to_le_bytes());
        }
        out
    }

    /// Decode Linux `struct user_hwdebug_state` from `ptrace(PTRACE_SETREGSET)`.
    pub fn apply_user_hwdebug_state(&mut self, is_watch: bool, data: &[u8]) {
        for i in 0..MAX_HW_DEBUG_SLOTS {
            let off = 8 + i * 16;
            if off + 12 > data.len() {
                break;
            }
            let addr = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
            let ctrl = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
            if is_watch {
                self.dbgwvr[i] = addr;
                self.dbgwcr[i] = ctrl;
            } else {
                self.dbgbvr[i] = addr;
                self.dbgbcr[i] = ctrl;
            }
        }
    }
}

/// Manages active backend hooks for [`DebugRegisters`].
#[derive(Default)]
pub struct HardwareDebugController {
    regs: DebugRegisters,
    hooks: Vec<HookId>,
    last_hit: Rc<RefCell<Option<HardwareDebugHit>>>,
}

impl HardwareDebugController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn registers(&self) -> &DebugRegisters {
        &self.regs
    }

    pub fn registers_mut(&mut self) -> &mut DebugRegisters {
        &mut self.regs
    }

    pub fn take_hit(&mut self) -> Option<HardwareDebugHit> {
        self.last_hit.borrow_mut().take()
    }

    pub fn clear_hooks(&mut self, backend: &mut dyn Backend) {
        for id in self.hooks.drain(..) {
            let _ = backend.hook_del(id);
        }
    }

    /// Re-install code and memory hooks matching the current [`DebugRegisters`].
    pub fn sync_hooks(&mut self, backend: &mut dyn Backend) -> Result<()> {
        self.clear_hooks(backend);
        *self.last_hit.borrow_mut() = None;

        for (_, bp_addr) in self.regs.active_breakpoints() {
            let hit_slot = self.last_hit.clone();
            let id = backend.hook_add_code_stop(
                bp_addr,
                bp_addr.saturating_add(4),
                Box::new(move |addr, _size| {
                    if (addr & !0x3) == bp_addr {
                        *hit_slot.borrow_mut() = Some(HardwareDebugHit {
                            addr: bp_addr,
                            pc: addr,
                            access: None,
                        });
                        return false;
                    }
                    true
                }),
            )?;
            self.hooks.push(id);
        }

        for wp in self.regs.active_watchpoints() {
            let hit_slot = self.last_hit.clone();
            let end = wp.addr.saturating_add(wp.size as u64);
            let id = backend.hook_add_mem(
                wp.addr,
                end,
                Box::new(move |access, addr, size, _val| {
                    let a_end = addr.saturating_add(size.max(1) as u64);
                    if wp.kind.matches_access(access) && addr < end && wp.addr < a_end {
                        *hit_slot.borrow_mut() = Some(HardwareDebugHit {
                            addr,
                            pc: 0,
                            access: Some(access),
                        });
                        return false;
                    }
                    true
                }),
            )?;
            self.hooks.push(id);
        }
        Ok(())
    }
}

/// Debugger interface (`Debugger`).
pub trait Debugger {
    fn add_breakpoint(&mut self, addr: u64, temporary: bool);
    fn del_breakpoint(&mut self, addr: u64);
    fn has_breakpoint(&self, addr: u64) -> bool;
    fn add_hw_breakpoint(&mut self, addr: u64) -> Option<usize>;
    fn del_hw_breakpoint(&mut self, addr: u64) -> bool;
    fn has_hw_breakpoint(&self, addr: u64) -> bool;
    fn add_watchpoint(&mut self, addr: u64, size: usize, kind: WatchKind) -> Option<usize>;
    fn del_watchpoint(&mut self, addr: u64) -> bool;
    fn set_single_step(&mut self, enabled: bool);
    fn is_single_step(&self) -> bool;
}

/// Default ARM32/ARM64 breakpoint, hardware debug register, & single-step state (`SimpleARMDebugger`).
#[derive(Default)]
pub struct SimpleArmDebugger {
    breakpoints: HashMap<u64, BreakPoint>,
    hw_regs: DebugRegisters,
    single_step: bool,
}

impl SimpleArmDebugger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn breakpoints(&self) -> Vec<&BreakPoint> {
        self.breakpoints.values().collect()
    }

    pub fn debug_registers(&self) -> &DebugRegisters {
        &self.hw_regs
    }

    pub fn debug_registers_mut(&mut self) -> &mut DebugRegisters {
        &mut self.hw_regs
    }
}

impl Debugger for SimpleArmDebugger {
    fn add_breakpoint(&mut self, addr: u64, temporary: bool) {
        self.breakpoints.insert(
            addr,
            BreakPoint {
                addr,
                temporary,
                enabled: true,
            },
        );
    }

    fn del_breakpoint(&mut self, addr: u64) {
        self.breakpoints.remove(&addr);
    }

    fn has_breakpoint(&self, addr: u64) -> bool {
        self.breakpoints
            .get(&addr)
            .is_some_and(|bp| bp.enabled)
    }

    fn add_hw_breakpoint(&mut self, addr: u64) -> Option<usize> {
        self.hw_regs.enable_breakpoint(addr)
    }

    fn del_hw_breakpoint(&mut self, addr: u64) -> bool {
        self.hw_regs.disable_breakpoint(addr)
    }

    fn has_hw_breakpoint(&self, addr: u64) -> bool {
        self.hw_regs.breaks_at(addr)
    }

    fn add_watchpoint(&mut self, addr: u64, size: usize, kind: WatchKind) -> Option<usize> {
        self.hw_regs.enable_watchpoint(addr, size, kind)
    }

    fn del_watchpoint(&mut self, addr: u64) -> bool {
        self.hw_regs.disable_watchpoint(addr)
    }

    fn set_single_step(&mut self, enabled: bool) {
        self.single_step = enabled;
    }

    fn is_single_step(&self) -> bool {
        self.single_step
    }
}
