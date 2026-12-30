use crate::arm::backend::{Arm64Reg, ArmReg, Backend, MemoryPerm};
use crate::arm::Arch;
use crate::error::{Result, UnidbgError};
use crate::pointer::UnidbgPointer;
use rangemap::RangeMap;

pub const PAGE_SIZE: usize = 0x1000;

#[inline]
pub fn align_up(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    (value + align - 1) & !(align - 1)
}

#[inline]
pub fn align_down(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    value & !(align - 1)
}

/// Mapped memory region metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryMap {
    pub base: u64,
    pub size: usize,
    pub perm: MemoryPerm,
}

/// Heap-allocated block returned by [`Memory::malloc`].
#[derive(Debug, PartialEq, Eq)]
pub struct MemoryBlock {
    pub addr: u64,
    pub size: usize,
}

impl MemoryBlock {
    pub fn pointer(&self, pointer_size: usize) -> UnidbgPointer {
        UnidbgPointer::new(self.addr, pointer_size)
    }
}

/// Guest virtual memory manager trait.
pub trait Memory {
    fn allocate_stack(&mut self, backend: &mut dyn Backend, size: usize) -> Result<u64>;
    fn set_stack_point(&mut self, backend: &mut dyn Backend, sp: u64) -> Result<()>;
    fn stack_point(&self) -> u64;

    fn mmap(&mut self, backend: &mut dyn Backend, start: u64, length: usize, perm: MemoryPerm) -> Result<u64>;
    fn munmap(&mut self, backend: &mut dyn Backend, start: u64, length: usize) -> Result<()>;
    fn mprotect(&mut self, backend: &mut dyn Backend, start: u64, length: usize, perm: MemoryPerm) -> Result<()>;

    fn malloc(&mut self, backend: &mut dyn Backend, length: usize, runtime: bool) -> Result<MemoryBlock>;
    fn free(&mut self, block: MemoryBlock) -> Result<()>;

    fn brk(&mut self, backend: &mut dyn Backend, addr: u64) -> Result<u64>;
    fn pointer(&self, addr: u64) -> UnidbgPointer;
    fn memory_maps(&self) -> Vec<MemoryMap>;
}

/// Snapshot of private guest memory pages + allocator state for `fork()` isolation.
#[derive(Clone)]
pub struct ProcessMemoryImage {
    pub manager: MemoryManager,
    pub pages: Vec<(u64, MemoryPerm, Vec<u8>)>,
}

/// Default virtual memory manager backed by [`rangemap::RangeMap`].
#[derive(Clone)]
pub struct MemoryManager {
    arch: Arch,
    pointer_size: usize,
    regions: RangeMap<u64, MemoryPerm>,
    labels: RangeMap<u64, String>,
    mmap_base: u64,
    mmap_end: u64,
    stack_base: u64,
    sp: u64,
    heap_base: u64,
    heap_cursor: u64,
    heap_mapped_end: u64,
    free_list: Vec<(u64, usize)>,
    alloc_sizes: std::collections::HashMap<u64, usize>,
    brk_base: u64,
    brk_cur: u64,
}

impl MemoryManager {
    pub fn new(arch: Arch) -> Self {
        let (pointer_size, mmap_base, mmap_end, stack_base, heap_base, brk_base) = match arch {
            Arch::Arm32 => (
                4,
                0x4000_0000,
                0xb000_0000,
                0xbfff_0000,
                0x2000_0000,
                0x3000_0000,
            ),
            Arch::Arm64 => (
                8,
                0x4000_0000,
                0x7fff_0000_0000,
                0x7fff_ff00_0000,
                0x2000_0000,
                0x3000_0000,
            ),
        };
        Self {
            arch,
            pointer_size,
            regions: RangeMap::new(),
            labels: RangeMap::new(),
            mmap_base,
            mmap_end,
            stack_base,
            sp: 0,
            heap_base,
            heap_cursor: heap_base,
            heap_mapped_end: heap_base,
            free_list: Vec::new(),
            alloc_sizes: std::collections::HashMap::new(),
            brk_base,
            brk_cur: brk_base,
        }
    }

    pub fn alloc_size(&self, addr: u64) -> Option<usize> {
        self.alloc_sizes.get(&addr).copied()
    }

    pub fn pointer_size(&self) -> usize {
        self.pointer_size
    }

    pub fn set_region_label(&mut self, addr: u64, size: usize, label: impl Into<String>) {
        if size > 0 {
            self.labels.insert(addr..addr + size as u64, label.into());
        }
    }

    pub fn labeled_memory_maps(&self) -> Vec<(MemoryMap, Option<String>)> {
        self.regions
            .iter()
            .map(|(range, perm)| {
                let label = self.labels.get(&range.start).cloned();
                (
                    MemoryMap {
                        base: range.start,
                        size: (range.end - range.start) as usize,
                        perm: *perm,
                    },
                    label,
                )
            })
            .collect()
    }

    /// Capture a copy-on-switch snapshot of all non-shared guest memory pages (at `PAGE_SIZE` granularity).
    pub fn capture_process_image(
        &self,
        backend: &dyn Backend,
        shared_ranges: &[(u64, u64)],
    ) -> Result<ProcessMemoryImage> {
        let page_is_shared = |p_start: u64, p_end: u64| -> bool {
            shared_ranges.iter().any(|&(sb, se)| p_start < se && sb < p_end)
        };
        let mut pages = Vec::new();
        for (range, perm) in self.regions.iter() {
            if perm.is_empty() {
                continue;
            }
            let mut addr = range.start;
            while addr < range.end {
                let next = (addr + PAGE_SIZE as u64).min(range.end);
                if !page_is_shared(addr, next) {
                    let size = (next - addr) as usize;
                    let mut data = vec![0u8; size];
                    if backend.mem_read(addr, &mut data).is_ok() {
                        pages.push((addr, *perm, data));
                    }
                }
                addr = next;
            }
        }
        Ok(ProcessMemoryImage {
            manager: self.clone(),
            pages,
        })
    }

    /// Restore private guest memory pages from `image` while keeping `shared_ranges` intact.
    pub fn restore_process_image(
        &mut self,
        backend: &mut dyn Backend,
        image: &ProcessMemoryImage,
        shared_ranges: &[(u64, u64)],
    ) -> Result<()> {
        let page_is_shared = |p_start: u64, p_end: u64| -> bool {
            shared_ranges.iter().any(|&(sb, se)| p_start < se && sb < p_end)
        };
        let cur_ranges: Vec<(u64, usize)> = self
            .regions
            .iter()
            .flat_map(|(r, _)| {
                let mut out = Vec::new();
                let mut addr = r.start;
                while addr < r.end {
                    let next = (addr + PAGE_SIZE as u64).min(r.end);
                    if !page_is_shared(addr, next) {
                        out.push((addr, (next - addr) as usize));
                    }
                    addr = next;
                }
                out
            })
            .collect();
        for (base, size) in cur_ranges {
            let _ = backend.mem_unmap(base, size);
        }

        // Preserve any current shared pages before cloning metadata
        let mut shared_entries: Vec<(std::ops::Range<u64>, MemoryPerm, Option<String>)> = Vec::new();
        for (r, perm) in self.regions.iter() {
            let mut addr = r.start;
            while addr < r.end {
                let next = (addr + PAGE_SIZE as u64).min(r.end);
                if page_is_shared(addr, next) {
                    shared_entries.push((addr..next, *perm, self.labels.get(&addr).cloned()));
                }
                addr = next;
            }
        }

        *self = image.manager.clone();

        for (range, perm, _) in &image.manager.regions_vec() {
            let mut addr = range.start;
            while addr < range.end {
                let next = (addr + PAGE_SIZE as u64).min(range.end);
                if !page_is_shared(addr, next) {
                    backend.mem_map(addr, (next - addr) as usize, MemoryPerm::READ | MemoryPerm::WRITE)?;
                }
                addr = next;
            }
            let _ = perm;
        }
        for (base, perm, data) in &image.pages {
            backend.mem_write(*base, data)?;
            backend.mem_protect(*base, data.len(), *perm)?;
        }
        for (range, perm, _) in image.manager.regions_vec() {
            if perm.is_empty() {
                let mut addr = range.start;
                while addr < range.end {
                    let next = (addr + PAGE_SIZE as u64).min(range.end);
                    if !page_is_shared(addr, next) {
                        backend.mem_protect(addr, (next - addr) as usize, MemoryPerm::NONE)?;
                    }
                    addr = next;
                }
            }
        }
        for (range, perm, label) in shared_entries {
            self.regions.insert(range.clone(), perm);
            if let Some(lbl) = label {
                self.labels.insert(range, lbl);
            }
        }
        Ok(())
    }

    fn regions_vec(&self) -> Vec<(std::ops::Range<u64>, MemoryPerm, ())> {
        self.regions.iter().map(|(r, p)| (r.clone(), *p, ())).collect()
    }

    /// Map strictly at `start` (page-aligned) failing with `Ok(None)` if any page already overlaps (`MAP_FIXED_NOREPLACE`).
    pub fn try_mmap_noreplace(
        &mut self,
        backend: &mut dyn Backend,
        start: u64,
        length: usize,
        perm: MemoryPerm,
    ) -> Result<Option<u64>> {
        if length == 0 {
            return Err(UnidbgError::Backend("mmap length cannot be zero".into()));
        }
        let aligned_start = align_down(start, PAGE_SIZE as u64);
        let aligned_len = align_up((start - aligned_start) + length as u64, PAGE_SIZE as u64) as usize;
        let end = aligned_start + aligned_len as u64;
        if self.regions.overlaps(&(aligned_start..end)) {
            return Ok(None);
        }
        self.map_region(backend, aligned_start, aligned_len, perm)?;
        Ok(Some(aligned_start))
    }

    /// Returns `true` if any byte in `[start, start + len)` is mapped.
    pub fn regions_overlap(&self, start: u64, len: usize) -> bool {
        if len == 0 {
            return false;
        }
        let end = start.saturating_add(len as u64);
        self.regions.overlaps(&(start..end))
    }

    /// Grow an existing mapping in place by appending `[addr + old_len, addr + new_len)` if free.
    pub fn try_grow_in_place(
        &mut self,
        backend: &mut dyn Backend,
        addr: u64,
        old_len: usize,
        new_len: usize,
        perm: MemoryPerm,
    ) -> Result<bool> {
        let old_end = align_up(addr + old_len as u64, PAGE_SIZE as u64);
        let new_end = align_up(addr + new_len as u64, PAGE_SIZE as u64);
        if new_end <= old_end {
            return Ok(true);
        }
        if self.regions.overlaps(&(old_end..new_end)) {
            return Ok(false);
        }
        self.map_region(backend, old_end, (new_end - old_end) as usize, perm)?;
        Ok(true)
    }

    /// Map memory respecting `MAP_FIXED`: if `start != 0 && !fixed`, treats `start` as a hint.
    pub fn mmap_with_flags(
        &mut self,
        backend: &mut dyn Backend,
        start: u64,
        length: usize,
        perm: MemoryPerm,
        fixed: bool,
    ) -> Result<u64> {
        if length == 0 {
            return Err(UnidbgError::Backend("mmap length cannot be zero".into()));
        }
        let aligned_len = align_up(length as u64, PAGE_SIZE as u64) as usize;

        let addr = if start == 0 {
            self.regions
                .gaps(&(self.mmap_base..self.mmap_end))
                .find(|gap| (gap.end - gap.start) >= aligned_len as u64)
                .map(|gap| gap.start)
                .ok_or_else(|| UnidbgError::Backend("out of mmap address space".into()))?
        } else {
            let aligned_start = align_down(start, PAGE_SIZE as u64);
            let end = aligned_start + aligned_len as u64;
            if fixed {
                if self.regions.overlaps(&(aligned_start..end)) {
                    self.munmap(backend, aligned_start, aligned_len)?;
                }
                aligned_start
            } else if !self.regions.overlaps(&(aligned_start..end)) {
                aligned_start
            } else {
                self.regions
                    .gaps(&(self.mmap_base..self.mmap_end))
                    .find(|gap| (gap.end - gap.start) >= aligned_len as u64)
                    .map(|gap| gap.start)
                    .ok_or_else(|| UnidbgError::Backend("out of mmap address space".into()))?
            }
        };

        self.map_region(backend, addr, aligned_len, perm)?;
        Ok(addr)
    }

    fn map_region(&mut self, backend: &mut dyn Backend, addr: u64, size: usize, perm: MemoryPerm) -> Result<()> {
        backend.mem_map(addr, size, perm)?;
        self.regions.insert(addr..addr + size as u64, perm);
        Ok(())
    }

    fn coalesce_free_list(&mut self) {
        self.free_list.sort_by_key(|(addr, _)| *addr);
        let mut merged: Vec<(u64, usize)> = Vec::with_capacity(self.free_list.len());
        for (addr, size) in self.free_list.drain(..) {
            if let Some((last_addr, last_size)) = merged.last_mut() {
                if *last_addr + (*last_size as u64) == addr {
                    *last_size += size;
                    continue;
                }
            }
            merged.push((addr, size));
        }
        self.free_list = merged;
    }
}

impl Memory for MemoryManager {
    fn allocate_stack(&mut self, backend: &mut dyn Backend, size: usize) -> Result<u64> {
        let aligned = align_up(size as u64, PAGE_SIZE as u64) as usize;
        let base = self.stack_base - aligned as u64;
        self.map_region(backend, base, aligned, MemoryPerm::READ | MemoryPerm::WRITE)?;
        self.set_region_label(base, aligned, "[stack]");
        let top = self.stack_base;
        self.set_stack_point(backend, top)?;
        Ok(top)
    }

    fn set_stack_point(&mut self, backend: &mut dyn Backend, sp: u64) -> Result<()> {
        self.sp = sp;
        let reg = match self.arch {
            Arch::Arm32 => ArmReg::SP as u32,
            Arch::Arm64 => Arm64Reg::SP as u32,
        };
        backend.reg_write(reg, sp)
    }

    fn stack_point(&self) -> u64 {
        self.sp
    }

    fn mmap(&mut self, backend: &mut dyn Backend, start: u64, length: usize, perm: MemoryPerm) -> Result<u64> {
        self.mmap_with_flags(backend, start, length, perm, start != 0)
    }

    fn munmap(&mut self, backend: &mut dyn Backend, start: u64, length: usize) -> Result<()> {
        if length == 0 {
            return Ok(());
        }
        let aligned_start = align_down(start, PAGE_SIZE as u64);
        let aligned_len = align_up((start - aligned_start) + length as u64, PAGE_SIZE as u64) as usize;
        let end = aligned_start + aligned_len as u64;

        let overlapping: Vec<(u64, u64)> = self
            .regions
            .overlapping(aligned_start..end)
            .map(|(r, _)| (r.start.max(aligned_start), r.end.min(end)))
            .collect();

        for (seg_start, seg_end) in overlapping {
            backend.mem_unmap(seg_start, (seg_end - seg_start) as usize)?;
        }
        self.regions.remove(aligned_start..end);
        self.labels.remove(aligned_start..end);
        Ok(())
    }

    fn mprotect(&mut self, backend: &mut dyn Backend, start: u64, length: usize, perm: MemoryPerm) -> Result<()> {
        if length == 0 {
            return Ok(());
        }
        let aligned_start = align_down(start, PAGE_SIZE as u64);
        let aligned_len = align_up((start - aligned_start) + length as u64, PAGE_SIZE as u64) as usize;
        let end = aligned_start + aligned_len as u64;

        backend.mem_protect(aligned_start, aligned_len, perm)?;
        self.regions.insert(aligned_start..end, perm);
        Ok(())
    }

    fn malloc(&mut self, backend: &mut dyn Backend, length: usize, _runtime: bool) -> Result<MemoryBlock> {
        let aligned = align_up(length.max(1) as u64, 16) as usize;

        if let Some(pos) = self.free_list.iter().position(|(_, sz)| *sz >= aligned) {
            let (addr, sz) = self.free_list.remove(pos);
            if sz > aligned {
                self.free_list.push((addr + aligned as u64, sz - aligned));
            }
            self.alloc_sizes.insert(addr, aligned);
            return Ok(MemoryBlock {
                addr,
                size: aligned,
            });
        }

        let addr = self.heap_cursor;
        let next = addr + aligned as u64;
        if next > self.heap_mapped_end {
            let need = align_up(next - self.heap_mapped_end, PAGE_SIZE as u64) as usize;
            self.map_region(
                backend,
                self.heap_mapped_end,
                need,
                MemoryPerm::READ | MemoryPerm::WRITE,
            )?;
            self.heap_mapped_end += need as u64;
        }
        self.heap_cursor = next;
        self.alloc_sizes.insert(addr, aligned);
        Ok(MemoryBlock {
            addr,
            size: aligned,
        })
    }

    fn free(&mut self, block: MemoryBlock) -> Result<()> {
        if block.addr < self.heap_base || block.addr >= self.heap_cursor {
            return Err(UnidbgError::Backend(format!(
                "invalid free address {:#x}",
                block.addr
            )));
        }
        self.free_list.push((block.addr, block.size));
        self.coalesce_free_list();
        Ok(())
    }

    fn brk(&mut self, backend: &mut dyn Backend, addr: u64) -> Result<u64> {
        if addr == 0 {
            return Ok(self.brk_cur);
        }
        if addr > self.brk_cur {
            let cur_page = align_up(self.brk_cur, PAGE_SIZE as u64);
            let target_page = align_up(addr, PAGE_SIZE as u64);
            if target_page > cur_page {
                if self.regions.overlaps(&(cur_page..target_page)) {
                    return Ok(self.brk_cur);
                }
                self.map_region(
                    backend,
                    cur_page,
                    (target_page - cur_page) as usize,
                    MemoryPerm::READ | MemoryPerm::WRITE,
                )?;
            }
            self.brk_cur = addr;
        } else if addr >= self.brk_base {
            self.brk_cur = addr;
        }
        Ok(self.brk_cur)
    }

    fn pointer(&self, addr: u64) -> UnidbgPointer {
        UnidbgPointer::new(addr, self.pointer_size)
    }

    fn memory_maps(&self) -> Vec<MemoryMap> {
        self.regions
            .iter()
            .map(|(range, perm)| MemoryMap {
                base: range.start,
                size: (range.end - range.start) as usize,
                perm: *perm,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arm::backend::tests::MockBackend;

    #[test]
    fn mmap_munmap_split_and_mprotect() {
        let mut backend = MockBackend::new();
        let mut mem = MemoryManager::new(Arch::Arm64);

        let a = mem.mmap(&mut backend, 0, 0x3000, MemoryPerm::READ | MemoryPerm::WRITE).unwrap();
        let b = mem.mmap(&mut backend, 0, 0x1000, MemoryPerm::READ).unwrap();
        assert_eq!(a + 0x3000, b);

        // Unmap the middle page of region `a` -> splits into two maps
        mem.munmap(&mut backend, a + 0x1000, 0x1000).unwrap();
        mem.mprotect(&mut backend, b, 0x1000, MemoryPerm::READ | MemoryPerm::EXEC).unwrap();

        let maps = mem.memory_maps();
        assert_eq!(maps.len(), 3);
        assert_eq!(maps[0], MemoryMap { base: a, size: 0x1000, perm: MemoryPerm::READ | MemoryPerm::WRITE });
        assert_eq!(maps[1], MemoryMap { base: a + 0x2000, size: 0x1000, perm: MemoryPerm::READ | MemoryPerm::WRITE });
        assert_eq!(maps[2], MemoryMap { base: b, size: 0x1000, perm: MemoryPerm::READ | MemoryPerm::EXEC });

        // MAP_FIXED_NOREPLACE: overlaps `b` -> None; unmapped middle page -> Some(a + 0x1000)
        assert_eq!(mem.try_mmap_noreplace(&mut backend, b, 0x1000, MemoryPerm::READ).unwrap(), None);
        assert_eq!(
            mem.try_mmap_noreplace(&mut backend, a + 0x1000, 0x1000, MemoryPerm::READ).unwrap(),
            Some(a + 0x1000)
        );
    }

    #[test]
    fn malloc_free_coalesce_and_stack() {
        let mut backend = MockBackend::new();
        let mut mem = MemoryManager::new(Arch::Arm64);

        let sp = mem.allocate_stack(&mut backend, 0x4000).unwrap();
        assert_eq!(backend.reg_read(Arm64Reg::SP as u32).unwrap(), sp);

        let b1 = mem.malloc(&mut backend, 32, false).unwrap();
        let b2 = mem.malloc(&mut backend, 64, false).unwrap();
        assert!(b1.addr + b1.size as u64 <= b2.addr);

        let b1_addr = b1.addr;
        mem.free(b1).unwrap();
        mem.free(b2).unwrap();

        // Coalesced block (32 + 64 = 96) should satisfy a 96-byte allocation at b1_addr
        let b3 = mem.malloc(&mut backend, 96, false).unwrap();
        assert_eq!(b3.addr, b1_addr);
    }
}
