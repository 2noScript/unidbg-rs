use crate::arm::backend::Backend;
use crate::error::Result;
use crate::memory::MemoryManager;
use std::any::Any;
use std::cell::RefCell;
use std::rc::Rc;

/// Opaque file handle in the guest VFS.
pub trait FileIO {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;
    fn write(&mut self, data: &[u8]) -> Result<usize>;
    fn lseek(&mut self, offset: i64, whence: i32) -> Result<i64>;
    fn close(&mut self) -> Result<()> {
        Ok(())
    }
    fn is_dir(&self) -> bool {
        false
    }
    fn read_dir_entries(&self) -> Vec<(String, bool)> {
        Vec::new()
    }
    /// Remaining readable bytes for `ioctl(FIONREAD)`, if applicable.
    fn available(&mut self) -> Result<Option<i32>> {
        Ok(None)
    }
    /// Random-access read at `offset` preserving file cursor when possible.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let saved = self.lseek(0, 1).unwrap_or(-1);
        let _ = self.lseek(offset as i64, 0);
        let n = self.read(buf)?;
        if saved >= 0 {
            let _ = self.lseek(saved, 0);
        }
        Ok(n)
    }
    /// Random-access write at `offset` preserving file cursor when possible.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize> {
        let saved = self.lseek(0, 1).unwrap_or(-1);
        let _ = self.lseek(offset as i64, 0);
        let n = self.write(data)?;
        if saved >= 0 {
            let _ = self.lseek(saved, 0);
        }
        Ok(n)
    }
    /// Current length of the file if seekable.
    fn file_len(&mut self) -> Result<Option<u64>> {
        let saved = self.lseek(0, 1).unwrap_or(-1);
        if saved < 0 {
            return Ok(None);
        }
        let end = self.lseek(0, 2).unwrap_or(-1);
        let _ = self.lseek(saved, 0);
        Ok((end >= 0).then_some(end as u64))
    }
    /// Duplicate underlying file handle (shared offset/backing for `MAP_SHARED` & `dup`).
    fn dup_handle(&self) -> Option<Box<dyn FileIO>> {
        None
    }
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

/// Resolves guest file paths to [`FileIO`] implementations.
pub trait IOResolver {
    fn resolve(&mut self, path: &str, oflags: u32) -> Result<Option<Box<dyn FileIO>>>;
}

/// Virtual file system interface for emulated OSes.
pub trait FileSystem {
    fn open(&mut self, path: &str, oflags: u32) -> Result<i32>;
    fn close(&mut self, fd: i32) -> Result<()>;
    fn get(&mut self, fd: i32) -> Option<&mut Box<dyn FileIO>>;
    fn add_io_resolver(&mut self, resolver: Box<dyn IOResolver>);
}

/// Minimal in-memory file helper for testing `FileSystem`.
pub struct SliceFileIO {
    data: Rc<RefCell<Vec<u8>>>,
    pos: usize,
}

impl SliceFileIO {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data: Rc::new(RefCell::new(data)),
            pos: 0,
        }
    }
}

impl FileIO for SliceFileIO {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let data = self.data.borrow();
        let rem = data.len().saturating_sub(self.pos);
        let n = rem.min(buf.len());
        buf[..n].copy_from_slice(&data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn write(&mut self, slice: &[u8]) -> Result<usize> {
        let mut data = self.data.borrow_mut();
        let end = self.pos + slice.len();
        if end > data.len() {
            data.resize(end, 0);
        }
        data[self.pos..end].copy_from_slice(slice);
        self.pos = end;
        Ok(slice.len())
    }

    fn lseek(&mut self, offset: i64, whence: i32) -> Result<i64> {
        let len = self.data.borrow().len() as i64;
        let base = match whence {
            0 => 0i64,
            1 => self.pos as i64,
            2 => len,
            _ => return Ok(-1),
        };
        let next = (base + offset).max(0) as usize;
        self.pos = next;
        Ok(next as i64)
    }

    fn available(&mut self) -> Result<Option<i32>> {
        let len = self.data.borrow().len() as i64;
        let rem = len.saturating_sub(self.pos as i64);
        Ok(Some(rem.clamp(i32::MIN as i64, i32::MAX as i64) as i32))
    }

    fn dup_handle(&self) -> Option<Box<dyn FileIO>> {
        Some(Box::new(SliceFileIO {
            data: self.data.clone(),
            pos: 0,
        }))
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// Context passed to syscall handlers.
pub struct SyscallContext<'a> {
    pub backend: &'a mut dyn Backend,
    pub memory: &'a mut MemoryManager,
}
