//! Minimal stand-in for `sysinfo`, see README.md.

/// Which memory figures to refresh. Only RAM is ever requested.
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryRefreshKind {
    ram: bool,
}

impl MemoryRefreshKind {
    pub fn nothing() -> Self {
        Self { ram: false }
    }
    pub fn with_ram(mut self) -> Self {
        self.ram = true;
        self
    }
}

/// Subset of `sysinfo::CGroupLimits`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CGroupLimits {
    pub total_memory: u64,
    pub free_memory: u64,
    pub free_swap: u64,
    pub rss: u64,
}

#[derive(Debug, Default)]
pub struct System {
    total_memory: u64,
}

impl System {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn refresh_memory_specifics(&mut self, kind: MemoryRefreshKind) {
        if kind.ram {
            self.total_memory = physical_memory();
        }
    }

    /// Total physical memory in bytes, 0 if it could not be read.
    pub fn total_memory(&self) -> u64 {
        self.total_memory
    }

    /// Always `None`: no cgroups on the platforms Pizzini ships on.
    pub fn cgroup_limits(&self) -> Option<CGroupLimits> {
        None
    }
}

#[cfg(target_vendor = "apple")]
fn physical_memory() -> u64 {
    let mut value: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: the name is NUL terminated, `value` is a valid u64 and `len`
    // holds its size; no new value is written (null, 0).
    let rc = unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&mut value as *mut u64).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        value
    } else {
        0
    }
}

#[cfg(not(target_vendor = "apple"))]
fn physical_memory() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let (pages, size) =
        unsafe { (libc::sysconf(libc::_SC_PHYS_PAGES), libc::sysconf(libc::_SC_PAGESIZE)) };
    if pages > 0 && size > 0 {
        (pages as u64).saturating_mul(size as u64)
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_some_memory() {
        let mut s = System::new();
        s.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
        assert!(s.total_memory() > 64 * 1024 * 1024);
        assert!(s.cgroup_limits().is_none());
    }
}
