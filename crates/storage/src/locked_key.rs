//! The master key of an open vault, in a page that is locked in memory: Windows
//! does not write it to the page file, Linux not to swap. Copies made while a key
//! is derived or used are not covered, and neither is hibernation.

use std::error::Error;
use std::ops::Deref;

use memsafe::type_state::{MemSafe, ReadOnly};
use rustremote_crypto::MasterKey;

/// A [`MasterKey`] in a locked page of its own, or in ordinary memory if the
/// system refuses the lock.
pub(crate) enum LockedKey {
    Locked(MemSafe<MasterKey, ReadOnly>),
    Ordinary(MasterKey),
}

impl LockedKey {
    pub(crate) fn new(key: MasterKey) -> Self {
        // A copy, because a refused lock does not give the key back.
        match lock(key.clone()) {
            Ok(page) => Self::Locked(page),
            Err(err) => {
                tracing::warn!("vault: the key is not locked in memory: {err}");
                Self::Ordinary(key)
            }
        }
    }
}

/// `MemSafe` protects only what lies inside the value itself. That is the whole
/// key here: `MasterKey` is an array, without a pointer to other memory. The page
/// stays readable, so the vault can lend the key out through `&self`.
fn lock(key: MasterKey) -> Result<MemSafe<MasterKey, ReadOnly>, Box<dyn Error>> {
    Ok(MemSafe::new(key)?.read_only()?)
}

impl Deref for LockedKey {
    type Target = MasterKey;

    fn deref(&self) -> &MasterKey {
        match self {
            Self::Locked(page) => page,
            Self::Ordinary(key) => key,
        }
    }
}

#[cfg(all(test, windows))]
mod windows_probe {
    use super::LockedKey;
    use rustremote_crypto::MasterKey;

    #[repr(C)]
    struct Info {
        address: *const u8,
        attributes: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn K32QueryWorkingSetEx(process: isize, info: *mut Info, size: u32) -> i32;
        fn GetCurrentProcess() -> isize;
    }

    fn attributes(key: &MasterKey) -> usize {
        let mut info = Info { address: key.as_bytes().as_ptr(), attributes: 0 };
        let size = std::mem::size_of::<Info>() as u32;
        assert_ne!(unsafe { K32QueryWorkingSetEx(GetCurrentProcess(), &mut info, size) }, 0);
        info.attributes
    }

    #[test]
    fn windows_says_the_page_is_locked() {
        let held = LockedKey::new(MasterKey::generate());
        let locked = attributes(&held);
        let ordinary = Box::new(MasterKey::generate());
        let plain = attributes(&ordinary);
        println!("locked: {locked:#x} ordinary: {plain:#x}");
        assert_eq!(locked >> 22 & 1, 1);
        assert_eq!(locked >> 4 & 0x7ff, 2, "PAGE_READONLY");
        assert_eq!(plain >> 22 & 1, 0);
    }
}
