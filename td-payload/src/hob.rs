// Copyright (c) 2022 Intel Corporation
//
// SPDX-License-Identifier: BSD-2-Clause-Patent

use core::mem::size_of;
use scroll::Pread;
use spin::Once;
use td_shim_interface::td_uefi_pi::{
    hob::check_hob_integrity,
    pi::hob::{HandoffInfoTable, HOB_TYPE_HANDOFF},
};

use crate::Error;

static HOB: Once<&'static [u8]> = Once::new();

pub fn init(ptr: u64) -> Result<&'static [u8], Error> {
    // Get the HOB size from PHIT
    let phit =
        unsafe { core::slice::from_raw_parts(ptr as *const u8, size_of::<HandoffInfoTable>()) }
            .pread::<HandoffInfoTable>(0)
            .map_err(|_| Error::ParseHob)?;

    // Sanity check
    let hob = if phit.header.r#type == HOB_TYPE_HANDOFF
        && phit.header.length as usize >= size_of::<HandoffInfoTable>()
    {
        // `efi_end_of_hob_list` is read from the HOB itself and is not validated yet, so
        // it has to be checked before it becomes the length of the HOB slice: a value
        // below `ptr` wraps the subtraction, and `from_raw_parts` requires a length of at
        // most `isize::MAX` bytes.
        let end: u64 = phit.efi_end_of_hob_list;
        let size = end.checked_sub(ptr).ok_or(Error::ParseHob)?;
        if size > isize::MAX as u64 {
            return Err(Error::ParseHob);
        }

        unsafe { core::slice::from_raw_parts(ptr as *const u8, size as usize) }
    } else {
        return Err(Error::ParseHob);
    };

    let hob = check_hob_integrity(hob).ok_or(Error::ParseHob)?;
    HOB.call_once(|| hob);

    Ok(hob)
}

pub fn get_hob() -> Option<&'static [u8]> {
    HOB.get().copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use td_shim_interface::td_uefi_pi::pi::hob::Header;

    fn phit(end_of_hob_list: u64) -> HandoffInfoTable {
        HandoffInfoTable {
            header: Header {
                r#type: HOB_TYPE_HANDOFF,
                length: size_of::<HandoffInfoTable>() as u16,
                reserved: 0,
            },
            version: 9,
            boot_mode: 0,
            efi_memory_top: 0,
            efi_memory_bottom: 0,
            efi_free_memory_top: 0,
            efi_free_memory_bottom: 0,
            efi_end_of_hob_list: end_of_hob_list,
        }
    }

    #[test]
    fn test_init_rejects_invalid_end_of_hob_list() {
        let mut buf = [0u8; 128];

        // An end address below the start of the HOB list
        buf[..size_of::<HandoffInfoTable>()].copy_from_slice(phit(0).as_bytes());
        assert!(init(buf.as_ptr() as u64).is_err());

        // An end address that makes the HOB list longer than `isize::MAX`
        buf[..size_of::<HandoffInfoTable>()].copy_from_slice(phit(u64::MAX).as_bytes());
        assert!(init(buf.as_ptr() as u64).is_err());
    }
}
