// Copyright (c) 2020 Intel Corporation
//
// SPDX-License-Identifier: BSD-2-Clause-Patent

use core::convert::TryInto;
use core::mem::size_of;
use zerocopy::{FromBytes, Immutable, IntoBytes};

use td_shim_interface::acpi::{self, GenericSdtHeader};

// 255 vCPUs needs 2278 bytes, refer to create_madt().
const MADT_MAX_SIZE: usize = 0xc00;
// ACPI header, local interrupt controller address and flags
const MADT_FIXED_SIZE: usize = size_of::<GenericSdtHeader>() + 8;
const NUM_8259_IRQS: usize = 16;

const ACPI_1_0_PROCESSOR_LOCAL_APIC: u8 = 0x00;
const ACPI_MADT_MPWK_STRUCT_TYPE: u8 = 0x10;
const ACPI_MADT_MPWK_MAILBOX_VERSION: u16 = 0x00;

pub struct Madt {
    pub data: [u8; MADT_MAX_SIZE],
    pub size: usize,
}

impl Madt {
    fn default() -> Self {
        Madt {
            data: [0; MADT_MAX_SIZE],
            size: 0,
        }
    }

    fn write(&mut self, data: &[u8]) -> Option<()> {
        if data.len() > MADT_MAX_SIZE - self.size {
            return None;
        }

        self.data[self.size..self.size + data.len()].copy_from_slice(data);
        self.size += data.len();

        // Update the length field in header
        self.data[4..8].copy_from_slice(&u32::to_le_bytes(self.size as u32));
        self.update_checksum();

        Some(())
    }

    fn update_checksum(&mut self) {
        self.data[9] = 0;
        self.data[9] = acpi::calculate_checksum(&self.data[0..self.size]);
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.data[..self.size]
    }
}

#[repr(packed)]
#[derive(Default, IntoBytes, FromBytes, Immutable)]
struct LocalApic {
    pub r#type: u8,
    pub length: u8,
    pub processor_id: u8,
    pub apic_id: u8,
    pub flags: u32,
}

#[repr(packed)]
#[derive(Default, IntoBytes, FromBytes, Immutable)]
struct MadtMpwkStruct {
    r#type: u8,
    length: u8,
    mail_box_version: u16,
    reserved: u32,
    mail_box_address: u64,
}

// Create ACPI MADT table based on the one from VMM
// APIC / IRQ information should be provided by VMM
// TD-Shim appends the MP wakeup structure to the table
pub fn create_madt(vmm_madt: &[u8], mailbox_base: u64) -> Option<Madt> {
    if &vmm_madt[0..4] != b"APIC" || vmm_madt.len() < size_of::<GenericSdtHeader>() {
        return None;
    }

    // Safe since we have checked the length
    let len = u32::from_le_bytes(vmm_madt[4..8].try_into().unwrap()) as usize;
    if len < MADT_FIXED_SIZE || len > vmm_madt.len() {
        return None;
    }

    let mut madt = Madt::default();
    madt.write(&vmm_madt[..MADT_FIXED_SIZE])?;

    // Copy the interrupt controller structures except any MP wakeup structure
    // from VMM, the OS uses the first one it finds and it must be ours.
    let mut offset = MADT_FIXED_SIZE;
    while offset < len {
        if len - offset < 2 {
            return None;
        }
        let entry_len = vmm_madt[offset + 1] as usize;
        if entry_len < 2 || entry_len > len - offset {
            return None;
        }
        if vmm_madt[offset] != ACPI_MADT_MPWK_STRUCT_TYPE {
            madt.write(&vmm_madt[offset..offset + entry_len])?;
        }
        offset += entry_len;
    }

    let mpwk = MadtMpwkStruct {
        r#type: ACPI_MADT_MPWK_STRUCT_TYPE,
        length: size_of::<MadtMpwkStruct>() as u8,
        mail_box_version: ACPI_MADT_MPWK_MAILBOX_VERSION,
        reserved: 0,
        mail_box_address: mailbox_base,
    };
    madt.write(mpwk.as_bytes())?;

    Some(madt)
}

// If there is no MADT passed from VMM, construct the default
// one which contains the APIC base / version, local APIC and
// MP wakeup structure
pub fn create_madt_default(cpu_num: u32, mailbox_base: u64) -> Option<Madt> {
    log::info!("create_madt(): cpu_num: {:x}\n", cpu_num);

    let table_length = size_of::<GenericSdtHeader>()
        + 8
        + cpu_num as usize * size_of::<LocalApic>()
        + size_of::<MadtMpwkStruct>();
    if cpu_num == 0 || table_length > MADT_MAX_SIZE {
        return None;
    }

    let mut madt = Madt::default();
    let header = GenericSdtHeader::new(b"APIC", table_length as u32, 1);

    // Write generic header
    madt.write(header.as_bytes())?;

    // Write APIC base and version
    madt.write(&0xfee00000u32.to_le_bytes())?;
    madt.write(&1u32.to_le_bytes())?;

    for cpu in 0..cpu_num {
        let lapic = LocalApic {
            r#type: ACPI_1_0_PROCESSOR_LOCAL_APIC,
            length: size_of::<LocalApic>() as u8,
            processor_id: cpu as u8,
            apic_id: cpu as u8,
            flags: 1,
        };
        madt.write(lapic.as_bytes())?;
    }

    let mpwk = MadtMpwkStruct {
        r#type: ACPI_MADT_MPWK_STRUCT_TYPE,
        length: size_of::<MadtMpwkStruct>() as u8,
        mail_box_version: ACPI_MADT_MPWK_MAILBOX_VERSION,
        reserved: 0,
        mail_box_address: mailbox_base,
    };
    madt.write(mpwk.as_bytes())?;

    assert_eq!(madt.size, table_length);
    madt.update_checksum();

    Some(madt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_mdat() {
        assert!(create_madt_default(0, 0x1000).is_none());
        let madt = create_madt_default(255, 0x1000).unwrap();
        assert!(madt.size < MADT_MAX_SIZE);

        let mut vmm_madt = [0u8; MADT_FIXED_SIZE];
        assert!(create_madt(&vmm_madt, 0x1000).is_none());

        vmm_madt[0..4].copy_from_slice(b"APIC");
        vmm_madt[4..8].copy_from_slice(&(MADT_FIXED_SIZE as u32).to_le_bytes());
        let madt = create_madt(&vmm_madt, 0x1000).unwrap();
        assert_eq!(madt.size, vmm_madt.len() + size_of::<MadtMpwkStruct>());
    }

    #[test]
    fn test_create_madt_drop_vmm_mpwk() {
        let vmm_mpwk = MadtMpwkStruct {
            r#type: ACPI_MADT_MPWK_STRUCT_TYPE,
            length: size_of::<MadtMpwkStruct>() as u8,
            mail_box_version: ACPI_MADT_MPWK_MAILBOX_VERSION,
            reserved: 0,
            mail_box_address: 0x2000,
        };
        let lapic = LocalApic {
            r#type: ACPI_1_0_PROCESSOR_LOCAL_APIC,
            length: size_of::<LocalApic>() as u8,
            processor_id: 0,
            apic_id: 0,
            flags: 1,
        };
        let mpwk_end = MADT_FIXED_SIZE + size_of::<MadtMpwkStruct>();
        let mut vmm_madt = [0u8; MADT_FIXED_SIZE + 16 + 8];
        let len = vmm_madt.len() as u32;
        vmm_madt[0..4].copy_from_slice(b"APIC");
        vmm_madt[4..8].copy_from_slice(&len.to_le_bytes());
        vmm_madt[MADT_FIXED_SIZE..mpwk_end].copy_from_slice(vmm_mpwk.as_bytes());
        vmm_madt[mpwk_end..].copy_from_slice(lapic.as_bytes());

        // The VMM MP wakeup structure is dropped, ours is the only one
        let madt = create_madt(&vmm_madt, 0x1000).unwrap();
        assert_eq!(madt.size, MADT_FIXED_SIZE + 8 + 16);
        assert_eq!(
            &madt.data[MADT_FIXED_SIZE..MADT_FIXED_SIZE + 8],
            lapic.as_bytes()
        );
        let mpwk =
            MadtMpwkStruct::read_from_bytes(&madt.data[MADT_FIXED_SIZE + 8..madt.size]).unwrap();
        assert_eq!({ mpwk.mail_box_address }, 0x1000);

        // Structure length exceeding the table
        vmm_madt[mpwk_end + 1] = 9;
        assert!(create_madt(&vmm_madt, 0x1000).is_none());
    }

    #[test]
    fn test_create_madt_bigger_than_max_size() {
        // One local APIC structure more than `Madt::data` can hold
        const NUM_APICS: usize = (MADT_MAX_SIZE - MADT_FIXED_SIZE) / size_of::<LocalApic>() + 1;
        const LEN: usize = MADT_FIXED_SIZE + NUM_APICS * size_of::<LocalApic>();

        let mut vmm_madt = [0u8; LEN];
        vmm_madt[0..4].copy_from_slice(b"APIC");
        vmm_madt[4..8].copy_from_slice(&(LEN as u32).to_le_bytes());
        for idx in 0..NUM_APICS {
            let lapic = LocalApic {
                r#type: ACPI_1_0_PROCESSOR_LOCAL_APIC,
                length: size_of::<LocalApic>() as u8,
                processor_id: idx as u8,
                apic_id: idx as u8,
                flags: 1,
            };
            let offset = MADT_FIXED_SIZE + idx * size_of::<LocalApic>();
            vmm_madt[offset..offset + size_of::<LocalApic>()].copy_from_slice(lapic.as_bytes());
        }

        assert!(create_madt(&vmm_madt, 0x1000).is_none());
    }
}
