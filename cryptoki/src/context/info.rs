// Copyright 2021 Contributors to the Parsec project.
// SPDX-License-Identifier: Apache-2.0
//! PKCS11 library information

use crate::error::{Error, Result};
use crate::string_from_blank_padded;
use crate::types::Version;
use cryptoki_sys::*;
use std::convert::TryFrom;

#[derive(Debug, Clone)]
/// General information about the Cryptoki (PKCS#11 library)
pub struct Info {
    cryptoki_version: Version,
    manufacturer_id: String,
    // flags
    library_description: String,
    library_version: Version,
}

impl Info {
    /// Returns the version of Cryptoki interface for compatibility with future
    /// revisions
    pub fn cryptoki_version(&self) -> Version {
        self.cryptoki_version
    }

    /// ID of the Cryptoki library manufacturer
    ///
    /// **[Conformance](crate#conformance-notes):**
    /// This string is maximally 32 bytes (*not* chars) as UTF-8
    pub fn manufacturer_id(&self) -> &str {
        &self.manufacturer_id
    }

    /// Description of the library
    ///
    /// **[Conformance](crate#conformance-notes):**
    /// This string is maximally 32 bytes (*not* chars) as UTF-8
    pub fn library_description(&self) -> &str {
        &self.library_description
    }

    /// Cryptoki library version number
    pub fn library_version(&self) -> Version {
        self.library_version
    }
}

#[doc(hidden)]
impl TryFrom<CK_INFO> for Info {
    type Error = Error;
    fn try_from(val: CK_INFO) -> Result<Self> {
        // `flags` is reserved for future versions and must be zero in this one, but a module
        // that sets it still answered: the flags are ignored, as unknown bits of the other
        // info structures' flags are.
        Ok(Self {
            cryptoki_version: val.cryptokiVersion.into(),
            manufacturer_id: string_from_blank_padded(&val.manufacturerID),
            library_description: string_from_blank_padded(&val.libraryDescription),
            library_version: val.libraryVersion.into(),
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn reserved_flags_are_ignored() {
        let mut manufacturer_id = [b' '; 32];
        manufacturer_id[..6].copy_from_slice(b"Vendor");
        let info = CK_INFO {
            cryptokiVersion: CK_VERSION { major: 3, minor: 2 },
            manufacturerID: manufacturer_id,
            flags: 0x1,
            libraryDescription: [b' '; 32],
            libraryVersion: CK_VERSION { major: 1, minor: 0 },
        };

        let info = Info::try_from(info).unwrap();

        assert_eq!(info.cryptoki_version().major(), 3);
        assert_eq!(info.cryptoki_version().minor(), 2);
        assert_eq!(info.manufacturer_id(), "Vendor");
        assert_eq!(info.library_description(), "");
        assert_eq!(info.library_version().major(), 1);
    }
}
