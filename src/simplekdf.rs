// Copyright 2025 Jakub Jelen
// See LICENSE.txt file for terms

//! This module implements the PKCS#11 mechanisms to access the
//! Miscellaneous simple key derivation mechanisms

use std::fmt::Debug;
use std::sync::LazyLock;

use crate::error::Result;
use crate::mechanism::{Derive, Mechanism, Mechanisms};
use crate::native::simplekdf::{PubFromPrivOperation, SimpleKDFOperation};
use crate::object::ObjectFactories;
use crate::pkcs11::*;

//Static declaration for Simple KDF MechanismInfo structs
macro_rules! simplekdf_mech_info {
    ($name:ident, $mech_type:expr) => {
        static $name: MechanismInfo = MechanismInfo {
            mech_type: $mech_type,
            info: CK_MECHANISM_INFO {
                ulMinKeySize: 0,
                ulMaxKeySize: 0,
                flags: CKF_DERIVE,
            },
            key_sizes_kind: KeySizeKind::Unused,
            key_type: None,
        };
    };
}

simplekdf_mech_info!(
    CONCATENATE_BASE_AND_KEY_MECHINFO,
    CKM_CONCATENATE_BASE_AND_KEY
);
simplekdf_mech_info!(
    CONCATENATE_BASE_AND_DATA_MECHINFO,
    CKM_CONCATENATE_BASE_AND_DATA
);
simplekdf_mech_info!(
    CONCATENATE_DATA_AND_BASE_MECHINFO,
    CKM_CONCATENATE_DATA_AND_BASE
);
simplekdf_mech_info!(XOR_BASE_AND_DATA_MECHINFO, CKM_XOR_BASE_AND_DATA);
simplekdf_mech_info!(EXTRACT_KEY_FROM_KEY_MECHINFO, CKM_EXTRACT_KEY_FROM_KEY);

/// Object that holds Mechanisms for legacy SimpleKDF secret-key mechanisms
static KDF_MECHS: LazyLock<[Box<dyn Mechanism>; 5]> = LazyLock::new(|| {
    [
        Box::new(SimpleKDFMechanism {
            mechinfo: &CONCATENATE_BASE_AND_KEY_MECHINFO,
        }),
        Box::new(SimpleKDFMechanism {
            mechinfo: &CONCATENATE_BASE_AND_DATA_MECHINFO,
        }),
        Box::new(SimpleKDFMechanism {
            mechinfo: &CONCATENATE_DATA_AND_BASE_MECHINFO,
        }),
        Box::new(SimpleKDFMechanism {
            mechinfo: &XOR_BASE_AND_DATA_MECHINFO,
        }),
        Box::new(SimpleKDFMechanism {
            mechinfo: &EXTRACT_KEY_FROM_KEY_MECHINFO,
        }),
    ]
});

simplekdf_mech_info!(PUB_KEY_FROM_PRIV_KEY_MECHINFO, CKM_PUB_KEY_FROM_PRIV_KEY);

/// Object that holds the `CKM_PUB_KEY_FROM_PRIV_KEY` mechanism
static PUB_FROM_PRIV_MECH: LazyLock<Box<dyn Mechanism>> = LazyLock::new(|| {
    Box::new(SimpleKDFMechanism {
        mechinfo: &PUB_KEY_FROM_PRIV_KEY_MECHINFO,
    })
});

/// Registers `CKM_PUB_KEY_FROM_PRIV_KEY`
pub fn register_pub_from_priv(mechs: &mut Mechanisms, _: &mut ObjectFactories) {
    mechs.add_mechanism(
        (*PUB_FROM_PRIV_MECH).mechinfo().mech_type,
        &(*PUB_FROM_PRIV_MECH),
    );
}

/// Registers all Simple KDF mechanisms
pub fn register(mechs: &mut Mechanisms, _: &mut ObjectFactories) {
    for mbox in &(*KDF_MECHS) {
        mechs.add_mechanism((*mbox).mechinfo().mech_type, mbox);
    }
}

/// Object that represents the Simple KDF mechanism
#[derive(Debug)]
struct SimpleKDFMechanism {
    mechinfo: &'static MechanismInfo,
}

impl Mechanism for SimpleKDFMechanism {
    /// Returns a reference to the mechanism info
    fn mechinfo(&self) -> &MechanismInfo {
        self.mechinfo
    }

    /// Initializes a SimpleKDF Derive operation
    fn derive_operation(&self, mech: &CK_MECHANISM) -> Result<Box<dyn Derive>> {
        if self.info().flags & CKF_DERIVE != CKF_DERIVE {
            return Err(CKR_MECHANISM_INVALID)?;
        }

        match mech.mechanism {
            CKM_CONCATENATE_BASE_AND_KEY
            | CKM_CONCATENATE_BASE_AND_DATA
            | CKM_CONCATENATE_DATA_AND_BASE
            | CKM_XOR_BASE_AND_DATA
            | CKM_EXTRACT_KEY_FROM_KEY => {
                Ok(Box::new(SimpleKDFOperation::new(mech, self.mechinfo)?))
            }
            CKM_PUB_KEY_FROM_PRIV_KEY => {
                Ok(Box::new(PubFromPrivOperation::new(mech, self.mechinfo)?))
            }
            _ => Err(CKR_MECHANISM_INVALID)?,
        }
    }
}
