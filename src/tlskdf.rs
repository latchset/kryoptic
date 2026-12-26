// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

//! This module implements the PKCS#11 mechanisms for deriving keys within
//! the TLS protocol as defined in
//! [RFC 5246](https://www.rfc-editor.org/rfc/rfc5246).

use std::fmt::Debug;
use std::sync::LazyLock;

use crate::error::Result;
use crate::mechanism::*;
use crate::native::tlskdf::*;
use crate::object::{Object, ObjectFactories};
use crate::pkcs11::*;

#[cfg(feature = "fips")]
use crate::fips::check_fips_state_ok;

//Regular TLS KDF Mechanism Info structs
macro_rules! tlskdf_mech_info {
    ($name:ident, $mech_type:expr) => {
        static $name: MechanismInfo = MechanismInfo {
            mech_type: $mech_type,
            info: CK_MECHANISM_INFO {
                ulMinKeySize: TLS_MASTER_SECRET_SIZE,
                ulMaxKeySize: TLS_MASTER_SECRET_SIZE,
                flags: CKF_DERIVE,
            },
            key_sizes_kind: KeySizeKind::Bytes,
            key_type: Some(CKK_GENERIC_SECRET),
        };
    };
}

tlskdf_mech_info!(TLS_KDF_MECHINFO, CKM_TLS_KDF);
tlskdf_mech_info!(TLS12_KDF_MECHINFO, CKM_TLS12_KDF);
tlskdf_mech_info!(
    TLS12_MASTER_KEY_DERIVE_MECHINFO,
    CKM_TLS12_MASTER_KEY_DERIVE
);
tlskdf_mech_info!(
    TLS12_MASTER_KEY_DERIVE_DH_MECHINFO,
    CKM_TLS12_MASTER_KEY_DERIVE_DH
);
tlskdf_mech_info!(
    TLS12_EXTENDED_MASTER_KEY_DERIVE_MECHINFO,
    CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE
);
tlskdf_mech_info!(
    TLS12_EXTENDED_MASTER_KEY_DERIVE_DH_MECHINFO,
    CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH
);

macro_rules! tlsmac_mech_info {
    ($name:ident, $mech_type:expr, $flags:expr) => {
        static $name: MechanismInfo = MechanismInfo {
            mech_type: $mech_type,
            info: CK_MECHANISM_INFO {
                ulMinKeySize: 0,
                ulMaxKeySize: 0,
                flags: $flags,
            },
            key_sizes_kind: KeySizeKind::Unused,
            key_type: None,
        };
    };
}

tlsmac_mech_info!(
    TLS12_KEY_AND_MAC_DERIVE_MECHINFO,
    CKM_TLS12_KEY_AND_MAC_DERIVE,
    CKF_DERIVE
);
tlsmac_mech_info!(
    TLS12_KEY_SAFE_DERIVE_MECHINFO,
    CKM_TLS12_KEY_SAFE_DERIVE,
    CKF_DERIVE
);
tlsmac_mech_info!(TLS_MAC_MECHINFO, CKM_TLS_MAC, CKF_SIGN | CKF_VERIFY);
tlsmac_mech_info!(TLS12_MAC_MECHINFO, CKM_TLS12_MAC, CKF_SIGN | CKF_VERIFY);

/// Object that holds Mechanisms for TLS
static TLS_MECHS: LazyLock<[Box<dyn Mechanism>; 10]> = LazyLock::new(|| {
    [
        Box::new(TLSPRFMechanism {
            mechinfo: &TLS_KDF_MECHINFO,
        }),
        Box::new(TLSPRFMechanism {
            mechinfo: &TLS12_KDF_MECHINFO,
        }),
        Box::new(TLSPRFMechanism {
            mechinfo: &TLS12_MASTER_KEY_DERIVE_MECHINFO,
        }),
        Box::new(TLSPRFMechanism {
            mechinfo: &TLS12_MASTER_KEY_DERIVE_DH_MECHINFO,
        }),
        Box::new(TLSPRFMechanism {
            mechinfo: &TLS12_EXTENDED_MASTER_KEY_DERIVE_MECHINFO,
        }),
        Box::new(TLSPRFMechanism {
            mechinfo: &TLS12_EXTENDED_MASTER_KEY_DERIVE_DH_MECHINFO,
        }),
        Box::new(TLSPRFMechanism {
            mechinfo: &TLS12_KEY_AND_MAC_DERIVE_MECHINFO,
        }),
        Box::new(TLSPRFMechanism {
            mechinfo: &TLS12_KEY_SAFE_DERIVE_MECHINFO,
        }),
        Box::new(TLSPRFMechanism {
            mechinfo: &TLS_MAC_MECHINFO,
        }),
        Box::new(TLSPRFMechanism {
            mechinfo: &TLS12_MAC_MECHINFO,
        }),
    ]
});

/// Registers all TLS mechanisms
pub fn register(mechs: &mut Mechanisms, _: &mut ObjectFactories) {
    for mbox in &(*TLS_MECHS) {
        mechs.add_mechanism((*mbox).mechinfo().mech_type, mbox);
    }
}

#[derive(Debug)]
struct TLSPRFMechanism {
    mechinfo: &'static MechanismInfo,
}

impl Mechanism for TLSPRFMechanism {
    fn mechinfo(&self) -> &MechanismInfo {
        self.mechinfo
    }

    fn derive_operation(&self, mech: &CK_MECHANISM) -> Result<Box<dyn Derive>> {
        #[cfg(feature = "fips")]
        if !check_fips_state_ok() {
            return Err(CKR_FIPS_SELF_TEST_FAILED)?;
        }

        if self.info().flags & CKF_DERIVE != CKF_DERIVE {
            return Err(CKR_MECHANISM_INVALID)?;
        }

        match mech.mechanism {
            CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE
            | CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH => {
                Ok(Box::new(TLSKDFOperation::new(mech, self.mechinfo)?))
            }
            CKM_TLS12_MASTER_KEY_DERIVE
            | CKM_TLS12_MASTER_KEY_DERIVE_DH
            | CKM_TLS12_KEY_AND_MAC_DERIVE
            | CKM_TLS12_KEY_SAFE_DERIVE
            | CKM_TLS12_KDF
            | CKM_TLS_KDF => {
                Ok(Box::new(TLSKDFOperation::new(mech, self.mechinfo)?))
            }
            _ => Err(CKR_MECHANISM_INVALID)?,
        }
    }
    fn sign_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn Sign>> {
        #[cfg(feature = "fips")]
        if !check_fips_state_ok() {
            return Err(CKR_FIPS_SELF_TEST_FAILED)?;
        }

        if self.info().flags & CKF_SIGN != CKF_SIGN {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match mech.mechanism {
            CKM_TLS_MAC | CKM_TLS12_MAC => {
                Ok(Box::new(TLSMACOperation::new(mech, self.mechinfo, key)?))
            }
            _ => Err(CKR_MECHANISM_INVALID)?,
        }
    }
    fn verify_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn Verify>> {
        #[cfg(feature = "fips")]
        if !check_fips_state_ok() {
            return Err(CKR_FIPS_SELF_TEST_FAILED)?;
        }

        if self.info().flags & CKF_VERIFY != CKF_VERIFY {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match mech.mechanism {
            CKM_TLS_MAC | CKM_TLS12_MAC => {
                Ok(Box::new(TLSMACOperation::new(mech, self.mechinfo, key)?))
            }
            _ => Err(CKR_MECHANISM_INVALID)?,
        }
    }
}
