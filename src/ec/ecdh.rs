// Copyright 2024 Simo Sorce, Jakub Jelen
// See LICENSE.txt file for terms

//! This module implements the PKCS#11 mechanisms for ECDH (Elliptic Curve
//! Diffie-Hellman) key derivation and ECDH AES key wrapping.

use std::fmt::Debug;
use std::sync::LazyLock;

use crate::ec::*;
use crate::error::Result;
use crate::mechanism::{Derive, Mechanism, Mechanisms};
use crate::object::ObjectFactories;
#[cfg(feature = "aes")]
use crate::object::{Object, ObjectFactory};
use crate::ossl::ecdh::ECDHOperation;
#[cfg(feature = "aes")]
use crate::ossl::ecdh::{ecdh_aes_unwrap, ecdh_aes_wrap};

#[cfg(feature = "aes")]
const ECDH_MECHS_LEN: usize = 5;
#[cfg(not(feature = "aes"))]
const ECDH_MECHS_LEN: usize = 2;

/// Object that holds Mechanisms for ECDH
static ECDH_MECHS: LazyLock<[Box<dyn Mechanism>; ECDH_MECHS_LEN]> =
    LazyLock::new(|| {
        [
            Box::new(ECDHMechanism {
                minfo: MechanismInfo::new(
                    CKM_ECDH1_DERIVE,
                    MIN_EC_SIZE_BITS,
                    MAX_EC_SIZE_BITS,
                    CKF_DERIVE | COMMON_CKF_EC_FLAGS,
                    KeySizeKind::Bits,
                    Some(CKK_EC),
                ),
            }),
            Box::new(ECDHMechanism {
                minfo: MechanismInfo::new(
                    CKM_ECDH1_COFACTOR_DERIVE,
                    MIN_EC_SIZE_BITS,
                    MAX_EC_SIZE_BITS,
                    CKF_DERIVE | COMMON_CKF_EC_FLAGS,
                    KeySizeKind::Bits,
                    Some(CKK_EC),
                ),
            }),
            /* The ECDH AES key wrap mechanisms need the AES key wrap
             * (KWP) implementation, so they are only registered when
             * the aes feature is enabled. CKM_ECDH_AES_KEY_WRAP is
             * deprecated in PKCS#11 3.2 in favour of the COF and X
             * variants, but is kept for compatibility with existing
             * applications; it accepts both EC and Montgomery keys,
             * hence no single key type. */
            #[cfg(feature = "aes")]
            Box::new(ECDHMechanism {
                minfo: MechanismInfo::new(
                    CKM_ECDH_AES_KEY_WRAP,
                    MIN_EC_SIZE_BITS,
                    MAX_EC_SIZE_BITS,
                    CKF_WRAP | CKF_UNWRAP | COMMON_CKF_EC_FLAGS,
                    KeySizeKind::Bits,
                    None,
                ),
            }),
            #[cfg(feature = "aes")]
            Box::new(ECDHMechanism {
                minfo: MechanismInfo::new(
                    CKM_ECDH_COF_AES_KEY_WRAP,
                    MIN_EC_SIZE_BITS,
                    MAX_EC_SIZE_BITS,
                    CKF_WRAP | CKF_UNWRAP | COMMON_CKF_EC_FLAGS,
                    KeySizeKind::Bits,
                    Some(CKK_EC),
                ),
            }),
            #[cfg(feature = "aes")]
            Box::new(ECDHMechanism {
                minfo: MechanismInfo::new(
                    CKM_ECDH_X_AES_KEY_WRAP,
                    MIN_EC_MONTGOMERY_SIZE_BITS,
                    MAX_EC_MONTGOMERY_SIZE_BITS,
                    CKF_WRAP | CKF_UNWRAP | COMMON_CKF_EC_FLAGS,
                    KeySizeKind::Bits,
                    Some(CKK_EC_MONTGOMERY),
                ),
            }),
        ]
    });

/// Public entry to register the ECDH Mechanisms
pub fn register(mechs: &mut Mechanisms, _: &mut ObjectFactories) {
    for mbox in &(*ECDH_MECHS) {
        let mtype = (*mbox).mechinfo().mech_type();
        mechs.add_mechanism(mtype, mbox);
    }
}

/// Object that represents an ECDH Mechanism
#[derive(Debug)]
struct ECDHMechanism {
    minfo: MechanismInfo,
}

impl Mechanism for ECDHMechanism {
    /// Returns a reference to the mechanism info
    fn mechinfo(&self) -> &MechanismInfo {
        &self.minfo
    }

    /// Initializes an ECDH derive operation
    fn derive_operation(&self, mech: &CK_MECHANISM) -> Result<Box<dyn Derive>> {
        if self.info().flags & CKF_DERIVE != CKF_DERIVE {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        let kdf = match mech.mechanism {
            CKM_ECDH1_DERIVE | CKM_ECDH1_COFACTOR_DERIVE => {
                let params = mech.get_parameters::<CK_ECDH1_DERIVE_PARAMS>()?;
                ECDHOperation::derive_new(mech.mechanism, params)?
            }
            _ => return Err(CKR_MECHANISM_INVALID)?,
        };
        Ok(Box::new(kdf))
    }

    /// Wraps a key with an EC or Montgomery public key using the
    /// ECDH AES key wrap mechanisms (PKCS#11 3.2 6.3.20 to 6.3.22).
    ///
    /// The target key is exported by its factory first, so a private
    /// key is wrapped as its PKCS#8 PrivateKeyInfo encoding.
    #[cfg(feature = "aes")]
    fn wrap_key(
        &self,
        mech: &CK_MECHANISM,
        wrapping_key: &Object,
        key: &Object,
        data: &mut [u8],
        key_template: &Box<dyn ObjectFactory>,
    ) -> Result<usize> {
        if self.info().flags & CKF_WRAP != CKF_WRAP {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        ecdh_aes_wrap(
            mech,
            wrapping_key,
            key_template.as_key_factory()?.export_for_wrapping(key)?,
            data,
        )
    }

    /// Unwraps a key with an EC or Montgomery private key using the
    /// ECDH AES key wrap mechanisms (PKCS#11 3.2 6.3.20 to 6.3.22),
    /// importing the result through the target key factory.
    #[cfg(feature = "aes")]
    fn unwrap_key(
        &self,
        mech: &CK_MECHANISM,
        wrapping_key: &Object,
        data: &[u8],
        template: &[CK_ATTRIBUTE],
        key_template: &Box<dyn ObjectFactory>,
    ) -> Result<Object> {
        if self.info().flags & CKF_UNWRAP != CKF_UNWRAP {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        let keydata = ecdh_aes_unwrap(mech, wrapping_key, data)?;
        key_template
            .as_key_factory()?
            .import_from_wrapped(keydata, template)
    }
}
