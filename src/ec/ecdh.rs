// Copyright 2024 Simo Sorce, Jakub Jelen
// See LICENSE.txt file for terms

//! This module implements the PKCS#11 mechanisms for ECDH (Elliptic Curve
//! Diffie-Hellman) key derivation and, since PKCS#11 3.2, key
//! encapsulation/decapsulation with the same mechanisms
//! (CKM_ECDH1_DERIVE and CKM_ECDH1_COFACTOR_DERIVE).

use std::fmt::Debug;
use std::sync::LazyLock;

use crate::ec::*;
use crate::error::Result;
use crate::mechanism::{Derive, Mechanism, Mechanisms};
use crate::object::{KeyOrigin, Object, ObjectFactories, ObjectFactory};
use crate::ossl::ecdh::{self, ECDHOperation};

/// Object that holds Mechanisms for ECDH
static ECDH_MECHS: LazyLock<[Box<dyn Mechanism>; 2]> = LazyLock::new(|| {
    [
        Box::new(ECDHMechanism {
            minfo: MechanismInfo::new(
                CKM_ECDH1_DERIVE,
                MIN_EC_SIZE_BITS,
                MAX_EC_SIZE_BITS,
                CKF_DERIVE
                    | CKF_ENCAPSULATE
                    | CKF_DECAPSULATE
                    | COMMON_CKF_EC_FLAGS,
                KeySizeKind::Bits,
                Some(CKK_EC),
            ),
        }),
        Box::new(ECDHMechanism {
            minfo: MechanismInfo::new(
                CKM_ECDH1_COFACTOR_DERIVE,
                MIN_EC_SIZE_BITS,
                MAX_EC_SIZE_BITS,
                CKF_DERIVE
                    | CKF_ENCAPSULATE
                    | CKF_DECAPSULATE
                    | COMMON_CKF_EC_FLAGS,
                KeySizeKind::Bits,
                Some(CKK_EC),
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

impl ECDHMechanism {
    /// Checks the key class, key type and usage attribute for an
    /// encapsulation or decapsulation operation. CKM_ECDH1_DERIVE
    /// accepts CKK_EC and CKK_EC_MONTGOMERY keys, the cofactor
    /// mechanism only CKK_EC (PKCS#11 3.2 sections 6.3.17/6.3.18).
    fn check_key(
        &self,
        key: &Object,
        class: CK_OBJECT_CLASS,
        op: CK_ATTRIBUTE_TYPE,
    ) -> Result<()> {
        let key_type = key.get_attr_as_ulong(CKA_KEY_TYPE)?;
        match (self.minfo.mech_type(), key_type) {
            (CKM_ECDH1_DERIVE, CKK_EC)
            | (CKM_ECDH1_DERIVE, CKK_EC_MONTGOMERY)
            | (CKM_ECDH1_COFACTOR_DERIVE, CKK_EC) => {
                key.check_key_ops(class, key_type, op)
            }
            _ => Err(CKR_KEY_TYPE_INCONSISTENT)?,
        }
    }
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

    /// The ciphertext is the ephemeral public point in its raw
    /// encoding, so its length follows from the recipient curve.
    fn encapsulate_ciphertext_len(&self, key: &Object) -> Result<usize> {
        self.check_key(key, CKO_PUBLIC_KEY, CKA_ENCAPSULATE)?;
        ec_point_size(&get_oid_from_obj(key)?)
    }

    fn encapsulate(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
        key_factory: &Box<dyn ObjectFactory>,
        template: &[CK_ATTRIBUTE],
        ciphertext: &mut [u8],
    ) -> Result<(Object, usize)> {
        if self.info().flags & CKF_ENCAPSULATE != CKF_ENCAPSULATE
            || mech.mechanism != self.minfo.mech_type()
        {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        self.check_key(key, CKO_PUBLIC_KEY, CKA_ENCAPSULATE)?;
        let params = mech.get_parameters::<CK_ECDH1_DERIVE_PARAMS>()?;

        /* Create the output object first so an invalid template
         * fails before any ephemeral key is generated */
        let mut obj = key_factory
            .as_key_factory()?
            .create_key_object(template, KeyOrigin::Kem)?;
        key_factory.as_secret_key_factory()?;

        let (secret, ct) = ecdh::encapsulate(
            mech.mechanism,
            params,
            key,
            template,
            key_factory,
        )?;
        if ct.len() > ciphertext.len() {
            return Err(CKR_BUFFER_TOO_SMALL)?;
        }
        ciphertext[..ct.len()].copy_from_slice(&ct);
        key_factory
            .as_secret_key_factory()?
            .set_key(&mut obj, secret)?;
        Ok((obj, ct.len()))
    }

    fn decapsulate(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
        key_factory: &Box<dyn ObjectFactory>,
        template: &[CK_ATTRIBUTE],
        ciphertext: &[u8],
    ) -> Result<Object> {
        if self.info().flags & CKF_DECAPSULATE != CKF_DECAPSULATE
            || mech.mechanism != self.minfo.mech_type()
        {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        self.check_key(key, CKO_PRIVATE_KEY, CKA_DECAPSULATE)?;
        let params = mech.get_parameters::<CK_ECDH1_DERIVE_PARAMS>()?;

        let mut obj = key_factory
            .as_key_factory()?
            .create_key_object(template, KeyOrigin::Kem)?;
        key_factory.as_secret_key_factory()?;

        let secret = ecdh::decapsulate(
            mech.mechanism,
            params,
            key,
            ciphertext,
            template,
            key_factory,
        )?;
        key_factory
            .as_secret_key_factory()?
            .set_key(&mut obj, secret)?;
        Ok(obj)
    }
}
