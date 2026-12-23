// Copyright 2023 Simo Sorce
// See LICENSE.txt file for terms

//! This module implements the PKCS#11 mechanisms to access the Secure
//! Hash Algorithm Standards (SHA1, SHA2, SHA3) operations.

use std::fmt::Debug;
use std::sync::LazyLock;

use crate::attribute::CkAttrs;
use crate::error::Result;
use crate::mechanism::*;
use crate::misc::SecVec;
use crate::object::{DerivePolicy, KeyOrigin, Object, ObjectFactories};
use crate::ossl::hash::HashOperation;
use crate::pkcs11::*;
use crate::session::OpIntState;

pub const INVALID_HASH_SIZE: usize = CK_UNAVAILABLE_INFORMATION as usize;
pub const HASH_LEN_SHA1: usize = 20;
pub const HASH_BLOCK_SHA1: usize = 64;
pub const HASH_LEN_SHA224: usize = 28;
pub const HASH_BLOCK_SHA224: usize = 64;
pub const HASH_LEN_SHA256: usize = 32;
pub const HASH_BLOCK_SHA256: usize = 64;
pub const HASH_LEN_SHA384: usize = 48;
pub const HASH_BLOCK_SHA384: usize = 128;
pub const HASH_LEN_SHA512: usize = 64;
pub const HASH_BLOCK_SHA512: usize = 128;
pub const HASH_LEN_SHA3_224: usize = 28;
pub const HASH_BLOCK_SHA3_224: usize = 144;
pub const HASH_LEN_SHA3_256: usize = 32;
pub const HASH_BLOCK_SHA3_256: usize = 136;
pub const HASH_LEN_SHA3_384: usize = 48;
pub const HASH_BLOCK_SHA3_384: usize = 104;
pub const HASH_LEN_SHA3_512: usize = 64;
pub const HASH_BLOCK_SHA3_512: usize = 72;
pub const HASH_LEN_SHA512_224: usize = 28;
pub const HASH_BLOCK_SHA512_224: usize = 128;
pub const HASH_LEN_SHA512_256: usize = 32;
pub const HASH_BLOCK_SHA512_256: usize = 128;

//Regular Hash Mechanism Info structs
macro_rules! hash_mech_info {
    ($name:ident, $mech_type:expr) => {
        static $name: MechanismInfo = MechanismInfo {
            mech_type: $mech_type,
            info: CK_MECHANISM_INFO {
                ulMinKeySize: 0,
                ulMaxKeySize: 0,
                flags: CKF_DIGEST,
            },
            key_sizes_kind: KeySizeKind::Unused,
            key_type: None,
        };
    };
}

#[cfg(not(feature = "no_sha1"))]
hash_mech_info!(HASH_SHA1_MECHINFO, CKM_SHA_1);
hash_mech_info!(HASH_SHA224_MECHINFO, CKM_SHA224);
hash_mech_info!(HASH_SHA256_MECHINFO, CKM_SHA256);
hash_mech_info!(HASH_SHA384_MECHINFO, CKM_SHA384);
hash_mech_info!(HASH_SHA512_MECHINFO, CKM_SHA512);
hash_mech_info!(HASH_SHA3_224_MECHINFO, CKM_SHA3_224);
hash_mech_info!(HASH_SHA3_256_MECHINFO, CKM_SHA3_256);
hash_mech_info!(HASH_SHA3_384_MECHINFO, CKM_SHA3_384);
hash_mech_info!(HASH_SHA3_512_MECHINFO, CKM_SHA3_512);
hash_mech_info!(HASH_SHA512_224_MECHINFO, CKM_SHA512_224);
hash_mech_info!(HASH_SHA512_256_MECHINFO, CKM_SHA512_256);

//Regular Hash Mechanism Info structs
macro_rules! hash_derive_mech_info {
    ($name:ident, $mech_type:expr, $max:expr) => {
        static $name: MechanismInfo = MechanismInfo {
            mech_type: $mech_type,
            info: CK_MECHANISM_INFO {
                ulMinKeySize: 1,
                ulMaxKeySize: $max as CK_ULONG,
                flags: CKF_DERIVE,
            },
            key_sizes_kind: KeySizeKind::Bytes,
            key_type: None,
        };
    };
}

#[cfg(not(feature = "no_sha1"))]
hash_derive_mech_info!(
    HASH_SHA1_KEY_DERIVATION_MECHINFO,
    CKM_SHA1_KEY_DERIVATION,
    HASH_LEN_SHA1
);
hash_derive_mech_info!(
    HASH_SHA224_KEY_DERIVATION_MECHINFO,
    CKM_SHA224_KEY_DERIVATION,
    HASH_LEN_SHA224
);
hash_derive_mech_info!(
    HASH_SHA256_KEY_DERIVATION_MECHINFO,
    CKM_SHA256_KEY_DERIVATION,
    HASH_LEN_SHA256
);
hash_derive_mech_info!(
    HASH_SHA384_KEY_DERIVATION_MECHINFO,
    CKM_SHA384_KEY_DERIVATION,
    HASH_LEN_SHA384
);
hash_derive_mech_info!(
    HASH_SHA512_KEY_DERIVATION_MECHINFO,
    CKM_SHA512_KEY_DERIVATION,
    HASH_LEN_SHA512
);
hash_derive_mech_info!(
    HASH_SHA3_224_KEY_DERIVATION_MECHINFO,
    CKM_SHA3_224_KEY_DERIVATION,
    HASH_LEN_SHA3_224
);
hash_derive_mech_info!(
    HASH_SHA3_256_KEY_DERIVATION_MECHINFO,
    CKM_SHA3_256_KEY_DERIVATION,
    HASH_LEN_SHA3_256
);
hash_derive_mech_info!(
    HASH_SHA3_384_KEY_DERIVATION_MECHINFO,
    CKM_SHA3_384_KEY_DERIVATION,
    HASH_LEN_SHA3_384
);
hash_derive_mech_info!(
    HASH_SHA3_512_KEY_DERIVATION_MECHINFO,
    CKM_SHA3_512_KEY_DERIVATION,
    HASH_LEN_SHA3_512
);
hash_derive_mech_info!(
    HASH_SHA512_224_KEY_DERIVATION_MECHINFO,
    CKM_SHA512_224_KEY_DERIVATION,
    HASH_LEN_SHA512_224
);
hash_derive_mech_info!(
    HASH_SHA512_256_KEY_DERIVATION_MECHINFO,
    CKM_SHA512_256_KEY_DERIVATION,
    HASH_LEN_SHA512_256
);

#[cfg(feature = "no_sha1")]
const HASH_MECH_SET_LEN: usize = 10;
#[cfg(not(feature = "no_sha1"))]
const HASH_MECH_SET_LEN: usize = 11;

/// Object that holds Mechanisms for Hash
static HASH_MECHS: LazyLock<[Box<dyn Mechanism>; HASH_MECH_SET_LEN * 2]> =
    LazyLock::new(|| {
        [
            #[cfg(not(feature = "no_sha1"))]
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA1_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA224_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA256_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA384_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA512_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA3_224_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA3_256_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA3_384_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA3_512_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA512_224_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA512_256_MECHINFO,
            }),
            #[cfg(not(feature = "no_sha1"))]
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA1_KEY_DERIVATION_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA224_KEY_DERIVATION_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA256_KEY_DERIVATION_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA384_KEY_DERIVATION_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA512_KEY_DERIVATION_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA3_224_KEY_DERIVATION_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA3_256_KEY_DERIVATION_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA3_384_KEY_DERIVATION_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA3_512_KEY_DERIVATION_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA512_224_KEY_DERIVATION_MECHINFO,
            }),
            Box::new(HashMechanism {
                mechinfo: &HASH_SHA512_256_KEY_DERIVATION_MECHINFO,
            }),
        ]
    });

/// Registers all Hash related mechanisms
pub fn register(mechs: &mut Mechanisms, _: &mut ObjectFactories) {
    for mbox in &(*HASH_MECHS) {
        mechs.add_mechanism((*mbox).mechinfo().mech_type, mbox);
    }
}

/// function to validate that the hash mechanism is a valid one
///
/// Used only by sshkdf
#[cfg(feature = "sshkdf")]
pub fn is_valid_hash(hash: CK_MECHANISM_TYPE) -> bool {
    match hash {
        #[cfg(not(feature = "no_sha1"))]
        CKM_SHA_1 => true,
        CKM_SHA224 | CKM_SHA256 | CKM_SHA384 | CKM_SHA512 | CKM_SHA3_224
        | CKM_SHA3_256 | CKM_SHA3_384 | CKM_SHA3_512 | CKM_SHA512_224
        | CKM_SHA512_256 => true,
        _ => false,
    }
}

/// Returns the hash output size for the specified mechanism
///
/// If the mechanism is not a valid hash INVALID_HASH_SIZE is
/// returned instead
pub fn hash_size(hash: CK_MECHANISM_TYPE) -> usize {
    match hash {
        #[cfg(not(feature = "no_sha1"))]
        CKM_SHA_1 => HASH_LEN_SHA1,
        CKM_SHA224 => HASH_LEN_SHA224,
        CKM_SHA256 => HASH_LEN_SHA256,
        CKM_SHA384 => HASH_LEN_SHA384,
        CKM_SHA512 => HASH_LEN_SHA512,
        CKM_SHA3_224 => HASH_LEN_SHA3_224,
        CKM_SHA3_256 => HASH_LEN_SHA3_256,
        CKM_SHA3_384 => HASH_LEN_SHA3_384,
        CKM_SHA3_512 => HASH_LEN_SHA3_512,
        CKM_SHA512_224 => HASH_LEN_SHA512_224,
        CKM_SHA512_256 => HASH_LEN_SHA512_256,
        _ => INVALID_HASH_SIZE,
    }
}

/// Returns the internal block size for the specified mechanism
pub fn block_size(hash: CK_MECHANISM_TYPE) -> usize {
    match hash {
        #[cfg(not(feature = "no_sha1"))]
        CKM_SHA_1 => HASH_BLOCK_SHA1,
        CKM_SHA224 => HASH_BLOCK_SHA224,
        CKM_SHA256 => HASH_BLOCK_SHA256,
        CKM_SHA384 => HASH_BLOCK_SHA384,
        CKM_SHA512 => HASH_BLOCK_SHA512,
        CKM_SHA3_224 => HASH_BLOCK_SHA3_224,
        CKM_SHA3_256 => HASH_BLOCK_SHA3_256,
        CKM_SHA3_384 => HASH_BLOCK_SHA3_384,
        CKM_SHA3_512 => HASH_BLOCK_SHA3_512,
        CKM_SHA512_224 => HASH_BLOCK_SHA512_224,
        CKM_SHA512_256 => HASH_BLOCK_SHA512_256,
        _ => INVALID_HASH_SIZE,
    }
}

fn hash_mech_to_mechinfo(
    mech: CK_MECHANISM_TYPE,
) -> Result<&'static MechanismInfo> {
    Ok(match mech {
        #[cfg(not(feature = "no_sha1"))]
        CKM_SHA_1 => &HASH_SHA1_MECHINFO,
        CKM_SHA224 => &HASH_SHA224_MECHINFO,
        CKM_SHA256 => &HASH_SHA256_MECHINFO,
        CKM_SHA384 => &HASH_SHA384_MECHINFO,
        CKM_SHA512 => &HASH_SHA512_MECHINFO,
        CKM_SHA3_224 => &HASH_SHA3_224_MECHINFO,
        CKM_SHA3_256 => &HASH_SHA3_256_MECHINFO,
        CKM_SHA3_384 => &HASH_SHA3_384_MECHINFO,
        CKM_SHA3_512 => &HASH_SHA3_512_MECHINFO,
        CKM_SHA512_224 => &HASH_SHA512_224_MECHINFO,
        CKM_SHA512_256 => &HASH_SHA512_256_MECHINFO,
        _ => return Err(CKR_MECHANISM_INVALID)?,
    })
}

/// Object that represents a Hash mechanism
#[derive(Debug)]
struct HashMechanism {
    mechinfo: &'static MechanismInfo,
}

impl Mechanism for HashMechanism {
    /// Returns a reference to the mechanism info
    fn mechinfo(&self) -> &MechanismInfo {
        self.mechinfo
    }

    /// Initializes a Digest operation
    fn digest_new(&self, mech: &CK_MECHANISM) -> Result<Box<dyn Digest>> {
        if mech.mechanism != self.mechinfo.mech_type {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        if self.info().flags & CKF_DIGEST != CKF_DIGEST {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        Ok(Box::new(HashOperation::new(self.mechinfo)?))
    }

    fn digest_restore(
        &self,
        mechtype: CK_MECHANISM_TYPE,
        state: &[u8],
    ) -> Result<Box<dyn Digest>> {
        if mechtype != self.mechinfo.mech_type {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        if self.info().flags & CKF_DIGEST != CKF_DIGEST {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        Ok(Box::new(HashOperation::restore(self.mechinfo, state)?))
    }

    /// Initializes a Hash based Key Derive operation
    fn derive_operation(&self, mech: &CK_MECHANISM) -> Result<Box<dyn Derive>> {
        if mech.mechanism != self.mechinfo.mech_type {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        if self.info().flags & CKF_DERIVE != CKF_DERIVE {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        Ok(Box::new(HashKDFOperation::new(self.mechinfo)?))
    }
}

/// Object that represents a Hash based Key Derivation Operation
#[derive(Debug)]
struct HashKDFOperation {
    /// The key derivation mechanism
    mechinfo: &'static MechanismInfo,
    /// Enum indicating the internal operation state.
    state: OpIntState,
}

impl HashKDFOperation {
    /// Instantiates a new Key Derivation Object
    fn new(mechinfo: &'static MechanismInfo) -> Result<HashKDFOperation> {
        Ok(HashKDFOperation {
            mechinfo: mechinfo,
            state: OpIntState::Initialized,
        })
    }
}

impl MechOperation for HashKDFOperation {
    fn mechinfo(&self) -> Result<&MechanismInfo> {
        Ok(self.mechinfo)
    }

    fn finalized(&self) -> bool {
        self.state == OpIntState::Finalized
    }
}

impl Derive for HashKDFOperation {
    fn derive(
        &mut self,
        key: &Object,
        template: &[CK_ATTRIBUTE],
        _mechanisms: &Mechanisms,
        objfactories: &ObjectFactories,
    ) -> Result<Vec<Object>> {
        if self.state == OpIntState::Finalized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        self.state = OpIntState::Finalized;

        key.check_key_ops(
            CKO_SECRET_KEY,
            CK_UNAVAILABLE_INFORMATION,
            CKA_DERIVE,
        )?;

        let hash_mechinfo = match self.mechinfo.mech_type {
            #[cfg(not(feature = "no_sha1"))]
            CKM_SHA1_KEY_DERIVATION => &HASH_SHA1_MECHINFO,
            CKM_SHA224_KEY_DERIVATION => &HASH_SHA224_MECHINFO,
            CKM_SHA256_KEY_DERIVATION => &HASH_SHA256_MECHINFO,
            CKM_SHA384_KEY_DERIVATION => &HASH_SHA384_MECHINFO,
            CKM_SHA512_KEY_DERIVATION => &HASH_SHA512_MECHINFO,
            CKM_SHA3_224_KEY_DERIVATION => &HASH_SHA3_224_MECHINFO,
            CKM_SHA3_256_KEY_DERIVATION => &HASH_SHA3_256_MECHINFO,
            CKM_SHA3_384_KEY_DERIVATION => &HASH_SHA3_384_MECHINFO,
            CKM_SHA3_512_KEY_DERIVATION => &HASH_SHA3_512_MECHINFO,
            CKM_SHA512_224_KEY_DERIVATION => &HASH_SHA512_224_MECHINFO,
            CKM_SHA512_256_KEY_DERIVATION => &HASH_SHA512_256_MECHINFO,
            _ => return Err(CKR_MECHANISM_INVALID)?,
        };

        let mut op = HashOperation::new(hash_mechinfo)?;
        let hashsize = hash_size(hash_mechinfo.mech_type);
        let mut keysize = CK_ULONG::try_from(hashsize)?;

        let mut tmpl = CkAttrs::from(template);
        if tmpl
            .as_slice()
            .iter()
            .find(|a| a.type_ == CKA_KEY_TYPE)
            .is_none()
        {
            tmpl.add_owned_ulong(CKA_KEY_TYPE, CKK_GENERIC_SECRET)?;
        }
        let factory =
            objfactories.get_obj_factory_from_key_template(tmpl.as_slice())?;

        match tmpl.as_slice().iter().find(|a| a.type_ == CKA_VALUE_LEN) {
            Some(a) => {
                let size = a.to_ulong()?;
                if size > keysize {
                    return Err(CKR_TEMPLATE_INCONSISTENT)?;
                }
                keysize = size;
            }
            None => {
                let size = CK_ULONG::try_from(
                    factory
                        .as_secret_key_factory()?
                        .recommend_key_size(hashsize)?,
                )?;
                /* the key type may require more than the hash provides */
                if size > keysize {
                    return Err(CKR_TEMPLATE_INCONSISTENT)?;
                }
                keysize = size;
                tmpl.add_ulong(CKA_VALUE_LEN, &keysize);
            }
        }
        if keysize > hashsize as CK_ULONG {
            return Err(CKR_TEMPLATE_INCONSISTENT)?;
        }

        let mut obj = factory.as_key_factory()?.key_derive(
            tmpl.as_slice(),
            KeyOrigin::Derive(
                self.mechinfo.mech_type,
                key,
                DerivePolicy::Independent,
            ),
        )?;

        let mut dkm = SecVec::sized(hashsize);
        op.digest(key.get_attr_as_bytes(CKA_VALUE)?.as_slice(), &mut dkm)?;

        dkm.reduce(usize::try_from(keysize)?)?;
        factory.as_secret_key_factory()?.set_key(&mut obj, dkm)?;

        Ok(vec![obj])
    }
}

/// Public internal function to initialize a digest operation directly
pub fn internal_hash_op(hash: CK_MECHANISM_TYPE) -> Result<Box<dyn Digest>> {
    Ok(Box::new(HashOperation::new(hash_mech_to_mechinfo(hash)?)?))
}

pub fn internal_hash_restore_op(
    hash: CK_MECHANISM_TYPE,
    state: &[u8],
) -> Result<Box<dyn Digest>> {
    Ok(Box::new(HashOperation::restore(
        hash_mech_to_mechinfo(hash)?,
        state,
    )?))
}
