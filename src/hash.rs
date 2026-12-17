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
/// Default SHAKE128 output length.  SHAKE is an XOF, so this is only
/// the length used when the caller does not request one via
/// CK_SHAKE_PARAMS: 32 bytes, matching the Hash-ML-DSA table in
/// PKCS#11 3.2 (SHAKE128, 256 bits) and RFC 8702 (CMS).  OpenSSL's
/// own default (16 bytes, the security strength) is not used.
pub const HASH_LEN_SHAKE128: usize = 32;
/// Rate of SHAKE128 in bytes (FIPS 202).
pub const HASH_BLOCK_SHAKE128: usize = 168;
/// Default SHAKE256 output length: 64 bytes, matching the
/// Hash-ML-DSA table in PKCS#11 3.2 (SHAKE256, 512 bits) and
/// RFC 8702.  See HASH_LEN_SHAKE128.
pub const HASH_LEN_SHAKE256: usize = 64;
/// Rate of SHAKE256 in bytes (FIPS 202).
pub const HASH_BLOCK_SHAKE256: usize = 136;
/// Maximum SHAKE output length accepted for digest and key
/// derivation, matching the limit other tokens document for
/// CK_SHAKE_PARAMS (e.g. Thales Luna: ulOutputLen <= 2048).
pub const MAX_SHAKE_OUTPUT_LEN: usize = 2048;

/// Returns true for the SHAKE XOF digest mechanisms
pub fn is_shake(hash: CK_MECHANISM_TYPE) -> bool {
    hash == CKM_SHAKE_128 || hash == CKM_SHAKE_256
}

/// The Hash Based Operation object
///
/// This object is used to map different mechanisms that reference
/// a specific hash so that a Mech->Hash lookups becomes easier.
#[derive(Debug)]
pub struct HashBasedOp {
    /// The actual Hash mechanism
    pub hash: CK_MECHANISM_TYPE,
    /// HMAC Keys for the HMAC based on the above hash
    pub key_type: CK_KEY_TYPE,
    /// Key Generation mechanism for the above key type
    pub key_gen: CK_MECHANISM_TYPE,
    /// Hash based key derivation mechanism
    pub key_derive: CK_MECHANISM_TYPE,
    /// The HMAC Mechanism using the above hash
    pub mac: CK_MECHANISM_TYPE,
    /// The corresponding general HMAC mechanism
    pub mac_general: CK_MECHANISM_TYPE,
    /// Size of the hash function output
    pub hash_size: usize,
    /// Size of the internal block_size.
    ///
    /// Used only by the native HMAC implementation
    #[allow(dead_code)]
    pub block_size: usize,
}

/// A table referencing all of the supported hash mechanisms used for
/// mapping purposes
#[cfg(feature = "no_sha1")]
const HASH_MECH_SET_LEN: usize = 10;
#[cfg(not(feature = "no_sha1"))]
const HASH_MECH_SET_LEN: usize = 11;
pub static HASH_MECH_SET: [HashBasedOp; HASH_MECH_SET_LEN] = [
    #[cfg(not(feature = "no_sha1"))]
    HashBasedOp {
        hash: CKM_SHA_1,
        key_type: CKK_SHA_1_HMAC,
        key_gen: CKM_SHA_1_KEY_GEN,
        key_derive: CKM_SHA1_KEY_DERIVATION,
        mac: CKM_SHA_1_HMAC,
        mac_general: CKM_SHA_1_HMAC_GENERAL,
        hash_size: HASH_LEN_SHA1,
        block_size: HASH_BLOCK_SHA1,
    },
    HashBasedOp {
        hash: CKM_SHA224,
        key_type: CKK_SHA224_HMAC,
        key_gen: CKM_SHA224_KEY_GEN,
        key_derive: CKM_SHA224_KEY_DERIVATION,
        mac: CKM_SHA224_HMAC,
        mac_general: CKM_SHA224_HMAC_GENERAL,
        hash_size: HASH_LEN_SHA224,
        block_size: HASH_BLOCK_SHA224,
    },
    HashBasedOp {
        hash: CKM_SHA256,
        key_type: CKK_SHA256_HMAC,
        key_gen: CKM_SHA256_KEY_GEN,
        key_derive: CKM_SHA256_KEY_DERIVATION,
        mac: CKM_SHA256_HMAC,
        mac_general: CKM_SHA256_HMAC_GENERAL,
        hash_size: HASH_LEN_SHA256,
        block_size: HASH_BLOCK_SHA256,
    },
    HashBasedOp {
        hash: CKM_SHA384,
        key_type: CKK_SHA384_HMAC,
        key_gen: CKM_SHA384_KEY_GEN,
        key_derive: CKM_SHA384_KEY_DERIVATION,
        mac: CKM_SHA384_HMAC,
        mac_general: CKM_SHA384_HMAC_GENERAL,
        hash_size: HASH_LEN_SHA384,
        block_size: HASH_BLOCK_SHA384,
    },
    HashBasedOp {
        hash: CKM_SHA512,
        key_type: CKK_SHA512_HMAC,
        key_gen: CKM_SHA512_KEY_GEN,
        key_derive: CKM_SHA512_KEY_DERIVATION,
        mac: CKM_SHA512_HMAC,
        mac_general: CKM_SHA512_HMAC_GENERAL,
        hash_size: HASH_LEN_SHA512,
        block_size: HASH_BLOCK_SHA512,
    },
    HashBasedOp {
        hash: CKM_SHA3_224,
        key_type: CKK_SHA3_224_HMAC,
        key_gen: CKM_SHA3_224_KEY_GEN,
        key_derive: CKM_SHA3_224_KEY_DERIVATION,
        mac: CKM_SHA3_224_HMAC,
        mac_general: CKM_SHA3_224_HMAC_GENERAL,
        hash_size: HASH_LEN_SHA3_224,
        block_size: HASH_BLOCK_SHA3_224,
    },
    HashBasedOp {
        hash: CKM_SHA3_256,
        key_type: CKK_SHA3_256_HMAC,
        key_gen: CKM_SHA3_256_KEY_GEN,
        key_derive: CKM_SHA3_256_KEY_DERIVATION,
        mac: CKM_SHA3_256_HMAC,
        mac_general: CKM_SHA3_256_HMAC_GENERAL,
        hash_size: HASH_LEN_SHA3_256,
        block_size: HASH_BLOCK_SHA3_256,
    },
    HashBasedOp {
        hash: CKM_SHA3_384,
        key_type: CKK_SHA3_384_HMAC,
        key_gen: CKM_SHA3_384_KEY_GEN,
        key_derive: CKM_SHA3_384_KEY_DERIVATION,
        mac: CKM_SHA3_384_HMAC,
        mac_general: CKM_SHA3_384_HMAC_GENERAL,
        hash_size: HASH_LEN_SHA3_384,
        block_size: HASH_BLOCK_SHA3_384,
    },
    HashBasedOp {
        hash: CKM_SHA3_512,
        key_type: CKK_SHA3_512_HMAC,
        key_gen: CKM_SHA3_512_KEY_GEN,
        key_derive: CKM_SHA3_512_KEY_DERIVATION,
        mac: CKM_SHA3_512_HMAC,
        mac_general: CKM_SHA3_512_HMAC_GENERAL,
        hash_size: HASH_LEN_SHA3_512,
        block_size: HASH_BLOCK_SHA3_512,
    },
    HashBasedOp {
        hash: CKM_SHA512_224,
        key_type: CKK_SHA512_224_HMAC,
        key_gen: CKM_SHA512_224_KEY_GEN,
        key_derive: CKM_SHA512_224_KEY_DERIVATION,
        mac: CKM_SHA512_224_HMAC,
        mac_general: CKM_SHA512_224_HMAC_GENERAL,
        hash_size: HASH_LEN_SHA512_224,
        block_size: HASH_BLOCK_SHA512_224,
    },
    HashBasedOp {
        hash: CKM_SHA512_256,
        key_type: CKK_SHA512_256_HMAC,
        key_gen: CKM_SHA512_256_KEY_GEN,
        key_derive: CKM_SHA512_256_KEY_DERIVATION,
        mac: CKM_SHA512_256_HMAC,
        mac_general: CKM_SHA512_256_HMAC_GENERAL,
        hash_size: HASH_LEN_SHA512_256,
        block_size: HASH_BLOCK_SHA512_256,
    },
];

/// Object that holds Mechanisms for Hash
static HASH_MECHS: LazyLock<[Box<dyn Mechanism>; HASH_MECH_SET_LEN * 2 + 4]> =
    LazyLock::new(|| {
        [
            #[cfg(not(feature = "no_sha1"))]
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA_1,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            #[cfg(not(feature = "no_sha1"))]
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA1_KEY_DERIVATION,
                    1,
                    HASH_LEN_SHA1,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA224,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA224_KEY_DERIVATION,
                    1,
                    HASH_LEN_SHA224,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA256,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA256_KEY_DERIVATION,
                    1,
                    HASH_LEN_SHA256,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA384,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA384_KEY_DERIVATION,
                    1,
                    HASH_LEN_SHA384,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA512,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA512_KEY_DERIVATION,
                    1,
                    HASH_LEN_SHA512,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA3_224,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA3_224_KEY_DERIVATION,
                    1,
                    HASH_LEN_SHA3_224,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA3_256,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA3_256_KEY_DERIVATION,
                    1,
                    HASH_LEN_SHA3_256,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA3_384,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA3_384_KEY_DERIVATION,
                    1,
                    HASH_LEN_SHA3_384,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA3_512,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA3_512_KEY_DERIVATION,
                    1,
                    HASH_LEN_SHA3_512,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA512_224,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA512_224_KEY_DERIVATION,
                    1,
                    HASH_LEN_SHA512_224,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA512_256,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHA512_256_KEY_DERIVATION,
                    1,
                    HASH_LEN_SHA512_256,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            /* SHAKE has no HMAC/key-gen variants, so it is not part
             * of HASH_MECH_SET (which drives those); only the digest
             * and key-derivation mechanisms exist.  As an XOF the
             * derivation output is not capped at the default hash
             * length. */
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHAKE_128,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHAKE_128_KEY_DERIVATION,
                    1,
                    MAX_SHAKE_OUTPUT_LEN,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHAKE_256,
                    0,
                    0,
                    CKF_DIGEST,
                    KeySizeKind::Unused,
                    None,
                ),
            }),
            Box::new(HashMechanism {
                minfo: MechanismInfo::new(
                    CKM_SHAKE_256_KEY_DERIVATION,
                    1,
                    MAX_SHAKE_OUTPUT_LEN,
                    CKF_DERIVE,
                    KeySizeKind::Bytes,
                    None,
                ),
            }),
        ]
    });

/// Registers all Hash related mechanisms
pub fn register(mechs: &mut Mechanisms, _: &mut ObjectFactories) {
    for mbox in &(*HASH_MECHS) {
        let mtype = (*mbox).mechinfo().mech_type();
        mechs.add_mechanism(mtype, mbox);
    }
}

/// function to validate that the hash mechanism is a valid one
///
/// Used only by sshkdf
#[cfg(feature = "sshkdf")]
pub fn is_valid_hash(hash: CK_MECHANISM_TYPE) -> bool {
    if is_shake(hash) {
        return true;
    }
    for hs in &HASH_MECH_SET {
        if hs.hash == hash {
            return true;
        }
    }
    return false;
}

/// Returns the hash output size for the specified mechanism
///
/// If the mechanism is not a valid hash INVALID_HASH_SIZE is
/// returned instead
pub fn hash_size(hash: CK_MECHANISM_TYPE) -> usize {
    /* For SHAKE this is the default output length (see
     * HASH_LEN_SHAKE128); callers may request another length. */
    match hash {
        CKM_SHAKE_128 => return HASH_LEN_SHAKE128,
        CKM_SHAKE_256 => return HASH_LEN_SHAKE256,
        _ => (),
    }
    for hs in &HASH_MECH_SET {
        if hs.hash == hash {
            return hs.hash_size;
        }
    }
    INVALID_HASH_SIZE
}

/// Returns the internal block size for the specified mechanism
pub fn block_size(hash: CK_MECHANISM_TYPE) -> usize {
    match hash {
        CKM_SHAKE_128 => return HASH_BLOCK_SHAKE128,
        CKM_SHAKE_256 => return HASH_BLOCK_SHAKE256,
        _ => (),
    }
    for hs in &HASH_MECH_SET {
        if hs.hash == hash {
            return hs.block_size;
        }
    }
    INVALID_HASH_SIZE
}

/// Object that represents a Hash mechanism
#[derive(Debug)]
struct HashMechanism {
    minfo: MechanismInfo,
}

impl Mechanism for HashMechanism {
    /// Returns a reference to the mechanism info
    fn mechinfo(&self) -> &MechanismInfo {
        &self.minfo
    }

    /// Initializes a Digest operation
    fn digest_new(&self, mech: &CK_MECHANISM) -> Result<Box<dyn Digest>> {
        if self.info().flags & CKF_DIGEST != CKF_DIGEST {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        if is_shake(mech.mechanism) {
            /* CK_SHAKE_PARAMS is optional: without it the default
             * output length for the mechanism is used. */
            let outlen = if mech.pParameter.is_null() {
                if mech.ulParameterLen != 0 {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                None
            } else {
                let params = mech.get_parameters::<CK_SHAKE_PARAMS>()?;
                let len = usize::try_from(params.ulOutputLen)
                    .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?;
                if len == 0 || len > MAX_SHAKE_OUTPUT_LEN {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                Some(len)
            };
            return Ok(Box::new(HashOperation::new_with_len(
                mech.mechanism,
                outlen,
            )?));
        }
        Ok(Box::new(HashOperation::new(mech.mechanism)?))
    }

    fn digest_restore(
        &self,
        mechtype: CK_MECHANISM_TYPE,
        state: &[u8],
    ) -> Result<Box<dyn Digest>> {
        if self.info().flags & CKF_DIGEST != CKF_DIGEST {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        Ok(Box::new(HashOperation::restore(mechtype, state)?))
    }

    /// Initializes a Hash based Key Derive operation
    fn derive_operation(&self, mech: &CK_MECHANISM) -> Result<Box<dyn Derive>> {
        if self.info().flags & CKF_DERIVE != CKF_DERIVE {
            return Err(CKR_MECHANISM_INVALID)?;
        }

        let shake = match mech.mechanism {
            CKM_SHAKE_128_KEY_DERIVATION => Some(CKM_SHAKE_128),
            CKM_SHAKE_256_KEY_DERIVATION => Some(CKM_SHAKE_256),
            _ => None,
        };
        if let Some(hash) = shake {
            return Ok(Box::new(HashKDFOperation::new(mech.mechanism, hash)?));
        }
        for hs in &HASH_MECH_SET {
            if hs.key_derive == mech.mechanism {
                return Ok(Box::new(HashKDFOperation::new(
                    mech.mechanism,
                    hs.hash,
                )?));
            }
        }

        Err(CKR_MECHANISM_INVALID)?
    }
}

/// Object that represents a Hash based Key Derivation Operation
#[derive(Debug)]
struct HashKDFOperation {
    /// The key derivation mechanism
    mech: CK_MECHANISM_TYPE,
    /// The corresponding hash mechanism
    prf: CK_MECHANISM_TYPE,
    /// Enum indicating the internal operation state.
    state: OpIntState,
}

impl HashKDFOperation {
    /// Instantiates a new Key Derivation Object
    fn new(
        mech: CK_MECHANISM_TYPE,
        prf: CK_MECHANISM_TYPE,
    ) -> Result<HashKDFOperation> {
        Ok(HashKDFOperation {
            mech: mech,
            prf: prf,
            state: OpIntState::Initialized,
        })
    }
}

impl MechOperation for HashKDFOperation {
    fn mechanism(&self) -> Result<CK_MECHANISM_TYPE> {
        Ok(self.mech)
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

        let hashsize = hash_size(self.prf);
        /* SHAKE is an XOF: the derived key may be longer than the
         * default hash length, up to MAX_SHAKE_OUTPUT_LEN. */
        let maxsize = if is_shake(self.prf) {
            MAX_SHAKE_OUTPUT_LEN
        } else {
            hashsize
        };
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
                if size > CK_ULONG::try_from(maxsize)? {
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
                if size > CK_ULONG::try_from(maxsize)? {
                    return Err(CKR_TEMPLATE_INCONSISTENT)?;
                }
                keysize = size;
                tmpl.add_ulong(CKA_VALUE_LEN, &keysize);
            }
        }
        if keysize > maxsize as CK_ULONG {
            return Err(CKR_TEMPLATE_INCONSISTENT)?;
        }

        let mut obj = factory.as_key_factory()?.key_derive(
            tmpl.as_slice(),
            KeyOrigin::Derive(self.mech, key, DerivePolicy::Independent),
        )?;

        let mut op = HashOperation::new_with_len(
            self.prf,
            Some(usize::try_from(keysize)?),
        )?;
        let mut dkm = SecVec::sized(usize::try_from(keysize)?);
        op.digest(key.get_attr_as_bytes(CKA_VALUE)?.as_slice(), &mut dkm)?;

        dkm.reduce(usize::try_from(keysize)?)?;
        factory.as_secret_key_factory()?.set_key(&mut obj, dkm)?;

        Ok(vec![obj])
    }
}

/// Public internal function to initialize a digest operation directly
pub fn internal_hash_op(hash: CK_MECHANISM_TYPE) -> Result<Box<dyn Digest>> {
    Ok(Box::new(HashOperation::new(hash)?))
}

pub fn internal_hash_restore_op(
    hash: CK_MECHANISM_TYPE,
    state: &[u8],
) -> Result<Box<dyn Digest>> {
    Ok(Box::new(HashOperation::restore(hash, state)?))
}
