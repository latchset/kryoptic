// Copyright 2023 Simo Sorce
// See LICENSE.txt file for terms

//! This module implements the PKCS#11 mechanisms for HMAC (Hash-based
//! Message Authentication Code) as defined in
//! [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104)

use std::fmt::Debug;
use std::sync::LazyLock;

use crate::error::{Error, Result};
use crate::hash;
use crate::mechanism::*;
use crate::misc::{sizeof, struct_to_slice, zeromem};
use crate::native::hmac::HMACOperation;
use crate::object::*;
use crate::pkcs11::*;

//Regular HMAC Mechanism Info structs
macro_rules! hmac_mech_info {
    ($name:ident, $mech_type:expr, $key_type:expr) => {
        static $name: MechanismInfo = MechanismInfo {
            mech_type: $mech_type,
            info: CK_MECHANISM_INFO {
                ulMinKeySize: 0,
                ulMaxKeySize: 0,
                flags: CKF_SIGN | CKF_VERIFY,
            },
            key_sizes_kind: KeySizeKind::Unused,
            key_type: Some($key_type),
        };
    };
}

#[cfg(not(feature = "no_sha1"))]
hmac_mech_info!(SHA1_HMAC_MECHINFO, CKM_SHA_1_HMAC, CKK_SHA_1_HMAC);
#[cfg(not(feature = "no_sha1"))]
hmac_mech_info!(
    SHA1_HMAC_GENERAL_MECHINFO,
    CKM_SHA_1_HMAC_GENERAL,
    CKK_SHA_1_HMAC
);
hmac_mech_info!(SHA224_HMAC_MECHINFO, CKM_SHA224_HMAC, CKK_SHA224_HMAC);
hmac_mech_info!(
    SHA224_HMAC_GENERAL_MECHINFO,
    CKM_SHA224_HMAC_GENERAL,
    CKK_SHA224_HMAC
);
hmac_mech_info!(SHA256_HMAC_MECHINFO, CKM_SHA256_HMAC, CKK_SHA256_HMAC);
hmac_mech_info!(
    SHA256_HMAC_GENERAL_MECHINFO,
    CKM_SHA256_HMAC_GENERAL,
    CKK_SHA256_HMAC
);
hmac_mech_info!(SHA384_HMAC_MECHINFO, CKM_SHA384_HMAC, CKK_SHA384_HMAC);
hmac_mech_info!(
    SHA384_HMAC_GENERAL_MECHINFO,
    CKM_SHA384_HMAC_GENERAL,
    CKK_SHA384_HMAC
);
hmac_mech_info!(SHA512_HMAC_MECHINFO, CKM_SHA512_HMAC, CKK_SHA512_HMAC);
hmac_mech_info!(
    SHA512_HMAC_GENERAL_MECHINFO,
    CKM_SHA512_HMAC_GENERAL,
    CKK_SHA512_HMAC
);
hmac_mech_info!(SHA3_224_HMAC_MECHINFO, CKM_SHA3_224_HMAC, CKK_SHA3_224_HMAC);
hmac_mech_info!(
    SHA3_224_HMAC_GENERAL_MECHINFO,
    CKM_SHA3_224_HMAC_GENERAL,
    CKK_SHA224_HMAC
);
hmac_mech_info!(SHA3_256_HMAC_MECHINFO, CKM_SHA3_256_HMAC, CKK_SHA3_256_HMAC);
hmac_mech_info!(
    SHA3_256_HMAC_GENERAL_MECHINFO,
    CKM_SHA3_256_HMAC_GENERAL,
    CKK_SHA3_256_HMAC
);
hmac_mech_info!(SHA3_384_HMAC_MECHINFO, CKM_SHA3_384_HMAC, CKK_SHA3_384_HMAC);
hmac_mech_info!(
    SHA3_384_HMAC_GENERAL_MECHINFO,
    CKM_SHA3_384_HMAC_GENERAL,
    CKK_SHA3_384_HMAC
);
hmac_mech_info!(SHA3_512_HMAC_MECHINFO, CKM_SHA3_512_HMAC, CKK_SHA3_512_HMAC);
hmac_mech_info!(
    SHA3_512_HMAC_GENERAL_MECHINFO,
    CKM_SHA3_512_HMAC_GENERAL,
    CKK_SHA3_512_HMAC
);
hmac_mech_info!(
    SHA512_224_HMAC_MECHINFO,
    CKM_SHA512_224_HMAC,
    CKK_SHA512_224_HMAC
);
hmac_mech_info!(
    SHA512_224_HMAC_GENERAL_MECHINFO,
    CKM_SHA512_224_HMAC_GENERAL,
    CKK_SHA512_224_HMAC
);
hmac_mech_info!(
    SHA512_256_HMAC_MECHINFO,
    CKM_SHA512_256_HMAC,
    CKK_SHA512_256_HMAC
);
hmac_mech_info!(
    SHA512_256_HMAC_GENERAL_MECHINFO,
    CKM_SHA512_256_HMAC_GENERAL,
    CKK_SHA512_256_HMAC
);

// Key Generation Mechanisms for HMAC
macro_rules! hmac_key_mech_info {
    ($name:ident, $mech_type:expr, $key_type:expr) => {
        static $name: MechanismInfo = MechanismInfo {
            mech_type: $mech_type,
            info: CK_MECHANISM_INFO {
                ulMinKeySize: key::MIN_GENERIC_SECRET_KEY_SIZE as CK_ULONG,
                ulMaxKeySize: key::MAX_GENERIC_SECRET_KEY_SIZE as CK_ULONG,
                flags: CKF_GENERATE,
            },
            key_sizes_kind: KeySizeKind::Bytes,
            key_type: Some($key_type),
        };
    };
}

#[cfg(not(feature = "no_sha1"))]
hmac_key_mech_info!(SHA1_KEY_GEN_MECHINFO, CKM_SHA_1_KEY_GEN, CKK_SHA_1_HMAC);
hmac_key_mech_info!(
    SHA224_KEY_GEN_MECHINFO,
    CKM_SHA224_KEY_GEN,
    CKK_SHA224_HMAC
);
hmac_key_mech_info!(
    SHA256_KEY_GEN_MECHINFO,
    CKM_SHA256_KEY_GEN,
    CKK_SHA256_HMAC
);
hmac_key_mech_info!(
    SHA384_KEY_GEN_MECHINFO,
    CKM_SHA384_KEY_GEN,
    CKK_SHA384_HMAC
);
hmac_key_mech_info!(
    SHA512_KEY_GEN_MECHINFO,
    CKM_SHA512_KEY_GEN,
    CKK_SHA512_HMAC
);
hmac_key_mech_info!(
    SHA3_224_KEY_GEN_MECHINFO,
    CKM_SHA3_224_KEY_GEN,
    CKK_SHA3_224_HMAC
);
hmac_key_mech_info!(
    SHA3_256_KEY_GEN_MECHINFO,
    CKM_SHA3_256_KEY_GEN,
    CKK_SHA3_256_HMAC
);
hmac_key_mech_info!(
    SHA3_384_KEY_GEN_MECHINFO,
    CKM_SHA3_384_KEY_GEN,
    CKK_SHA3_384_HMAC
);
hmac_key_mech_info!(
    SHA3_512_KEY_GEN_MECHINFO,
    CKM_SHA3_512_KEY_GEN,
    CKK_SHA3_512_HMAC
);
hmac_key_mech_info!(
    SHA512_224_KEY_GEN_MECHINFO,
    CKM_SHA512_224_KEY_GEN,
    CKK_SHA512_224_HMAC
);
hmac_key_mech_info!(
    SHA512_256_KEY_GEN_MECHINFO,
    CKM_SHA512_256_KEY_GEN,
    CKK_SHA512_256_HMAC
);

#[cfg(feature = "no_sha1")]
const HMAC_MECH_SET_LEN: usize = 10;
#[cfg(not(feature = "no_sha1"))]
const HMAC_MECH_SET_LEN: usize = 11;
/// Object that holds Mechanisms for HMAC
static HMAC_MECHS: LazyLock<[Box<dyn Mechanism>; HMAC_MECH_SET_LEN * 2]> =
    LazyLock::new(|| {
        [
            #[cfg(not(feature = "no_sha1"))]
            Box::new(HMACMechanism {
                mechinfo: &SHA1_HMAC_MECHINFO,
                minlen: hash::HASH_LEN_SHA1,
                maxlen: hash::HASH_LEN_SHA1,
            }),
            #[cfg(not(feature = "no_sha1"))]
            Box::new(HMACMechanism {
                mechinfo: &SHA1_HMAC_GENERAL_MECHINFO,
                minlen: 1,
                maxlen: hash::HASH_LEN_SHA1,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA224_HMAC_MECHINFO,
                minlen: hash::HASH_LEN_SHA224,
                maxlen: hash::HASH_LEN_SHA224,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA224_HMAC_GENERAL_MECHINFO,
                minlen: 1,
                maxlen: hash::HASH_LEN_SHA224,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA256_HMAC_MECHINFO,
                minlen: hash::HASH_LEN_SHA256,
                maxlen: hash::HASH_LEN_SHA256,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA256_HMAC_GENERAL_MECHINFO,
                minlen: 1,
                maxlen: hash::HASH_LEN_SHA256,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA384_HMAC_MECHINFO,
                minlen: hash::HASH_LEN_SHA384,
                maxlen: hash::HASH_LEN_SHA384,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA384_HMAC_GENERAL_MECHINFO,
                minlen: 1,
                maxlen: hash::HASH_LEN_SHA384,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA512_HMAC_MECHINFO,
                minlen: hash::HASH_LEN_SHA512,
                maxlen: hash::HASH_LEN_SHA512,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA512_HMAC_GENERAL_MECHINFO,
                minlen: 1,
                maxlen: hash::HASH_LEN_SHA512,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA3_224_HMAC_MECHINFO,
                minlen: hash::HASH_LEN_SHA3_224,
                maxlen: hash::HASH_LEN_SHA3_224,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA3_224_HMAC_GENERAL_MECHINFO,
                minlen: 1,
                maxlen: hash::HASH_LEN_SHA3_224,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA3_256_HMAC_MECHINFO,
                minlen: hash::HASH_LEN_SHA3_256,
                maxlen: hash::HASH_LEN_SHA3_256,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA3_256_HMAC_GENERAL_MECHINFO,
                minlen: 1,
                maxlen: hash::HASH_LEN_SHA3_256,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA3_384_HMAC_MECHINFO,
                minlen: hash::HASH_LEN_SHA3_384,
                maxlen: hash::HASH_LEN_SHA3_384,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA3_384_HMAC_GENERAL_MECHINFO,
                minlen: 1,
                maxlen: hash::HASH_LEN_SHA3_384,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA3_512_HMAC_MECHINFO,
                minlen: hash::HASH_LEN_SHA3_512,
                maxlen: hash::HASH_LEN_SHA3_512,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA3_512_HMAC_GENERAL_MECHINFO,
                minlen: 1,
                maxlen: hash::HASH_LEN_SHA3_512,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA512_224_HMAC_MECHINFO,
                minlen: hash::HASH_LEN_SHA512_224,
                maxlen: hash::HASH_LEN_SHA512_224,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA512_224_HMAC_GENERAL_MECHINFO,
                minlen: 1,
                maxlen: hash::HASH_LEN_SHA512_224,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA512_256_HMAC_MECHINFO,
                minlen: hash::HASH_LEN_SHA512_256,
                maxlen: hash::HASH_LEN_SHA512_256,
            }),
            Box::new(HMACMechanism {
                mechinfo: &SHA512_256_HMAC_GENERAL_MECHINFO,
                minlen: 1,
                maxlen: hash::HASH_LEN_SHA512_256,
            }),
        ]
    });

/// Object that holds Key Operations Mechanisms for HMAC
static HMAC_KEY_MECHS: LazyLock<[Box<dyn Mechanism>; HMAC_MECH_SET_LEN]> =
    LazyLock::new(|| {
        [
            #[cfg(not(feature = "no_sha1"))]
            Box::new(GenericSecretKeyMechanism::new(&SHA1_KEY_GEN_MECHINFO)),
            Box::new(GenericSecretKeyMechanism::new(&SHA224_KEY_GEN_MECHINFO)),
            Box::new(GenericSecretKeyMechanism::new(&SHA256_KEY_GEN_MECHINFO)),
            Box::new(GenericSecretKeyMechanism::new(&SHA384_KEY_GEN_MECHINFO)),
            Box::new(GenericSecretKeyMechanism::new(&SHA512_KEY_GEN_MECHINFO)),
            Box::new(GenericSecretKeyMechanism::new(
                &SHA3_224_KEY_GEN_MECHINFO,
            )),
            Box::new(GenericSecretKeyMechanism::new(
                &SHA3_256_KEY_GEN_MECHINFO,
            )),
            Box::new(GenericSecretKeyMechanism::new(
                &SHA3_384_KEY_GEN_MECHINFO,
            )),
            Box::new(GenericSecretKeyMechanism::new(
                &SHA3_512_KEY_GEN_MECHINFO,
            )),
            Box::new(GenericSecretKeyMechanism::new(
                &SHA512_224_KEY_GEN_MECHINFO,
            )),
            Box::new(GenericSecretKeyMechanism::new(
                &SHA512_256_KEY_GEN_MECHINFO,
            )),
        ]
    });

/// Creates static key factories for each key type
/// at process initialization or on first use
static HMAC_SECRET_KEY_FACTORIES: LazyLock<
    [(CK_KEY_TYPE, Box<dyn ObjectFactory>); HMAC_MECH_SET_LEN],
> = LazyLock::new(|| {
    [
        #[cfg(not(feature = "no_sha1"))]
        (
            CKK_SHA_1_HMAC,
            Box::new(GenericSecretKeyFactory::with_default_key_size(
                hash::HASH_LEN_SHA1,
            )),
        ),
        (
            CKK_SHA224_HMAC,
            Box::new(GenericSecretKeyFactory::with_default_key_size(
                hash::HASH_LEN_SHA224,
            )),
        ),
        (
            CKK_SHA256_HMAC,
            Box::new(GenericSecretKeyFactory::with_default_key_size(
                hash::HASH_LEN_SHA256,
            )),
        ),
        (
            CKK_SHA384_HMAC,
            Box::new(GenericSecretKeyFactory::with_default_key_size(
                hash::HASH_LEN_SHA384,
            )),
        ),
        (
            CKK_SHA512_HMAC,
            Box::new(GenericSecretKeyFactory::with_default_key_size(
                hash::HASH_LEN_SHA512,
            )),
        ),
        (
            CKK_SHA3_224_HMAC,
            Box::new(GenericSecretKeyFactory::with_default_key_size(
                hash::HASH_LEN_SHA3_224,
            )),
        ),
        (
            CKK_SHA3_256_HMAC,
            Box::new(GenericSecretKeyFactory::with_default_key_size(
                hash::HASH_LEN_SHA3_256,
            )),
        ),
        (
            CKK_SHA3_384_HMAC,
            Box::new(GenericSecretKeyFactory::with_default_key_size(
                hash::HASH_LEN_SHA3_384,
            )),
        ),
        (
            CKK_SHA3_512_HMAC,
            Box::new(GenericSecretKeyFactory::with_default_key_size(
                hash::HASH_LEN_SHA3_512,
            )),
        ),
        (
            CKK_SHA512_224_HMAC,
            Box::new(GenericSecretKeyFactory::with_default_key_size(
                hash::HASH_LEN_SHA512_224,
            )),
        ),
        (
            CKK_SHA512_256_HMAC,
            Box::new(GenericSecretKeyFactory::with_default_key_size(
                hash::HASH_LEN_SHA512_256,
            )),
        ),
    ]
});

pub fn hmac_mech_to_mechinfo(
    mech: CK_MECHANISM_TYPE,
) -> Result<&'static MechanismInfo> {
    Ok(match mech {
        #[cfg(not(feature = "no_sha1"))]
        CKM_SHA_1_HMAC => &SHA1_HMAC_MECHINFO,
        #[cfg(not(feature = "no_sha1"))]
        CKM_SHA_1_HMAC_GENERAL => &SHA1_HMAC_GENERAL_MECHINFO,
        CKM_SHA224_HMAC => &SHA224_HMAC_MECHINFO,
        CKM_SHA224_HMAC_GENERAL => &SHA224_HMAC_GENERAL_MECHINFO,
        CKM_SHA256_HMAC => &SHA256_HMAC_MECHINFO,
        CKM_SHA256_HMAC_GENERAL => &SHA256_HMAC_GENERAL_MECHINFO,
        CKM_SHA384_HMAC => &SHA384_HMAC_MECHINFO,
        CKM_SHA384_HMAC_GENERAL => &SHA384_HMAC_GENERAL_MECHINFO,
        CKM_SHA512_HMAC => &SHA512_HMAC_MECHINFO,
        CKM_SHA512_HMAC_GENERAL => &SHA512_HMAC_GENERAL_MECHINFO,
        CKM_SHA3_224_HMAC => &SHA3_224_HMAC_MECHINFO,
        CKM_SHA3_224_HMAC_GENERAL => &SHA3_224_HMAC_GENERAL_MECHINFO,
        CKM_SHA3_256_HMAC => &SHA3_256_HMAC_MECHINFO,
        CKM_SHA3_256_HMAC_GENERAL => &SHA3_256_HMAC_GENERAL_MECHINFO,
        CKM_SHA3_384_HMAC => &SHA3_384_HMAC_MECHINFO,
        CKM_SHA3_384_HMAC_GENERAL => &SHA3_384_HMAC_GENERAL_MECHINFO,
        CKM_SHA3_512_HMAC => &SHA3_512_HMAC_MECHINFO,
        CKM_SHA3_512_HMAC_GENERAL => &SHA3_512_HMAC_GENERAL_MECHINFO,
        CKM_SHA512_224_HMAC => &SHA512_224_HMAC_MECHINFO,
        CKM_SHA512_224_HMAC_GENERAL => &SHA512_224_HMAC_GENERAL_MECHINFO,
        CKM_SHA512_256_HMAC => &SHA512_256_HMAC_MECHINFO,
        CKM_SHA512_256_HMAC_GENERAL => &SHA512_256_HMAC_GENERAL_MECHINFO,
        _ => return Err(CKR_MECHANISM_INVALID)?,
    })
}

/// Internal function to register only the HMAC mechanisms
///
/// This is used to provide the `tlskdf` module internal direct
/// access to HMAC primitives
#[cfg(feature = "tlskdf")]
pub fn register_mechs_only(mechs: &mut Mechanisms) {
    for m in &(*HMAC_MECHS) {
        mechs.add_mechanism(m.mechinfo().mech_type, m);
    }
}

/// Registers all HMAC related mechanisms and key factories
pub fn register(mechs: &mut Mechanisms, ot: &mut ObjectFactories) {
    for m in &(*HMAC_MECHS) {
        mechs.add_mechanism(m.mechinfo().mech_type, m);
    }
    for m in &(*HMAC_KEY_MECHS) {
        mechs.add_mechanism(m.mechinfo().mech_type, m);
    }
    for f in &(*HMAC_SECRET_KEY_FACTORIES) {
        ot.add_factory(ObjectType::new(CKO_SECRET_KEY, f.0), &f.1);
    }
}

/// Structure that represents an HMAC Key
#[derive(Debug)]
pub struct HmacKey {
    /// A vector containing the raw key in bytes
    pub raw: Vec<u8>,
    pub always_auth: bool,
}

impl Drop for HmacKey {
    fn drop(&mut self) {
        zeromem(self.raw.as_mut_slice())
    }
}

impl HmacKey {
    pub fn take(&mut self) -> Vec<u8> {
        let mut vec = Vec::<u8>::new();
        std::mem::swap(&mut vec, &mut self.raw);
        vec
    }
}

/// Helper function that returns the underlying hash output size
///
/// `mech` can be the Hash or any of the HMAC mechanism types
pub fn hmac_size(mech: CK_MECHANISM_TYPE) -> usize {
    match mech {
        #[cfg(not(feature = "no_sha1"))]
        CKM_SHA_1 | CKM_SHA_1_HMAC | CKM_SHA_1_HMAC_GENERAL => {
            hash::HASH_LEN_SHA1
        }
        CKM_SHA224 | CKM_SHA224_HMAC | CKM_SHA224_HMAC_GENERAL => {
            hash::HASH_LEN_SHA224
        }
        CKM_SHA256 | CKM_SHA256_HMAC | CKM_SHA256_HMAC_GENERAL => {
            hash::HASH_LEN_SHA256
        }
        CKM_SHA384 | CKM_SHA384_HMAC | CKM_SHA384_HMAC_GENERAL => {
            hash::HASH_LEN_SHA384
        }
        CKM_SHA512 | CKM_SHA512_HMAC | CKM_SHA512_HMAC_GENERAL => {
            hash::HASH_LEN_SHA512
        }
        CKM_SHA3_224 | CKM_SHA3_224_HMAC | CKM_SHA3_224_HMAC_GENERAL => {
            hash::HASH_LEN_SHA3_224
        }
        CKM_SHA3_256 | CKM_SHA3_256_HMAC | CKM_SHA3_256_HMAC_GENERAL => {
            hash::HASH_LEN_SHA3_256
        }
        CKM_SHA3_384 | CKM_SHA3_384_HMAC | CKM_SHA3_384_HMAC_GENERAL => {
            hash::HASH_LEN_SHA3_384
        }
        CKM_SHA3_512 | CKM_SHA3_512_HMAC | CKM_SHA3_512_HMAC_GENERAL => {
            hash::HASH_LEN_SHA3_512
        }
        CKM_SHA512_224 | CKM_SHA512_224_HMAC | CKM_SHA512_224_HMAC_GENERAL => {
            hash::HASH_LEN_SHA512_224
        }
        CKM_SHA512_256 | CKM_SHA512_256_HMAC | CKM_SHA512_256_HMAC_GENERAL => {
            hash::HASH_LEN_SHA512_256
        }
        _ => CK_UNAVAILABLE_INFORMATION as usize,
    }
}

/// Returns the standard HMAC mechanism associated to the provided hash
#[cfg(feature = "tlskdf")]
pub fn hash_to_hmac_mech(mech: CK_MECHANISM_TYPE) -> Result<CK_MECHANISM_TYPE> {
    Ok(match mech {
        CKM_SHA_1 => CKM_SHA_1_HMAC,
        CKM_SHA224 => CKM_SHA224_HMAC,
        CKM_SHA256 => CKM_SHA256_HMAC,
        CKM_SHA384 => CKM_SHA384_HMAC,
        CKM_SHA512 => CKM_SHA512_HMAC,
        CKM_SHA3_224 => CKM_SHA3_224_HMAC,
        CKM_SHA3_256 => CKM_SHA3_256_HMAC,
        CKM_SHA3_384 => CKM_SHA3_384_HMAC,
        CKM_SHA3_512 => CKM_SHA3_512_HMAC,
        CKM_SHA512_224 => CKM_SHA512_224_HMAC,
        CKM_SHA512_256 => CKM_SHA512_256_HMAC,
        _ => return Err(CKR_MECHANISM_INVALID)?,
    })
}

/// Object that represents an HMAC Mechanism
#[derive(Debug)]
struct HMACMechanism {
    /// General mechanism information
    mechinfo: &'static MechanismInfo,
    /// Minimum output length
    minlen: usize,
    /// Maximum output length
    maxlen: usize,
}

impl HMACMechanism {
    /// Checks that a key object is usable by the HMAc mechanism and returns
    /// the internal raw key
    ///
    /// The only valid key types are the corresponding mechanism key
    /// (eg CKK_SHA256_HMAC for CKM_SHA256_HMAC) or the generic secret
    /// key type (CKK_GENERIC_SECRET).
    ///
    /// Also ensures that the key is marked as allowed for the requested
    /// operation by checking the corresponding attribute on the key object.
    fn check_and_fetch_key(
        &self,
        key: &Object,
        op: CK_ATTRIBUTE_TYPE,
    ) -> Result<HmacKey> {
        if key.get_attr_as_ulong(CKA_CLASS)? != CKO_SECRET_KEY {
            return Err(CKR_KEY_TYPE_INCONSISTENT)?;
        }
        let t = key.get_attr_as_ulong(CKA_KEY_TYPE)?;
        if t != CKK_GENERIC_SECRET && t != self.mechinfo.key_type.unwrap() {
            return Err(CKR_KEY_TYPE_INCONSISTENT)?;
        }
        if !key.get_attr_as_bool(op).or::<Error>(Ok(false))? {
            return Err(CKR_KEY_TYPE_INCONSISTENT)?;
        }
        Ok(HmacKey {
            raw: key.get_attr_as_bytes(CKA_VALUE)?.clone(),
            always_auth: key.always_auth(),
        })
    }

    /// Fetches the mechanism parameters and checks them for
    /// consistency with the allowed options
    fn check_and_fetch_param(&self, mech: &CK_MECHANISM) -> Result<usize> {
        if self.minlen == self.maxlen {
            if mech.ulParameterLen != 0 {
                return Err(CKR_MECHANISM_PARAM_INVALID)?;
            }
            return Ok(self.maxlen);
        }
        if mech.ulParameterLen != sizeof!(CK_ULONG) {
            return Err(CKR_MECHANISM_PARAM_INVALID)?;
        }
        let genlen = usize::try_from(
            struct_to_slice(mech.pParameter as *const CK_ULONG, 1)?[0],
        )?;
        if genlen < self.minlen || genlen > self.maxlen {
            return Err(CKR_MECHANISM_PARAM_INVALID)?;
        }
        Ok(genlen)
    }

    /// Initializes a new HMAC Operation
    ///
    /// The mechanism advertises only SIGN/VERIFY to the callers.
    /// DERIVE is a mediated operation so it is not advertised
    /// and we do not check it against the allowed flags */
    fn new_op(
        &self,
        mech: &CK_MECHANISM,
        keyobj: &Object,
        op_type: CK_FLAGS,
        signature: Option<&[u8]>,
    ) -> Result<HMACOperation> {
        let op_attr = match op_type {
            CKF_SIGN => {
                if self.info().flags & CKF_SIGN != CKF_SIGN {
                    return Err(CKR_MECHANISM_INVALID)?;
                }
                CKA_SIGN
            }
            CKF_VERIFY => {
                if self.info().flags & CKF_VERIFY != CKF_VERIFY {
                    return Err(CKR_MECHANISM_INVALID)?;
                }
                CKA_VERIFY
            }
            CKF_DERIVE => CKA_DERIVE,
            _ => return Err(CKR_MECHANISM_INVALID)?,
        };
        HMACOperation::new(
            self.mechinfo,
            self.check_and_fetch_key(keyobj, op_attr)?,
            self.check_and_fetch_param(mech)?,
            signature,
        )
    }

    fn restore_op(
        &self,
        keyobj: &Object,
        op_type: CK_FLAGS,
        signature: Option<&[u8]>,
        state: &[u8],
    ) -> Result<HMACOperation> {
        let op_attr = match op_type {
            CKF_SIGN => {
                if self.info().flags & CKF_SIGN != CKF_SIGN {
                    return Err(CKR_MECHANISM_INVALID)?;
                }
                CKA_SIGN
            }
            CKF_VERIFY => {
                if self.info().flags & CKF_VERIFY != CKF_VERIFY {
                    return Err(CKR_MECHANISM_INVALID)?;
                }
                CKA_VERIFY
            }
            CKF_DERIVE => CKA_DERIVE,
            _ => return Err(CKR_MECHANISM_INVALID)?,
        };
        HMACOperation::restore(
            self.mechinfo,
            self.check_and_fetch_key(keyobj, op_attr)?,
            signature,
            state,
        )
    }
}

impl Mechanism for HMACMechanism {
    /// Returns a reference to the mechanism info
    fn mechinfo(&self) -> &MechanismInfo {
        self.mechinfo
    }

    /// Initializes a pure MAC operation, used internally only
    fn mac_new(
        &self,
        mech: &CK_MECHANISM,
        keyobj: &Object,
        op_type: CK_FLAGS,
    ) -> Result<Box<dyn Mac>> {
        Ok(Box::new(self.new_op(mech, keyobj, op_type, None)?))
    }

    /// Initializes an HMAC operation for the Sign operation
    fn sign_new(
        &self,
        mech: &CK_MECHANISM,
        keyobj: &Object,
    ) -> Result<Box<dyn Sign>> {
        Ok(Box::new(self.new_op(mech, keyobj, CKF_SIGN, None)?))
    }

    fn sign_restore(
        &self,
        _: CK_MECHANISM_TYPE,
        keyobj: &Object,
        state: &[u8],
    ) -> Result<Box<dyn Sign>> {
        Ok(Box::new(self.restore_op(keyobj, CKF_SIGN, None, state)?))
    }

    /// Initializes an HMAC operation for the Verify operation
    fn verify_new(
        &self,
        mech: &CK_MECHANISM,
        keyobj: &Object,
    ) -> Result<Box<dyn Verify>> {
        Ok(Box::new(self.new_op(mech, keyobj, CKF_VERIFY, None)?))
    }

    fn verify_restore(
        &self,
        _: CK_MECHANISM_TYPE,
        keyobj: &Object,
        state: &[u8],
    ) -> Result<Box<dyn Verify>> {
        Ok(Box::new(self.restore_op(keyobj, CKF_VERIFY, None, state)?))
    }

    /// Initializes an HMAC operation for the VerifySignature operation
    fn verify_signature_new(
        &self,
        mech: &CK_MECHANISM,
        keyobj: &Object,
        signature: &[u8],
    ) -> Result<Box<dyn VerifySignature>> {
        Ok(Box::new(self.new_op(
            mech,
            keyobj,
            CKF_VERIFY,
            Some(signature),
        )?))
    }
}

/// Internal helper for to get a mechanism operation directly without
/// having to go through a registry. This is used for unit tests and
/// for the FIPS self-test in the native tlskdf implementation.
#[cfg(any(feature = "fips", test))]
pub(crate) fn test_get_hmac(mech: CK_MECHANISM_TYPE) -> Box<dyn Mechanism> {
    let mechinfo = hmac_mech_to_mechinfo(mech).unwrap();
    let len = hmac_size(mech);

    return Box::new(HMACMechanism {
        mechinfo: mechinfo,
        minlen: len,
        maxlen: len,
    });
}
