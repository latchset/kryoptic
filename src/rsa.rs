// Copyright 2023 Simo Sorce
// See LICENSE.txt file for terms

//! This module handles RSA key object factories, ASN.1 structures for key
//! export/import, and registration of RSA-related PKCS#11 mechanisms (PKCS#1
//! v1.5, PSS, OAEP).

use std::fmt::Debug;
use std::sync::LazyLock;

use crate::attribute::{Attribute, CkAttrs};
use crate::error::Result;
use crate::hash::{hash_size, INVALID_HASH_SIZE};
use crate::kasn1::{pkcs, DerEncBigUint, PrivateKeyInfo};
use crate::mechanism::*;
use crate::misc::SecVec;
use crate::object::*;
use crate::ossl::rsa::*;
use crate::pkcs11::*;
use crate::CSPRNG;

use asn1;

fn rsa_raw_mech_info(mtype: CK_MECHANISM_TYPE) -> MechanismInfo {
    MechanismInfo::new(
        mtype,
        MIN_RSA_SIZE_BITS,
        MAX_RSA_SIZE_BITS,
        CKF_ENCRYPT
            | CKF_DECRYPT
            | CKF_SIGN
            | CKF_VERIFY
            | CKF_WRAP
            | CKF_UNWRAP
            | CKF_ENCAPSULATE
            | CKF_DECAPSULATE,
        KeySizeKind::Bits,
        Some(CKK_RSA),
    )
}

fn rsa_mech_info(mtype: CK_MECHANISM_TYPE, flags: CK_FLAGS) -> MechanismInfo {
    MechanismInfo::new(
        mtype,
        MIN_RSA_SIZE_BITS,
        MAX_RSA_SIZE_BITS,
        flags,
        KeySizeKind::Bits,
        Some(CKK_RSA),
    )
}

#[cfg(feature = "no_sha1")]
const RSA_MECHS_LEN: usize = 21;
#[cfg(not(feature = "no_sha1"))]
const RSA_MECHS_LEN: usize = 23;
/// Object that holds Mechanisms for RSA
static RSA_MECHS: LazyLock<[Box<dyn Mechanism>; RSA_MECHS_LEN]> =
    LazyLock::new(|| {
        [
            Box::new(RsaPKCSMechanism {
                minfo: rsa_raw_mech_info(CKM_RSA_X_509),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_raw_mech_info(CKM_RSA_PKCS),
            }),
            #[cfg(not(feature = "no_sha1"))]
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(CKM_SHA1_RSA_PKCS, CKF_SIGN | CKF_VERIFY),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA224_RSA_PKCS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA256_RSA_PKCS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA384_RSA_PKCS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA512_RSA_PKCS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA3_224_RSA_PKCS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA3_256_RSA_PKCS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA3_384_RSA_PKCS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA3_512_RSA_PKCS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(CKM_RSA_PKCS_PSS, CKF_SIGN | CKF_VERIFY),
            }),
            #[cfg(not(feature = "no_sha1"))]
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA1_RSA_PKCS_PSS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA224_RSA_PKCS_PSS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA256_RSA_PKCS_PSS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA384_RSA_PKCS_PSS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA512_RSA_PKCS_PSS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA3_224_RSA_PKCS_PSS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA3_256_RSA_PKCS_PSS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA3_384_RSA_PKCS_PSS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_SHA3_512_RSA_PKCS_PSS,
                    CKF_SIGN | CKF_VERIFY,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_RSA_PKCS_KEY_PAIR_GEN,
                    CKF_GENERATE_KEY_PAIR,
                ),
            }),
            Box::new(RsaPKCSMechanism {
                minfo: rsa_mech_info(
                    CKM_RSA_PKCS_OAEP,
                    CKF_ENCRYPT
                        | CKF_DECRYPT
                        | CKF_WRAP
                        | CKF_UNWRAP
                        | CKF_ENCAPSULATE
                        | CKF_DECAPSULATE,
                ),
            }),
        ]
    });

/// Mechanisms that PKCS#11 3.2 defines for RSA key encapsulation:
/// CKM_RSA_PKCS (6.1.6), CKM_RSA_PKCS_OAEP (6.1.8) and
/// CKM_RSA_X_509 (6.1.12, RSASVE from SP 800-56B).
fn rsa_encap_mech(mech_type: CK_MECHANISM_TYPE) -> bool {
    matches!(mech_type, CKM_RSA_PKCS | CKM_RSA_PKCS_OAEP | CKM_RSA_X_509)
}

/// Validates mechanism parameters that do not need the key: the
/// PKCS#1 v1.5 and raw mechanisms take no parameter, OAEP requires
/// a CK_RSA_PKCS_OAEP_PARAMS (fully validated when the operation is
/// initialized in the ossl layer).
fn rsa_encap_check_params(mech: &CK_MECHANISM) -> Result<()> {
    match mech.mechanism {
        CKM_RSA_PKCS | CKM_RSA_X_509 => {
            if mech.ulParameterLen != 0 || !mech.pParameter.is_null() {
                return Err(CKR_MECHANISM_PARAM_INVALID)?;
            }
            Ok(())
        }
        CKM_RSA_PKCS_OAEP => {
            mech.get_parameters::<CK_RSA_PKCS_OAEP_PARAMS>()?;
            Ok(())
        }
        _ => Err(CKR_MECHANISM_INVALID)?,
    }
}

/// Maximum secret length that fits in one RSA operation with this
/// mechanism and modulus size. For raw RSA the secret is the full
/// modulus-sized RSASVE value.
fn rsa_encap_max_secret(
    mech: &CK_MECHANISM,
    modulus_len: usize,
) -> Result<usize> {
    match mech.mechanism {
        CKM_RSA_X_509 => Ok(modulus_len),
        CKM_RSA_PKCS => {
            modulus_len.checked_sub(11).ok_or(CKR_KEY_SIZE_RANGE.into())
        }
        CKM_RSA_PKCS_OAEP => {
            let params = mech.get_parameters::<CK_RSA_PKCS_OAEP_PARAMS>()?;
            let hlen = match hash_size(params.hashAlg) {
                INVALID_HASH_SIZE => return Err(CKR_MECHANISM_PARAM_INVALID)?,
                h => h,
            };
            modulus_len
                .checked_sub(2 * hlen + 2)
                .ok_or(CKR_KEY_SIZE_RANGE.into())
        }
        _ => Err(CKR_MECHANISM_INVALID)?,
    }
}

/// The static RSA Public Key factory.
static PUBLIC_KEY_FACTORY: LazyLock<Box<dyn ObjectFactory>> =
    LazyLock::new(|| Box::new(RSAPubFactory::new()));

/// The static RSA Private Key factory.
static PRIVATE_KEY_FACTORY: LazyLock<Box<dyn ObjectFactory>> =
    LazyLock::new(|| Box::new(RSAPrivFactory::new()));

/// Registers all RSA mechanisms and key factories
pub fn register(mechs: &mut Mechanisms, ot: &mut ObjectFactories) {
    for mbox in &(*RSA_MECHS) {
        let mtype = (*mbox).mechinfo().mech_type();
        mechs.add_mechanism(mtype, mbox);
    }
    ot.add_factory(
        ObjectType::new(CKO_PUBLIC_KEY, CKK_RSA),
        &PUBLIC_KEY_FACTORY,
    );
    ot.add_factory(
        ObjectType::new(CKO_PRIVATE_KEY, CKK_RSA),
        &PRIVATE_KEY_FACTORY,
    );
}

/// Macro to check that an attribute that contains a vector of bytes
/// exists and contains a vector of length greater than 0
#[allow(unused_macros)]
macro_rules! bytes_attr_not_empty {
    ($obj:expr; $id:expr) => {
        match $obj.get_attr_as_bytes($id) {
            Ok(e) => {
                if e.len() == 0 {
                    return Err(CKR_ATTRIBUTE_VALUE_INVALID)?;
                }
            }
            Err(e) => {
                if e.attr_not_found() {
                    return Err(CKR_TEMPLATE_INCOMPLETE)?;
                } else {
                    return Err(e);
                }
            }
        }
    };
}

/// Performs common validation checks for RSA key attributes during object creation.
///
/// Checks for:
/// - Presence and consistency of CKA_MODULUS and CKA_MODULUS_BITS.
/// - Minimum modulus size.
/// - Presence of required attributes based on CKA_CLASS (Public/Private).
fn rsa_check_import(obj: &Object) -> Result<()> {
    let modulus = match obj.get_attr_as_bytes(CKA_MODULUS) {
        Ok(m) => m,
        Err(_) => return Err(CKR_TEMPLATE_INCOMPLETE)?,
    };
    match obj.get_attr_as_ulong(CKA_MODULUS_BITS) {
        Ok(b) => {
            let len = usize::try_from((b + 7) / 8)?;
            if modulus.len() != len {
                return Err(CKR_TEMPLATE_INCONSISTENT)?;
            }
        }
        Err(e) => {
            if !e.attr_not_found() {
                return Err(e);
            }
        }
    }
    if modulus.len() < MIN_RSA_SIZE_BYTES {
        return Err(CKR_ATTRIBUTE_VALUE_INVALID)?;
    }
    match obj.get_attr_as_ulong(CKA_CLASS) {
        Ok(c) => match c {
            CKO_PUBLIC_KEY => {
                bytes_attr_not_empty!(obj; CKA_PUBLIC_EXPONENT);
            }
            CKO_PRIVATE_KEY => {
                bytes_attr_not_empty!(obj; CKA_PUBLIC_EXPONENT);
                bytes_attr_not_empty!(obj; CKA_PRIVATE_EXPONENT);
                /* The FIPS module can handle missing p,q,a,b,c */
            }
            _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID)?,
        },
        Err(_) => return Err(CKR_TEMPLATE_INCOMPLETE)?,
    }

    Ok(())
}

fn rsa_check_public_key_info(obj: &mut Object) -> Result<()> {
    // Get modulus and public exponent.
    let modulus = obj.get_attr_as_bytes(CKA_MODULUS)?;
    let pubexp = obj.get_attr_as_bytes(CKA_PUBLIC_EXPONENT)?;

    // Create RsaPublicKey.
    // Note: The RsaPublicKey struct is defined in `kasn1/pkcs.rs`.
    let rsa_pub_key = pkcs::RsaPublicKey::new(modulus, pubexp)?.serialize()?;

    // Check if CKA_PUBLIC_KEY_INFO is already there.
    obj.ensure_bytes(
        CKA_PUBLIC_KEY_INFO,
        pkcs::SubjectPublicKeyInfo::new(pkcs::RSA_ALG, &rsa_pub_key)?
            .serialize()?,
    )?;

    Ok(())
}

/// The RSA Public-Key Factory.
#[derive(Debug)]
pub struct RSAPubFactory {
    data: ObjectFactoryData,
}

impl RSAPubFactory {
    /// Initializes a new RSA Public-Key factory.
    ///
    /// Sets up common public key attributes and RSA-specific required attributes
    /// like CKA_MODULUS and CKA_PUBLIC_EXPONENT.
    pub fn new() -> RSAPubFactory {
        let mut factory: RSAPubFactory = RSAPubFactory {
            data: ObjectFactoryData::new(CKO_PUBLIC_KEY),
        };

        factory.add_common_public_key_attrs();

        let attributes = factory.data.get_attributes_mut();

        attributes.push(attr_element!(
            CKA_MODULUS; OAFlags::RequiredOnCreate | OAFlags::Unchangeable;
            Attribute::from_bytes; val Vec::new()));
        attributes.push(attr_element!(
            CKA_MODULUS_BITS; OAFlags::RequiredOnGenerate
            | OAFlags::Unchangeable; Attribute::from_ulong; val 0));
        attributes.push(attr_element!(
            CKA_PUBLIC_EXPONENT; OAFlags::RequiredOnCreate
            | OAFlags::Unchangeable; Attribute::from_bytes; val Vec::new()));

        factory.data.finalize();

        factory
    }
}
impl ObjectFactory for RSAPubFactory {
    /// Creates an RSA Public-Key Object from a template.
    ///
    /// Validates that the provided attributes are consistent with the
    /// factory via [KeyFactory::create_key_object()] and performs
    /// RSA-specific checks using [rsa_check_import].
    fn create(&self, template: &[CK_ATTRIBUTE]) -> Result<Object> {
        let mut obj = self.create_key_object(template, KeyOrigin::Create)?;

        rsa_check_import(&mut obj)?;

        rsa_check_public_key_info(&mut obj)?;

        Ok(obj)
    }

    fn get_data(&self) -> &ObjectFactoryData {
        &self.data
    }
    fn get_data_mut(&mut self) -> &mut ObjectFactoryData {
        &mut self.data
    }

    fn as_key_factory(&self) -> Result<&dyn KeyFactory> {
        Ok(self)
    }

    fn as_public_key_factory(&self) -> Result<&dyn PubKeyFactory> {
        Ok(self)
    }
}

impl KeyFactory for RSAPubFactory {}

impl PubKeyFactory for RSAPubFactory {
    /// For RSA the private key object must carry the public exponent
    /// as well so this is somewhat of a silly op
    fn pub_from_private(
        &self,
        key: &Object,
        template: CkAttrs,
    ) -> Result<Object> {
        let mut template: CkAttrs<'_> = template;
        if let Some(modulus) = key.get_attr(CKA_MODULUS) {
            template.add_slice(CKA_MODULUS, modulus.get_value().as_slice())?;
        } else {
            return Err(CKR_KEY_UNEXTRACTABLE)?;
        }
        if let Some(pubexp) = key.get_attr(CKA_PUBLIC_EXPONENT) {
            template.add_slice(
                CKA_PUBLIC_EXPONENT,
                pubexp.get_value().as_slice(),
            )?;
        } else {
            return Err(CKR_KEY_UNEXTRACTABLE)?;
        }

        self.create(template.as_slice())
    }
}

/// Represents the ASN.1 Version field (integer). Always 0 for standard RSA keys.
type Version = u64;

/// Represents the ASN.1 structure `OtherPrimeInfo` for multi-prime RSA
///
/// Defined in [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017).
#[derive(asn1::Asn1Read, asn1::Asn1Write)]
struct OtherPrimeInfo<'a> {
    prime: DerEncBigUint<'a>,
    exponent: DerEncBigUint<'a>,
    coefficient: DerEncBigUint<'a>,
}

/// Represents the ASN.1 structure `RSAPrivateKey`
///
/// Defined in [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017).
#[derive(asn1::Asn1Read, asn1::Asn1Write)]
struct RSAPrivateKey<'a> {
    version: Version,
    modulus: DerEncBigUint<'a>,
    public_exponent: DerEncBigUint<'a>,
    private_exponent: DerEncBigUint<'a>,
    prime1: DerEncBigUint<'a>,
    prime2: DerEncBigUint<'a>,
    exponent1: DerEncBigUint<'a>,
    exponent2: DerEncBigUint<'a>,
    coefficient: DerEncBigUint<'a>,
    other_prime_infos: Option<asn1::SequenceOf<'a, OtherPrimeInfo<'a>>>,
}

impl RSAPrivateKey<'_> {
    /// Constructs an `RSAPrivateKey` ASN.1 structure from byte slices of its components.
    pub fn new_owned<'a>(
        modulus: &'a Vec<u8>,
        public_exponent: &'a Vec<u8>,
        private_exponent: &'a Vec<u8>,
        prime1: &'a Vec<u8>,
        prime2: &'a Vec<u8>,
        exponent1: &'a Vec<u8>,
        exponent2: &'a Vec<u8>,
        coefficient: &'a Vec<u8>,
    ) -> Result<RSAPrivateKey<'a>> {
        Ok(RSAPrivateKey {
            version: 0,
            modulus: DerEncBigUint::new(modulus.as_slice())?,
            public_exponent: DerEncBigUint::new(public_exponent.as_slice())?,
            private_exponent: DerEncBigUint::new(private_exponent.as_slice())?,
            prime1: DerEncBigUint::new(prime1.as_slice())?,
            prime2: DerEncBigUint::new(prime2.as_slice())?,
            exponent1: DerEncBigUint::new(exponent1.as_slice())?,
            exponent2: DerEncBigUint::new(exponent2.as_slice())?,
            coefficient: DerEncBigUint::new(coefficient.as_slice())?,
            other_prime_infos: None,
        })
    }
}

/// The RSA Private-Key Factory.
#[derive(Debug)]
pub struct RSAPrivFactory {
    data: ObjectFactoryData,
}

impl RSAPrivFactory {
    /// Initializes a new RSA Private-Key factory.
    ///
    /// Sets up common private key attributes and all RSA private key component
    /// attributes (CKA_MODULUS, CKA_PUBLIC_EXPONENT, CKA_PRIVATE_EXPONENT, CKA_PRIME_1, etc.).
    /// Sets CKA_PRIVATE defaults appropriately.
    pub fn new() -> RSAPrivFactory {
        let mut factory: RSAPrivFactory = RSAPrivFactory {
            data: ObjectFactoryData::new(CKO_PRIVATE_KEY),
        };

        factory.add_common_private_key_attrs();

        let attributes = factory.data.get_attributes_mut();

        attributes.push(attr_element!(
            CKA_MODULUS; OAFlags::RequiredOnCreate | OAFlags::Unchangeable;
            Attribute::from_bytes; val Vec::new()));
        attributes.push(attr_element!(
            CKA_PUBLIC_EXPONENT; OAFlags::RequiredOnCreate
            | OAFlags::Unchangeable; Attribute::from_bytes; val Vec::new()));
        attributes.push(attr_element!(
            CKA_PRIVATE_EXPONENT; OAFlags::Sensitive
            | OAFlags::RequiredOnCreate | OAFlags::SettableOnlyOnCreate
            | OAFlags::Unchangeable; Attribute::from_bytes; val Vec::new()));
        attributes.push(attr_element!(
            CKA_PRIME_1; OAFlags::Sensitive | OAFlags::SettableOnlyOnCreate
            | OAFlags::Unchangeable; Attribute::from_bytes; val Vec::new()));
        attributes.push(attr_element!(
            CKA_PRIME_2; OAFlags::Sensitive | OAFlags::SettableOnlyOnCreate
            | OAFlags::Unchangeable; Attribute::from_bytes; val Vec::new()));
        attributes.push(attr_element!(
            CKA_EXPONENT_1; OAFlags::Sensitive | OAFlags::SettableOnlyOnCreate
            | OAFlags::Unchangeable; Attribute::from_bytes; val Vec::new()));
        attributes.push(attr_element!(
            CKA_EXPONENT_2; OAFlags::Sensitive | OAFlags::SettableOnlyOnCreate
            | OAFlags::Unchangeable; Attribute::from_bytes; val Vec::new()));
        attributes.push(attr_element!(
            CKA_COEFFICIENT; OAFlags::Sensitive | OAFlags::SettableOnlyOnCreate
            | OAFlags::Unchangeable; Attribute::from_bytes; val Vec::new()));

        factory.data.finalize();

        factory
    }
}
impl ObjectFactory for RSAPrivFactory {
    /// Creates an RSA Private-Key Object from a template.
    ///
    /// Validates that the provided attributes are consistent with the
    /// factory via [KeyFactory::create_key_object()] and performs
    /// RSA-specific checks using [rsa_check_import].
    fn create(&self, template: &[CK_ATTRIBUTE]) -> Result<Object> {
        let mut obj = self.create_key_object(template, KeyOrigin::Create)?;

        rsa_check_import(&mut obj)?;

        rsa_check_public_key_info(&mut obj)?;

        Ok(obj)
    }

    fn get_data(&self) -> &ObjectFactoryData {
        &self.data
    }
    fn get_data_mut(&mut self) -> &mut ObjectFactoryData {
        &mut self.data
    }

    fn as_key_factory(&self) -> Result<&dyn KeyFactory> {
        Ok(self)
    }
}

impl KeyFactory for RSAPrivFactory {
    /// Exports the RSA private key material in PKCS#8 format for wrapping.
    ///
    /// Checks if the key is extractable (CKA_EXTRACTABLE=true).
    /// Constructs an ASN.1 `RSAPrivateKey` structure from the key's attributes.
    /// Wraps the `RSAPrivateKey` bytes inside a PKCS#8 `PrivateKeyInfo` structure.
    ///
    /// Returns the DER-encoded `PrivateKeyInfo`.
    fn export_for_wrapping(&self, key: &Object) -> Result<SecVec> {
        key.check_key_ops(CKO_PRIVATE_KEY, CKK_RSA, CKA_EXTRACTABLE)?;

        let pkey: SecVec = match asn1::write_single(&RSAPrivateKey::new_owned(
            key.get_attr_as_bytes(CKA_MODULUS)?,
            key.get_attr_as_bytes(CKA_PUBLIC_EXPONENT)?,
            key.get_attr_as_bytes(CKA_PRIVATE_EXPONENT)?,
            key.get_attr_as_bytes(CKA_PRIME_1)?,
            key.get_attr_as_bytes(CKA_PRIME_2)?,
            key.get_attr_as_bytes(CKA_EXPONENT_1)?,
            key.get_attr_as_bytes(CKA_EXPONENT_2)?,
            key.get_attr_as_bytes(CKA_COEFFICIENT)?,
        )?) {
            Ok(p) => p.into(),
            _ => return Err(CKR_GENERAL_ERROR)?,
        };
        let pkeyinfo = PrivateKeyInfo::new(&pkey, pkcs::RSA_ALG)?;

        match asn1::write_single(&pkeyinfo) {
            Ok(x) => Ok(x.into()),
            Err(_) => Err(CKR_GENERAL_ERROR)?,
        }
    }

    /// Imports an RSA private key from wrapped data (expected PKCS#8 format).
    ///
    /// Creates a base private key object using the template and factory defaults.
    /// Parses the input data as a DER-encoded PKCS#8 `PrivateKeyInfo`.
    /// Validates the AlgorithmIdentifier OID is for RSA.
    /// Parses the inner `privateKey` OCTET STRING as an `RSAPrivateKey` structure.
    /// Sets the attributes of the new key object based on the parsed ASN.1 components.
    /// Returns the newly created key object.
    fn import_from_wrapped(
        &self,
        data: SecVec,
        template: &[CK_ATTRIBUTE],
    ) -> Result<Object> {
        let mut key = self.create_key_object(template, KeyOrigin::Unwrap)?;

        key.ensure_ulong(CKA_CLASS, CKO_PRIVATE_KEY)?;
        key.ensure_ulong(CKA_KEY_TYPE, CKK_RSA)
            .map_err(|_| CKR_TEMPLATE_INCONSISTENT)?;

        let (tlv, extra) = match asn1::strip_tlv(&data) {
            Ok(x) => x,
            Err(_) => return Err(CKR_WRAPPED_KEY_INVALID)?,
        };
        /* Some Key Wrapping algorithms may 0 pad to match block size */
        if !extra.iter().all(|b| *b == 0) {
            return Err(CKR_WRAPPED_KEY_INVALID)?;
        }
        let pkeyinfo = match tlv.parse::<PrivateKeyInfo>() {
            Ok(k) => k,
            Err(_) => return Err(CKR_WRAPPED_KEY_INVALID)?,
        };
        if pkeyinfo.get_algorithm() != &pkcs::RSA_ALG {
            return Err(CKR_WRAPPED_KEY_INVALID)?;
        }
        let rsapkey = match asn1::parse_single::<RSAPrivateKey>(
            pkeyinfo.get_private_key(),
        ) {
            Ok(k) => k,
            Err(_) => return Err(CKR_WRAPPED_KEY_INVALID)?,
        };

        key.ensure_bytes(
            CKA_MODULUS,
            rsapkey.modulus.as_nopad_bytes().to_vec(),
        )?;
        key.ensure_bytes(
            CKA_PUBLIC_EXPONENT,
            rsapkey.public_exponent.as_nopad_bytes().to_vec(),
        )?;
        key.ensure_bytes(
            CKA_PRIVATE_EXPONENT,
            rsapkey.private_exponent.as_nopad_bytes().to_vec(),
        )?;
        key.ensure_bytes(
            CKA_PRIME_1,
            rsapkey.prime1.as_nopad_bytes().to_vec(),
        )?;
        key.ensure_bytes(
            CKA_PRIME_2,
            rsapkey.prime2.as_nopad_bytes().to_vec(),
        )?;
        key.ensure_bytes(
            CKA_EXPONENT_1,
            rsapkey.exponent1.as_nopad_bytes().to_vec(),
        )?;
        key.ensure_bytes(
            CKA_EXPONENT_2,
            rsapkey.exponent2.as_nopad_bytes().to_vec(),
        )?;
        key.ensure_bytes(
            CKA_COEFFICIENT,
            rsapkey.coefficient.as_nopad_bytes().to_vec(),
        )?;

        rsa_check_public_key_info(&mut key)?;

        Ok(key)
    }
}

impl PrivKeyFactory for RSAPrivFactory {}

/// Object representing various RSA mechanisms (PKCS#1 v1.5, PSS, OAEP).
#[derive(Debug)]
struct RsaPKCSMechanism {
    minfo: MechanismInfo,
}

impl Mechanism for RsaPKCSMechanism {
    fn mechinfo(&self) -> &MechanismInfo {
        &self.minfo
    }

    /// Initializes an RSA encryption operation.
    ///
    /// Checks mechanism flags and key suitability, then delegates to
    /// [RsaPKCSOperation::encrypt_new].
    fn encryption_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn Encryption>> {
        if self.info().flags & CKF_ENCRYPT != CKF_ENCRYPT {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_PUBLIC_KEY, CKK_RSA, CKA_ENCRYPT) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        Ok(Box::new(RsaPKCSOperation::encrypt_new(
            mech,
            key,
            &self.info(),
        )?))
    }

    /// Initializes an RSA decryption operation.
    ///
    /// Checks mechanism flags and key suitability, then delegates to
    /// [RsaPKCSOperation::decrypt_new].
    fn decryption_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn Decryption>> {
        if self.info().flags & CKF_DECRYPT != CKF_DECRYPT {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_PRIVATE_KEY, CKK_RSA, CKA_DECRYPT) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        Ok(Box::new(RsaPKCSOperation::decrypt_new(
            mech,
            key,
            &self.info(),
        )?))
    }

    /// Initializes an RSA signing operation.
    ///
    /// Checks mechanism flags and key suitability, then delegates to
    /// [RsaPKCSOperation::sign_new].
    fn sign_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn Sign>> {
        if self.info().flags & CKF_SIGN != CKF_SIGN {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_PRIVATE_KEY, CKK_RSA, CKA_SIGN) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        Ok(Box::new(RsaPKCSOperation::sign_new(
            mech,
            key,
            &self.info(),
        )?))
    }

    /// Initializes an RSA verification operation.
    ///
    /// Checks mechanism flags and key suitability, then delegates to
    /// [RsaPKCSOperation::verify_new].
    fn verify_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn Verify>> {
        if self.info().flags & CKF_VERIFY != CKF_VERIFY {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_PUBLIC_KEY, CKK_RSA, CKA_VERIFY) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        Ok(Box::new(RsaPKCSOperation::verify_new(
            mech,
            key,
            &self.info(),
        )?))
    }

    /// Initializes an RSA verification operation front-loading the
    /// signature to verify.
    ///
    /// Checks mechanism flags and key suitability, then delegates to
    /// [RsaPKCSOperation::verify_signature_new].
    fn verify_signature_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
        signature: &[u8],
    ) -> Result<Box<dyn VerifySignature>> {
        if self.info().flags & CKF_VERIFY != CKF_VERIFY {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_PUBLIC_KEY, CKK_RSA, CKA_VERIFY) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        Ok(Box::new(RsaPKCSOperation::verify_signature_new(
            mech,
            key,
            &self.info(),
            signature,
        )?))
    }

    /// Generates an RSA key pair.
    ///
    /// Creates preliminary public and private key objects based on templates
    /// and factory defaults.
    ///
    /// Extracts modulus bits and public exponent (defaulting to 65537 if not
    /// provided) from the public key template.
    ///
    /// Delegates actual key generation to [RsaPKCSOperation::generate_keypair].
    ///
    /// Sets default attributes (like CKA_LOCAL) on the generated keys.
    fn generate_keypair(
        &self,
        mech: &CK_MECHANISM,
        pubkey_template: &[CK_ATTRIBUTE],
        prikey_template: &[CK_ATTRIBUTE],
    ) -> Result<(Object, Object)> {
        let mut pubkey =
            PUBLIC_KEY_FACTORY.as_key_factory()?.create_key_object(
                pubkey_template,
                KeyOrigin::Generate(mech.mechanism),
            )?;
        pubkey
            .ensure_ulong(CKA_CLASS, CKO_PUBLIC_KEY)
            .map_err(|_| CKR_TEMPLATE_INCONSISTENT)?;
        pubkey
            .ensure_ulong(CKA_KEY_TYPE, CKK_RSA)
            .map_err(|_| CKR_TEMPLATE_INCONSISTENT)?;

        let bits =
            usize::try_from(pubkey.get_attr_as_ulong(CKA_MODULUS_BITS)?)?;
        let exponent: Vec<u8> = match pubkey.get_attr(CKA_PUBLIC_EXPONENT) {
            Some(a) => a.get_value().clone(),
            None => {
                pubkey.set_attr(Attribute::from_bytes(
                    CKA_PUBLIC_EXPONENT,
                    vec![0x01, 0x00, 0x01],
                ))?;
                pubkey.get_attr_as_bytes(CKA_PUBLIC_EXPONENT)?.clone()
            }
        };

        let mut privkey =
            PRIVATE_KEY_FACTORY.as_key_factory()?.create_key_object(
                prikey_template,
                KeyOrigin::Generate(mech.mechanism),
            )?;
        privkey
            .ensure_ulong(CKA_CLASS, CKO_PRIVATE_KEY)
            .map_err(|_| CKR_TEMPLATE_INCONSISTENT)?;
        privkey
            .ensure_ulong(CKA_KEY_TYPE, CKK_RSA)
            .map_err(|_| CKR_TEMPLATE_INCONSISTENT)?;

        RsaPKCSOperation::generate_keypair(
            exponent,
            bits,
            &mut pubkey,
            &mut privkey,
        )?;

        rsa_check_public_key_info(&mut pubkey)?;
        /* copy the calculated CKA_PUBLIC_KEY_INFO to the private key */
        privkey.ensure_slice(
            CKA_PUBLIC_KEY_INFO,
            pubkey.get_attr_as_bytes(CKA_PUBLIC_KEY_INFO)?,
        )?;

        Ok((pubkey, privkey))
    }

    /// Wraps a key using RSA.
    ///
    /// Checks mechanism flags and key suitability.
    ///
    /// Exports the key-to-be-wrapped using its factory's
    /// `export_for_wrapping`.
    ///
    /// Delegates the actual wrapping operation to [RsaPKCSOperation::wrap].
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
        RsaPKCSOperation::wrap(
            mech,
            wrapping_key,
            key_template.as_key_factory()?.export_for_wrapping(key)?,
            data,
            &self.info(),
        )
    }

    /// Unwraps a key using RSA.
    ///
    /// Checks mechanism flags and key suitability.
    ///
    /// Delegates the actual unwrapping operation to
    /// [RsaPKCSOperation::unwrap] to get the raw key bytes.
    ///
    /// Imports the raw key bytes into a new key object using the target
    /// factory's `import_from_wrapped`.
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
        let keydata =
            RsaPKCSOperation::unwrap(mech, wrapping_key, data, &self.info())?;
        key_template
            .as_key_factory()?
            .import_from_wrapped(keydata, template)
    }

    /// The ciphertext is one RSA block, so its length is the
    /// modulus length.
    fn encapsulate_ciphertext_len(&self, key: &Object) -> Result<usize> {
        if !rsa_encap_mech(self.minfo.mech_type()) {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        key.check_key_ops(CKO_PUBLIC_KEY, CKK_RSA, CKA_ENCAPSULATE)?;
        Ok(key.get_attr_as_bytes(CKA_MODULUS)?.len())
    }

    /// Encapsulates with RSA: a fresh secret key is generated for
    /// the template and encrypted under the public key, exactly as
    /// if it had been wrapped with the same mechanism. Raw RSA
    /// (CKM_RSA_X_509) follows RSASVE instead: the secret is a
    /// random modulus-sized value below the modulus.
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
            || !rsa_encap_mech(mech.mechanism)
        {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        rsa_encap_check_params(mech)?;
        key.check_key_ops(CKO_PUBLIC_KEY, CKK_RSA, CKA_ENCAPSULATE)?;
        let modulus = key.get_attr_as_bytes(CKA_MODULUS)?.clone();
        let max_secret = rsa_encap_max_secret(mech, modulus.len())?;

        let secret_len =
            match template.iter().find(|x| x.type_ == CKA_VALUE_LEN) {
                Some(a) => {
                    let len = usize::try_from(a.to_ulong()?)?;
                    if mech.mechanism == CKM_RSA_X_509 && len != modulus.len() {
                        return Err(CKR_TEMPLATE_INCONSISTENT)?;
                    }
                    if len == 0 || len > max_secret {
                        return Err(CKR_TEMPLATE_INCONSISTENT)?;
                    }
                    len
                }
                None => {
                    if mech.mechanism == CKM_RSA_X_509 {
                        modulus.len()
                    } else {
                        match key_factory
                            .as_secret_key_factory()?
                            .recommend_key_size(max_secret)
                        {
                            Ok(len) => len,
                            Err(_) => return Err(CKR_TEMPLATE_INCONSISTENT)?,
                        }
                    }
                }
            };

        /* Create the output object first so an invalid template
         * fails before a secret is generated */
        let mut obj = key_factory
            .as_key_factory()?
            .create_key_object(template, KeyOrigin::Kem)?;
        key_factory.as_secret_key_factory()?;

        let mut secret = SecVec::sized(secret_len);
        loop {
            CSPRNG.with(|rng| rng.borrow_mut().generate_random(&mut secret))?;
            /* RSASVE picks a value in [0, modulus); the other
             * mechanisms pad, so any secret of this length fits */
            if mech.mechanism != CKM_RSA_X_509
                || secret.as_ref() < modulus.as_slice()
            {
                break;
            }
        }
        /* set_key validates the length for the key type (for
         * example AES only allows 16/24/32) before we encrypt */
        key_factory
            .as_secret_key_factory()?
            .set_key(&mut obj, secret.as_ref().to_vec().into())?;

        if ciphertext.len() < modulus.len() {
            return Err(CKR_BUFFER_TOO_SMALL)?;
        }
        let outlen = RsaPKCSOperation::wrap(
            mech,
            key,
            secret,
            ciphertext,
            &self.info(),
        )?;
        Ok((obj, outlen))
    }

    /// Decapsulates with RSA, exactly equivalent to unwrapping
    /// with the same mechanism, except that the output must be a
    /// secret key. Raw RSA returns the full modulus-sized value.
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
            || !rsa_encap_mech(mech.mechanism)
        {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        rsa_encap_check_params(mech)?;
        key.check_key_ops(CKO_PRIVATE_KEY, CKK_RSA, CKA_DECAPSULATE)?;
        let modulus_len = key.get_attr_as_bytes(CKA_MODULUS)?.len();
        if ciphertext.len() != modulus_len {
            return Err(CKR_WRAPPED_KEY_LEN_RANGE)?;
        }
        if mech.mechanism == CKM_RSA_X_509 {
            if let Some(a) = template.iter().find(|x| x.type_ == CKA_VALUE_LEN)
            {
                if usize::try_from(a.to_ulong()?)? != modulus_len {
                    return Err(CKR_TEMPLATE_INCONSISTENT)?;
                }
            }
        }
        /* The output of decapsulation is a secret key, not an
         * arbitrary unwrapped object */
        key_factory.as_secret_key_factory()?;

        let keydata =
            RsaPKCSOperation::unwrap(mech, key, ciphertext, &self.info())?;
        key_factory
            .as_key_factory()?
            .import_from_wrapped(keydata, template)
    }
}
