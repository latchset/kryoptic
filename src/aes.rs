// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

//! This module implements the PKCS#11 mechanisms for AES as defined in
//! [FIPS 197](https://doi.org/10.6028/NIST.FIPS.197-upd1):
//! _Advanced Encryption Standard (AES)_ and various NIST Special
//! Publications (e.g., [SP 800-38A](https://doi.org/10.6028/NIST.SP.800-38A):
//! _Recommendation for Block Cipher Modes of Operation: Methods and
//! Techniques_, [SP 800-38D](https://doi.org/10.6028/NIST.SP.800-38D):
//! _Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode
//! (GCM) and GMAC_).

use std::fmt::Debug;
use std::sync::LazyLock;

use crate::attribute::Attribute;
use crate::error::Result;
use crate::mechanism::*;
use crate::misc::{bytes_to_slice, SecVec};
use crate::object::*;
use crate::ossl::aes::*;
use crate::pkcs11::*;
use crate::session::OpIntState;

/// Smallest AES Key Size (128 bits)
pub const MIN_AES_SIZE_BYTES: usize = 16; /* 128 bits */
/// Medium AES Key size (192 bits)
pub const MID_AES_SIZE_BYTES: usize = 24; /* 192 bits */
/// Largest AES Key Size (256 bits)
pub const MAX_AES_SIZE_BYTES: usize = 32; /* 256 bits */

const AES_CIPHER_FLAGS: CK_FLAGS =
    CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP | CKF_UNWRAP;

const AES_CIPHER_ONLY: CK_FLAGS = CKF_ENCRYPT | CKF_DECRYPT;

const AES_AEAD_CIPHER_FLAGS: CK_FLAGS = CKF_ENCRYPT
    | CKF_DECRYPT
    | CKF_WRAP
    | CKF_UNWRAP
    | CKF_MESSAGE_ENCRYPT
    | CKF_MESSAGE_DECRYPT
    | CKF_MULTI_MESSAGE;

const AES_MAC_FLAGS: CK_FLAGS = CKF_SIGN | CKF_VERIFY;

#[cfg(feature = "fips")]
const AES_MECHS_LEN: usize = 15;
#[cfg(not(feature = "fips"))]
const AES_MECHS_LEN: usize = 21;
/// Object that holds AES Mechanisms
pub(crate) static AES_MECHS: LazyLock<[Box<dyn Mechanism>; AES_MECHS_LEN]> =
    LazyLock::new(|| {
        [
            Box::new(AesMechanism::new(CKM_AES_ECB, AES_CIPHER_FLAGS)),
            Box::new(AesMechanism::new(CKM_AES_CBC, AES_CIPHER_FLAGS)),
            Box::new(AesMechanism::new(CKM_AES_CBC_PAD, AES_CIPHER_FLAGS)),
            Box::new(AesMechanism::new(CKM_AES_CTR, AES_CIPHER_FLAGS)),
            Box::new(AesMechanism::new(CKM_AES_CTS, AES_CIPHER_FLAGS)),
            Box::new(AesMechanism::new(CKM_AES_KEY_WRAP, AES_CIPHER_FLAGS)),
            Box::new(AesMechanism::new(CKM_AES_KEY_WRAP_KWP, AES_CIPHER_FLAGS)),
            Box::new(AesMechanism::new(
                CKM_AES_KEY_WRAP_PKCS7,
                AES_CIPHER_FLAGS,
            )),
            Box::new(AesMechanism::new(CKM_AES_GCM, AES_AEAD_CIPHER_FLAGS)),
            Box::new(AesMechanism::new(CKM_AES_CCM, AES_AEAD_CIPHER_FLAGS)),
            Box::new(AesMechanism::new(CKM_AES_KEY_GEN, CKF_GENERATE)),
            Box::new(AesMechanism::new(CKM_AES_ECB_ENCRYPT_DATA, CKF_DERIVE)),
            Box::new(AesMechanism::new(CKM_AES_CBC_ENCRYPT_DATA, CKF_DERIVE)),
            Box::new(AesMechanism::new(CKM_AES_CMAC, AES_MAC_FLAGS)),
            Box::new(AesMechanism::new(CKM_AES_CMAC_GENERAL, AES_MAC_FLAGS)),
            #[cfg(not(feature = "fips"))]
            Box::new(AesMechanism::new(CKM_AES_MAC, AES_MAC_FLAGS)),
            #[cfg(not(feature = "fips"))]
            Box::new(AesMechanism::new(CKM_AES_MAC_GENERAL, AES_MAC_FLAGS)),
            #[cfg(not(feature = "fips"))]
            Box::new(AesMechanism::new(CKM_AES_OFB, AES_CIPHER_ONLY)),
            #[cfg(not(feature = "fips"))]
            Box::new(AesMechanism::new(CKM_AES_CFB128, AES_CIPHER_ONLY)),
            #[cfg(not(feature = "fips"))]
            Box::new(AesMechanism::new(CKM_AES_CFB1, AES_CIPHER_ONLY)),
            #[cfg(not(feature = "fips"))]
            Box::new(AesMechanism::new(CKM_AES_CFB8, AES_CIPHER_ONLY)),
        ]
    });

/// The AES Key Factory facility.
static AES_KEY_FACTORY: LazyLock<Box<dyn ObjectFactory>> =
    LazyLock::new(|| Box::new(AesKeyFactory::new()));

/// Registers all implemented AES Mechanisms and Factories
pub fn register(mechs: &mut Mechanisms, ot: &mut ObjectFactories) {
    let kdf_mechs = AesKDFOperation::available_mechanisms();
    for mbox in &(*AES_MECHS) {
        let mtype = (*mbox).mechinfo().mech_type();
        if AesOperation::IMPL_MECHS.contains(&mtype)
            || AesMacOperation::IMPL_MECHS.contains(&mtype)
            || AesCmacOperation::IMPL_MECHS.contains(&mtype)
            || kdf_mechs.contains(&mtype)
        {
            mechs.add_mechanism(mtype, mbox);
        }
    }
    ot.add_factory(
        ObjectType::new(CKO_SECRET_KEY, CKK_AES),
        &(*AES_KEY_FACTORY),
    );
}

/// The AES block size is 128 bits (16 bytes) for all currently implemented
/// variants
pub const AES_BLOCK_SIZE: usize = 16;

pub(crate) fn check_key_len(len: usize) -> Result<()> {
    match len {
        16 | 24 | 32 => Ok(()),
        _ => Err(CKR_KEY_SIZE_RANGE)?,
    }
}

/// Internal interface for other mechanisms that need AES key wrapping
/// as one step of a larger operation (for example the ECDH AES key
/// wrap mechanisms, which derive a temporary AES key and then wrap
/// with it). Callers go through here instead of assuming how AES is
/// implemented, so the AES backend can change without touching them.
///
/// This is a mediated operation: `key` is raw key material created by
/// the caller for this single use, not a token object, so no key
/// usage attributes are checked. The temporary key object built from
/// it never leaves this module and its value is zeroized on drop.
fn temp_key_object(key: SecVec) -> Result<Object> {
    check_key_len(key.len())?;
    let mut obj = Object::new(CKO_SECRET_KEY);
    obj.set_zeroize();
    obj.set_attr(Attribute::from_ulong(CKA_KEY_TYPE, CKK_AES))?;
    obj.set_attr(Attribute::from_sec_bytes(CKA_VALUE, key))?;
    Ok(obj)
}

fn kwp_mechanism() -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP_KWP,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    }
}

/// Wraps `keydata` with the temporary AES `key` using
/// CKM_AES_KEY_WRAP_KWP. An empty `output` queries the required
/// length; a too small one returns CKR_BUFFER_TOO_SMALL with the
/// required length.
pub(crate) fn aes_kwp_wrap(
    key: SecVec,
    keydata: SecVec,
    output: &mut [u8],
) -> Result<usize> {
    AesOperation::wrap(
        &kwp_mechanism(),
        &temp_key_object(key)?,
        keydata,
        output,
    )
}

/// Unwraps `data` with the temporary AES `key` using
/// CKM_AES_KEY_WRAP_KWP. A KWP integrity failure is
/// CKR_WRAPPED_KEY_INVALID and a bad length is
/// CKR_WRAPPED_KEY_LEN_RANGE, as for the mechanism itself.
pub(crate) fn aes_kwp_unwrap(key: SecVec, data: &[u8]) -> Result<SecVec> {
    AesOperation::unwrap(&kwp_mechanism(), &temp_key_object(key)?, data)
}

/// This is a specialized factory for objects of class CKO_SECRET_KEY
/// and CKA_KEY_TYPE of value CKK_AES
///
/// [AES secret key objects](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html#_Toc111203476)
/// (Version 3.1)
///
/// Derives from the generic ObjectFactory, KeyFactory and
/// SecretKeyFactory
///
/// This is used to store the list of attributes allowed for an AES Key object, as well as provide
/// methods for generic manipulation of AES key objects (generation, derivation, wrapping ...)
///

#[derive(Debug)]
pub struct AesKeyFactory {
    data: ObjectFactoryData,
}

impl AesKeyFactory {
    fn new() -> AesKeyFactory {
        let mut factory: AesKeyFactory = AesKeyFactory {
            data: ObjectFactoryData::new(CKO_SECRET_KEY),
        };

        factory.add_common_secret_key_attrs();

        let attributes = factory.data.get_attributes_mut();

        attributes.push(attr_element!(
            CKA_VALUE; OAFlags::Defval | OAFlags::Sensitive
            | OAFlags::RequiredOnCreate | OAFlags::SettableOnlyOnCreate | OAFlags::Unchangeable;
            Attribute::from_bytes; val Vec::new()));
        attributes.push(attr_element!(
            CKA_VALUE_LEN; OAFlags::RequiredOnGenerate | OAFlags::Unchangeable;
            Attribute::from_ulong; val 0));

        factory.data.finalize();

        factory
    }
}

impl ObjectFactory for AesKeyFactory {
    /// Creation of AES keys use the default generic secret creation
    /// code and additionally ensures the key size is one of the AES allowed
    /// sizes (currently 128, 192 or 256 bits).
    fn create(&self, template: &[CK_ATTRIBUTE]) -> Result<Object> {
        let mut obj = self.create_key_object(template, KeyOrigin::Create)?;
        let len = self.get_key_buffer_len(&obj)?;
        check_key_len(len)?;
        obj.ensure_ulong(CKA_VALUE_LEN, CK_ULONG::try_from(len)?)?;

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

    fn as_secret_key_factory(&self) -> Result<&dyn SecretKeyFactory> {
        Ok(self)
    }
}

impl KeyFactory for AesKeyFactory {
    /// The AES derive adds key length checks on top of the generic secret
    /// derive helper
    fn key_derive(
        &self,
        template: &[CK_ATTRIBUTE],
        origin: KeyOrigin,
    ) -> Result<Object> {
        let obj = self.internal_key_derive(template, origin)?;

        let key_len = self.get_key_len(&obj);
        if key_len != 0 {
            if check_key_len(key_len).is_err() {
                return Err(CKR_TEMPLATE_INCONSISTENT)?;
            }
        }
        Ok(obj)
    }

    fn export_for_wrapping(&self, key: &Object) -> Result<SecVec> {
        SecretKeyFactory::default_export_for_wrapping(self, key)
    }

    fn import_from_wrapped(
        &self,
        mut data: SecVec,
        template: &[CK_ATTRIBUTE],
    ) -> Result<Object> {
        /* AES keys can only be 16, 24, 32 bytes long,
         * ensure we allow only these sizes */
        match template.iter().position(|x| x.type_ == CKA_VALUE_LEN) {
            Some(idx) => {
                let len = usize::try_from(template[idx].to_ulong()?)?;
                if data.reduce(len).is_err() {
                    return Err(CKR_KEY_SIZE_RANGE)?;
                }
            }
            None => (),
        }
        check_key_len(data.len())?;
        SecretKeyFactory::default_import_from_wrapped(self, data, template)
    }
}

impl SecretKeyFactory for AesKeyFactory {
    /// Helper to set key that check the key is correctly formed for an
    /// AES key object
    fn set_key(&self, obj: &mut Object, key: SecVec) -> Result<()> {
        let keylen = key.len();
        check_key_len(keylen)?;
        obj.set_attr(Attribute::from_sec_bytes(CKA_VALUE, key))?;
        self.set_key_len(obj, keylen)?;
        Ok(())
    }

    /// AES recommends very specific size preferring the largest key size
    /// first and going down from there
    fn recommend_key_size(&self, max: usize) -> Result<usize> {
        if max >= MAX_AES_SIZE_BYTES {
            Ok(MAX_AES_SIZE_BYTES)
        } else if max > MID_AES_SIZE_BYTES {
            Ok(MID_AES_SIZE_BYTES)
        } else if max > MIN_AES_SIZE_BYTES {
            Ok(MIN_AES_SIZE_BYTES)
        } else {
            Err(CKR_KEY_SIZE_RANGE)?
        }
    }
}

/// The Generic AES Mechanism object
///
/// Implements access to the Mechanisms functions applicable to the AES
/// cryptosystem.
/// The mechanism function can implement a crypto operation directly or return
/// an allocated [AesOperation] object for operations that need to keep data
/// around until they complete.

#[derive(Debug)]
pub(crate) struct AesMechanism {
    minfo: MechanismInfo,
}

impl AesMechanism {
    pub fn new(mech: CK_MECHANISM_TYPE, flags: CK_FLAGS) -> AesMechanism {
        let (min, max, kt) =
            if mech == CKM_AES_XTS || mech == CKM_AES_XTS_KEY_GEN {
                (MIN_AES_SIZE_BYTES * 2, MAX_AES_SIZE_BYTES * 2, CKK_AES_XTS)
            } else {
                (MIN_AES_SIZE_BYTES, MAX_AES_SIZE_BYTES, CKK_AES)
            };
        AesMechanism {
            minfo: MechanismInfo::new(
                mech,
                min,
                max,
                flags,
                KeySizeKind::Bytes,
                Some(kt),
            ),
        }
    }
}

impl Mechanism for AesMechanism {
    fn mechinfo(&self) -> &MechanismInfo {
        &self.minfo
    }

    fn encryption_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn Encryption>> {
        if self.info().flags & CKF_ENCRYPT != CKF_ENCRYPT {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_SECRET_KEY, CKK_AES, CKA_ENCRYPT) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        Ok(Box::new(AesOperation::encrypt_new(mech, key)?))
    }

    fn decryption_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn Decryption>> {
        if self.info().flags & CKF_DECRYPT != CKF_DECRYPT {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_SECRET_KEY, CKK_AES, CKA_DECRYPT) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        Ok(Box::new(AesOperation::decrypt_new(mech, key)?))
    }

    /// Implements the AES Key generation mechanism
    ///
    /// [AES key generation](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html#_Toc111203477)
    /// (Version 3.1)

    fn generate_key(
        &self,
        mech: &CK_MECHANISM,
        template: &[CK_ATTRIBUTE],
        _: &Mechanisms,
        _: &ObjectFactories,
    ) -> Result<Object> {
        if mech.mechanism != CKM_AES_KEY_GEN {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        if self.info().flags & CKF_GENERATE != CKF_GENERATE {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        let mut key = AES_KEY_FACTORY
            .as_key_factory()?
            .create_key_object(template, KeyOrigin::Generate(mech.mechanism))?;
        key.ensure_ulong(CKA_CLASS, CKO_SECRET_KEY)
            .map_err(|_| CKR_TEMPLATE_INCONSISTENT)?;
        key.ensure_ulong(CKA_KEY_TYPE, CKK_AES)
            .map_err(|_| CKR_TEMPLATE_INCONSISTENT)?;

        check_key_len(key.get_attr_as_ulong(CKA_VALUE_LEN)? as usize)?;

        default_secret_key_generate(&mut key)?;
        Ok(key)
    }

    /// Implements the AES Key wrap operation (Wrap)
    ///
    /// [AES Key Wrap](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html#_Toc111203510)
    /// (Version 3.1)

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
        match wrapping_key.check_key_ops(CKO_SECRET_KEY, CKK_AES, CKA_WRAP) {
            Ok(_) => (),
            Err(e) if e.rv() == CKR_KEY_TYPE_INCONSISTENT => {
                return Err(CKR_WRAPPING_KEY_TYPE_INCONSISTENT)?;
            }
            Err(e) => return Err(e),
        }

        AesOperation::wrap(
            mech,
            wrapping_key,
            key_template.as_key_factory()?.export_for_wrapping(key)?,
            data,
        )
    }

    /// Implements the AES Key wrap operation (Unwrap)
    ///
    /// [AES Key Wrap](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html#_Toc111203510)
    /// (Version 3.1)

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
        match wrapping_key.check_key_ops(CKO_SECRET_KEY, CKK_AES, CKA_UNWRAP) {
            Ok(_) => (),
            Err(e) if e.rv() == CKR_KEY_TYPE_INCONSISTENT => {
                return Err(CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT)?;
            }
            Err(e) => return Err(e),
        }

        let keydata = AesOperation::unwrap(mech, wrapping_key, data)?;
        key_template
            .as_key_factory()?
            .import_from_wrapped(keydata, template)
    }

    /// Implements the AES derivation operation
    ///
    /// [Key derivation by data encryption – DES & AES](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html#_Toc111203514)
    /// (Version 3.1)

    fn derive_operation(&self, mech: &CK_MECHANISM) -> Result<Box<dyn Derive>> {
        if self.info().flags & CKF_DERIVE != CKF_DERIVE {
            return Err(CKR_MECHANISM_INVALID)?;
        }

        let kdf = match mech.mechanism {
            CKM_AES_ECB_ENCRYPT_DATA => {
                let params =
                    mech.get_parameters::<CK_KEY_DERIVATION_STRING_DATA>()?;
                AesKDFOperation::aes_ecb_new(params)?
            }
            CKM_AES_CBC_ENCRYPT_DATA => {
                let params =
                    mech.get_parameters::<CK_AES_CBC_ENCRYPT_DATA_PARAMS>()?;
                AesKDFOperation::aes_cbc_new(params)?
            }
            _ => return Err(CKR_MECHANISM_INVALID)?,
        };
        Ok(Box::new(kdf))
    }

    /// Internal interface for MAC operations required by other mechanisms
    fn mac_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
        op_type: CK_FLAGS,
    ) -> Result<Box<dyn Mac>> {
        /* the mechanism advertises only SIGN/VERIFY to the callers
         * DERIVE is a mediated operation so it is not advertised
         * and we do not check it against self.minfo.info nor the key */
        if op_type != CKF_DERIVE {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match mech.mechanism {
            CKM_AES_CMAC | CKM_AES_CMAC_GENERAL => {
                Ok(Box::new(AesCmacOperation::init(mech, key, None)?))
            }
            _ => Err(CKR_MECHANISM_INVALID)?,
        }
    }

    /// Implements AES MAC/CMAC operation (Sign)
    ///
    /// [AES MAC](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html#_Toc111203484)
    /// [AES CMAC](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html#_Toc111203500)
    /// (version 3.1)

    fn sign_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn Sign>> {
        if self.info().flags & CKF_SIGN != CKF_SIGN {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_SECRET_KEY, CKK_AES, CKA_SIGN) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        match mech.mechanism {
            #[cfg(not(feature = "fips"))]
            CKM_AES_MAC | CKM_AES_MAC_GENERAL => {
                Ok(Box::new(AesMacOperation::init(mech, key, None)?))
            }
            CKM_AES_CMAC | CKM_AES_CMAC_GENERAL => {
                Ok(Box::new(AesCmacOperation::init(mech, key, None)?))
            }
            _ => Err(CKR_MECHANISM_INVALID)?,
        }
    }

    /// Implements AES MAC/CMAC operations (Verify)
    ///
    /// [AES MAC](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html#_Toc111203484)
    /// [AES CMAC](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html#_Toc111203500)
    /// (version 3.1)

    fn verify_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn Verify>> {
        if self.info().flags & CKF_VERIFY != CKF_VERIFY {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_SECRET_KEY, CKK_AES, CKA_VERIFY) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        match mech.mechanism {
            #[cfg(not(feature = "fips"))]
            CKM_AES_MAC | CKM_AES_MAC_GENERAL => {
                Ok(Box::new(AesMacOperation::init(mech, key, None)?))
            }
            CKM_AES_CMAC | CKM_AES_CMAC_GENERAL => {
                Ok(Box::new(AesCmacOperation::init(mech, key, None)?))
            }
            _ => Err(CKR_MECHANISM_INVALID)?,
        }
    }

    fn verify_signature_new(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
        signature: &[u8],
    ) -> Result<Box<dyn VerifySignature>> {
        if self.info().flags & CKF_VERIFY != CKF_VERIFY {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_SECRET_KEY, CKK_AES, CKA_VERIFY) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        match mech.mechanism {
            #[cfg(not(feature = "fips"))]
            CKM_AES_MAC | CKM_AES_MAC_GENERAL => {
                Ok(Box::new(AesMacOperation::init(mech, key, Some(signature))?))
            }
            CKM_AES_CMAC | CKM_AES_CMAC_GENERAL => Ok(Box::new(
                AesCmacOperation::init(mech, key, Some(signature))?,
            )),
            _ => Err(CKR_MECHANISM_INVALID)?,
        }
    }

    fn msg_encryption_op(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn MsgEncryption>> {
        if self.info().flags & CKF_MESSAGE_ENCRYPT == 0 {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_SECRET_KEY, CKK_AES, CKA_ENCRYPT) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        Ok(Box::new(AesOperation::msg_encrypt_init(mech, key)?))
    }

    fn msg_decryption_op(
        &self,
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<Box<dyn MsgDecryption>> {
        if self.info().flags & CKF_MESSAGE_DECRYPT == 0 {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        match key.check_key_ops(CKO_SECRET_KEY, CKK_AES, CKA_DECRYPT) {
            Ok(_) => (),
            Err(e) => return Err(e),
        }
        Ok(Box::new(AesOperation::msg_decrypt_init(mech, key)?))
    }
}

/// AES KDF Operation implementation
///
/// An AES Operation specific for Key Derivation that uses the AES cipher
/// with various modes as the PRF to compute a derived key
/// Implements [Derive]

#[derive(Debug)]
struct AesKDFOperation<'a> {
    mech: CK_MECHANISM_TYPE,
    state: OpIntState,
    iv: Vec<u8>,
    data: &'a [u8],
    #[cfg(feature = "fips")]
    fips_approved: Option<bool>,
}

impl AesKDFOperation<'_> {
    /// Helper function to register the AES KDF Mechanisms
    fn available_mechanisms() -> Vec<CK_MECHANISM_TYPE> {
        let mut ret = Vec::<CK_MECHANISM_TYPE>::with_capacity(2);
        if AesOperation::IMPL_MECHS.contains(&CKM_AES_ECB) {
            ret.push(CKM_AES_ECB_ENCRYPT_DATA);
        }
        if AesOperation::IMPL_MECHS.contains(&CKM_AES_CBC) {
            ret.push(CKM_AES_CBC_ENCRYPT_DATA);
        }
        ret
    }

    /// Instantiates a new CKM_AES_ECB based KDF operation
    fn aes_ecb_new<'a>(
        params: CK_KEY_DERIVATION_STRING_DATA,
    ) -> Result<AesKDFOperation<'a>> {
        if params.pData == std::ptr::null_mut()
            || params.ulLen == 0
            || params.ulLen % 16 != 0
        {
            return Err(CKR_MECHANISM_PARAM_INVALID)?;
        }
        Ok(AesKDFOperation {
            mech: CKM_AES_ECB,
            state: OpIntState::Initialized,
            iv: Vec::new(),
            data: bytes_to_slice(params.pData, usize::try_from(params.ulLen)?),
            #[cfg(feature = "fips")]
            fips_approved: None,
        })
    }

    /// Instantiates a new CKM_AES_CBC based KDF operation
    fn aes_cbc_new<'a>(
        params: CK_AES_CBC_ENCRYPT_DATA_PARAMS,
    ) -> Result<AesKDFOperation<'a>> {
        if params.pData == std::ptr::null_mut()
            || params.length == 0
            || params.length % 16 != 0
        {
            return Err(CKR_MECHANISM_PARAM_INVALID)?;
        }
        Ok(AesKDFOperation {
            mech: CKM_AES_CBC,
            state: OpIntState::Initialized,
            /* params is a local copy, so the IV must be copied too */
            iv: params.iv.to_vec(),
            data: bytes_to_slice(params.pData, usize::try_from(params.length)?),
            #[cfg(feature = "fips")]
            fips_approved: None,
        })
    }
}

impl MechOperation for AesKDFOperation<'_> {
    fn mechanism(&self) -> Result<CK_MECHANISM_TYPE> {
        Ok(self.mech)
    }

    fn finalized(&self) -> bool {
        self.state == OpIntState::Finalized
    }
}

impl Derive for AesKDFOperation<'_> {
    /// Derives a Key using the parameters set on the AESKDFOperation object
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
        key.check_key_ops(CKO_SECRET_KEY, CKK_AES, CKA_DERIVE)?;
        /* The derived key is the encryption of the provided data,
         * so it cannot be longer than that data */
        if let Some(idx) =
            template.iter().position(|x| x.type_ == CKA_VALUE_LEN)
        {
            if usize::try_from(template[idx].to_ulong()?)? > self.data.len() {
                return Err(CKR_DATA_LEN_RANGE)?;
            }
        }
        let factory =
            objfactories.get_obj_factory_from_key_template(template)?;
        let mut obj = factory.as_key_factory()?.key_derive(
            template,
            KeyOrigin::Derive(self.mech, key, DerivePolicy::Independent),
        )?;

        let mechanism = CK_MECHANISM {
            mechanism: self.mech,
            pParameter: if self.iv.len() > 0 {
                self.iv.as_ptr() as CK_VOID_PTR
            } else {
                std::ptr::null_mut()
            },
            ulParameterLen: CK_ULONG::try_from(self.iv.len())?,
        };
        let mut op = AesOperation::encrypt_new(&mechanism, key)?;

        let keysize = op.encryption_len(self.data.len(), false)?;

        let mut dkm = SecVec::sized(keysize);
        let outsize = op.encrypt(self.data, dkm.as_mut())?;
        if outsize != keysize {
            return Err(CKR_GENERAL_ERROR)?;
        }

        factory.as_secret_key_factory()?.set_key(&mut obj, dkm)?;

        #[cfg(feature = "fips")]
        {
            self.fips_approved = op.fips_approved();
        }
        Ok(vec![obj])
    }
}
