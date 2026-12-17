// Copyright 2023 - 2024 Simo Sorce, Jakub Jelen
// See LICENSE.txt file for terms

//! This module implements ECDH (Elliptic Curve Diffie-Hellman) key derivation
//! functionalities according to PKCS#11 standards (CKM_ECDH1_DERIVE,
//! CKM_ECDH1_COFACTOR_DERIVE) using the OpenSSL EVP_PKEY_derive API.

use std::borrow::Cow;

use crate::error::{Error, Result};
use crate::mechanism::{Derive, MechOperation, Mechanisms};
use crate::misc::{bytes_to_vec, common_derive_key_object, SecVec};
use crate::object::{Object, ObjectFactories, ObjectFactory};
use crate::ossl::common::{osslctx, privkey_from_object, pubkey_from_object};
use crate::pkcs11::*;
use crate::session::OpIntState;

use ossl::derive::{EcdhDerive, OneStepKdfDerive, X963KdfDerive};
use ossl::digest::DigestAlg;
use ossl::pkey::{EvpPkey, PkeyData};
use ossl::ErrorKind;

/// Maps a PKCS#11 EC KDF type (`CK_EC_KDF_TYPE`) to the corresponding
/// ossl DigestAlg
fn kdf_type_to_digest_alg(mech: CK_EC_KDF_TYPE) -> Result<DigestAlg> {
    Ok(match mech {
        #[cfg(not(feature = "no_sha1"))]
        CKD_SHA1_KDF | CKD_SHA1_KDF_SP800 => DigestAlg::Sha1,
        CKD_SHA224_KDF | CKD_SHA224_KDF_SP800 => DigestAlg::Sha2_224,
        CKD_SHA256_KDF | CKD_SHA256_KDF_SP800 => DigestAlg::Sha2_256,
        CKD_SHA384_KDF | CKD_SHA384_KDF_SP800 => DigestAlg::Sha2_384,
        CKD_SHA512_KDF | CKD_SHA512_KDF_SP800 => DigestAlg::Sha2_512,
        CKD_SHA3_224_KDF | CKD_SHA3_224_KDF_SP800 => DigestAlg::Sha3_224,
        CKD_SHA3_256_KDF | CKD_SHA3_256_KDF_SP800 => DigestAlg::Sha3_256,
        CKD_SHA3_384_KDF | CKD_SHA3_384_KDF_SP800 => DigestAlg::Sha3_384,
        CKD_SHA3_512_KDF | CKD_SHA3_512_KDF_SP800 => DigestAlg::Sha3_512,
        _ => return Err(CKR_MECHANISM_PARAM_INVALID)?,
    })
}

fn kdf_type_is_x963(mech: CK_EC_KDF_TYPE) -> Result<bool> {
    Ok(match mech {
        CKD_SHA1_KDF | CKD_SHA224_KDF | CKD_SHA256_KDF | CKD_SHA384_KDF
        | CKD_SHA512_KDF | CKD_SHA3_224_KDF | CKD_SHA3_256_KDF
        | CKD_SHA3_384_KDF | CKD_SHA3_512_KDF => true,
        CKD_SHA1_KDF_SP800
        | CKD_SHA224_KDF_SP800
        | CKD_SHA256_KDF_SP800
        | CKD_SHA384_KDF_SP800
        | CKD_SHA512_KDF_SP800
        | CKD_SHA3_224_KDF_SP800
        | CKD_SHA3_256_KDF_SP800
        | CKD_SHA3_384_KDF_SP800
        | CKD_SHA3_512_KDF_SP800 => false,
        _ => return Err(CKR_MECHANISM_PARAM_INVALID)?,
    })
}

/// Validates the shared-data rules of CK_ECDH1_DERIVE_PARAMS and
/// extracts the optional shared data. The public-data rules differ
/// between C_DeriveKey (peer point required) and the encapsulation
/// functions (peer point must be absent), so callers check those.
fn shared_data_from_params(
    params: &CK_ECDH1_DERIVE_PARAMS,
) -> Result<Option<Vec<u8>>> {
    if params.kdf == CKD_NULL
        && (!params.pSharedData.is_null() || params.ulSharedDataLen != 0)
    {
        return Err(CKR_MECHANISM_PARAM_INVALID)?;
    }
    if params.kdf != CKD_NULL {
        /* Reject unknown KDFs here instead of after the ECDH operation */
        kdf_type_to_digest_alg(params.kdf)?;
        kdf_type_is_x963(params.kdf)?;
    }
    if params.pSharedData.is_null() && params.ulSharedDataLen != 0 {
        return Err(CKR_MECHANISM_PARAM_INVALID)?;
    }
    Ok(if params.ulSharedDataLen > 0 {
        Some(bytes_to_vec(
            params.pSharedData,
            params.ulSharedDataLen as usize,
        ))
    } else {
        None
    })
}

/// Checks that a key type can be used with an ECDH mechanism.
/// The cofactor mechanism is not defined for Montgomery keys.
fn check_ecdh_key_type(
    mech: CK_MECHANISM_TYPE,
    key_type: CK_KEY_TYPE,
) -> Result<()> {
    if key_type != CKK_EC
        && (key_type != CKK_EC_MONTGOMERY || mech != CKM_ECDH1_DERIVE)
    {
        return Err(CKR_KEY_TYPE_INCONSISTENT)?;
    }
    Ok(())
}

/// Runs ECDH between the private key in `pkey` and the peer public
/// point, applies the KDF from the mechanism parameters and returns
/// the secret sized for the output key template. This is the common
/// core of C_DeriveKey, C_EncapsulateKey (ephemeral private key) and
/// C_DecapsulateKey (ciphertext as peer point).
#[allow(clippy::too_many_arguments)]
fn derive_secret(
    mech: CK_MECHANISM_TYPE,
    kdf: CK_EC_KDF_TYPE,
    shared: &Option<Vec<u8>>,
    key_type: CK_KEY_TYPE,
    pkey: &mut EvpPkey,
    public: &[u8],
    template: &[CK_ATTRIBUTE],
    factory: &Box<dyn ObjectFactory>,
) -> Result<SecVec> {
    check_ecdh_key_type(mech, key_type)?;

    let mut ecdh = EcdhDerive::new(osslctx(), pkey)?;
    if mech == CKM_ECDH1_COFACTOR_DERIVE {
        ecdh.set_cofactor_mode(Some(true));
    }

    /* the raw ECDH results have length of bit field length */
    let raw_max = (pkey.get_bits()? + 7) / 8;

    let keylen = match template.iter().find(|x| x.type_ == CKA_VALUE_LEN) {
        Some(a) => {
            let value_len = usize::try_from(a.to_ulong()?)?;
            if kdf == CKD_NULL && value_len > raw_max {
                return Err(CKR_TEMPLATE_INCONSISTENT)?;
            }
            value_len
        }
        None => {
            /* X9.63 does not have any maximum size */
            if kdf != CKD_NULL {
                return Err(CKR_TEMPLATE_INCONSISTENT)?;
            }
            match factory.as_secret_key_factory()?.recommend_key_size(raw_max) {
                Ok(len) => len,
                Err(_) => return Err(CKR_TEMPLATE_INCONSISTENT)?,
            }
        }
    };

    let ec_point = {
        if public.len() > (2 * raw_max) + 1 {
            /* try to see if it is a DER encoded point */
            match asn1::parse_single::<&[u8]>(public) {
                Ok(pt) => Cow::Owned(pt.to_vec()),
                Err(_) => return Err(CKR_MECHANISM_PARAM_INVALID)?,
            }
        } else {
            Cow::Borrowed(public)
        }
    };

    /* A peer point that OpenSSL cannot import (not on the curve,
     * wrong length, bad compressed encoding) is an invalid public
     * key, not a device failure */
    let mut peer = pkey
        .make_peer(osslctx(), &ec_point)
        .map_err(|_| CKR_PUBLIC_KEY_INVALID)?;

    let mut secret = SecVec::sized(raw_max);
    let outlen = ecdh.derive(&mut peer, &mut secret).map_err(|e| {
        /* A plain ECDH derivation sets no parameters, imports the peer
         * with the type of the key and has an output buffer of the key
         * size. With X25519 and X448 the only failure left is the one
         * of ossl_ecx_compute_key(), which refuses an all zero shared
         * secret and that is caused only by a low order peer value
         * (RFC 7748 6.1). */
        if key_type == CKK_EC_MONTGOMERY && e.kind() == ErrorKind::OsslError {
            Error::ck_rv(CKR_PUBLIC_KEY_INVALID)
        } else {
            Error::from(e)
        }
    })?;
    secret.reduce(outlen)?;

    if kdf == CKD_NULL {
        if outlen < keylen {
            return Err(CKR_TEMPLATE_INCONSISTENT)?;
        }
        /* We need to take the tail of the raw output */
        secret.retain_range((outlen - keylen)..)?;
        Ok(secret)
    } else {
        /* Handle KDFs in token as OpenSSL does not support all cases */
        let digest = kdf_type_to_digest_alg(kdf)?;
        let mut output = SecVec::sized(keylen);

        if kdf_type_is_x963(kdf)? {
            let mut kdfop = X963KdfDerive::new(osslctx(), digest)?;
            kdfop.set_key(&secret);
            if let Some(ukm) = shared {
                kdfop.set_info(ukm.as_slice());
            }
            kdfop.derive(&mut output)?;
        } else {
            let mut kdfop =
                OneStepKdfDerive::new(osslctx(), None, Some(digest))?;
            kdfop.set_key(&secret);
            if let Some(ukm) = shared {
                kdfop.set_info(ukm.as_slice());
            }
            kdfop.derive(&mut output)?;
        }
        Ok(output)
    }
}

fn public_point(pkey: &EvpPkey) -> Result<Vec<u8>> {
    match pkey.export_public()? {
        PkeyData::Ecc(mut e) => match e.pubkey.take() {
            Some(point) => Ok(point),
            None => Err(CKR_DEVICE_ERROR)?,
        },
        _ => Err(CKR_KEY_TYPE_INCONSISTENT)?,
    }
}

/// Encapsulation for CKM_ECDH1_DERIVE / CKM_ECDH1_COFACTOR_DERIVE
/// (PKCS#11 3.2 sections 6.3.17 and 6.3.18): generate an ephemeral
/// key pair on the recipient's curve, derive the secret from the
/// ephemeral private key and the recipient public key, and return
/// the ephemeral public point as the ciphertext. The point uses the
/// raw encoding a C_DeriveKey peer point uses (uncompressed for
/// Weierstrass curves, little endian for Montgomery curves).
pub fn encapsulate(
    mech: CK_MECHANISM_TYPE,
    params: CK_ECDH1_DERIVE_PARAMS,
    key: &Object,
    template: &[CK_ATTRIBUTE],
    factory: &Box<dyn ObjectFactory>,
) -> Result<(SecVec, Vec<u8>)> {
    let shared = shared_data_from_params(&params)?;
    if !params.pPublicData.is_null() || params.ulPublicDataLen != 0 {
        return Err(CKR_MECHANISM_PARAM_INVALID)?;
    }
    let key_type = key.get_attr_as_ulong(CKA_KEY_TYPE)?;
    check_ecdh_key_type(mech, key_type)?;

    let recipient = pubkey_from_object(key)?;
    let recipient_point = public_point(&recipient)?;
    let mut ephemeral = EvpPkey::generate(osslctx(), recipient.get_type()?)?;
    let ciphertext = public_point(&ephemeral)?;
    let secret = derive_secret(
        mech,
        params.kdf,
        &shared,
        key_type,
        &mut ephemeral,
        &recipient_point,
        template,
        factory,
    )?;
    Ok((secret, ciphertext))
}

/// Decapsulation for CKM_ECDH1_DERIVE / CKM_ECDH1_COFACTOR_DERIVE:
/// the ciphertext is the ephemeral public point, so this is the
/// ECDH derivation between the private key and that point.
pub fn decapsulate(
    mech: CK_MECHANISM_TYPE,
    params: CK_ECDH1_DERIVE_PARAMS,
    key: &Object,
    ciphertext: &[u8],
    template: &[CK_ATTRIBUTE],
    factory: &Box<dyn ObjectFactory>,
) -> Result<SecVec> {
    let shared = shared_data_from_params(&params)?;
    if !params.pPublicData.is_null() || params.ulPublicDataLen != 0 {
        return Err(CKR_MECHANISM_PARAM_INVALID)?;
    }
    if ciphertext.is_empty() {
        return Err(CKR_WRAPPED_KEY_LEN_RANGE)?;
    }
    let key_type = key.get_attr_as_ulong(CKA_KEY_TYPE)?;
    check_ecdh_key_type(mech, key_type)?;
    let mut pkey = privkey_from_object(key)?;
    derive_secret(
        mech, params.kdf, &shared, key_type, &mut pkey, ciphertext, template,
        factory,
    )
}

/// Represents an active ECDH key derivation operation.
#[derive(Debug)]
pub struct ECDHOperation {
    /// The specific ECDH mechanism type (e.g., CKM_ECDH1_DERIVE).
    mech: CK_MECHANISM_TYPE,
    /// The Key Derivation Function to apply (e.g., CKD_NULL, CKD_SHA256_KDF).
    kdf: CK_EC_KDF_TYPE,
    /// Peer's public key point data.
    public: Vec<u8>,
    /// Optional shared data for the KDF.
    shared: Option<Vec<u8>>,
    /// Enum indicating the internal operation state.
    state: OpIntState,
}

impl ECDHOperation {
    /// Creates a new `ECDHOperation` instance.
    ///
    /// Parses the `CK_ECDH1_DERIVE_PARAMS` from the mechanism, validates them,
    /// and stores the necessary parameters.
    pub fn derive_new<'a>(
        mechanism: CK_MECHANISM_TYPE,
        params: CK_ECDH1_DERIVE_PARAMS,
    ) -> Result<ECDHOperation> {
        let shared = shared_data_from_params(&params)?;
        if params.pPublicData == std::ptr::null_mut()
            || params.ulPublicDataLen == 0
        {
            return Err(CKR_MECHANISM_PARAM_INVALID)?;
        }

        Ok(ECDHOperation {
            state: OpIntState::Initialized,
            mech: mechanism,
            kdf: params.kdf,
            shared: shared,
            public: bytes_to_vec(
                params.pPublicData,
                params.ulPublicDataLen as usize,
            ),
        })
    }
}

impl MechOperation for ECDHOperation {
    fn mechanism(&self) -> Result<CK_MECHANISM_TYPE> {
        Ok(self.mech)
    }

    fn finalized(&self) -> bool {
        self.state == OpIntState::Finalized
    }
}

impl Derive for ECDHOperation {
    /// Performs the ECDH key derivation.
    ///
    /// Sets up the OpenSSL derivation context using the local private `key`,
    /// imports the peer's public key point (`self.public`), performs the ECDH
    /// derivation (potentially using cofactor mode), applies the specified KDF
    /// (`self.kdf`) if needed, and creates the derived key object using the
    /// template.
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

        /* privkey_from_object() imports any private key OpenSSL knows,
         * including Ed25519 and RSA keys that cannot derive */
        let key_type = key.get_attr_as_ulong(CKA_KEY_TYPE)?;
        check_ecdh_key_type(self.mech, key_type)?;

        let factory =
            objfactories.get_obj_factory_from_key_template(template)?;
        let mut pkey = privkey_from_object(key)?;
        let secret = derive_secret(
            self.mech,
            self.kdf,
            &self.shared,
            key_type,
            &mut pkey,
            &self.public,
            template,
            factory,
        )?;
        let keylen = secret.len();

        let (mut obj, _) = common_derive_key_object(
            self.mech,
            key,
            template,
            objfactories,
            keylen,
        )?;
        factory.as_secret_key_factory()?.set_key(&mut obj, secret)?;
        Ok(vec![obj])
    }
}
