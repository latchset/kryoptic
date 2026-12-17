// Copyright 2023 - 2024 Simo Sorce, Jakub Jelen
// See LICENSE.txt file for terms

//! This module implements ECDH (Elliptic Curve Diffie-Hellman) key derivation
//! functionalities according to PKCS#11 standards (CKM_ECDH1_DERIVE,
//! CKM_ECDH1_COFACTOR_DERIVE) using the OpenSSL EVP_PKEY_derive API, as well
//! as the ECDH AES key wrap mechanisms (CKM_ECDH_AES_KEY_WRAP,
//! CKM_ECDH_COF_AES_KEY_WRAP and CKM_ECDH_X_AES_KEY_WRAP, PKCS#11 3.2
//! sections 6.3.20 to 6.3.23) built on top of that derivation.

use std::borrow::Cow;

#[cfg(feature = "aes")]
use crate::attribute::Attribute;
#[cfg(feature = "aes")]
use crate::ec::{ec_point_size, get_ec_point_from_obj, get_oid_from_obj};
use crate::error::{Error, Result};
use crate::mechanism::{Derive, MechOperation, Mechanisms};
use crate::misc::{bytes_to_vec, common_derive_key_object, SecVec};
use crate::object::{Object, ObjectFactories};
#[cfg(feature = "aes")]
use crate::ossl::aes::AesOperation;
#[cfg(feature = "aes")]
use crate::ossl::common::get_evp_pkey_type_from_obj;
use crate::ossl::common::{osslctx, privkey_from_object};
use crate::pkcs11::*;
use crate::session::OpIntState;

use ossl::derive::{EcdhDerive, OneStepKdfDerive, X963KdfDerive};
use ossl::digest::DigestAlg;
#[cfg(feature = "aes")]
use ossl::pkey::{EvpPkey, EvpPkeyType, PkeyData};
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
        if params.kdf == CKD_NULL {
            if params.pSharedData != std::ptr::null_mut()
                || params.ulSharedDataLen != 0
            {
                return Err(CKR_MECHANISM_PARAM_INVALID)?;
            }
        }
        if params.pPublicData == std::ptr::null_mut()
            || params.ulPublicDataLen == 0
        {
            return Err(CKR_MECHANISM_PARAM_INVALID)?;
        }
        let shared =
            if !params.pSharedData.is_null() || params.ulSharedDataLen > 0 {
                Some(bytes_to_vec(
                    params.pSharedData,
                    params.ulSharedDataLen as usize,
                ))
            } else {
                None
            };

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
         * including Ed25519 and RSA keys that cannot derive. The cofactor
         * mechanism is not defined for Montgomery keys. */
        let key_type = key.get_attr_as_ulong(CKA_KEY_TYPE)?;
        if key_type != CKK_EC
            && (key_type != CKK_EC_MONTGOMERY || self.mech != CKM_ECDH1_DERIVE)
        {
            return Err(CKR_KEY_TYPE_INCONSISTENT)?;
        }

        let mut pkey = privkey_from_object(key)?;

        let factory =
            objfactories.get_obj_factory_from_key_template(template)?;

        /* the raw ECDH results have length of bit field length */
        let raw_max = (pkey.get_bits()? + 7) / 8;

        let keylen = match template.iter().find(|x| x.type_ == CKA_VALUE_LEN) {
            Some(a) => {
                let value_len = usize::try_from(a.to_ulong()?)?;
                if self.kdf == CKD_NULL && value_len > raw_max {
                    return Err(CKR_TEMPLATE_INCONSISTENT)?;
                }
                value_len
            }
            None => {
                /* X9.63 does not have any maximum size */
                if self.kdf != CKD_NULL {
                    return Err(CKR_TEMPLATE_INCONSISTENT)?;
                }
                match factory
                    .as_secret_key_factory()?
                    .recommend_key_size(raw_max)
                {
                    Ok(len) => len,
                    Err(_) => return Err(CKR_TEMPLATE_INCONSISTENT)?,
                }
            }
        };

        let ec_point = {
            if self.public.len() > (2 * raw_max) + 1 {
                /* try to see if it is a DER encoded point */
                match asn1::parse_single::<&[u8]>(self.public.as_slice()) {
                    Ok(pt) => Cow::Owned(pt.to_vec()),
                    Err(_) => return Err(CKR_MECHANISM_PARAM_INVALID)?,
                }
            } else {
                Cow::Borrowed(&self.public)
            }
        };

        let secret = derive_secret(
            &mut pkey,
            &ec_point,
            self.mech == CKM_ECDH1_COFACTOR_DERIVE,
            self.kdf,
            self.shared.as_deref(),
            keylen,
            key_type,
            CKR_TEMPLATE_INCONSISTENT,
        )?;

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

/// Derives `keylen` bytes of keying material from the private key in
/// `pkey` and the peer public point `peer_point`, applying the EC KDF
/// `kdf` (with optional shared data) exactly as CKM_ECDH1_DERIVE does:
/// with CKD_NULL the raw shared secret is truncated from the leading
/// end, otherwise the X9.63 or SP800-56A one-step KDF output is used.
/// `null_too_short` is the error returned when CKD_NULL cannot provide
/// `keylen` bytes. A peer point OpenSSL cannot import, and a low order
/// Montgomery peer value, are reported as CKR_PUBLIC_KEY_INVALID.
#[allow(clippy::too_many_arguments)]
fn derive_secret(
    pkey: &mut ossl::pkey::EvpPkey,
    peer_point: &[u8],
    cofactor: bool,
    kdf: CK_EC_KDF_TYPE,
    shared: Option<&[u8]>,
    keylen: usize,
    key_type: CK_KEY_TYPE,
    null_too_short: CK_RV,
) -> Result<SecVec> {
    /* the raw ECDH results have length of bit field length */
    let raw_max = (pkey.get_bits()? + 7) / 8;

    let mut ecdh = EcdhDerive::new(osslctx(), pkey)?;
    if cofactor {
        ecdh.set_cofactor_mode(Some(true));
    }

    /* A peer point that OpenSSL cannot import (not on the curve,
     * wrong length, bad compressed encoding) is an invalid public
     * key, not a device failure */
    let mut peer = pkey
        .make_peer(osslctx(), peer_point)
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
            return Err(null_too_short)?;
        }
        /* We need to take the tail of the raw output */
        secret.retain_range((outlen - keylen)..)?;
        Ok(secret)
    } else {
        /* Handle KDFs in token as OpenSSL does not support all cases */
        let digest = kdf_type_to_digest_alg(kdf)?;
        let mut output = SecVec::sized(keylen);

        if kdf_type_is_x963(kdf)? {
            let mut kdf = X963KdfDerive::new(osslctx(), digest)?;
            kdf.set_key(&secret);
            if let Some(ukm) = shared {
                kdf.set_info(ukm);
            }
            kdf.derive(&mut output)?;
        } else {
            let mut kdf = OneStepKdfDerive::new(osslctx(), None, Some(digest))?;
            kdf.set_key(&secret);
            if let Some(ukm) = shared {
                kdf.set_info(ukm);
            }
            kdf.derive(&mut output)?;
        }
        Ok(output)
    }
}

/// Parameters of an ECDH AES key wrap operation, parsed and validated
/// from a CK_ECDH_AES_KEY_WRAP_PARAMS structure (PKCS#11 3.2 6.3.23).
#[cfg(feature = "aes")]
struct WrapParams {
    /// Length of the temporary AES key in bytes (16, 24 or 32).
    aes_len: usize,
    /// EC KDF applied to the shared secret.
    kdf: CK_EC_KDF_TYPE,
    /// Optional shared data for the KDF.
    shared: Option<Vec<u8>>,
}

#[cfg(feature = "aes")]
fn parse_wrap_params(mech: &CK_MECHANISM) -> Result<WrapParams> {
    let params = mech.get_parameters::<CK_ECDH_AES_KEY_WRAP_PARAMS>()?;
    let aes_len = match params.ulAESKeyBits {
        128 => 16,
        192 => 24,
        256 => 32,
        _ => return Err(CKR_MECHANISM_PARAM_INVALID)?,
    };
    if params.kdf == CKD_NULL {
        /* As with CKM_ECDH1_DERIVE, CKD_NULL takes no shared data */
        if !params.pSharedData.is_null() || params.ulSharedDataLen != 0 {
            return Err(CKR_MECHANISM_PARAM_INVALID)?;
        }
    } else {
        /* Reject KDFs the ECDH derivation does not support (for
         * example the BLAKE2B KDFs) up front, instead of after
         * generating the transport key */
        kdf_type_to_digest_alg(params.kdf)?;
        kdf_type_is_x963(params.kdf)?;
    }
    let shared = if params.ulSharedDataLen > 0 {
        if params.pSharedData.is_null() {
            return Err(CKR_MECHANISM_PARAM_INVALID)?;
        }
        Some(bytes_to_vec(
            params.pSharedData,
            usize::try_from(params.ulSharedDataLen)
                .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
        ))
    } else {
        None
    };
    Ok(WrapParams {
        aes_len,
        kdf: params.kdf,
        shared,
    })
}

/// Returns the key types a wrap mechanism accepts for the wrapping
/// (public) or unwrapping (private) key, per PKCS#11 3.2 tables 82,
/// 84 and 86. The deprecated CKM_ECDH_AES_KEY_WRAP accepts both EC
/// and Montgomery keys; its replacements accept one each.
#[cfg(feature = "aes")]
fn wrap_key_types(mech: CK_MECHANISM_TYPE) -> Result<&'static [CK_KEY_TYPE]> {
    Ok(match mech {
        CKM_ECDH_AES_KEY_WRAP => &[CKK_EC, CKK_EC_MONTGOMERY],
        CKM_ECDH_COF_AES_KEY_WRAP => &[CKK_EC],
        CKM_ECDH_X_AES_KEY_WRAP => &[CKK_EC_MONTGOMERY],
        _ => return Err(CKR_MECHANISM_INVALID)?,
    })
}

/// Checks that `key` may be used with the wrap mechanism `mech` for
/// the operation described by `class`/`op` (public key + CKA_WRAP, or
/// private key + CKA_UNWRAP) and returns its key type. A key of the
/// wrong class or type is reported with `type_error`
/// (CKR_WRAPPING_KEY_TYPE_INCONSISTENT or
/// CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT), mirroring the AES wrap
/// mechanisms.
#[cfg(feature = "aes")]
fn check_wrap_key(
    mech: CK_MECHANISM_TYPE,
    key: &Object,
    class: CK_OBJECT_CLASS,
    op: CK_ATTRIBUTE_TYPE,
    type_error: CK_RV,
) -> Result<CK_KEY_TYPE> {
    let key_type = key.get_attr_as_ulong(CKA_KEY_TYPE)?;
    if !wrap_key_types(mech)?.contains(&key_type) {
        return Err(type_error)?;
    }
    match key.check_key_ops(class, key_type, op) {
        Ok(()) => Ok(key_type),
        Err(e) if e.rv() == CKR_KEY_TYPE_INCONSISTENT => Err(type_error)?,
        Err(e) => Err(e),
    }
}

/// Builds the temporary AES key object used for the
/// CKM_AES_KEY_WRAP_KWP step, so the existing AES wrap code (and its
/// error mapping) is reused unchanged. The object never leaves this
/// module and its value is zeroized on drop via SecVec.
#[cfg(feature = "aes")]
fn temp_aes_key(aes_key: SecVec) -> Object {
    let mut obj = Object::new(CKO_SECRET_KEY);
    obj.set_zeroize();
    let _ = obj.set_attr(Attribute::from_ulong(CKA_KEY_TYPE, CKK_AES));
    let _ = obj.set_attr(Attribute::from_sec_bytes(CKA_VALUE, aes_key));
    obj
}

#[cfg(feature = "aes")]
fn kwp_mechanism() -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP_KWP,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    }
}

/// Wraps `keydata` (already exported by the target key factory, for a
/// private key its PKCS#8 PrivateKeyInfo) with the ECDH AES key wrap
/// mechanism in `mech`, using the EC/Montgomery public `wrapping_key`.
///
/// A temporary transport key pair is generated on the wrapping key's
/// curve, the temporary AES key is derived from it and the wrapping
/// key as in CKM_ECDH1_DERIVE (CKM_ECDH1_COFACTOR_DERIVE for
/// CKM_ECDH_COF_AES_KEY_WRAP), and the output is the transport public
/// key material followed by the CKM_AES_KEY_WRAP_KWP wrapped key.
/// The transport material is the DER-encoded OCTET STRING of the
/// ECPoint for CKK_EC keys (PKCS#11 3.2 6.3.21) and the raw RFC 7748
/// public value for CKK_EC_MONTGOMERY keys (6.3.22); the deprecated
/// CKM_ECDH_AES_KEY_WRAP uses the same encodings, which match the
/// CKA_EC_POINT encoding of the respective key type.
///
/// An empty `output` queries the required length; a too small one
/// returns CKR_BUFFER_TOO_SMALL with the required length.
#[cfg(feature = "aes")]
pub fn ecdh_aes_wrap(
    mech: &CK_MECHANISM,
    wrapping_key: &Object,
    keydata: SecVec,
    output: &mut [u8],
) -> Result<usize> {
    let params = parse_wrap_params(mech)?;
    let key_type = check_wrap_key(
        mech.mechanism,
        wrapping_key,
        CKO_PUBLIC_KEY,
        CKA_WRAP,
        CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
    )?;

    let valid_types: &[EvpPkeyType] = match key_type {
        CKK_EC => &[EvpPkeyType::P256, EvpPkeyType::P384, EvpPkeyType::P521],
        _ => &[EvpPkeyType::X25519, EvpPkeyType::X448],
    };
    let pkey_type = get_evp_pkey_type_from_obj(wrapping_key, valid_types)?;

    /* Temporary transport key pair on the same curve */
    let mut transport = EvpPkey::generate(osslctx(), pkey_type)?;
    let mut transport_data = match transport.export_public()? {
        PkeyData::Ecc(ecc) => ecc,
        _ => return Err(CKR_GENERAL_ERROR)?,
    };
    let transport_point = match transport_data.pubkey.take() {
        Some(point) => point,
        None => return Err(CKR_GENERAL_ERROR)?,
    };
    let material = if key_type == CKK_EC {
        asn1::write_single(&transport_point.as_slice())
            .map_err(|_| CKR_GENERAL_ERROR)?
    } else {
        transport_point
    };

    let peer_point = get_ec_point_from_obj(wrapping_key)?;
    let aes_key = derive_secret(
        &mut transport,
        &peer_point,
        mech.mechanism == CKM_ECDH_COF_AES_KEY_WRAP,
        params.kdf,
        params.shared.as_deref(),
        params.aes_len,
        key_type,
        CKR_MECHANISM_PARAM_INVALID,
    )?;

    let temp_key = temp_aes_key(aes_key);
    /* KWP output is the plaintext padded to a multiple of 8 bytes
     * plus one 8 byte semiblock, and at least one AES block */
    let mut wrapped = vec![0u8; keydata.len() + 16];
    let wrapped_len =
        AesOperation::wrap(&kwp_mechanism(), &temp_key, keydata, &mut wrapped)?;

    let needed = material.len() + wrapped_len;
    if output.is_empty() {
        return Ok(needed);
    }
    if output.len() < needed {
        return Err(Error::buf_too_small(needed));
    }
    output[..material.len()].copy_from_slice(&material);
    output[material.len()..needed].copy_from_slice(&wrapped[..wrapped_len]);
    Ok(needed)
}

/// Unwraps `data` produced by [ecdh_aes_wrap] with the EC/Montgomery
/// private `unwrapping_key`, returning the still-encoded target key
/// for the target key factory to import.
///
/// The transport public key material is split off the front of the
/// blob: for CKK_EC keys it is a DER-encoded OCTET STRING, so its
/// length comes from the encoding; for CKK_EC_MONTGOMERY keys it is
/// the raw public value, whose length is fixed by the curve. The
/// deprecated CKM_ECDH_AES_KEY_WRAP additionally accepts a raw
/// (non-DER) ECPoint for CKK_EC keys, as produced by tokens that
/// predate the explicit encoding in PKCS#11 3.2 6.3.21.
///
/// A blob that is too short is CKR_WRAPPED_KEY_LEN_RANGE; a transport
/// point that is not a valid public key for the curve, or a KWP
/// integrity failure, is CKR_WRAPPED_KEY_INVALID.
#[cfg(feature = "aes")]
pub fn ecdh_aes_unwrap(
    mech: &CK_MECHANISM,
    unwrapping_key: &Object,
    data: &[u8],
) -> Result<SecVec> {
    let params = parse_wrap_params(mech)?;
    let key_type = check_wrap_key(
        mech.mechanism,
        unwrapping_key,
        CKO_PRIVATE_KEY,
        CKA_UNWRAP,
        CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT,
    )?;

    /* The KWP wrapped part is at least one AES block and a multiple
     * of 8 bytes */
    let kwp_len_ok = |len: usize| len >= 16 && len % 8 == 0;
    let (peer_point, wrapped): (Vec<u8>, &[u8]) = if key_type == CKK_EC {
        let point_len = ec_point_size(&get_oid_from_obj(unwrapping_key)?)?;
        /* An uncompressed ECPoint is point_len bytes, a compressed
         * one (point_len - 1) / 2 + 1 bytes */
        let point_len_ok =
            |len: usize| len == point_len || len == (point_len - 1) / 2 + 1;
        let mut der_point_ok = false;
        let der = match asn1::strip_tlv(data) {
            Ok((tlv, rest)) => match tlv.parse::<&[u8]>() {
                Ok(point) if point_len_ok(point.len()) => {
                    der_point_ok = true;
                    if kwp_len_ok(rest.len()) {
                        Some((point.to_vec(), rest))
                    } else {
                        None
                    }
                }
                _ => None,
            },
            Err(_) => None,
        };
        match der {
            Some(split) => split,
            /* A raw ECPoint starts with 0x04, like a DER OCTET STRING
             * tag, so it can only be told apart by the point and
             * wrapped lengths not fitting the DER reading above */
            None if mech.mechanism == CKM_ECDH_AES_KEY_WRAP
                && data.len() > point_len
                && kwp_len_ok(data.len() - point_len) =>
            {
                (data[..point_len].to_vec(), &data[point_len..])
            }
            /* A well formed transport point followed by a too
             * short wrapped part is a length error */
            None if der_point_ok || data.len() <= point_len => {
                return Err(CKR_WRAPPED_KEY_LEN_RANGE)?;
            }
            None => return Err(CKR_WRAPPED_KEY_INVALID)?,
        }
    } else {
        let point_len = ec_point_size(&get_oid_from_obj(unwrapping_key)?)?;
        if data.len() <= point_len {
            return Err(CKR_WRAPPED_KEY_LEN_RANGE)?;
        }
        (data[..point_len].to_vec(), &data[point_len..])
    };
    if !kwp_len_ok(wrapped.len()) {
        return Err(CKR_WRAPPED_KEY_LEN_RANGE)?;
    }

    let mut pkey = privkey_from_object(unwrapping_key)?;
    let aes_key = derive_secret(
        &mut pkey,
        &peer_point,
        mech.mechanism == CKM_ECDH_COF_AES_KEY_WRAP,
        params.kdf,
        params.shared.as_deref(),
        params.aes_len,
        key_type,
        CKR_MECHANISM_PARAM_INVALID,
    )
    .map_err(|e| {
        if e.rv() == CKR_PUBLIC_KEY_INVALID {
            Error::ck_rv(CKR_WRAPPED_KEY_INVALID)
        } else {
            e
        }
    })?;

    let temp_key = temp_aes_key(aes_key);
    AesOperation::unwrap(&kwp_mechanism(), &temp_key, wrapped)
}
