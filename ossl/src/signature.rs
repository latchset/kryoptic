// Copyright 2025 Simo Sorce
// See LICENSE.txt file for terms

//! This module provides a coherent abstraction over the several OpenSSL
//! signature apis

use std::ffi::{c_char, c_int, CStr};

use crate::bindings::*;
use crate::digest::{digest_to_string, DigestAlg, OsslDigest};
use crate::pkey::{EvpPkey, EvpPkeyCtx};
use crate::{
    cstr, trace_ossl, Error, ErrorKind, OsslContext, OsslParam,
    OsslParamBuilder,
};

#[cfg(not(feature = "fips"))]
use crate::digest::EvpMdCtx;

#[cfg(feature = "fips")]
use crate::fips::ProviderSignatureCtx;

/// Wrapper around OpenSSL's `EVP_SIGNATURE`, used for ML-DSA and SLH-DSA operations.
#[cfg(ossl_v350)]
struct EvpSignature {
    ptr: *mut EVP_SIGNATURE,
}

#[cfg(ossl_v350)]
impl EvpSignature {
    /// Creates a new `EvpSignature` instance by fetching it by name.
    pub fn new(ctx: &OsslContext, name: &CStr) -> Result<EvpSignature, Error> {
        let ptr: *mut EVP_SIGNATURE = unsafe {
            EVP_SIGNATURE_fetch(
                ctx.ptr(),
                name.as_ptr(),
                ctx.pkey_name_propq_ptr(name),
            )
        };
        if ptr.is_null() {
            trace_ossl!("EVP_SIGNATURE_fetch()");
            return Err(Error::new(ErrorKind::NullPtr));
        }
        Ok(EvpSignature { ptr })
    }

    /// Returns a const pointer to the underlying `EVP_SIGNATURE`.
    #[allow(dead_code)]
    pub fn as_ptr(&self) -> *const EVP_SIGNATURE {
        self.ptr
    }

    /// Returns a mutable pointer to the underlying `EVP_SIGNATURE`.
    pub fn as_mut_ptr(&mut self) -> *mut EVP_SIGNATURE {
        self.ptr
    }
}

#[cfg(ossl_v350)]
impl Drop for EvpSignature {
    fn drop(&mut self) {
        unsafe {
            EVP_SIGNATURE_free(self.ptr);
        }
    }
}

/// Known algorithms selectable for OsslSignature
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SigAlg {
    Ecdsa,
    EcdsaSha1,
    EcdsaSha2_224,
    EcdsaSha2_256,
    EcdsaSha2_384,
    EcdsaSha2_512,
    EcdsaSha3_224,
    EcdsaSha3_256,
    EcdsaSha3_384,
    EcdsaSha3_512,
    Ed25519,
    Ed25519ctx,
    Ed25519ph,
    Ed448,
    Ed448ph,
    Mldsa44,
    Mldsa65,
    Mldsa87,
    Rsa,
    RsaNoPad,
    RsaSha1,
    RsaSha2_224,
    RsaSha2_256,
    RsaSha2_384,
    RsaSha2_512,
    RsaSha3_224,
    RsaSha3_256,
    RsaSha3_384,
    RsaSha3_512,
    RsaPss,
    RsaPssSha1,
    RsaPssSha2_224,
    RsaPssSha2_256,
    RsaPssSha2_384,
    RsaPssSha2_512,
    RsaPssSha3_224,
    RsaPssSha3_256,
    RsaPssSha3_384,
    RsaPssSha3_512,
    /* SLH-DSA */
    SlhdsaSha2_128s,
    SlhdsaShake128s,
    SlhdsaSha2_128f,
    SlhdsaShake128f,
    SlhdsaSha2_192s,
    SlhdsaShake192s,
    SlhdsaSha2_192f,
    SlhdsaShake192f,
    SlhdsaSha2_256s,
    SlhdsaShake256s,
    SlhdsaSha2_256f,
    SlhdsaShake256f,
    #[cfg(feature = "rfc9580")]
    Dsa,
}

/// Helper that indicates if a signature algorithm should use oneshot apis
fn sigalg_is_oneshot(alg: SigAlg) -> bool {
    match alg {
        SigAlg::Ecdsa | SigAlg::Rsa | SigAlg::RsaPss | SigAlg::RsaNoPad => true,
        #[cfg(feature = "rfc9580")]
        SigAlg::Dsa => true,
        _ => false,
    }
}

/// Helper to check if an `EVP_SIGNATURE` can be fetched by name
fn evp_signature_available(
    ctx: &OsslContext,
    name: &CStr,
    propq: *const c_char,
) -> bool {
    let ptr = unsafe {
        ERR_set_mark();
        let p = EVP_SIGNATURE_fetch(ctx.ptr(), name.as_ptr(), propq);
        ERR_pop_to_mark();
        p
    };

    if ptr.is_null() {
        false
    } else {
        unsafe { EVP_SIGNATURE_free(ptr) };
        true
    }
}

/// Helper to check if an `EVP_PKEY` type is available by name
fn evp_pkey_available(
    ctx: &OsslContext,
    name: &CStr,
    propq: *const c_char,
) -> bool {
    let ptr = unsafe {
        ERR_set_mark();
        let p = EVP_PKEY_CTX_new_from_name(ctx.ptr(), name.as_ptr(), propq);
        ERR_pop_to_mark();
        p
    };

    if ptr.is_null() {
        false
    } else {
        unsafe { EVP_PKEY_CTX_free(ptr) };
        true
    }
}

/// Helper that indicates if a signature algorithm is post-quantum and only
/// supports the modern EVP_SIGNATURE message API
fn sigalg_is_pqc(alg: SigAlg) -> bool {
    matches!(
        alg,
        SigAlg::Mldsa44
            | SigAlg::Mldsa65
            | SigAlg::Mldsa87
            | SigAlg::SlhdsaSha2_128s
            | SigAlg::SlhdsaShake128s
            | SigAlg::SlhdsaSha2_128f
            | SigAlg::SlhdsaShake128f
            | SigAlg::SlhdsaSha2_192s
            | SigAlg::SlhdsaShake192s
            | SigAlg::SlhdsaSha2_192f
            | SigAlg::SlhdsaShake192f
            | SigAlg::SlhdsaSha2_256s
            | SigAlg::SlhdsaShake256s
            | SigAlg::SlhdsaSha2_256f
            | SigAlg::SlhdsaShake256f
    )
}

/// Helper that indicates if a signature algorithm should use legacy apis
fn sigalg_uses_legacy_api(ctx: &OsslContext, alg: SigAlg) -> bool {
    if sigalg_is_oneshot(alg) || sigalg_is_pqc(alg) {
        return false;
    }

    match alg {
        /* RSA-PSS with digest always uses legacy APIs */
        SigAlg::RsaPssSha1
        | SigAlg::RsaPssSha2_224
        | SigAlg::RsaPssSha2_256
        | SigAlg::RsaPssSha2_384
        | SigAlg::RsaPssSha2_512
        | SigAlg::RsaPssSha3_224
        | SigAlg::RsaPssSha3_256
        | SigAlg::RsaPssSha3_384
        | SigAlg::RsaPssSha3_512 => return true,
        _ => (),
    }

    if cfg!(ossl_v350) {
        let name = sigalg_to_ossl_name(alg);
        !evp_signature_available(ctx, name, ctx.sigalg_propq_ptr(alg))
    } else {
        true
    }
}

/// Helper that indicates if a signature algorithm supports updates
/// a value of None indicates autodetection should be performed
fn sigalg_supports_updates(alg: SigAlg) -> Option<bool> {
    match alg {
        SigAlg::Ecdsa
        | SigAlg::Ed25519
        | SigAlg::Ed25519ctx
        | SigAlg::Ed25519ph
        | SigAlg::Ed448
        | SigAlg::Ed448ph
        | SigAlg::Rsa
        | SigAlg::RsaPss
        | SigAlg::RsaNoPad => Some(false),
        #[cfg(feature = "rfc9580")]
        SigAlg::Dsa => Some(false),
        SigAlg::Mldsa44 | SigAlg::Mldsa65 | SigAlg::Mldsa87 => None,
        SigAlg::SlhdsaSha2_128s
        | SigAlg::SlhdsaShake128s
        | SigAlg::SlhdsaSha2_128f
        | SigAlg::SlhdsaShake128f
        | SigAlg::SlhdsaSha2_192s
        | SigAlg::SlhdsaShake192s
        | SigAlg::SlhdsaSha2_192f
        | SigAlg::SlhdsaShake192f
        | SigAlg::SlhdsaSha2_256s
        | SigAlg::SlhdsaShake256s
        | SigAlg::SlhdsaSha2_256f
        | SigAlg::SlhdsaShake256f => Some(false),
        _ => Some(true),
    }
}

static ECDSA_NAME: &CStr = c"ECDSA";
static ECDSASHA1_NAME: &CStr = c"ECDSA-SHA1";
static ECDSASHA2_224_NAME: &CStr = c"ECDSA-SHA2-224";
static ECDSASHA2_256_NAME: &CStr = c"ECDSA-SHA2-256";
static ECDSASHA2_384_NAME: &CStr = c"ECDSA-SHA2-384";
static ECDSASHA2_512_NAME: &CStr = c"ECDSA-SHA2-512";
static ECDSASHA3_224_NAME: &CStr = c"ECDSA-SHA3-224";
static ECDSASHA3_256_NAME: &CStr = c"ECDSA-SHA3-256";
static ECDSASHA3_384_NAME: &CStr = c"ECDSA-SHA3-384";
static ECDSASHA3_512_NAME: &CStr = c"ECDSA-SHA3-512";
static ED25519_NAME: &CStr = c"ED25519";
static ED25519CTX_NAME: &CStr = c"ED25519CTX";
static ED25519PH_NAME: &CStr = c"ED25519PH";
static ED448_NAME: &CStr = c"ED448";
static ED448PH_NAME: &CStr = c"ED448PH";
static MLDSA44_NAME: &CStr = c"ML-DSA-44";
static MLDSA65_NAME: &CStr = c"ML-DSA-65";
static MLDSA87_NAME: &CStr = c"ML-DSA-87";
static RSA_NAME: &CStr = c"RSA";
static RSASHA1_NAME: &CStr = c"RSA-SHA1";
static RSASHA2_224_NAME: &CStr = c"RSA-SHA2-224";
static RSASHA2_256_NAME: &CStr = c"RSA-SHA2-256";
static RSASHA2_384_NAME: &CStr = c"RSA-SHA2-384";
static RSASHA2_512_NAME: &CStr = c"RSA-SHA2-512";
static RSASHA3_224_NAME: &CStr = c"RSA-SHA3-224";
static RSASHA3_256_NAME: &CStr = c"RSA-SHA3-256";
static RSASHA3_384_NAME: &CStr = c"RSA-SHA3-384";
static RSASHA3_512_NAME: &CStr = c"RSA-SHA3-512";
static SLHDSASHA2_128F_NAME: &CStr = c"SLH-DSA-SHA2-128f";
static SLHDSASHA2_128S_NAME: &CStr = c"SLH-DSA-SHA2-128s";
static SLHDSASHA2_192F_NAME: &CStr = c"SLH-DSA-SHA2-192f";
static SLHDSASHA2_192S_NAME: &CStr = c"SLH-DSA-SHA2-192s";
static SLHDSASHA2_256F_NAME: &CStr = c"SLH-DSA-SHA2-256f";
static SLHDSASHA2_256S_NAME: &CStr = c"SLH-DSA-SHA2-256s";
static SLHDSASHAKE128F_NAME: &CStr = c"SLH-DSA-SHAKE-128f";
static SLHDSASHAKE128S_NAME: &CStr = c"SLH-DSA-SHAKE-128s";
static SLHDSASHAKE192F_NAME: &CStr = c"SLH-DSA-SHAKE-192f";
static SLHDSASHAKE192S_NAME: &CStr = c"SLH-DSA-SHAKE-192s";
static SLHDSASHAKE256F_NAME: &CStr = c"SLH-DSA-SHAKE-256f";
static SLHDSASHAKE256S_NAME: &CStr = c"SLH-DSA-SHAKE-256s";
#[cfg(feature = "rfc9580")]
static DSA_NAME: &CStr = c"DSA";
/* The following names are not actually recognized by
 * OpenSSL and will cause a fetch error if used, they
 * have been made up for completeness, and debugging */
static RSAPSS_NAME: &CStr = c"RSA-PSS";
static RSAPSSSHA1_NAME: &CStr = c"RSA-PSS-SHA1";
static RSAPSSSHA2_224_NAME: &CStr = c"RSA-PSS-SHA2-224";
static RSAPSSSHA2_256_NAME: &CStr = c"RSA-PSS-SHA2-256";
static RSAPSSSHA2_384_NAME: &CStr = c"RSA-PSS-SHA2-384";
static RSAPSSSHA2_512_NAME: &CStr = c"RSA-PSS-SHA2-512";
static RSAPSSSHA3_224_NAME: &CStr = c"RSA-PSS-SHA3-224";
static RSAPSSSHA3_256_NAME: &CStr = c"RSA-PSS-SHA3-256";
static RSAPSSSHA3_384_NAME: &CStr = c"RSA-PSS-SHA3-384";
static RSAPSSSHA3_512_NAME: &CStr = c"RSA-PSS-SHA3-512";
static RSANOPAD_NAME: &CStr = c"RSA-NO-PAD";

/// Helper to return OpenSSL sigalg name
fn sigalg_to_ossl_name(alg: SigAlg) -> &'static CStr {
    match alg {
        SigAlg::Ecdsa => ECDSA_NAME,
        SigAlg::EcdsaSha1 => ECDSASHA1_NAME,
        SigAlg::EcdsaSha2_224 => ECDSASHA2_224_NAME,
        SigAlg::EcdsaSha2_256 => ECDSASHA2_256_NAME,
        SigAlg::EcdsaSha2_384 => ECDSASHA2_384_NAME,
        SigAlg::EcdsaSha2_512 => ECDSASHA2_512_NAME,
        SigAlg::EcdsaSha3_224 => ECDSASHA3_224_NAME,
        SigAlg::EcdsaSha3_256 => ECDSASHA3_256_NAME,
        SigAlg::EcdsaSha3_384 => ECDSASHA3_384_NAME,
        SigAlg::EcdsaSha3_512 => ECDSASHA3_512_NAME,
        SigAlg::Ed25519 => ED25519_NAME,
        SigAlg::Ed25519ctx => ED25519CTX_NAME,
        SigAlg::Ed25519ph => ED25519PH_NAME,
        SigAlg::Ed448 => ED448_NAME,
        SigAlg::Ed448ph => ED448PH_NAME,
        SigAlg::Mldsa44 => MLDSA44_NAME,
        SigAlg::Mldsa65 => MLDSA65_NAME,
        SigAlg::Mldsa87 => MLDSA87_NAME,
        SigAlg::Rsa => RSA_NAME,
        SigAlg::RsaSha1 => RSASHA1_NAME,
        SigAlg::RsaSha2_224 => RSASHA2_224_NAME,
        SigAlg::RsaSha2_256 => RSASHA2_256_NAME,
        SigAlg::RsaSha2_384 => RSASHA2_384_NAME,
        SigAlg::RsaSha2_512 => RSASHA2_512_NAME,
        SigAlg::RsaSha3_224 => RSASHA3_224_NAME,
        SigAlg::RsaSha3_256 => RSASHA3_256_NAME,
        SigAlg::RsaSha3_384 => RSASHA3_384_NAME,
        SigAlg::RsaSha3_512 => RSASHA3_512_NAME,
        SigAlg::RsaPss => RSAPSS_NAME,
        SigAlg::RsaPssSha1 => RSAPSSSHA1_NAME,
        SigAlg::RsaPssSha2_224 => RSAPSSSHA2_224_NAME,
        SigAlg::RsaPssSha2_256 => RSAPSSSHA2_256_NAME,
        SigAlg::RsaPssSha2_384 => RSAPSSSHA2_384_NAME,
        SigAlg::RsaPssSha2_512 => RSAPSSSHA2_512_NAME,
        SigAlg::RsaPssSha3_224 => RSAPSSSHA3_224_NAME,
        SigAlg::RsaPssSha3_256 => RSAPSSSHA3_256_NAME,
        SigAlg::RsaPssSha3_384 => RSAPSSSHA3_384_NAME,
        SigAlg::RsaPssSha3_512 => RSAPSSSHA3_512_NAME,
        SigAlg::RsaNoPad => RSANOPAD_NAME,
        SigAlg::SlhdsaSha2_128f => SLHDSASHA2_128F_NAME,
        SigAlg::SlhdsaSha2_128s => SLHDSASHA2_128S_NAME,
        SigAlg::SlhdsaSha2_192f => SLHDSASHA2_192F_NAME,
        SigAlg::SlhdsaSha2_192s => SLHDSASHA2_192S_NAME,
        SigAlg::SlhdsaSha2_256f => SLHDSASHA2_256F_NAME,
        SigAlg::SlhdsaSha2_256s => SLHDSASHA2_256S_NAME,
        SigAlg::SlhdsaShake128f => SLHDSASHAKE128F_NAME,
        SigAlg::SlhdsaShake128s => SLHDSASHAKE128S_NAME,
        SigAlg::SlhdsaShake192f => SLHDSASHAKE192F_NAME,
        SigAlg::SlhdsaShake192s => SLHDSASHAKE192S_NAME,
        SigAlg::SlhdsaShake256f => SLHDSASHAKE256F_NAME,
        SigAlg::SlhdsaShake256s => SLHDSASHAKE256S_NAME,
        #[cfg(feature = "rfc9580")]
        SigAlg::Dsa => DSA_NAME,
    }
}

/// Helper to return the OpenSSL EVP_PKEY type name for a SigAlg
fn sigalg_to_pkey_name(alg: SigAlg) -> Option<&'static CStr> {
    match alg {
        SigAlg::Ecdsa
        | SigAlg::EcdsaSha1
        | SigAlg::EcdsaSha2_224
        | SigAlg::EcdsaSha2_256
        | SigAlg::EcdsaSha2_384
        | SigAlg::EcdsaSha2_512
        | SigAlg::EcdsaSha3_224
        | SigAlg::EcdsaSha3_256
        | SigAlg::EcdsaSha3_384
        | SigAlg::EcdsaSha3_512 => Some(c"EC"),
        SigAlg::Ed25519 | SigAlg::Ed25519ctx | SigAlg::Ed25519ph => {
            Some(ED25519_NAME)
        }
        SigAlg::Ed448 | SigAlg::Ed448ph => Some(ED448_NAME),
        SigAlg::Rsa
        | SigAlg::RsaNoPad
        | SigAlg::RsaSha1
        | SigAlg::RsaSha2_224
        | SigAlg::RsaSha2_256
        | SigAlg::RsaSha2_384
        | SigAlg::RsaSha2_512
        | SigAlg::RsaSha3_224
        | SigAlg::RsaSha3_256
        | SigAlg::RsaSha3_384
        | SigAlg::RsaSha3_512
        | SigAlg::RsaPss
        | SigAlg::RsaPssSha1
        | SigAlg::RsaPssSha2_224
        | SigAlg::RsaPssSha2_256
        | SigAlg::RsaPssSha2_384
        | SigAlg::RsaPssSha2_512
        | SigAlg::RsaPssSha3_224
        | SigAlg::RsaPssSha3_256
        | SigAlg::RsaPssSha3_384
        | SigAlg::RsaPssSha3_512 => Some(RSA_NAME),
        #[cfg(feature = "rfc9580")]
        SigAlg::Dsa => Some(DSA_NAME),
        SigAlg::Mldsa44
        | SigAlg::Mldsa65
        | SigAlg::Mldsa87
        | SigAlg::SlhdsaSha2_128s
        | SigAlg::SlhdsaShake128s
        | SigAlg::SlhdsaSha2_128f
        | SigAlg::SlhdsaShake128f
        | SigAlg::SlhdsaSha2_192s
        | SigAlg::SlhdsaShake192s
        | SigAlg::SlhdsaSha2_192f
        | SigAlg::SlhdsaShake192f
        | SigAlg::SlhdsaSha2_256s
        | SigAlg::SlhdsaShake256s
        | SigAlg::SlhdsaSha2_256f
        | SigAlg::SlhdsaShake256f => None,
    }
}

#[cfg(not(ossl_v350))]
fn mldsa_to_evp_type(_alg: SigAlg) -> Result<c_int, Error> {
    Err(Error::new(ErrorKind::BadArg))
}

#[cfg(ossl_v350)]
fn mldsa_to_evp_type(alg: SigAlg) -> Result<c_int, Error> {
    match alg {
        SigAlg::Mldsa44 => Ok(EVP_PKEY_ML_DSA_44 as c_int),
        SigAlg::Mldsa65 => Ok(EVP_PKEY_ML_DSA_65 as c_int),
        SigAlg::Mldsa87 => Ok(EVP_PKEY_ML_DSA_87 as c_int),
        _ => Err(Error::new(ErrorKind::BadArg)),
    }
}

#[cfg(not(ossl_v350))]
fn slhdsa_to_evp_type(_alg: SigAlg) -> Result<c_int, Error> {
    Err(Error::new(ErrorKind::BadArg))
}

#[cfg(ossl_v350)]
fn slhdsa_to_evp_type(alg: SigAlg) -> Result<c_int, Error> {
    match alg {
        SigAlg::SlhdsaSha2_128s => Ok(EVP_PKEY_SLH_DSA_SHA2_128S as c_int),
        SigAlg::SlhdsaShake128s => Ok(EVP_PKEY_SLH_DSA_SHAKE_128S as c_int),
        SigAlg::SlhdsaSha2_128f => Ok(EVP_PKEY_SLH_DSA_SHA2_128F as c_int),
        SigAlg::SlhdsaShake128f => Ok(EVP_PKEY_SLH_DSA_SHAKE_128F as c_int),
        SigAlg::SlhdsaSha2_192s => Ok(EVP_PKEY_SLH_DSA_SHA2_192S as c_int),
        SigAlg::SlhdsaShake192s => Ok(EVP_PKEY_SLH_DSA_SHAKE_192S as c_int),
        SigAlg::SlhdsaSha2_192f => Ok(EVP_PKEY_SLH_DSA_SHA2_192F as c_int),
        SigAlg::SlhdsaShake192f => Ok(EVP_PKEY_SLH_DSA_SHAKE_192F as c_int),
        SigAlg::SlhdsaSha2_256s => Ok(EVP_PKEY_SLH_DSA_SHA2_256S as c_int),
        SigAlg::SlhdsaShake256s => Ok(EVP_PKEY_SLH_DSA_SHAKE_256S as c_int),
        SigAlg::SlhdsaSha2_256f => Ok(EVP_PKEY_SLH_DSA_SHA2_256F as c_int),
        SigAlg::SlhdsaShake256f => Ok(EVP_PKEY_SLH_DSA_SHAKE_256F as c_int),
        _ => Err(Error::new(ErrorKind::BadArg)),
    }
}

/// Helper to map SigAlg to OpenSSL EVP_PKEY type
/// For RsaPss we still return EVP_PKEY_RSA even though EVP_PKEY_RSA_PSS exists
/// because the functions we use this for don't understand the latter and just
/// throw an error.
pub fn sigalg_to_evp_type(alg: SigAlg) -> Result<c_int, Error> {
    match alg {
        SigAlg::Ecdsa
        | SigAlg::EcdsaSha1
        | SigAlg::EcdsaSha2_224
        | SigAlg::EcdsaSha2_256
        | SigAlg::EcdsaSha2_384
        | SigAlg::EcdsaSha2_512
        | SigAlg::EcdsaSha3_224
        | SigAlg::EcdsaSha3_256
        | SigAlg::EcdsaSha3_384
        | SigAlg::EcdsaSha3_512 => Ok(EVP_PKEY_EC as c_int),
        SigAlg::Ed25519 | SigAlg::Ed25519ctx | SigAlg::Ed25519ph => {
            Ok(EVP_PKEY_ED25519 as c_int)
        }
        SigAlg::Ed448 | SigAlg::Ed448ph => Ok(EVP_PKEY_ED448 as c_int),
        SigAlg::Mldsa44 | SigAlg::Mldsa65 | SigAlg::Mldsa87 => {
            mldsa_to_evp_type(alg)
        }
        SigAlg::Rsa
        | SigAlg::RsaNoPad
        | SigAlg::RsaSha1
        | SigAlg::RsaSha2_224
        | SigAlg::RsaSha2_256
        | SigAlg::RsaSha2_384
        | SigAlg::RsaSha2_512
        | SigAlg::RsaSha3_224
        | SigAlg::RsaSha3_256
        | SigAlg::RsaSha3_384
        | SigAlg::RsaSha3_512 => Ok(EVP_PKEY_RSA as c_int),
        SigAlg::RsaPss
        | SigAlg::RsaPssSha1
        | SigAlg::RsaPssSha2_224
        | SigAlg::RsaPssSha2_256
        | SigAlg::RsaPssSha2_384
        | SigAlg::RsaPssSha2_512
        | SigAlg::RsaPssSha3_224
        | SigAlg::RsaPssSha3_256
        | SigAlg::RsaPssSha3_384
        | SigAlg::RsaPssSha3_512 => Ok(EVP_PKEY_RSA as c_int),
        SigAlg::SlhdsaSha2_128s
        | SigAlg::SlhdsaShake128s
        | SigAlg::SlhdsaSha2_128f
        | SigAlg::SlhdsaShake128f
        | SigAlg::SlhdsaSha2_192s
        | SigAlg::SlhdsaShake192s
        | SigAlg::SlhdsaSha2_192f
        | SigAlg::SlhdsaShake192f
        | SigAlg::SlhdsaSha2_256s
        | SigAlg::SlhdsaShake256s
        | SigAlg::SlhdsaSha2_256f
        | SigAlg::SlhdsaShake256f => slhdsa_to_evp_type(alg),
        #[cfg(feature = "rfc9580")]
        SigAlg::Dsa => Ok(EVP_PKEY_DSA as c_int),
    }
}

/// Checks if a signature algorithm is available
pub fn available(ctx: &OsslContext, alg: SigAlg) -> bool {
    if sigalg_is_oneshot(alg) {
        let name = match sigalg_to_pkey_name(alg) {
            Some(n) => n,
            None => return false,
        };
        return evp_pkey_available(ctx, name, ctx.sigalg_propq_ptr(alg));
    }

    if sigalg_is_pqc(alg) {
        let name = sigalg_to_ossl_name(alg);
        return evp_signature_available(ctx, name, ctx.sigalg_propq_ptr(alg));
    }

    if !sigalg_uses_legacy_api(ctx, alg) {
        /* sigalg_uses_legacy_api() already confirmed that the combined
         * EVP_SIGNATURE algorithm is fetchable in this context */
        return true;
    }

    /* Legacy API path: check the key type and associated digest */
    match alg {
        SigAlg::Ed25519ctx | SigAlg::Ed25519ph | SigAlg::Ed448ph => {
            if !cfg!(ossl_v320) {
                return false;
            }
        }
        _ => (),
    }
    let name = match sigalg_to_pkey_name(alg) {
        Some(n) => n,
        None => return false,
    };
    if !evp_pkey_available(ctx, name, ctx.sigalg_propq_ptr(alg)) {
        return false;
    }
    match sigalg_to_digest(alg) {
        Some(digest) => OsslDigest::available(ctx, digest),
        None => true,
    }
}

/// Helper that returns the DigestAlg associated to a sigalg
///
/// note, that this is relevant only for the mechanism using legacy API
fn sigalg_to_digest(alg: SigAlg) -> Option<DigestAlg> {
    match alg {
        SigAlg::EcdsaSha1 | SigAlg::RsaSha1 | SigAlg::RsaPssSha1 => {
            Some(DigestAlg::Sha1)
        }
        SigAlg::EcdsaSha2_224
        | SigAlg::RsaSha2_224
        | SigAlg::RsaPssSha2_224 => Some(DigestAlg::Sha2_224),
        SigAlg::EcdsaSha2_256
        | SigAlg::RsaSha2_256
        | SigAlg::RsaPssSha2_256 => Some(DigestAlg::Sha2_256),
        SigAlg::EcdsaSha2_384
        | SigAlg::RsaSha2_384
        | SigAlg::RsaPssSha2_384 => Some(DigestAlg::Sha2_384),
        SigAlg::EcdsaSha2_512
        | SigAlg::RsaSha2_512
        | SigAlg::RsaPssSha2_512 => Some(DigestAlg::Sha2_512),
        SigAlg::EcdsaSha3_224
        | SigAlg::RsaSha3_224
        | SigAlg::RsaPssSha3_224 => Some(DigestAlg::Sha3_224),
        SigAlg::EcdsaSha3_256
        | SigAlg::RsaSha3_256
        | SigAlg::RsaPssSha3_256 => Some(DigestAlg::Sha3_256),
        SigAlg::EcdsaSha3_384
        | SigAlg::RsaSha3_384
        | SigAlg::RsaPssSha3_384 => Some(DigestAlg::Sha3_384),
        SigAlg::EcdsaSha3_512
        | SigAlg::RsaSha3_512
        | SigAlg::RsaPssSha3_512 => Some(DigestAlg::Sha3_512),
        SigAlg::Mldsa44
        | SigAlg::Mldsa65
        | SigAlg::Mldsa87
        | SigAlg::Ecdsa
        | SigAlg::Ed25519
        | SigAlg::Ed25519ctx
        | SigAlg::Ed25519ph
        | SigAlg::Ed448
        | SigAlg::Ed448ph
        | SigAlg::Rsa
        | SigAlg::RsaPss
        | SigAlg::RsaNoPad
        | SigAlg::SlhdsaSha2_128f
        | SigAlg::SlhdsaSha2_128s
        | SigAlg::SlhdsaSha2_192f
        | SigAlg::SlhdsaSha2_192s
        | SigAlg::SlhdsaSha2_256f
        | SigAlg::SlhdsaSha2_256s
        | SigAlg::SlhdsaShake128f
        | SigAlg::SlhdsaShake128s
        | SigAlg::SlhdsaShake192f
        | SigAlg::SlhdsaShake192s
        | SigAlg::SlhdsaShake256f
        | SigAlg::SlhdsaShake256s => None,
        #[cfg(feature = "rfc9580")]
        SigAlg::Dsa => None,
    }
}

/// Helper that returns the OpenSSL digest name associated to a sigalg
///
/// note, that this is relevant only for the mechanism using legacy API
fn sigalg_to_digest_ptr(alg: SigAlg) -> *const c_char {
    match sigalg_to_digest(alg) {
        Some(d) => digest_to_string(d).as_ptr(),
        None => std::ptr::null(),
    }
}

/// Pss Parameters container
pub struct RsaPssParams {
    pub digest: DigestAlg,
    pub mgf1: DigestAlg,
    pub saltlen: usize,
}

/// Helper to generate OsslParam arrays for initialization
pub fn rsa_sig_params(
    alg: SigAlg,
    pss_params: &Option<RsaPssParams>,
) -> Result<Option<OsslParam<'_>>, Error> {
    match alg {
        SigAlg::RsaNoPad => {
            let mut params_builder = OsslParamBuilder::new();
            params_builder.add_const_c_string(
                cstr!(OSSL_SIGNATURE_PARAM_PAD_MODE),
                cstr!(OSSL_PKEY_RSA_PAD_MODE_NONE),
            )?;
            let params = params_builder.finalize();
            return Ok(Some(params));
        }
        SigAlg::Rsa
        | SigAlg::RsaSha1
        | SigAlg::RsaSha2_224
        | SigAlg::RsaSha2_256
        | SigAlg::RsaSha2_384
        | SigAlg::RsaSha2_512
        | SigAlg::RsaSha3_224
        | SigAlg::RsaSha3_256
        | SigAlg::RsaSha3_384
        | SigAlg::RsaSha3_512 => {
            /* In 3.5.0 there is direct sigalg support for
             * PCKCS1 padding for digest algorithms so no
             * paramters are needed or processed */
            #[cfg(ossl_v350)]
            if alg != SigAlg::Rsa {
                return Ok(None);
            }

            let mut params_builder = OsslParamBuilder::new();
            params_builder.add_const_c_string(
                cstr!(OSSL_SIGNATURE_PARAM_PAD_MODE),
                cstr!(OSSL_PKEY_RSA_PAD_MODE_PKCSV15),
            )?;
            let params = params_builder.finalize();
            return Ok(Some(params));
        }
        SigAlg::RsaPss
        | SigAlg::RsaPssSha1
        | SigAlg::RsaPssSha2_224
        | SigAlg::RsaPssSha2_256
        | SigAlg::RsaPssSha2_384
        | SigAlg::RsaPssSha2_512
        | SigAlg::RsaPssSha3_224
        | SigAlg::RsaPssSha3_256
        | SigAlg::RsaPssSha3_384
        | SigAlg::RsaPssSha3_512 => {
            /* Pss always uses legacy interfaces, so we need
             * all params set up */
            if let Some(pss) = pss_params {
                let mut params_builder = OsslParamBuilder::new();

                params_builder.add_const_c_string(
                    cstr!(OSSL_SIGNATURE_PARAM_PAD_MODE),
                    cstr!(OSSL_PKEY_RSA_PAD_MODE_PSS),
                )?;
                params_builder.add_const_c_string(
                    cstr!(OSSL_SIGNATURE_PARAM_DIGEST),
                    digest_to_string(pss.digest),
                )?;
                params_builder.add_const_c_string(
                    cstr!(OSSL_SIGNATURE_PARAM_MGF1_DIGEST),
                    digest_to_string(pss.mgf1),
                )?;
                params_builder.add_owned_int(
                    cstr!(OSSL_SIGNATURE_PARAM_PSS_SALTLEN),
                    c_int::try_from(pss.saltlen)?,
                )?;
                let params = params_builder.finalize();
                return Ok(Some(params));
            } else {
                return Err(Error::new(ErrorKind::NullPtr));
            }
        }
        _ => Err(Error::new(ErrorKind::WrapperError)),
    }
}

/// Helper to generate OsslParam arrays for Eddsa initialization
#[cfg(ossl_v320)]
pub fn eddsa_params(
    alg: SigAlg,
    context: Option<Vec<u8>>,
) -> Result<Option<OsslParam<'static>>, Error> {
    match alg {
        SigAlg::Ed25519
        | SigAlg::Ed25519ph
        | SigAlg::Ed448
        | SigAlg::Ed448ph
        | SigAlg::Ed25519ctx => (),
        _ => return Err(Error::new(ErrorKind::WrapperError)),
    }

    /* With 3.5.0 we use the sigalg interface so no need
     * for params */
    #[cfg(ossl_v350)]
    if context.is_none() {
        return Ok(None);
    }

    let mut params_builder = OsslParamBuilder::new();

    #[cfg(not(ossl_v350))]
    params_builder.add_const_c_string(
        cstr!(OSSL_SIGNATURE_PARAM_INSTANCE),
        sigalg_to_ossl_name(alg),
    )?;

    if let Some(v) = context {
        params_builder.add_owned_octet_string(
            cstr!(OSSL_SIGNATURE_PARAM_CONTEXT_STRING),
            v,
        )?;
    }

    let params = params_builder.finalize();
    return Ok(Some(params));
}

/// Helper to generate OsslParam arrays for Mldsa initialization
#[cfg(ossl_v350)]
pub fn mldsa_params<'a>(
    raw: bool,
    context: Option<&'a Vec<u8>>,
    deterministic: bool,
) -> Result<Option<OsslParam<'a>>, Error> {
    let mut params_builder = OsslParamBuilder::with_capacity(3);
    if raw {
        params_builder
            .add_owned_int(cstr!(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING), 0)?;
    }
    if let Some(ctx) = context {
        params_builder.add_octet_string(
            cstr!(OSSL_SIGNATURE_PARAM_CONTEXT_STRING),
            ctx,
        )?;
    }
    if deterministic {
        params_builder
            .add_owned_int(cstr!(OSSL_SIGNATURE_PARAM_DETERMINISTIC), 1)?;
    }
    let params = params_builder.finalize();
    return Ok(Some(params));
}

/// Generator for the exact `mu` (μ) value required for ML-DSA signatures
/// according to FIPS 204.
#[cfg(ossl_v350)]
pub struct MuGenerator {
    shake_mu: crate::digest::OsslDigest,
    tr: Vec<u8>,
    context: Option<Vec<u8>>,
}

#[cfg(ossl_v350)]
impl MuGenerator {
    pub fn new(
        libctx: &OsslContext,
        pkey: &EvpPkey,
        context: Option<&[u8]>,
    ) -> Result<Self, Error> {
        if let Some(c) = context {
            if c.len() > 255 {
                return Err(Error::new(ErrorKind::BadArg));
            }
        }

        let pkey_data = pkey.export_public()?;
        let pk_bytes = match pkey_data {
            crate::pkey::PkeyData::Mlkey(mlk) => {
                mlk.pubkey.clone().ok_or(Error::new(ErrorKind::NullPtr))?
            }
            _ => return Err(Error::new(ErrorKind::WrapperError)),
        };

        let mut tr = vec![0u8; 64];
        let mut shake_tr =
            crate::digest::OsslDigest::new(libctx, DigestAlg::Shake256, None)?;
        shake_tr.update(&pk_bytes)?;
        shake_tr.set_xoflen(64)?;
        shake_tr.finalize(&mut tr)?;

        let mut mugen = MuGenerator {
            shake_mu: crate::digest::OsslDigest::new(
                libctx,
                DigestAlg::Shake256,
                None,
            )?,
            tr,
            context: context.map(|c| c.to_vec()),
        };
        mugen._init()?;
        Ok(mugen)
    }

    fn _init(&mut self) -> Result<(), Error> {
        self.shake_mu.update(&self.tr)?;

        let ctx_len = match &self.context {
            Some(c) => c.len() as u8,
            None => 0,
        };

        let mut m_prime = Vec::with_capacity(2 + ctx_len as usize);
        m_prime.push(0x00);
        m_prime.push(ctx_len);
        if let Some(c) = &self.context {
            m_prime.extend_from_slice(c);
        }
        self.shake_mu.update(&m_prime)?;

        Ok(())
    }

    pub fn reinit(&mut self) -> Result<(), Error> {
        self.shake_mu.reset(None)?;
        self._init()
    }

    pub fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.shake_mu.update(data)
    }

    pub fn finalize(
        &mut self,
        data: Option<&[u8]>,
        out_mu: &mut [u8],
    ) -> Result<(), Error> {
        if out_mu.len() != 64 {
            return Err(Error::new(ErrorKind::BadArg));
        }
        if let Some(d) = data {
            self.shake_mu.update(d)?;
        }
        self.shake_mu.set_xoflen(64)?;
        self.shake_mu.finalize(out_mu)?;
        Ok(())
    }
}

/// Helper to generate OsslParam arrays for Mldsa initialization with mu.
/// When this helper is used, the signature will only be one shot and only a
/// properly calculated MU buffer (which must be exactly 64 bytes in length)
/// can be used as data for the sign()/verify() calls.
#[cfg(ossl_v350)]
pub fn mldsa_with_mu<'a>(
    context: Option<&'a Vec<u8>>,
    deterministic: bool,
) -> Result<Option<OsslParam<'a>>, Error> {
    let mut params_builder = OsslParamBuilder::with_capacity(3);
    params_builder.add_owned_int(cstr!(OSSL_SIGNATURE_PARAM_MU), 1)?;
    if let Some(ctx) = context {
        params_builder.add_octet_string(
            cstr!(OSSL_SIGNATURE_PARAM_CONTEXT_STRING),
            ctx,
        )?;
    }
    if deterministic {
        params_builder
            .add_owned_int(cstr!(OSSL_SIGNATURE_PARAM_DETERMINISTIC), 1)?;
    }
    let params = params_builder.finalize();
    return Ok(Some(params));
}

/// Helper to generate OsslParam arrays for SLH-DSA initialization
/// FIXME: The same as mldsa_params?
#[cfg(ossl_v350)]
pub fn slhdsa_params<'a>(
    raw: bool,
    context: Option<&'a Vec<u8>>,
    deterministic: bool,
) -> Result<Option<OsslParam<'a>>, Error> {
    let mut params_builder = OsslParamBuilder::with_capacity(3);
    if raw {
        params_builder
            .add_owned_int(cstr!(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING), 0)?;
    }
    if let Some(ctx) = context {
        params_builder.add_octet_string(
            cstr!(OSSL_SIGNATURE_PARAM_CONTEXT_STRING),
            ctx,
        )?;
    }
    if deterministic {
        params_builder
            .add_owned_int(cstr!(OSSL_SIGNATURE_PARAM_DETERMINISTIC), 1)?;
    }
    let params = params_builder.finalize();
    return Ok(Some(params));
}

/// Ensures parameters required by the legacy `EVP_DigestSign`/`Verify`
/// interface are present when taking the legacy path.
///
/// On OpenSSL 3.5+, `eddsa_params()` and `rsa_sig_params()` omit parameters
/// that are implicit in the modern `EVP_SIGNATURE` message API. If a runtime
/// provider lacks the combined `EVP_SIGNATURE` algorithm and we fall back to
/// the legacy API, inject the missing parameter here so the legacy provider
/// selects the intended variant or padding mode.
fn legacy_sig_params<'a>(
    alg: SigAlg,
    params: Option<&'a OsslParam<'a>>,
) -> Result<Option<OsslParam<'a>>, Error> {
    match alg {
        #[cfg(ossl_v320)]
        SigAlg::Ed25519
        | SigAlg::Ed25519ctx
        | SigAlg::Ed25519ph
        | SigAlg::Ed448
        | SigAlg::Ed448ph => {
            let instance_key = cstr!(OSSL_SIGNATURE_PARAM_INSTANCE);
            let has_instance = match params {
                Some(p) => p.has_param(instance_key)?,
                None => false,
            };
            if !has_instance {
                let mut builder = OsslParamBuilder::new();
                if let Some(p) = params {
                    builder.copy_params_from_ptr(p.as_ptr())?;
                }
                builder.add_const_c_string(
                    instance_key,
                    sigalg_to_ossl_name(alg),
                )?;
                return Ok(Some(builder.finalize()));
            }
        }
        SigAlg::RsaSha1
        | SigAlg::RsaSha2_224
        | SigAlg::RsaSha2_256
        | SigAlg::RsaSha2_384
        | SigAlg::RsaSha2_512
        | SigAlg::RsaSha3_224
        | SigAlg::RsaSha3_256
        | SigAlg::RsaSha3_384
        | SigAlg::RsaSha3_512 => {
            let pad_key = cstr!(OSSL_SIGNATURE_PARAM_PAD_MODE);
            let has_pad = match params {
                Some(p) => p.has_param(pad_key)?,
                None => false,
            };
            if !has_pad {
                let mut builder = OsslParamBuilder::new();
                if let Some(p) = params {
                    builder.copy_params_from_ptr(p.as_ptr())?;
                }
                builder.add_const_c_string(
                    pad_key,
                    cstr!(OSSL_PKEY_RSA_PAD_MODE_PKCSV15),
                )?;
                return Ok(Some(builder.finalize()));
            }
        }
        _ => (),
    }

    Ok(None)
}

/// Maximum buffer size for accumulating data when emulating multi-part
/// operations for OpenSSL versions that only support one-shot operations.
const MAX_BUFFER_LEN: usize = 1024 * 1024;

/// Operation type for OsslSignature
#[derive(Debug, PartialEq)]
pub enum SigOp {
    Sign,
    Verify,
}

/// Higher level wrapper for signature operations with OpenSSL
#[derive(Debug)]
pub struct OsslSignature {
    /// The underlying OpenSSL EVP PKEY context.
    pkey_ctx: EvpPkeyCtx,
    /// The requested operation type
    op: SigOp,
    /// The MD Ctx for cases when the old EVP_Digest interfaces need to be used
    #[cfg(not(feature = "fips"))]
    legacy_ctx: Option<EvpMdCtx>,
    #[cfg(feature = "fips")]
    legacy_ctx: Option<ProviderSignatureCtx>,
    /// Flag indicating if the current OpenSSL version supports multi-part
    /// updates.
    supports_updates: bool,
    /// Buffer to accumulate data for multi-part emulation if needed.
    data: Option<Vec<u8>>,
    /// Stored signature for VerifySignature operations if updates aren't
    /// supported by the OpenSSL provider.
    signature: Option<Vec<u8>>,
}

impl OsslSignature {
    /// Creates a new message sign/verify context.
    pub fn new(
        libctx: &OsslContext,
        op: SigOp,
        alg: SigAlg,
        key: &EvpPkey,
        params: Option<&OsslParam>,
    ) -> Result<OsslSignature, Error> {
        let mut ctx = OsslSignature {
            pkey_ctx: key.new_ctx(libctx)?,
            op: op,
            legacy_ctx: None,
            supports_updates: false,
            data: None,
            signature: None,
        };

        if sigalg_is_oneshot(alg) {
            /* Single shot algorithms must always use EVP_PKEY_..._init */
            let ret = unsafe {
                match ctx.op {
                    SigOp::Sign => {
                        EVP_PKEY_sign_init(ctx.pkey_ctx.as_mut_ptr())
                    }
                    SigOp::Verify => {
                        EVP_PKEY_verify_init(ctx.pkey_ctx.as_mut_ptr())
                    }
                }
            };
            if ret != 1 {
                match ctx.op {
                    SigOp::Sign => {
                        trace_ossl!("EVP_PKEY_sign_init()");
                    }
                    SigOp::Verify => {
                        trace_ossl!("EVP_PKEY_verify_init()");
                    }
                }
                return Err(Error::new(ErrorKind::OsslError));
            }
            if let Some(p) = params {
                let ret = unsafe {
                    EVP_PKEY_CTX_set_params(
                        ctx.pkey_ctx.as_mut_ptr(),
                        p.as_ptr(),
                    )
                };
                if ret != 1 {
                    trace_ossl!("EVP_PKEY_CTX_set_params()");
                    return Err(Error::new(ErrorKind::OsslError));
                }
            }
            return Ok(ctx);
        }

        if sigalg_uses_legacy_api(libctx, alg) {
            let legacy_params = legacy_sig_params(alg, params)?;
            let params_ptr = match (&legacy_params, params) {
                (Some(p), _) => p.as_ptr(),
                (None, Some(p)) => p.as_ptr(),
                (None, None) => std::ptr::null(),
            };
            let digest_ptr = sigalg_to_digest_ptr(alg);
            #[cfg(not(feature = "fips"))]
            {
                let mut lctx = EvpMdCtx::new()?;
                unsafe {
                    EVP_MD_CTX_set_pkey_ctx(
                        lctx.as_mut_ptr(),
                        ctx.pkey_ctx.as_mut_ptr(),
                    )
                }
                let ret = unsafe {
                    match ctx.op {
                        SigOp::Sign => EVP_DigestSignInit_ex(
                            lctx.as_mut_ptr(),
                            std::ptr::null_mut(),
                            digest_ptr,
                            libctx.ptr(),
                            libctx.propq_ptr(),
                            key.as_ptr() as *mut EVP_PKEY,
                            params_ptr,
                        ),
                        SigOp::Verify => EVP_DigestVerifyInit_ex(
                            lctx.as_mut_ptr(),
                            std::ptr::null_mut(),
                            digest_ptr,
                            libctx.ptr(),
                            libctx.propq_ptr(),
                            key.as_ptr() as *mut EVP_PKEY,
                            params_ptr,
                        ),
                    }
                };
                if ret != 1 {
                    match ctx.op {
                        SigOp::Sign => {
                            trace_ossl!("EVP_DigestSignInit_ex()");
                        }
                        SigOp::Verify => {
                            trace_ossl!("EVP_DigestVerifyInit_ex()");
                        }
                    }
                    return Err(Error::new(ErrorKind::OsslError));
                }
                ctx.legacy_ctx = Some(lctx);
            }
            #[cfg(feature = "fips")]
            {
                let mut lctx = ProviderSignatureCtx::new(libctx, alg)?;
                match ctx.op {
                    SigOp::Sign => {
                        lctx.digest_sign_init(digest_ptr, key, params_ptr)?
                    }
                    SigOp::Verify => {
                        lctx.digest_verify_init(digest_ptr, key, params_ptr)?
                    }
                }
                ctx.legacy_ctx = Some(lctx);
            }
            ctx.supports_updates = match sigalg_supports_updates(alg) {
                Some(b) => b,
                None => false,
            };
            return Ok(ctx);
        }

        #[cfg(ossl_v350)]
        {
            let mut sig = EvpSignature::new(libctx, sigalg_to_ossl_name(alg))?;
            let params_ptr = match params {
                Some(p) => p.as_ptr(),
                None => std::ptr::null(),
            };
            let ret = unsafe {
                match ctx.op {
                    SigOp::Sign => EVP_PKEY_sign_message_init(
                        ctx.pkey_ctx.as_mut_ptr(),
                        sig.as_mut_ptr(),
                        params_ptr,
                    ),
                    SigOp::Verify => EVP_PKEY_verify_message_init(
                        ctx.pkey_ctx.as_mut_ptr(),
                        sig.as_mut_ptr(),
                        params_ptr,
                    ),
                }
            };
            if ret != 1 {
                match ctx.op {
                    SigOp::Sign => {
                        trace_ossl!("EVP_PKEY_sign_message_init()");
                    }
                    SigOp::Verify => {
                        trace_ossl!("EVP_PKEY_verify_message_init()");
                    }
                }
                return Err(Error::new(ErrorKind::OsslError));
            }
            ctx.supports_updates = match sigalg_supports_updates(alg) {
                Some(true) => true,
                Some(false) => false,
                None => {
                    /* OpenSSL 3.5 implements only one shot ML-DSA,
                     * while later implementations can deal with
                     * update()/final() operations. Probe here, and
                     * set up a backup buffer if update()s are not
                     * supported.
                     */
                    let ret = unsafe {
                        /* avoid errors from propagating unnecessarily */
                        ERR_set_mark();
                        let r = match ctx.op {
                            SigOp::Sign => EVP_PKEY_sign_message_update(
                                ctx.pkey_ctx.as_mut_ptr(),
                                std::ptr::null(),
                                0,
                            ),
                            SigOp::Verify => EVP_PKEY_verify_message_update(
                                ctx.pkey_ctx.as_mut_ptr(),
                                std::ptr::null(),
                                0,
                            ),
                        };
                        /* we unconditionally pop to the error mark so no
                         * error are left on the stack as this is just a test */
                        ERR_pop_to_mark();
                        r
                    };
                    if ret == 1 {
                        true
                    } else {
                        trace_ossl!("update() not supported, fallback enabled");
                        false
                    }
                }
            };
            return Ok(ctx);
        }

        #[cfg(not(ossl_v350))]
        Err(Error::new(ErrorKind::WrapperError))
    }

    /// Accumulates data when native update is not available
    fn store_data(&mut self, data: &[u8]) -> Result<(), Error> {
        match &mut self.data {
            Some(buffer) => {
                if buffer.len() + data.len() > MAX_BUFFER_LEN {
                    return Err(Error::new(ErrorKind::BufferSize));
                }
                buffer.extend_from_slice(data);
            }
            None => {
                if data.len() > MAX_BUFFER_LEN {
                    return Err(Error::new(ErrorKind::BufferSize));
                }
                self.data = Some(data.to_vec());
            }
        }

        Ok(())
    }

    /// One shot signature, takes data and a buffer where to store
    /// the signature. The signature buffer must have enough space
    /// to receive the signature. On success the siganture length is
    /// returned.
    pub fn sign(
        &mut self,
        data: &[u8],
        signature: Option<&mut [u8]>,
    ) -> Result<usize, Error> {
        if self.op != SigOp::Sign {
            return Err(Error::new(ErrorKind::WrapperError));
        }
        let mut siglen = match &signature {
            Some(sig) => sig.len(),
            None => 0,
        };
        let siglen_ptr: *mut usize = &mut siglen;

        /* check siglen buffer is large enough */
        if let Some(ctx) = &mut self.legacy_ctx {
            #[cfg(not(feature = "fips"))]
            {
                let ret = unsafe {
                    EVP_DigestSign(
                        ctx.as_mut_ptr(),
                        std::ptr::null_mut(),
                        siglen_ptr,
                        data.as_ptr(),
                        data.len(),
                    )
                };
                if ret != 1 {
                    trace_ossl!("EVP_DigestSign()");
                    return Err(Error::new(ErrorKind::OsslError));
                }
            }
            #[cfg(feature = "fips")]
            {
                siglen = ctx.digest_sign(None, data)?;
            }
        } else {
            let ret = unsafe {
                EVP_PKEY_sign(
                    self.pkey_ctx.as_mut_ptr(),
                    std::ptr::null_mut(),
                    siglen_ptr,
                    data.as_ptr(),
                    data.len(),
                )
            };
            if ret != 1 {
                trace_ossl!("EVP_PKEY_sign()");
                return Err(Error::new(ErrorKind::OsslError));
            }
        }

        if let Some(sig) = signature {
            if siglen > sig.len() {
                return Err(Error::new(ErrorKind::BufferSize));
            }

            if let Some(ctx) = &mut self.legacy_ctx {
                #[cfg(not(feature = "fips"))]
                {
                    let ret = unsafe {
                        EVP_DigestSign(
                            ctx.as_mut_ptr(),
                            sig.as_mut_ptr(),
                            siglen_ptr,
                            data.as_ptr(),
                            data.len(),
                        )
                    };
                    if ret != 1 {
                        trace_ossl!("EVP_DigestSign()");
                        return Err(Error::new(ErrorKind::OsslError));
                    }
                }
                #[cfg(feature = "fips")]
                {
                    siglen = ctx.digest_sign(Some(sig), data)?;
                }
            } else {
                let ret = unsafe {
                    EVP_PKEY_sign(
                        self.pkey_ctx.as_mut_ptr(),
                        sig.as_mut_ptr(),
                        siglen_ptr,
                        data.as_ptr(),
                        data.len(),
                    )
                };
                if ret != 1 {
                    trace_ossl!("EVP_PKEY_sign()");
                    return Err(Error::new(ErrorKind::OsslError));
                }
            }
        }

        Ok(siglen)
    }

    /// One shot verification function
    pub fn verify(
        &mut self,
        data: &[u8],
        signature: Option<&[u8]>,
    ) -> Result<(), Error> {
        if self.op != SigOp::Verify {
            return Err(Error::new(ErrorKind::WrapperError));
        }
        let sig = match &signature {
            Some(s) => s,
            None => match &self.signature {
                Some(v) => v.as_slice(),
                None => return Err(Error::new(ErrorKind::WrapperError)),
            },
        };
        if let Some(ctx) = &mut self.legacy_ctx {
            #[cfg(not(feature = "fips"))]
            {
                let ret = unsafe {
                    EVP_DigestVerify(
                        ctx.as_mut_ptr(),
                        sig.as_ptr(),
                        sig.len(),
                        data.as_ptr(),
                        data.len(),
                    )
                };
                if ret != 1 {
                    trace_ossl!("EVP_DigestVerify()");
                    // EVP_DigestVerify(): 1 = valid signature, 0 = the
                    // signature does not verify (not an error condition),
                    // < 0 = the verification operation itself failed.
                    return Err(Error::new(if ret == 0 {
                        ErrorKind::VerifyFailed
                    } else {
                        ErrorKind::OsslError
                    }));
                }
            }
            #[cfg(feature = "fips")]
            {
                ctx.digest_verify(sig, data)?;
            }
        } else {
            let ret = unsafe {
                EVP_PKEY_verify(
                    self.pkey_ctx.as_mut_ptr(),
                    sig.as_ptr(),
                    sig.len(),
                    data.as_ptr(),
                    data.len(),
                )
            };
            if ret != 1 {
                trace_ossl!("EVP_PKEY_verify()");
                // EVP_PKEY_verify(): 1 = valid signature, 0 = the signature
                // does not verify (not an error condition), < 0 = the
                // verification operation itself failed.
                return Err(Error::new(if ret == 0 {
                    ErrorKind::VerifyFailed
                } else {
                    ErrorKind::OsslError
                }));
            }
        }
        Ok(())
    }

    /// Feeds data to the message sign provider
    pub fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        if !self.supports_updates {
            return self.store_data(data);
        }

        if let Some(ctx) = &mut self.legacy_ctx {
            #[cfg(not(feature = "fips"))]
            {
                let ret = match self.op {
                    SigOp::Sign => unsafe {
                        EVP_DigestSignUpdate(
                            ctx.as_mut_ptr(),
                            data.as_ptr() as *const std::ffi::c_void,
                            data.len(),
                        )
                    },
                    SigOp::Verify => unsafe {
                        EVP_DigestVerifyUpdate(
                            ctx.as_mut_ptr(),
                            data.as_ptr() as *const std::ffi::c_void,
                            data.len(),
                        )
                    },
                };
                if ret != 1 {
                    match self.op {
                        SigOp::Sign => {
                            trace_ossl!("EVP_DigestSignUpdate()");
                        }
                        SigOp::Verify => {
                            trace_ossl!("EVP_DigestVerifyUpdate()");
                        }
                    }
                    return Err(Error::new(ErrorKind::OsslError));
                }
            }
            #[cfg(feature = "fips")]
            match self.op {
                SigOp::Sign => ctx.digest_sign_update(data)?,
                SigOp::Verify => ctx.digest_verify_update(data)?,
            }

            return Ok(());
        }

        #[cfg(ossl_v350)]
        {
            let ret = match self.op {
                SigOp::Sign => unsafe {
                    EVP_PKEY_sign_message_update(
                        self.pkey_ctx.as_mut_ptr(),
                        data.as_ptr(),
                        data.len(),
                    )
                },
                SigOp::Verify => unsafe {
                    EVP_PKEY_verify_message_update(
                        self.pkey_ctx.as_mut_ptr(),
                        data.as_ptr(),
                        data.len(),
                    )
                },
            };
            if ret != 1 {
                match self.op {
                    SigOp::Sign => {
                        trace_ossl!("EVP_PKEY_sign_mesage_update()");
                    }
                    SigOp::Verify => {
                        trace_ossl!("EVP_PKEY_verify_message_update()");
                    }
                }
                return Err(Error::new(ErrorKind::OsslError));
            }

            return Ok(());
        }

        #[cfg(not(ossl_v350))]
        Err(Error::new(ErrorKind::WrapperError))
    }

    /// Finalizes data and generates signature
    pub fn sign_final(&mut self, signature: &mut [u8]) -> Result<usize, Error> {
        if self.op != SigOp::Sign {
            return Err(Error::new(ErrorKind::WrapperError));
        }
        if !self.supports_updates {
            let buffer = self.data.take().unwrap_or_default();
            return self.sign(buffer.as_slice(), Some(signature));
        }

        if let Some(ctx) = &mut self.legacy_ctx {
            #[cfg(not(feature = "fips"))]
            {
                let mut siglen = signature.len();
                let siglen_ptr: *mut usize = &mut siglen;

                let ret = unsafe {
                    EVP_DigestSignFinal(
                        ctx.as_mut_ptr(),
                        signature.as_mut_ptr(),
                        siglen_ptr,
                    )
                };
                if ret != 1 {
                    trace_ossl!("EVP_DigestSignFinal()");
                    return Err(Error::new(ErrorKind::OsslError));
                }
                return Ok(siglen);
            }
            #[cfg(feature = "fips")]
            return ctx.digest_sign_final(signature);
        }

        #[cfg(ossl_v350)]
        {
            let mut siglen = signature.len();
            let siglen_ptr: *mut usize = &mut siglen;

            let ret = unsafe {
                EVP_PKEY_sign_message_final(
                    self.pkey_ctx.as_mut_ptr(),
                    signature.as_mut_ptr(),
                    siglen_ptr,
                )
            };
            if ret != 1 {
                trace_ossl!("EVP_PKEY_sign_mesage_final()");
                return Err(Error::new(ErrorKind::OsslError));
            }

            return Ok(siglen);
        }

        #[cfg(not(ossl_v350))]
        Err(Error::new(ErrorKind::WrapperError))
    }

    /// Sets the signature for a VerifySignature operation.
    /// If the OpenSSL backend supports setting it early (via
    /// `EVP_PKEY_CTX_set_signature`), it does so; otherwise, it stores the
    /// signature internally for later use.
    pub fn set_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        if self.op != SigOp::Verify {
            return Err(Error::new(ErrorKind::WrapperError));
        }
        if self.legacy_ctx.is_some() || !self.supports_updates {
            self.signature = Some(signature.to_vec());
            return Ok(());
        }

        #[cfg(ossl_v350)]
        {
            let ret = unsafe {
                EVP_PKEY_CTX_set_signature(
                    self.pkey_ctx.as_mut_ptr(),
                    signature.as_ptr(),
                    signature.len(),
                )
            };
            if ret != 1 {
                trace_ossl!("EVP_PKEY_CTX_set_signature()");
                return Err(Error::new(ErrorKind::OsslError));
            }

            Ok(())
        }
        #[cfg(not(ossl_v350))]
        {
            trace_ossl!("unsupported");
            return Err(Error::new(ErrorKind::WrapperError));
        }
    }

    /// Finalizes data and verifies signature
    pub fn verify_final(
        &mut self,
        signature: Option<&[u8]>,
    ) -> Result<(), Error> {
        if self.op != SigOp::Verify {
            return Err(Error::new(ErrorKind::WrapperError));
        }
        if !self.supports_updates {
            let buffer = self.data.take().unwrap_or_default();
            return self.verify(buffer.as_slice(), signature);
        }

        if let Some(ctx) = &mut self.legacy_ctx {
            let sig = match &signature {
                Some(s) => s,
                None => match &self.signature {
                    Some(v) => v.as_slice(),
                    None => return Err(Error::new(ErrorKind::NullPtr)),
                },
            };
            #[cfg(not(feature = "fips"))]
            {
                let ret = unsafe {
                    EVP_DigestVerifyFinal(
                        ctx.as_mut_ptr(),
                        sig.as_ptr(),
                        sig.len(),
                    )
                };
                if ret != 1 {
                    trace_ossl!("EVP_DigestVerifyFinal()");
                    // EVP_DigestVerifyFinal(): 1 = valid signature, 0 = the
                    // signature does not verify (not an error condition),
                    // < 0 = the verification operation itself failed.
                    return Err(Error::new(if ret == 0 {
                        ErrorKind::VerifyFailed
                    } else {
                        ErrorKind::OsslError
                    }));
                } else {
                    return Ok(());
                }
            }
            #[cfg(feature = "fips")]
            return ctx.digest_verify_final(sig);
        }

        #[cfg(ossl_v350)]
        {
            match signature {
                Some(sig) => {
                    self.set_signature(sig)?;
                }
                None => (),
            }

            let ret = unsafe {
                EVP_PKEY_verify_message_final(self.pkey_ctx.as_mut_ptr())
            };
            if ret != 1 {
                trace_ossl!("EVP_PKEY_verify_message_final()");
                // EVP_PKEY_verify_message_final(): 1 = valid signature,
                // 0 = the signature does not verify (not an error
                // condition), < 0 = the verification operation itself
                // failed.
                return Err(Error::new(if ret == 0 {
                    ErrorKind::VerifyFailed
                } else {
                    ErrorKind::OsslError
                }));
            }

            return Ok(());
        }

        #[cfg(not(ossl_v350))]
        Err(Error::new(ErrorKind::WrapperError))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(feature = "fips"))]
    use super::{
        available, legacy_sig_params, rsa_sig_params, sigalg_uses_legacy_api,
        SigAlg,
    };

    #[cfg(not(feature = "fips"))]
    #[test]
    fn test_sigalg_available_and_legacy() {
        let ctx = crate::OsslContext::new_lib_ctx_checked().unwrap();
        unsafe { crate::bindings::ERR_clear_error() };

        assert!(available(&ctx, SigAlg::Ecdsa));
        assert!(available(&ctx, SigAlg::EcdsaSha2_256));
        assert!(available(&ctx, SigAlg::Rsa));
        assert!(available(&ctx, SigAlg::RsaNoPad));
        assert!(available(&ctx, SigAlg::RsaPss));
        assert!(available(&ctx, SigAlg::RsaSha2_256));
        assert!(available(&ctx, SigAlg::RsaPssSha2_256));
        assert!(available(&ctx, SigAlg::Ed25519));
        assert!(available(&ctx, SigAlg::Ed448));

        assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::Ecdsa));
        assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::Rsa));
        assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::RsaNoPad));
        assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::RsaPss));
        assert!(sigalg_uses_legacy_api(&ctx, SigAlg::RsaPssSha2_256));
        assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::Mldsa44));

        #[cfg(ossl_v350)]
        {
            assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::EcdsaSha2_256));
            assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::RsaSha2_256));
            assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::Ed25519));
            assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::Ed25519ctx));
            assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::Ed25519ph));
            assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::Ed448));
            assert!(!sigalg_uses_legacy_api(&ctx, SigAlg::Ed448ph));
            assert!(available(&ctx, SigAlg::Ed25519ctx));
            assert!(available(&ctx, SigAlg::Ed25519ph));
            assert!(available(&ctx, SigAlg::Ed448ph));
            assert!(available(&ctx, SigAlg::Mldsa44));
            assert!(available(&ctx, SigAlg::SlhdsaSha2_128s));
        }

        #[cfg(not(ossl_v350))]
        {
            assert!(sigalg_uses_legacy_api(&ctx, SigAlg::EcdsaSha2_256));
            assert!(sigalg_uses_legacy_api(&ctx, SigAlg::RsaSha2_256));
            assert!(sigalg_uses_legacy_api(&ctx, SigAlg::Ed25519));
            assert!(!available(&ctx, SigAlg::Mldsa44));
            assert!(!available(&ctx, SigAlg::SlhdsaSha2_128s));
        }

        assert_eq!(unsafe { crate::bindings::ERR_get_error() }, 0);

        let null_ctx = crate::OsslContext::new_lib_ctx_checked().unwrap();
        let null_prov = unsafe {
            crate::bindings::OSSL_PROVIDER_load(
                null_ctx.ptr(),
                c"null".as_ptr(),
            )
        };
        if !null_prov.is_null() {
            assert!(sigalg_uses_legacy_api(&null_ctx, SigAlg::EcdsaSha2_256));
            assert!(sigalg_uses_legacy_api(&null_ctx, SigAlg::RsaSha2_256));
            assert!(sigalg_uses_legacy_api(&null_ctx, SigAlg::Ed25519));
            assert!(!sigalg_uses_legacy_api(&null_ctx, SigAlg::Mldsa44));
            assert!(!available(&null_ctx, SigAlg::Ecdsa));
            assert!(!available(&null_ctx, SigAlg::EcdsaSha2_256));
            assert!(!available(&null_ctx, SigAlg::Rsa));
            assert!(!available(&null_ctx, SigAlg::RsaNoPad));
            assert!(!available(&null_ctx, SigAlg::RsaPss));
            assert!(!available(&null_ctx, SigAlg::RsaSha2_256));
            assert!(!available(&null_ctx, SigAlg::RsaPssSha2_256));
            assert!(!available(&null_ctx, SigAlg::Ed25519));
            assert!(!available(&null_ctx, SigAlg::Mldsa44));
            assert_eq!(unsafe { crate::bindings::ERR_get_error() }, 0);
            unsafe { crate::bindings::OSSL_PROVIDER_unload(null_prov) };
        }
    }

    #[cfg(not(feature = "fips"))]
    #[test]
    fn test_legacy_sig_params() {
        use crate::bindings::{
            OSSL_PKEY_RSA_PAD_MODE_PKCSV15, OSSL_SIGNATURE_PARAM_PAD_MODE,
        };
        use crate::cstr;

        /* RSA with digest: on 3.5+, rsa_sig_params() returns None, so
         * legacy_sig_params() injects PKCS#1 v1.5 pad-mode; if already
         * present, legacy_sig_params() is a no-op. */
        let rsa_p = rsa_sig_params(SigAlg::RsaSha2_256, &None).unwrap();
        let legacy_rsa =
            legacy_sig_params(SigAlg::RsaSha2_256, rsa_p.as_ref()).unwrap();
        #[cfg(ossl_v350)]
        {
            let p = legacy_rsa.expect("expected injected RSA pad-mode");
            assert_eq!(
                p.get_utf8_string(cstr!(OSSL_SIGNATURE_PARAM_PAD_MODE))
                    .unwrap(),
                cstr!(OSSL_PKEY_RSA_PAD_MODE_PKCSV15)
            );
            assert!(legacy_sig_params(SigAlg::RsaSha2_256, Some(&p))
                .unwrap()
                .is_none());
        }
        #[cfg(not(ossl_v350))]
        assert!(legacy_rsa.is_none());

        /* ECDSA needs no extra legacy params */
        assert!(legacy_sig_params(SigAlg::EcdsaSha2_256, None)
            .unwrap()
            .is_none());

        /* EdDSA: ensure instance is injected on legacy fallback while
         * preserving any context-string already in params. */
        #[cfg(ossl_v320)]
        {
            use super::eddsa_params;
            use crate::bindings::{
                OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                OSSL_SIGNATURE_PARAM_INSTANCE,
            };

            let ph_p = eddsa_params(SigAlg::Ed25519ph, None).unwrap();
            let legacy_ph =
                legacy_sig_params(SigAlg::Ed25519ph, ph_p.as_ref()).unwrap();
            #[cfg(ossl_v350)]
            {
                let p =
                    legacy_ph.expect("expected injected Ed25519ph instance");
                assert_eq!(
                    p.get_utf8_string(cstr!(OSSL_SIGNATURE_PARAM_INSTANCE))
                        .unwrap(),
                    c"ED25519PH"
                );
                assert!(legacy_sig_params(SigAlg::Ed25519ph, Some(&p))
                    .unwrap()
                    .is_none());
            }
            #[cfg(not(ossl_v350))]
            assert!(legacy_ph.is_none());

            let ctx_bytes = b"test-ctx".to_vec();
            let ctx_p =
                eddsa_params(SigAlg::Ed25519ctx, Some(ctx_bytes.clone()))
                    .unwrap();
            let legacy_ctx =
                legacy_sig_params(SigAlg::Ed25519ctx, ctx_p.as_ref()).unwrap();
            #[cfg(ossl_v350)]
            {
                let p =
                    legacy_ctx.expect("expected injected Ed25519ctx instance");
                assert_eq!(
                    p.get_utf8_string(cstr!(OSSL_SIGNATURE_PARAM_INSTANCE))
                        .unwrap(),
                    c"ED25519CTX"
                );
                assert_eq!(
                    p.get_octet_string(cstr!(
                        OSSL_SIGNATURE_PARAM_CONTEXT_STRING
                    ))
                    .unwrap(),
                    ctx_bytes.as_slice()
                );
            }
            #[cfg(not(ossl_v350))]
            assert!(legacy_ctx.is_none());
        }
    }
}
