// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

#[cfg(feature = "aes")]
mod aes;

#[cfg(feature = "chacha20")]
mod chacha20;

#[cfg(feature = "ecc")]
mod ec;

#[cfg(feature = "ffdh")]
mod ffdh;
#[cfg(feature = "ffdh")]
mod ffdh_groups;

#[cfg(feature = "hash")]
mod hash;

#[cfg(feature = "hkdf")]
mod hkdf;

#[cfg(feature = "hmac")]
mod hmac;

#[cfg(feature = "ike")]
mod ike;

#[cfg(feature = "hotp")]
mod hotp;

#[cfg(feature = "pbkdf2")]
mod pbkdf2;

#[cfg(feature = "rsa")]
mod rsa;

#[cfg(feature = "sp800_108")]
mod sp800_108;

#[cfg(feature = "sshkdf")]
mod sshkdf;

#[cfg(feature = "tlskdf")]
mod tlskdf;

#[cfg(feature = "simplekdf")]
mod simplekdf;

#[cfg(feature = "mlkem")]
mod mlkem;

#[cfg(feature = "mldsa")]
mod mldsa;

// In fips builds enable slhdsa only if ossl400 was selected, which is required
// for deferred self tests
#[cfg(all(
    feature = "slhdsa",
    any(not(feature = "fips"), feature = "ossl400")
))]
mod slhdsa;

use mechanism::Mechanisms;
use object::ObjectFactories;

/// Registers all mechanisms and object factories that have been enabled
/// at compile time. Called by [Token::new]
fn register_all(
    mechs: &mut Mechanisms,
    ot: &mut ObjectFactories,
    policy: config::SimpleKdfPolicy,
) {
    let _ = policy;

    object::factory::register(mechs, ot);

    #[cfg(feature = "aes")]
    aes::register(mechs, ot);

    #[cfg(feature = "chacha20")]
    chacha20::register(mechs, ot);

    #[cfg(feature = "ecdsa")]
    ec::ecdsa::register(mechs, ot);

    #[cfg(feature = "ecdh")]
    ec::ecdh::register(mechs, ot);

    #[cfg(feature = "ec_montgomery")]
    ec::montgomery::register(mechs, ot);

    #[cfg(feature = "eddsa")]
    ec::eddsa::register(mechs, ot);

    #[cfg(feature = "ffdh")]
    ffdh::register(mechs, ot);

    #[cfg(feature = "hash")]
    hash::register(mechs, ot);

    #[cfg(feature = "hkdf")]
    hkdf::register(mechs, ot);

    #[cfg(feature = "hmac")]
    hmac::register(mechs, ot);

    #[cfg(feature = "ike")]
    ike::register(mechs, ot);

    #[cfg(feature = "hotp")]
    hotp::register(mechs, ot);

    #[cfg(feature = "pbkdf2")]
    pbkdf2::register(mechs, ot);

    #[cfg(feature = "rsa")]
    rsa::register(mechs, ot);

    #[cfg(feature = "sp800_108")]
    sp800_108::register(mechs, ot);

    #[cfg(feature = "sshkdf")]
    sshkdf::register(mechs, ot);

    #[cfg(feature = "tlskdf")]
    tlskdf::register(mechs, ot);

    #[cfg(feature = "simplekdf")]
    {
        simplekdf::register_pub_from_priv(mechs, ot);
        if policy != config::SimpleKdfPolicy::Disabled {
            simplekdf::register(mechs, ot);
        }
    }

    #[cfg(feature = "mlkem")]
    mlkem::register(mechs, ot);

    #[cfg(feature = "mldsa")]
    mldsa::register(mechs, ot);

    #[cfg(all(
        feature = "slhdsa",
        any(not(feature = "fips"), feature = "ossl400")
    ))]
    slhdsa::register(mechs, ot);

    #[cfg(feature = "fips")]
    fips::register(mechs, ot);

    /* Do not offer SHA-1 signature mechanisms when the linked OpenSSL
     * does not support them (e.g. built without SHA-1 signatures or a
     * provider that does not offer them). The compile-time `no_sha1`
     * feature already excludes them; this covers runtime detection
     * for dynamically linked builds. */
    #[cfg(not(feature = "no_sha1"))]
    {
        use ::ossl::signature::{available, SigAlg};

        let ctx = crate::ossl::common::osslctx();
        let unavailable: Vec<crate::pkcs11::CK_MECHANISM_TYPE> = [
            (crate::pkcs11::CKM_SHA1_RSA_PKCS, SigAlg::RsaSha1),
            (crate::pkcs11::CKM_SHA1_RSA_PKCS_PSS, SigAlg::RsaPssSha1),
            (crate::pkcs11::CKM_ECDSA_SHA1, SigAlg::EcdsaSha1),
        ]
        .into_iter()
        .filter(|(_, alg)| !available(ctx, *alg))
        .map(|(mech, _)| mech)
        .collect();
        if !unavailable.is_empty() {
            *mechs = mechs.filter_copy(|k| !unavailable.contains(k));
        }
    }
}
