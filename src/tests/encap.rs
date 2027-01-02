// Copyright 2026 kyleckc
// See LICENSE.txt file for terms

//! Tests for C_EncapsulateKey / C_DecapsulateKey with the classical
//! mechanisms PKCS#11 3.2 defines for them: CKM_ECDH1_DERIVE and
//! CKM_ECDH1_COFACTOR_DERIVE for EC keys, and CKM_RSA_PKCS,
//! CKM_RSA_PKCS_OAEP and CKM_RSA_X_509 for RSA keys.

use crate::tests::*;

use serial_test::parallel;

fn aes_template() -> TestTemplate {
    make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 32),
        ],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    )
}

fn encapsulate(
    session: CK_SESSION_HANDLE,
    mechanism: &mut CK_MECHANISM,
    pub_handle: CK_OBJECT_HANDLE,
    template: &TestTemplate,
) -> (CK_RV, Vec<u8>, CK_OBJECT_HANDLE) {
    /* size query first, as an application would */
    let mut ct_len: CK_ULONG = 0;
    let mut handle = CK_INVALID_HANDLE;
    let ret = fn_encapsulate_key(
        session,
        mechanism,
        pub_handle,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
        std::ptr::null_mut(),
        &mut ct_len,
        &mut handle,
    );
    if ret != CKR_OK {
        return (ret, Vec::new(), handle);
    }
    let mut ct = vec![0u8; ct_len as usize];
    let ret = fn_encapsulate_key(
        session,
        mechanism,
        pub_handle,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
        ct.as_mut_ptr(),
        &mut ct_len,
        &mut handle,
    );
    ct.truncate(ct_len as usize);
    (ret, ct, handle)
}

fn decapsulate(
    session: CK_SESSION_HANDLE,
    mechanism: &mut CK_MECHANISM,
    priv_handle: CK_OBJECT_HANDLE,
    template: &TestTemplate,
    ct: &[u8],
) -> (CK_RV, CK_OBJECT_HANDLE) {
    let mut handle = CK_INVALID_HANDLE;
    let ret = fn_decapsulate_key(
        session,
        mechanism,
        priv_handle,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
        ct.as_ptr() as *mut _,
        ct.len() as CK_ULONG,
        &mut handle,
    );
    (ret, handle)
}

fn roundtrip(
    session: CK_SESSION_HANDLE,
    mechanism: &mut CK_MECHANISM,
    pub_handle: CK_OBJECT_HANDLE,
    priv_handle: CK_OBJECT_HANDLE,
    template: &TestTemplate,
) -> Vec<u8> {
    let (ret, ct, enc_handle) =
        encapsulate(session, mechanism, pub_handle, template);
    assert_eq!(ret, CKR_OK);
    let (ret, dec_handle) =
        decapsulate(session, mechanism, priv_handle, template, &ct);
    assert_eq!(ret, CKR_OK);
    let enc_value = ret_or_panic!(extract_key_value(session, enc_handle));
    let dec_value = ret_or_panic!(extract_key_value(session, dec_handle));
    assert_eq!(enc_value, dec_value);
    ct
}

#[cfg(feature = "ecdh")]
fn ecdh_mechanism(
    mech: CK_MECHANISM_TYPE,
    params: &mut CK_ECDH1_DERIVE_PARAMS,
) -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: mech,
        pParameter: params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
    }
}

#[cfg(feature = "ecdh")]
#[test]
#[parallel]
fn test_encap_ecdh() {
    let mut testtokn = TestToken::initialized("test_encap_ecdh", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let secp256r1 = hex::decode("06082A8648CE3D030107").unwrap();
    let (pub_handle, priv_handle) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_KEY_PAIR_GEN,
        &[(CKA_CLASS, CKO_PUBLIC_KEY), (CKA_KEY_TYPE, CKK_EC)],
        &[(CKA_EC_PARAMS, &secp256r1)],
        &[(CKA_ENCAPSULATE, true), (CKA_DERIVE, true)],
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_EC)],
        &[],
        &[
            (CKA_DECAPSULATE, true),
            (CKA_DERIVE, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    let template = aes_template();

    /* CKD_NULL: ciphertext is the raw uncompressed ephemeral point */
    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL,
        ulSharedDataLen: 0,
        pSharedData: std::ptr::null_mut(),
        ulPublicDataLen: 0,
        pPublicData: std::ptr::null_mut(),
    };
    let mut mechanism = ecdh_mechanism(CKM_ECDH1_DERIVE, &mut params);
    let ct =
        roundtrip(session, &mut mechanism, pub_handle, priv_handle, &template);
    assert_eq!(ct.len(), 65);
    assert_eq!(ct[0], 0x04);

    /* cofactor variant */
    let mut mechanism = ecdh_mechanism(CKM_ECDH1_COFACTOR_DERIVE, &mut params);
    let ct =
        roundtrip(session, &mut mechanism, pub_handle, priv_handle, &template);
    assert_eq!(ct.len(), 65);

    /* KDF with shared data */
    let mut shared = *b"shared info";
    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_SHA256_KDF,
        ulSharedDataLen: shared.len() as CK_ULONG,
        pSharedData: shared.as_mut_ptr(),
        ulPublicDataLen: 0,
        pPublicData: std::ptr::null_mut(),
    };
    let mut mechanism = ecdh_mechanism(CKM_ECDH1_DERIVE, &mut params);
    roundtrip(session, &mut mechanism, pub_handle, priv_handle, &template);

    /* error: pPublicData must be NULL for encapsulation */
    let mut point = [0x04u8; 65];
    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL,
        ulSharedDataLen: 0,
        pSharedData: std::ptr::null_mut(),
        ulPublicDataLen: point.len() as CK_ULONG,
        pPublicData: point.as_mut_ptr(),
    };
    let mut mechanism = ecdh_mechanism(CKM_ECDH1_DERIVE, &mut params);
    let (ret, _, _) =
        encapsulate(session, &mut mechanism, pub_handle, &template);
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);
    let (ret, _) =
        decapsulate(session, &mut mechanism, priv_handle, &template, &ct);
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

    /* error: no mechanism parameters at all */
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let (ret, _, _) =
        encapsulate(session, &mut mechanism, pub_handle, &template);
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

    /* error: shared data with CKD_NULL */
    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL,
        ulSharedDataLen: shared.len() as CK_ULONG,
        pSharedData: shared.as_mut_ptr(),
        ulPublicDataLen: 0,
        pPublicData: std::ptr::null_mut(),
    };
    let mut mechanism = ecdh_mechanism(CKM_ECDH1_DERIVE, &mut params);
    let (ret, _, _) =
        encapsulate(session, &mut mechanism, pub_handle, &template);
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

    /* error: private key used for encapsulation and vice versa */
    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL,
        ulSharedDataLen: 0,
        pSharedData: std::ptr::null_mut(),
        ulPublicDataLen: 0,
        pPublicData: std::ptr::null_mut(),
    };
    let mut mechanism = ecdh_mechanism(CKM_ECDH1_DERIVE, &mut params);
    let (ret, _, _) =
        encapsulate(session, &mut mechanism, priv_handle, &template);
    assert_eq!(ret, CKR_KEY_TYPE_INCONSISTENT);
    let (ret, _) =
        decapsulate(session, &mut mechanism, pub_handle, &template, &ct);
    assert_eq!(ret, CKR_KEY_TYPE_INCONSISTENT);

    /* error: ciphertext that is not a point on the curve */
    let bad_ct = [0u8; 65];
    let (ret, _) =
        decapsulate(session, &mut mechanism, priv_handle, &template, &bad_ct);
    assert_eq!(ret, CKR_PUBLIC_KEY_INVALID);

    /* error: output longer than the raw secret with CKD_NULL */
    let big_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 33),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    let (ret, _, _) =
        encapsulate(session, &mut mechanism, pub_handle, &big_template);
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    /* error: key without CKA_ENCAPSULATE / CKA_DECAPSULATE */
    let (pub2, priv2) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_KEY_PAIR_GEN,
        &[(CKA_CLASS, CKO_PUBLIC_KEY), (CKA_KEY_TYPE, CKK_EC)],
        &[(CKA_EC_PARAMS, &secp256r1)],
        &[(CKA_DERIVE, true)],
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_EC)],
        &[],
        &[(CKA_DERIVE, true)],
    ));
    let (ret, _, _) = encapsulate(session, &mut mechanism, pub2, &template);
    assert_eq!(ret, CKR_KEY_FUNCTION_NOT_PERMITTED);
    let (ret, _) = decapsulate(session, &mut mechanism, priv2, &template, &ct);
    assert_eq!(ret, CKR_KEY_FUNCTION_NOT_PERMITTED);

    /* mechanism info advertises the new operations */
    let mut info = CK_MECHANISM_INFO {
        ulMinKeySize: 0,
        ulMaxKeySize: 0,
        flags: 0,
    };
    let ret =
        fn_get_mechanism_info(testtokn.get_slot(), CKM_ECDH1_DERIVE, &mut info);
    assert_eq!(ret, CKR_OK);
    assert_eq!(
        info.flags & (CKF_DERIVE | CKF_ENCAPSULATE | CKF_DECAPSULATE),
        CKF_DERIVE | CKF_ENCAPSULATE | CKF_DECAPSULATE
    );

    testtokn.finalize();
}

#[cfg(all(feature = "ecdh", feature = "ec_montgomery"))]
#[test]
#[parallel]
fn test_encap_ec_montgomery() {
    let mut testtokn = TestToken::initialized("test_encap_ec_montgomery", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let curve25519 = hex::decode("130a63757276653235353139").unwrap();
    let (pub_handle, priv_handle) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
        &[
            (CKA_CLASS, CKO_PUBLIC_KEY),
            (CKA_KEY_TYPE, CKK_EC_MONTGOMERY),
        ],
        &[(CKA_EC_PARAMS, &curve25519)],
        &[(CKA_ENCAPSULATE, true), (CKA_DERIVE, true)],
        &[
            (CKA_CLASS, CKO_PRIVATE_KEY),
            (CKA_KEY_TYPE, CKK_EC_MONTGOMERY),
        ],
        &[],
        &[
            (CKA_DECAPSULATE, true),
            (CKA_DERIVE, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    let template = aes_template();
    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL,
        ulSharedDataLen: 0,
        pSharedData: std::ptr::null_mut(),
        ulPublicDataLen: 0,
        pPublicData: std::ptr::null_mut(),
    };
    let mut mechanism = ecdh_mechanism(CKM_ECDH1_DERIVE, &mut params);
    let ct =
        roundtrip(session, &mut mechanism, pub_handle, priv_handle, &template);
    assert_eq!(ct.len(), 32);

    /* the cofactor mechanism is not defined for Montgomery keys */
    let mut mechanism = ecdh_mechanism(CKM_ECDH1_COFACTOR_DERIVE, &mut params);
    let (ret, _, _) =
        encapsulate(session, &mut mechanism, pub_handle, &template);
    assert_eq!(ret, CKR_KEY_TYPE_INCONSISTENT);
    let (ret, _) =
        decapsulate(session, &mut mechanism, priv_handle, &template, &ct);
    assert_eq!(ret, CKR_KEY_TYPE_INCONSISTENT);

    /* a low-order peer value must be rejected on decapsulation */
    let mut mechanism = ecdh_mechanism(CKM_ECDH1_DERIVE, &mut params);
    let bad_ct = [0u8; 32];
    let (ret, _) =
        decapsulate(session, &mut mechanism, priv_handle, &template, &bad_ct);
    assert_eq!(ret, CKR_PUBLIC_KEY_INVALID);

    testtokn.finalize();
}

#[cfg(feature = "rsa")]
#[test]
#[parallel]
fn test_encap_rsa() {
    let mut testtokn = TestToken::initialized("test_encap_rsa", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let (pub_handle, priv_handle) = ret_or_panic!(generate_key_pair(
        session,
        CKM_RSA_PKCS_KEY_PAIR_GEN,
        &[(CKA_MODULUS_BITS, 2048)],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_WRAP, true),
            (CKA_ENCAPSULATE, true),
        ],
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_RSA)],
        &[],
        &[
            (CKA_DECRYPT, true),
            (CKA_UNWRAP, true),
            (CKA_DECAPSULATE, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    let template = aes_template();

    /* RSA-OAEP */
    let oaep_params = CK_RSA_PKCS_OAEP_PARAMS {
        hashAlg: CKM_SHA256,
        mgf: CKG_MGF1_SHA256,
        source: CKZ_DATA_SPECIFIED,
        pSourceData: std::ptr::null_mut(),
        ulSourceDataLen: 0,
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_OAEP,
        pParameter: &oaep_params as *const _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_RSA_PKCS_OAEP_PARAMS),
    };
    let ct =
        roundtrip(session, &mut mechanism, pub_handle, priv_handle, &template);
    assert_eq!(ct.len(), 256);

    /* decapsulation is equivalent to unwrapping: unwrap the
     * encapsulated ciphertext with C_UnwrapKey */
    let mut unwrapped = CK_INVALID_HANDLE;
    let ret = fn_unwrap_key(
        session,
        &mut mechanism,
        priv_handle,
        ct.as_ptr() as *mut _,
        ct.len() as CK_ULONG,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
        &mut unwrapped,
    );
    assert_eq!(ret, CKR_OK);
    let (ret, dec_handle) =
        decapsulate(session, &mut mechanism, priv_handle, &template, &ct);
    assert_eq!(ret, CKR_OK);
    assert_eq!(
        ret_or_panic!(extract_key_value(session, unwrapped)),
        ret_or_panic!(extract_key_value(session, dec_handle))
    );

    /* PKCS#1 v1.5 */
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let ct =
        roundtrip(session, &mut mechanism, pub_handle, priv_handle, &template);
    assert_eq!(ct.len(), 256);

    /* raw RSA (RSASVE): the secret is modulus-sized */
    let generic_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 256),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_X_509,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let ct = roundtrip(
        session,
        &mut mechanism,
        pub_handle,
        priv_handle,
        &generic_template,
    );
    assert_eq!(ct.len(), 256);

    /* error: raw RSA secret length must be the modulus length */
    let (ret, _, _) =
        encapsulate(session, &mut mechanism, pub_handle, &template);
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);
    let (ret, _) =
        decapsulate(session, &mut mechanism, priv_handle, &template, &ct);
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    /* error: OAEP without parameters */
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_OAEP,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let (ret, _, _) =
        encapsulate(session, &mut mechanism, pub_handle, &template);
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

    /* error: PKCS#1 v1.5 with parameters */
    let mut dummy = [0u8; 4];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS,
        pParameter: dummy.as_mut_ptr() as CK_VOID_PTR,
        ulParameterLen: dummy.len() as CK_ULONG,
    };
    let (ret, _, _) =
        encapsulate(session, &mut mechanism, pub_handle, &template);
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

    /* error: secret longer than the OAEP capacity */
    let big_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 300),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_RSA_PKCS_OAEP,
        pParameter: &oaep_params as *const _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_RSA_PKCS_OAEP_PARAMS),
    };
    let (ret, _, _) =
        encapsulate(session, &mut mechanism, pub_handle, &big_template);
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    /* error: private key used for encapsulation and vice versa */
    let (ret, _, _) =
        encapsulate(session, &mut mechanism, priv_handle, &template);
    assert_eq!(ret, CKR_KEY_TYPE_INCONSISTENT);
    let (ret, _) =
        decapsulate(session, &mut mechanism, pub_handle, &template, &ct);
    assert_eq!(ret, CKR_KEY_TYPE_INCONSISTENT);

    /* error: truncated ciphertext */
    let (ret, _) = decapsulate(
        session,
        &mut mechanism,
        priv_handle,
        &template,
        &ct[..128],
    );
    assert_eq!(ret, CKR_WRAPPED_KEY_LEN_RANGE);

    /* error: corrupted OAEP ciphertext */
    let (ret, mut ct, _) =
        encapsulate(session, &mut mechanism, pub_handle, &template);
    assert_eq!(ret, CKR_OK);
    ct[10] ^= 0xff;
    let (ret, _) =
        decapsulate(session, &mut mechanism, priv_handle, &template, &ct);
    assert_ne!(ret, CKR_OK);

    /* error: key without CKA_ENCAPSULATE / CKA_DECAPSULATE */
    let (pub2, priv2) = ret_or_panic!(generate_key_pair(
        session,
        CKM_RSA_PKCS_KEY_PAIR_GEN,
        &[(CKA_MODULUS_BITS, 2048)],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_WRAP, true)],
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_RSA)],
        &[],
        &[(CKA_DECRYPT, true), (CKA_UNWRAP, true)],
    ));
    let (ret, _, _) = encapsulate(session, &mut mechanism, pub2, &template);
    assert_eq!(ret, CKR_KEY_FUNCTION_NOT_PERMITTED);
    let (ret, _) = decapsulate(session, &mut mechanism, priv2, &template, &ct);
    assert_eq!(ret, CKR_KEY_FUNCTION_NOT_PERMITTED);

    /* mechanism info advertises the new operations */
    for mech in [CKM_RSA_PKCS, CKM_RSA_PKCS_OAEP, CKM_RSA_X_509] {
        let mut info = CK_MECHANISM_INFO {
            ulMinKeySize: 0,
            ulMaxKeySize: 0,
            flags: 0,
        };
        let ret = fn_get_mechanism_info(testtokn.get_slot(), mech, &mut info);
        assert_eq!(ret, CKR_OK);
        assert_eq!(
            info.flags & (CKF_ENCAPSULATE | CKF_DECAPSULATE),
            CKF_ENCAPSULATE | CKF_DECAPSULATE
        );
    }

    testtokn.finalize();
}
