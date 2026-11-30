// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

use crate::kasn1::{oid, pkcs};
use crate::tests::*;

use asn1;
use serial_test::parallel;

#[test]
#[parallel]
fn test_create_ec_objects() {
    let mut testtokn = TestToken::initialized("test_create_ec_objects", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let point = asn1::write_single(
        &hex::decode(
            "041B803BF0586DECF25616E879B0399AA3DAAB60916FC76C9B6C687FC1454C\
         BA90D5F15AEB36E7070CFFB4966499B71B389453C0075203FA047D4F3E4434\
         3EDC84FB793BF1B8CA94DD3F293AFBE68E3BE93F1245BE9FB71BE3C50F1263\
         BC12D516",
        )
        .expect("Failed to decode hex point")
        .as_slice(),
    )
    .expect("Failed to Asn.1 encode ec point");
    let params =
        hex::decode("06052B81040022").expect("Failed to decode hex params");
    let _ = ret_or_panic!(import_object(
        session,
        CKO_PUBLIC_KEY,
        &[(CKA_KEY_TYPE, CKK_EC)],
        &[
            (CKA_LABEL, "EC Public Signature Key".as_bytes()),
            (CKA_EC_POINT, point.as_slice()),
            (CKA_EC_PARAMS, params.as_slice()),
        ],
        &[(CKA_VERIFY, true)]
    ));

    /* Private EC key */
    let value = hex::decode(
        "4A77D1245D2C4751FF178040CC9E527B4D6CBB067B8FB01265B854FA581FD6\
         2DADC706025CBF515D80FD226F8F552F34",
    )
    .expect("Failed to decode value");
    let _ = ret_or_panic!(import_object(
        session,
        CKO_PRIVATE_KEY,
        &[(CKA_KEY_TYPE, CKK_EC)],
        &[
            (CKA_LABEL, "EC Private Signature Key".as_bytes()),
            (CKA_VALUE, value.as_slice()),
            (CKA_EC_PARAMS, params.as_slice()),
        ],
        &[(CKA_SIGN, true)]
    ));

    /* P-521 Private EC key with 65 bytes */
    let value_p521 = hex::decode(
        "EDA2EE113C1325AB0CF0B6376D0626CFFC3CAEBBD54430420A218CCA7E217D9E\
         9A622DA48A18E150584F4ABD830FCA5A48B5294162EF2493B5E4CEBF7DD41B9E\
         B5",
    )
    .expect("Failed to decode value");
    let params_p521 =
        hex::decode("06052B81040023").expect("Failed to decode hex params");
    let _ = ret_or_panic!(import_object(
        session,
        CKO_PRIVATE_KEY,
        &[(CKA_KEY_TYPE, CKK_EC)],
        &[
            (CKA_LABEL, "EC Private Signature Key P521".as_bytes()),
            (CKA_VALUE, value_p521.as_slice()),
            (CKA_EC_PARAMS, params_p521.as_slice()),
        ],
        &[(CKA_SIGN, true)]
    ));

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_ecc_operations() {
    let mut testtokn = TestToken::initialized(
        "test_ecc_operations",
        Some("testdata/test_ecc_operations.json"),
    );
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* private key */
    let mut handle: CK_ULONG = CK_INVALID_HANDLE;
    let template = make_attr_template(
        &[(CKA_CLASS, CKO_PRIVATE_KEY)],
        &[(CKA_ID, "\x02".as_bytes())],
        &[],
    );
    let mut ret = fn_find_objects_init(session, template.as_ptr() as *mut _, 2);
    assert_eq!(ret, CKR_OK);
    let mut count: CK_ULONG = 0;
    ret = fn_find_objects(session, &mut handle, 1, &mut count);
    assert_eq!(ret, CKR_OK);
    assert_eq!(count, 1);
    assert_ne!(handle, CK_INVALID_HANDLE);
    ret = fn_find_objects_final(session);
    assert_eq!(ret, CKR_OK);

    /* sign init */
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_ECDSA,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    ret = fn_sign_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    /* a second invocation should return an error */
    ret = fn_sign_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OPERATION_ACTIVE);

    let data = "plaintext";
    let sign: [u8; 64] = [0; 64];
    let mut sign_len: CK_ULONG = 64;
    ret = fn_sign(
        session,
        CString::new(data).unwrap().into_raw() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut _,
        &mut sign_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(sign_len, 64);

    /* a second invocation should return an error */
    ret = fn_sign(
        session,
        CString::new(data).unwrap().into_raw() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut _,
        &mut sign_len,
    );
    assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);

    /* test that signature verification works */
    let template = make_attr_template(
        &[(CKA_CLASS, CKO_PUBLIC_KEY)],
        &[(CKA_ID, "\x02".as_bytes())],
        &[],
    );
    let mut ret = fn_find_objects_init(session, template.as_ptr() as *mut _, 2);
    assert_eq!(ret, CKR_OK);
    let mut count: CK_ULONG = 0;
    ret = fn_find_objects(session, &mut handle, 1, &mut count);
    assert_eq!(ret, CKR_OK);
    assert_eq!(count, 1);
    assert_ne!(handle, CK_INVALID_HANDLE);
    ret = fn_find_objects_final(session);
    assert_eq!(ret, CKR_OK);

    ret = fn_verify_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    ret = fn_verify(
        session,
        data.as_ptr() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut u8,
        sign_len,
    );
    assert_eq!(ret, CKR_OK);

    /* P-521 private key */
    let mut handle: CK_ULONG = CK_INVALID_HANDLE;
    let template = make_attr_template(
        &[(CKA_CLASS, CKO_PRIVATE_KEY)],
        &[(CKA_ID, "\x03".as_bytes())],
        &[],
    );
    let mut ret = fn_find_objects_init(session, template.as_ptr() as *mut _, 2);
    assert_eq!(ret, CKR_OK);
    let mut count: CK_ULONG = 0;
    ret = fn_find_objects(session, &mut handle, 1, &mut count);
    assert_eq!(ret, CKR_OK);
    assert_eq!(count, 1);
    assert_ne!(handle, CK_INVALID_HANDLE);
    ret = fn_find_objects_final(session);
    assert_eq!(ret, CKR_OK);

    /* sign init */
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_ECDSA,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    ret = fn_sign_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    /* a second invocation should return an error */
    ret = fn_sign_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OPERATION_ACTIVE);

    let data = "plaintext";
    let sign: [u8; 132] = [0; 132];
    let mut sign_len: CK_ULONG = 132;
    ret = fn_sign(
        session,
        CString::new(data).unwrap().into_raw() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut _,
        &mut sign_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(sign_len, 132);

    /* a second invocation should return an error */
    ret = fn_sign(
        session,
        CString::new(data).unwrap().into_raw() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut _,
        &mut sign_len,
    );
    assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);

    /* test that signature verification works */
    let template = make_attr_template(
        &[(CKA_CLASS, CKO_PUBLIC_KEY)],
        &[(CKA_ID, "\x03".as_bytes())],
        &[],
    );
    let mut ret = fn_find_objects_init(session, template.as_ptr() as *mut _, 2);
    assert_eq!(ret, CKR_OK);
    let mut count: CK_ULONG = 0;
    ret = fn_find_objects(session, &mut handle, 1, &mut count);
    assert_eq!(ret, CKR_OK);
    assert_eq!(count, 1);
    assert_ne!(handle, CK_INVALID_HANDLE);
    ret = fn_find_objects_final(session);
    assert_eq!(ret, CKR_OK);

    ret = fn_verify_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    ret = fn_verify(
        session,
        data.as_ptr() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut u8,
        sign_len,
    );
    assert_eq!(ret, CKR_OK);

    /* Re-Verify using the SignatureVerification APIs */
    let ret =
        sig_verifysig(session, handle, data.as_bytes(), &sign, &mechanism);
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_ecdsa_public_key_info() {
    let mut testtokn =
        TestToken::initialized("test_ecdsa_public_key_info", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* EC_PARAMS for P-256 */
    let ec_params = asn1::write_single(&oid::EC_SECP256R1).unwrap();

    /* generate key pair and store it */
    let (hpub, hpri) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_KEY_PAIR_GEN,
        &[],
        &[(CKA_EC_PARAMS, &ec_params)],
        &[(CKA_TOKEN, false)],
        &[],
        &[],
        &[
            (CKA_TOKEN, false),
            (CKA_PRIVATE, true),
            (CKA_SENSITIVE, false), // Not sensitive to allow extracting components
            (CKA_EXTRACTABLE, true),
        ],
    ));

    // Check generated keys
    let pub_key_info =
        ret_or_panic!(extract_value(session, hpub, CKA_PUBLIC_KEY_INFO));
    assert!(!pub_key_info.is_empty());

    let pri_key_info =
        ret_or_panic!(extract_value(session, hpri, CKA_PUBLIC_KEY_INFO));
    assert!(!pri_key_info.is_empty());
    assert_eq!(pub_key_info, pri_key_info);

    // Verify content of CKA_PUBLIC_KEY_INFO
    let ec_point_der =
        ret_or_panic!(extract_value(session, hpub, CKA_EC_POINT));
    let ec_point_raw = asn1::parse_single::<&[u8]>(&ec_point_der).unwrap();

    let spki = pkcs::SubjectPublicKeyInfo {
        algorithm: pkcs::EC_SECP256R1_ALG,
        subject_public_key: asn1::BitString::new(ec_point_raw, 0).unwrap(),
    };
    let spki_der = asn1::write_single(&spki).unwrap();
    assert_eq!(pub_key_info, spki_der);

    // Check imported public key
    let imported_hpub = ret_or_panic!(import_object(
        session,
        CKO_PUBLIC_KEY,
        &[(CKA_KEY_TYPE, CKK_EC)],
        &[(CKA_EC_PARAMS, &ec_params), (CKA_EC_POINT, &ec_point_der),],
        &[],
    ));
    let imported_pub_key_info = ret_or_panic!(extract_value(
        session,
        imported_hpub,
        CKA_PUBLIC_KEY_INFO
    ));
    assert_eq!(imported_pub_key_info, spki_der);

    // Check imported private key
    // FIXME: do this once https://github.com/openssl/openssl/pull/29054 is
    // merged and we have a way to detect this.
    // let priv_value = ret_or_panic!(extract_value(session, hpri, CKA_VALUE));
    // let _imported_hpri = ret_or_panic!(import_object(
    //     session,
    //     CKO_PRIVATE_KEY,
    //     &[(CKA_KEY_TYPE, CKK_EC)],
    //     &[
    //         (CKA_EC_PARAMS, &ec_params),
    //         (CKA_VALUE, &priv_value)
    //     ],
    //     &[],
    // ));
    // let imported_pri_key_info = ret_or_panic!(extract_value(
    //     session,
    //     imported_hpri,
    //     CKA_PUBLIC_KEY_INFO
    // ));
    // assert_eq!(imported_pri_key_info, spki_der);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_ecdsa_indicators() {
    let mut testtokn = TestToken::initialized("test_ecdsa_indicators", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* EC_PARAMS for P-256 */
    let ec_params = asn1::write_single(&oid::EC_SECP256R1).unwrap();

    /* generate key pair and store it */
    let (hpub, hpri) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_KEY_PAIR_GEN,
        &[],
        &[(CKA_EC_PARAMS, &ec_params)],
        &[(CKA_TOKEN, false), (CKA_VERIFY, true)],
        &[],
        &[(CKA_EC_PARAMS, &ec_params)],
        &[
            (CKA_TOKEN, false),
            (CKA_PRIVATE, true),
            (CKA_SENSITIVE, false),
            (CKA_SIGN, true),
        ],
    ));

    assert_eq!(check_validation(session, 1), true);
    assert_eq!(check_object_validation(session, hpub, 1), true);
    assert_eq!(check_object_validation(session, hpri, 1), true);

    let data = b"Sample data for ECDSA indicator test";

    /* Test approved mechanism: CKM_ECDSA_SHA256 */
    let mut mech_sha256 = CK_MECHANISM {
        mechanism: CKM_ECDSA_SHA256,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    /* One-shot sign and verify */
    let sig = ret_or_panic!(sig_gen(session, hpri, data, &mech_sha256));
    assert_eq!(check_validation(session, 1), true);

    let ret = sig_verify(session, hpub, data, sig.as_slice(), &mech_sha256);
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 1), true);

    /* Multi-part sign and verify */
    let data_vec = data.to_vec();
    let sig_mp = ret_or_panic!(sig_gen_multipart(
        session,
        hpri,
        &data_vec,
        &mech_sha256
    ));
    assert_eq!(check_validation(session, 1), true);

    let ret = fn_verify_init(session, &mut mech_sha256, hpub);
    assert_eq!(ret, CKR_OK);
    let half = data.len() / 2;
    let ret = fn_verify_update(
        session,
        data[..half].as_ptr() as *mut u8,
        half as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    let ret = fn_verify_update(
        session,
        data[half..].as_ptr() as *mut u8,
        (data.len() - half) as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    let ret = fn_verify_final(
        session,
        sig_mp.as_ptr() as *mut u8,
        sig_mp.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 1), true);

    /* VerifySignature API */
    let ret = sig_verifysig(session, hpub, data, sig.as_slice(), &mech_sha256);
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 1), true);

    /* Test unapproved mechanism: CKM_ECDSA */
    let hash = [0x5au8; 32];
    let mech_raw = CK_MECHANISM {
        mechanism: CKM_ECDSA,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let sig_raw = ret_or_panic!(sig_gen(session, hpri, &hash, &mech_raw));
    assert_eq!(check_validation(session, 0), true);

    let ret = sig_verify(session, hpub, &hash, sig_raw.as_slice(), &mech_raw);
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);

    let ret =
        sig_verifysig(session, hpub, &hash, sig_raw.as_slice(), &mech_raw);
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_ec_generate_keypair_unsupported_curves() {
    let mut testtokn = TestToken::initialized(
        "test_ec_generate_keypair_unsupported_curves",
        None,
    );
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let secp224r1_params = asn1::write_single(&oid::EC_SECP224R1).unwrap();
    let secp256k1_params = asn1::write_single(&oid::EC_SECP256K1).unwrap();
    let brainpool_params =
        asn1::write_single(&oid::EC_BRAINPOOLP256R1).unwrap();
    let ed25519_params = asn1::write_single(&oid::ED25519_OID).unwrap();
    let x25519_params = asn1::write_single(&oid::X25519_OID).unwrap();
    let p256_params = asn1::write_single(&oid::EC_SECP256R1).unwrap();

    /* secp224r1 -> CKR_CURVE_NOT_SUPPORTED */
    err_or_panic!(
        generate_key_pair(
            session,
            CKM_EC_KEY_PAIR_GEN,
            &[(CKA_KEY_TYPE, CKK_EC)],
            &[(CKA_EC_PARAMS, &secp224r1_params)],
            &[],
            &[],
            &[],
            &[],
        ),
        CKR_CURVE_NOT_SUPPORTED
    );

    /* secp256k1 -> CKR_CURVE_NOT_SUPPORTED */
    err_or_panic!(
        generate_key_pair(
            session,
            CKM_EC_KEY_PAIR_GEN,
            &[(CKA_KEY_TYPE, CKK_EC)],
            &[(CKA_EC_PARAMS, &secp256k1_params)],
            &[],
            &[],
            &[],
            &[],
        ),
        CKR_CURVE_NOT_SUPPORTED
    );

    /* brainpoolP256r1 -> CKR_CURVE_NOT_SUPPORTED */
    err_or_panic!(
        generate_key_pair(
            session,
            CKM_EC_KEY_PAIR_GEN,
            &[(CKA_KEY_TYPE, CKK_EC)],
            &[(CKA_EC_PARAMS, &brainpool_params)],
            &[],
            &[],
            &[],
            &[],
        ),
        CKR_CURVE_NOT_SUPPORTED
    );

    /* ed25519 -> CKR_CURVE_NOT_SUPPORTED */
    err_or_panic!(
        generate_key_pair(
            session,
            CKM_EC_KEY_PAIR_GEN,
            &[(CKA_KEY_TYPE, CKK_EC)],
            &[(CKA_EC_PARAMS, &ed25519_params)],
            &[],
            &[],
            &[],
            &[],
        ),
        CKR_CURVE_NOT_SUPPORTED
    );

    /* x25519 -> CKR_CURVE_NOT_SUPPORTED */
    err_or_panic!(
        generate_key_pair(
            session,
            CKM_EC_KEY_PAIR_GEN,
            &[(CKA_KEY_TYPE, CKK_EC)],
            &[(CKA_EC_PARAMS, &x25519_params)],
            &[],
            &[],
            &[],
            &[],
        ),
        CKR_CURVE_NOT_SUPPORTED
    );

    /* P-256 -> CKR_OK */
    let (hpub, hpri) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_KEY_PAIR_GEN,
        &[(CKA_KEY_TYPE, CKK_EC)],
        &[(CKA_EC_PARAMS, &p256_params)],
        &[],
        &[],
        &[],
        &[],
    ));
    assert_ne!(hpub, CK_INVALID_HANDLE);
    assert_ne!(hpri, CK_INVALID_HANDLE);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_create_ec_public_key_invalid_point() {
    let mut testtokn =
        TestToken::initialized("test_create_ec_public_key_invalid_point", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let params = asn1::write_single(&oid::EC_SECP256R1).unwrap();
    let (hpub, _) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_KEY_PAIR_GEN,
        &[],
        &[(CKA_EC_PARAMS, &params)],
        &[],
        &[],
        &[],
        &[],
    ));
    /* DER encoded OCTET STRING with an uncompressed point */
    let point = ret_or_panic!(extract_value(session, hpub, CKA_EC_POINT));
    assert_eq!(point.len(), 67);

    let create = |point: &[u8]| {
        import_object(
            session,
            CKO_PUBLIC_KEY,
            &[(CKA_KEY_TYPE, CKK_EC)],
            &[(CKA_EC_PARAMS, &params), (CKA_EC_POINT, point)],
            &[(CKA_VERIFY, true)],
        )
    };

    let _ = ret_or_panic!(create(&point));

    /* the attribute value is not a DER OCTET STRING */
    err_or_panic!(create(&[]), CKR_ATTRIBUTE_VALUE_INVALID);
    err_or_panic!(create(&[0x04]), CKR_ATTRIBUTE_VALUE_INVALID);
    /* raw point without the OCTET STRING header */
    err_or_panic!(create(&point[2..]), CKR_ATTRIBUTE_VALUE_INVALID);
    /* truncated */
    err_or_panic!(
        create(&point[..point.len() - 1]),
        CKR_ATTRIBUTE_VALUE_INVALID
    );
    /* the length claims more data than there is, and less */
    let mut bad = point.clone();
    bad[1] += 1;
    err_or_panic!(create(&bad), CKR_ATTRIBUTE_VALUE_INVALID);
    bad[1] -= 2;
    err_or_panic!(create(&bad), CKR_ATTRIBUTE_VALUE_INVALID);
    /* valid OCTET STRING, but not a point of the curve size */
    err_or_panic!(create(&[0x04, 0x01, 0x00]), CKR_ATTRIBUTE_VALUE_INVALID);

    testtokn.finalize();
}
