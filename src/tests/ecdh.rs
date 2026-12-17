// Copyright 2024 Jakub Jelen
// See LICENSE.txt file for terms

use crate::tests::*;

use serial_test::parallel;

#[test]
#[parallel]
fn test_ecc_derive_plain() {
    let mut testtokn = TestToken::initialized(
        "test_ecc_derive_plain",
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
    let ret = fn_find_objects_init(session, template.as_ptr() as *mut _, 2);
    assert_eq!(ret, CKR_OK);
    let mut count: CK_ULONG = 0;
    let ret = fn_find_objects(session, &mut handle, 1, &mut count);
    assert_eq!(ret, CKR_OK);
    assert_eq!(count, 1);
    assert_ne!(handle, CK_INVALID_HANDLE);
    let ret = fn_find_objects_final(session);
    assert_eq!(ret, CKR_OK);

    /* Peer key */
    let _peer_value = hex::decode(
        "d40b07b1ea7b86d4709ef9dc634c61229feb71abd63dc7fc85ef46711a87b2\
         10",
    )
    .expect("Failed to decode peer value");
    let mut peer_point = hex::decode(
        "04fbcea7c2827e0e8085d7707b23a3728823ea6f4878b24747fb4fd2842d40\
         6c732393c85f1f710c5afc115a39ba7e18abe03f19c9d4bb3d47d19468b818\
         efa535",
    )
    .expect("Failed to decode peer point");

    /* derive plain key without shared data */
    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL,
        ulSharedDataLen: 0,
        pSharedData: std::ptr::null_mut(),
        ulPublicDataLen: peer_point.len() as CK_ULONG,
        pPublicData: peer_point.as_mut_ptr(),
    };
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
    };

    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    );

    let mut s_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut s_handle,
    );
    assert_eq!(ret, CKR_OK);

    let ref_value_full = vec![
        186, 179, 219, 18, 36, 16, 87, 231, 229, 85, 23, 245, 17, 193, 75, 68,
        151, 166, 60, 146, 170, 220, 133, 80, 238, 161, 66, 67, 154, 193, 225,
        209,
    ];

    let mut value = vec![0u8; 16];
    let mut extract_template = make_ptrs_template(&[(
        CKA_VALUE,
        void_ptr!(value.as_mut_ptr()),
        value.len(),
    )]);

    let ret = fn_get_attribute_value(
        session,
        s_handle,
        extract_template.as_mut_ptr(),
        extract_template.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(value, ref_value_full[(ref_value_full.len() - 16)..]);

    /* Test the derived key works */
    /* Data need to be exactly one block in size for CBC */
    let data = "0123456789ABCDEF";
    let iv = "FEDCBA0987654321";
    let enc = ret_or_panic!(encrypt(
        session,
        s_handle,
        data.as_bytes(),
        &CK_MECHANISM {
            mechanism: CKM_AES_CBC,
            pParameter: void_ptr!(iv.as_bytes()),
            ulParameterLen: iv.len() as CK_ULONG,
        }
    ));
    assert_eq!(enc.len(), 16);

    let dec = ret_or_panic!(decrypt(
        session,
        s_handle,
        enc.as_slice(),
        &CK_MECHANISM {
            mechanism: CKM_AES_CBC,
            pParameter: void_ptr!(iv.as_bytes()),
            ulParameterLen: iv.len() as CK_ULONG,
        }
    ));
    assert_eq!(dec.len(), data.len());
    assert_eq!(data.as_bytes(), dec.as_slice());

    /* Invalid parameters: Missing peer public key */
    params.ulPublicDataLen = 0;
    params.pPublicData = std::ptr::null_mut();

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
    };

    let mut s_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut s_handle,
    );
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);
    params.ulPublicDataLen = peer_point.len() as CK_ULONG;
    params.pPublicData = peer_point.as_mut_ptr();

    /* Invalid parameters: Shared data are not supported for NULL KDF */
    let shared = "shared data";
    params.ulSharedDataLen = shared.len() as CK_ULONG;
    params.pSharedData = shared.as_ptr() as *mut u8;

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
    };

    let mut s_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut s_handle,
    );
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);
    params.ulSharedDataLen = 0;
    params.pSharedData = std::ptr::null_mut();

    /* Invalid parameters: Blake kdf */
    params.kdf = CKD_BLAKE2B_160_KDF;

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
    };

    let mut s_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut s_handle,
    );
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);
    params.kdf = CKD_NULL;

    /* Invalid public key: peer point is not on the curve */
    let last = peer_point.len() - 1;
    peer_point[last] ^= 0x01;

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
    };

    let mut s_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut s_handle,
    );
    assert_eq!(ret, CKR_PUBLIC_KEY_INVALID);
    peer_point[last] ^= 0x01;

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
    };

    /* Without the explicit CKA_VALUE_LEN -- we should get "reasonable default" for AES */
    let derive_template = make_attr_template(
        &[(CKA_CLASS, CKO_SECRET_KEY), (CKA_KEY_TYPE, CKK_AES)],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    let mut s_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut s_handle,
    );
    assert_eq!(ret, CKR_OK);

    let mut value = vec![0u8; 32];
    let mut extract_template = make_ptrs_template(&[(
        CKA_VALUE,
        void_ptr!(value.as_mut_ptr()),
        value.len(),
    )]);

    let ret = fn_get_attribute_value(
        session,
        s_handle,
        extract_template.as_mut_ptr(),
        extract_template.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(value, ref_value_full);

    /* With GENERIC_SECRET without explicit CKA_VALUE_LEN should
     * create keys of ECDH derive output (ec group size = 32B) */
    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    let mut s_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut s_handle,
    );
    assert_eq!(ret, CKR_OK);

    let ret = fn_get_attribute_value(
        session,
        s_handle,
        extract_template.as_mut_ptr(),
        extract_template.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(value, ref_value_full);

    /* With GENERIC_SECRET and explicit CKA_VALUE_LEN larger than field size we should fail */
    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 33),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    let mut s_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut s_handle,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    /* A DER encoded public point should still work */
    let der_octet =
        kasn1::DerEncOctetString::new(peer_point.as_slice()).unwrap();
    let mut der_point = asn1::write_single(&der_octet).unwrap();

    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL,
        ulSharedDataLen: 0,
        pSharedData: std::ptr::null_mut(),
        ulPublicDataLen: der_point.len() as CK_ULONG,
        pPublicData: der_point.as_mut_ptr(),
    };
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
    };
    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    let mut s_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut s_handle,
    );
    assert_eq!(ret, CKR_OK);

    // Verify template with explicit extractable/sensitive setting succeeds on ECDH
    let secp256r1_oid = hex::decode("06082A8648CE3D030107").unwrap();
    let unextractable_pri = ret_or_panic!(import_object(
        session,
        CKO_PRIVATE_KEY,
        &[(CKA_KEY_TYPE, CKK_EC)],
        &[(CKA_VALUE, &_peer_value), (CKA_EC_PARAMS, &secp256r1_oid),],
        &[
            (CKA_DERIVE, true),
            (CKA_SENSITIVE, true),
            (CKA_EXTRACTABLE, false),
        ],
    ));
    let conflict_ext_tmpl = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_EXTRACTABLE, true)],
    );
    let mut ext_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        unextractable_pri,
        conflict_ext_tmpl.as_ptr() as *mut _,
        conflict_ext_tmpl.len() as CK_ULONG,
        &mut ext_handle,
    );
    assert_eq!(ret, CKR_OK);
    let mut ext_val: CK_BBOOL = CK_FALSE;
    let mut never_ext_val: CK_BBOOL = CK_TRUE;
    let mut check_ext = make_ptrs_template(&[
        (
            CKA_EXTRACTABLE,
            void_ptr!(&mut ext_val),
            std::mem::size_of::<CK_BBOOL>(),
        ),
        (
            CKA_NEVER_EXTRACTABLE,
            void_ptr!(&mut never_ext_val),
            std::mem::size_of::<CK_BBOOL>(),
        ),
    ]);
    assert_eq!(
        fn_get_attribute_value(
            session,
            ext_handle,
            check_ext.as_mut_ptr(),
            check_ext.len() as CK_ULONG,
        ),
        CKR_OK
    );
    assert_eq!(ext_val, CK_TRUE);
    assert_eq!(never_ext_val, CK_FALSE);

    let conflict_sens_tmpl = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_SENSITIVE, false)],
    );
    let mut sens_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        unextractable_pri,
        conflict_sens_tmpl.as_ptr() as *mut _,
        conflict_sens_tmpl.len() as CK_ULONG,
        &mut sens_handle,
    );
    assert_eq!(ret, CKR_OK);
    let mut sens_val: CK_BBOOL = CK_TRUE;
    let mut always_sens_val: CK_BBOOL = CK_TRUE;
    let mut check_sens = make_ptrs_template(&[
        (
            CKA_SENSITIVE,
            void_ptr!(&mut sens_val),
            std::mem::size_of::<CK_BBOOL>(),
        ),
        (
            CKA_ALWAYS_SENSITIVE,
            void_ptr!(&mut always_sens_val),
            std::mem::size_of::<CK_BBOOL>(),
        ),
    ]);
    assert_eq!(
        fn_get_attribute_value(
            session,
            sens_handle,
            check_sens.as_mut_ptr(),
            check_sens.len() as CK_ULONG,
        ),
        CKR_OK
    );
    assert_eq!(sens_val, CK_FALSE);
    assert_eq!(always_sens_val, CK_FALSE);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_ecc_derive_x963() {
    /* derive with shared data and X9.63 KDF (and cofactor) */
    let mut testtokn = TestToken::initialized(
        "test_ecc_derive_x963",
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
    let ret = fn_find_objects_init(session, template.as_ptr() as *mut _, 2);
    assert_eq!(ret, CKR_OK);
    let mut count: CK_ULONG = 0;
    let ret = fn_find_objects(session, &mut handle, 1, &mut count);
    assert_eq!(ret, CKR_OK);
    assert_eq!(count, 1);
    assert_ne!(handle, CK_INVALID_HANDLE);
    let ret = fn_find_objects_final(session);
    assert_eq!(ret, CKR_OK);

    /* Peer key */
    let _peer_value = hex::decode(
        "d40b07b1ea7b86d4709ef9dc634c61229feb71abd63dc7fc85ef46711a87b2\
         10",
    )
    .expect("Failed to decode peer value");
    let mut peer_point = hex::decode(
        "04fbcea7c2827e0e8085d7707b23a3728823ea6f4878b24747fb4fd2842d40\
         6c732393c85f1f710c5afc115a39ba7e18abe03f19c9d4bb3d47d19468b818\
         efa535",
    )
    .expect("Failed to decode peer point");

    let shared = "shared data";
    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_SHA512_KDF,
        ulSharedDataLen: shared.len() as CK_ULONG,
        pSharedData: shared.as_ptr() as *mut u8,
        ulPublicDataLen: peer_point.len() as CK_ULONG,
        pPublicData: peer_point.as_mut_ptr(),
    };
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_ECDH1_COFACTOR_DERIVE,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
    };

    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 32),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );

    let mut s_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut s_handle,
    );
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_ecc_derive_nist() {
    /* derive with shared data and NIST KDF */
    let mut testtokn = TestToken::initialized(
        "test_ecc_derive_nist",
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
    let ret = fn_find_objects_init(
        session,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    let mut count: CK_ULONG = 0;
    let ret = fn_find_objects(session, &mut handle, 1, &mut count);
    assert_eq!(ret, CKR_OK);
    assert_eq!(count, 1);
    assert_ne!(handle, CK_INVALID_HANDLE);
    let ret = fn_find_objects_final(session);
    assert_eq!(ret, CKR_OK);

    /* Peer key */
    let _peer_value = hex::decode(
        "d40b07b1ea7b86d4709ef9dc634c61229feb71abd63dc7fc85ef46711a87b2\
         10",
    )
    .expect("Failed to decode peer value");
    let mut peer_point = hex::decode(
        "04fbcea7c2827e0e8085d7707b23a3728823ea6f4878b24747fb4fd2842d40\
         6c732393c85f1f710c5afc115a39ba7e18abe03f19c9d4bb3d47d19468b818\
         efa535",
    )
    .expect("Failed to decode peer point");

    let shared = "shared data";
    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_SHA384_KDF_SP800,
        ulSharedDataLen: shared.len() as CK_ULONG,
        pSharedData: shared.as_ptr() as *mut u8,
        ulPublicDataLen: peer_point.len() as CK_ULONG,
        pPublicData: peer_point.as_mut_ptr(),
    };
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_ECDH1_COFACTOR_DERIVE,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
    };

    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 32),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );

    let mut s_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mechanism,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut s_handle,
    );
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_ecc_derive_sensitivity_rules() {
    let mut testtokn =
        TestToken::initialized("test_ecc_derive_sensitivity_rules", None);
    let session = testtokn.get_session(true);
    let peer_value = hex::decode(
        "d40b07b1ea7b86d4709ef9dc634c61229feb71abd63dc7fc85ef46711a87b2\
         10",
    )
    .expect("Failed to decode peer value");

    testtokn.login();

    let peer_point = hex::decode(
        "04fbcea7c2827e0e8085d7707b23a3728823ea6f4878b24747fb4fd2842d40\
         6c732393c85f1f710c5afc115a39ba7e18abe03f19c9d4bb3d47d19468b818\
         efa535",
    )
    .expect("Failed to decode peer point");
    let mut peer_point_copy = peer_point.clone();

    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL,
        ulSharedDataLen: 0,
        pSharedData: std::ptr::null_mut(),
        ulPublicDataLen: peer_point_copy.len() as CK_ULONG,
        pPublicData: peer_point_copy.as_mut_ptr(),
    };
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_ECDH1_DERIVE,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
    };

    let ec_params = asn1::write_single(&kasn1::oid::EC_SECP256R1).unwrap();

    // 1. Base key generated on-token: ALWAYS_SENSITIVE = true, NEVER_EXTRACTABLE = true
    let (_hpub, hpri) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_KEY_PAIR_GEN,
        &[],
        &[(CKA_EC_PARAMS, &ec_params)],
        &[(CKA_TOKEN, false), (CKA_DERIVE, true)],
        &[],
        &[(CKA_EC_PARAMS, &ec_params)],
        &[
            (CKA_TOKEN, false),
            (CKA_PRIVATE, true),
            (CKA_SENSITIVE, true),
            (CKA_EXTRACTABLE, false),
            (CKA_DERIVE, true),
        ],
    ));

    let check_derived = |h: CK_OBJECT_HANDLE,
                         exp_sens: bool,
                         exp_always_sens: bool,
                         exp_ext: bool,
                         exp_never_ext: bool| {
        let mut sens: CK_BBOOL = CK_FALSE;
        let mut always_sens: CK_BBOOL = CK_FALSE;
        let mut ext: CK_BBOOL = CK_FALSE;
        let mut never_ext: CK_BBOOL = CK_FALSE;
        let mut tmpl = make_ptrs_template(&[
            (
                CKA_SENSITIVE,
                void_ptr!(&mut sens),
                std::mem::size_of::<CK_BBOOL>(),
            ),
            (
                CKA_ALWAYS_SENSITIVE,
                void_ptr!(&mut always_sens),
                std::mem::size_of::<CK_BBOOL>(),
            ),
            (
                CKA_EXTRACTABLE,
                void_ptr!(&mut ext),
                std::mem::size_of::<CK_BBOOL>(),
            ),
            (
                CKA_NEVER_EXTRACTABLE,
                void_ptr!(&mut never_ext),
                std::mem::size_of::<CK_BBOOL>(),
            ),
        ]);
        assert_eq!(
            fn_get_attribute_value(
                session,
                h,
                tmpl.as_mut_ptr(),
                tmpl.len() as CK_ULONG
            ),
            CKR_OK
        );
        assert_eq!(sens != CK_FALSE, exp_sens);
        assert_eq!(always_sens != CK_FALSE, exp_always_sens);
        assert_eq!(ext != CK_FALSE, exp_ext);
        assert_eq!(never_ext != CK_FALSE, exp_never_ext);
    };

    // Case A: derived sensitive = true, extractable = false
    // Expected: ALWAYS_SENSITIVE = true, NEVER_EXTRACTABLE = true
    let tmpl_a = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_SENSITIVE, true), (CKA_EXTRACTABLE, false)],
    );
    let mut h_a = CK_INVALID_HANDLE;
    assert_eq!(
        fn_derive_key(
            session,
            &mut mechanism,
            hpri,
            tmpl_a.as_ptr() as *mut _,
            tmpl_a.len() as CK_ULONG,
            &mut h_a
        ),
        CKR_OK
    );
    check_derived(h_a, true, true, false, true);

    // Case B: derived sensitive = false, extractable = true
    // Expected: ALWAYS_SENSITIVE = false, NEVER_EXTRACTABLE = false
    let tmpl_b = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    let mut h_b = CK_INVALID_HANDLE;
    assert_eq!(
        fn_derive_key(
            session,
            &mut mechanism,
            hpri,
            tmpl_b.as_ptr() as *mut _,
            tmpl_b.len() as CK_ULONG,
            &mut h_b
        ),
        CKR_OK
    );
    check_derived(h_b, false, false, true, false);

    // Case C: derived sensitive = true, extractable = true
    // Expected: ALWAYS_SENSITIVE = true, NEVER_EXTRACTABLE = false
    let tmpl_c = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_SENSITIVE, true), (CKA_EXTRACTABLE, true)],
    );
    let mut h_c = CK_INVALID_HANDLE;
    assert_eq!(
        fn_derive_key(
            session,
            &mut mechanism,
            hpri,
            tmpl_c.as_ptr() as *mut _,
            tmpl_c.len() as CK_ULONG,
            &mut h_c
        ),
        CKR_OK
    );
    check_derived(h_c, true, true, true, false);

    // Case D: derived sensitive = false, extractable = false
    // Expected: ALWAYS_SENSITIVE = false, NEVER_EXTRACTABLE = true
    let tmpl_d = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, false)],
    );
    let mut h_d = CK_INVALID_HANDLE;
    assert_eq!(
        fn_derive_key(
            session,
            &mut mechanism,
            hpri,
            tmpl_d.as_ptr() as *mut _,
            tmpl_d.len() as CK_ULONG,
            &mut h_d
        ),
        CKR_OK
    );
    check_derived(h_d, false, false, false, true);

    // 2. Base key imported: ALWAYS_SENSITIVE = false, NEVER_EXTRACTABLE = false
    let secp256r1_oid = hex::decode("06082A8648CE3D030107").unwrap();
    let imported_pri = ret_or_panic!(import_object(
        session,
        CKO_PRIVATE_KEY,
        &[(CKA_KEY_TYPE, CKK_EC)],
        &[(CKA_VALUE, &peer_value), (CKA_EC_PARAMS, &secp256r1_oid),],
        &[
            (CKA_DERIVE, true),
            (CKA_SENSITIVE, true),
            (CKA_EXTRACTABLE, false),
        ],
    ));

    // When base key has ALWAYS_SENSITIVE = false and NEVER_EXTRACTABLE = false,
    // derived key must ALWAYS have ALWAYS_SENSITIVE = false and NEVER_EXTRACTABLE = false,
    // even if derived key is sensitive = true and extractable = false.
    let mut h_imp = CK_INVALID_HANDLE;
    assert_eq!(
        fn_derive_key(
            session,
            &mut mechanism,
            imported_pri,
            tmpl_a.as_ptr() as *mut _,
            tmpl_a.len() as CK_ULONG,
            &mut h_imp
        ),
        CKR_OK
    );
    check_derived(h_imp, true, false, false, false);

    testtokn.finalize();
}

#[test]
#[parallel]
#[cfg(feature = "eddsa")]
fn test_ecdh_derive_wrong_base_key_type() {
    let mut testtokn =
        TestToken::initialized("test_ecdh_derive_wrong_base_key_type", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* An Ed25519 or Ed448 key is not usable for ECDH even if it is allowed
     * to derive */
    let mut peer_point = hex::decode(
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    )
    .expect("Failed to decode peer point");
    let mut params = CK_ECDH1_DERIVE_PARAMS {
        kdf: CKD_NULL,
        ulSharedDataLen: 0,
        pSharedData: std::ptr::null_mut(),
        ulPublicDataLen: peer_point.len() as CK_ULONG,
        pPublicData: peer_point.as_mut_ptr(),
    };
    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 32),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );

    for curve in [kasn1::oid::ED25519_OID, kasn1::oid::ED448_OID] {
        let ec_params = asn1::write_single(&curve).unwrap();
        let (_, handle) = ret_or_panic!(generate_key_pair(
            session,
            CKM_EC_EDWARDS_KEY_PAIR_GEN,
            &[],
            &[(CKA_EC_PARAMS, &ec_params)],
            &[],
            &[],
            &[],
            &[(CKA_DERIVE, true)],
        ));

        for mech in [CKM_ECDH1_DERIVE, CKM_ECDH1_COFACTOR_DERIVE] {
            let mut mechanism: CK_MECHANISM = CK_MECHANISM {
                mechanism: mech,
                pParameter: &mut params as *mut _ as CK_VOID_PTR,
                ulParameterLen: sizeof!(CK_ECDH1_DERIVE_PARAMS),
            };
            let mut s_handle = CK_INVALID_HANDLE;
            let ret = fn_derive_key(
                session,
                &mut mechanism,
                handle,
                derive_template.as_ptr() as *mut _,
                derive_template.len() as CK_ULONG,
                &mut s_handle,
            );
            assert_eq!(ret, CKR_KEY_TYPE_INCONSISTENT);
        }
    }

    testtokn.finalize();
}

/* ECDH AES key wrap (PKCS#11 3.2 6.3.20 to 6.3.23): the wrapping
 * key is an EC or Montgomery public key, a temporary transport key
 * pair is generated on the same curve, the temporary AES key is
 * derived with ECDH and the target key is wrapped with
 * CKM_AES_KEY_WRAP_KWP. The blob is the transport public key
 * material followed by the wrapped key. */
#[cfg(feature = "aes")]
fn ecdh_aes_wrap_rv(
    session: CK_SESSION_HANDLE,
    mech: CK_MECHANISM_TYPE,
    aes_bits: CK_ULONG,
    kdf: CK_EC_KDF_TYPE,
    shared: &mut [u8],
    wrapping: CK_OBJECT_HANDLE,
    target: CK_OBJECT_HANDLE,
    output: Option<&mut [u8]>,
) -> (CK_RV, CK_ULONG) {
    let mut params = CK_ECDH_AES_KEY_WRAP_PARAMS {
        ulAESKeyBits: aes_bits,
        kdf: kdf,
        ulSharedDataLen: shared.len() as CK_ULONG,
        pSharedData: if shared.is_empty() {
            std::ptr::null_mut()
        } else {
            shared.as_mut_ptr()
        },
    };
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: mech,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH_AES_KEY_WRAP_PARAMS),
    };
    let (ptr, mut len) = match output {
        Some(buf) => (buf.as_mut_ptr(), buf.len() as CK_ULONG),
        None => (std::ptr::null_mut(), 0),
    };
    let ret =
        fn_wrap_key(session, &mut mechanism, wrapping, target, ptr, &mut len);
    (ret, len)
}

#[cfg(feature = "aes")]
fn ecdh_aes_unwrap_rv(
    session: CK_SESSION_HANDLE,
    mech: CK_MECHANISM_TYPE,
    aes_bits: CK_ULONG,
    kdf: CK_EC_KDF_TYPE,
    shared: &mut [u8],
    unwrapping: CK_OBJECT_HANDLE,
    blob: &mut [u8],
    template: &mut TestTemplate,
) -> (CK_RV, CK_OBJECT_HANDLE) {
    let mut params = CK_ECDH_AES_KEY_WRAP_PARAMS {
        ulAESKeyBits: aes_bits,
        kdf: kdf,
        ulSharedDataLen: shared.len() as CK_ULONG,
        pSharedData: if shared.is_empty() {
            std::ptr::null_mut()
        } else {
            shared.as_mut_ptr()
        },
    };
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: mech,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_ECDH_AES_KEY_WRAP_PARAMS),
    };
    let mut handle = CK_INVALID_HANDLE;
    let ret = fn_unwrap_key(
        session,
        &mut mechanism,
        unwrapping,
        blob.as_mut_ptr(),
        blob.len() as CK_ULONG,
        template.as_mut_ptr(),
        template.len() as CK_ULONG,
        &mut handle,
    );
    (ret, handle)
}

#[cfg(all(feature = "aes", feature = "ecdsa"))]
#[test]
#[parallel]
fn test_ecdh_aes_key_wrap_ec() {
    let mut testtokn =
        TestToken::initialized("test_ecdh_aes_key_wrap_ec", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    /* The three mechanisms are advertised with wrap/unwrap flags */
    let mut count: CK_ULONG = 0;
    let ret = fn_get_mechanism_list(
        testtokn.get_slot(),
        std::ptr::null_mut(),
        &mut count,
    );
    assert_eq!(ret, CKR_OK);
    let mut mechs: Vec<CK_MECHANISM_TYPE> = vec![0; count as usize];
    let ret = fn_get_mechanism_list(
        testtokn.get_slot(),
        mechs.as_mut_ptr() as CK_MECHANISM_TYPE_PTR,
        &mut count,
    );
    assert_eq!(ret, CKR_OK);
    for mech in [
        CKM_ECDH_AES_KEY_WRAP,
        CKM_ECDH_COF_AES_KEY_WRAP,
        CKM_ECDH_X_AES_KEY_WRAP,
    ] {
        assert!(mechs.contains(&mech), "mechanism {mech:#x} not listed");
        let mut info: CK_MECHANISM_INFO = Default::default();
        let ret = fn_get_mechanism_info(testtokn.get_slot(), mech, &mut info);
        assert_eq!(ret, CKR_OK);
        assert_eq!(info.flags & (CKF_WRAP | CKF_UNWRAP), CKF_WRAP | CKF_UNWRAP);
    }

    let p256_params = hex::decode("06082A8648CE3D030107").unwrap();
    let (pubkey, prikey) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_KEY_PAIR_GEN,
        &[(CKA_CLASS, CKO_PUBLIC_KEY), (CKA_KEY_TYPE, CKK_EC)],
        &[(CKA_EC_PARAMS, p256_params.as_slice())],
        &[(CKA_WRAP, true), (CKA_DERIVE, true)],
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_EC)],
        &[],
        &[
            (CKA_UNWRAP, true),
            (CKA_DERIVE, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    /* Target: an extractable AES-256 key with a known value */
    let target = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 32)],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    ));
    let target_value = ret_or_panic!(extract_value(session, target, CKA_VALUE));
    assert_eq!(target_value.len(), 32);

    let mut aes_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 32),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );

    /* COF variant, X9.63 KDF with shared data, AES-128 temporary key.
     * Blob: DER OCTET STRING of the 65 byte uncompressed point (67
     * bytes) + KWP of 32 bytes (40 bytes). */
    let mut shared = b"shared info".to_vec();
    let (ret, needed) = ecdh_aes_wrap_rv(
        session,
        CKM_ECDH_COF_AES_KEY_WRAP,
        128,
        CKD_SHA256_KDF,
        &mut shared,
        pubkey,
        target,
        None,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(needed, 67 + 40);

    /* A too small buffer reports the required length */
    let mut small = vec![0u8; 10];
    let (ret, reported) = ecdh_aes_wrap_rv(
        session,
        CKM_ECDH_COF_AES_KEY_WRAP,
        128,
        CKD_SHA256_KDF,
        &mut shared,
        pubkey,
        target,
        Some(&mut small),
    );
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    assert_eq!(reported, needed);

    let mut blob = vec![0u8; needed as usize];
    let (ret, len) = ecdh_aes_wrap_rv(
        session,
        CKM_ECDH_COF_AES_KEY_WRAP,
        128,
        CKD_SHA256_KDF,
        &mut shared,
        pubkey,
        target,
        Some(&mut blob),
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(len, needed);
    /* DER OCTET STRING header for a 65 byte point */
    assert_eq!(&blob[..2], &[0x04, 65]);
    assert_eq!(blob[2], 0x04); /* uncompressed point form */

    let (ret, unwrapped) = ecdh_aes_unwrap_rv(
        session,
        CKM_ECDH_COF_AES_KEY_WRAP,
        128,
        CKD_SHA256_KDF,
        &mut shared,
        prikey,
        &mut blob.clone(),
        &mut aes_template,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(
        ret_or_panic!(extract_value(session, unwrapped, CKA_VALUE)),
        target_value
    );

    /* Wrong shared data derives a different AES key: KWP integrity
     * check must fail */
    let mut wrong_shared = b"other info!".to_vec();
    let (ret, _) = ecdh_aes_unwrap_rv(
        session,
        CKM_ECDH_COF_AES_KEY_WRAP,
        128,
        CKD_SHA256_KDF,
        &mut wrong_shared,
        prikey,
        &mut blob.clone(),
        &mut aes_template,
    );
    assert_eq!(ret, CKR_WRAPPED_KEY_INVALID);

    /* Tampering with the wrapped part must fail the same way */
    let mut tampered = blob.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let (ret, _) = ecdh_aes_unwrap_rv(
        session,
        CKM_ECDH_COF_AES_KEY_WRAP,
        128,
        CKD_SHA256_KDF,
        &mut shared,
        prikey,
        &mut tampered,
        &mut aes_template,
    );
    assert_eq!(ret, CKR_WRAPPED_KEY_INVALID);

    /* Truncated blobs are a length error, not a crash */
    for cut in [0usize, 10, 67, 67 + 8, 67 + 15] {
        let mut truncated = blob[..cut].to_vec();
        let (ret, _) = ecdh_aes_unwrap_rv(
            session,
            CKM_ECDH_COF_AES_KEY_WRAP,
            128,
            CKD_SHA256_KDF,
            &mut shared,
            prikey,
            &mut truncated,
            &mut aes_template,
        );
        assert_eq!(ret, CKR_WRAPPED_KEY_LEN_RANGE, "cut at {cut}");
    }

    /* Deprecated mechanism with CKD_NULL and an AES-256 temporary
     * key, wrapping the EC private key itself (PKCS#8 target) */
    let pri_value = ret_or_panic!(extract_value(session, prikey, CKA_VALUE));
    let mut blob = vec![0u8; 1024];
    let (ret, len) = ecdh_aes_wrap_rv(
        session,
        CKM_ECDH_AES_KEY_WRAP,
        256,
        CKD_NULL,
        &mut [],
        pubkey,
        prikey,
        Some(&mut blob),
    );
    assert_eq!(ret, CKR_OK);
    blob.truncate(len as usize);

    let mut ec_template = make_attr_template(
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_EC)],
        &[],
        &[
            (CKA_UNWRAP, true),
            (CKA_DERIVE, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    );
    let (ret, unwrapped) = ecdh_aes_unwrap_rv(
        session,
        CKM_ECDH_AES_KEY_WRAP,
        256,
        CKD_NULL,
        &mut [],
        prikey,
        &mut blob,
        &mut ec_template,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(
        ret_or_panic!(extract_value(session, unwrapped, CKA_VALUE)),
        pri_value
    );

    /* Parameter validation */
    for (aes_bits, kdf, shared_data, expected) in [
        (
            129,
            CKD_SHA256_KDF,
            &mut shared.clone(),
            CKR_MECHANISM_PARAM_INVALID,
        ),
        (
            0,
            CKD_SHA256_KDF,
            &mut shared.clone(),
            CKR_MECHANISM_PARAM_INVALID,
        ),
        /* BLAKE2B KDFs are not supported by the ECDH derivation */
        (
            128,
            CKD_BLAKE2B_256_KDF,
            &mut shared.clone(),
            CKR_MECHANISM_PARAM_INVALID,
        ),
        /* CKD_NULL takes no shared data */
        (
            128,
            CKD_NULL,
            &mut shared.clone(),
            CKR_MECHANISM_PARAM_INVALID,
        ),
    ] {
        let (ret, _) = ecdh_aes_wrap_rv(
            session,
            CKM_ECDH_COF_AES_KEY_WRAP,
            aes_bits,
            kdf,
            shared_data,
            pubkey,
            target,
            None,
        );
        assert_eq!(ret, expected, "aes_bits={aes_bits} kdf={kdf:#x}");
    }

    /* The Montgomery variant does not accept an EC key, and the
     * private key cannot be used for wrapping */
    let (ret, _) = ecdh_aes_wrap_rv(
        session,
        CKM_ECDH_X_AES_KEY_WRAP,
        128,
        CKD_SHA256_KDF,
        &mut shared,
        pubkey,
        target,
        None,
    );
    assert_eq!(ret, CKR_WRAPPING_KEY_TYPE_INCONSISTENT);

    testtokn.finalize();
}

#[cfg(all(feature = "aes", feature = "ecdsa"))]
#[test]
#[parallel]
fn test_ecdh_aes_key_wrap_p521() {
    /* P-521 has a 133 byte uncompressed point, so the DER OCTET
     * STRING header uses the long length form (04 81 85) */
    let mut testtokn =
        TestToken::initialized("test_ecdh_aes_key_wrap_p521", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let p521_params = hex::decode("06052B81040023").unwrap();
    let (pubkey, prikey) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_KEY_PAIR_GEN,
        &[(CKA_CLASS, CKO_PUBLIC_KEY), (CKA_KEY_TYPE, CKK_EC)],
        &[(CKA_EC_PARAMS, p521_params.as_slice())],
        &[(CKA_WRAP, true)],
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_EC)],
        &[],
        &[
            (CKA_UNWRAP, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));
    let target = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 16)],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    ));
    let target_value = ret_or_panic!(extract_value(session, target, CKA_VALUE));

    let mut blob = vec![0u8; 512];
    let (ret, len) = ecdh_aes_wrap_rv(
        session,
        CKM_ECDH_COF_AES_KEY_WRAP,
        256,
        CKD_SHA384_KDF_SP800,
        &mut [],
        pubkey,
        target,
        Some(&mut blob),
    );
    assert_eq!(ret, CKR_OK);
    blob.truncate(len as usize);
    assert_eq!(&blob[..3], &[0x04, 0x81, 133]);
    assert_eq!(blob.len(), 3 + 133 + 24);

    let mut aes_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    let (ret, unwrapped) = ecdh_aes_unwrap_rv(
        session,
        CKM_ECDH_COF_AES_KEY_WRAP,
        256,
        CKD_SHA384_KDF_SP800,
        &mut [],
        prikey,
        &mut blob,
        &mut aes_template,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(
        ret_or_panic!(extract_value(session, unwrapped, CKA_VALUE)),
        target_value
    );

    testtokn.finalize();
}

#[cfg(all(feature = "aes", feature = "ec_montgomery"))]
#[test]
#[parallel]
fn test_ecdh_aes_key_wrap_montgomery() {
    let mut testtokn =
        TestToken::initialized("test_ecdh_aes_key_wrap_montgomery", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let x25519_params = hex::decode("130A63757276653235353139").unwrap();
    let (pubkey, prikey) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
        &[
            (CKA_CLASS, CKO_PUBLIC_KEY),
            (CKA_KEY_TYPE, CKK_EC_MONTGOMERY),
        ],
        &[(CKA_EC_PARAMS, x25519_params.as_slice())],
        &[(CKA_WRAP, true), (CKA_DERIVE, true)],
        &[
            (CKA_CLASS, CKO_PRIVATE_KEY),
            (CKA_KEY_TYPE, CKK_EC_MONTGOMERY),
        ],
        &[],
        &[
            (CKA_UNWRAP, true),
            (CKA_DERIVE, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));
    let target = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 24)],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    ));
    let target_value = ret_or_panic!(extract_value(session, target, CKA_VALUE));

    let mut aes_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 24),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );

    /* Both the X variant and the deprecated mechanism wrap with a
     * Montgomery key; the blob starts with the raw 32 byte transport
     * public value, followed by KWP of 24 bytes (32 bytes) */
    for mech in [CKM_ECDH_X_AES_KEY_WRAP, CKM_ECDH_AES_KEY_WRAP] {
        let mut shared = b"montgomery".to_vec();
        let mut blob = vec![0u8; 256];
        let (ret, len) = ecdh_aes_wrap_rv(
            session,
            mech,
            192,
            CKD_SHA512_KDF,
            &mut shared,
            pubkey,
            target,
            Some(&mut blob),
        );
        assert_eq!(ret, CKR_OK, "mech={mech:#x}");
        assert_eq!(len, 32 + 32);
        blob.truncate(len as usize);

        let (ret, unwrapped) = ecdh_aes_unwrap_rv(
            session,
            mech,
            192,
            CKD_SHA512_KDF,
            &mut shared,
            prikey,
            &mut blob.clone(),
            &mut aes_template,
        );
        assert_eq!(ret, CKR_OK, "mech={mech:#x}");
        assert_eq!(
            ret_or_panic!(extract_value(session, unwrapped, CKA_VALUE)),
            target_value
        );

        /* A low order transport public value (all zero) must be
         * rejected instead of deriving an all zero secret */
        let mut low_order = blob.clone();
        low_order[..32].fill(0);
        let (ret, _) = ecdh_aes_unwrap_rv(
            session,
            mech,
            192,
            CKD_SHA512_KDF,
            &mut shared,
            prikey,
            &mut low_order,
            &mut aes_template,
        );
        assert_eq!(ret, CKR_WRAPPED_KEY_INVALID, "mech={mech:#x}");
    }

    /* The cofactor variant does not accept a Montgomery key */
    let (ret, _) = ecdh_aes_wrap_rv(
        session,
        CKM_ECDH_COF_AES_KEY_WRAP,
        192,
        CKD_SHA512_KDF,
        &mut [],
        pubkey,
        target,
        None,
    );
    assert_eq!(ret, CKR_WRAPPING_KEY_TYPE_INCONSISTENT);

    testtokn.finalize();
}
