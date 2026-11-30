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
