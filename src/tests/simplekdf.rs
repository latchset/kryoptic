// Copyright 2025 Jakub Jelen
// See LICENSE.txt file for terms

use crate::tests::*;
use ::ossl::api_level;

use serial_test::{parallel, serial};

#[test]
#[parallel]
fn test_concatenate_kdf_token() {
    let mut testtokn = TestToken::initialized("concatente_kdf_token", None);
    let session = testtokn.get_session(true);

    testtokn.login();

    test_concatenate_kdf(session, true);
    testtokn.finalize();
}

#[test]
#[parallel]
fn test_concatenate_kdf_session() {
    let mut testtokn = TestToken::initialized("concatente_kdf_session", None);
    let session = testtokn.get_session(false);
    testtokn.login();

    test_concatenate_kdf(session, false);
    testtokn.finalize();
}

fn test_concatenate_kdf(session: CK_ULONG, token: bool) {
    // Import test keys from the specification
    // These keys are too small to match FIPS requirements
    let base_key = hex::decode("01234567").unwrap();
    let base_key_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, base_key.as_slice()),],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false)
        ],
    ));

    let another_key = hex::decode("89abcdef").unwrap();
    let another_key_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, another_key.as_slice()),],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false)
        ],
    ));

    // Concatenate base and key
    let params = another_key_handle;
    let paramslen = sizeof!(CK_OBJECT_HANDLE);
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_KEY,
        pParameter: void_ptr!(&params),
        ulParameterLen: paramslen,
    };

    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false),
            (CKA_TOKEN, token),
        ],
    );
    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(check_object_validation(session, dk_handle, 0), true);

    let exp_value = hex::decode("0123456789abcdef").unwrap();
    if let Some(err) = check_attributes(
        session,
        dk_handle,
        &[(CKA_VALUE_LEN, 8)],
        &[(CKA_VALUE, &exp_value)],
        &[
            (CKA_TOKEN, token),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false),
            (CKA_NEVER_EXTRACTABLE, false),
            (CKA_ALWAYS_SENSITIVE, false),
        ],
    ) {
        panic!("{}", err);
    }

    // Concatenate base and key, override extractable + sensitive attributes
    let sensitive_derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
            (CKA_TOKEN, token),
        ],
    );
    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        sensitive_derive_template.as_ptr() as *mut _,
        sensitive_derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(check_object_validation(session, dk_handle, 0), true);

    if let Some(err) = check_attributes(
        session,
        dk_handle,
        &[(CKA_VALUE_LEN, 8)],
        &[], // can't check the value anymore
        &[
            (CKA_TOKEN, token),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
            (CKA_NEVER_EXTRACTABLE, false),
            (CKA_ALWAYS_SENSITIVE, false),
        ],
    ) {
        panic!("{}", err);
    }

    // Concatenate base and data
    let data = hex::decode("89abcdef").unwrap();
    let params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_ptr() as *mut _,
        ulLen: data.len() as CK_ULONG,
    };
    let paramslen = sizeof!(CK_KEY_DERIVATION_STRING_DATA);
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_DATA,
        pParameter: void_ptr!(&params),
        ulParameterLen: paramslen,
    };

    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(check_object_validation(session, dk_handle, 0), true);

    let exp_value = hex::decode("0123456789abcdef").unwrap();
    let value = ret_or_panic!(extract_key_value(session, dk_handle));
    assert_eq!(value, exp_value);

    // Concatenate data and base
    let data = hex::decode("89abcdef").unwrap();
    let params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_ptr() as *mut _,
        ulLen: data.len() as CK_ULONG,
    };
    let paramslen = sizeof!(CK_KEY_DERIVATION_STRING_DATA);
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_DATA_AND_BASE,
        pParameter: void_ptr!(&params),
        ulParameterLen: paramslen,
    };

    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(check_object_validation(session, dk_handle, 0), true);

    let exp_value = hex::decode("89abcdef01234567").unwrap();
    let value = ret_or_panic!(extract_key_value(session, dk_handle));
    assert_eq!(value, exp_value);

    // XOR key and data
    let data = hex::decode("89abcdef").unwrap();
    let params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_ptr() as *mut _,
        ulLen: data.len() as CK_ULONG,
    };
    let paramslen = sizeof!(CK_KEY_DERIVATION_STRING_DATA);
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_XOR_BASE_AND_DATA,
        pParameter: void_ptr!(&params),
        ulParameterLen: paramslen,
    };

    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(check_object_validation(session, dk_handle, 0), true);

    let exp_value = hex::decode("88888888").unwrap();
    let value = ret_or_panic!(extract_key_value(session, dk_handle));
    assert_eq!(value, exp_value);

    // Extract key from key
    let base_key =
        vec![0b0011_0010u8, 0b1001_1111u8, 0b1000_0100u8, 0b1010_1001u8];
    let base_key_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, base_key.as_slice()),],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false)
        ],
    ));
    let params: CK_EXTRACT_PARAMS = 21;
    let paramslen = sizeof!(CK_EXTRACT_PARAMS);
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_EXTRACT_KEY_FROM_KEY,
        pParameter: void_ptr!(&params),
        ulParameterLen: paramslen,
    };
    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 2),
        ],
        &[],
        &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
    );
    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(check_object_validation(session, dk_handle, 0), true);

    let exp_value = vec![0b1001_0101u8, 0b0010_0110u8];
    let value = ret_or_panic!(extract_key_value(session, dk_handle));
    assert_eq!(value, exp_value);

    // Extract key from key, at byte aligned and wrapping bit indexes
    let testdata = [
        ("01020408102040800102040810204080", 0, 4, "01020408"),
        ("01020408102040800102040810204080", 8, 4, "02040810"),
        ("01020408102040800102040810204080", 13, 4, "40810204"),
        ("01020408102040800102040810204080", 120, 2, "8001"),
        ("329f84a9", 24, 2, "a932"),
        ("329f84a9", 28, 2, "9329"),
    ];
    for (base, bit, len, expected) in testdata {
        let base_key = hex::decode(base).unwrap();
        let base_key_handle = ret_or_panic!(import_object(
            session,
            CKO_SECRET_KEY,
            &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
            &[(CKA_VALUE, base_key.as_slice()),],
            &[
                (CKA_DERIVE, true),
                (CKA_EXTRACTABLE, true),
                (CKA_SENSITIVE, false)
            ],
        ));
        let params: CK_EXTRACT_PARAMS = bit;
        let derive_mech = CK_MECHANISM {
            mechanism: CKM_EXTRACT_KEY_FROM_KEY,
            pParameter: void_ptr!(&params),
            ulParameterLen: sizeof!(CK_EXTRACT_PARAMS),
        };
        let derive_template = make_attr_template(
            &[
                (CKA_CLASS, CKO_SECRET_KEY),
                (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                (CKA_VALUE_LEN, len),
            ],
            &[],
            &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
        );
        let mut dk_handle = CK_INVALID_HANDLE;
        let ret = fn_derive_key(
            session,
            &derive_mech as *const _ as CK_MECHANISM_PTR,
            base_key_handle,
            derive_template.as_ptr() as *mut _,
            derive_template.len() as CK_ULONG,
            &mut dk_handle,
        );
        assert_eq!(ret, CKR_OK);

        let value = ret_or_panic!(extract_key_value(session, dk_handle));
        assert_eq!(hex::encode(value), expected, "bit index {}", bit);
    }
}

#[test]
#[parallel]
fn test_concatenate_kdf_fips() {
    let mut testtokn = TestToken::initialized("concatente_kdf_fips", None);
    let session = testtokn.get_session(false);
    testtokn.login();

    // Import larger keys to satisfy FIPS requirements for generic secret.
    // FIPS wants at least 112 b = 14 B
    let base_key = hex::decode("000102030405060708090a0b0c0d").unwrap();
    let base_key_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, base_key.as_slice()),],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false)
        ],
    ));

    let another_key = hex::decode("00102030405060708090a0b0c0d0").unwrap();
    let another_key_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, another_key.as_slice()),],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false)
        ],
    ));

    // Concatenate base and key
    let params = another_key_handle;
    let paramslen = sizeof!(CK_OBJECT_HANDLE);
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_KEY,
        pParameter: void_ptr!(&params),
        ulParameterLen: paramslen,
    };

    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
    );
    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    let exp_value =
        hex::decode("000102030405060708090a0b0c0d00102030405060708090a0b0c0d0")
            .unwrap();
    let value = ret_or_panic!(extract_key_value(session, dk_handle));
    assert_eq!(value, exp_value);
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(check_object_validation(session, dk_handle, 1), true);

    // Concatenate base and data
    let data = hex::decode("0e0f").unwrap();
    let params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_ptr() as *mut _,
        ulLen: data.len() as CK_ULONG,
    };
    let paramslen = sizeof!(CK_KEY_DERIVATION_STRING_DATA);
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_DATA,
        pParameter: void_ptr!(&params),
        ulParameterLen: paramslen,
    };

    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(check_object_validation(session, dk_handle, 1), true);

    let exp_value = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let value = ret_or_panic!(extract_key_value(session, dk_handle));
    assert_eq!(value, exp_value);

    // Concatenate data and base
    let data = hex::decode("0e0f").unwrap();
    let params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_ptr() as *mut _,
        ulLen: data.len() as CK_ULONG,
    };
    let paramslen = sizeof!(CK_KEY_DERIVATION_STRING_DATA);
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_DATA_AND_BASE,
        pParameter: void_ptr!(&params),
        ulParameterLen: paramslen,
    };

    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(check_object_validation(session, dk_handle, 1), true);

    let exp_value = hex::decode("0e0f000102030405060708090a0b0c0d").unwrap();
    let value = ret_or_panic!(extract_key_value(session, dk_handle));
    assert_eq!(value, exp_value);

    // XOR key and data
    let data = hex::decode("00102030405060708090a0b0c0d0").unwrap();
    let params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_ptr() as *mut _,
        ulLen: data.len() as CK_ULONG,
    };
    let paramslen = sizeof!(CK_KEY_DERIVATION_STRING_DATA);
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_XOR_BASE_AND_DATA,
        pParameter: void_ptr!(&params),
        ulParameterLen: paramslen,
    };

    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(check_object_validation(session, dk_handle, 1), true);

    let exp_value = hex::decode("00112233445566778899aabbccdd").unwrap();
    let value = ret_or_panic!(extract_key_value(session, dk_handle));
    assert_eq!(value, exp_value);

    // Concatenate base with short key
    let shorter_key = hex::decode("ff").unwrap();
    let shorter_key_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, shorter_key.as_slice()),],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false)
        ],
    ));

    let params = shorter_key_handle;
    let paramslen = sizeof!(CK_OBJECT_HANDLE);
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_KEY,
        pParameter: void_ptr!(&params),
        ulParameterLen: paramslen,
    };

    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
    );
    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    let exp_value = hex::decode("000102030405060708090a0b0c0dff").unwrap();
    let value = ret_or_panic!(extract_key_value(session, dk_handle));
    assert_eq!(value, exp_value);
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(check_object_validation(session, dk_handle, 0), true);

    testtokn.finalize();
}

#[test]
#[serial]
fn test_concatenate_kdf_attributes() {
    let mut testtokn =
        TestToken::initialized("concatente_kdf_attributes", None);
    let session = testtokn.get_session(false);
    testtokn.login();

    let base_key = hex::decode("01234567").unwrap();
    let base_key_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, base_key.as_slice()),],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false),
        ],
    ));
    // sanity check the always/never attributes are stored properly
    if let Some(err) = check_attributes(
        session,
        base_key_handle,
        &[(CKA_VALUE_LEN, 4)],
        &[],
        &[
            (CKA_LOCAL, false),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false),
            (CKA_NEVER_EXTRACTABLE, false),
            (CKA_ALWAYS_SENSITIVE, false),
        ],
    ) {
        panic!("{}", err);
    }

    /* generate the other key to get ALWAYS_SENSITIVE and NEVER_EXTRACTABLE attributes */
    let another_key_handle = ret_or_panic!(generate_key(
        session,
        CKM_GENERIC_SECRET_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 4)],
        &[],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
        ], // defaults
    ));
    // sanity check the always/never attributes are stored properly
    if let Some(err) = check_attributes(
        session,
        another_key_handle,
        &[(CKA_VALUE_LEN, 4)],
        &[],
        &[
            (CKA_LOCAL, true),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
            (CKA_NEVER_EXTRACTABLE, true),
            (CKA_ALWAYS_SENSITIVE, true),
        ],
    ) {
        panic!("{}", err);
    }

    // Concatenate base and key
    let params = another_key_handle;
    let paramslen = sizeof!(CK_OBJECT_HANDLE);
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_KEY,
        pParameter: void_ptr!(&params),
        ulParameterLen: paramslen,
    };

    let inconsistent_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        // fails as one of the keys is sensitive + non-extractable
        &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
    );
    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        inconsistent_template.as_ptr() as *mut _,
        inconsistent_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    // Verify individual inconsistent attributes also fail
    let sens_inconsistent_tmpl = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[(CKA_SENSITIVE, false)],
    );
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        sens_inconsistent_tmpl.as_ptr() as *mut _,
        sens_inconsistent_tmpl.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    let ext_inconsistent_tmpl = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[(CKA_EXTRACTABLE, true)],
    );
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        ext_inconsistent_tmpl.as_ptr() as *mut _,
        ext_inconsistent_tmpl.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[(CKA_EXTRACTABLE, false), (CKA_SENSITIVE, true)],
    );
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);
    // make sure the non-extractable and sensitive attributes are propagated
    // to derived key
    // Do not check the value as it is not extractable
    if let Some(err) = check_attributes(
        session,
        dk_handle,
        &[(CKA_VALUE_LEN, 8)],
        &[],
        &[
            (CKA_LOCAL, false),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
            (CKA_NEVER_EXTRACTABLE, false),
            (CKA_ALWAYS_SENSITIVE, false),
        ],
    ) {
        panic!("{}", err);
    }

    assert_eq!(check_validation(session, 0), true);
    assert_eq!(check_object_validation(session, dk_handle, 0), true);

    // Verify that single-base mechanisms return CKR_TEMPLATE_INCONSISTENT
    // on template attempts to downgrade to non-sensitive and extractable:

    // 1. CKM_XOR_BASE_AND_DATA with sensitive/unextractable base key
    let zero_data = vec![0u8; 4];
    let xor_params = CK_KEY_DERIVATION_STRING_DATA {
        pData: zero_data.as_ptr() as *mut _,
        ulLen: zero_data.len() as CK_ULONG,
    };
    let xor_mech = CK_MECHANISM {
        mechanism: CKM_XOR_BASE_AND_DATA,
        pParameter: void_ptr!(&xor_params),
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };
    let mut dk_xor = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &xor_mech as *const _ as CK_MECHANISM_PTR,
        another_key_handle,
        inconsistent_template.as_ptr() as *mut _,
        inconsistent_template.len() as CK_ULONG,
        &mut dk_xor,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    let ret = fn_derive_key(
        session,
        &xor_mech as *const _ as CK_MECHANISM_PTR,
        another_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_xor,
    );
    assert_eq!(ret, CKR_OK);
    if let Some(err) = check_attributes(
        session,
        dk_xor,
        &[(CKA_VALUE_LEN, 4)],
        &[],
        &[
            (CKA_LOCAL, false),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
            (CKA_NEVER_EXTRACTABLE, true),
            (CKA_ALWAYS_SENSITIVE, true),
        ],
    ) {
        panic!("CKM_XOR_BASE_AND_DATA: {}", err);
    }
    assert!(extract_key_value(session, dk_xor).is_err());

    // 2. CKM_CONCATENATE_BASE_AND_DATA with sensitive/unextractable base key
    let concat_data = vec![0x11u8; 2];
    let concat_params = CK_KEY_DERIVATION_STRING_DATA {
        pData: concat_data.as_ptr() as *mut _,
        ulLen: concat_data.len() as CK_ULONG,
    };
    let concat_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_DATA,
        pParameter: void_ptr!(&concat_params),
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };
    let mut dk_concat_bd = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &concat_mech as *const _ as CK_MECHANISM_PTR,
        another_key_handle,
        inconsistent_template.as_ptr() as *mut _,
        inconsistent_template.len() as CK_ULONG,
        &mut dk_concat_bd,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    let ret = fn_derive_key(
        session,
        &concat_mech as *const _ as CK_MECHANISM_PTR,
        another_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_concat_bd,
    );
    assert_eq!(ret, CKR_OK);
    if let Some(err) = check_attributes(
        session,
        dk_concat_bd,
        &[(CKA_VALUE_LEN, 6)],
        &[],
        &[
            (CKA_LOCAL, false),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
            (CKA_NEVER_EXTRACTABLE, true),
            (CKA_ALWAYS_SENSITIVE, true),
        ],
    ) {
        panic!("CKM_CONCATENATE_BASE_AND_DATA: {}", err);
    }
    assert!(extract_key_value(session, dk_concat_bd).is_err());

    // 3. CKM_CONCATENATE_DATA_AND_BASE with sensitive/unextractable base key
    let concat_db_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_DATA_AND_BASE,
        pParameter: void_ptr!(&concat_params),
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };
    let mut dk_concat_db = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &concat_db_mech as *const _ as CK_MECHANISM_PTR,
        another_key_handle,
        inconsistent_template.as_ptr() as *mut _,
        inconsistent_template.len() as CK_ULONG,
        &mut dk_concat_db,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    let ret = fn_derive_key(
        session,
        &concat_db_mech as *const _ as CK_MECHANISM_PTR,
        another_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_concat_db,
    );
    assert_eq!(ret, CKR_OK);
    if let Some(err) = check_attributes(
        session,
        dk_concat_db,
        &[(CKA_VALUE_LEN, 6)],
        &[],
        &[
            (CKA_LOCAL, false),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
            (CKA_NEVER_EXTRACTABLE, true),
            (CKA_ALWAYS_SENSITIVE, true),
        ],
    ) {
        panic!("CKM_CONCATENATE_DATA_AND_BASE: {}", err);
    }
    assert!(extract_key_value(session, dk_concat_db).is_err());

    // 4. CKM_EXTRACT_KEY_FROM_KEY with sensitive/unextractable base key
    let extract_params: CK_EXTRACT_PARAMS = 0;
    let extract_mech = CK_MECHANISM {
        mechanism: CKM_EXTRACT_KEY_FROM_KEY,
        pParameter: void_ptr!(&extract_params),
        ulParameterLen: sizeof!(CK_EXTRACT_PARAMS),
    };
    let extract_inconsistent_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 2),
        ],
        &[],
        &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
    );
    let mut dk_extract = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &extract_mech as *const _ as CK_MECHANISM_PTR,
        another_key_handle,
        extract_inconsistent_template.as_ptr() as *mut _,
        extract_inconsistent_template.len() as CK_ULONG,
        &mut dk_extract,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    // Under default Strict policy, extracting fewer bytes than the full 4-byte protected key is refused
    let extract_short_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 2),
        ],
        &[],
        &[(CKA_EXTRACTABLE, false), (CKA_SENSITIVE, true)],
    );
    let ret = fn_derive_key(
        session,
        &extract_mech as *const _ as CK_MECHANISM_PTR,
        another_key_handle,
        extract_short_template.as_ptr() as *mut _,
        extract_short_template.len() as CK_ULONG,
        &mut dk_extract,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    let extract_derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 4),
        ],
        &[],
        &[(CKA_EXTRACTABLE, false), (CKA_SENSITIVE, true)],
    );
    let ret = fn_derive_key(
        session,
        &extract_mech as *const _ as CK_MECHANISM_PTR,
        another_key_handle,
        extract_derive_template.as_ptr() as *mut _,
        extract_derive_template.len() as CK_ULONG,
        &mut dk_extract,
    );
    assert_eq!(ret, CKR_OK);
    if let Some(err) = check_attributes(
        session,
        dk_extract,
        &[(CKA_VALUE_LEN, 4)],
        &[],
        &[
            (CKA_LOCAL, false),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
            (CKA_NEVER_EXTRACTABLE, true),
            (CKA_ALWAYS_SENSITIVE, true),
        ],
    ) {
        panic!("CKM_EXTRACT_KEY_FROM_KEY: {}", err);
    }
    assert!(extract_key_value(session, dk_extract).is_err());

    // 5. Default secret key protections: non-sensitive and extractable base key,
    // but derive template does NOT specify CKA_SENSITIVE or CKA_EXTRACTABLE.
    // The derived key must default to CKA_SENSITIVE = true and CKA_EXTRACTABLE = false.
    let silent_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 4),
        ],
        &[],
        &[],
    );
    let mut dk_silent = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &xor_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        silent_template.as_ptr() as *mut _,
        silent_template.len() as CK_ULONG,
        &mut dk_silent,
    );
    assert_eq!(ret, CKR_OK);
    if let Some(err) = check_attributes(
        session,
        dk_silent,
        &[(CKA_VALUE_LEN, 4)],
        &[],
        &[
            (CKA_LOCAL, false),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
            (CKA_NEVER_EXTRACTABLE, false),
            (CKA_ALWAYS_SENSITIVE, false),
        ],
    ) {
        panic!("default secret key protections: {}", err);
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_derive_pub_from_priv() {
    let mut testtokn =
        TestToken::initialized("test_derive_pub_from_priv", None);
    let session = testtokn.get_session(true);

    testtokn.login();

    struct TestCase<'a> {
        name: &'a str,
        gen_mech: CK_MECHANISM_TYPE,
        pub_ulongs: &'a [(CK_ATTRIBUTE_TYPE, CK_ULONG)],
        pub_strings: &'a [(CK_ATTRIBUTE_TYPE, &'a [u8])],
        pub_bools: &'a [(CK_ATTRIBUTE_TYPE, bool)],
        pri_ulongs: &'a [(CK_ATTRIBUTE_TYPE, CK_ULONG)],
        pri_strings: &'a [(CK_ATTRIBUTE_TYPE, &'a [u8])],
        pri_bools: &'a [(CK_ATTRIBUTE_TYPE, bool)],
        check_attrs: &'a [CK_ATTRIBUTE_TYPE],
        derived_bools: &'a [(CK_ATTRIBUTE_TYPE, bool)],
    }

    let mut test_cases = Vec::new();

    #[cfg(feature = "rsa")]
    test_cases.push(TestCase {
        name: "RSA",
        gen_mech: CKM_RSA_PKCS_KEY_PAIR_GEN,
        pub_ulongs: &[(CKA_MODULUS_BITS, 2048)],
        pub_strings: &[],
        pub_bools: &[
            (CKA_TOKEN, true),
            (CKA_VERIFY, true),
            (CKA_ENCRYPT, true),
        ],
        pri_ulongs: &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_RSA)],
        pri_strings: &[],
        pri_bools: &[
            (CKA_TOKEN, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
            (CKA_SIGN, true),
            (CKA_DECRYPT, true),
        ],
        check_attrs: &[CKA_MODULUS, CKA_PUBLIC_EXPONENT],
        derived_bools: &[
            (CKA_TOKEN, false),
            (CKA_PRIVATE, false),
            (CKA_VERIFY, true),
            (CKA_ENCRYPT, true),
        ],
    });

    #[cfg(feature = "ecdsa")]
    let secp256r1_oid = hex::decode("06082A8648CE3D030107").unwrap();
    #[cfg(feature = "ecdsa")]
    let ecdsa_params = [(CKA_EC_PARAMS, secp256r1_oid.as_slice())];
    #[cfg(feature = "ecdsa")]
    if api_level() >= ossl::common::OPENSSL_4_0 {
        test_cases.push(TestCase {
            name: "ECDSA",
            gen_mech: CKM_EC_KEY_PAIR_GEN,
            pub_ulongs: &[],
            pub_strings: &ecdsa_params,
            pub_bools: &[(CKA_TOKEN, true), (CKA_VERIFY, true)],
            pri_ulongs: &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_EC)],
            pri_strings: &[],
            pri_bools: &[
                (CKA_TOKEN, true),
                (CKA_SENSITIVE, false),
                (CKA_EXTRACTABLE, true),
                (CKA_SIGN, true),
            ],
            check_attrs: &[CKA_EC_POINT, CKA_EC_PARAMS],
            derived_bools: &[
                (CKA_TOKEN, false),
                (CKA_PRIVATE, false),
                (CKA_VERIFY, true),
            ],
        });
    }

    #[cfg(feature = "eddsa")]
    let edwards25519 = hex::decode("130c656477617264733235353139").unwrap();
    #[cfg(feature = "eddsa")]
    let eddsa_params = [(CKA_EC_PARAMS, edwards25519.as_slice())];
    #[cfg(feature = "eddsa")]
    test_cases.push(TestCase {
        name: "EDDSA",
        gen_mech: CKM_EC_EDWARDS_KEY_PAIR_GEN,
        pub_ulongs: &[],
        pub_strings: &eddsa_params,
        pub_bools: &[(CKA_TOKEN, true), (CKA_VERIFY, true)],
        pri_ulongs: &[
            (CKA_CLASS, CKO_PRIVATE_KEY),
            (CKA_KEY_TYPE, CKK_EC_EDWARDS),
        ],
        pri_strings: &[],
        pri_bools: &[
            (CKA_TOKEN, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
            (CKA_SIGN, true),
        ],
        check_attrs: &[CKA_EC_POINT, CKA_EC_PARAMS],
        derived_bools: &[
            (CKA_TOKEN, false),
            (CKA_PRIVATE, false),
            (CKA_VERIFY, true),
        ],
    });

    #[cfg(feature = "ec_montgomery")]
    let curve25519 = hex::decode("130a63757276653235353139").unwrap();
    #[cfg(feature = "ec_montgomery")]
    let montgomery_params = [(CKA_EC_PARAMS, curve25519.as_slice())];
    #[cfg(feature = "ec_montgomery")]
    test_cases.push(TestCase {
        name: "EC_MONTGOMERY",
        gen_mech: CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
        pub_ulongs: &[],
        pub_strings: &montgomery_params,
        pub_bools: &[(CKA_TOKEN, true), (CKA_DERIVE, true)],
        pri_ulongs: &[
            (CKA_CLASS, CKO_PRIVATE_KEY),
            (CKA_KEY_TYPE, CKK_EC_MONTGOMERY),
        ],
        pri_strings: &[],
        pri_bools: &[
            (CKA_TOKEN, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
            (CKA_DERIVE, true),
        ],
        check_attrs: &[CKA_EC_POINT, CKA_EC_PARAMS],
        derived_bools: &[
            (CKA_TOKEN, false),
            (CKA_PRIVATE, false),
            (CKA_DERIVE, true),
        ],
    });

    #[cfg(feature = "mldsa")]
    test_cases.push(TestCase {
        name: "MLDSA",
        gen_mech: CKM_ML_DSA_KEY_PAIR_GEN,
        pub_ulongs: &[(CKA_PARAMETER_SET, CKP_ML_DSA_44)],
        pub_strings: &[],
        pub_bools: &[(CKA_TOKEN, true), (CKA_VERIFY, true)],
        pri_ulongs: &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_ML_DSA)],
        pri_strings: &[],
        pri_bools: &[
            (CKA_TOKEN, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
            (CKA_SIGN, true),
        ],
        check_attrs: &[CKA_VALUE, CKA_PARAMETER_SET],
        derived_bools: &[
            (CKA_TOKEN, false),
            (CKA_PRIVATE, false),
            (CKA_VERIFY, true),
        ],
    });

    #[cfg(feature = "mlkem")]
    test_cases.push(TestCase {
        name: "MLKEM",
        gen_mech: CKM_ML_KEM_KEY_PAIR_GEN,
        pub_ulongs: &[(CKA_PARAMETER_SET, CKP_ML_KEM_512)],
        pub_strings: &[],
        pub_bools: &[(CKA_TOKEN, true), (CKA_ENCAPSULATE, true)],
        pri_ulongs: &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_ML_KEM)],
        pri_strings: &[],
        pri_bools: &[
            (CKA_TOKEN, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
            (CKA_DECAPSULATE, true),
        ],
        check_attrs: &[CKA_VALUE, CKA_PARAMETER_SET],
        derived_bools: &[
            (CKA_TOKEN, false),
            (CKA_PRIVATE, false),
            (CKA_ENCAPSULATE, true),
        ],
    });

    #[cfg(all(
        feature = "slhdsa",
        any(not(feature = "fips"), feature = "ossl400")
    ))]
    test_cases.push(TestCase {
        name: "SLHDSA",
        gen_mech: CKM_SLH_DSA_KEY_PAIR_GEN,
        pub_ulongs: &[(CKA_PARAMETER_SET, CKP_SLH_DSA_SHA2_128F)],
        pub_strings: &[],
        pub_bools: &[(CKA_TOKEN, true), (CKA_VERIFY, true)],
        pri_ulongs: &[
            (CKA_CLASS, CKO_PRIVATE_KEY),
            (CKA_KEY_TYPE, CKK_SLH_DSA),
        ],
        pri_strings: &[],
        pri_bools: &[
            (CKA_TOKEN, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
            (CKA_SIGN, true),
        ],
        check_attrs: &[CKA_VALUE, CKA_PARAMETER_SET],
        derived_bools: &[
            (CKA_TOKEN, false),
            (CKA_PRIVATE, false),
            (CKA_VERIFY, true),
        ],
    });

    if test_cases.is_empty() {
        // No features enabled for this test, so we can't run.
        testtokn.finalize();
        return;
    }

    for tc in &test_cases {
        // Generate key pair.
        let (hpub, hpri) = ret_or_panic!(generate_key_pair(
            session,
            tc.gen_mech,
            tc.pub_ulongs,
            tc.pub_strings,
            tc.pub_bools,
            tc.pri_ulongs,
            tc.pri_strings,
            tc.pri_bools,
        ));

        // Derive public key from private key
        let derive_mech = CK_MECHANISM {
            mechanism: CKM_PUB_KEY_FROM_PRIV_KEY,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        // Derive as a session object. Empty template should work as default for CKA_TOKEN is false.
        let derive_template = Vec::<CK_ATTRIBUTE>::new();

        let mut derived_pub_handle = CK_INVALID_HANDLE;
        let ret = fn_derive_key(
            session,
            &derive_mech as *const _ as CK_MECHANISM_PTR,
            hpri,
            derive_template.as_ptr() as *mut _,
            derive_template.len() as CK_ULONG,
            &mut derived_pub_handle,
        );
        assert_eq!(ret, CKR_OK, "C_DeriveKey failed for {}", tc.name);
        assert_ne!(
            derived_pub_handle, CK_INVALID_HANDLE,
            "Derived key handle is invalid for {}",
            tc.name
        );

        // Compare public key components
        for attr in tc.check_attrs {
            let orig_val = ret_or_panic!(extract_value(session, hpub, *attr));
            let derived_val = ret_or_panic!(extract_value(
                session,
                derived_pub_handle,
                *attr
            ));
            assert_eq!(
                orig_val, derived_val,
                "Attribute {:#x} mismatch for {} key",
                *attr, tc.name
            );
        }

        // Check attributes of derived session public key.
        // Default for CKA_TOKEN is false.
        if let Some(err) = check_attributes(
            session,
            derived_pub_handle,
            &[], // ulongs
            &[], // strings
            tc.derived_bools,
        ) {
            panic!("Attribute check failed for {}: {}", tc.name, err);
        }
    }

    testtokn.finalize();
}

#[cfg(feature = "rsa")]
#[test]
#[parallel]
fn test_derive_pub_from_priv_class() {
    let mut testtokn =
        TestToken::initialized("test_derive_pub_from_priv_class", None);
    let session = testtokn.get_session(true);

    testtokn.login();

    let derive_mech = CK_MECHANISM {
        mechanism: CKM_PUB_KEY_FROM_PRIV_KEY,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    /* A private key that is a public object (CKA_PRIVATE = false) */
    let (_, hpri) = ret_or_panic!(generate_key_pair(
        session,
        CKM_RSA_PKCS_KEY_PAIR_GEN,
        &[(CKA_MODULUS_BITS, 2048)],
        &[],
        &[(CKA_VERIFY, true)],
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_RSA)],
        &[],
        &[(CKA_PRIVATE, false), (CKA_SIGN, true)],
    ));
    let mut handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        hpri,
        std::ptr::null_mut(),
        0,
        &mut handle,
    );
    assert_eq!(ret, CKR_OK);
    assert_ne!(handle, CK_INVALID_HANDLE);

    /* A secret key that is a private object is not a private key */
    let secret = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, "0123456789abcdef".as_bytes())],
        &[(CKA_PRIVATE, true), (CKA_DERIVE, true)],
    ));
    let mut handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        secret,
        std::ptr::null_mut(),
        0,
        &mut handle,
    );
    assert_eq!(ret, CKR_KEY_TYPE_INCONSISTENT);
    assert_eq!(handle, CK_INVALID_HANDLE);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_derive_template() {
    let mut testtokn = TestToken::initialized("test_derive_template", None);
    let session = testtokn.get_session(false);
    testtokn.login();

    let base_key = hex::decode("01234567").unwrap();
    let mut enc_true = CK_TRUE;
    let mut vlen: CK_ULONG = 8;
    let inner_dt = [
        CK_ATTRIBUTE {
            type_: CKA_ENCRYPT,
            pValue: &mut enc_true as *mut _ as *mut std::ffi::c_void,
            ulValueLen: sizeof!(CK_BBOOL),
        },
        CK_ATTRIBUTE {
            type_: CKA_VALUE_LEN,
            pValue: &mut vlen as *mut _ as *mut std::ffi::c_void,
            ulValueLen: sizeof!(CK_ULONG),
        },
    ];
    let mut ck_class = CKO_SECRET_KEY;
    let mut ck_ktype = CKK_GENERIC_SECRET;
    let mut ck_derive = CK_TRUE;
    let mut ck_extractable = CK_TRUE;
    let mut ck_sensitive = CK_FALSE;
    let base_key_template = [
        CK_ATTRIBUTE {
            type_: CKA_CLASS,
            pValue: &mut ck_class as *mut _ as *mut _,
            ulValueLen: sizeof!(CK_ULONG),
        },
        CK_ATTRIBUTE {
            type_: CKA_KEY_TYPE,
            pValue: &mut ck_ktype as *mut _ as *mut _,
            ulValueLen: sizeof!(CK_ULONG),
        },
        CK_ATTRIBUTE {
            type_: CKA_VALUE,
            pValue: base_key.as_ptr() as *mut _,
            ulValueLen: base_key.len() as CK_ULONG,
        },
        CK_ATTRIBUTE {
            type_: CKA_DERIVE,
            pValue: &mut ck_derive as *mut _ as *mut _,
            ulValueLen: sizeof!(CK_BBOOL),
        },
        CK_ATTRIBUTE {
            type_: CKA_EXTRACTABLE,
            pValue: &mut ck_extractable as *mut _ as *mut _,
            ulValueLen: sizeof!(CK_BBOOL),
        },
        CK_ATTRIBUTE {
            type_: CKA_SENSITIVE,
            pValue: &mut ck_sensitive as *mut _ as *mut _,
            ulValueLen: sizeof!(CK_BBOOL),
        },
        CK_ATTRIBUTE {
            type_: CKA_DERIVE_TEMPLATE,
            pValue: inner_dt.as_ptr() as *mut _,
            ulValueLen: CK_ULONG::try_from(std::mem::size_of_val(&inner_dt))
                .unwrap(),
        },
    ];
    let mut base_key_handle = CK_INVALID_HANDLE;
    let ret = fn_create_object(
        session,
        base_key_template.as_ptr() as *mut _,
        base_key_template.len() as CK_ULONG,
        &mut base_key_handle,
    );
    assert_eq!(ret, CKR_OK);

    let data = hex::decode("89abcdef").unwrap();
    let params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_ptr() as *mut _,
        ulLen: data.len() as CK_ULONG,
    };
    let derive_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_DATA,
        pParameter: void_ptr!(&params),
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };

    // 1. Calling derive without specifying CKA_ENCRYPT -> inherits CKA_ENCRYPT = true
    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
    );
    let mut dk_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut dk_handle,
    );
    assert_eq!(ret, CKR_OK);

    let mut is_enc: CK_BBOOL = CK_FALSE;
    let mut q_tmpl = make_ptrs_template(&[(
        CKA_ENCRYPT,
        void_ptr!(&mut is_enc),
        std::mem::size_of::<CK_BBOOL>(),
    )]);
    let ret =
        fn_get_attribute_value(session, dk_handle, q_tmpl.as_mut_ptr(), 1);
    assert_eq!(ret, CKR_OK);
    assert_eq!(is_enc, CK_TRUE);

    // 2. Calling derive with matching CKA_ENCRYPT = true -> succeeds
    let match_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false),
        ],
    );
    let mut dk_match = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        match_template.as_ptr() as *mut _,
        match_template.len() as CK_ULONG,
        &mut dk_match,
    );
    assert_eq!(ret, CKR_OK);

    // 3. Calling derive with conflicting CKA_ENCRYPT = false -> fails with CKR_TEMPLATE_INCONSISTENT
    let conflict_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[(CKA_ENCRYPT, false)],
    );
    let mut dk_conflict = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &derive_mech as *const _ as CK_MECHANISM_PTR,
        base_key_handle,
        conflict_template.as_ptr() as *mut _,
        conflict_template.len() as CK_ULONG,
        &mut dk_conflict,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    testtokn.finalize();
}

#[test]
#[serial]
fn test_simplekdf_strict_short_key_hardening() {
    let mut testtokn =
        TestToken::initialized("test_simplekdf_strict_hardening", None);
    let session = testtokn.get_session(false);

    testtokn.login();

    let k16 = ret_or_panic!(generate_key(
        session,
        CKM_GENERIC_SECRET_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 16)],
        &[],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
        ],
    ));

    let k32 = ret_or_panic!(generate_key(
        session,
        CKM_GENERIC_SECRET_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 32)],
        &[],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
        ],
    ));

    let make_tmpl = |len: CK_ULONG| {
        make_attr_template(
            &[
                (CKA_CLASS, CKO_SECRET_KEY),
                (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                (CKA_VALUE_LEN, len),
            ],
            &[],
            &[
                (CKA_DERIVE, true),
                (CKA_EXTRACTABLE, false),
                (CKA_SENSITIVE, true),
            ],
        )
    };

    // 1. Direct short CKM_EXTRACT_KEY_FROM_KEY attempts on 16-byte key
    for bad_len in [1 as CK_ULONG, 2, 15] {
        let off: CK_EXTRACT_PARAMS = 0;
        let mech = CK_MECHANISM {
            mechanism: CKM_EXTRACT_KEY_FROM_KEY,
            pParameter: void_ptr!(&off),
            ulParameterLen: sizeof!(CK_EXTRACT_PARAMS),
        };
        let tmpl = make_tmpl(bad_len);
        let mut dk = CK_INVALID_HANDLE;
        let ret = fn_derive_key(
            session,
            &mech as *const _ as CK_MECHANISM_PTR,
            k16,
            tmpl.as_ptr() as *mut _,
            tmpl.len() as CK_ULONG,
            &mut dk,
        );
        assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);
    }

    // Out-of-range bit offset (>= available bits) is rejected
    let bad_off: CK_EXTRACT_PARAMS = 128;
    let bad_off_mech = CK_MECHANISM {
        mechanism: CKM_EXTRACT_KEY_FROM_KEY,
        pParameter: void_ptr!(&bad_off),
        ulParameterLen: sizeof!(CK_EXTRACT_PARAMS),
    };
    let tmpl16 = make_tmpl(16);
    let mut dk = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &bad_off_mech as *const _ as CK_MECHANISM_PTR,
        k16,
        tmpl16.as_ptr() as *mut _,
        tmpl16.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

    // 2. Direct short CKM_XOR_BASE_AND_DATA (both via CKA_VALUE_LEN and short data)
    let zeros16 = vec![0u8; 16];
    let xor16_params = CK_KEY_DERIVATION_STRING_DATA {
        pData: zeros16.as_ptr() as *mut _,
        ulLen: zeros16.len() as CK_ULONG,
    };
    let xor16_mech = CK_MECHANISM {
        mechanism: CKM_XOR_BASE_AND_DATA,
        pParameter: void_ptr!(&xor16_params),
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };
    let tmpl1 = make_tmpl(1);
    let ret = fn_derive_key(
        session,
        &xor16_mech as *const _ as CK_MECHANISM_PTR,
        k16,
        tmpl1.as_ptr() as *mut _,
        tmpl1.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    let zero1 = vec![0u8; 1];
    let xor1_params = CK_KEY_DERIVATION_STRING_DATA {
        pData: zero1.as_ptr() as *mut _,
        ulLen: zero1.len() as CK_ULONG,
    };
    let xor1_mech = CK_MECHANISM {
        mechanism: CKM_XOR_BASE_AND_DATA,
        pParameter: void_ptr!(&xor1_params),
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };
    let no_len_tmpl = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[(CKA_EXTRACTABLE, false), (CKA_SENSITIVE, true)],
    );
    let ret = fn_derive_key(
        session,
        &xor1_mech as *const _ as CK_MECHANISM_PTR,
        k16,
        no_len_tmpl.as_ptr() as *mut _,
        no_len_tmpl.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    // 3. Direct truncating CKM_CONCATENATE_BASE_AND_DATA and DATA_AND_BASE
    let zeros15 = vec![0u8; 15];
    let concat15_params = CK_KEY_DERIVATION_STRING_DATA {
        pData: zeros15.as_ptr() as *mut _,
        ulLen: zeros15.len() as CK_ULONG,
    };
    for mech_type in
        [CKM_CONCATENATE_BASE_AND_DATA, CKM_CONCATENATE_DATA_AND_BASE]
    {
        let mech = CK_MECHANISM {
            mechanism: mech_type,
            pParameter: void_ptr!(&concat15_params),
            ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
        };
        for trunc_len in [1 as CK_ULONG, 16] {
            let tmpl = make_tmpl(trunc_len);
            let ret = fn_derive_key(
                session,
                &mech as *const _ as CK_MECHANISM_PTR,
                k16,
                tmpl.as_ptr() as *mut _,
                tmpl.len() as CK_ULONG,
                &mut dk,
            );
            assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);
        }
    }

    // 4. Bypass 1: Pad with 15 known bytes (full length = 31) then extract 16 bytes
    let pad_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_DATA,
        pParameter: void_ptr!(&concat15_params),
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };
    let tmpl31 = make_tmpl(31);
    let mut padded = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &pad_mech as *const _ as CK_MECHANISM_PTR,
        k16,
        tmpl31.as_ptr() as *mut _,
        tmpl31.len() as CK_ULONG,
        &mut padded,
    );
    assert_eq!(ret, CKR_OK);

    let off15: CK_EXTRACT_PARAMS = 15 * 8;
    let ext15_mech = CK_MECHANISM {
        mechanism: CKM_EXTRACT_KEY_FROM_KEY,
        pParameter: void_ptr!(&off15),
        ulParameterLen: sizeof!(CK_EXTRACT_PARAMS),
    };
    let ret = fn_derive_key(
        session,
        &ext15_mech as *const _ as CK_MECHANISM_PTR,
        padded,
        tmpl16.as_ptr() as *mut _,
        tmpl16.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_KEY_FUNCTION_NOT_PERMITTED);

    // 5. Bypass 1 + XOR laundering: CONCATENATE -> XOR -> EXTRACT
    let zeros31 = vec![0u8; 31];
    let xor31_params = CK_KEY_DERIVATION_STRING_DATA {
        pData: zeros31.as_ptr() as *mut _,
        ulLen: zeros31.len() as CK_ULONG,
    };
    let xor31_mech = CK_MECHANISM {
        mechanism: CKM_XOR_BASE_AND_DATA,
        pParameter: void_ptr!(&xor31_params),
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };
    let mut laundered = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &xor31_mech as *const _ as CK_MECHANISM_PTR,
        padded,
        tmpl31.as_ptr() as *mut _,
        tmpl31.len() as CK_ULONG,
        &mut laundered,
    );
    assert_eq!(ret, CKR_OK);

    let ret = fn_derive_key(
        session,
        &ext15_mech as *const _ as CK_MECHANISM_PTR,
        laundered,
        tmpl16.as_ptr() as *mut _,
        tmpl16.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_KEY_FUNCTION_NOT_PERMITTED);

    // 6. Bypass 2: Chained 1-byte shift via CKM_CONCATENATE_DATA_AND_BASE
    let shift_params = CK_KEY_DERIVATION_STRING_DATA {
        pData: zero1.as_ptr() as *mut _,
        ulLen: zero1.len() as CK_ULONG,
    };
    let shift_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_DATA_AND_BASE,
        pParameter: void_ptr!(&shift_params),
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };
    let tmpl17 = make_tmpl(17);
    let mut shifted1 = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &shift_mech as *const _ as CK_MECHANISM_PTR,
        k16,
        tmpl17.as_ptr() as *mut _,
        tmpl17.len() as CK_ULONG,
        &mut shifted1,
    );
    assert_eq!(ret, CKR_OK);

    // Second shift trying to keep length 17 (truncating 18 -> 17) must fail
    let ret = fn_derive_key(
        session,
        &shift_mech as *const _ as CK_MECHANISM_PTR,
        shifted1,
        tmpl17.as_ptr() as *mut _,
        tmpl17.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    // 7. Bypass 3: Attacker-imported "sensitive" padding key + CONCATENATE_BASE_AND_KEY -> EXTRACT
    let k_fake = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, zeros15.as_slice())],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
        ],
    ));
    let concat_key_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_KEY,
        pParameter: void_ptr!(&k_fake),
        ulParameterLen: sizeof!(CK_OBJECT_HANDLE),
    };
    let mut combined = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &concat_key_mech as *const _ as CK_MECHANISM_PTR,
        k16,
        tmpl31.as_ptr() as *mut _,
        tmpl31.len() as CK_ULONG,
        &mut combined,
    );
    assert_eq!(ret, CKR_OK);

    // Truncated CONCATENATE_BASE_AND_KEY with clear 15-byte base + k16 must fail
    let k_clear15 = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, zeros15.as_slice())],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false),
        ],
    ));
    let concat_k16_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_KEY,
        pParameter: void_ptr!(&k16),
        ulParameterLen: sizeof!(CK_OBJECT_HANDLE),
    };
    let ret = fn_derive_key(
        session,
        &concat_k16_mech as *const _ as CK_MECHANISM_PTR,
        k_clear15,
        tmpl16.as_ptr() as *mut _,
        tmpl16.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    // Extracting from combined (k16 || k_fake) must fail
    let ret = fn_derive_key(
        session,
        &ext15_mech as *const _ as CK_MECHANISM_PTR,
        combined,
        tmpl16.as_ptr() as *mut _,
        tmpl16.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_KEY_FUNCTION_NOT_PERMITTED);

    // 8. Positive controls: full-length XOR and splitting a 32-byte generated key into 16-byte keys
    let mut dk_xor = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &xor16_mech as *const _ as CK_MECHANISM_PTR,
        k16,
        tmpl16.as_ptr() as *mut _,
        tmpl16.len() as CK_ULONG,
        &mut dk_xor,
    );
    assert_eq!(ret, CKR_OK);

    for off_bits in [0 as CK_EXTRACT_PARAMS, 128] {
        let ext_mech = CK_MECHANISM {
            mechanism: CKM_EXTRACT_KEY_FROM_KEY,
            pParameter: void_ptr!(&off_bits),
            ulParameterLen: sizeof!(CK_EXTRACT_PARAMS),
        };
        let mut half = CK_INVALID_HANDLE;
        let ret = fn_derive_key(
            session,
            &ext_mech as *const _ as CK_MECHANISM_PTR,
            k32,
            tmpl16.as_ptr() as *mut _,
            tmpl16.len() as CK_ULONG,
            &mut half,
        );
        assert_eq!(ret, CKR_OK);
    }

    let tmpl15 = make_tmpl(15);
    let off0: CK_EXTRACT_PARAMS = 0;
    let ext0_mech = CK_MECHANISM {
        mechanism: CKM_EXTRACT_KEY_FROM_KEY,
        pParameter: void_ptr!(&off0),
        ulParameterLen: sizeof!(CK_EXTRACT_PARAMS),
    };
    let ret = fn_derive_key(
        session,
        &ext0_mech as *const _ as CK_MECHANISM_PTR,
        k32,
        tmpl15.as_ptr() as *mut _,
        tmpl15.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_concatenate_base_and_key_second_key_checks() {
    let mut testtokn =
        TestToken::initialized("test_concat_second_key_checks", None);
    let session = testtokn.get_session(false);

    testtokn.login();

    let clear_base = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, &[0x11u8; 16])],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false),
        ],
    ));

    let tmpl = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
        ],
        &[],
        &[(CKA_EXTRACTABLE, false), (CKA_SENSITIVE, true)],
    );

    // 1. Second key with CKA_DERIVE = false must be rejected
    let no_derive_key = ret_or_panic!(generate_key(
        session,
        CKM_GENERIC_SECRET_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 16)],
        &[],
        &[
            (CKA_DERIVE, false),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
        ],
    ));
    let mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_KEY,
        pParameter: void_ptr!(&no_derive_key),
        ulParameterLen: sizeof!(CK_OBJECT_HANDLE),
    };
    let mut dk = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mech as *const _ as CK_MECHANISM_PTR,
        clear_base,
        tmpl.as_ptr() as *mut _,
        tmpl.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_KEY_FUNCTION_NOT_PERMITTED);

    // 2. Second key restricting CKA_ALLOWED_MECHANISMS to a different mechanism must be rejected
    let allowed_mech = CKM_SHA256_HMAC.to_ne_bytes();
    let restricted_key = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[
            (CKA_VALUE, &[0x22u8; 16]),
            (CKA_ALLOWED_MECHANISMS, &allowed_mech),
        ],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
        ],
    ));
    let mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_KEY,
        pParameter: void_ptr!(&restricted_key),
        ulParameterLen: sizeof!(CK_OBJECT_HANDLE),
    };
    let ret = fn_derive_key(
        session,
        &mech as *const _ as CK_MECHANISM_PTR,
        clear_base,
        tmpl.as_ptr() as *mut _,
        tmpl.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_MECHANISM_INVALID);

    // 2b. AES key with CKA_DERIVE = false AND CKA_ALLOWED_MECHANISMS = {AES_GCM}
    let allowed_aes_gcm = CKM_AES_GCM.to_ne_bytes();
    let restricted_aes = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[
            (CKA_VALUE, &[0x33u8; 32]),
            (CKA_ALLOWED_MECHANISMS, &allowed_aes_gcm),
        ],
        &[
            (CKA_DERIVE, false),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
        ],
    ));
    let mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_KEY,
        pParameter: void_ptr!(&restricted_aes),
        ulParameterLen: sizeof!(CK_OBJECT_HANDLE),
    };
    let ret = fn_derive_key(
        session,
        &mech as *const _ as CK_MECHANISM_PTR,
        clear_base,
        tmpl.as_ptr() as *mut _,
        tmpl.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_MECHANISM_INVALID);

    // 2c. CKO_DATA object passed as second key must be rejected
    let data_obj = ret_or_panic!(import_object(
        session,
        CKO_DATA,
        &[],
        &[(CKA_VALUE, &[0x44u8; 16])],
        &[],
    ));
    let mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_KEY,
        pParameter: void_ptr!(&data_obj),
        ulParameterLen: sizeof!(CK_OBJECT_HANDLE),
    };
    let ret = fn_derive_key(
        session,
        &mech as *const _ as CK_MECHANISM_PTR,
        clear_base,
        tmpl.as_ptr() as *mut _,
        tmpl.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_KEY_TYPE_INCONSISTENT);

    // 3. Non-secret key (EC private key) passed as second key must be rejected
    #[cfg(feature = "ecdsa")]
    {
        let secp256r1_oid = hex::decode("06082A8648CE3D030107").unwrap();
        let (_, ec_priv) = ret_or_panic!(generate_key_pair(
            session,
            CKM_EC_KEY_PAIR_GEN,
            &[],
            &[(CKA_EC_PARAMS, secp256r1_oid.as_slice())],
            &[(CKA_VERIFY, true)],
            &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_EC)],
            &[],
            &[
                (CKA_DERIVE, true),
                (CKA_SENSITIVE, true),
                (CKA_EXTRACTABLE, false),
            ],
        ));
        let mech = CK_MECHANISM {
            mechanism: CKM_CONCATENATE_BASE_AND_KEY,
            pParameter: void_ptr!(&ec_priv),
            ulParameterLen: sizeof!(CK_OBJECT_HANDLE),
        };
        let ret = fn_derive_key(
            session,
            &mech as *const _ as CK_MECHANISM_PTR,
            clear_base,
            tmpl.as_ptr() as *mut _,
            tmpl.len() as CK_ULONG,
            &mut dk,
        );
        assert_eq!(ret, CKR_KEY_TYPE_INCONSISTENT);
    }

    testtokn.finalize();
}

#[test]
#[serial]
fn test_simplekdf_policy_disabled() {
    let policy_guard =
        SimpleKdfPolicyGuard::set(config::SimpleKdfPolicy::Disabled);

    let mut testtokn = TestToken::initialized_with_simple_kdf_policy(
        "test_simplekdf_policy_disabled",
        None,
        config::SimpleKdfPolicy::Disabled,
    );

    let slot_id = testtokn.get_slot();
    let session = testtokn.get_session(false);

    testtokn.login();

    let mut count: CK_ULONG = 0;
    assert_eq!(
        fn_get_mechanism_list(slot_id, std::ptr::null_mut(), &mut count),
        CKR_OK
    );
    let mut mechs = vec![0 as CK_MECHANISM_TYPE; count as usize];
    assert_eq!(
        fn_get_mechanism_list(slot_id, mechs.as_mut_ptr(), &mut count),
        CKR_OK
    );

    for disabled_mech in [
        CKM_CONCATENATE_BASE_AND_KEY,
        CKM_CONCATENATE_BASE_AND_DATA,
        CKM_CONCATENATE_DATA_AND_BASE,
        CKM_XOR_BASE_AND_DATA,
        CKM_EXTRACT_KEY_FROM_KEY,
    ] {
        assert!(
            !mechs.contains(&disabled_mech),
            "mechanism {:#x} should not be registered when SimpleKdfPolicy::Disabled",
            disabled_mech
        );
    }
    assert!(
        mechs.contains(&CKM_PUB_KEY_FROM_PRIV_KEY),
        "CKM_PUB_KEY_FROM_PRIV_KEY should remain registered when SimpleKdfPolicy::Disabled"
    );

    let key = ret_or_panic!(generate_key(
        session,
        CKM_GENERIC_SECRET_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 16)],
        &[],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
        ],
    ));
    let off: CK_EXTRACT_PARAMS = 0;
    let mech = CK_MECHANISM {
        mechanism: CKM_EXTRACT_KEY_FROM_KEY,
        pParameter: void_ptr!(&off),
        ulParameterLen: sizeof!(CK_EXTRACT_PARAMS),
    };
    let tmpl = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_EXTRACTABLE, false), (CKA_SENSITIVE, true)],
    );
    let mut dk = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mech as *const _ as CK_MECHANISM_PTR,
        key,
        tmpl.as_ptr() as *mut _,
        tmpl.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_MECHANISM_INVALID);

    drop(policy_guard);
    testtokn.finalize();
}

#[test]
#[serial]
fn test_simplekdf_policy_legacy() {
    let policy_guard =
        SimpleKdfPolicyGuard::set(config::SimpleKdfPolicy::Legacy);

    let mut testtokn = TestToken::initialized_with_simple_kdf_policy(
        "test_simplekdf_policy_legacy",
        None,
        config::SimpleKdfPolicy::Legacy,
    );
    let session = testtokn.get_session(false);

    testtokn.login();

    let key = ret_or_panic!(generate_key(
        session,
        CKM_GENERIC_SECRET_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 16)],
        &[],
        &[
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, false),
            (CKA_SENSITIVE, true),
        ],
    ));

    let off: CK_EXTRACT_PARAMS = 0;
    let ext_mech = CK_MECHANISM {
        mechanism: CKM_EXTRACT_KEY_FROM_KEY,
        pParameter: void_ptr!(&off),
        ulParameterLen: sizeof!(CK_EXTRACT_PARAMS),
    };
    let tmpl1 = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 1),
        ],
        &[],
        &[(CKA_EXTRACTABLE, false), (CKA_SENSITIVE, true)],
    );
    let mut dk = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &ext_mech as *const _ as CK_MECHANISM_PTR,
        key,
        tmpl1.as_ptr() as *mut _,
        tmpl1.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_OK);

    let data = vec![0xaa; 4];
    let concat_params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_ptr() as *mut _,
        ulLen: data.len() as CK_ULONG,
    };
    let concat_mech = CK_MECHANISM {
        mechanism: CKM_CONCATENATE_BASE_AND_DATA,
        pParameter: void_ptr!(&concat_params),
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };
    let ret = fn_derive_key(
        session,
        &concat_mech as *const _ as CK_MECHANISM_PTR,
        key,
        tmpl1.as_ptr() as *mut _,
        tmpl1.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_OK);

    drop(policy_guard);
    testtokn.finalize();
}

#[test]
#[parallel]
fn test_simplekdf_policy_config_parsing() {
    let default_conf: config::Config = toml::from_str(
        r#"
[[slots]]
slot = 0
dbtype = "sqlite"
dbargs = "/tmp/test.sql"
"#,
    )
    .unwrap();
    assert_eq!(
        default_conf.simple_kdf_policy,
        config::SimpleKdfPolicy::Strict
    );

    let disabled_conf: config::Config = toml::from_str(
        r#"
simple_kdf_policy = "Disabled"

[[slots]]
slot = 0
dbtype = "sqlite"
dbargs = "/tmp/test.sql"
"#,
    )
    .unwrap();
    assert_eq!(
        disabled_conf.simple_kdf_policy,
        config::SimpleKdfPolicy::Disabled
    );

    let legacy_conf: config::Config = toml::from_str(
        r#"
simple_kdf_policy = "Legacy"

[[slots]]
slot = 0
dbtype = "sqlite"
dbargs = "/tmp/test.sql"
"#,
    )
    .unwrap();
    assert_eq!(
        legacy_conf.simple_kdf_policy,
        config::SimpleKdfPolicy::Legacy
    );
}
