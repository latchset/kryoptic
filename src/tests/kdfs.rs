// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

use crate::pkcs11::vendor::*;
use crate::tests::*;

use itertools::Itertools;
use serial_test::parallel;

#[cfg(feature = "sp800_108")]
#[test]
#[parallel]
fn test_sp800_kdf() {
    let mut testtokn = TestToken::initialized("test_sp800_kdf", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* Generic Secret */
    let handle = ret_or_panic!(generate_key(
        session,
        CKM_GENERIC_SECRET_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_DERIVE, true),],
    ));

    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true)],
    );

    let mut counter_format = CK_SP800_108_COUNTER_FORMAT {
        bLittleEndian: 0,
        ulWidthInBits: 8,
    };

    let mut data_params = [CK_PRF_DATA_PARAM {
        type_: CK_SP800_108_ITERATION_VARIABLE,
        pValue: &mut counter_format as *mut _ as CK_VOID_PTR,
        ulValueLen: sizeof!(CK_SP800_108_COUNTER_FORMAT),
    }];

    let mut params = CK_SP800_108_KDF_PARAMS {
        prfType: CKM_SHA3_384_HMAC,
        ulNumberOfDataParams: data_params.len() as CK_ULONG,
        pDataParams: data_params.as_mut_ptr(),
        ulAdditionalDerivedKeys: 0,
        pAdditionalDerivedKeys: std::ptr::null_mut(),
    };

    let mut derive_mech = CK_MECHANISM {
        mechanism: CKM_SP800_108_COUNTER_KDF,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_SP800_108_KDF_PARAMS),
    };

    let mut handle3 = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut derive_mech,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut handle3,
    );
    assert_eq!(ret, CKR_OK);

    /* try again but derive additional keys */
    let mut handle4 = CK_INVALID_HANDLE;
    let mut handle5 = CK_UNAVAILABLE_INFORMATION;
    let mut handle6 = CK_UNAVAILABLE_INFORMATION;
    let mut addl_keys = [
        CK_DERIVED_KEY {
            pTemplate: derive_template.as_ptr() as *mut _,
            ulAttributeCount: derive_template.len() as CK_ULONG,
            phKey: &mut handle5,
        },
        CK_DERIVED_KEY {
            pTemplate: derive_template.as_ptr() as *mut _,
            ulAttributeCount: derive_template.len() as CK_ULONG,
            phKey: &mut handle6,
        },
    ];
    params.ulAdditionalDerivedKeys = 2;
    params.pAdditionalDerivedKeys = addl_keys.as_mut_ptr();
    let mut derive_mech = CK_MECHANISM {
        mechanism: CKM_SP800_108_COUNTER_KDF,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_SP800_108_KDF_PARAMS),
    };

    let ret = fn_derive_key(
        session,
        &mut derive_mech,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut handle4,
    );
    assert_eq!(ret, CKR_OK);

    /* check each key */
    let mut val: CK_ULONG = 0;
    let attrtmpl = make_ptrs_template(&[(
        CKA_VALUE_LEN,
        void_ptr!(&mut val),
        CK_ULONG_SIZE,
    )]);

    let ret = fn_get_attribute_value(
        session,
        handle3,
        attrtmpl.as_ptr() as *mut _,
        attrtmpl.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(val, 16);

    val = 0;
    let ret = fn_get_attribute_value(
        session,
        handle4,
        attrtmpl.as_ptr() as *mut _,
        attrtmpl.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(val, 16);

    val = 0;
    let ret = fn_get_attribute_value(
        session,
        handle5,
        attrtmpl.as_ptr() as *mut _,
        attrtmpl.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(val, 16);

    val = 0;
    let ret = fn_get_attribute_value(
        session,
        handle6,
        attrtmpl.as_ptr() as *mut _,
        attrtmpl.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(val, 16);

    /* Test Sp800 108 feedback key derivation */
    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 1234),
        ],
        &[],
        &[(CKA_DERIVE, true)],
    );

    let mut counter_format = CK_SP800_108_COUNTER_FORMAT {
        bLittleEndian: 0,
        ulWidthInBits: 32,
    };

    let mut data_params = [
        CK_PRF_DATA_PARAM {
            type_: CK_SP800_108_ITERATION_VARIABLE,
            pValue: std::ptr::null_mut(),
            ulValueLen: 0,
        },
        CK_PRF_DATA_PARAM {
            type_: CK_SP800_108_COUNTER,
            pValue: &mut counter_format as *mut _ as CK_VOID_PTR,
            ulValueLen: sizeof!(CK_SP800_108_COUNTER_FORMAT),
        },
    ];

    /* openssl requires 32 bit IV here */
    #[cfg(feature = "fips")]
    let mut iv = [123u8; 32];

    #[cfg(not(feature = "fips"))]
    let mut iv = [1u8; 5];

    let mut params = CK_SP800_108_FEEDBACK_KDF_PARAMS {
        prfType: CKM_SHA256_HMAC,
        ulNumberOfDataParams: data_params.len() as CK_ULONG,
        pDataParams: data_params.as_mut_ptr(),
        ulIVLen: iv.len() as CK_ULONG,
        pIV: iv.as_mut_ptr(),
        ulAdditionalDerivedKeys: 0,
        pAdditionalDerivedKeys: std::ptr::null_mut(),
    };

    let mut derive_mech = CK_MECHANISM {
        mechanism: CKM_SP800_108_FEEDBACK_KDF,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_SP800_108_FEEDBACK_KDF_PARAMS),
    };

    let mut handle7 = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut derive_mech,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut handle7,
    );
    assert_eq!(ret, CKR_OK);
}

/// Regression test: CK_SP800_108_DKM_LENGTH must embed the derived key length in *bits*
/// (NIST SP 800-108's definition of L), not the bytes that CKA_VALUE_LEN and Kryoptic's
/// internal klen/slen use -- Sp800Operation::derive computed klen/slen in bytes and passed
/// them straight through to dkm_update with no *8 conversion, corrupting every derivation
/// that uses a CK_SP800_108_DKM_LENGTH segment (previously undetected because the only
/// other CKM_SP800_108_COUNTER_KDF test never uses that segment).
///
/// The expected value is independently computed: HMAC-SHA256(KI, counter=1 (32-bit BE) ||
/// L=256 (32-bit BE, the bit-length of a 32-byte key)) -- a single iteration exactly fills a
/// 32-byte output with a 32-byte-digest PRF, so no truncation/concatenation logic is
/// exercised, isolating the DKM-length encoding itself.
///
/// Not run under the fips feature: `src/sp800_108.rs` swaps in an entirely separate
/// OpenSSL-KBKDF-backed implementation (`ossl::kbkdf`) there instead of this file's
/// `native::sp800_108`, and that backend only supports
/// CK_SP800_108_DKM_LENGTH_SUM_OF_SEGMENTS with a 32-bit big-endian width ("OpenSSL
/// limitations", see ossl/kbkdf.rs) -- it rejects this test's SUM_OF_KEYS configuration
/// with CKR_MECHANISM_PARAM_INVALID regardless of this fix, since it never reaches the
/// code this test exists to cover.
#[cfg(all(feature = "sp800_108", not(feature = "fips")))]
#[test]
#[parallel]
fn test_sp800_kdf_dkm_length_is_in_bits() {
    let mut testtokn =
        TestToken::initialized("test_sp800_kdf_dkm_length_is_in_bits", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let ki: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f,
    ];
    let handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, &ki)],
        &[
            (CKA_DERIVE, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    let mut counter_format = CK_SP800_108_COUNTER_FORMAT {
        bLittleEndian: 0,
        ulWidthInBits: 32,
    };
    let mut dkm_format = CK_SP800_108_DKM_LENGTH_FORMAT {
        dkmLengthMethod: CK_SP800_108_DKM_LENGTH_SUM_OF_KEYS,
        bLittleEndian: 0,
        ulWidthInBits: 32,
    };
    let mut data_params = [
        CK_PRF_DATA_PARAM {
            type_: CK_SP800_108_ITERATION_VARIABLE,
            pValue: &mut counter_format as *mut _ as CK_VOID_PTR,
            ulValueLen: sizeof!(CK_SP800_108_COUNTER_FORMAT),
        },
        CK_PRF_DATA_PARAM {
            type_: CK_SP800_108_DKM_LENGTH,
            pValue: &mut dkm_format as *mut _ as CK_VOID_PTR,
            ulValueLen: sizeof!(CK_SP800_108_DKM_LENGTH_FORMAT),
        },
    ];
    let mut params = CK_SP800_108_KDF_PARAMS {
        prfType: CKM_SHA256_HMAC,
        ulNumberOfDataParams: data_params.len() as CK_ULONG,
        pDataParams: data_params.as_mut_ptr(),
        ulAdditionalDerivedKeys: 0,
        pAdditionalDerivedKeys: std::ptr::null_mut(),
    };
    let mut derive_mech = CK_MECHANISM {
        mechanism: CKM_SP800_108_COUNTER_KDF,
        pParameter: &mut params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_SP800_108_KDF_PARAMS),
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

    let mut derived = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut derive_mech,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut derived,
    );
    assert_eq!(ret, CKR_OK);

    let mut extract_template = [CK_ATTRIBUTE {
        type_: CKA_VALUE,
        pValue: std::ptr::null_mut(),
        ulValueLen: 0,
    }];
    let ret = fn_get_attribute_value(
        session,
        derived,
        extract_template.as_mut_ptr(),
        extract_template.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    let mut value = vec![0u8; extract_template[0].ulValueLen as usize];
    extract_template[0].pValue = value.as_mut_ptr() as CK_VOID_PTR;
    let ret = fn_get_attribute_value(
        session,
        derived,
        extract_template.as_mut_ptr(),
        extract_template.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);

    let expected: [u8; 32] = [
        0xf4, 0x1e, 0x7a, 0xa8, 0x7a, 0x28, 0x4c, 0x0d, 0xcf, 0x00, 0x0b, 0xc2,
        0x70, 0x43, 0x54, 0x71, 0xf9, 0xc7, 0x48, 0x28, 0xfb, 0x6f, 0x47, 0x1d,
        0x6d, 0xaa, 0x6d, 0x20, 0x62, 0x9b, 0xd7, 0xe4,
    ];
    assert_eq!(
        value, expected,
        "CK_SP800_108_DKM_LENGTH must embed the derived key length in bits (256), \
         not bytes (32) -- HMAC-SHA256(KI, counter=1 || L) with the wrong L produces a \
         completely different key"
    );

    testtokn.finalize();
}

#[cfg(feature = "sp800_108")]
#[test]
#[parallel]
fn test_sp800_kdf_params_unaligned_and_null() {
    let mut testtokn = TestToken::initialized(
        "test_sp800_kdf_params_unaligned_and_null",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_GENERIC_SECRET_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 16)],
        &[],
        &[(CKA_DERIVE, true)],
    ));

    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true)],
    );

    // 1. null pValue with non-zero ulValueLen for CK_SP800_108_COUNTER_FORMAT -> CKR_MECHANISM_PARAM_INVALID
    let mut data_params_null_cf = [CK_PRF_DATA_PARAM {
        type_: CK_SP800_108_ITERATION_VARIABLE,
        pValue: std::ptr::null_mut(),
        ulValueLen: sizeof!(CK_SP800_108_COUNTER_FORMAT),
    }];
    let mut params_null_cf = CK_SP800_108_KDF_PARAMS {
        prfType: CKM_SHA256_HMAC,
        ulNumberOfDataParams: data_params_null_cf.len() as CK_ULONG,
        pDataParams: data_params_null_cf.as_mut_ptr(),
        ulAdditionalDerivedKeys: 0,
        pAdditionalDerivedKeys: std::ptr::null_mut(),
    };
    let mut derive_mech_null_cf = CK_MECHANISM {
        mechanism: CKM_SP800_108_COUNTER_KDF,
        pParameter: &mut params_null_cf as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_SP800_108_KDF_PARAMS),
    };
    let mut derived = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut derive_mech_null_cf,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut derived,
    );
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

    // 2. null pValue with non-zero ulValueLen for CK_SP800_108_DKM_LENGTH -> CKR_MECHANISM_PARAM_INVALID
    let mut data_params_null_dkm = [CK_PRF_DATA_PARAM {
        type_: CK_SP800_108_DKM_LENGTH,
        pValue: std::ptr::null_mut(),
        ulValueLen: sizeof!(CK_SP800_108_DKM_LENGTH_FORMAT),
    }];
    let mut params_null_dkm = CK_SP800_108_KDF_PARAMS {
        prfType: CKM_SHA256_HMAC,
        ulNumberOfDataParams: data_params_null_dkm.len() as CK_ULONG,
        pDataParams: data_params_null_dkm.as_mut_ptr(),
        ulAdditionalDerivedKeys: 0,
        pAdditionalDerivedKeys: std::ptr::null_mut(),
    };
    let mut derive_mech_null_dkm = CK_MECHANISM {
        mechanism: CKM_SP800_108_COUNTER_KDF,
        pParameter: &mut params_null_dkm as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_SP800_108_KDF_PARAMS),
    };
    let ret = fn_derive_key(
        session,
        &mut derive_mech_null_dkm,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut derived,
    );
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

    // 3. unaligned pValue for CK_SP800_108_COUNTER_FORMAT -> CKR_OK
    #[repr(align(8))]
    struct AlignedBuf([u8; 32]);
    let mut unaligned_cf_buf = AlignedBuf([0u8; 32]);
    let cf = CK_SP800_108_COUNTER_FORMAT {
        bLittleEndian: 0,
        ulWidthInBits: 8,
    };
    let cf_size = std::mem::size_of::<CK_SP800_108_COUNTER_FORMAT>();
    unsafe {
        std::ptr::copy_nonoverlapping(
            &cf as *const _ as *const u8,
            unaligned_cf_buf.0.as_mut_ptr().add(1),
            cf_size,
        );
    }
    let unaligned_cf_ptr = unsafe { unaligned_cf_buf.0.as_mut_ptr().add(1) };
    assert_ne!(
        (unaligned_cf_ptr as usize)
            % std::mem::align_of::<CK_SP800_108_COUNTER_FORMAT>(),
        0
    );

    let mut data_params_unaligned_cf = [CK_PRF_DATA_PARAM {
        type_: CK_SP800_108_ITERATION_VARIABLE,
        pValue: unaligned_cf_ptr as CK_VOID_PTR,
        ulValueLen: sizeof!(CK_SP800_108_COUNTER_FORMAT),
    }];
    let mut params_unaligned_cf = CK_SP800_108_KDF_PARAMS {
        prfType: CKM_SHA256_HMAC,
        ulNumberOfDataParams: data_params_unaligned_cf.len() as CK_ULONG,
        pDataParams: data_params_unaligned_cf.as_mut_ptr(),
        ulAdditionalDerivedKeys: 0,
        pAdditionalDerivedKeys: std::ptr::null_mut(),
    };
    let mut derive_mech_unaligned_cf = CK_MECHANISM {
        mechanism: CKM_SP800_108_COUNTER_KDF,
        pParameter: &mut params_unaligned_cf as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_SP800_108_KDF_PARAMS),
    };
    let ret = fn_derive_key(
        session,
        &mut derive_mech_unaligned_cf,
        handle,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut derived,
    );
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[cfg(feature = "aes")]
#[test]
#[parallel]
fn test_aes_enc_kdf() {
    let mut testtokn = TestToken::initialized("test_aes_enc_kdf", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let aeskey = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 32),],
        &[],
        &[(CKA_DERIVE, true)],
    ));

    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_DERIVE, true)],
    );

    let data = "derive keys data";
    let mut derive_params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_ptr() as CK_BYTE_PTR,
        ulLen: data.len() as CK_ULONG,
    };
    let mut derive_mech = CK_MECHANISM {
        mechanism: CKM_AES_ECB_ENCRYPT_DATA,
        pParameter: &mut derive_params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };

    let mut aeskey2 = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut derive_mech,
        aeskey,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut aeskey2,
    );
    assert_eq!(ret, CKR_OK);

    let mut derive_params = CK_AES_CBC_ENCRYPT_DATA_PARAMS {
        iv: [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        pData: data.as_ptr() as CK_BYTE_PTR,
        length: data.len() as CK_ULONG,
    };
    let mut derive_mech = CK_MECHANISM {
        mechanism: CKM_AES_CBC_ENCRYPT_DATA,
        pParameter: &mut derive_params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_AES_CBC_ENCRYPT_DATA_PARAMS),
    };

    let mut aeskey3 = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut derive_mech,
        aeskey2,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut aeskey3,
    );
    assert_eq!(ret, CKR_OK);
}

#[cfg(feature = "aes")]
#[test]
#[parallel]
fn test_aes_enc_kdf_vectors() {
    let mut testtokn = TestToken::initialized("test_aes_enc_kdf_vectors", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let key: Vec<u8> = (0x00..0x10).collect();
    let aeskey = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, key.as_slice())],
        &[
            (CKA_DERIVE, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    let derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 32),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );

    let mut data: Vec<u8> = (0x40..0x60).collect();

    /* The derived value is the ECB encryption of the data */
    let mut ecb_params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_mut_ptr(),
        ulLen: data.len() as CK_ULONG,
    };
    let mut ecb_mech = CK_MECHANISM {
        mechanism: CKM_AES_ECB_ENCRYPT_DATA,
        pParameter: &mut ecb_params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };
    let mut ecb_key = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut ecb_mech,
        aeskey,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut ecb_key,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(
        hex::encode(ret_or_panic!(extract_key_value(session, ecb_key))),
        "d533e59b45a153ed7e5e9c5dfcfd4aaa3ef0b1a5e3059dab21fce23a7b61c4ca"
    );

    /* The derived value is the CBC encryption of the data under
     * the IV from the parameters */
    let mut cbc_params = CK_AES_CBC_ENCRYPT_DATA_PARAMS {
        iv: [0xa5u8; 16],
        pData: data.as_mut_ptr(),
        length: data.len() as CK_ULONG,
    };
    let mut cbc_mech = CK_MECHANISM {
        mechanism: CKM_AES_CBC_ENCRYPT_DATA,
        pParameter: &mut cbc_params as *mut _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_AES_CBC_ENCRYPT_DATA_PARAMS),
    };
    let mut cbc_key = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut cbc_mech,
        aeskey,
        derive_template.as_ptr() as *mut _,
        derive_template.len() as CK_ULONG,
        &mut cbc_key,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(
        hex::encode(ret_or_panic!(extract_key_value(session, cbc_key))),
        "09c25f3f3d6cad3b2d17c685549fde628529cf04762a5974df55d50d75698c6d"
    );

    testtokn.finalize();
}

#[cfg(feature = "hash")]
#[test]
#[parallel]
fn test_hash_kdf() {
    let mut testtokn = TestToken::initialized("test_hash_kdf", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* run tests with multiple keys */
    for kopt in [
        (CKM_GENERIC_SECRET_KEY_GEN, CKK_GENERIC_SECRET, 16),
        (CKM_AES_KEY_GEN, CKK_AES, 32),
    ] {
        /* New Key */
        let key_handle = ret_or_panic!(generate_key(
            session,
            kopt.0,
            std::ptr::null_mut(),
            0,
            &[(CKA_KEY_TYPE, kopt.1), (CKA_VALUE_LEN, kopt.2),],
            &[],
            &[
                (CKA_DERIVE, true),
                (CKA_SENSITIVE, false),
                (CKA_EXTRACTABLE, true),
            ],
        ));

        /* Test Hash based derivation iwith multiple hashes */
        for hopt in [
            #[cfg(not(feature = "no_sha1"))]
            (CKM_SHA1_KEY_DERIVATION, 20),
            (CKM_SHA224_KEY_DERIVATION, 28),
            (CKM_SHA256_KEY_DERIVATION, 32),
            (CKM_SHA384_KEY_DERIVATION, 48),
            (CKM_SHA512_KEY_DERIVATION, 64),
            (CKM_SHA3_224_KEY_DERIVATION, 28),
            (CKM_SHA3_256_KEY_DERIVATION, 32),
            (CKM_SHA3_384_KEY_DERIVATION, 48),
            (CKM_SHA3_512_KEY_DERIVATION, 64),
        ] {
            /* No length or type */
            let derive_template = make_attr_template(
                &[(CKA_CLASS, CKO_SECRET_KEY)],
                &[],
                &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
            );

            let mut derive_mech = CK_MECHANISM {
                mechanism: hopt.0,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            };

            let mut hashkey1 = CK_INVALID_HANDLE;
            let ret = fn_derive_key(
                session,
                &mut derive_mech,
                key_handle,
                derive_template.as_ptr() as *mut _,
                derive_template.len() as CK_ULONG,
                &mut hashkey1,
            );
            assert_eq!(ret, CKR_OK);

            let mut extract_template = [CK_ATTRIBUTE {
                type_: CKA_VALUE,
                pValue: std::ptr::null_mut(),
                ulValueLen: 0,
            }];

            let ret = fn_get_attribute_value(
                session,
                hashkey1,
                extract_template.as_mut_ptr(),
                extract_template.len() as CK_ULONG,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(extract_template[0].ulValueLen, hopt.1);

            /* Key len too big */
            let derive_template = make_attr_template(
                &[(CKA_CLASS, CKO_SECRET_KEY), (CKA_VALUE_LEN, hopt.1 + 10)],
                &[],
                &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
            );

            let mut hashkey2 = CK_INVALID_HANDLE;
            let ret = fn_derive_key(
                session,
                &mut derive_mech,
                key_handle,
                derive_template.as_ptr() as *mut _,
                derive_template.len() as CK_ULONG,
                &mut hashkey2,
            );
            assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

            /* Valid Key len defined */
            let derive_template = make_attr_template(
                &[(CKA_CLASS, CKO_SECRET_KEY), (CKA_VALUE_LEN, hopt.1 - 10)],
                &[],
                &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
            );
            let mut hashkey2 = CK_INVALID_HANDLE;
            let ret = fn_derive_key(
                session,
                &mut derive_mech,
                key_handle,
                derive_template.as_ptr() as *mut _,
                derive_template.len() as CK_ULONG,
                &mut hashkey2,
            );
            assert_eq!(ret, CKR_OK);

            extract_template[0].ulValueLen = 0;

            let ret = fn_get_attribute_value(
                session,
                hashkey2,
                extract_template.as_mut_ptr(),
                extract_template.len() as CK_ULONG,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(extract_template[0].ulValueLen, hopt.1 - 10);

            /* No length but key type defined */
            let derive_template = make_attr_template(
                &[(CKA_CLASS, CKO_SECRET_KEY), (CKA_KEY_TYPE, CKK_AES)],
                &[],
                &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
            );
            let mut hashkey3 = CK_INVALID_HANDLE;
            let ret = fn_derive_key(
                session,
                &mut derive_mech,
                key_handle,
                derive_template.as_ptr() as *mut _,
                derive_template.len() as CK_ULONG,
                &mut hashkey3,
            );
            assert_eq!(ret, CKR_OK);

            extract_template[0].ulValueLen = 0;

            let len = match hopt.0 {
                CKM_SHA1_KEY_DERIVATION => 16,
                CKM_SHA224_KEY_DERIVATION | CKM_SHA3_224_KEY_DERIVATION => 24,
                _ => 32,
            };

            let ret = fn_get_attribute_value(
                session,
                hashkey3,
                extract_template.as_mut_ptr(),
                extract_template.len() as CK_ULONG,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(extract_template[0].ulValueLen, len);
        }

        /* Key type define and incompatible length */
        let mut derive_mech = CK_MECHANISM {
            mechanism: CKM_SHA256_KEY_DERIVATION,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let derive_template = make_attr_template(
            &[
                (CKA_CLASS, CKO_SECRET_KEY),
                (CKA_KEY_TYPE, CKK_AES),
                (CKA_VALUE_LEN, 42),
            ],
            &[],
            &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
        );

        let mut hashkey4 = CK_INVALID_HANDLE;
        let ret = fn_derive_key(
            session,
            &mut derive_mech,
            key_handle,
            derive_template.as_ptr() as *mut _,
            derive_template.len() as CK_ULONG,
            &mut hashkey4,
        );
        assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

        /* Key type and length defined */
        let derive_template = make_attr_template(
            &[
                (CKA_CLASS, CKO_SECRET_KEY),
                (CKA_KEY_TYPE, CKK_AES),
                (CKA_VALUE_LEN, 32),
            ],
            &[],
            &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
        );
        let mut hashkey4 = CK_INVALID_HANDLE;
        let ret = fn_derive_key(
            session,
            &mut derive_mech,
            key_handle,
            derive_template.as_ptr() as *mut _,
            derive_template.len() as CK_ULONG,
            &mut hashkey4,
        );
        assert_eq!(ret, CKR_OK);

        let mut extract_template =
            make_ptrs_template(&[(CKA_VALUE, std::ptr::null_mut(), 0)]);

        let ret = fn_get_attribute_value(
            session,
            hashkey4,
            extract_template.as_mut_ptr(),
            extract_template.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(extract_template[0].ulValueLen, 32);
    }

    testtokn.finalize();
}

#[cfg(feature = "hkdf")]
#[test]
#[parallel]
fn test_hkdf() {
    let mut testtokn = TestToken::initialized("test_hkdf", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let derive_hash = CKM_SHA256;
    for kopt in [
        (CKM_GENERIC_SECRET_KEY_GEN, CKK_GENERIC_SECRET, 12),
        (CKM_GENERIC_SECRET_KEY_GEN, CKK_GENERIC_SECRET, 32),
        (CKM_HKDF_KEY_GEN, CKK_HKDF, 32),
    ] {
        /* New Key */
        let key_handle = ret_or_panic!(generate_key(
            session,
            kopt.0,
            std::ptr::null_mut(),
            0,
            &[(CKA_KEY_TYPE, kopt.1), (CKA_VALUE_LEN, kopt.2),],
            &[],
            &[
                (CKA_DERIVE, true),
                (CKA_SENSITIVE, false),
                (CKA_EXTRACTABLE, true),
            ],
        ));

        /* Salt Key */
        let salt_handle = ret_or_panic!(generate_key(
            session,
            kopt.0,
            std::ptr::null_mut(),
            0,
            &[(CKA_KEY_TYPE, kopt.1), (CKA_VALUE_LEN, kopt.2),],
            &[],
            &[
                (CKA_DERIVE, true),
                (CKA_SENSITIVE, false),
                (CKA_EXTRACTABLE, true),
            ],
        ));

        let salt_data = "SALT";
        let info_data = "INFO";

        /* Test as many combinations of params as we can */
        let derive_type = [CKM_HKDF_DERIVE, CKM_HKDF_DATA].into_iter();
        let derive_mode =
            [(true, true), (true, false), (false, true)].into_iter();
        let derive_salt_type =
            [CKF_HKDF_SALT_NULL, CKF_HKDF_SALT_DATA, CKF_HKDF_SALT_KEY]
                .into_iter();
        let derive_use_info = [true, false].into_iter();

        for (((mech, mode), salt_type), use_info) in derive_type
            .cartesian_product(derive_mode)
            .cartesian_product(derive_salt_type)
            .cartesian_product(derive_use_info)
        {
            if mech == CKM_HKDF_DATA
                && (mode.0 == false || salt_type == CKF_HKDF_SALT_NULL)
            {
                continue;
            }

            let (obj_class, mut derive_template) = match mech {
                CKM_HKDF_DERIVE => (
                    CKO_SECRET_KEY,
                    make_attr_template(
                        &[
                            (CKA_CLASS, CKO_SECRET_KEY),
                            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                        ],
                        &[],
                        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
                    ),
                ),
                CKM_HKDF_DATA => (
                    CKO_DATA,
                    make_attr_template(
                        &[(CKA_CLASS, CKO_DATA), (CKA_VALUE_LEN, 32)],
                        &[],
                        &[],
                    ),
                ),
                _ => panic!("Bad test data"),
            };

            let hkdf_params = CK_HKDF_PARAMS {
                bExtract: if mode.0 { CK_TRUE } else { CK_FALSE },
                bExpand: if mode.1 { CK_TRUE } else { CK_FALSE },
                prfHashMechanism: derive_hash,
                ulSaltType: salt_type,
                pSalt: match salt_type {
                    CKF_HKDF_SALT_NULL => std::ptr::null_mut(),
                    CKF_HKDF_SALT_DATA => byte_ptr!(salt_data.as_ptr()),
                    CKF_HKDF_SALT_KEY => std::ptr::null_mut(),
                    _ => panic!("Bad test data"),
                },
                ulSaltLen: match salt_type {
                    CKF_HKDF_SALT_NULL => 0,
                    CKF_HKDF_SALT_DATA => salt_data.len() as CK_ULONG,
                    CKF_HKDF_SALT_KEY => 0,
                    _ => panic!("Bad test data"),
                },
                hSaltKey: salt_handle,
                pInfo: match use_info {
                    true => byte_ptr!(info_data.as_ptr()),
                    false => std::ptr::null_mut(),
                },
                ulInfoLen: match use_info {
                    true => info_data.len() as CK_ULONG,
                    false => 0,
                },
            };

            let mut derive_mech = CK_MECHANISM {
                mechanism: mech,
                pParameter: void_ptr!(&hkdf_params),
                ulParameterLen: sizeof!(CK_HKDF_PARAMS),
            };

            let mut drv_handle = CK_INVALID_HANDLE;
            let ret = fn_derive_key(
                session,
                &mut derive_mech,
                key_handle,
                derive_template.as_mut_ptr(),
                derive_template.len() as CK_ULONG,
                &mut drv_handle,
            );
            assert_eq!(ret, CKR_OK);

            let mut class: CK_ULONG = CK_UNAVAILABLE_INFORMATION;
            let mut extract_template = make_ptrs_template(&[
                (CKA_CLASS, void_ptr!(&mut class), CK_ULONG_SIZE),
                (CKA_VALUE, std::ptr::null_mut(), 0),
            ]);

            let ret = fn_get_attribute_value(
                session,
                drv_handle,
                extract_template.as_mut_ptr(),
                extract_template.len() as CK_ULONG,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(class, obj_class);
            assert_eq!(extract_template[1].ulValueLen, 32);

            /* test that we can get correct indicators based on inputs */
            #[cfg(feature = "fips")]
            {
                let mut flags: CK_FLAGS = 0;
                let ret = fn_get_session_validation_flags(
                    session,
                    CKS_LAST_VALIDATION_OK,
                    &mut flags,
                );
                assert_eq!(ret, CKR_OK);
                if kopt.2 < 14 {
                    assert_eq!(flags, 0);
                } else {
                    assert_eq!(flags, crate::fips::indicators::KRF_FIPS);
                }
            }
        }
    }

    /* hkdf-generated.txt
     * A 1200 byte HKDF vector built for https://github.com/pyca/cryptography
     * Created with OpenSSL and verified against a Go implementation
     */

    let hash = CKM_SHA256;
    let ikm = [0x0b; 22];
    let len = 1200;
    let okm = hex::decode(
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d\
         2d9d201395faa4b61a96c8b2fb61057244b36c6ddd287f634795e7d80d5fe2\
         6bfc36def6dc129c29271a0eb7ab14bd2ca88259f8a3a92ac2ec0e3e4fa046\
         a4b90b137ce44a2105152c2db1480a0ac2e999db47e000833856093a641da0\
         82a94429eccf5143b1780234baacfa9d89b850473f2c678f7caa96b00efdac\
         e2d71fd42412465308f2374960b6c3c35d3eaaea0b8f7e595fa9cc5db25a91\
         bc0120bad6223b25e378f514686eedfc9f102e045868e64ab02f1c021868b4\
         e6686e295a10a94524e8730d79b4d3f890c387763a19a248577e9aad8e23ba\
         2bacfc9230fb144a7730d3ceaf799d1de1032951dc1fddea17f96981fbf6b0\
         5e4878df782b497f60c3eb4cff0c249d8c1bbeabca6e66c71cc79314f2bfc7\
         58dd41c9872cbb461e17cff0002a9fdee546953f98dde7d4aa828a68f4ccd9\
         50d371d1eb3839219bfdb9ef911d3602d78bd2f6a970a6c437763c81821e13\
         1325fa77fc8963a021b87caa8e35ad2a37f2237a2143c1966817e4da9912a2\
         013cd7239c5fad2e4599f9ce20bcd8cd0ff1516f9f2496ecce94ccd82cde5c\
         9ef120bbaf640d6292d6916d40d99d9d4657dd2fdf2d4e5a5bbb27446ed58a\
         3d637d0811c555273b0fd3699161acb58205fe6cfd45245249a7ecfc4c3d06\
         68de270e6962d1d19fffa4b8df099cd4022cb0df18ffcffff5b046f0fc082e\
         d16f99b416b7bbd4982ad0afc8b1dc332a8058729065538dbe9422b795a887\
         af9c5d50ee85a60871be14c7f2d1111f197378d99065fb89a0f57b73427927\
         98963f00910e5fad47a64477f41c07ac6058e01932502eb6faa88a6cc21e11\
         5b8e3ddfae8fdcaab60d13d808f3206b4e9da8bd4ae1108b2a01d256a02c91\
         31ea0f6203c8c6e55ec7ae16bb19cf3239490085713679e7c304ce254e2897\
         c0fd3bc97263a562fe161dcf6d21e841eb2266aa1cfaaaf6fc094111ad4b2e\
         4d8e05b50854ae5de83d81842c689a55b1be7d575ac50e81d7708c262c1f70\
         452884c7714abef03b88b85a41e895a0e7529b8d631e5e77583175c80e86e4\
         5802763eaba0471d11fc885b34fa4b5309a9fe49a5215d4aa21041c53a30a1\
         e97250f6445ce537bb3efb1fa17f141db69c7d97ab48cb34c33bef0ded5d4c\
         320fe554a0faea353a5579cb08f072565bbd49d167186f39a298a553f320bb\
         89eaee54151b08deef49b7b630af62b4d7be1f4965a53c67e7d3e34a6d8263\
         ee86f44dfbe019cbe8e3bd4ed0cda06985127ff8d1794e6321891a950f329a\
         ca2b36b16f8a2bb910b1206a5c238ef079df12ecb0f0f7e3e4f8a64bfd23b5\
         7e9d286a1c8d2e9290d9a4f1d20ec100aac7dc90783cb2ecfd69d71a91dcc3\
         913494ebf7a7a00d1051102d7f268e761855b985c2599350f15ee0d4093244\
         113185bc7031d2431ccd9391fcd58a85e068458b644ed265b3f103852a2d7b\
         bf0d2c1d7c02e30ff1ec552f09bc60e36393391cec05926009520af12d9638\
         7cc55b9553e79da8b2eb9303ecf15bb289530c3d65c4cc5a68f8ece60a3752\
         2fe3d0e6ba4ddfb560a45717456cf91c5dc5b8117da68bc49968ec1e35852b\
         bc54e554fb839b35f6c3b5c09530855d8691fc0f126f67346f949bd813a6db\
         44c513d1e61b8c8789eb9e823d1a38862dca1c5331da",
    )
    .expect("Failed to decode hex value");

    let key_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, ikm.as_slice())],
        &[(CKA_DERIVE, true)],
    ));

    let mut derive_template = make_attr_template(
        &[(CKA_CLASS, CKO_DATA), (CKA_VALUE_LEN, len)],
        &[],
        &[],
    );

    let hkdf_params = CK_HKDF_PARAMS {
        bExtract: CK_TRUE,
        bExpand: CK_TRUE,
        prfHashMechanism: hash,
        ulSaltType: CKF_HKDF_SALT_NULL,
        pSalt: std::ptr::null_mut(),
        ulSaltLen: 0,
        hSaltKey: CK_INVALID_HANDLE,
        pInfo: std::ptr::null_mut(),
        ulInfoLen: 0,
    };

    let mut derive_mech = CK_MECHANISM {
        mechanism: CKM_HKDF_DATA,
        pParameter: void_ptr!(&hkdf_params),
        ulParameterLen: sizeof!(CK_HKDF_PARAMS),
    };

    let mut drv_handle = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut derive_mech,
        key_handle,
        derive_template.as_mut_ptr(),
        derive_template.len() as CK_ULONG,
        &mut drv_handle,
    );
    assert_eq!(ret, CKR_OK);

    let mut result = vec![0u8; len as usize];
    let mut extract_template = make_ptrs_template(&[(
        CKA_VALUE,
        void_ptr!(result.as_mut_ptr()),
        len as usize,
    )]);

    let ret = fn_get_attribute_value(
        session,
        drv_handle,
        extract_template.as_mut_ptr(),
        extract_template.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(extract_template[0].ulValueLen, len);
    assert_eq!(result, okm);

    testtokn.finalize();
}

#[cfg(feature = "pbkdf2")]
#[cfg(not(feature = "fips"))]
#[test]
#[parallel]
fn test_pbkdf2() {
    let mut testtokn = TestToken::initialized("test_pbkdf2", None);
    let session = testtokn.get_session(false);

    testtokn.login();

    /* RFC 6070 Test Vectors */
    /* plus test that an empty password also works */
    for test in [
        #[cfg(not(feature = "fips"))]
        #[cfg(feature = "slow")]
        #[cfg(not(feature = "no_sha1"))]
        (
            "password",
            "salt",
            1,
            hex::decode("0c60c80f961f0e71f3a9b524af6012062fe037a6").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA1,
        ),
        #[cfg(not(feature = "fips"))]
        #[cfg(feature = "slow")]
        #[cfg(not(feature = "no_sha1"))]
        (
            "password",
            "salt",
            2,
            hex::decode("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA1,
        ),
        #[cfg(not(feature = "fips"))]
        #[cfg(feature = "slow")]
        #[cfg(not(feature = "no_sha1"))]
        (
            "password",
            "salt",
            4096,
            hex::decode("4b007901b765489abead49d926f721d065a429c1").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA1,
        ),
        #[cfg(feature = "slow")]
        #[cfg(not(feature = "no_sha1"))]
        (
            "password",
            "salt",
            16777216,
            hex::decode("eefe3d61cd4da4e4e9945b3d6ba2158c2634e984").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA1,
        ),
        /* the only vector that passes all FIPS size requirements for salt
         * and iteration count */
        #[cfg(not(feature = "no_sha1"))]
        (
            "passwordPASSWORDpassword",
            "saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            hex::decode("3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038")
                .unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA1,
        ),
        #[cfg(not(feature = "fips"))]
        #[cfg(not(feature = "no_sha1"))]
        (
            "pass\0word",
            "sa\0lt",
            4096,
            hex::decode("56fa6aa75548099dcc37d7f03425e0c3").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA1,
        ),
        #[cfg(not(feature = "fips"))]
        #[cfg(not(feature = "no_sha1"))]
        (
            "",
            "salt",
            1024,
            hex::decode("372bd05001b6ca2a4668e7f4f219204b").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA1,
        ),
        /* PBKDF2 with HMAC-SHA-2 PRFs. These vectors are not copied
         * from an RFC (RFC 7914's PBKDF2-HMAC-SHA-256 vectors use
         * password "passwd", not "password"); each value below was
         * generated with Python's hashlib.pbkdf2_hmac() using
         * password "password", salt "salt", the iteration count in
         * the tuple, and dklen equal to the PRF output length, e.g.
         * hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 1,
         * dklen=32). */
        (
            "password",
            "salt",
            1,
            hex::decode("3c198cbdb9464b7857966bd05b7bc92bc1cc4e6e63155d4e490557fd").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA224,
        ),
        (
            "password",
            "salt",
            2,
            hex::decode("93200ffa96c5776d38fa10abdf8f5bfc0054b9718513df472d2331d2").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA224,
        ),
        (
            "password",
            "salt",
            4096,
            hex::decode("218c453bf90635bd0a21a75d172703ff6108ef603f65bb821aedade1").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA224,
        ),
        (
            "password",
            "salt",
            1,
            hex::decode("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA256,
        ),
        (
            "password",
            "salt",
            2,
            hex::decode("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA256,
        ),
        (
            "password",
            "salt",
            4096,
            hex::decode("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA256,
        ),
        (
            "password",
            "salt",
            1,
            hex::decode("c0e14f06e49e32d73f9f52ddf1d0c5c7191609233631dadd76a567db42b78676b38fc800cc53ddb642f5c74442e62be4").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA384,
        ),
        (
            "password",
            "salt",
            2,
            hex::decode("54f775c6d790f21930459162fc535dbf04a939185127016a04176a0730c6f1f4fb48832ad1261baadd2cedd50814b1c8").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA384,
        ),
        (
            "password",
            "salt",
            4096,
            hex::decode("559726be38db125bc85ed7895f6e3cf574c7a01c080c3447db1e8a76764deb3c307b94853fbe424f6488c5f4f1289626").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA384,
        ),
        (
            "password",
            "salt",
            1,
            hex::decode("867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA512,
        ),
        (
            "password",
            "salt",
            2,
            hex::decode("e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA512,
        ),
        (
            "password",
            "salt",
            4096,
            hex::decode("d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5143f30602641b3d55cd335988cb36b84376060ecd532e039b742a239434af2d5").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA512,
        ),
        (
            "password",
            "salt",
            1,
            hex::decode("b34ab626276a61ce19d2ecb4c7e15f8198a2989abd74ade61cd6b117").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA512_224,
        ),
        (
            "password",
            "salt",
            2,
            hex::decode("b8878ac5e4509c165c1b508961fa3c3afcef3f37b7b081874e718d8d").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA512_224,
        ),
        (
            "password",
            "salt",
            4096,
            hex::decode("ed54af699cc307e08965098bda5ff4e41ea1931f46da771c1ea9128e").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA512_224,
        ),
        (
            "password",
            "salt",
            1,
            hex::decode("4b6a63117d3ec0032624616082c1c1912f56fa5f0c1f94574d515e20e5ddd74a").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA512_256,
        ),
        (
            "password",
            "salt",
            2,
            hex::decode("fcfd108c99cc888ec0af9f184885aff5f02d19a956afad9ccea4d56a482b851b").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA512_256,
        ),
        (
            "password",
            "salt",
            4096,
            hex::decode("f2fbe5f8ec3618bb145279a8c6a8dfa476c282a3ed53d8c257d51ce021d3877d").unwrap(),
            CKP_PKCS5_PBKD2_HMAC_SHA512_256,
        ),
    ] {
        let params = CK_PKCS5_PBKD2_PARAMS2 {
            saltSource: CKZ_DATA_SPECIFIED,
            pSaltSourceData: void_ptr!(test.1.as_ptr()),
            ulSaltSourceDataLen: test.1.len() as CK_ULONG,
            iterations: test.2,
            prf: test.4,
            pPrfData: std::ptr::null_mut(),
            ulPrfDataLen: 0,
            pPassword: test.0.as_ptr() as *const _ as *mut _,
            ulPasswordLen: test.0.len() as CK_ULONG,
        };

        let handle = ret_or_panic!(generate_key(
            session,
            CKM_PKCS5_PBKD2,
            void_ptr!(&params),
            sizeof!(CK_PKCS5_PBKD2_PARAMS2),
            &[
                (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                (CKA_VALUE_LEN, test.3.len() as CK_ULONG),
            ],
            &[],
            &[
                (CKA_WRAP, true),
                (CKA_UNWRAP, true),
                (CKA_SENSITIVE, false),
                (CKA_EXTRACTABLE, true),
            ],
        ));

        let mut result = vec![0u8; test.3.len()];
        let mut extract_template = make_ptrs_template(&[(
            CKA_VALUE,
            void_ptr!(result.as_mut_ptr()),
            result.len(),
        )]);

        let ret = fn_get_attribute_value(
            session,
            handle,
            extract_template.as_mut_ptr(),
            extract_template.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(result, test.3);
    }

    testtokn.finalize();
}

#[cfg(feature = "pbkdf2")]
#[cfg(feature = "fips")]
#[test]
#[parallel]
fn test_pbkdf2_fips() {
    let mut testtokn = TestToken::initialized("test_pbkdf2_fips", None);
    let session = testtokn.get_session(false);

    testtokn.login();

    // 1. SHA-1 PRF must fail with CKR_MECHANISM_PARAM_INVALID
    #[cfg(not(feature = "no_sha1"))]
    {
        let salt = b"saltSALTsaltSALTsaltSALTsaltSALTsalt";
        let password = b"passwordPASSWORDpassword";
        let params_sha1 = CK_PKCS5_PBKD2_PARAMS2 {
            saltSource: CKZ_DATA_SPECIFIED,
            pSaltSourceData: void_ptr!(salt.as_ptr()),
            ulSaltSourceDataLen: salt.len() as CK_ULONG,
            iterations: 4096,
            prf: CKP_PKCS5_PBKD2_HMAC_SHA1,
            pPrfData: std::ptr::null_mut(),
            ulPrfDataLen: 0,
            pPassword: password.as_ptr() as *const _ as *mut _,
            ulPasswordLen: password.len() as CK_ULONG,
        };

        let ret = generate_key(
            session,
            CKM_PKCS5_PBKD2,
            void_ptr!(&params_sha1),
            sizeof!(CK_PKCS5_PBKD2_PARAMS2),
            &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 32)],
            &[],
            &[
                (CKA_WRAP, true),
                (CKA_UNWRAP, true),
                (CKA_SENSITIVE, false),
                (CKA_EXTRACTABLE, true),
            ],
        );
        assert_eq!(ret.unwrap_err().rv(), CKR_MECHANISM_PARAM_INVALID);
    }

    // 2. Approved SHA-256 PRF succeeds and reports FIPS approved
    let salt = b"saltSALTsaltSALTsaltSALTsaltSALTsalt";
    let password = b"passwordPASSWORDpassword";
    let params_sha256 = CK_PKCS5_PBKD2_PARAMS2 {
        saltSource: CKZ_DATA_SPECIFIED,
        pSaltSourceData: void_ptr!(salt.as_ptr()),
        ulSaltSourceDataLen: salt.len() as CK_ULONG,
        iterations: 4096,
        prf: CKP_PKCS5_PBKD2_HMAC_SHA256,
        pPrfData: std::ptr::null_mut(),
        ulPrfDataLen: 0,
        pPassword: password.as_ptr() as *const _ as *mut _,
        ulPasswordLen: password.len() as CK_ULONG,
    };

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_PKCS5_PBKD2,
        void_ptr!(&params_sha256),
        sizeof!(CK_PKCS5_PBKD2_PARAMS2),
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 32)],
        &[],
        &[
            (CKA_DERIVE, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true)
        ],
    ));
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(check_object_validation(session, handle, 1), true);

    testtokn.finalize();
}

#[cfg(feature = "pbkdf2")]
#[test]
#[parallel]
fn test_pbkdf2_zero_iterations() {
    let mut testtokn =
        TestToken::initialized("test_pbkdf2_zero_iterations", None);
    let session = testtokn.get_session(false);

    testtokn.login();

    let salt = b"salt";
    let password = b"password";
    let params = CK_PKCS5_PBKD2_PARAMS2 {
        saltSource: CKZ_DATA_SPECIFIED,
        pSaltSourceData: void_ptr!(salt.as_ptr()),
        ulSaltSourceDataLen: salt.len() as CK_ULONG,
        iterations: 0,
        prf: CKP_PKCS5_PBKD2_HMAC_SHA256,
        pPrfData: std::ptr::null_mut(),
        ulPrfDataLen: 0,
        pPassword: password.as_ptr() as *const _ as *mut _,
        ulPasswordLen: password.len() as CK_ULONG,
    };

    let ret = generate_key(
        session,
        CKM_PKCS5_PBKD2,
        void_ptr!(&params),
        sizeof!(CK_PKCS5_PBKD2_PARAMS2),
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 32)],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    assert_eq!(ret.unwrap_err().rv(), CKR_MECHANISM_PARAM_INVALID);

    testtokn.finalize();
}

#[cfg(feature = "sshkdf")]
#[test]
#[parallel]
fn test_sshkdf() {
    let mut testtokn = TestToken::initialized("test_sshkdf", None);
    let session = testtokn.get_session(false);

    testtokn.login();

    for test in [
        #[cfg(not(any(feature = "fips", feature = "no_sha1")))]
        (
            CKM_SHA_1,
            hex::decode(
                "000001001eb033aab0830ccd612bb4167300fadd3e74ebc7a51941\
                 e374319e84b537452e20c7404ef71f7cb2fbbc86a0b3de6a5481da\
                 9451f71286001558ed2e3ba184553f143aad3a1c7a97b095cbb645\
                 d78202fe9a826b131eeb229f54895abdf108350596cbd9e37d2a7a\
                 18c9efeebb360637d0e1c3ba0d2636d2a84a28451fcb3ae91aa155\
                 ffa69127889244a02df18491d6fc7b4c440d385f7dcab120d7c620\
                 f62a750f032131e8cee361ad9f03e315634f1da4c62e97af50f992\
                 0f847ed0fbef05b0888993bb5029101ae4d384c03fde132c7b3b61\
                 ebccf44fa32c24af984ec29e615d39cce25809178bc18475584566\
                 e4901924493710971fca33dce88f64c25e",
            )
            .unwrap(), /* K */
            hex::decode("82c692ef009ae5874044048bfbdef7438118ca1b").unwrap(), /* H */
            hex::decode("82c692ef009ae5874044048bfbdef7438118ca1b").unwrap(), /* Session ID */
            hex::decode("0f529afc2f2e1c67636822c1b456a798").unwrap(), /* A */
            hex::decode("03b5596d748eef4122e356d10bc85ead").unwrap(), /* B */
            hex::decode(
                "1588f52090daeb6e88e3665e98f5cce933f0fae328a2befbe808ad\
                 c37bf62b34",
            )
            .unwrap(), /* C */
            hex::decode(
                "5b6a435e02777bed749c10790e24d3e5bdff63161c4e2baf334279\
                 33ffa831ff",
            )
            .unwrap(), /* D */
            hex::decode("31bde53364f3445b0de695849b2a96a42ceaf4f3").unwrap(), /* E */
            hex::decode("f39da5279ba483a705e83d837bb97044690ed9bc").unwrap(), /* F */
        ),
        (
            CKM_SHA256,
            hex::decode(
                "000001004b3c931dbc90f471d53c81439b16a1f2b5cae0f327261d\
                 398101d433e1a6eef9d5de7ab6ac4bf24ddbb1329e1cb785a436fb\
                 597f4c7f7fdb087d921ccf8695473a6db93bef4fbc6ebfb6622d49\
                 c17d818b691f07bf268496a88e75199524a43cb597dc839f5e799a\
                 d16f28262ce1b3a2d9874e10af76cee054bad55fb0d0062397caf6\
                 64a6e4d74cdde081904e137c43d5a061259829dd71bc0b1c80e489\
                 c7c67a43bcd35744a2a19f9d953832aba1a4d12900e84f6cb06327\
                 1e0ecbd7c99494809604570817af51774741738ea80b4ce4cc326e\
                 eae3caa959e40528b341aa80cde04acea11bded12be73f7820d0e5\
                 670234f0661d8e3e6b3e82b9fd3411a6da",
            )
            .unwrap(), /* K */
            hex::decode(
                "0eae56989310f527883af6e2b01943e7cd741f6a483bf60415c05b\
                 3387c05eaf",
            )
            .unwrap(), /* H */
            hex::decode(
                "0eae56989310f527883af6e2b01943e7cd741f6a483bf60415c05b\
                 3387c05eaf",
            )
            .unwrap(), /* Session ID */
            hex::decode("28f2016a5d81305e8b03dcc7886e344c").unwrap(), /* A */
            hex::decode("36e3705af889ccc5a9e84170f44b5322").unwrap(), /* B */
            hex::decode(
                "f2ecd739f4423ae5e08639a8465be3a8c33e3bf109da95c3fc73ca\
                 306156a79f",
            )
            .unwrap(), /* C */
            hex::decode(
                "f3d2fc5bf516fc18c656a7fdc1e2e32cc61b2980f8226c8513f894\
                 c31e38ed5f",
            )
            .unwrap(), /* D */
            hex::decode(
                "3fec8dd099f8b61da4eb6058e17aca7a89e10b6e403e83901d29d0\
                 0aaf435b64",
            )
            .unwrap(), /* E */
            hex::decode(
                "cde71f736c0e31e81707b3679b5be187c8056965a08fc2f5d82f94\
                 5cbec975bd",
            )
            .unwrap(), /* F */
        ),
        (
            CKM_SHA384,
            hex::decode(
                "0000010100d4af17edd4baccef26d37991a62e124a78dc0a3136ce\
                 8adb0fbbfa8ca9e41fdb589b24f78e953801c05a405353dd7ef12f\
                 ad6872ef0b6a8a094453bf8600aed0355836f97ca6692a2523f000\
                 6e51de272acb05e57645e69654bc00fa8aec453381a6d0177649d7\
                 c191c9456579a02d25201b3307113cb89c00d7f797cdad28c91f41\
                 6edc2e63d2f9647ab3e47c959357930f01721f992ef332081bf5e3\
                 8ae3a75e24212d079fd1280d5979962c5414a90bc2e99454b1549c\
                 f1b403c03a3b0857bd32efd4b41c7deeca452f11256bac9fdb8dce\
                 eef6492ad804a80de67d916a57ec2a00ce6115d2bcc4bd8fa7f466\
                 44088b9370597efacd0d6c937690d6248172",
            )
            .unwrap(), /* K */
            hex::decode(
                "c05cd92556dc72044c4969ccf09d1c7551fd725cdc42f16a15e69e\
                 c9d89d75a366c9268277fee763a38d95543aa3652e",
            )
            .unwrap(), /* H */
            hex::decode(
                "c05cd92556dc72044c4969ccf09d1c7551fd725cdc42f16a15e69e\
                 c9d89d75a366c9268277fee763a38d95543aa3652e",
            )
            .unwrap(), /* Session ID */
            hex::decode("f727aecee81f151d552d4c6b165bef3b").unwrap(), /* A */
            hex::decode("f4c72877550b4a24487d377d50739b63").unwrap(), /* B */
            hex::decode(
                "cc4e387b44068ca27da3646f5d2595d5a8b80732992bbe2336097c\
                 af6c64cbbb",
            )
            .unwrap(), /* C */
            hex::decode(
                "a586ca518c54812f57c10a6d0e7499489490d5de062e424e9a9c41\
                 ffd367981a",
            )
            .unwrap(), /* D */
            hex::decode(
                "0d587549efd9fdf1fcbc4ff56620f9a2b9138db9873c537d2b5071\
                 eae7799f3649d769ae6300752972a891d36c4addf2",
            )
            .unwrap(), /* E */
            hex::decode(
                "35dd32a9425db34efd622e6516296b4652f4cffdcff8fb61b61df0\
                 54144672e21bb0e43da674493360269fcc1d96fa85",
            )
            .unwrap(), /* F */
        ),
        (
            CKM_SHA512,
            hex::decode(
                "0000010100b5ec7df0e63b61d9e676f055d467ea76ac2a4f9242a17\
                 982f614dcf3e2a41e5270de58c0ed508d16bad51eef5ae1ff6c4428\
                 0ff983d441664e23681c5ba883a53841136e8e40d8027022a86cde2\
                 2790a8714db49183ce6af7c53044d8218a2a7b5778bae1e9fdeccef\
                 1780cf0005495818bf6300a95d9653a079f70f55117c369f4250ec3\
                 397be371eff7e5d066a5396ddb184ebe0ad8b81db2d462396769260\
                 2e8960bd3eb560b1b348771abe94921ba9e802caef648937133cc12\
                 9028954b0316d4996a92b65c1e65317ab1a2989027bef3e80c69d02\
                 bfd0e765af9ec1060ca49549d181b45d670eb66f872030dba6a017d\
                 4f8c61f68f733ee3b92302ad640",
            )
            .unwrap(), /* K */
            hex::decode(
                "d77e95d23d1fcdac73d3aa1907b952aba5f842b8755e1bc99268d1\
                 74f2515187523e1572857c5b2c144929fe47b859b13323aaec1f73\
                 b5dac7ee72cd0e29e337",
            )
            .unwrap(), /* H */
            hex::decode(
                "d77e95d23d1fcdac73d3aa1907b952aba5f842b8755e1bc99268d1\
                 74f2515187523e1572857c5b2c144929fe47b859b13323aaec1f73\
                 b5dac7ee72cd0e29e337",
            )
            .unwrap(), /* Session ID */
            hex::decode("bd59bb5679b272a6e93c1d0267b868b9").unwrap(), /* A */
            hex::decode("c99c79493d4ccef62f08a21d19b3294c").unwrap(), /* B */
            hex::decode(
                "c76f1ff0a3933433c3869444f8dafa0bc672b62f4d4ab79c645c3b\
                 aa7ea557d4",
            )
            .unwrap(), /* C */
            hex::decode(
                "23c39f34b3c80b37915f0be671cb3a91c3483288097694d4218647\
                 323a2dcb47",
            )
            .unwrap(), /* D */
            hex::decode(
                "4bd4bd7d0e84ccf31444b3ad1cb92490138342b8748af1ad525c0f\
                 124db13e995bb98f47468b2378e668a938970054f017e610ced872\
                 4a81319140fbc6b96898",
            )
            .unwrap(), /* E */
            hex::decode(
                "3ac38453d0243a62e87b74d1b9ca0b992012f09d3e0924fe1a1e9f\
                 d1e1752ae9d5776ee7e66670203bb1ad5af1a0e7ff7a9fcc348185\
                 8416500afa448d23f101",
            )
            .unwrap(), /* F */
        ),
    ] {
        let handle = ret_or_panic!(import_object(
            session,
            CKO_SECRET_KEY,
            &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
            &[(CKA_VALUE, test.1.as_slice())],
            &[
                (CKA_DERIVE, true),
                (CKA_SENSITIVE, false),
                (CKA_EXTRACTABLE, true),
            ],
        ));

        for kt in [
            (b"A", test.4),
            (b"B", test.5),
            (b"C", test.6),
            (b"D", test.7),
            (b"E", test.8),
            (b"F", test.9),
        ] {
            let sshkdf_params = KR_SSHKDF_PARAMS {
                prfHashMechanism: test.0,
                derivedKeyType: kt.0[0],
                pExchangeHash: byte_ptr!(test.2.as_ptr()),
                ulExchangeHashLen: test.2.len() as CK_ULONG,
                pSessionId: byte_ptr!(test.3.as_ptr()),
                ulSessionIdLen: test.3.len() as CK_ULONG,
            };

            let mut derive_template = match kt.0 {
                b"A" | b"B" => make_attr_template(
                    &[
                        (CKA_CLASS, CKO_DATA),
                        (CKA_VALUE_LEN, kt.1.len() as CK_ULONG),
                    ],
                    &[],
                    &[],
                ),
                b"C" | b"D" | b"E" | b"F" => make_attr_template(
                    &[
                        (CKA_CLASS, CKO_SECRET_KEY),
                        (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                        (CKA_VALUE_LEN, kt.1.len() as CK_ULONG),
                    ],
                    &[],
                    &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
                ),
                _ => panic!("What?"),
            };

            let mut derive_mech = CK_MECHANISM {
                mechanism: KRM_SSHKDF_DERIVE,
                pParameter: void_ptr!(&sshkdf_params),
                ulParameterLen: sizeof!(KR_SSHKDF_PARAMS),
            };

            let mut drv_handle = CK_INVALID_HANDLE;
            let ret = fn_derive_key(
                session,
                &mut derive_mech,
                handle,
                derive_template.as_mut_ptr(),
                derive_template.len() as CK_ULONG,
                &mut drv_handle,
            );
            assert_eq!(ret, CKR_OK);

            let mut result = vec![0u8; kt.1.len()];
            let mut extract_template = make_ptrs_template(&[(
                CKA_VALUE,
                void_ptr!(result.as_mut_ptr()),
                kt.1.len(),
            )]);

            let ret = fn_get_attribute_value(
                session,
                drv_handle,
                extract_template.as_mut_ptr(),
                extract_template.len() as CK_ULONG,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(result, kt.1);
        }
    }

    testtokn.finalize();
}

#[cfg(feature = "hkdf")]
#[test]
#[parallel]
fn test_hkdf_from_data_object() {
    let mut testtokn =
        TestToken::initialized("test_hkdf_from_data_object", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* 1. Create a CKO_DATA object (32 bytes) */
    let data_ikm = [0xabu8; 32];
    let data_handle = ret_or_panic!(import_object(
        session,
        CKO_DATA,
        &[],
        &[(CKA_VALUE, data_ikm.as_slice())],
        &[],
    ));

    let salt_data = "SALT";
    let hkdf_params = CK_HKDF_PARAMS {
        bExtract: CK_TRUE,
        bExpand: CK_TRUE,
        prfHashMechanism: CKM_SHA256,
        ulSaltType: CKF_HKDF_SALT_DATA,
        pSalt: byte_ptr!(salt_data.as_ptr()),
        ulSaltLen: salt_data.len() as CK_ULONG,
        hSaltKey: CK_INVALID_HANDLE,
        pInfo: std::ptr::null_mut(),
        ulInfoLen: 0,
    };

    let mut derive_mech = CK_MECHANISM {
        mechanism: CKM_HKDF_DERIVE,
        pParameter: void_ptr!(&hkdf_params),
        ulParameterLen: sizeof!(CK_HKDF_PARAMS),
    };

    let mut derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 32),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );

    let mut drv_handle = CK_INVALID_HANDLE;

    /* Valid case: should work */
    let ret = fn_derive_key(
        session,
        &mut derive_mech,
        data_handle,
        derive_template.as_mut_ptr(),
        derive_template.len() as CK_ULONG,
        &mut drv_handle,
    );
    assert_eq!(ret, CKR_OK);

    /* 2. Invalid case: bExtract = false */
    {
        let mut params = hkdf_params;
        params.bExtract = CK_FALSE;
        let mut mech = derive_mech;
        mech.pParameter = void_ptr!(&params);
        let ret = fn_derive_key(
            session,
            &mut mech,
            data_handle,
            derive_template.as_mut_ptr(),
            derive_template.len() as CK_ULONG,
            &mut drv_handle,
        );
        assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);
    }

    /* 3. Invalid case: Wrong size (data object is 32, hash is SHA256 (32), but let's change data size) */
    let small_data_ikm = [0xabu8; 16];
    let small_data_handle = ret_or_panic!(import_object(
        session,
        CKO_DATA,
        &[],
        &[(CKA_VALUE, small_data_ikm.as_slice())],
        &[],
    ));
    let ret = fn_derive_key(
        session,
        &mut derive_mech,
        small_data_handle,
        derive_template.as_mut_ptr(),
        derive_template.len() as CK_ULONG,
        &mut drv_handle,
    );
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

    /* 4. Invalid case: Null salt */
    {
        let mut params = hkdf_params;
        params.ulSaltType = CKF_HKDF_SALT_NULL;
        params.pSalt = std::ptr::null_mut();
        params.ulSaltLen = 0;
        let mut mech = derive_mech;
        mech.pParameter = void_ptr!(&params);
        let ret = fn_derive_key(
            session,
            &mut mech,
            data_handle,
            derive_template.as_mut_ptr(),
            derive_template.len() as CK_ULONG,
            &mut drv_handle,
        );
        assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);
    }

    testtokn.finalize();
}

#[cfg(feature = "hkdf")]
#[test]
#[parallel]
fn test_hkdf_key_gen_indicators() {
    let mut testtokn =
        TestToken::initialized("test_hkdf_key_gen_indicators", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    // CKM_HKDF_KEY_GEN has restriction: step_and_range!(256, 384, 512; 160, 224)
    // In bytes: range 20..=28 bytes, steps 32, 48, 64 bytes.

    // 1. Key in range [160, 224] bits: 24 bytes (192 bits) - approved
    let h192 = ret_or_panic!(generate_key(
        session,
        CKM_HKDF_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_HKDF), (CKA_VALUE_LEN, 24)],
        &[],
        &[(CKA_DERIVE, true)],
    ));
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(check_object_validation(session, h192, 1), true);

    // 2. Key matching discrete step: 32 bytes (256 bits) - approved
    let h256 = ret_or_panic!(generate_key(
        session,
        CKM_HKDF_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_HKDF), (CKA_VALUE_LEN, 32)],
        &[],
        &[(CKA_DERIVE, true)],
    ));
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(check_object_validation(session, h256, 1), true);

    // 3. Key outside range and steps: 16 bytes (128 bits < 160 bits) - not approved
    let h128 = ret_or_panic!(generate_key(
        session,
        CKM_HKDF_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_HKDF), (CKA_VALUE_LEN, 16)],
        &[],
        &[(CKA_DERIVE, true)],
    ));
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(check_object_validation(session, h128, 0), true);

    testtokn.finalize();
}

#[cfg(feature = "hkdf")]
#[test]
#[parallel]
fn test_hkdf_salt_key_allowed_mechs() {
    let mut testtokn =
        TestToken::initialized("test_hkdf_salt_key_allowed_mechs", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let base_allowed = CKM_HKDF_DERIVE.to_ne_bytes();
    let base_key = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[
            (CKA_VALUE, &[0x11u8; 32]),
            (CKA_ALLOWED_MECHANISMS, &base_allowed),
        ],
        &[(CKA_DERIVE, true)],
    ));

    let salt_allowed_ok = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[
            (CKA_VALUE, &[0x22u8; 32]),
            (CKA_ALLOWED_MECHANISMS, &base_allowed),
        ],
        &[(CKA_DERIVE, true)],
    ));

    let hmac_only = CKM_SHA256_HMAC.to_ne_bytes();
    let salt_allowed_bad = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[
            (CKA_VALUE, &[0x33u8; 32]),
            (CKA_ALLOWED_MECHANISMS, &hmac_only),
        ],
        &[(CKA_DERIVE, true)],
    ));

    let salt_no_derive = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, &[0x44u8; 32])],
        &[(CKA_DERIVE, false)],
    ));

    let mut derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 32),
        ],
        &[],
        &[(CKA_SENSITIVE, true), (CKA_EXTRACTABLE, false)],
    );

    for (salt_key, expected_rv) in [
        (salt_allowed_ok, CKR_OK),
        (salt_allowed_bad, CKR_MECHANISM_INVALID),
        (salt_no_derive, CKR_KEY_FUNCTION_NOT_PERMITTED),
    ] {
        let hkdf_params = CK_HKDF_PARAMS {
            bExtract: CK_TRUE,
            bExpand: CK_TRUE,
            prfHashMechanism: CKM_SHA256,
            ulSaltType: CKF_HKDF_SALT_KEY,
            pSalt: std::ptr::null_mut(),
            ulSaltLen: 0,
            hSaltKey: salt_key,
            pInfo: std::ptr::null_mut(),
            ulInfoLen: 0,
        };
        let mut mech = CK_MECHANISM {
            mechanism: CKM_HKDF_DERIVE,
            pParameter: void_ptr!(&hkdf_params),
            ulParameterLen: sizeof!(CK_HKDF_PARAMS),
        };
        let mut dk = CK_INVALID_HANDLE;
        let ret = fn_derive_key(
            session,
            &mut mech,
            base_key,
            derive_template.as_mut_ptr(),
            derive_template.len() as CK_ULONG,
            &mut dk,
        );
        assert_eq!(ret, expected_rv);
    }

    testtokn.finalize();
}

#[cfg(all(feature = "hkdf", feature = "aes"))]
#[test]
#[parallel]
fn test_hkdf_and_encrypt_data_param_validation() {
    let mut testtokn =
        TestToken::initialized("test_hkdf_param_validation", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let base_key = ret_or_panic!(generate_key(
        session,
        CKM_GENERIC_SECRET_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 32)],
        &[],
        &[(CKA_DERIVE, true)],
    ));

    /* prfHashMechanism is the base hash mechanism, not the HMAC
     * mechanism built on it (PKCS#11 3.2, 6.62.2) */
    for prf in [CKM_SHA256_HMAC, CKM_SHA256_HMAC_GENERAL] {
        let hkdf_params = CK_HKDF_PARAMS {
            bExtract: CK_TRUE,
            bExpand: CK_TRUE,
            prfHashMechanism: prf,
            ulSaltType: CKF_HKDF_SALT_NULL,
            pSalt: std::ptr::null_mut(),
            ulSaltLen: 0,
            hSaltKey: CK_INVALID_HANDLE,
            pInfo: std::ptr::null_mut(),
            ulInfoLen: 0,
        };
        let mut mech = CK_MECHANISM {
            mechanism: CKM_HKDF_DERIVE,
            pParameter: void_ptr!(&hkdf_params),
            ulParameterLen: sizeof!(CK_HKDF_PARAMS),
        };
        let mut derive_template = make_attr_template(
            &[
                (CKA_CLASS, CKO_SECRET_KEY),
                (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                (CKA_VALUE_LEN, 32),
            ],
            &[],
            &[],
        );
        let mut dk = CK_INVALID_HANDLE;
        let ret = fn_derive_key(
            session,
            &mut mech,
            base_key,
            derive_template.as_mut_ptr(),
            derive_template.len() as CK_ULONG,
            &mut dk,
        );
        assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);
    }

    /* HKDF-Expand can produce at most 255 * HashLen bytes
     * (RFC 5869, section 2.3) */
    let hkdf_params = CK_HKDF_PARAMS {
        bExtract: CK_TRUE,
        bExpand: CK_TRUE,
        prfHashMechanism: CKM_SHA256,
        ulSaltType: CKF_HKDF_SALT_NULL,
        pSalt: std::ptr::null_mut(),
        ulSaltLen: 0,
        hSaltKey: CK_INVALID_HANDLE,
        pInfo: std::ptr::null_mut(),
        ulInfoLen: 0,
    };
    let mut mech = CK_MECHANISM {
        mechanism: CKM_HKDF_DERIVE,
        pParameter: void_ptr!(&hkdf_params),
        ulParameterLen: sizeof!(CK_HKDF_PARAMS),
    };
    let mut derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 255 * 32 + 1),
        ],
        &[],
        &[],
    );
    let mut dk = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mech,
        base_key,
        derive_template.as_mut_ptr(),
        derive_template.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_KEY_SIZE_RANGE);

    /* Key derivation by data encryption cannot produce a key
     * longer than the data that is encrypted */
    let aes_key = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 32)],
        &[],
        &[(CKA_DERIVE, true)],
    ));
    let data = [0x5au8; 16];
    let mut derive_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 32),
        ],
        &[],
        &[],
    );

    let mut ecb_params = CK_KEY_DERIVATION_STRING_DATA {
        pData: data.as_ptr() as CK_BYTE_PTR,
        ulLen: data.len() as CK_ULONG,
    };
    let mut mech = CK_MECHANISM {
        mechanism: CKM_AES_ECB_ENCRYPT_DATA,
        pParameter: void_ptr!(&mut ecb_params),
        ulParameterLen: sizeof!(CK_KEY_DERIVATION_STRING_DATA),
    };
    let mut dk = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mech,
        aes_key,
        derive_template.as_mut_ptr(),
        derive_template.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_DATA_LEN_RANGE);

    let mut cbc_params = CK_AES_CBC_ENCRYPT_DATA_PARAMS {
        iv: [0u8; 16],
        pData: data.as_ptr() as CK_BYTE_PTR,
        length: data.len() as CK_ULONG,
    };
    let mut mech = CK_MECHANISM {
        mechanism: CKM_AES_CBC_ENCRYPT_DATA,
        pParameter: void_ptr!(&mut cbc_params),
        ulParameterLen: sizeof!(CK_AES_CBC_ENCRYPT_DATA_PARAMS),
    };
    let mut dk = CK_INVALID_HANDLE;
    let ret = fn_derive_key(
        session,
        &mut mech,
        aes_key,
        derive_template.as_mut_ptr(),
        derive_template.len() as CK_ULONG,
        &mut dk,
    );
    assert_eq!(ret, CKR_DATA_LEN_RANGE);

    testtokn.finalize();
}
