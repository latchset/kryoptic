// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

use crate::attribute::{AttrType, Attribute};
use crate::tests::*;
use std::fs;

use serial_test::parallel;

#[test]
#[parallel]
fn test_secret_key() {
    let mut testtokn = TestToken::initialized("test_secret_key", None);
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
        &[
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    /* check some attributes */
    if let Some(err) = check_attributes(
        session,
        handle,
        &[(CKA_KEY_GEN_MECHANISM, CKM_GENERIC_SECRET_KEY_GEN)],
        &[],
        &[(CKA_LOCAL, true)],
    ) {
        panic!("{}", err);
    }

    /* Test CKA_ALLOWED_MECHANISMS absent -> CKR_ATTRIBUTE_TYPE_INVALID */
    let mut tmpl = make_ptrs_template(&[(
        CKA_ALLOWED_MECHANISMS,
        std::ptr::null_mut(),
        0,
    )]);
    let ret = fn_get_attribute_value(
        session,
        handle,
        tmpl.as_mut_ptr(),
        tmpl.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_ATTRIBUTE_TYPE_INVALID);
    assert_eq!(tmpl[0].ulValueLen, CK_UNAVAILABLE_INFORMATION);

    /* Test CKA_ALLOWED_MECHANISMS */

    let allowed = CKM_AES_ECB.to_ne_bytes();
    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 16),],
        &[(CKA_ALLOWED_MECHANISMS, &allowed)],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    /* Test disallowed mech fails */
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_CBC,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    let ret = fn_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_MECHANISM_INVALID);

    /* Now check that init with allowed mech succeeds */
    let data = "0123456789ABCDEF";
    let _ = ret_or_panic!(encrypt(
        session,
        handle,
        data.as_bytes(),
        &CK_MECHANISM {
            mechanism: CKM_AES_ECB,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        },
    ));

    testtokn.finalize();
}

#[cfg(feature = "rsa")]
#[test]
#[parallel]
fn test_rsa_key() {
    let mut testtokn = TestToken::initialized("test_rsa_key", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* RSA key pair */
    let (pubkey, prikey) = ret_or_panic!(generate_key_pair(
        session,
        CKM_RSA_PKCS_KEY_PAIR_GEN,
        &[(CKA_MODULUS_BITS, 2048)],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_VERIFY, true), (CKA_WRAP, true),],
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_RSA),],
        &[],
        &[
            (CKA_PRIVATE, true),
            (CKA_SENSITIVE, true),
            (CKA_TOKEN, true),
            (CKA_DECRYPT, true),
            (CKA_SIGN, true),
            (CKA_UNWRAP, true),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    let data = "plaintext";
    let sig = ret_or_panic!(sig_gen(
        session,
        prikey,
        data.as_bytes(),
        &CK_MECHANISM {
            mechanism: CKM_SHA256_RSA_PKCS,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        },
    ));
    assert_eq!(sig.len(), 256);

    assert_eq!(
        CKR_OK,
        sig_verify(
            session,
            pubkey,
            data.as_bytes(),
            sig.as_slice(),
            &CK_MECHANISM {
                mechanism: CKM_SHA256_RSA_PKCS,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            },
        )
    );

    /* Wrap RSA key in AES */
    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 16),],
        &[],
        &[
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_ECB,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    let mut wrapped = vec![0u8; 65536];

    /* Get length */
    let mut wrapped_len = 0;
    let ret = fn_wrap_key(
        session,
        &mut mechanism,
        handle,
        prikey,
        std::ptr::null_mut(),
        &mut wrapped_len,
    );
    assert_eq!(ret, CKR_OK);

    let ret = fn_wrap_key(
        session,
        &mut mechanism,
        handle,
        prikey,
        wrapped.as_mut_ptr(),
        &mut wrapped_len,
    );
    assert_eq!(ret, CKR_OK);

    let mut pri_template = make_attr_template(
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_RSA)],
        &[],
        &[
            (CKA_PRIVATE, true),
            (CKA_SENSITIVE, true),
            (CKA_TOKEN, true),
            (CKA_DECRYPT, true),
            (CKA_SIGN, true),
            (CKA_UNWRAP, true),
            (CKA_EXTRACTABLE, true),
        ],
    );

    let mut prikey2 = CK_INVALID_HANDLE;
    let ret = fn_unwrap_key(
        session,
        &mut mechanism,
        handle,
        wrapped.as_mut_ptr(),
        wrapped_len,
        pri_template.as_mut_ptr(),
        pri_template.len() as CK_ULONG,
        &mut prikey2,
    );
    assert_eq!(ret, CKR_OK);

    /* Test the unwrapped key can be used */
    let data = "plaintext";
    let sig = ret_or_panic!(sig_gen(
        session,
        prikey2,
        data.as_bytes(),
        &CK_MECHANISM {
            mechanism: CKM_SHA256_RSA_PKCS,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        },
    ));
    assert_eq!(sig.len(), 256);

    /* And signature verified by the original public key */
    assert_eq!(
        CKR_OK,
        sig_verify(
            session,
            pubkey,
            data.as_bytes(),
            sig.as_slice(),
            &CK_MECHANISM {
                mechanism: CKM_SHA256_RSA_PKCS,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            },
        )
    );

    #[cfg(not(feature = "fips"))]
    {
        /* Wrap AES Key in RSA PKCS */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_RSA_PKCS,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut wrapped_len = wrapped.len() as CK_ULONG;

        let ret = fn_wrap_key(
            session,
            &mut mechanism,
            pubkey,
            handle,
            wrapped.as_mut_ptr(),
            &mut wrapped_len,
        );
        assert_eq!(ret, CKR_OK);

        /* need to unwrap the key with a template that
         * will work for an encryption operation */
        let mut template = make_attr_template(
            &[
                (CKA_CLASS, CKO_SECRET_KEY),
                (CKA_KEY_TYPE, CKK_AES),
                (CKA_VALUE_LEN, 16),
            ],
            &[],
            &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true)],
        );

        let mut handle2 = CK_INVALID_HANDLE;
        let ret = fn_unwrap_key(
            session,
            &mut mechanism,
            prikey,
            wrapped.as_mut_ptr(),
            wrapped_len,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut handle2,
        );
        assert_eq!(ret, CKR_OK);

        /* test the unwrapped key works */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_ECB,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let ret = fn_encrypt_init(session, &mut mechanism, handle2);
        assert_eq!(ret, CKR_OK);

        /* init is sufficient to ensure the key is well formed,
         * terminate current operation */
        let ret = fn_encrypt_init(session, std::ptr::null_mut(), handle2);
        assert_eq!(ret, CKR_OK);
    }

    /* RSA 4k key pair */
    let (pubkey, prikey) = ret_or_panic!(generate_key_pair(
        session,
        CKM_RSA_PKCS_KEY_PAIR_GEN,
        &[(CKA_MODULUS_BITS, 4096)],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_VERIFY, true), (CKA_WRAP, true),],
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_RSA),],
        &[],
        &[
            (CKA_PRIVATE, true),
            (CKA_SENSITIVE, true),
            (CKA_TOKEN, true),
            (CKA_DECRYPT, true),
            (CKA_SIGN, true),
            (CKA_UNWRAP, true),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    let data = "plaintext";
    let sig = ret_or_panic!(sig_gen(
        session,
        prikey,
        data.as_bytes(),
        &CK_MECHANISM {
            mechanism: CKM_SHA256_RSA_PKCS,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        },
    ));
    assert_eq!(sig.len(), 512);

    assert_eq!(
        CKR_OK,
        sig_verify(
            session,
            pubkey,
            data.as_bytes(),
            sig.as_slice(),
            &CK_MECHANISM {
                mechanism: CKM_SHA256_RSA_PKCS,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            },
        )
    );

    testtokn.finalize();
}

#[cfg(any(feature = "ecdsa", feature = "eddsa", feature = "ec_montgomery"))]
#[test]
#[parallel]
fn test_ec_keys() {
    let mut testtokn = TestToken::initialized("test_ec_keys", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    struct TestData {
        ec_params: Vec<u8>,
        key_type: CK_KEY_TYPE,
        key_gen: CK_MECHANISM_TYPE,
        op_flags: (CK_ATTRIBUTE_TYPE, CK_ATTRIBUTE_TYPE),
        op_alg: CK_MECHANISM_TYPE,
        out_size: usize,
        fips_indicator: CK_FLAGS,
    }

    let mut testdata = Vec::<TestData>::new();
    #[cfg(feature = "ecdsa")]
    testdata.push(TestData {
        ec_params: hex::decode(
            "06052B81040022", // secp384r1
        )
        .expect("Failed to decode hex ec_params"),
        key_type: CKK_EC,
        key_gen: CKM_EC_KEY_PAIR_GEN,
        op_flags: (CKA_VERIFY, CKA_SIGN),
        op_alg: CKM_ECDSA_SHA256,
        out_size: 96,
        fips_indicator: 1,
    });
    #[cfg(feature = "eddsa")]
    testdata.push(TestData {
        ec_params: hex::decode(
            "130c656477617264733235353139", // edwards25519
        )
        .expect("Failed to decode hex ec_params"),
        key_type: CKK_EC_EDWARDS,
        key_gen: CKM_EC_EDWARDS_KEY_PAIR_GEN,
        op_flags: (CKA_VERIFY, CKA_SIGN),
        op_alg: CKM_EDDSA,
        out_size: 64,
        fips_indicator: 1,
    });
    #[cfg(feature = "ec_montgomery")]
    testdata.push(TestData {
        ec_params: hex::decode("130a63757276653235353139")
            .expect("Failed to decode hex ec_params"),
        key_type: CKK_EC_MONTGOMERY,
        key_gen: CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
        op_flags: (CKA_DERIVE, CKA_DERIVE),
        op_alg: CK_UNAVAILABLE_INFORMATION,
        out_size: 0,
        fips_indicator: 0,
    });
    let data = "plaintext";

    /* Key for wrapping tests */
    let wk_handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 16),],
        &[],
        &[
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    for t in &testdata {
        let (pubkey, prikey) = ret_or_panic!(generate_key_pair(
            session,
            t.key_gen,
            &[(CKA_CLASS, CKO_PUBLIC_KEY), (CKA_KEY_TYPE, t.key_type),],
            &[(CKA_EC_PARAMS, t.ec_params.as_slice())],
            &[(t.op_flags.0, true)],
            &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, t.key_type),],
            &[],
            &[
                (CKA_PRIVATE, true),
                (CKA_SENSITIVE, true),
                (CKA_TOKEN, true),
                (t.op_flags.1, true),
                (CKA_EXTRACTABLE, true),
            ],
        ));
        assert_eq!(check_validation(session, t.fips_indicator), true);
        assert_eq!(
            check_object_validation(session, pubkey, t.fips_indicator),
            true
        );
        assert_eq!(
            check_object_validation(session, prikey, t.fips_indicator),
            true
        );

        if t.op_flags.1 == CKA_SIGN {
            let sig = ret_or_panic!(sig_gen(
                session,
                prikey,
                data.as_bytes(),
                &CK_MECHANISM {
                    mechanism: t.op_alg,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                },
            ));
            assert_eq!(sig.len(), t.out_size);

            assert_eq!(
                CKR_OK,
                sig_verify(
                    session,
                    pubkey,
                    data.as_bytes(),
                    sig.as_slice(),
                    &CK_MECHANISM {
                        mechanism: t.op_alg,
                        pParameter: std::ptr::null_mut(),
                        ulParameterLen: 0,
                    },
                )
            );
        }

        /* Wrap EC keys in AES */
        let iv = [0xCCu8; 4];
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_KEY_WRAP_KWP,
            pParameter: void_ptr!(&iv),
            ulParameterLen: iv.len() as CK_ULONG,
        };

        let mut wrapped = vec![0u8; 65536];
        let mut wrapped_len = wrapped.len() as CK_ULONG;

        let mut ret = fn_wrap_key(
            session,
            &mut mechanism,
            wk_handle,
            prikey,
            wrapped.as_mut_ptr(),
            &mut wrapped_len,
        );
        assert_eq!(ret, CKR_OK);

        assert_eq!(check_validation(session, 1), true);

        let mut pri_template = make_attr_template(
            &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, t.key_type)],
            &[],
            &[
                (CKA_PRIVATE, true),
                (CKA_SENSITIVE, true),
                (CKA_TOKEN, true),
                (t.op_flags.1, true),
                (CKA_EXTRACTABLE, true),
            ],
        );

        let mut prikey2 = CK_INVALID_HANDLE;
        ret = fn_unwrap_key(
            session,
            &mut mechanism,
            wk_handle,
            wrapped.as_mut_ptr(),
            wrapped_len,
            pri_template.as_mut_ptr(),
            pri_template.len() as CK_ULONG,
            &mut prikey2,
        );
        assert_eq!(ret, CKR_OK);

        assert_eq!(check_validation(session, t.fips_indicator), true);
        assert_eq!(
            check_object_validation(session, prikey2, t.fips_indicator),
            true
        );

        if t.op_flags.1 == CKA_SIGN {
            /* Test the unwrapped key can be used */
            let sig = ret_or_panic!(sig_gen(
                session,
                prikey2,
                data.as_bytes(),
                &CK_MECHANISM {
                    mechanism: t.op_alg,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                },
            ));
            assert_eq!(sig.len(), t.out_size);

            /* And signature verified by the original public key */
            assert_eq!(
                CKR_OK,
                sig_verify(
                    session,
                    pubkey,
                    data.as_bytes(),
                    sig.as_slice(),
                    &CK_MECHANISM {
                        mechanism: t.op_alg,
                        pParameter: std::ptr::null_mut(),
                        ulParameterLen: 0,
                    },
                )
            );
        }
    }

    /* the rest is done only for "ecdsa" */
    #[cfg(not(feature = "ecdsa"))]
    {
        testtokn.finalize();
        return;
    }

    /* Test CKA_ALWAYS_AUTHENTICATE */
    let ec_params = hex::decode(
        "06052B81040022", // secp384r1
    )
    .expect("Failed to decode hex ec_params");

    let (_pubkey, prikey) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_KEY_PAIR_GEN,
        &[(CKA_CLASS, CKO_PUBLIC_KEY), (CKA_KEY_TYPE, CKK_EC),],
        &[(CKA_EC_PARAMS, ec_params.as_slice())],
        &[(CKA_VERIFY, true)],
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_EC),],
        &[],
        &[
            (CKA_PRIVATE, true),
            (CKA_SENSITIVE, true),
            (CKA_TOKEN, true),
            (CKA_SIGN, true),
            (CKA_EXTRACTABLE, true),
            (CKA_ALWAYS_AUTHENTICATE, true),
        ],
    ));

    /* CKA_ALWAYS_AUTHENTICATE cannot be cleared, neither directly
     * nor through a copy, and a copy cannot make the key public
     * while it is set */
    let template =
        make_attr_template(&[], &[], &[(CKA_ALWAYS_AUTHENTICATE, false)]);
    let ret = fn_set_attribute_value(
        session,
        prikey,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_ATTRIBUTE_READ_ONLY);

    let mut copied = CK_INVALID_HANDLE;
    let ret = fn_copy_object(
        session,
        prikey,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
        &mut copied,
    );
    assert_eq!(ret, CKR_ATTRIBUTE_READ_ONLY);
    assert_eq!(copied, CK_INVALID_HANDLE);

    let template = make_attr_template(&[], &[], &[(CKA_PRIVATE, false)]);
    let ret = fn_copy_object(
        session,
        prikey,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
        &mut copied,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);
    assert_eq!(copied, CK_INVALID_HANDLE);

    /* generating a public always-authenticate key is refused too */
    let pub_template = make_attr_template(
        &[(CKA_CLASS, CKO_PUBLIC_KEY), (CKA_KEY_TYPE, CKK_EC)],
        &[(CKA_EC_PARAMS, ec_params.as_slice())],
        &[(CKA_VERIFY, true)],
    );
    let pri_template = make_attr_template(
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_EC)],
        &[],
        &[
            (CKA_PRIVATE, false),
            (CKA_SIGN, true),
            (CKA_ALWAYS_AUTHENTICATE, true),
        ],
    );
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_EC_KEY_PAIR_GEN,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut pubkey = CK_INVALID_HANDLE;
    let mut prikey2 = CK_INVALID_HANDLE;
    let ret = fn_generate_key_pair(
        session,
        &mut mechanism,
        pub_template.as_ptr() as CK_ATTRIBUTE_PTR,
        pub_template.len() as CK_ULONG,
        pri_template.as_ptr() as CK_ATTRIBUTE_PTR,
        pri_template.len() as CK_ULONG,
        &mut pubkey,
        &mut prikey2,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    let data = "plaintext";

    /* attempt context specific login w/o op should fail */
    let pin = "12345678";
    let ret = fn_login(
        session,
        CKU_CONTEXT_SPECIFIC,
        pin.as_ptr() as *mut _,
        pin.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);

    /* first initialize a private key operation */
    let ret = fn_sign_init(
        session,
        &CK_MECHANISM {
            mechanism: CKM_ECDSA_SHA256,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        } as *const _ as CK_MECHANISM_PTR,
        prikey,
    );
    assert_eq!(ret, CKR_OK);

    /* length probe w/ null data & null signature w/o authentication should succeed and keep op active */
    let mut siglen: CK_ULONG = 0;
    let ret = fn_sign(
        session,
        std::ptr::null_mut(),
        data.len() as CK_ULONG,
        std::ptr::null_mut(),
        &mut siglen,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(siglen, 96);

    /* attempt to sign w/o authentication should fail and terminate the operation */
    let mut dummy_signature: Vec<u8> = vec![0; siglen as usize];
    let ret = fn_sign(
        session,
        byte_ptr!(data),
        data.len() as CK_ULONG,
        dummy_signature.as_mut_ptr(),
        &mut siglen,
    );
    assert_eq!(ret, CKR_USER_NOT_LOGGED_IN);

    /* re-initialize after terminated operation */
    let ret = fn_sign_init(
        session,
        &CK_MECHANISM {
            mechanism: CKM_ECDSA_SHA256,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        } as *const _ as CK_MECHANISM_PTR,
        prikey,
    );
    assert_eq!(ret, CKR_OK);

    /* probe length again */
    let mut siglen: CK_ULONG = 0;
    let ret = fn_sign(
        session,
        std::ptr::null_mut(),
        data.len() as CK_ULONG,
        std::ptr::null_mut(),
        &mut siglen,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(siglen, 96);

    if testtokn.dbtype != "nssdb" {
        /* attempt context specific login (wrong pin) */
        let pin = "AAAAAAAA";
        let ret = fn_login(
            session,
            CKU_CONTEXT_SPECIFIC,
            pin.as_ptr() as *mut _,
            pin.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_PIN_INCORRECT);
    }

    /* probe length still succeeds after failed login attempt */
    let ret = fn_sign(
        session,
        byte_ptr!(data),
        data.len() as CK_ULONG,
        std::ptr::null_mut(),
        &mut siglen,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(siglen, 96);

    /* attempt context specific login (right pin) */
    let pin = "12345678";
    let ret = fn_login(
        session,
        CKU_CONTEXT_SPECIFIC,
        pin.as_ptr() as *mut _,
        pin.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);

    /* retry op with authentication should succeed */
    let mut siglen: CK_ULONG = 0;
    let ret = fn_sign(
        session,
        byte_ptr!(data),
        data.len() as CK_ULONG,
        std::ptr::null_mut(),
        &mut siglen,
    );
    assert_eq!(ret, CKR_OK);

    let mut signature: Vec<u8> = vec![0; siglen as usize];
    let ret = fn_sign(
        session,
        byte_ptr!(data),
        data.len() as CK_ULONG,
        signature.as_mut_ptr(),
        &mut siglen,
    );
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_secret_key_defaults() {
    let mut testtokn = TestToken::initialized("test_secret_key_defaults", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* Generate AES key */
    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 16)],
        &[(CKA_LABEL, b"test AES")],
        &[
            (CKA_TOKEN, true),
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
            (CKA_PRIVATE, true),
            (CKA_SENSITIVE, true),
        ],
    ));

    let start_date = vec![0x00; 8];
    let mut tmpl = Vec::<CK_ATTRIBUTE>::with_capacity(1);
    tmpl.push(CK_ATTRIBUTE {
        type_: CKA_START_DATE,
        pValue: start_date.as_ptr() as CK_VOID_PTR,
        ulValueLen: start_date.len() as CK_ULONG,
    });
    /* check some attributes */
    let ret = fn_get_attribute_value(
        session,
        handle,
        tmpl.as_mut_ptr(),
        tmpl.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[cfg(any(feature = "eddsa", feature = "ec_montgomery"))]
#[test]
#[parallel]
fn test_curve_key_wrap_rfc8410() {
    let mut testtokn =
        TestToken::initialized("test_curve_key_wrap_rfc8410", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let aes_key_val = [0x70u8; 32];
    let wk_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &aes_key_val)],
        &[
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true)
        ],
    ));
    let iv = [0u8; 16];
    let mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: void_ptr!(iv.as_ptr()),
        ulParameterLen: iv.len() as CK_ULONG,
    };

    struct TestData {
        /* RFC 8410 PrivateKeyInfo, as OpenSSL writes it */
        pkcs8: &'static str,
        key_type: CK_KEY_TYPE,
        op_flag: CK_ATTRIBUTE_TYPE,
    }

    let mut testdata = Vec::<TestData>::new();
    /* RFC 8032, 7.1 TEST 2 */
    #[cfg(feature = "eddsa")]
    testdata.push(TestData {
        pkcs8: "302e020100300506032b657004220420\
                4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        key_type: CKK_EC_EDWARDS,
        op_flag: CKA_SIGN,
    });
    /* RFC 7748, 6.1 Alice */
    #[cfg(feature = "ec_montgomery")]
    testdata.push(TestData {
        pkcs8: "302e020100300506032b656e04220420\
                77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        key_type: CKK_EC_MONTGOMERY,
        op_flag: CKA_DERIVE,
    });

    for t in &testdata {
        let pkcs8 =
            hex::decode(t.pkcs8).expect("Failed to decode PrivateKeyInfo");
        let mut wrapped =
            ret_or_panic!(encrypt(session, wk_handle, &pkcs8, &mechanism));

        let mut pri_template = make_attr_template(
            &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, t.key_type)],
            &[],
            &[
                (CKA_TOKEN, false),
                (CKA_SENSITIVE, false),
                (CKA_EXTRACTABLE, true),
                (t.op_flag, true),
            ],
        );
        let mut prikey = CK_INVALID_HANDLE;
        let ret = fn_unwrap_key(
            session,
            &mechanism as *const _ as CK_MECHANISM_PTR,
            wk_handle,
            wrapped.as_mut_ptr(),
            wrapped.len() as CK_ULONG,
            pri_template.as_mut_ptr(),
            pri_template.len() as CK_ULONG,
            &mut prikey,
        );
        assert_eq!(ret, CKR_OK);

        if t.op_flag == CKA_SIGN {
            /* The unwrapped key makes RFC 8032's signature */
            let sig = ret_or_panic!(sig_gen(
                session,
                prikey,
                &[0x72u8],
                &CK_MECHANISM {
                    mechanism: CKM_EDDSA,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                },
            ));
            assert_eq!(
                hex::encode(sig),
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            );
        } else {
            /* The unwrapped key agrees RFC 7748's secret with Bob */
            let mut bob_point = hex::decode(
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            )
            .expect("Failed to decode bob's point");
            let mut params = CK_ECDH1_DERIVE_PARAMS {
                kdf: CKD_NULL,
                ulSharedDataLen: 0,
                pSharedData: std::ptr::null_mut(),
                ulPublicDataLen: bob_point.len() as CK_ULONG,
                pPublicData: bob_point.as_mut_ptr(),
            };
            let mut derive_mech: CK_MECHANISM = CK_MECHANISM {
                mechanism: CKM_ECDH1_DERIVE,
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
                &mut derive_mech,
                prikey,
                derive_template.as_ptr() as *mut _,
                derive_template.len() as CK_ULONG,
                &mut s_handle,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(
                hex::encode(ret_or_panic!(extract_key_value(
                    session, s_handle
                ))),
                "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
            );
        }

        /* And wraps back to the same RFC 8410 PrivateKeyInfo */
        let mut rewrapped = vec![0u8; 256];
        let mut rewrapped_len = rewrapped.len() as CK_ULONG;
        let ret = fn_wrap_key(
            session,
            &mechanism as *const _ as CK_MECHANISM_PTR,
            wk_handle,
            prikey,
            rewrapped.as_mut_ptr(),
            &mut rewrapped_len,
        );
        assert_eq!(ret, CKR_OK);
        rewrapped.resize(rewrapped_len as usize, 0);
        let decrypted =
            ret_or_panic!(decrypt(session, wk_handle, &rewrapped, &mechanism));
        assert_eq!(hex::encode(decrypted), hex::encode(pkcs8));
    }

    testtokn.finalize();
}

#[cfg(feature = "rsa")]
#[test]
#[parallel]
fn test_rsa_key_unwrap_vector() {
    let mut testtokn =
        TestToken::initialized("test_rsa_key_unwrap_vector", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let aes_key_val = [0x70u8; 32];
    let wk_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &aes_key_val)],
        &[(CKA_WRAP, true), (CKA_UNWRAP, true)],
    ));

    /* load wrapped key */
    let mut data =
        ret_or_panic!(fs::read("testdata/rsa_wrapped_key_softokn.data"));

    let mut pri_template = make_attr_template(
        &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, CKK_RSA)],
        &[],
        &[
            (CKA_PRIVATE, true),
            (CKA_SENSITIVE, true),
            (CKA_TOKEN, true),
            (CKA_DECRYPT, true),
            (CKA_SIGN, true),
            (CKA_UNWRAP, true),
            (CKA_EXTRACTABLE, true),
        ],
    );

    let iv = [0u8; 16];
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: void_ptr!(iv.as_ptr()),
        ulParameterLen: iv.len() as CK_ULONG,
    };

    let mut prikey = CK_INVALID_HANDLE;
    let ret = fn_unwrap_key(
        session,
        &mut mechanism,
        wk_handle,
        data.as_mut_ptr(),
        data.len() as CK_ULONG,
        pri_template.as_mut_ptr(),
        pri_template.len() as CK_ULONG,
        &mut prikey,
    );
    assert_eq!(ret, CKR_OK);
}

#[cfg(any(feature = "rsa", feature = "eddsa"))]
#[test]
#[parallel]
fn test_key_unwrap_rfc5958_fields() {
    let mut testtokn =
        TestToken::initialized("test_key_unwrap_rfc5958_fields", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let aes_key_val = [0x70u8; 32];
    let wk_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &aes_key_val)],
        &[
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true)
        ],
    ));
    let iv = [0u8; 16];
    let mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: void_ptr!(iv.as_ptr()),
        ulParameterLen: iv.len() as CK_ULONG,
    };

    let unwrap = |pkcs8: &[u8], key_type: CK_KEY_TYPE| -> CK_OBJECT_HANDLE {
        let mut wrapped =
            ret_or_panic!(encrypt(session, wk_handle, pkcs8, &mechanism));
        let mut pri_template = make_attr_template(
            &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, key_type)],
            &[],
            &[(CKA_TOKEN, false), (CKA_SIGN, true)],
        );
        let mut prikey = CK_INVALID_HANDLE;
        let ret = fn_unwrap_key(
            session,
            &mechanism as *const _ as CK_MECHANISM_PTR,
            wk_handle,
            wrapped.as_mut_ptr(),
            wrapped.len() as CK_ULONG,
            pri_template.as_mut_ptr(),
            pri_template.len() as CK_ULONG,
            &mut prikey,
        );
        assert_eq!(ret, CKR_OK);
        prikey
    };

    /* RFC 8032, 7.1 TEST 2, with the optional fields of RFC 5958 */
    #[cfg(feature = "eddsa")]
    {
        let testdata = [
            /* version 1 with [1] IMPLICIT publicKey */
            "3051020101300506032b657004220420\
             4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb\
             812100\
             3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            /* version 0 with empty [0] IMPLICIT attributes */
            "3030020100300506032b657004220420\
             4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb\
             a000",
            /* version 1 with attributes and publicKey, laid out as in
             * RFC 8410, 10.3 */
            "3072020101300506032b657004220420\
             4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb\
             a01f301d060a2a864886f70d01090914310f0c0d437572646c6520436861697273\
             812100\
             3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ];
        for t in testdata {
            let pkcs8 =
                hex::decode(t).expect("Failed to decode PrivateKeyInfo");
            let prikey = unwrap(&pkcs8, CKK_EC_EDWARDS);
            let sig = ret_or_panic!(sig_gen(
                session,
                prikey,
                &[0x72u8],
                &CK_MECHANISM {
                    mechanism: CKM_EDDSA,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                },
            ));
            assert_eq!(
                hex::encode(sig),
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            );
        }
    }

    /* The softokn RSA key with empty [0] IMPLICIT attributes appended */
    #[cfg(feature = "rsa")]
    {
        let data =
            ret_or_panic!(fs::read("testdata/rsa_wrapped_key_softokn.data"));
        let mut pkcs8 =
            ret_or_panic!(decrypt(session, wk_handle, &data, &mechanism));
        assert_eq!(pkcs8[..4], [0x30, 0x82, 0x04, 0xbd]);
        pkcs8[3] += 2;
        pkcs8.extend_from_slice(&[0xa0, 0x00]);
        unwrap(&pkcs8, CKK_RSA);
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_sensitive_attributes_matrix() {
    let mut testtokn =
        TestToken::initialized("test_sensitive_attributes_matrix", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    struct KeyAttributeTestDef {
        name: &'static str,
        key_type: CK_KEY_TYPE,
        mechanism: CK_MECHANISM_TYPE,
        generate_pair: bool,
        generation_attribute: Attribute,
        attributes_to_check: &'static [CK_ATTRIBUTE_TYPE],
    }

    fn gen_key(
        session: CK_SESSION_HANDLE,
        mechanism: CK_MECHANISM_TYPE,
        key_type: CK_KEY_TYPE,
        attribute: &Attribute,
        sensitive: bool,
        extractable: bool,
    ) -> CK_OBJECT_HANDLE {
        let value_len = attribute.to_ulong().unwrap();
        ret_or_panic!(generate_key(
            session,
            mechanism,
            std::ptr::null_mut(),
            0,
            &[(CKA_KEY_TYPE, key_type), (CKA_VALUE_LEN, value_len)],
            &[],
            &[
                (CKA_TOKEN, true),
                (CKA_SENSITIVE, sensitive),
                (CKA_EXTRACTABLE, extractable),
            ],
        ))
    }

    #[cfg(any(feature = "rsa", feature = "ecdsa"))]
    fn gen_pair(
        session: CK_SESSION_HANDLE,
        mechanism: CK_MECHANISM_TYPE,
        key_type: CK_KEY_TYPE,
        attribute: &Attribute,
        sensitive: bool,
        extractable: bool,
    ) -> CK_OBJECT_HANDLE {
        let mut pub_ulongs =
            [(CKA_CLASS, CKO_PUBLIC_KEY), (CKA_KEY_TYPE, key_type)].to_vec();
        let mut pub_bytes: Vec<(CK_ATTRIBUTE_TYPE, &[u8])> = Vec::new();
        match attribute.get_attrtype() {
            AttrType::NumType => pub_ulongs
                .push((attribute.get_type(), attribute.to_ulong().unwrap())),
            AttrType::BytesType => pub_bytes.push((
                attribute.get_type(),
                attribute.to_bytes().unwrap().as_slice(),
            )),
            _ => panic!("invalid attribute"),
        }

        let (_pubkey, prikey) = ret_or_panic!(generate_key_pair(
            session,
            mechanism,
            pub_ulongs.as_slice(),
            pub_bytes.as_slice(),
            &[(CKA_TOKEN, true)],
            &[(CKA_CLASS, CKO_PRIVATE_KEY), (CKA_KEY_TYPE, key_type)],
            &[],
            &[
                (CKA_TOKEN, true),
                (CKA_PRIVATE, true),
                (CKA_SENSITIVE, sensitive),
                (CKA_EXTRACTABLE, extractable),
            ],
        ));
        prikey
    }

    let mut key_tests = Vec::new();
    key_tests.push(KeyAttributeTestDef {
        name: "generic secret",
        key_type: CKK_GENERIC_SECRET,
        mechanism: CKM_GENERIC_SECRET_KEY_GEN,
        generate_pair: false,
        generation_attribute: Attribute::from_ulong(CKA_VALUE_LEN, 32),
        attributes_to_check: &[CKA_VALUE],
    });
    key_tests.push(KeyAttributeTestDef {
        name: "aes secret",
        key_type: CKK_AES,
        mechanism: CKM_AES_KEY_GEN,
        generate_pair: false,
        generation_attribute: Attribute::from_ulong(CKA_VALUE_LEN, 32),
        attributes_to_check: &[CKA_VALUE],
    });
    #[cfg(feature = "rsa")]
    key_tests.push(KeyAttributeTestDef {
        name: "rsa private",
        key_type: CKK_RSA,
        mechanism: CKM_RSA_PKCS_KEY_PAIR_GEN,
        generate_pair: true,
        generation_attribute: Attribute::from_ulong(CKA_MODULUS_BITS, 2048),
        attributes_to_check: &[
            CKA_PRIVATE_EXPONENT,
            CKA_PRIME_1,
            CKA_PRIME_2,
            CKA_EXPONENT_1,
            CKA_EXPONENT_2,
            CKA_COEFFICIENT,
        ],
    });
    #[cfg(feature = "ecdsa")]
    key_tests.push(KeyAttributeTestDef {
        name: "ec private",
        key_type: CKK_EC,
        mechanism: CKM_EC_KEY_PAIR_GEN,
        generate_pair: true,
        generation_attribute: Attribute::from_bytes(
            CKA_EC_PARAMS,
            hex::decode("06052B81040022").unwrap(),
        ),
        attributes_to_check: &[CKA_VALUE],
    });

    let matrix = [
        // sensitive, extractable, expected_result_for_get_value
        (true, true, CKR_ATTRIBUTE_SENSITIVE),
        (true, false, CKR_ATTRIBUTE_SENSITIVE),
        (false, false, CKR_ATTRIBUTE_SENSITIVE),
        (false, true, CKR_OK),
    ];

    for test_def in key_tests.as_slice() {
        for item in matrix.iter() {
            let sensitive = item.0;
            let extractable = item.1;
            let expected = item.2;
            let handle = match test_def.generate_pair {
                false => gen_key(
                    session,
                    test_def.mechanism,
                    test_def.key_type,
                    &test_def.generation_attribute,
                    sensitive,
                    extractable,
                ),
                true => gen_pair(
                    session,
                    test_def.mechanism,
                    test_def.key_type,
                    &test_def.generation_attribute,
                    sensitive,
                    extractable,
                ),
            };

            let mut tmpl: Vec<CK_ATTRIBUTE> = test_def
                .attributes_to_check
                .iter()
                .map(|attr| CK_ATTRIBUTE {
                    type_: *attr,
                    pValue: std::ptr::null_mut(),
                    ulValueLen: 0,
                })
                .collect();

            /* Query with enough space to hold any return value */
            let mut values: Vec<Vec<u8>> =
                tmpl.iter().map(|_| vec![0u8; 4192]).collect();

            // update template with pointers to buffers
            for (i, attr) in tmpl.iter_mut().enumerate() {
                attr.pValue = values[i].as_mut_ptr() as CK_VOID_PTR;
                // ulValueLen is already set from the previous call
            }

            let ret = fn_get_attribute_value(
                session,
                handle,
                tmpl.as_mut_ptr(),
                tmpl.len() as CK_ULONG,
            );
            /* ignore the error and instead check that buffers do
             * not contain valid data */
            if ret != expected {
                eprintln!(
                    "WARNING: Expected {} for {}, s/e={}/{}, but got {}",
                    expected, test_def.name, sensitive, extractable, ret
                );
            }

            if expected != CKR_OK {
                /* we forcibly created 4k buffers for all of these,
                 * check they are still empty */
                let mut valid = true;
                for (i, attr) in tmpl.iter().enumerate() {
                    if !values[i].iter().all(|x| *x == 0) {
                        eprintln!(
                            "ERROR: Attribute of type {}, contains a value {:?}",
                            attr.type_, values[i].clone().into_iter().filter(|x| *x != 0).collect::<Vec<u8>>()
                        );
                        valid = false;
                    }
                }
                if !valid {
                    panic!("Found non-empty attributes");
                }
            }
        }
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_wrap_unwrap_template() {
    let mut testtokn =
        TestToken::initialized("test_wrap_unwrap_template", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    // 1. Create a key to be wrapped (AES key with CKA_ENCRYPT=true, CKA_DECRYPT=true)
    let key_to_wrap = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 16)],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    // 2. Create a wrapping key with CKA_WRAP_TEMPLATE requiring CKA_ENCRYPT = true
    let mut enc_true = CK_TRUE;
    let inner_wrap_tmpl = [CK_ATTRIBUTE {
        type_: CKA_ENCRYPT,
        pValue: &mut enc_true as *mut _ as *mut std::ffi::c_void,
        ulValueLen: sizeof!(CK_BBOOL),
    }];
    let wrap_tmpl = unsafe {
        std::slice::from_raw_parts(
            inner_wrap_tmpl.as_ptr() as *const u8,
            std::mem::size_of_val(&inner_wrap_tmpl),
        )
    };
    let wrapping_key = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 16)],
        &[(CKA_WRAP_TEMPLATE, wrap_tmpl)],
        &[
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
            (CKA_EXTRACTABLE, true),
        ],
    ));

    let iv = [0xCCu8; 4];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP_KWP,
        pParameter: void_ptr!(&iv),
        ulParameterLen: iv.len() as CK_ULONG,
    };

    // Wrapping key_to_wrap succeeds because it has CKA_ENCRYPT = true
    let mut wrapped = vec![0u8; 256];
    let mut wrapped_len = wrapped.len() as CK_ULONG;
    let ret = fn_wrap_key(
        session,
        &mut mechanism,
        wrapping_key,
        key_to_wrap,
        wrapped.as_mut_ptr(),
        &mut wrapped_len,
    );
    assert_eq!(ret, CKR_OK);

    // 3. Create another key without CKA_ENCRYPT (CKA_ENCRYPT = false)
    let non_encrypt_key = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 16)],
        &[],
        &[
            (CKA_ENCRYPT, false),
            (CKA_DECRYPT, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
        ],
    ));
    let mut fail_len = wrapped.len() as CK_ULONG;
    let ret = fn_wrap_key(
        session,
        &mut mechanism,
        wrapping_key,
        non_encrypt_key,
        wrapped.as_mut_ptr(),
        &mut fail_len,
    );
    assert_eq!(ret, CKR_ACTION_PROHIBITED);

    // 4. Test CKA_UNWRAP_TEMPLATE on unwrapping key
    let mut dec_true = CK_TRUE;
    let inner_unwrap_tmpl = [CK_ATTRIBUTE {
        type_: CKA_DECRYPT,
        pValue: &mut dec_true as *mut _ as *mut std::ffi::c_void,
        ulValueLen: sizeof!(CK_BBOOL),
    }];
    let set_unwrap_tmpl = [CK_ATTRIBUTE {
        type_: CKA_UNWRAP_TEMPLATE,
        pValue: inner_unwrap_tmpl.as_ptr() as *mut _,
        ulValueLen: CK_ULONG::try_from(std::mem::size_of_val(
            &inner_unwrap_tmpl,
        ))
        .unwrap(),
    }];
    let ret = fn_set_attribute_value(
        session,
        wrapping_key,
        set_unwrap_tmpl.as_ptr() as *mut _,
        1,
    );
    assert_eq!(ret, CKR_OK);

    // 4a. Unwrap with template omitting CKA_DECRYPT -> inherits CKA_DECRYPT = true
    let unwrap_template = make_attr_template(
        &[(CKA_CLASS, CKO_SECRET_KEY), (CKA_KEY_TYPE, CKK_AES)],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_EXTRACTABLE, true)],
    );
    let mut unwrapped_handle = CK_INVALID_HANDLE;
    let ret = fn_unwrap_key(
        session,
        &mut mechanism,
        wrapping_key,
        wrapped.as_mut_ptr(),
        wrapped_len,
        unwrap_template.as_ptr() as *mut _,
        unwrap_template.len() as CK_ULONG,
        &mut unwrapped_handle,
    );
    assert_eq!(ret, CKR_OK);

    let mut is_dec: CK_BBOOL = CK_FALSE;
    let mut q_tmpl = make_ptrs_template(&[(
        CKA_DECRYPT,
        void_ptr!(&mut is_dec),
        std::mem::size_of::<CK_BBOOL>(),
    )]);
    let ret = fn_get_attribute_value(
        session,
        unwrapped_handle,
        q_tmpl.as_mut_ptr(),
        1,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(is_dec, CK_TRUE);

    // Check default attributes on unwrapped key (Section 5.18.4)
    let exp_unwrapped_bools = [
        (CKA_LOCAL, false),
        (CKA_ALWAYS_SENSITIVE, false),
        (CKA_NEVER_EXTRACTABLE, false),
    ];
    if let Some(err) = check_attributes(
        session,
        unwrapped_handle,
        &[(CKA_KEY_GEN_MECHANISM, CK_UNAVAILABLE_INFORMATION)],
        &[],
        &exp_unwrapped_bools,
    ) {
        panic!("unwrapped_handle attributes check failed: {}", err);
    }

    // 4b. Unwrap with conflicting template (CKA_DECRYPT = false) -> CKR_TEMPLATE_INCONSISTENT
    let conflict_template = make_attr_template(
        &[(CKA_CLASS, CKO_SECRET_KEY), (CKA_KEY_TYPE, CKK_AES)],
        &[],
        &[(CKA_DECRYPT, false)],
    );
    let mut fail_handle = CK_INVALID_HANDLE;
    let ret = fn_unwrap_key(
        session,
        &mut mechanism,
        wrapping_key,
        wrapped.as_mut_ptr(),
        wrapped_len,
        conflict_template.as_ptr() as *mut _,
        conflict_template.len() as CK_ULONG,
        &mut fail_handle,
    );
    assert_eq!(ret, CKR_TEMPLATE_INCONSISTENT);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_generic_secret_key_size_limits() {
    let mut testtokn =
        TestToken::initialized("test_generic_secret_key_size_limits", None);
    let session = testtokn.get_session(true);

    testtokn.login();

    // 1. Check C_GetMechanismInfo
    let mut info: CK_MECHANISM_INFO = Default::default();
    let ret = fn_get_mechanism_info(
        testtokn.get_slot(),
        CKM_GENERIC_SECRET_KEY_GEN,
        &mut info,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(info.ulMinKeySize, 8); // 1 byte = 8 bits
    assert_eq!(info.ulMaxKeySize, 128 * 1024 * 8); // 128 KiB = 1,048,576 bits
    assert_ne!(info.flags & CKF_GENERATE, 0);

    // 2. Generate key with CKA_VALUE_LEN = 0 -> CKR_KEY_SIZE_RANGE
    err_or_panic!(
        generate_key(
            session,
            CKM_GENERIC_SECRET_KEY_GEN,
            std::ptr::null_mut(),
            0,
            &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 0)],
            &[],
            &[],
        ),
        CKR_KEY_SIZE_RANGE
    );

    // 3. Generate key with min size (1 byte) -> CKR_OK
    let h1 = ret_or_panic!(generate_key(
        session,
        CKM_GENERIC_SECRET_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET), (CKA_VALUE_LEN, 1)],
        &[],
        &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
    ));
    let val1 = ret_or_panic!(extract_key_value(session, h1));
    assert_eq!(val1.len(), 1);

    // 4. Generate key with max size (128 KiB = 131,072 bytes) -> CKR_OK
    let h_max = ret_or_panic!(generate_key(
        session,
        CKM_GENERIC_SECRET_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[
            (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
            (CKA_VALUE_LEN, 128 * 1024)
        ],
        &[],
        &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
    ));
    let val_max = ret_or_panic!(extract_key_value(session, h_max));
    assert_eq!(val_max.len(), 128 * 1024);

    // 5. Generate key with 128 KiB + 1 byte (131,073) -> CKR_KEY_SIZE_RANGE
    err_or_panic!(
        generate_key(
            session,
            CKM_GENERIC_SECRET_KEY_GEN,
            std::ptr::null_mut(),
            0,
            &[
                (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                (CKA_VALUE_LEN, 128 * 1024 + 1)
            ],
            &[],
            &[],
        ),
        CKR_KEY_SIZE_RANGE
    );

    // 6. Generate key with 256 MiB (from bug report) -> CKR_KEY_SIZE_RANGE
    err_or_panic!(
        generate_key(
            session,
            CKM_GENERIC_SECRET_KEY_GEN,
            std::ptr::null_mut(),
            0,
            &[
                (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                (CKA_VALUE_LEN, 268435456)
            ],
            &[],
            &[],
        ),
        CKR_KEY_SIZE_RANGE
    );

    // 7. Generate key with 2^32 + 16 (from bug report) on 64-bit -> CKR_KEY_SIZE_RANGE
    #[cfg(target_pointer_width = "64")]
    err_or_panic!(
        generate_key(
            session,
            CKM_GENERIC_SECRET_KEY_GEN,
            std::ptr::null_mut(),
            0,
            &[
                (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                (CKA_VALUE_LEN, (1u64 << 32) + 16)
            ],
            &[],
            &[],
        ),
        CKR_KEY_SIZE_RANGE
    );

    // 8. Create object: 128 KiB + 1 byte -> CKR_KEY_SIZE_RANGE
    let oversized_key = vec![0x42u8; 128 * 1024 + 1];
    err_or_panic!(
        import_object(
            session,
            CKO_SECRET_KEY,
            &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
            &[(CKA_VALUE, &oversized_key)],
            &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
        ),
        CKR_KEY_SIZE_RANGE
    );

    // 9. Create object: 0 bytes -> CKR_ATTRIBUTE_VALUE_INVALID
    err_or_panic!(
        import_object(
            session,
            CKO_SECRET_KEY,
            &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
            &[(CKA_VALUE, &[])],
            &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
        ),
        CKR_ATTRIBUTE_VALUE_INVALID
    );

    // 10. Create object: exactly 128 KiB -> CKR_OK
    let valid_max_key = vec![0x42u8; 128 * 1024];
    let h_imported = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, &valid_max_key)],
        &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
    ));
    let val_imported = ret_or_panic!(extract_key_value(session, h_imported));
    assert_eq!(val_imported.len(), 128 * 1024);

    testtokn.finalize();
}

#[cfg(all(feature = "hmac", feature = "aes"))]
#[test]
#[parallel]
fn test_hmac_key_sizes() {
    let mut testtokn = TestToken::initialized("test_hmac_key_sizes", None);
    let session = testtokn.get_session(true);

    testtokn.login();

    /* PKCS#11 3.2: HMAC keys have arbitrary length, ulMinKeySize and
     * ulMaxKeySize specify the supported range of HMAC key sizes, in
     * bytes, not just the hash output size */
    let mut info: CK_MECHANISM_INFO = Default::default();
    let ret = fn_get_mechanism_info(
        testtokn.get_slot(),
        CKM_SHA256_KEY_GEN,
        &mut info,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(info.ulMinKeySize, 1);
    assert_eq!(info.ulMaxKeySize, 128 * 1024);
    assert_ne!(info.flags & CKF_GENERATE, 0);

    let mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256_HMAC,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let data = b"HMAC key size test";

    /* FIPS approved HMAC keys are at least 112 bits, shorter keys are
     * allowed but flagged as not approved; there is no cap at the hash
     * output size (longer keys are hashed). The maximum matches the
     * MAX_SECRET_BITS limit of the FIPS indicators */
    const FIPS_MIN_KEY_SIZE: usize = 112 / 8;
    const FIPS_MAX_KEY_SIZE: usize = 255 * 64;
    let fips_flag = |len: usize| -> CK_FLAGS {
        if len >= FIPS_MIN_KEY_SIZE && len <= FIPS_MAX_KEY_SIZE {
            1
        } else {
            0
        }
    };

    // 1. Generate keys shorter and longer than the hash output size
    for len in [1, 13, 14, 16, 32, 64, FIPS_MAX_KEY_SIZE, 128 * 1024] {
        let handle = ret_or_panic!(generate_key(
            session,
            CKM_SHA256_KEY_GEN,
            std::ptr::null_mut(),
            0,
            &[(CKA_VALUE_LEN, len as CK_ULONG)],
            &[],
            &[
                (CKA_SIGN, true),
                (CKA_VERIFY, true),
                (CKA_EXTRACTABLE, true),
                (CKA_SENSITIVE, false),
            ],
        ));
        assert_eq!(check_validation(session, fips_flag(len)), true);

        let value = ret_or_panic!(extract_key_value(session, handle));
        assert_eq!(value.len(), len);

        let sig = ret_or_panic!(sig_gen(session, handle, data, &mechanism));
        assert_eq!(sig.len(), 32);
        assert_eq!(check_validation(session, fips_flag(len)), true);
        let ret = sig_verify(session, handle, data, &sig, &mechanism);
        assert_eq!(ret, CKR_OK);
    }

    // 2. Generate keys out of the allowed range
    for len in [0, 128 * 1024 + 1] {
        err_or_panic!(
            generate_key(
                session,
                CKM_SHA256_KEY_GEN,
                std::ptr::null_mut(),
                0,
                &[(CKA_VALUE_LEN, len)],
                &[],
                &[],
            ),
            CKR_KEY_SIZE_RANGE
        );
    }

    // 3. Import a key of a size different from the hash output size
    let genkey = ret_or_panic!(generate_key(
        session,
        CKM_SHA256_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16)],
        &[],
        &[
            (CKA_SIGN, true),
            (CKA_DERIVE, true),
            (CKA_EXTRACTABLE, true),
            (CKA_SENSITIVE, false),
        ],
    ));
    let genval = ret_or_panic!(extract_key_value(session, genkey));
    let gensig = ret_or_panic!(sig_gen(session, genkey, data, &mechanism));

    let imported = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_SHA256_HMAC)],
        &[(CKA_VALUE, &genval)],
        &[(CKA_SIGN, true)],
    ));
    let sig = ret_or_panic!(sig_gen(session, imported, data, &mechanism));
    assert_eq!(sig, gensig);
    assert_eq!(check_validation(session, 1), true);

    /* imported keys are checked against the FIPS key size limits */
    for len in [13, 100] {
        let value = vec![0x42u8; len];
        let handle = ret_or_panic!(import_object(
            session,
            CKO_SECRET_KEY,
            &[(CKA_KEY_TYPE, CKK_SHA256_HMAC)],
            &[(CKA_VALUE, &value)],
            &[(CKA_SIGN, true)],
        ));
        ret_or_panic!(sig_gen(session, handle, data, &mechanism));
        assert_eq!(check_validation(session, fips_flag(len)), true);
    }

    // 4. Wrap and unwrap a key of a size different from the hash size
    let wrapping_key = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_KEY_TYPE, CKK_AES), (CKA_VALUE_LEN, 32)],
        &[],
        &[(CKA_WRAP, true), (CKA_UNWRAP, true)],
    ));
    let iv = [0xCCu8; 4];
    let mut wrap_mech = CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP_KWP,
        pParameter: void_ptr!(&iv),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    let mut wrapped = vec![0u8; 256];
    let mut wrapped_len = wrapped.len() as CK_ULONG;
    let ret = fn_wrap_key(
        session,
        &mut wrap_mech,
        wrapping_key,
        genkey,
        wrapped.as_mut_ptr(),
        &mut wrapped_len,
    );
    assert_eq!(ret, CKR_OK);

    let unwrap_template = make_attr_template(
        &[(CKA_CLASS, CKO_SECRET_KEY), (CKA_KEY_TYPE, CKK_SHA256_HMAC)],
        &[],
        &[(CKA_SIGN, true)],
    );
    let mut unwrapped = CK_INVALID_HANDLE;
    let ret = fn_unwrap_key(
        session,
        &mut wrap_mech,
        wrapping_key,
        wrapped.as_mut_ptr(),
        wrapped_len,
        unwrap_template.as_ptr() as *mut _,
        unwrap_template.len() as CK_ULONG,
        &mut unwrapped,
    );
    assert_eq!(ret, CKR_OK);
    let sig = ret_or_panic!(sig_gen(session, unwrapped, data, &mechanism));
    assert_eq!(sig, gensig);

    // 5. Derive keys of a size different from the hash size
    let mut derive_mech = CK_MECHANISM {
        mechanism: CKM_SHA256_KEY_DERIVATION,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    for (keytype, len, rv, outlen) in [
        /* explicit length shorter than the hash size */
        (CKK_SHA256_HMAC, Some(16), CKR_OK, 16),
        /* no length: the default for the key type is the hash size */
        (CKK_SHA256_HMAC, None, CKR_OK, 32),
        /* the default length is longer than the hash output */
        (CKK_SHA512_HMAC, None, CKR_TEMPLATE_INCONSISTENT, 0),
    ] {
        let mut ulongs =
            vec![(CKA_CLASS, CKO_SECRET_KEY), (CKA_KEY_TYPE, keytype)];
        if let Some(l) = len {
            ulongs.push((CKA_VALUE_LEN, l));
        }
        let derive_template = make_attr_template(
            ulongs.as_slice(),
            &[],
            &[(CKA_EXTRACTABLE, true), (CKA_SENSITIVE, false)],
        );
        let mut derived = CK_INVALID_HANDLE;
        let ret = fn_derive_key(
            session,
            &mut derive_mech,
            genkey,
            derive_template.as_ptr() as *mut _,
            derive_template.len() as CK_ULONG,
            &mut derived,
        );
        assert_eq!(ret, rv);
        if rv == CKR_OK {
            let value = ret_or_panic!(extract_key_value(session, derived));
            assert_eq!(value.len(), outlen);
        }
    }

    testtokn.finalize();
}
