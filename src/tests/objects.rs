// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

use crate::tests::*;

use serial_test::parallel;

#[test]
#[parallel]
#[cfg(feature = "rsa")]
fn test_copy_objects() {
    let mut testtokn = TestToken::initialized(
        "test_copy_objects",
        Some("testdata/test_basic_rsa.json"),
    );
    let session = testtokn.get_session(false);

    /* login */
    testtokn.login();

    /* public key data */
    let mut handle: CK_ULONG = CK_INVALID_HANDLE;
    let template = make_attr_template(
        &[(CKA_CLASS, CKO_PUBLIC_KEY)],
        &[(CKA_ID, "\x01".as_bytes())],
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

    /* copy token object to session object */
    let template = make_attr_template(
        &[],
        &[],
        &[(CKA_TOKEN, false), (CKA_PRIVATE, true)],
    );
    let mut handle2: CK_ULONG = CK_INVALID_HANDLE;
    let ret = fn_copy_object(
        session,
        handle,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
        &mut handle2,
    );
    assert_eq!(ret, CKR_OK);

    /* make not copyable object */
    let handle = ret_or_panic!(import_object(
        session,
        CKO_DATA,
        &[],
        &[
            (CKA_APPLICATION, "nocopy".as_bytes()),
            (CKA_VALUE, "data".as_bytes())
        ],
        &[(CKA_COPYABLE, false)],
    ));

    /* copy token object to session object */
    let template = make_attr_template(&[], &[], &[(CKA_TOKEN, false)]);
    let mut handle2: CK_ULONG = CK_INVALID_HANDLE;
    let ret = fn_copy_object(
        session,
        handle,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
        &mut handle2,
    );
    assert_eq!(ret, CKR_ACTION_PROHIBITED);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_read_only_copy_destroy_token_object() {
    let mut testtokn =
        TestToken::initialized("test_read_only_copy_destroy", None);
    let session = testtokn.get_session(true);
    testtokn.login();
    let byte_values = [
        (CKA_LABEL, "test".as_bytes()),
        (CKA_VALUE, "payload".as_bytes()),
    ];
    let bool_values = [(CKA_TOKEN, true)];
    let handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &byte_values,
        &bool_values,
    ));
    /* Open a second, read-only, session. Keep the first around
     * to make sure the token does not logout. */
    let mut ro_session = CK_INVALID_HANDLE;
    let ret = fn_open_session(
        testtokn.get_slot(),
        CKF_SERIAL_SESSION,
        std::ptr::null_mut(),
        None,
        &mut ro_session,
    );
    assert_eq!(ret, CKR_OK);
    /* Copying a token object without naming CKA_TOKEN in the
     * template would inherit CKA_TOKEN=true: must be rejected
     * in a read-only session (issue #657). */
    let template = make_attr_template(&[], &[], &[]);
    let mut handle2: CK_ULONG = CK_INVALID_HANDLE;
    let ret = fn_copy_object(
        ro_session,
        handle,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
        &mut handle2,
    );
    assert_eq!(ret, CKR_SESSION_READ_ONLY);
    /* Copying to a session object is allowed. */
    let template = make_attr_template(&[], &[], &[(CKA_TOKEN, false)]);
    let ret = fn_copy_object(
        ro_session,
        handle,
        template.as_ptr() as *mut _,
        template.len() as CK_ULONG,
        &mut handle2,
    );
    assert_eq!(ret, CKR_OK);
    /* Destroying the session copy is allowed. */
    let ret = fn_destroy_object(ro_session, handle2);
    assert_eq!(ret, CKR_OK);
    /* Destroying a token object in a read-only session must
     * answer CKR_SESSION_READ_ONLY. */
    let ret = fn_destroy_object(ro_session, handle);
    assert_eq!(ret, CKR_SESSION_READ_ONLY);
    let ret = fn_close_session(ro_session);
    assert_eq!(ret, CKR_OK);
    testtokn.finalize();
}

#[test]
#[parallel]
fn test_create_objects() {
    let mut testtokn = TestToken::initialized("test_create_objects", None);
    let session = testtokn.get_session(false);

    let byte_values = [
        (CKA_APPLICATION, "test".as_bytes()),
        (CKA_VALUE, "payload".as_bytes()),
    ];
    let bool_values = [(CKA_TOKEN, true)];

    err_or_panic!(
        import_object(session, CKO_DATA, &[], &byte_values, &bool_values,),
        CKR_SESSION_READ_ONLY
    );

    let session = testtokn.get_session(true);

    let _ =
        ret_or_panic!(
            import_object(session, CKO_DATA, &[], &byte_values, &[],)
        );

    err_or_panic!(
        import_object(session, CKO_DATA, &[], &byte_values, &bool_values,),
        CKR_USER_NOT_LOGGED_IN
    );

    /* private session objects need a login too */
    err_or_panic!(
        import_object(
            session,
            CKO_DATA,
            &[],
            &byte_values,
            &[(CKA_PRIVATE, true)],
        ),
        CKR_USER_NOT_LOGGED_IN
    );

    /* login */
    testtokn.login();

    if testtokn.dbtype != "nssdb" {
        let _ = ret_or_panic!(import_object(
            session,
            CKO_DATA,
            &[],
            &byte_values,
            &bool_values,
        ));
    }

    let _ = ret_or_panic!(import_object(
        session,
        CKO_CERTIFICATE,
        &[(CKA_CERTIFICATE_TYPE, CKC_X_509)],
        &[
            (CKA_CHECK_VALUE, "ignored".as_bytes()),
            (CKA_SUBJECT, "subject".as_bytes()),
            (CKA_VALUE, "value".as_bytes())
        ],
        &[(CKA_TOKEN, true), (CKA_TRUSTED, false)],
    ));

    #[cfg(feature = "rsa")]
    {
        let modulus = hex::decode(
            "9D2E7820CE719B9194CDFE0FD751214193C4E9BE9BFA24D0E91B0FC3541C85\
             885CB3CA95F8FDA4E129558EE41F653481E66A04ECB75808D57BD76ED90697\
             67A2AFC9C3188F2BD42F045D0575765ADE27AD033B338DD5C2C1AAA899B892\
             01A34BBB6ED9CCD0511325ADCF1C69718BD27196447D567F17E35A5865A3BC\
             1FB35B3A605C25294D2A02E5F53D170C57814D8246F50CAE32321D8A5C4450\
             8238AC50519BD12221C740620198B762C2D1670A4B94655C783EAAD0E9A124\
             4F8AE86D3B4A3DF26AC532B6A4EAA4FB4A35DF5C3A1B755DC5C17E451643D2\
             DB722113C1E3E2CA59CFA592C80FB9B2D7056E19F5C84198371465CE7DFBA7\
             390C3CE19D878121",
        )
        .expect("Failed to decode hex modulus");
        let exponent =
            hex::decode("010001").expect("Failed to decode exponent");
        let _ = ret_or_panic!(import_object(
            session,
            CKO_PUBLIC_KEY,
            &[(CKA_KEY_TYPE, CKK_RSA)],
            &[
                (CKA_LABEL, "RSA Public Encryption Key".as_bytes()),
                (CKA_MODULUS, modulus.as_slice()),
                (CKA_PUBLIC_EXPONENT, exponent.as_slice())
            ],
            &[(CKA_ENCRYPT, true)]
        ));

        /* Private RSA Key with missing Q,A,B parameters */

        let private_exponent = hex::decode(
            "14537D0F690302062A8314F6C17669618C956B50CDE4E43BEBD92709B067DB\
             D0CD84268F8C5A68A7016C62051816435B050BF2C515D49997D9E2FB1FAF9D\
             86B6601B2C5291B92E404245313E8666ABD1DFAACA4E196A6A3C1730A4685C\
             E13F57BCCE51F60D7E5E8681DA85A7111AEEC4E794C5CC98B4E31EBCCDB005\
             D4E7A1C54FCB81EB28A16D649489DFB2374BD3FBCF8E7E68197C08ED48601D\
             AA3512367961F4E8BA9A0ECAE868365034AC1BBA9ACCDFD0DB0407142DA7EA\
             1A2B2E4C70E57707AC0DB0B9B93F92B9839E5CE0DC61B4A804B60043F9F076\
             75EB6E91EB029767C495682A9261344F9C825D22C148A9D2205D0FA5C521FA\
             DF8ABBFAE75FE591",
        )
        .expect("Failed to decode private exponent");
        let prime_1 = hex::decode(
            "00D76285DA69D58F6BCA20E85CD645EA5FCA42D872E92F190B7CC76CF50D29\
             03BA213A8599DB5429DD429A938376B64085BD9E8DD56360470D0D06684A3C\
             18536C4929B3BA7B5F4848EC49327C2094AFDD22E66EADF4F6E1AF6456E49B\
             4B0F0155C007003D4DA785296F49AE013B509C918CC76B48F197A13A67E5EB\
             11F883F585",
        )
        .expect("Failed to decode prime 1");
        let coefficient = hex::decode(
            "26ee312416332f9b8e7c0ab1d0dcc3d7edaea735ffc43295efa876d1948991\
             fd49f2f2a1a54e99ee13ea79903acc48520f0c4b5129687cf5efae60982f18\
             48d54c490a452550d90bb68205d9f350f7134651c84ac9869047c455d1f0f3\
             1d6a3a6761ecab2e326190cedd65f775147dae147f1ec7d679cd198fc2a624\
             22fb6178",
        )
        .expect("Failed to decode prime 1");
        let _ = ret_or_panic!(import_object(
            session,
            CKO_PRIVATE_KEY,
            &[(CKA_KEY_TYPE, CKK_RSA)],
            &[
                (CKA_LABEL, "RSA Private Key".as_bytes()),
                (CKA_MODULUS, modulus.as_slice()),
                (CKA_PUBLIC_EXPONENT, exponent.as_slice()),
                (CKA_PRIVATE_EXPONENT, private_exponent.as_slice()),
                (CKA_PRIME_1, prime_1.as_slice()),
                (CKA_COEFFICIENT, coefficient.as_slice()),
            ],
            &[(CKA_SIGN, true)]
        ));
    }

    /* Test create secret key object */
    let secret_key = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[
            (CKA_VALUE, "Anything".as_bytes()),
            (CKA_LABEL, "Test Generic Secret".as_bytes())
        ],
        &[],
    ));

    let mut size: CK_ULONG = 0;
    let ret = fn_get_object_size(session, secret_key, &mut size);
    assert_eq!(ret, CKR_OK);
    assert_ne!(size, 0);

    let ret = fn_destroy_object(session, secret_key);
    assert_eq!(ret, CKR_OK);

    /* Test create secret key object on token so that
     * the value is extracatable */
    let mut value = [0u8; 16];
    let secret_key = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[
            (CKA_VALUE, &mut value),
            (CKA_LABEL, "Test Generic Secret".as_bytes())
        ],
        &[
            (CKA_TOKEN, true),
            (CKA_SENSITIVE, false),
            (CKA_EXTRACTABLE, true),
            (CKA_DESTROYABLE, true)
        ],
    ));

    let mut extract_template = make_ptrs_template(&[(
        CKA_VALUE,
        void_ptr!(value.as_mut_ptr()),
        value.len(),
    )]);

    let ret = fn_get_attribute_value(
        session,
        secret_key,
        extract_template.as_mut_ptr(),
        extract_template.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);

    let ret = fn_destroy_object(session, secret_key);
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_create_trust_object() {
    let mut testtokn = TestToken::initialized("test_create_trust_object", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    // Test case 1: Successful creation of a trusted object
    let trust_obj = ret_or_panic!(import_object(
        session,
        CKO_TRUST,
        &[
            (CKA_TRUST_SERVER_AUTH, CKT_TRUSTED),
            (CKA_TRUST_CLIENT_AUTH, CKT_TRUST_ANCHOR),
            (CKA_NAME_HASH_ALGORITHM, CKM_SHA256),
        ],
        &[
            (CKA_ISSUER, "Test Issuer".as_bytes()),
            (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
            (CKA_HASH_OF_CERTIFICATE, &[0; 32]), // dummy 256-bit hash
        ],
        &[(CKA_TOKEN, true)],
    ));

    let mut server_auth: CK_ULONG = 0;
    let mut client_auth: CK_ULONG = 0;
    let mut hash_alg: CK_ULONG = 0;
    let mut attr_template = make_ptrs_template(&[
        (
            CKA_TRUST_SERVER_AUTH,
            void_ptr!(&mut server_auth),
            std::mem::size_of::<CK_ULONG>(),
        ),
        (
            CKA_TRUST_CLIENT_AUTH,
            void_ptr!(&mut client_auth),
            std::mem::size_of::<CK_ULONG>(),
        ),
        (
            CKA_NAME_HASH_ALGORITHM,
            void_ptr!(&mut hash_alg),
            std::mem::size_of::<CK_ULONG>(),
        ),
    ]);
    let ret = fn_get_attribute_value(
        session,
        trust_obj,
        attr_template.as_mut_ptr(),
        attr_template.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(server_auth, CKT_TRUSTED);
    assert_eq!(client_auth, CKT_TRUST_ANCHOR);
    assert_eq!(hash_alg, CKM_SHA256);

    // Test case 2: Successful creation of a non-trusted object without hash
    let trust_obj2 = ret_or_panic!(import_object(
        session,
        CKO_TRUST,
        &[(CKA_TRUST_SERVER_AUTH, CKT_NOT_TRUSTED)],
        &[
            (CKA_ISSUER, "Test Issuer 2".as_bytes()),
            (CKA_SERIAL_NUMBER, &[0x04, 0x05, 0x06]),
        ],
        &[(CKA_TOKEN, true)],
    ));

    // check that CKA_NAME_HASH_ALGORITHM defaulted to SHA1 and trust
    // attribute is set to CKA_NOT_TRUSTED
    let mut hash_alg: CK_ULONG = 0;
    let mut server_auth: CK_ULONG = 0;
    let mut attr_template = make_ptrs_template(&[
        (
            CKA_NAME_HASH_ALGORITHM,
            void_ptr!(&mut hash_alg),
            std::mem::size_of::<CK_ULONG>(),
        ),
        (
            CKA_TRUST_SERVER_AUTH,
            void_ptr!(&mut server_auth),
            std::mem::size_of::<CK_ULONG>(),
        ),
    ]);
    let ret = fn_get_attribute_value(
        session,
        trust_obj2,
        attr_template.as_mut_ptr(),
        attr_template.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(hash_alg, CKM_SHA_1);
    assert_eq!(server_auth, CKT_NOT_TRUSTED);

    // Test case 3: Failure due to missing issuer
    err_or_panic!(
        import_object(
            session,
            CKO_TRUST,
            &[(CKA_TRUST_SERVER_AUTH, CKT_TRUSTED)],
            &[
                // CKA_ISSUER is missing
                (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
                (CKA_HASH_OF_CERTIFICATE, &[0; 32]),
            ],
            &[(CKA_TOKEN, true)],
        ),
        CKR_TEMPLATE_INCOMPLETE
    );

    // Test case 4: Failure due to missing serial number
    err_or_panic!(
        import_object(
            session,
            CKO_TRUST,
            &[(CKA_TRUST_SERVER_AUTH, CKT_TRUSTED)],
            &[
                (CKA_ISSUER, "Test Issuer".as_bytes()),
                // CKA_SERIAL_NUMBER is missing
                (CKA_HASH_OF_CERTIFICATE, &[0; 32]),
            ],
            &[(CKA_TOKEN, true)],
        ),
        CKR_TEMPLATE_INCOMPLETE
    );

    // Test case 5: Failure due to missing hash when trust is asserted
    err_or_panic!(
        import_object(
            session,
            CKO_TRUST,
            &[(CKA_TRUST_SERVER_AUTH, CKT_TRUSTED)],
            &[
                (CKA_ISSUER, "Test Issuer".as_bytes()),
                (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
                // CKA_HASH_OF_CERTIFICATE is missing
            ],
            &[(CKA_TOKEN, true)],
        ),
        CKR_TEMPLATE_INCOMPLETE
    );

    // Test case 6: Failure due to empty hash when trust is asserted
    err_or_panic!(
        import_object(
            session,
            CKO_TRUST,
            &[(CKA_TRUST_SERVER_AUTH, CKT_TRUSTED)],
            &[
                (CKA_ISSUER, "Test Issuer".as_bytes()),
                (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
                (CKA_HASH_OF_CERTIFICATE, &[]),
            ],
            &[(CKA_TOKEN, true)],
        ),
        CKR_ATTRIBUTE_VALUE_INVALID
    );

    // Test case 7: Setting and verifying all trust attributes and values
    let trust_attributes = [
        CKA_TRUST_SERVER_AUTH,
        CKA_TRUST_CLIENT_AUTH,
        CKA_TRUST_CODE_SIGNING,
        CKA_TRUST_EMAIL_PROTECTION,
        CKA_TRUST_IPSEC_IKE,
        CKA_TRUST_TIME_STAMPING,
        CKA_TRUST_OCSP_SIGNING,
    ];

    let trust_values = [
        CKT_TRUST_UNKNOWN,
        CKT_TRUSTED,
        CKT_TRUST_ANCHOR,
        CKT_NOT_TRUSTED,
        CKT_TRUST_MUST_VERIFY_TRUST,
    ];

    for &attr in &trust_attributes {
        for &val in &trust_values {
            let issuer = format!("Test Issuer {} {}", attr, val);
            let trust_obj = ret_or_panic!(import_object(
                session,
                CKO_TRUST,
                &[(attr, val), (CKA_NAME_HASH_ALGORITHM, CKM_SHA256),],
                &[
                    (CKA_ISSUER, issuer.as_bytes()),
                    (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
                    (CKA_HASH_OF_CERTIFICATE, &[0; 32]), // dummy 256-bit hash
                ],
                &[(CKA_TOKEN, true)],
            ));

            let mut fetched_vals = vec![0 as CK_ULONG; trust_attributes.len()];
            let mut ptrs = Vec::new();
            for (i, &chk_attr) in trust_attributes.iter().enumerate() {
                ptrs.push((
                    chk_attr,
                    void_ptr!(&mut fetched_vals[i]),
                    std::mem::size_of::<CK_ULONG>(),
                ));
            }
            let mut attr_template = make_ptrs_template(&ptrs);
            let ret = fn_get_attribute_value(
                session,
                trust_obj,
                attr_template.as_mut_ptr(),
                attr_template.len() as CK_ULONG,
            );
            assert_eq!(ret, CKR_OK);

            for (i, &chk_attr) in trust_attributes.iter().enumerate() {
                if chk_attr == attr {
                    assert_eq!(fetched_vals[i], val);
                } else {
                    assert_eq!(fetched_vals[i], CKT_TRUST_UNKNOWN);
                }
            }

            let ret = fn_destroy_object(session, trust_obj);
            assert_eq!(ret, CKR_OK);
        }
    }

    // cleanup
    let ret = fn_destroy_object(session, trust_obj);
    assert_eq!(ret, CKR_OK);
    let ret = fn_destroy_object(session, trust_obj2);
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_modify_trust_object() {
    let mut testtokn = TestToken::initialized("test_modify_trust_object", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let trust_attributes = [
        CKA_TRUST_SERVER_AUTH,
        CKA_TRUST_CLIENT_AUTH,
        CKA_TRUST_CODE_SIGNING,
        CKA_TRUST_EMAIL_PROTECTION,
        CKA_TRUST_IPSEC_IKE,
        CKA_TRUST_TIME_STAMPING,
        CKA_TRUST_OCSP_SIGNING,
    ];

    let trust_values = [
        CKT_TRUST_UNKNOWN,
        CKT_TRUSTED,
        CKT_TRUST_ANCHOR,
        CKT_NOT_TRUSTED,
        CKT_TRUST_MUST_VERIFY_TRUST,
    ];

    // Create a trust object
    let trust_obj = ret_or_panic!(import_object(
        session,
        CKO_TRUST,
        &[(CKA_NAME_HASH_ALGORITHM, CKM_SHA256),],
        &[
            (CKA_ISSUER, "Test Issuer".as_bytes()),
            (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
            (CKA_HASH_OF_CERTIFICATE, &[0; 32]), // dummy 256-bit hash
        ],
        &[(CKA_TOKEN, true)],
    ));

    for &attr in &trust_attributes {
        for &val in &trust_values {
            // Modify the trust attribute
            let mut new_val: CK_ULONG = val;
            let mut set_template = make_ptrs_template(&[(
                attr,
                void_ptr!(&mut new_val),
                std::mem::size_of::<CK_ULONG>(),
            )]);
            let ret = fn_set_attribute_value(
                session,
                trust_obj,
                set_template.as_mut_ptr(),
                set_template.len() as CK_ULONG,
            );
            assert_eq!(ret, CKR_OK);

            // Verify it changed
            let mut fetched_val: CK_ULONG = 0;
            let mut attr_template = make_ptrs_template(&[(
                attr,
                void_ptr!(&mut fetched_val),
                std::mem::size_of::<CK_ULONG>(),
            )]);
            let ret = fn_get_attribute_value(
                session,
                trust_obj,
                attr_template.as_mut_ptr(),
                attr_template.len() as CK_ULONG,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(fetched_val, val);
        }
    }

    // cleanup
    let ret = fn_destroy_object(session, trust_obj);
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[test]
#[parallel]
#[cfg(feature = "nssdb")]
fn test_create_nss_trust_object() {
    let mut testtokn =
        TestToken::initialized("test_create_nss_trust_object", None);

    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    use crate::pkcs11::vendor::nss::*;

    // Test case 1: Successful creation of a trusted object
    let trust_obj = ret_or_panic!(import_object(
        session,
        CKO_NSS_TRUST,
        &[
            (CKA_NSS_TRUST_SERVER_AUTH, CKT_NSS_TRUSTED_DELEGATOR),
            (CKA_NSS_TRUST_CLIENT_AUTH, CKT_NSS_MUST_VERIFY_TRUST),
        ],
        &[
            (CKA_ISSUER, "Test Issuer".as_bytes()),
            (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
            (CKA_NSS_CERT_SHA1_HASH, &[0; 20]),
            (CKA_NSS_CERT_MD5_HASH, &[0; 16]),
        ],
        &[(CKA_TOKEN, true)],
    ));

    // Test case 2: Failure due to missing issuer
    err_or_panic!(
        import_object(
            session,
            CKO_NSS_TRUST,
            &[],
            &[
                // CKA_ISSUER is missing
                (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
                (CKA_NSS_CERT_SHA1_HASH, &[0; 20]),
                (CKA_NSS_CERT_MD5_HASH, &[0; 16]),
            ],
            &[(CKA_TOKEN, true)],
        ),
        CKR_TEMPLATE_INCOMPLETE
    );

    // Test case 3: Failure due to missing serial number
    err_or_panic!(
        import_object(
            session,
            CKO_NSS_TRUST,
            &[],
            &[
                (CKA_ISSUER, "Test Issuer".as_bytes()),
                // CKA_SERIAL_NUMBER is missing
                (CKA_NSS_CERT_SHA1_HASH, &[0; 20]),
                (CKA_NSS_CERT_MD5_HASH, &[0; 16]),
            ],
            &[(CKA_TOKEN, true)],
        ),
        CKR_TEMPLATE_INCOMPLETE
    );

    // Test case 4: Failure due to missing SHA1 hash
    err_or_panic!(
        import_object(
            session,
            CKO_NSS_TRUST,
            &[],
            &[
                (CKA_ISSUER, "Test Issuer".as_bytes()),
                (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
                // CKA_NSS_CERT_SHA1_HASH is missing
                (CKA_NSS_CERT_MD5_HASH, &[0; 16]),
            ],
            &[(CKA_TOKEN, true)],
        ),
        CKR_TEMPLATE_INCOMPLETE
    );

    // Test case 5: Failure due to missing MD5 hash
    err_or_panic!(
        import_object(
            session,
            CKO_NSS_TRUST,
            &[],
            &[
                (CKA_ISSUER, "Test Issuer".as_bytes()),
                (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
                (CKA_NSS_CERT_SHA1_HASH, &[0; 20]),
                // CKA_NSS_CERT_MD5_HASH is missing
            ],
            &[(CKA_TOKEN, true)],
        ),
        CKR_TEMPLATE_INCOMPLETE
    );

    // cleanup
    let ret = fn_destroy_object(session, trust_obj);
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[test]
#[parallel]
#[cfg(feature = "nssdb")]
fn test_modify_nss_trust_object() {
    let mut testtokn =
        TestToken::initialized("test_modify_nss_trust_object", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    use crate::pkcs11::vendor::nss::*;

    let trust_attributes = [
        CKA_NSS_TRUST_SERVER_AUTH,
        CKA_NSS_TRUST_CLIENT_AUTH,
        CKA_NSS_TRUST_CODE_SIGNING,
        CKA_NSS_TRUST_EMAIL_PROTECTION,
    ];

    let trust_values = [
        CKT_NSS_TRUST_UNKNOWN,
        CKT_NSS_TRUSTED,
        CKT_NSS_TRUSTED_DELEGATOR,
        CKT_NSS_NOT_TRUSTED,
        CKT_NSS_MUST_VERIFY_TRUST,
    ];

    // Create a trust object
    let trust_obj = ret_or_panic!(import_object(
        session,
        CKO_NSS_TRUST,
        &[],
        &[
            (CKA_ISSUER, "Test Modify Issuer".as_bytes()),
            (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03, 0x04]),
            (CKA_NSS_CERT_SHA1_HASH, &[0; 20]),
            (CKA_NSS_CERT_MD5_HASH, &[0; 16]),
        ],
        &[(CKA_TOKEN, true)],
    ));

    for &attr in &trust_attributes {
        for &val in &trust_values {
            // Modify the trust attribute
            let mut new_val: CK_ULONG = val;
            let mut set_template = make_ptrs_template(&[(
                attr,
                void_ptr!(&mut new_val),
                std::mem::size_of::<CK_ULONG>(),
            )]);
            let ret = fn_set_attribute_value(
                session,
                trust_obj,
                set_template.as_mut_ptr(),
                set_template.len() as CK_ULONG,
            );
            assert_eq!(ret, CKR_OK);

            // Verify it changed
            let mut fetched_val: CK_ULONG = 0;
            let mut attr_template = make_ptrs_template(&[(
                attr,
                void_ptr!(&mut fetched_val),
                std::mem::size_of::<CK_ULONG>(),
            )]);
            let ret = fn_get_attribute_value(
                session,
                trust_obj,
                attr_template.as_mut_ptr(),
                attr_template.len() as CK_ULONG,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq_with!(format!("{:#x}", attr), fetched_val, val);
        }
    }

    // cleanup
    let ret = fn_destroy_object(session, trust_obj);
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_destroy_token_object_needs_login() {
    let mut testtokn =
        TestToken::initialized("test_destroy_token_object_needs_login", None);
    let session = testtokn.get_session(true);

    let byte_values = [
        (CKA_LABEL, "destroy".as_bytes()),
        (CKA_SUBJECT, "subject".as_bytes()),
        (CKA_VALUE, "value".as_bytes()),
    ];

    /* a session object can be destroyed without login */
    let sess_obj = ret_or_panic!(import_object(
        session,
        CKO_CERTIFICATE,
        &[(CKA_CERTIFICATE_TYPE, CKC_X_509)],
        &byte_values,
        &[(CKA_TOKEN, false)],
    ));
    assert_eq!(fn_destroy_object(session, sess_obj), CKR_OK);

    /* a public token object is visible without login, but only a logged in
     * user can destroy it */
    testtokn.login();
    let token_obj = ret_or_panic!(import_object(
        session,
        CKO_CERTIFICATE,
        &[(CKA_CERTIFICATE_TYPE, CKC_X_509)],
        &byte_values,
        &[(CKA_TOKEN, true), (CKA_PRIVATE, false)],
    ));
    testtokn.logout();

    assert_eq!(fn_destroy_object(session, token_obj), CKR_ACTION_PROHIBITED);

    testtokn.login();
    assert_eq!(fn_destroy_object(session, token_obj), CKR_OK);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_object_dedup() {
    let dedup_options = [
        (format!("test_object_dedup_none"), None),
        (
            format!("test_object_dedup_trust_only"),
            Some(crate::config::ObjectsDedup::TrustOnly),
        ),
        (
            format!("test_object_dedup_trust_and_certs"),
            Some(crate::config::ObjectsDedup::TrustAndCertificates),
        ),
        (
            format!("test_object_dedup_all"),
            Some(crate::config::ObjectsDedup::All),
        ),
    ];

    let mut tokens = Vec::new();

    for dedup in dedup_options.iter() {
        let td = TestToken::initialized_with_dedup(&dedup.0, None, dedup.1);
        tokens.push(td);
    }

    for td in tokens.iter_mut() {
        let session = td.get_session(true);
        td.login();

        let dedup = td.dedup;

        // 1. Create a trust object
        let trust_handle1 = ret_or_panic!(import_object(
            session,
            CKO_TRUST,
            &[
                (CKA_TRUST_SERVER_AUTH, CKT_TRUSTED),
                (CKA_NAME_HASH_ALGORITHM, CKM_SHA256),
            ],
            &[
                (CKA_ISSUER, b"Test Issuer"),
                (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
                (CKA_HASH_OF_CERTIFICATE, &[0; 32]),
            ],
            &[(CKA_TOKEN, true)],
        ));

        let trust_res2 = import_object(
            session,
            CKO_TRUST,
            &[
                (CKA_TRUST_SERVER_AUTH, CKT_NOT_TRUSTED),
                (CKA_NAME_HASH_ALGORITHM, CKM_SHA256),
            ],
            &[
                (CKA_ISSUER, b"Test Issuer"),
                (CKA_SERIAL_NUMBER, &[0x01, 0x02, 0x03]),
                (CKA_HASH_OF_CERTIFICATE, &[0; 32]),
            ],
            &[(CKA_TOKEN, true)],
        );

        match dedup {
            None => {
                assert_eq!(
                    trust_res2.err().unwrap().rv(),
                    CKR_ATTRIBUTE_VALUE_INVALID
                );
            }
            _ => {
                // TrustOnly, TrustAndCertificates, All
                let trust_handle2 = trust_res2.unwrap();
                assert_eq!(trust_handle1, trust_handle2);
            }
        }

        // 2. Create a certificate object
        let cert_handle1 = ret_or_panic!(import_object(
            session,
            CKO_CERTIFICATE,
            &[(CKA_CERTIFICATE_TYPE, CKC_X_509)],
            &[
                (CKA_ISSUER, b"Test Issuer Cert"),
                (CKA_SERIAL_NUMBER, &[0x04, 0x05, 0x06]),
                (CKA_SUBJECT, b"Test Subject"),
                (CKA_VALUE, b"cert_data"),
            ],
            &[(CKA_TOKEN, true), (CKA_TRUSTED, false)],
        ));

        let cert_res2 = import_object(
            session,
            CKO_CERTIFICATE,
            &[(CKA_CERTIFICATE_TYPE, CKC_X_509)],
            &[
                (CKA_ISSUER, b"Test Issuer Cert"),
                (CKA_SERIAL_NUMBER, &[0x04, 0x05, 0x06]),
                (CKA_SUBJECT, b"Test Subject 2"),
                (CKA_VALUE, b"cert_data2"),
            ],
            &[(CKA_TOKEN, true), (CKA_TRUSTED, false)],
        );

        match dedup {
            Some(crate::config::ObjectsDedup::TrustAndCertificates)
            | Some(crate::config::ObjectsDedup::All) => {
                let cert_handle2 = cert_res2.unwrap();
                assert_eq!(cert_handle1, cert_handle2);
            }
            _ => {
                // None, TrustOnly
                let cert_handle2 = cert_res2.unwrap();
                assert_ne!(cert_handle1, cert_handle2);
            }
        }

        // 3. Create a key object
        let key_handle1 = ret_or_panic!(import_object(
            session,
            CKO_SECRET_KEY,
            &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
            &[
                (CKA_ID, b"key_id"),
                (CKA_VALUE, b"secret_value"),
                (CKA_LABEL, b"Test Key"),
            ],
            &[(CKA_TOKEN, true)],
        ));

        let key_res2 = import_object(
            session,
            CKO_SECRET_KEY,
            &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
            &[
                (CKA_ID, b"key_id"),
                (CKA_VALUE, b"secret_value2"),
                (CKA_LABEL, b"Test Key 2"),
            ],
            &[(CKA_TOKEN, true)],
        );

        match dedup {
            Some(crate::config::ObjectsDedup::All) => {
                let key_handle2 = key_res2.unwrap();
                assert_eq!(key_handle1, key_handle2);
            }
            _ => {
                // None, TrustOnly, TrustAndCertificates
                let key_handle2 = key_res2.unwrap();
                assert_ne!(key_handle1, key_handle2);
            }
        }

        td.close_session();
    }

    for td in tokens.iter_mut() {
        td.sync = None;
    }
    for mut td in tokens {
        td.finalize();
    }
}

/// A user (not the SO) must not be able to mark a key CKA_TRUSTED. PKCS#11 lets only the SO set
/// it, so that CKA_WRAP_WITH_TRUSTED is a real restriction: without that, a user could wrap a
/// protected key out under a trusted key of their own. CKA_TRUSTED is NeverSettable, which the
/// create path already enforces; this guards the generation path, where a flag-set bug once let
/// it through (C_GenerateKey / C_GenerateKeyPair).
#[test]
#[parallel]
#[cfg(feature = "aes")]
fn test_aes_trusted_not_settable_on_generate() {
    let mut testtokn =
        TestToken::initialized("test_aes_trusted_on_generate", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    err_or_panic!(
        generate_key(
            session,
            CKM_AES_KEY_GEN,
            std::ptr::null_mut(),
            0,
            &[(CKA_VALUE_LEN, 32)],
            &[],
            &[(CKA_WRAP, true), (CKA_TRUSTED, true)],
        ),
        CKR_ATTRIBUTE_TYPE_INVALID
    );

    /* The same generation without CKA_TRUSTED succeeds. */
    let _ = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32)],
        &[],
        &[(CKA_WRAP, true)],
    ));

    testtokn.finalize();
}

/// The same guard for an RSA public key made by C_GenerateKeyPair: a trusted RSA key would be a
/// usable transport KEK for a wrap-with-trusted key, so a user must not be able to mint one.
#[test]
#[parallel]
#[cfg(feature = "rsa")]
fn test_rsa_trusted_not_settable_on_generate() {
    let mut testtokn =
        TestToken::initialized("test_rsa_trusted_on_generate", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let public_exponent: Vec<u8> = vec![0x01, 0x00, 0x01];
    err_or_panic!(
        generate_key_pair(
            session,
            CKM_RSA_PKCS_KEY_PAIR_GEN,
            &[(CKA_MODULUS_BITS, 2048)],
            &[(CKA_PUBLIC_EXPONENT, public_exponent.as_slice())],
            &[(CKA_WRAP, true), (CKA_TRUSTED, true)],
            &[],
            &[],
            &[],
        ),
        CKR_ATTRIBUTE_TYPE_INVALID
    );

    testtokn.finalize();
}
