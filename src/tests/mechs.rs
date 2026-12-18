// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

use crate::tests::*;

use serial_test::parallel;

#[test]
#[parallel]
fn test_get_mechs() {
    let mut testtokn = TestToken::initialized("test_get_mechs", None);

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
    assert_eq!(true, count > 4);
    #[cfg(feature = "no_sha1")]
    {
        let mut sha1_found = 0;
        let sha1_list = [
            CKM_SHA1_RSA_PKCS,
            CKM_SHA1_RSA_X9_31,
            CKM_SHA1_RSA_PKCS_PSS,
            CKM_DSA_SHA1,
            CKM_SHA_1,
            CKM_SHA_1_HMAC,
            CKM_SHA_1_HMAC_GENERAL,
            CKM_SSL3_SHA1_MAC,
            CKM_SHA1_KEY_DERIVATION,
            CKM_PBE_SHA1_CAST128_CBC,
            CKM_PBE_SHA1_RC4_128,
            CKM_PBE_SHA1_RC4_40,
            CKM_PBE_SHA1_DES3_EDE_CBC,
            CKM_PBE_SHA1_DES2_EDE_CBC,
            CKM_PBE_SHA1_RC2_128_CBC,
            CKM_PBE_SHA1_RC2_40_CBC,
            CKM_PBA_SHA1_WITH_SHA1_HMAC,
            CKM_ECDSA_SHA1,
            CKM_SHA_1_KEY_GEN,
            CKM_PBE_SHA1_CAST128_CBC,
        ];
        for mech in &mechs {
            if sha1_list.contains(mech) {
                sha1_found += 1;
            }
        }
        assert_eq!(sha1_found, 0);
    }
    #[cfg(not(feature = "no_sha1"))]
    {
        /* SHA-1 signature mechanisms are offered only when the linked
         * OpenSSL supports them */
        use ::ossl::signature::{available, SigAlg};
        let ctx = crate::ossl::common::osslctx();
        for (mech, alg) in [
            (CKM_SHA1_RSA_PKCS, SigAlg::RsaSha1),
            (CKM_SHA1_RSA_PKCS_PSS, SigAlg::RsaPssSha1),
            (CKM_ECDSA_SHA1, SigAlg::EcdsaSha1),
        ] {
            assert_eq!(mechs.contains(&mech), available(ctx, alg));
        }
    }
    let mut info: CK_MECHANISM_INFO = Default::default();
    let ret = fn_get_mechanism_info(testtokn.get_slot(), mechs[0], &mut info);
    assert_eq!(ret, CKR_OK);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_allow_mechs() {
    let dbname = String::from("test_allow_mechs");
    let mut testtokn = TestToken::new(dbname);
    testtokn.setup_db(None);
    let confname = format!("{}/test_allow_mechs.conf", TESTDIR);
    testtokn.make_config_file(
        &confname,
        Some(vec![String::from("CKM_AES_KEY_GEN")]),
        None,
    );

    let mut args =
        TestToken::make_init_args(Some(format!("kryoptic_conf={}", confname)));
    let args_ptr = &mut args as *mut CK_C_INITIALIZE_ARGS;
    let ret = fn_initialize(args_ptr as *mut std::ffi::c_void);
    assert_in!(ret, [CKR_OK, CKR_CRYPTOKI_ALREADY_INITIALIZED]);

    let mut count: CK_ULONG = 0;
    let ret = fn_get_mechanism_list(
        testtokn.get_slot(),
        std::ptr::null_mut(),
        &mut count,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(count, 1);
    let mut mechs: Vec<CK_MECHANISM_TYPE> = vec![0; count as usize];
    let ret = fn_get_mechanism_list(
        testtokn.get_slot(),
        mechs.as_mut_ptr() as CK_MECHANISM_TYPE_PTR,
        &mut count,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(mechs[0], CKM_AES_KEY_GEN);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_deny_mechs() {
    let dbname = String::from("test_deny_mechs");
    let mut testtokn = TestToken::new(dbname);
    testtokn.setup_db(None);
    let confname = format!("{}/test_deny_mechs.conf", TESTDIR);
    testtokn.make_config_file(
        &confname,
        Some(vec![String::from("DENY"), String::from("CKM_AES_KEY_GEN")]),
        None,
    );

    let mut args =
        TestToken::make_init_args(Some(format!("kryoptic_conf={}", confname)));
    let args_ptr = &mut args as *mut CK_C_INITIALIZE_ARGS;
    let ret = fn_initialize(args_ptr as *mut std::ffi::c_void);
    assert_in!(ret, [CKR_OK, CKR_CRYPTOKI_ALREADY_INITIALIZED]);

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
    assert_eq!(mechs.contains(&CKM_AES_KEY_GEN), false);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_mechanism_objects() {
    let mut testtokn = TestToken::initialized("test_mechanism_objects", None);
    let session = testtokn.get_session(true);

    let mut tmpl = make_attr_template(&[(CKA_CLASS, CKO_MECHANISM)], &[], &[]);

    let ret = fn_find_objects_init(
        session,
        tmpl.as_mut_ptr(),
        tmpl.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);

    let mut handles = Vec::<CK_OBJECT_HANDLE>::with_capacity(64);
    let mut count = 64;
    while count == 64 {
        let mut ph = [CK_INVALID_HANDLE; 64];
        let ret = fn_find_objects(session, ph.as_mut_ptr(), 64, &mut count);
        assert_eq!(ret, CKR_OK);
        if count > 0 {
            handles.extend_from_slice(&ph[..count as usize]);
        }
    }

    let ret = fn_find_objects_final(session);
    assert_eq!(ret, CKR_OK);

    assert!(handles.len() > 0, "No mechanism objects found");

    for mech_type in [
        #[cfg(feature = "rsa")]
        CKM_RSA_PKCS_KEY_PAIR_GEN,
        #[cfg(feature = "hash")]
        CKM_SHA256,
        CKM_GENERIC_SECRET_KEY_GEN,
    ] {
        let mut search_tmpl = make_attr_template(
            &[(CKA_CLASS, CKO_MECHANISM), (CKA_MECHANISM_TYPE, mech_type)],
            &[],
            &[],
        );

        let ret = fn_find_objects_init(
            session,
            search_tmpl.as_mut_ptr(),
            search_tmpl.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);

        let mut found_handle = CK_INVALID_HANDLE;
        let mut found_count = 0;
        let ret =
            fn_find_objects(session, &mut found_handle, 1, &mut found_count);
        assert_eq!(ret, CKR_OK);
        assert_eq!(found_count, 1);

        let ret = fn_find_objects_final(session);
        assert_eq!(ret, CKR_OK);
    }

    testtokn.finalize();
}

/// Regression test: C_GetMechanismList with a too-small list buffer must return
/// CKR_BUFFER_TOO_SMALL *and* report the real mechanism count in *pulCount (PKCS#11 v3.2 5.2),
/// not leave it at whatever the caller originally passed in.
#[test]
#[parallel]
fn test_get_mechanism_list_buffer_too_small_reports_required_len() {
    let mut testtokn = TestToken::initialized(
        "test_get_mechanism_list_buffer_too_small_reports_required_len",
        None,
    );

    let mut real_count: CK_ULONG = 0;
    let ret = fn_get_mechanism_list(
        testtokn.get_slot(),
        std::ptr::null_mut(),
        &mut real_count,
    );
    assert_eq!(ret, CKR_OK);
    assert!(real_count > 1);

    let mut mechs: Vec<CK_MECHANISM_TYPE> = vec![0; 1];
    let mut count: CK_ULONG = 1;
    let ret = fn_get_mechanism_list(
        testtokn.get_slot(),
        mechs.as_mut_ptr() as CK_MECHANISM_TYPE_PTR,
        &mut count,
    );
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    assert_eq!(
        count, real_count,
        "CKR_BUFFER_TOO_SMALL must report the real mechanism count ({}), \
         not leave *pulCount at whatever the caller originally passed in (1)",
        real_count
    );

    testtokn.finalize();
}

/// Regression test: C_GetSlotList with a too-small slot-list buffer must return
/// CKR_BUFFER_TOO_SMALL *and* report the real slot count in *pulCount.
#[test]
#[parallel]
fn test_get_slot_list_buffer_too_small_reports_required_len() {
    let mut testtokn = TestToken::initialized(
        "test_get_slot_list_buffer_too_small_reports_required_len",
        None,
    );
    let mut testtokn2 = TestToken::initialized(
        "test_get_slot_list_buffer_too_small_reports_required_len_2",
        None,
    );

    let mut real_count: CK_ULONG = 0;
    let ret = fn_get_slot_list(CK_FALSE, std::ptr::null_mut(), &mut real_count);
    assert_eq!(ret, CKR_OK);
    assert!(real_count >= 2);

    let mut slots: Vec<CK_SLOT_ID> = vec![0; 1];
    let mut count: CK_ULONG = 1;
    let ret = fn_get_slot_list(
        CK_FALSE,
        slots.as_mut_ptr() as CK_SLOT_ID_PTR,
        &mut count,
    );
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    /* Other #[parallel] tests may concurrently add slots, so count >= real_count */
    assert!(
        count >= 2,
        "CKR_BUFFER_TOO_SMALL must report the real slot count (>=2), \
         not leave *pulCount at whatever the caller originally passed in (1); got {}",
        count
    );

    testtokn2.finalize();
    testtokn.finalize();
}

/// Regression test: C_GetInterfaceList with a too-small interface-list buffer must return
/// CKR_BUFFER_TOO_SMALL *and* report the real interface count in *pulCount.
#[test]
#[parallel]
fn test_get_interface_list_buffer_too_small_reports_required_len() {
    let mut testtokn = TestToken::initialized(
        "test_get_interface_list_buffer_too_small_reports_required_len",
        None,
    );

    let mut real_count: CK_ULONG = 0;
    let ret = fn_get_interface_list(std::ptr::null_mut(), &mut real_count);
    assert_eq!(ret, CKR_OK);
    assert!(real_count > 1);

    let mut ifaces: Vec<CK_INTERFACE> = Vec::with_capacity(1);
    unsafe { ifaces.set_len(1) };
    let mut count: CK_ULONG = 1;
    let ret = fn_get_interface_list(ifaces.as_mut_ptr(), &mut count);
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    assert_eq!(
        count, real_count,
        "CKR_BUFFER_TOO_SMALL must report the real interface count ({}), \
         not leave *pulCount at whatever the caller originally passed in (1)",
        real_count
    );

    testtokn.finalize();
}
