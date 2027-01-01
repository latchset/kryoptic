// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

use crate::tests::*;

use serial_test::{parallel, serial};

#[test]
#[parallel]
fn test_hashes_digest() {
    let mut testtokn = TestToken::initialized("test_hashes", None);
    let session = testtokn.get_session(false);

    /* test data */
    let hash = hex::decode(
        "e32bd03f46f51d4a5c903429fea1c31032d8d7aa689c764141b7cebd74f4e140",
    )
    .expect("failed to decode hash");
    let mut value = hex::decode("48656c6c6f205348413235360a")
        .expect("failed to decode value");

    /* one shot digest */
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_SHA256,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut ret = fn_digest_init(session, &mut mechanism);
    assert_eq!(ret, CKR_OK);

    let mut digest: [u8; 32] = [0; 32];
    let mut digest_len: CK_ULONG = digest.len() as CK_ULONG;
    ret = fn_digest(
        session,
        value.as_mut_ptr(),
        value.len() as CK_ULONG,
        digest.as_mut_ptr(),
        &mut digest_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(hash, digest);
    assert_eq!(check_validation(session, 1), true);

    /* update digest */
    ret = fn_digest_init(session, &mut mechanism);
    assert_eq!(ret, CKR_OK);

    ret =
        fn_digest_update(session, value.as_mut_ptr(), value.len() as CK_ULONG);
    assert_eq!(ret, CKR_OK);

    let mut digest2_len: CK_ULONG = 0;
    ret = fn_digest_final(session, std::ptr::null_mut(), &mut digest2_len);
    assert_eq!(ret, CKR_OK);
    assert_eq!(digest_len, digest2_len);

    let mut digest2: [u8; 32] = [0; 32];
    ret = fn_digest_final(session, digest2.as_mut_ptr(), &mut digest2_len);
    assert_eq!(ret, CKR_OK);
    assert_eq!(hash, digest);
    assert_eq!(check_validation(session, 1), true);

    /* ==== SHA 384 ==== */

    /* test data */
    let hash = hex::decode(
        "d20cf10aec4b5294440edb9650bd0e91f2652c7535e42d3565e1710873d15de5\
         d9773637b15bb08c757bea52580d87c5",
    )
    .expect("failed to decode hash");
    let mut value = hex::decode("48656c6c6f205348413338340a")
        .expect("failed to decode value");

    /* one shot digest */
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_SHA384,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    ret = fn_digest_init(session, &mut mechanism);
    assert_eq!(ret, CKR_OK);

    let mut digest: [u8; 48] = [0; 48];
    let mut digest_len: CK_ULONG = digest.len() as CK_ULONG;
    ret = fn_digest(
        session,
        value.as_mut_ptr(),
        value.len() as CK_ULONG,
        digest.as_mut_ptr(),
        &mut digest_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(hash, digest);
    assert_eq!(check_validation(session, 1), true);

    /* ==== SHA 512 ==== */

    /* test data */
    let hash = hex::decode(
        "eec46beef24079f2d0f2e1c34f88baa7d8d89014fd453c12ceedc7590999104b\
         d0223646fb10c00068a5c46b7d6bf21ab119af3717f59d6b6f70a503ac515605",
    )
    .expect("failed to decode hash");
    let mut value = hex::decode("48656c6c6f205348413531320a")
        .expect("failed to decode value");

    /* one shot digest */
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_SHA512,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    ret = fn_digest_init(session, &mut mechanism);
    assert_eq!(ret, CKR_OK);

    let mut digest: [u8; 64] = [0; 64];
    let mut digest_len: CK_ULONG = digest.len() as CK_ULONG;
    ret = fn_digest(
        session,
        value.as_mut_ptr(),
        value.len() as CK_ULONG,
        digest.as_mut_ptr(),
        &mut digest_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(hash, digest);
    assert_eq!(check_validation(session, 1), true);

    #[cfg(not(feature = "no_sha1"))]
    {
        /* ==== SHA 1 ==== */
        /* test data */
        let hash = hex::decode("31d2378fd917639c7120f58bdff96da84dc5b19f")
            .expect("failed to decode hash");
        let mut value = hex::decode("48656c6c6f20534841310a")
            .expect("failed to decode value");

        /* one shot digest */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_SHA_1,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        ret = fn_digest_init(session, &mut mechanism);
        assert_eq!(ret, CKR_OK);

        let mut digest: [u8; 20] = [0; 20];
        let mut digest_len: CK_ULONG = digest.len() as CK_ULONG;
        ret = fn_digest(
            session,
            value.as_mut_ptr(),
            value.len() as CK_ULONG,
            digest.as_mut_ptr(),
            &mut digest_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(hash, digest);
        assert_eq!(check_validation(session, 0), true);
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_hashes_digest_key() {
    let mut testtokn = TestToken::initialized("test_hashes_key", None);
    let session = testtokn.get_session(true);

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_SHA256,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let mut key = [0x55u8; 16];
    let hash = hex::decode(
        "b1bfaa407f70c80c650379dfeafaa40f29b753b076f9ae8fc7f6eddb1941e904",
    )
    .expect("failed to decode hash");

    /* Sanity */
    let mut ret = fn_digest_init(session, &mut mechanism);
    assert_eq!(ret, CKR_OK);

    let mut digest: [u8; 32] = [0; 32];
    let mut digest_len: CK_ULONG = digest.len() as CK_ULONG;
    ret = fn_digest(
        session,
        key.as_mut_ptr(),
        key.len() as CK_ULONG,
        digest.as_mut_ptr(),
        &mut digest_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(hash, digest);

    /* login */
    testtokn.login();

    /* Import AES key */
    let handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &key)],
        &[(CKA_EXTRACTABLE, true), (CKA_TOKEN, true)],
    ));

    let ret = fn_digest_init(session, &mut mechanism);
    assert_eq!(ret, CKR_OK);

    let ret = fn_digest_key(session, handle);
    assert_eq!(ret, CKR_OK);

    let mut digest_len: CK_ULONG = 0;
    let ret = fn_digest_final(session, std::ptr::null_mut(), &mut digest_len);
    assert_eq!(ret, CKR_OK);
    assert_eq!(digest_len, 32);

    let mut digest: [u8; 32] = [0; 32];
    let ret = fn_digest_final(session, digest.as_mut_ptr(), &mut digest_len);
    assert_eq!(ret, CKR_OK);
    assert_eq!(hash, digest);

    /* This should not work without login */
    testtokn.logout();

    let ret = fn_digest_init(session, &mut mechanism);
    assert_eq!(ret, CKR_OK);

    let ret = fn_digest_key(session, handle);
    /* The NSSDB returns CKR_USER_NOT_LOGGED_IN, but other backends CKR_GENERAL_ERROR */
    assert_ne!(ret, CKR_OK);

    testtokn.finalize();
}

#[test]
#[serial]
fn test_hashes_digest_key_short_protected() {
    let mut testtokn =
        TestToken::initialized("test_hashes_digest_key_short_protected", None);
    let session = testtokn.get_session(false);

    testtokn.login();

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    // Short (1-byte and 15-byte) protected keys must be rejected with CKR_KEY_SIZE_RANGE
    for len in [1usize, 15] {
        let key_val = vec![0x42u8; len];
        let handle = ret_or_panic!(import_object(
            session,
            CKO_SECRET_KEY,
            &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
            &[(CKA_VALUE, key_val.as_slice())],
            &[(CKA_SENSITIVE, true), (CKA_EXTRACTABLE, false)],
        ));
        assert_eq!(fn_digest_init(session, &mut mechanism), CKR_OK);
        assert_eq!(fn_digest_key(session, handle), CKR_KEY_SIZE_RANGE);
        let _ = fn_digest_init(session, std::ptr::null_mut());
    }

    // Short non-sensitive, extractable key is allowed
    let clear_short = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, &[0x42u8])],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    ));
    assert_eq!(fn_digest_init(session, &mut mechanism), CKR_OK);
    assert_eq!(fn_digest_key(session, clear_short), CKR_OK);
    let mut digest = [0u8; 32];
    let mut digest_len = digest.len() as CK_ULONG;
    assert_eq!(
        fn_digest_final(session, digest.as_mut_ptr(), &mut digest_len),
        CKR_OK
    );

    // 16-byte protected key is allowed
    let prot16 = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, &[0x42u8; 16])],
        &[(CKA_SENSITIVE, true), (CKA_EXTRACTABLE, false)],
    ));
    assert_eq!(fn_digest_init(session, &mut mechanism), CKR_OK);
    assert_eq!(fn_digest_key(session, prot16), CKR_OK);
    let mut digest_len = digest.len() as CK_ULONG;
    assert_eq!(
        fn_digest_final(session, digest.as_mut_ptr(), &mut digest_len),
        CKR_OK
    );

    testtokn.finalize();
}

#[test]
#[serial]
fn test_hashes_digest_key_legacy_policy() {
    let policy_guard =
        SimpleKdfPolicyGuard::set(config::SimpleKdfPolicy::Legacy);

    let mut testtokn = TestToken::initialized_with_simple_kdf_policy(
        "test_hashes_digest_key_legacy",
        None,
        config::SimpleKdfPolicy::Legacy,
    );
    let session = testtokn.get_session(false);

    testtokn.login();

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let short_prot = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, &[0x42u8])],
        &[(CKA_SENSITIVE, true), (CKA_EXTRACTABLE, false)],
    ));

    assert_eq!(fn_digest_init(session, &mut mechanism), CKR_OK);
    assert_eq!(fn_digest_key(session, short_prot), CKR_OK);
    let mut digest = [0u8; 32];
    let mut digest_len = digest.len() as CK_ULONG;
    assert_eq!(
        fn_digest_final(session, digest.as_mut_ptr(), &mut digest_len),
        CKR_OK
    );

    drop(policy_guard);
    testtokn.finalize();
}

#[test]
#[serial]
fn test_hashes_digest_key_disabled_policy() {
    let policy_guard =
        SimpleKdfPolicyGuard::set(config::SimpleKdfPolicy::Disabled);

    let mut testtokn = TestToken::initialized_with_simple_kdf_policy(
        "test_hashes_digest_key_disabled",
        None,
        config::SimpleKdfPolicy::Disabled,
    );
    let session = testtokn.get_session(false);

    testtokn.login();

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let short_prot = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, &[0x42u8])],
        &[(CKA_SENSITIVE, true), (CKA_EXTRACTABLE, false)],
    ));

    assert_eq!(fn_digest_init(session, &mut mechanism), CKR_OK);
    assert_eq!(fn_digest_key(session, short_prot), CKR_KEY_SIZE_RANGE);
    let _ = fn_digest_init(session, std::ptr::null_mut());

    drop(policy_guard);
    testtokn.finalize();
}

#[test]
#[parallel]
fn test_hashes_digest_save_restore() {
    let mut testtokn = TestToken::initialized("test_hashes_save_restore", None);
    let session = testtokn.get_session(false);

    let mut data1 = b"some initial data for hashing".to_vec();
    let mut data2 = b"and some more data to hash".to_vec();

    let mechs = vec![
        ("SHA-256", CKM_SHA256),
        ("SHA-512", CKM_SHA512),
        ("SHA3-256", CKM_SHA3_256),
    ];

    for (mech_name, mech_type) in mechs {
        // Init digest
        let mut mechanism = CK_MECHANISM {
            mechanism: mech_type,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut ret = fn_digest_init(session, &mut mechanism);
        assert_eq!(ret, CKR_OK);

        // Update with first part
        ret = fn_digest_update(
            session,
            data1.as_mut_ptr(),
            data1.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);

        // Save state
        let mut state_len: CK_ULONG = 0;
        ret = fn_get_operation_state(
            session,
            std::ptr::null_mut(),
            &mut state_len,
        );
        #[cfg(not(feature = "ossl400"))]
        if ret == CKR_STATE_UNSAVEABLE {
            println!(
                "Mechanism {} does not support save/restore, skipping",
                mech_name
            );
            // Cancel operation
            _ = fn_digest_init(session, std::ptr::null_mut());
            continue;
        }
        assert_eq!(
            ret, CKR_OK,
            "C_GetOperationState(len) failed for {} with 0x{:08x}",
            mech_name, ret
        );

        let mut state = vec![0u8; state_len as usize];
        ret =
            fn_get_operation_state(session, state.as_mut_ptr(), &mut state_len);
        assert_eq!(
            ret, CKR_OK,
            "C_GetOperationState(save) failed for {} with 0x{:08x}",
            mech_name, ret
        );
        state.resize(state_len as usize, 0);

        // Continue original operation
        ret = fn_digest_update(
            session,
            data2.as_mut_ptr(),
            data2.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);

        // Finalize and get hash1
        let mut hash = vec![0u8; 64];
        let mut hash_len = hash.len() as CK_ULONG;
        ret = fn_digest_final(session, hash.as_mut_ptr(), &mut hash_len);
        assert_eq!(ret, CKR_OK);
        hash.resize(hash_len as usize, 0);

        // Restore state
        ret = fn_set_operation_state(
            session,
            state.as_mut_ptr(),
            state.len() as CK_ULONG,
            CK_INVALID_HANDLE,
            CK_INVALID_HANDLE,
        );
        assert_eq!(
            ret, CKR_OK,
            "C_SetOperationState failed for {} with 0x{:08x}",
            mech_name, ret
        );

        // Continue restored operation
        ret = fn_digest_update(
            session,
            data2.as_mut_ptr(),
            data2.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);

        // Finalize and get hash2
        let mut hash_check = vec![0u8; 64];
        let mut hash_len = hash_check.len() as CK_ULONG;
        ret = fn_digest_final(session, hash_check.as_mut_ptr(), &mut hash_len);
        assert_eq!(ret, CKR_OK);
        hash_check.resize(hash_len as usize, 0);

        // Compare hashes
        assert_eq!(hash, hash_check, "Hashes do not match for {}", mech_name);
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_get_operation_state_buffer_too_small_reports_required_len() {
    let mut testtokn = TestToken::initialized(
        "test_get_operation_state_buffer_too_small",
        None,
    );
    let session = testtokn.get_session(false);

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_SHA256,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let ret = fn_digest_init(session, &mut mechanism);
    assert_eq!(ret, CKR_OK);

    let mut data = b"some data for hashing".to_vec();
    let ret =
        fn_digest_update(session, data.as_mut_ptr(), data.len() as CK_ULONG);
    assert_eq!(ret, CKR_OK);

    /* Skip where the backend cannot save digest state at all */
    let mut state_len: CK_ULONG = 0;
    let ret =
        fn_get_operation_state(session, std::ptr::null_mut(), &mut state_len);
    #[cfg(not(feature = "ossl400"))]
    if ret == CKR_STATE_UNSAVEABLE {
        _ = fn_digest_init(session, std::ptr::null_mut());
        testtokn.finalize();
        return;
    }
    assert_eq!(ret, CKR_OK);
    assert!(state_len > 1);

    /* A too-small buffer must report the exact required length */
    let mut state = vec![0u8; 1];
    let mut short_len: CK_ULONG = 1;
    let ret =
        fn_get_operation_state(session, state.as_mut_ptr(), &mut short_len);
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    assert!(short_len > 1);

    /* Retrying with the reported length succeeds and writes that
     * many bytes, and the digest operation is still active */
    let mut state = vec![0u8; short_len as usize];
    let mut retry_len = short_len;
    let ret =
        fn_get_operation_state(session, state.as_mut_ptr(), &mut retry_len);
    assert_eq!(ret, CKR_OK);
    assert_eq!(retry_len, short_len);

    let mut hash = vec![0u8; 32];
    let mut hash_len = hash.len() as CK_ULONG;
    let ret = fn_digest_final(session, hash.as_mut_ptr(), &mut hash_len);
    assert_eq!(ret, CKR_OK);
    assert_eq!(hash_len, 32);

    testtokn.finalize();
}
