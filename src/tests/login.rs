// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

use crate::tests::*;

use serial_test::parallel;

#[test]
#[parallel]
fn test_login_close() {
    let mut testtokn = TestToken::initialized("test_login_close", None);

    /* Run this twice and make sure the second call does not return ALREADY_LOGGED_IN */
    for _ in 0..2 {
        let session = testtokn.get_session(true);

        let mut info = CK_SESSION_INFO {
            slotID: CK_UNAVAILABLE_INFORMATION,
            state: CK_UNAVAILABLE_INFORMATION,
            flags: 0,
            ulDeviceError: 0,
        };
        let ret = fn_get_session_info(session, &mut info);
        assert_eq!(ret, CKR_OK);
        assert_eq!(info.state, CKS_RW_PUBLIC_SESSION);

        /* login */
        let pin = "12345678";
        let ret = fn_login(
            session,
            CKU_USER,
            pin.as_ptr() as *mut _,
            pin.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);

        let ret = fn_get_session_info(session, &mut info);
        assert_eq!(ret, CKR_OK);
        assert_eq!(info.state, CKS_RW_USER_FUNCTIONS);

        /* close session should reset the login state */
        testtokn.close_session();
    }
}

#[test]
#[parallel]
fn test_login_close_all() {
    let mut testtokn = TestToken::initialized("test_login_close_all", None);

    let mut session = CK_INVALID_HANDLE;
    let ret = fn_open_session(
        testtokn.get_slot(),
        CKF_SERIAL_SESSION | CKF_RW_SESSION,
        std::ptr::null_mut(),
        None,
        &mut session,
    );
    assert_eq!(ret, CKR_OK);

    let mut info = CK_SESSION_INFO {
        slotID: CK_UNAVAILABLE_INFORMATION,
        state: CK_UNAVAILABLE_INFORMATION,
        flags: 0,
        ulDeviceError: 0,
    };
    let ret = fn_get_session_info(session, &mut info);
    assert_eq!(ret, CKR_OK);
    assert_eq!(info.state, CKS_RW_PUBLIC_SESSION);

    /* login */
    let pin = "12345678";
    let ret = fn_login(
        session,
        CKU_USER,
        pin.as_ptr() as *mut _,
        pin.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_OK);

    let ret = fn_get_session_info(session, &mut info);
    assert_eq!(ret, CKR_OK);
    assert_eq!(info.state, CKS_RW_USER_FUNCTIONS);

    /* close session should reset the login state */
    let ret = fn_close_all_sessions(testtokn.get_slot());
    assert_eq!(ret, CKR_OK);

    let session = testtokn.get_session(true);
    let mut info = CK_SESSION_INFO {
        slotID: CK_UNAVAILABLE_INFORMATION,
        state: CK_UNAVAILABLE_INFORMATION,
        flags: 0,
        ulDeviceError: 0,
    };
    let ret = fn_get_session_info(session, &mut info);
    assert_eq!(ret, CKR_OK);
    assert_eq!(info.state, CKS_RW_PUBLIC_SESSION);
}

#[test]
#[parallel]
fn test_pin_status_flags() {
    let mut testtokn = TestToken::initialized("test_pin_status_flags", None);
    /* NSS DB has no SO PIN and no PIN attempt counters */
    if testtokn.dbtype == "nssdb" {
        testtokn.finalize();
        return;
    }
    let session = testtokn.get_session(true);
    let slot = testtokn.get_slot();

    let token_flags = |slot| {
        let mut info = CK_TOKEN_INFO::default();
        assert_eq!(fn_get_token_info(slot, &mut info), CKR_OK);
        info.flags
    };
    let login = |user_type, pin: &str| {
        fn_login(
            session,
            user_type,
            pin.as_ptr() as *mut _,
            pin.len() as CK_ULONG,
        )
    };

    /* One incorrect PIN is enough for COUNT_LOW, for both user types. */
    assert_eq!(login(CKU_USER, "wrong pin"), CKR_PIN_INCORRECT);
    let flags = token_flags(slot);
    assert_ne!(flags & CKF_USER_PIN_COUNT_LOW, 0);
    assert_eq!(flags & CKF_USER_PIN_FINAL_TRY, 0);
    assert_eq!(flags & CKF_USER_PIN_LOCKED, 0);

    assert_eq!(login(CKU_SO, "wrong pin"), CKR_PIN_INCORRECT);
    let flags = token_flags(slot);
    assert_ne!(flags & CKF_SO_PIN_COUNT_LOW, 0);
    assert_eq!(flags & CKF_SO_PIN_FINAL_TRY, 0);
    assert_eq!(flags & CKF_SO_PIN_LOCKED, 0);

    /* Lock the user PIN (10 attempts in total). */
    for _ in 0..9 {
        let ret = login(CKU_USER, "wrong pin");
        assert!(ret == CKR_PIN_INCORRECT || ret == CKR_PIN_LOCKED);
    }
    let flags = token_flags(slot);
    assert_ne!(flags & CKF_USER_PIN_LOCKED, 0);

    /* The SO resetting the user PIN clears the locked state. */
    assert_eq!(login(CKU_SO, SO_PIN), CKR_OK);
    let new_pin = "new user pin";
    assert_eq!(
        fn_init_pin(
            session,
            new_pin.as_ptr() as *mut _,
            new_pin.len() as CK_ULONG,
        ),
        CKR_OK
    );
    assert_eq!(fn_logout(session), CKR_OK);

    let flags = token_flags(slot);
    assert_eq!(flags & CKF_USER_PIN_LOCKED, 0);
    assert_eq!(flags & CKF_USER_PIN_FINAL_TRY, 0);
    assert_eq!(flags & CKF_USER_PIN_COUNT_LOW, 0);

    assert_eq!(login(CKU_USER, new_pin), CKR_OK);
    assert_eq!(fn_logout(session), CKR_OK);

    testtokn.finalize();
}
