// Copyright 2025 Simo Sorce
// See LICENSE.txt file for terms

#[cfg(not(feature = "fips"))]
static TEST_CONTEXT: ::std::sync::LazyLock<crate::OsslContext> =
    ::std::sync::LazyLock::new(|| {
        crate::OsslContext::new_lib_ctx_checked().unwrap()
    });

#[cfg(not(feature = "fips"))]
pub fn test_ossl_context() -> &'static crate::OsslContext {
    &TEST_CONTEXT
}

#[cfg(all(not(feature = "fips"), feature = "rfc9580"))]
static TEST_LEGACY_CONTEXT: ::std::sync::LazyLock<crate::OsslContext> =
    ::std::sync::LazyLock::new(|| {
        let mut context = crate::OsslContext::new_lib_ctx_checked().unwrap();
        // Ignore the errors to load legacy provider
        let _ = context.load_legacy_provider();
        context
    });

#[cfg(feature = "rfc9580")]
pub fn test_ossl_legacy_context() -> &'static crate::OsslContext {
    #[cfg(feature = "fips")]
    {
        panic!("The legacy provider is not available in FIPS build")
    }
    #[cfg(not(feature = "fips"))]
    {
        &TEST_LEGACY_CONTEXT
    }
}

#[cfg(not(feature = "fips"))]
mod aes;

#[cfg(not(feature = "fips"))]
mod brainpool;

#[cfg(not(feature = "fips"))]
mod chacha20;

#[cfg(not(feature = "fips"))]
mod rand;

#[cfg(feature = "rfc9580")]
mod dsa;

#[cfg(feature = "rfc9580")]
mod cipher;

#[cfg(feature = "rfc9580")]
mod digest;

#[cfg(all(ossl_v350, not(feature = "fips")))]
mod mldsa;

#[cfg(feature = "dynamic")]
#[test]
fn test_permissive_fips() {
    let mut ctx = crate::OsslContext::new_lib_ctx_checked().unwrap();
    ctx.load_default_configuration().unwrap();
    if ctx.fips_is_enabled() {
        let res = ctx.set_permissive_fips();
        assert!(res.is_ok());
    }
}

#[cfg(feature = "dynamic")]
#[test]
fn test_provider_version() {
    let mut ctx = crate::OsslContext::new_lib_ctx_checked().unwrap();
    ctx.load_default_provider().unwrap();
    let prov = unsafe {
        crate::bindings::OSSL_PROVIDER_load(
            ctx.ptr(),
            crate::DEFAULT_PROVIDER_NAME.as_ptr(),
        )
    };
    assert!(!prov.is_null());
    let mut pb = crate::OsslParamBuilder::with_capacity(1);
    pb.add_empty_utf8_ptr(crate::cstr!(
        crate::bindings::OSSL_PROV_PARAM_VERSION
    ))
    .unwrap();
    let mut params = pb.finalize();
    let ret = unsafe {
        crate::bindings::OSSL_PROVIDER_get_params(prov, params.as_mut_ptr())
    };
    unsafe { crate::bindings::OSSL_PROVIDER_unload(prov) };
    assert_eq!(ret, 1);
    let ver = params
        .get_utf8_string(crate::cstr!(crate::bindings::OSSL_PROV_PARAM_VERSION))
        .unwrap();
    assert!(!ver.to_bytes().is_empty());
}

#[cfg(all(ossl_v350, feature = "dynamic", not(feature = "fips")))]
#[test]
fn test_shake_digest_with_broken_shake_context() {
    let mut ctx = crate::OsslContext::new_lib_ctx_checked().unwrap();
    ctx.load_default_provider().unwrap();
    ctx.broken_shake = true;
    ctx.fips_permissive = true;

    let seed = vec![0x42u8; 32];
    let key = crate::pkey::EvpPkey::import(
        &ctx,
        crate::pkey::EvpPkeyType::Mldsa44,
        crate::pkey::PkeyData::Mlkey(crate::pkey::MlkeyData {
            pubkey: None,
            prikey: None,
            seed: Some(crate::OsslSecret::from_vec(seed)),
        }),
    );
    assert!(key.is_ok());
}

// libfips.a does not have all of the accessors for memory allocation until
// it is properly initialized in a provider so we can't run this unit test
// in those builds as it calls OSSL_PARAM_dup.
#[cfg(not(feature = "fips"))]
#[test]
fn test_ossl_param_from_ptr_alignment() {
    use std::ffi::c_int;

    let key = c"test_int";
    let val: c_int = 42;
    let param = unsafe {
        crate::bindings::OSSL_PARAM_construct_int(
            key.as_ptr(),
            &val as *const _ as *mut c_int,
        )
    };
    let end = unsafe { crate::bindings::OSSL_PARAM_construct_end() };
    let params = [param, end];

    // Aligned test
    let dup_params =
        unsafe { crate::bindings::OSSL_PARAM_dup(params.as_ptr()) };
    assert!(!dup_params.is_null());
    let ossl_param = crate::OsslParam::from_ptr(dup_params).unwrap();
    assert!(matches!(ossl_param.0.p, std::borrow::Cow::Borrowed(_)));
    assert_eq!(ossl_param.get_int(key).unwrap(), 42);

    // Unaligned test
    #[repr(align(8))]
    struct AlignedBuf([u8; 128]);
    let mut buf = AlignedBuf([0u8; 128]);
    let unaligned_offset = 1;
    let param_size = std::mem::size_of::<crate::bindings::OSSL_PARAM>() * 2;
    unsafe {
        std::ptr::copy_nonoverlapping(
            params.as_ptr() as *const u8,
            buf.0.as_mut_ptr().add(unaligned_offset),
            param_size,
        );
    }
    let unaligned_ptr = unsafe {
        buf.0.as_mut_ptr().add(unaligned_offset)
            as *mut crate::bindings::OSSL_PARAM
    };
    assert!(!unaligned_ptr.is_aligned());

    let mut ossl_param_unaligned =
        crate::OsslParam::from_ptr(unaligned_ptr).unwrap();
    assert!(matches!(
        ossl_param_unaligned.0.p,
        std::borrow::Cow::Owned(_)
    ));
    assert_eq!(ossl_param_unaligned.get_int(key).unwrap(), 42);
    ossl_param_unaligned.0.freeptr = None;
}

#[test]
fn test_ossl_param_copy_params_from_ptr_unaligned() {
    use std::ffi::c_int;

    let key = c"test_int";
    let val: c_int = 12345;
    let param = unsafe {
        crate::bindings::OSSL_PARAM_construct_int(
            key.as_ptr(),
            &val as *const _ as *mut c_int,
        )
    };
    let end = unsafe { crate::bindings::OSSL_PARAM_construct_end() };
    let params = [param, end];

    #[repr(align(8))]
    struct AlignedBuf([u8; 128]);
    let mut buf = AlignedBuf([0u8; 128]);
    let unaligned_offset = 1;
    let param_size = std::mem::size_of::<crate::bindings::OSSL_PARAM>() * 2;
    unsafe {
        std::ptr::copy_nonoverlapping(
            params.as_ptr() as *const u8,
            buf.0.as_mut_ptr().add(unaligned_offset),
            param_size,
        );
    }
    let unaligned_ptr = unsafe {
        buf.0.as_mut_ptr().add(unaligned_offset)
            as *const crate::bindings::OSSL_PARAM
    };
    assert!(!unaligned_ptr.is_aligned());

    let mut builder = crate::OsslParamBuilder::new();
    let res = builder.copy_params_from_ptr(unaligned_ptr);
    assert!(res.is_ok());
    let ossl_param = builder.finalize();
    assert_eq!(ossl_param.get_int(key).unwrap(), val);
}

#[test]
fn test_get_utf8_string_null() {
    let mut pb = crate::OsslParamBuilder::with_capacity(1);
    let key = c"test_null_str";
    pb.add_empty_utf8_ptr(key).unwrap();
    let params = pb.finalize();
    let res = params.get_utf8_string(key);
    assert!(res.is_err());
    assert_eq!(res.unwrap_err().kind(), crate::ErrorKind::NullPtr);
}

#[test]
fn test_get_octet_string_empty() {
    let mut pb = crate::OsslParamBuilder::with_capacity(1);
    let key = c"test_empty_octet";
    pb.add_octet_slice(key, &[]).unwrap();
    let params = pb.finalize();
    let res = params.get_octet_string(key);
    assert!(res.is_ok());
    assert_eq!(res.unwrap(), &[]);
}

#[test]
fn test_get_octet_string_null() {
    let key = c"test_null_octet";
    let param = unsafe {
        crate::bindings::OSSL_PARAM_construct_octet_string(
            key.as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    let end = unsafe { crate::bindings::OSSL_PARAM_construct_end() };
    let mut params = [param, end];
    let mut ossl_param =
        crate::OsslParam::from_ptr(params.as_mut_ptr()).unwrap();
    ossl_param.0.freeptr = None;
    let res = ossl_param.get_octet_string(key);
    assert!(res.is_err());
    assert_eq!(res.unwrap_err().kind(), crate::ErrorKind::NullPtr);
}

#[test]
fn test_copy_params_pointer_types_deep_copy() {
    use std::ffi::{c_char, c_void};

    /* UTF8_PTR: data is a slot holding a pointer to the string */
    let mut utf8_val = b"hello\0".to_vec();
    let mut utf8_slot = utf8_val.as_mut_ptr() as *mut c_char;
    let utf8_param = unsafe {
        crate::bindings::OSSL_PARAM_construct_utf8_ptr(
            c"test_utf8_ptr".as_ptr(),
            &mut utf8_slot,
            5,
        )
    };
    /* OCTET_PTR: data_size is the size of the referenced data,
     * larger than the pointer slot itself */
    let mut octet_val: Vec<u8> = (0..32).collect();
    let mut octet_slot = octet_val.as_mut_ptr() as *mut c_void;
    let octet_param = unsafe {
        crate::bindings::OSSL_PARAM_construct_octet_ptr(
            c"test_octet_ptr".as_ptr(),
            &mut octet_slot,
            octet_val.len(),
        )
    };
    let end = unsafe { crate::bindings::OSSL_PARAM_construct_end() };
    let params = [utf8_param, octet_param, end];

    let mut builder = crate::OsslParamBuilder::new();
    builder.copy_params_from_ptr(params.as_ptr()).unwrap();
    let copied = builder.finalize();

    /* Mutating the originals must not affect the deep copy */
    utf8_val[0] = b'X';
    octet_val[0] = 0xff;

    assert_eq!(
        copied.get_utf8_string(c"test_utf8_ptr").unwrap().to_bytes(),
        b"hello"
    );
    let octet = copied.get_octet_string(c"test_octet_ptr").unwrap();
    assert_eq!(octet.len(), 32);
    assert_eq!(octet[0], 0);
    assert_eq!(octet[31], 31);
}

#[test]
fn test_copy_params_pointer_types_null_referenced() {
    use std::ffi::c_char;

    let mut slot: *mut c_char = std::ptr::null_mut();
    let param = unsafe {
        crate::bindings::OSSL_PARAM_construct_utf8_ptr(
            c"test_null_ptr".as_ptr(),
            &mut slot,
            0,
        )
    };
    let end = unsafe { crate::bindings::OSSL_PARAM_construct_end() };
    let params = [param, end];

    let mut builder = crate::OsslParamBuilder::new();
    let res = builder.copy_params_from_ptr(params.as_ptr());
    assert!(res.is_err());
    assert_eq!(res.unwrap_err().kind(), crate::ErrorKind::NullPtr);
}
