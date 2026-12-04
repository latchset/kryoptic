// Copyright 2024 Simo Sorce, Jakub Jelen
// See LICENSE.txt file for terms

use std::io;
use std::io::BufRead;

use crate::kasn1::{oid, pkcs};
use crate::tests::*;

use serial_test::parallel;

/* TODO enable for FIPS when our OpenSSL will include EdDSA in FIPS module */

#[test]
#[parallel]
fn test_create_eddsa_objects() {
    let mut testtokn =
        TestToken::initialized("test_create_eddsa_objects", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* Test Vectors for Ed25519ctx */
    let point = hex::decode(
        "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
    )
    .expect("Failed to decode hex point");
    let params = hex::decode("130c656477617264733235353139")
        .expect("Failed to decode hex params");
    let public_handle = ret_or_panic!(import_object(
        session,
        CKO_PUBLIC_KEY,
        &[(CKA_KEY_TYPE, CKK_EC_EDWARDS)],
        &[
            (CKA_LABEL, "Ed25519 Public Signature Key".as_bytes()),
            (CKA_EC_POINT, point.as_slice()),
            (CKA_EC_PARAMS, params.as_slice()),
        ],
        &[(CKA_VERIFY, true)]
    ));

    /* Private EC key */
    let value = hex::decode(
        "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
    )
    .expect("Failed to decode value");
    let private_handle = ret_or_panic!(import_object(
        session,
        CKO_PRIVATE_KEY,
        &[(CKA_KEY_TYPE, CKK_EC_EDWARDS)],
        &[
            (CKA_LABEL, "Ed25519 Private Signature Key".as_bytes()),
            (CKA_VALUE, value.as_slice()),
            (CKA_EC_PARAMS, params.as_slice()),
        ],
        &[(CKA_SIGN, true)]
    ));

    let ctx = hex::decode("666f6f").expect("Failed to decode context");
    let data = hex::decode("f726936d19c800494e3fdaff20b276a8")
        .expect("Failed to decode data");
    let sign: [u8; 64] = [0; 64];
    let mut sign_len: CK_ULONG = 64;

    let params: CK_EDDSA_PARAMS = CK_EDDSA_PARAMS {
        phFlag: CK_FALSE,
        pContextData: ctx.as_ptr() as *mut CK_BYTE,
        ulContextDataLen: ctx.len() as CK_ULONG,
    };
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_EDDSA,
        pParameter: void_ptr!(&params),
        ulParameterLen: sizeof!(CK_EDDSA_PARAMS),
    };

    let ret = fn_sign_init(session, &mut mechanism, private_handle);
    if cfg!(feature = "fips") {
        assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);
    } else {
        assert_eq!(ret, CKR_OK);

        let ret = fn_sign(
            session,
            data.as_ptr() as *mut u8,
            data.len() as CK_ULONG,
            sign.as_ptr() as *mut _,
            &mut sign_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(sign_len, 64);
        let signature = hex::decode(
            "55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a\
            8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d",
        )
        .expect("failed to decode expected signature");
        assert_eq!(signature, sign);
    }

    let ret = fn_verify_init(session, &mut mechanism, public_handle);
    if cfg!(feature = "fips") {
        assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);
    } else {
        assert_eq!(ret, CKR_OK);

        let ret = fn_verify(
            session,
            data.as_ptr() as *mut u8,
            data.len() as CK_ULONG,
            sign.as_ptr() as *mut u8,
            sign_len,
        );
        assert_eq!(ret, CKR_OK);
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_eddsa_operations() {
    let mut testtokn = TestToken::initialized(
        "test_eddsa_operations",
        Some("testdata/test_eddsa_operations.json"),
    );
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* Ed25519 private key */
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

    /* sign init without parameters*/
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_EDDSA,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let ret = fn_sign_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    /* a second invocation should return an error */
    let ret = fn_sign_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OPERATION_ACTIVE);

    /* 2 st Test vector from rfc8032 */
    let data = "\x72";
    let sign: [u8; 64] = [0; 64];
    let mut sign_len: CK_ULONG = 64;
    let ret = fn_sign(
        session,
        CString::new(data).unwrap().into_raw() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut _,
        &mut sign_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(sign_len, 64);

    let signature = hex::decode(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
        085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    )
    .expect("failed to decode expected signature");
    assert_eq!(signature, sign);

    /* a second invocation should return an error */
    let ret = fn_sign(
        session,
        CString::new(data).unwrap().into_raw() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut _,
        &mut sign_len,
    );
    assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);

    /* test that signature verification works */
    let template = make_attr_template(
        &[(CKA_CLASS, CKO_PUBLIC_KEY)],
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

    let ret = fn_verify_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let ret = fn_verify(
        session,
        data.as_ptr() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut u8,
        sign_len,
    );
    assert_eq!(ret, CKR_OK);

    /* The VerifySignature API must reject a signature of the wrong length
     * up front, as ECDSA/RSA/ML-DSA/SLH-DSA already do. */
    let mut wrong_sig = sign.to_vec();
    wrong_sig.pop();
    assert_eq!(
        sig_verifysig(session, handle, data.as_bytes(), &wrong_sig, &mechanism),
        CKR_SIGNATURE_LEN_RANGE
    );

    /* Ed448 */
    let mut handle: CK_ULONG = CK_INVALID_HANDLE;
    let template = make_attr_template(
        &[(CKA_CLASS, CKO_PRIVATE_KEY)],
        &[(CKA_ID, "\x03".as_bytes())],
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

    /* sign init without parameters fails */
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_EDDSA,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let ret = fn_sign_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

    /* the ed448 requires params */
    let params: CK_EDDSA_PARAMS = CK_EDDSA_PARAMS {
        phFlag: CK_FALSE,
        pContextData: std::ptr::null_mut(),
        ulContextDataLen: 0,
    };
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_EDDSA,
        pParameter: &params as *const _ as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_EDDSA_PARAMS),
    };
    let ret = fn_sign_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    /* a second invocation should return an error */
    let ret = fn_sign_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OPERATION_ACTIVE);

    /* 2nd Test vector from rfc8032 for Ed448 */
    let data = "\x03";
    let sign: [u8; 114] = [0; 114];
    let mut sign_len: CK_ULONG = 114;
    let ret = fn_sign(
        session,
        CString::new(data).unwrap().into_raw() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut _,
        &mut sign_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(sign_len, 114);
    let signature = hex::decode(
        "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435\
         2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb\
         cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f\
         f3348ab21aa4adafd1d234441cf807c03a00",
    )
    .expect("failed to decode expected signature");
    assert_eq!(signature, sign);

    /* a second invocation should return an error */
    let ret = fn_sign(
        session,
        CString::new(data).unwrap().into_raw() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut _,
        &mut sign_len,
    );
    assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);

    /* test that signature verification works */
    let template = make_attr_template(
        &[(CKA_CLASS, CKO_PUBLIC_KEY)],
        &[(CKA_ID, "\x03".as_bytes())],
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

    let ret = fn_verify_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let ret = fn_verify(
        session,
        data.as_ptr() as *mut u8,
        data.len() as CK_ULONG,
        sign.as_ptr() as *mut u8,
        sign_len,
    );
    assert_eq!(ret, CKR_OK);

    /* Re-Verify using the SignatureVerification APIs */
    let ret =
        sig_verifysig(session, handle, data.as_bytes(), &sign, &mechanism);
    assert_eq!(ret, CKR_OK);

    /* ...and the same up-front wrong-length check for Ed448. */
    let mut wrong_sig = sign.to_vec();
    wrong_sig.pop();
    assert_eq!(
        sig_verifysig(session, handle, data.as_bytes(), &wrong_sig, &mechanism),
        CKR_SIGNATURE_LEN_RANGE
    );
}

#[derive(Debug)]
struct EddsaTestUnit {
    line: usize,
    label: String,
    algo: String,
    secret: Vec<u8>,
    public: Vec<u8>,
    message: Vec<u8>,
    context: Vec<u8>,
    signature: Vec<u8>,
}

enum EddsaParserState {
    StateNone,
    StateAlgorithm,
    StateSecret,
    StatePublic,
    StateMessage,
    StateContext,
    StateSignature,
}

fn parse_eddsa_vector(filename: &str) -> Vec<EddsaTestUnit> {
    let file = ret_or_panic!(std::fs::File::open(filename));

    let mut data = Vec::<EddsaTestUnit>::new();
    let mut label = None;

    let mut state = EddsaParserState::StateNone;
    for (l, line) in io::BufReader::new(file).lines().flatten().enumerate() {
        let ln = l + 1;

        if line.len() == 0 {
            continue;
        }
        /* skip these comment lines */
        if line.starts_with("-----") {
            label = Some(line.clone());
            continue;
        }

        match state {
            EddsaParserState::StateNone => {
                if line.starts_with("ALGORITHM:") {
                    state = EddsaParserState::StateAlgorithm;
                }
            }
            EddsaParserState::StateAlgorithm => {
                if line.starts_with("SECRET KEY:") {
                    state = EddsaParserState::StateSecret;
                    continue;
                }

                let unit = EddsaTestUnit {
                    line: ln - 1,
                    label: match label {
                        Some(ref v) => v.clone(),
                        _ => panic!("Missing label on line {})", ln),
                    },
                    algo: line.clone(),
                    secret: Vec::new(),
                    public: Vec::new(),
                    message: Vec::new(),
                    context: Vec::new(),
                    signature: Vec::new(),
                };
                println!("  : Testcase: {:?}", label);
                data.push(unit);
            }
            _ => (),
        }
        let unit = match data.last_mut() {
            Some(u) => u,
            None => continue,
        };
        match state {
            EddsaParserState::StateSecret => {
                if line.starts_with("PUBLIC KEY:") {
                    state = EddsaParserState::StatePublic;
                    continue;
                }

                let sec = parse_or_panic!(hex::decode(&line); line; ln);
                unit.secret.extend(sec);
            }
            EddsaParserState::StatePublic => {
                if line.starts_with("MESSAGE ") {
                    state = EddsaParserState::StateMessage;
                    continue;
                }

                let public = parse_or_panic!(hex::decode(&line); line; ln);
                unit.public.extend(public);
            }
            EddsaParserState::StateMessage => {
                if line.starts_with("CONTEXT:") {
                    state = EddsaParserState::StateContext;
                    continue;
                } else if line.starts_with("SIGNATURE:") {
                    state = EddsaParserState::StateSignature;
                    continue;
                }

                let msg = parse_or_panic!(hex::decode(&line); line; ln);
                unit.message.extend(msg);
            }
            EddsaParserState::StateContext => {
                if line.starts_with("SIGNATURE:") {
                    state = EddsaParserState::StateSignature;
                    continue;
                }

                let context = parse_or_panic!(hex::decode(&line); line; ln);
                unit.context.extend(context);
            }
            EddsaParserState::StateSignature => {
                if line.starts_with("ALGORITHM:") {
                    state = EddsaParserState::StateAlgorithm;
                    continue;
                }

                let sig = parse_or_panic!(hex::decode(&line); line; ln);
                unit.signature.extend(sig);
            }
            _ => (),
        }
    }
    data
}

fn algo_to_ec_params(algo: &String) -> Vec<u8> {
    if algo.starts_with("Ed25519") {
        return hex::decode("130c656477617264733235353139")
            .expect("Failed to decode ec param");
    } else if algo.starts_with("Ed448") {
        return hex::decode("130a65647761726473343438")
            .expect("Failed to decode ec param");
    } else {
        panic!("Unknown algorithm {}", algo);
    }
}

fn test_eddsa_units(session: CK_SESSION_HANDLE, test_data: Vec<EddsaTestUnit>) {
    for unit in test_data {
        println!("Executing test at line {}", unit.line);

        let ec_params = algo_to_ec_params(&unit.algo);
        let priv_handle = ret_or_panic!(import_object(
            session,
            CKO_PRIVATE_KEY,
            &[(CKA_KEY_TYPE, CKK_EC_EDWARDS)],
            &[
                (CKA_VALUE, &unit.secret),
                (CKA_EC_PARAMS, &ec_params),
                (
                    CKA_LABEL,
                    format!(
                        "{} private key, label={}, line {}",
                        unit.algo, unit.label, unit.line
                    )
                    .as_bytes()
                )
            ],
            &[(CKA_SIGN, true)],
        ));

        let pub_handle = ret_or_panic!(import_object(
            session,
            CKO_PUBLIC_KEY,
            &[(CKA_KEY_TYPE, CKK_EC_EDWARDS)],
            &[
                (CKA_EC_POINT, &unit.public),
                (CKA_EC_PARAMS, &ec_params),
                (
                    CKA_LABEL,
                    format!(
                        "{} public key, label={}, line {}",
                        unit.algo, unit.label, unit.line
                    )
                    .as_bytes()
                )
            ],
            &[(CKA_VERIFY, true)],
        ));

        let mut ph_flag = CK_FALSE;
        if unit.algo.ends_with("ph") {
            ph_flag = CK_TRUE;
        }
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_EDDSA,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        let mut params = CK_EDDSA_PARAMS {
            phFlag: ph_flag,
            pContextData: std::ptr::null_mut(),
            ulContextDataLen: 0 as CK_ULONG,
        };
        if ph_flag == CK_TRUE
            || unit.context.len() > 0
            || unit.algo.starts_with("Ed448")
        {
            if unit.context.len() > 0 {
                params.pContextData = unit.context.as_ptr() as *mut CK_BYTE;
                params.ulContextDataLen = unit.context.len() as CK_ULONG;
            }
            mechanism.pParameter = &mut params as *mut _ as CK_VOID_PTR;
            mechanism.ulParameterLen = sizeof!(CK_EDDSA_PARAMS);
        }

        let ret = fn_sign_init(session, &mut mechanism, priv_handle);
        if cfg!(feature = "fips") {
            if unit.algo.as_str() == "Ed25519ctx" {
                /* expect failure for this in FIPS builds */
                if ret != CKR_MECHANISM_PARAM_INVALID {
                    panic!(
                        "Expected {} but got {} for unit test at line {}",
                        CKR_MECHANISM_PARAM_INVALID, ret, unit.line
                    );
                }
                continue;
            }
        }
        if ret != CKR_OK {
            panic!("Failed ({}) unit test at line {}", ret, unit.line);
        }

        let sign: [u8; 120] = [0; 120]; /* large enough */
        let mut sign_len: CK_ULONG = unit.signature.len() as CK_ULONG;
        let ret = fn_sign(
            session,
            unit.message.as_ptr() as *mut u8,
            unit.message.len() as CK_ULONG,
            sign.as_ptr() as *mut _,
            &mut sign_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(sign_len, unit.signature.len() as CK_ULONG);
        assert_eq!(&sign[..sign_len as usize], unit.signature.as_slice());

        let ret = fn_verify_init(session, &mut mechanism, pub_handle);
        assert_eq!(ret, CKR_OK);

        let ret = fn_verify(
            session,
            unit.message.as_ptr() as *mut u8,
            unit.message.len() as CK_ULONG,
            sign.as_ptr() as *mut u8,
            sign_len,
        );
        assert_eq!(ret, CKR_OK);
    }
}

#[test]
#[parallel]
fn test_eddsa_vector() {
    /* Taken from RFC, filtered out the headers */
    let test_data = parse_eddsa_vector("testdata/rfc8032.txt");

    let mut testtokn = TestToken::initialized("test_eddsa_vector", None);
    let session = testtokn.get_session(false);

    /* login */
    testtokn.login();

    test_eddsa_units(session, test_data);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_eddsa_public_key_info() {
    let mut testtokn =
        TestToken::initialized("test_eddsa_public_key_info", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* generate key pair and store it */
    let ed25519_params = hex::decode("130c656477617264733235353139").unwrap();
    let (hpub, hpri) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_EDWARDS_KEY_PAIR_GEN,
        &[],
        &[(CKA_EC_PARAMS, &ed25519_params)],
        &[(CKA_TOKEN, false)],
        &[],
        &[],
        &[
            (CKA_TOKEN, false),
            (CKA_PRIVATE, true),
            (CKA_SENSITIVE, false), // Not sensitive to allow extracting components
            (CKA_EXTRACTABLE, true),
        ],
    ));

    // Check generated keys
    let pub_key_info =
        ret_or_panic!(extract_value(session, hpub, CKA_PUBLIC_KEY_INFO));
    assert!(!pub_key_info.is_empty());

    let pri_key_info =
        ret_or_panic!(extract_value(session, hpri, CKA_PUBLIC_KEY_INFO));
    assert!(!pri_key_info.is_empty());
    assert_eq!(pub_key_info, pri_key_info);

    // Verify content of CKA_PUBLIC_KEY_INFO
    let ec_point = ret_or_panic!(extract_value(session, hpub, CKA_EC_POINT));

    let spki = pkcs::SubjectPublicKeyInfo {
        algorithm: pkcs::ED25519_ALG,
        subject_public_key: asn1::BitString::new(&ec_point, 0).unwrap(),
    };
    let spki_der = asn1::write_single(&spki).unwrap();
    assert_eq!(pub_key_info, spki_der);

    // Check imported public key
    let imported_hpub = ret_or_panic!(import_object(
        session,
        CKO_PUBLIC_KEY,
        &[(CKA_KEY_TYPE, CKK_EC_EDWARDS)],
        &[(CKA_EC_PARAMS, &ed25519_params), (CKA_EC_POINT, &ec_point)],
        &[],
    ));
    let imported_pub_key_info = ret_or_panic!(extract_value(
        session,
        imported_hpub,
        CKA_PUBLIC_KEY_INFO
    ));
    assert_eq!(imported_pub_key_info, spki_der);

    // Check imported private key
    let priv_val = ret_or_panic!(extract_value(session, hpri, CKA_VALUE));

    let imported_hpri = ret_or_panic!(import_object(
        session,
        CKO_PRIVATE_KEY,
        &[(CKA_KEY_TYPE, CKK_EC_EDWARDS)],
        &[(CKA_EC_PARAMS, &ed25519_params), (CKA_VALUE, &priv_val)],
        &[],
    ));
    let imported_pri_key_info = ret_or_panic!(extract_value(
        session,
        imported_hpri,
        CKA_PUBLIC_KEY_INFO
    ));
    assert_eq!(imported_pri_key_info, spki_der);

    testtokn.finalize();
}

/* Sign and verify a message with the given CK_EDDSA_PARAMS and return the
 * result of both operations. Both are expected to fail at init time with an
 * invalid parameter, and a success is checked by verifying the signature */
fn eddsa_params_rv(
    session: CK_SESSION_HANDLE,
    hpub: CK_OBJECT_HANDLE,
    hpri: CK_OBJECT_HANDLE,
    ph_flag: CK_BBOOL,
    context: &[u8],
) -> (CK_RV, CK_RV) {
    let params = CK_EDDSA_PARAMS {
        phFlag: ph_flag,
        pContextData: if context.is_empty() {
            std::ptr::null_mut()
        } else {
            context.as_ptr() as *mut CK_BYTE
        },
        ulContextDataLen: context.len() as CK_ULONG,
    };
    let mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_EDDSA,
        pParameter: void_ptr!(&params),
        ulParameterLen: sizeof!(CK_EDDSA_PARAMS),
    };
    let data = "EdDSA context length test".as_bytes();

    let (sign_rv, signature) = match sig_gen(session, hpri, data, &mechanism) {
        Ok(signature) => (CKR_OK, signature),
        Err(e) => (e.rv(), vec![0u8; 64]),
    };
    let verify_rv = sig_verify(session, hpub, data, &signature, &mechanism);
    (sign_rv, verify_rv)
}

#[test]
#[parallel]
fn test_eddsa_invalid_params() {
    let mut testtokn =
        TestToken::initialized("test_eddsa_invalid_params", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let ed25519_params = asn1::write_single(&oid::ED25519_OID).unwrap();
    let (pub25519, pri25519) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_EDWARDS_KEY_PAIR_GEN,
        &[],
        &[(CKA_EC_PARAMS, &ed25519_params)],
        &[(CKA_VERIFY, true)],
        &[],
        &[],
        &[(CKA_SIGN, true)],
    ));
    let ed448_params = asn1::write_single(&oid::ED448_OID).unwrap();
    let (pub448, pri448) = ret_or_panic!(generate_key_pair(
        session,
        CKM_EC_EDWARDS_KEY_PAIR_GEN,
        &[],
        &[(CKA_EC_PARAMS, &ed448_params)],
        &[(CKA_VERIFY, true)],
        &[],
        &[],
        &[(CKA_SIGN, true)],
    ));

    /* RFC 8032 limits the context to 255 octets */
    let ctx255 = vec![0x42u8; 255];
    let ctx256 = vec![0x42u8; 256];
    let invalid = (CKR_MECHANISM_PARAM_INVALID, CKR_MECHANISM_PARAM_INVALID);
    let ok = (CKR_OK, CKR_OK);

    for (hpub, hpri) in [(pub25519, pri25519), (pub448, pri448)] {
        for ph in [CK_FALSE, CK_TRUE] {
            assert_eq!(
                eddsa_params_rv(session, hpub, hpri, ph, &ctx256),
                invalid
            );
        }
    }
    assert_eq!(
        eddsa_params_rv(session, pub448, pri448, CK_FALSE, &ctx255),
        ok
    );
    assert_eq!(
        eddsa_params_rv(session, pub448, pri448, CK_TRUE, &ctx255),
        ok
    );
    assert_eq!(
        eddsa_params_rv(session, pub25519, pri25519, CK_TRUE, &ctx255),
        ok
    );
    /* Ed448 allows an empty context */
    assert_eq!(eddsa_params_rv(session, pub448, pri448, CK_FALSE, &[]), ok);
    assert_eq!(eddsa_params_rv(session, pub448, pri448, CK_TRUE, &[]), ok);
    /* so does Ed25519ph */
    assert_eq!(
        eddsa_params_rv(session, pub25519, pri25519, CK_TRUE, &[]),
        ok
    );

    /* Ed25519ctx is selected by a phFlag that is not CK_TRUE and a
     * context (FIPS builds do not have it at all) */
    assert_eq!(
        eddsa_params_rv(session, pub25519, pri25519, CK_FALSE, &ctx255),
        if cfg!(feature = "fips") { invalid } else { ok }
    );

    /* Without a context it is plain Ed25519, the same as no parameters */
    assert_eq!(
        eddsa_params_rv(session, pub25519, pri25519, CK_FALSE, &[]),
        ok
    );
    let data = "EdDSA context length test".as_bytes();
    let plain = CK_MECHANISM {
        mechanism: CKM_EDDSA,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let params = CK_EDDSA_PARAMS {
        phFlag: CK_FALSE,
        pContextData: std::ptr::null_mut(),
        ulContextDataLen: 0,
    };
    let empty_ctx = CK_MECHANISM {
        mechanism: CKM_EDDSA,
        pParameter: void_ptr!(&params),
        ulParameterLen: sizeof!(CK_EDDSA_PARAMS),
    };
    assert_eq!(
        sig_gen(session, pri25519, data, &empty_ctx).expect("sign failed"),
        sig_gen(session, pri25519, data, &plain).expect("sign failed")
    );

    /* A context length without context data */
    let params = CK_EDDSA_PARAMS {
        phFlag: CK_FALSE,
        pContextData: std::ptr::null_mut(),
        ulContextDataLen: 5,
    };
    let null_ctx = CK_MECHANISM {
        mechanism: CKM_EDDSA,
        pParameter: void_ptr!(&params),
        ulParameterLen: sizeof!(CK_EDDSA_PARAMS),
    };
    for hpri in [pri25519, pri448] {
        match sig_gen(session, hpri, data, &null_ctx) {
            Ok(_) => panic!("a NULL context with a length was accepted"),
            Err(e) => assert_eq!(e.rv(), CKR_MECHANISM_PARAM_INVALID),
        }
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_create_eddsa_public_key_invalid_point() {
    let mut testtokn = TestToken::initialized(
        "test_create_eddsa_public_key_invalid_point",
        None,
    );
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let params = asn1::write_single(&oid::ED25519_OID).unwrap();
    let point = hex::decode(
        "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
    )
    .expect("Failed to decode hex point");

    let create = |point: &[u8]| {
        import_object(
            session,
            CKO_PUBLIC_KEY,
            &[(CKA_KEY_TYPE, CKK_EC_EDWARDS)],
            &[(CKA_EC_PARAMS, &params), (CKA_EC_POINT, point)],
            &[(CKA_VERIFY, true)],
        )
    };

    /* the raw point, and the same point in a DER OCTET STRING */
    let _ = ret_or_panic!(create(&point));
    let der = asn1::write_single(&point.as_slice()).unwrap();
    assert_eq!(der.len(), point.len() + 2);
    let _ = ret_or_panic!(create(&der));

    /* wrong sizes */
    err_or_panic!(create(&[]), CKR_ATTRIBUTE_VALUE_INVALID);
    err_or_panic!(create(&point[1..]), CKR_ATTRIBUTE_VALUE_INVALID);
    /* the size of a DER encoded point, but not a valid OCTET STRING */
    err_or_panic!(
        create(&vec![0xffu8; der.len()]),
        CKR_ATTRIBUTE_VALUE_INVALID
    );
    let mut bad = der.clone();
    bad[1] += 1;
    err_or_panic!(create(&bad), CKR_ATTRIBUTE_VALUE_INVALID);

    testtokn.finalize();
}
