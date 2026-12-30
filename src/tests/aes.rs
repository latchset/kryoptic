// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

use crate::tests::*;

use serial_test::parallel;

const AES_BLOCK_SIZE: usize = 16;

fn get_gcm_test_data() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let iv =
        hex::decode("3d8cf16e262880ddfe0c86eb").expect("failed to decode IV");
    let aad = hex::decode("8560b10c011a1d4190eb46a3692daa17")
        .expect("failed to decode AAD");
    let tag = hex::decode("761cb84a963e1db1a4ab2c5f904c09db")
        .expect("failed to decode tag");
    let ct =
        hex::decode("b1ee05f1415a61d7637e97c5f3").expect("Failed to decode CT");
    let plaintext = hex::decode("2efbaedfec3cfe4ac32f201fa5")
        .expect("Failed to decode plaintext");
    (iv, aad, tag, ct, plaintext)
}

#[test]
#[parallel]
fn test_aes_operations() {
    let mut testtokn = TestToken::initialized(
        "test_aes_operations",
        Some("testdata/test_aes_operations.json"),
    );
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* Generate AES key */
    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[
            (CKA_SENSITIVE, true),
            (CKA_TOKEN, false),
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
        ],
    ));
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(check_object_validation(session, handle, 1), true);

    {
        /* AES ECB */

        /* Data need to be exactly one block in size */
        let data = "0123456789ABCDEF";
        let enc = ret_or_panic!(encrypt(
            session,
            handle,
            data.as_bytes(),
            &CK_MECHANISM {
                mechanism: CKM_AES_ECB,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            },
        ));
        assert_eq!(enc.len(), AES_BLOCK_SIZE);

        let dec = ret_or_panic!(decrypt(
            session,
            handle,
            enc.as_slice(),
            &CK_MECHANISM {
                mechanism: CKM_AES_ECB,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            },
        ));
        assert_eq!(dec.len(), data.len());
        assert_eq!(data.as_bytes(), dec.as_slice());

        /* When the AES buffer is partially full, verify that the
         * check against AES_BLOCK_SIZE (that is, the "entire block"
         * check) is '>=', not '>' */
        let ret = fn_encrypt_init(
            session,
            &mut CK_MECHANISM {
                mechanism: CKM_AES_ECB,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            },
            handle,
        );
        assert_eq!(ret, CKR_OK);

        let data = vec![0x01u8; 1];
        let enc = ret_or_panic!(encrypt_update(session, &data));
        assert_eq!(enc.len(), 0);

        let data = vec![0x0Fu8; 15];
        let enc = ret_or_panic!(encrypt_update(session, &data));

        /* Skip enc.len() assert, to demonstrate subsequent
         * CKR_DATA_LEN_RANGE error.  enc_len is 0 in the failure
         * case, 16 when the check is correct */
        /* assert_eq!(enc.len(), 16); */

        let final_enc = ret_or_panic!(encrypt_final(session));
        assert_eq!(final_enc.len(), 0);

        let ret = fn_decrypt_init(
            session,
            &mut CK_MECHANISM {
                mechanism: CKM_AES_ECB,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            },
            handle,
        );
        assert_eq!(ret, CKR_OK);

        let data = &enc[0..1];
        let dec = ret_or_panic!(decrypt_update(session, &data));
        assert_eq!(dec.len() as usize, 0);

        let data = &enc[1..=15];
        let dec = ret_or_panic!(decrypt_update(session, &data));

        let final_dec = ret_or_panic!(decrypt_final(session));
        assert_eq!(final_dec.len(), 0);
        assert_eq!(dec[0], 0x01u8);
        assert_eq!(dec[1..], vec![0x0Fu8; 15]);
    }

    {
        /* AES CBC */

        /* Data need to be exactly one block in size */
        let data = "0123456789ABCDEF";
        let iv = "FEDCBA0987654321";
        let enc = ret_or_panic!(encrypt(
            session,
            handle,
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
            handle,
            enc.as_slice(),
            &CK_MECHANISM {
                mechanism: CKM_AES_CBC,
                pParameter: void_ptr!(iv.as_bytes()),
                ulParameterLen: iv.len() as CK_ULONG,
            }
        ));
        assert_eq!(dec.len(), data.len());
        assert_eq!(data.as_bytes(), dec.as_slice());

        /* AES CBC negative test */
        let data = "short";
        let iv = "FEDCBA0987654321";
        err_or_panic!(
            encrypt(
                session,
                handle,
                data.as_bytes(),
                &CK_MECHANISM {
                    mechanism: CKM_AES_CBC,
                    pParameter: void_ptr!(iv.as_bytes()),
                    ulParameterLen: iv.len() as CK_ULONG,
                }
            ),
            CKR_DATA_LEN_RANGE
        );
    }

    {
        /* AES CBC and Padding */

        let data = "0123456789ABCDEF";
        let iv = "FEDCBA0987654321";
        let enc = ret_or_panic!(encrypt(
            session,
            handle,
            data.as_bytes(),
            &CK_MECHANISM {
                mechanism: CKM_AES_CBC_PAD,
                pParameter: void_ptr!(iv.as_bytes()),
                ulParameterLen: iv.len() as CK_ULONG,
            },
        ));

        /* Data of exactly one block in size will cause two block output
         * The PKCS#11 specs are wrong here! */
        assert_eq!(enc.len(), AES_BLOCK_SIZE * 2);

        let dec = ret_or_panic!(decrypt(
            session,
            handle,
            enc.as_slice(),
            &CK_MECHANISM {
                mechanism: CKM_AES_CBC_PAD,
                pParameter: void_ptr!(iv.as_bytes()),
                ulParameterLen: iv.len() as CK_ULONG,
            },
        ));
        assert_eq!(dec.len(), data.len());
        assert_eq!(data.as_bytes(), dec.as_slice());

        /* verify we can get out the padding only on final, when feeding block
         * sized input/output on C_EncryptUpdate */
        let iv = "FEDCBA0987654321";
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CBC_PAD,
            pParameter: void_ptr!(iv.as_bytes()),
            ulParameterLen: iv.len() as CK_ULONG,
        };

        let ret = fn_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        let data = vec![0x0Au8; 64];
        let enc = ret_or_panic!(encrypt_update(session, &data));
        assert_eq!(enc.len(), data.len());

        let enc_final = ret_or_panic!(encrypt_final(session));
        assert_eq!(enc_final.len(), 16);
    }

    #[cfg(not(feature = "fips"))]
    {
        /* AES OFB */

        /* Stream mode, so arbitrary data size and matching output */
        let data = "01234567";
        let iv = "FEDCBA0987654321";

        let enc = ret_or_panic!(encrypt(
            session,
            handle,
            data.as_bytes(),
            &CK_MECHANISM {
                mechanism: CKM_AES_OFB,
                pParameter: void_ptr!(iv.as_bytes()),
                ulParameterLen: iv.len() as CK_ULONG,
            }
        ));
        assert_eq!(enc.len(), data.len());

        let dec = ret_or_panic!(decrypt(
            session,
            handle,
            enc.as_slice(),
            &CK_MECHANISM {
                mechanism: CKM_AES_OFB,
                pParameter: void_ptr!(iv.as_bytes()),
                ulParameterLen: iv.len() as CK_ULONG,
            }
        ));
        assert_eq!(dec.len(), data.len());
        assert_eq!(data.as_bytes(), dec.as_slice());
    }

    #[cfg(not(feature = "fips"))]
    {
        /* AES CFB */

        /* Stream mode, so arbitrary data size and matching output */
        let data = "01234567";
        let iv = "FEDCBA0987654321";

        let enc = ret_or_panic!(encrypt(
            session,
            handle,
            data.as_bytes(),
            &CK_MECHANISM {
                mechanism: CKM_AES_CFB1,
                pParameter: void_ptr!(iv.as_bytes()),
                ulParameterLen: iv.len() as CK_ULONG,
            }
        ));
        assert_eq!(enc.len(), data.len());

        let dec = ret_or_panic!(decrypt(
            session,
            handle,
            enc.as_slice(),
            &CK_MECHANISM {
                mechanism: CKM_AES_CFB1,
                pParameter: void_ptr!(iv.as_bytes()),
                ulParameterLen: iv.len() as CK_ULONG,
            }
        ));
        assert_eq!(dec.len(), data.len());
        assert_eq!(data.as_bytes(), dec.as_slice());
    }

    {
        /* AES CTR */

        let param = CK_AES_CTR_PARAMS {
            ulCounterBits: 128,
            cb: [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
                0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
            ],
        };
        let mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_CTR,
            pParameter: void_ptr!(&param),
            ulParameterLen: sizeof!(CK_AES_CTR_PARAMS),
        };

        /* Stream mode, so arbitrary data size and matching output */
        let data = "01234567";

        let enc = ret_or_panic!(encrypt(
            session,
            handle,
            data.as_bytes(),
            &mechanism,
        ));
        assert_eq!(enc.len(), data.len());

        let dec =
            ret_or_panic!(
                decrypt(session, handle, enc.as_slice(), &mechanism,)
            );
        assert_eq!(dec.len(), data.len());
        assert_eq!(data.as_bytes(), dec.as_slice());

        /* Counterbits edge cases */

        /* 9 bit counter, counter value should allow a single block before
         * wrap around */
        let param = CK_AES_CTR_PARAMS {
            ulCounterBits: 9,
            cb: [
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x01, 0xFF,
            ],
        };
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_CTR,
            pParameter: void_ptr!(&param),
            ulParameterLen: sizeof!(CK_AES_CTR_PARAMS),
        };

        let ret = fn_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        /* Stream mode, so arbitrary data size and matching output */
        let data: [u8; 16] = [255u8; 16];

        /* First block should succeed */
        let enc = ret_or_panic!(encrypt_update(session, &data,));
        assert_eq!(enc.len(), data.len());

        /* Second should fail */
        let ret = encrypt_update(session, &data).map_err(|err| err.rv());
        assert_eq!(ret, Err(CKR_DATA_LEN_RANGE));
    }

    {
        /* AES CTS */

        let iv = "FEDCBA0987654321";
        let mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CTS,
            pParameter: void_ptr!(iv.as_bytes()),
            ulParameterLen: iv.len() as CK_ULONG,
        };

        /* CTS requires at least one block */
        let data = "01234567";

        let _ = err_or_panic!(
            encrypt(session, handle, data.as_bytes(), &mechanism),
            CKR_DATA_LEN_RANGE
        );

        /* The output is as long as the input, and must fit in a buffer
         * of that size, also past two blocks (the helpers query the
         * size first and pass a buffer of exactly that size) */
        for len in [16, 20, 31, 32, 33, 47, 48, 49, 100] {
            let data = vec![0x5au8; len];

            let enc =
                ret_or_panic!(encrypt(session, handle, &data, &mechanism));
            assert_eq!(enc.len(), data.len());

            let dec = ret_or_panic!(decrypt(
                session,
                handle,
                enc.as_slice(),
                &CK_MECHANISM {
                    mechanism: CKM_AES_CTS,
                    pParameter: void_ptr!(iv.as_bytes()),
                    ulParameterLen: iv.len() as CK_ULONG,
                }
            ));
            assert_eq!(dec.len(), data.len());
            assert_eq!(data, dec);
        }
    }

    {
        /* AES-GCM */

        let tag_len = 4usize;

        /* IV needs to be of size 12 for the test to work in FIPS mode as well */
        let iv = "BA0987654321";
        let aad = "AUTH ME";
        let param = CK_GCM_PARAMS {
            pIv: iv.as_ptr() as *mut CK_BYTE,
            ulIvLen: iv.len() as CK_ULONG,
            ulIvBits: (iv.len() * 8) as CK_ULONG,
            pAAD: aad.as_ptr() as *mut CK_BYTE,
            ulAADLen: aad.len() as CK_ULONG,
            ulTagBits: (tag_len * 8) as CK_ULONG,
        };

        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: void_ptr!(&param),
            ulParameterLen: sizeof!(CK_GCM_PARAMS),
        };

        let ret = fn_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        /* Stream mode, so arbitrary data size and matching output */
        let data = b"01234567";
        let mut enc =
            ret_or_panic!(encrypt_update(session, &data[..data.len() - 1]));
        assert_eq!(enc.len(), data.len() - 1);

        let mut enc_next =
            ret_or_panic!(encrypt_update(session, &data[data.len() - 1..]));
        assert_eq!(enc_next.len(), 1);
        enc.append(&mut enc_next);

        let mut enc_final = ret_or_panic!(encrypt_final(session));
        assert_eq!(enc_final.len(), tag_len);
        enc.append(&mut enc_final);

        /* test that we can get correct indicators based on inputs */
        assert_eq!(check_validation(session, 0), true);

        let ret = fn_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        /* pass partial tag only */
        let dec = ret_or_panic!(decrypt_update(session, &enc[..enc.len() - 1]));
        assert_eq!(dec.len(), data.len() - 1);
        assert_eq!(&data[..data.len() - 1], dec.as_slice());

        let dec = ret_or_panic!(decrypt_update(session, &enc[enc.len() - 1..]));
        assert_eq!(dec.len(), 1);
        assert_eq!(&data[data.len() - 1..], dec.as_slice());

        let dec_final = ret_or_panic!(decrypt_final(session));
        assert_eq!(dec_final.len(), 0);

        /* retry with one-shot decrypt operation */
        let dec2 = ret_or_panic!(decrypt(session, handle, &enc, &mechanism));
        assert_eq!(dec2.len(), data.len());
        assert_eq!(data, dec2.as_slice());

        /* retry with one-shot encrypt operation */
        let enc2 = ret_or_panic!(encrypt(session, handle, data, &mechanism));
        assert_eq!(enc2.len(), 12);
        assert_eq!(enc, enc2);

        /* test that we can get correct indicators based on inputs */
        assert_eq!(check_validation(session, 0), true);

        /* GCM without TAG should fail */
        let iv = "BA0987654321";
        let param = CK_GCM_PARAMS {
            pIv: iv.as_ptr() as *mut CK_BYTE,
            ulIvLen: iv.len() as CK_ULONG,
            ulIvBits: (iv.len() * 8) as CK_ULONG,
            pAAD: std::ptr::null_mut() as *mut CK_BYTE,
            ulAADLen: 0,
            ulTagBits: 0,
        };

        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: void_ptr!(&param),
            ulParameterLen: sizeof!(CK_GCM_PARAMS),
        };

        let ret = fn_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

        let ret = fn_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);
    }

    {
        /* AES-CCM */

        /* Data Len needs to be known in advance for CCM */
        let data = b"01234567";
        let tag_len = 4usize;

        let iv = "BA0987654321";
        let aad = "AUTH ME";
        let mut param = CK_CCM_PARAMS {
            ulDataLen: data.len() as CK_ULONG,
            pNonce: iv.as_ptr() as *mut CK_BYTE,
            ulNonceLen: iv.len() as CK_ULONG,
            pAAD: aad.as_ptr() as *mut CK_BYTE,
            ulAADLen: aad.len() as CK_ULONG,
            ulMACLen: tag_len as CK_ULONG,
        };

        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_CCM,
            pParameter: &mut param as *mut CK_CCM_PARAMS as CK_VOID_PTR,
            ulParameterLen: sizeof!(CK_CCM_PARAMS),
        };

        let ret = fn_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        let enc =
            ret_or_panic!(encrypt_update(session, &data[..data.len() - 1]));
        assert_eq!(enc.len(), 0);

        let mut enc =
            ret_or_panic!(encrypt_update(session, &data[data.len() - 1..]));
        assert_eq!(enc.len(), data.len());

        let mut enc_final = ret_or_panic!(encrypt_final(session));
        assert_eq!(enc_final.len(), tag_len);
        enc.append(&mut enc_final);

        let dec = ret_or_panic!(decrypt(session, handle, &enc, &mechanism,));
        assert_eq!(dec.len(), data.len());
        assert_eq!(data, dec.as_slice());
    }

    /* Some sample test vectors taken from:
     * https://github.com/pyca/cryptography/blob/main/vectors/cryptography_vectors/ciphers/AES
     */

    {
        /* ECB */
        let testname = "ECBMMT256 DECRYPT 0";
        let key_handle =
            match get_test_key_handle(session, testname, CKO_SECRET_KEY) {
                Ok(k) => k,
                Err(e) => panic!("{}", e),
            };
        assert_eq!(check_object_validation(session, key_handle, 1), true);

        let ciphertext = hex::decode("4154c0be71072945d8156f5f046d198d")
            .expect("Failed to decode ciphertext");
        let plaintext = hex::decode("8b2b1b22f733ac09d1196d6be6a87a72")
            .expect("Failed to decode plaintext");

        let dec = ret_or_panic!(decrypt(
            session,
            key_handle,
            ciphertext.as_slice(),
            &CK_MECHANISM {
                mechanism: CKM_AES_ECB,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            },
        ));
        assert_eq!(&dec, &plaintext);
    }

    {
        /* CBC */

        let testname = "CBCMMT128 ENCRYPT 9";
        let key_handle =
            match get_test_key_handle(session, testname, CKO_SECRET_KEY) {
                Ok(k) => k,
                Err(e) => panic!("{}", e),
            };
        assert_eq!(check_object_validation(session, key_handle, 1), true);

        let iv = hex::decode("1dbbeb2f19abb448af849796244a19d7")
            .expect("Failed to decode IV");
        let plaintext = hex::decode(
            "40d930f9a05334d9816fe204999c3f82a03f6a0457a8c475c94553d1d116693a\
             dc618049f0a769a2eed6a6cb14c0143ec5cccdbc8dec4ce560cfd20622570932\
             6d4de7948e54d603d01b12d7fed752fb23f1aa4494fbb00130e9ded4e77e37c0\
             79042d828040c325b1a5efd15fc842e44014ca4374bf38f3c3fc3ee327733b0c\
             8aee1abcd055772f18dc04603f7b2c1ea69ff662361f2be0a171bbdcea1e5d3f",
        )
        .expect("Failed to decode plaintext");
        let ciphertext = hex::decode(
            "6be8a12800455a320538853e0cba31bd2d80ea0c85164a4c5c261ae485417d93\
             effe2ebc0d0a0b51d6ea18633d210cf63c0c4ddbc27607f2e81ed9113191ef86\
             d56f3b99be6c415a4150299fb846ce7160b40b63baf1179d19275a2e83698376\
             d28b92548c68e06e6d994e2c1501ed297014e702cdefee2f656447706009614d\
             801de1caaf73f8b7fa56cf1ba94b631933bbe577624380850f117435a0355b2b",
        )
        .expect("Failed to decode ciphertext");

        let enc = ret_or_panic!(encrypt(
            session,
            key_handle,
            plaintext.as_slice(),
            &CK_MECHANISM {
                mechanism: CKM_AES_CBC,
                pParameter: void_ptr!(iv.as_ptr()),
                ulParameterLen: iv.len() as CK_ULONG,
            }
        ));
        assert_eq!(&enc, &ciphertext);
    }

    {
        /* GCM */

        let testname = "gcmDecrypt128 96,104,128,128 0";
        let key_handle =
            match get_test_key_handle(session, testname, CKO_SECRET_KEY) {
                Ok(k) => k,
                Err(e) => panic!("{}", e),
            };
        assert_eq!(check_object_validation(session, key_handle, 1), true);

        let (iv, aad, tag, ct, plaintext) = get_gcm_test_data();

        let param = CK_GCM_PARAMS {
            pIv: byte_ptr!(iv.as_ptr()),
            ulIvLen: iv.len() as CK_ULONG,
            ulIvBits: (iv.len() * 8) as CK_ULONG,
            pAAD: byte_ptr!(aad.as_ptr()),
            ulAADLen: aad.len() as CK_ULONG,
            ulTagBits: (tag.len() * 8) as CK_ULONG,
        };

        let mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: void_ptr!(&param),
            ulParameterLen: sizeof!(CK_GCM_PARAMS),
        };

        let ciphertext = [&ct[..], &tag[..]].concat();

        let dec = ret_or_panic!(decrypt(
            session,
            key_handle,
            &ciphertext,
            &mechanism,
        ));
        assert_eq!(&dec, &plaintext);
    }

    {
        /* CTR */
        let testname = "aes-192-ctr ENCRYPT 2";
        let key_handle =
            match get_test_key_handle(session, testname, CKO_SECRET_KEY) {
                Ok(k) => k,
                Err(e) => panic!("{}", e),
            };
        assert_eq!(check_object_validation(session, key_handle, 1), true);

        let iv = hex::decode("0007bdfd5cbd60278dcc091200000001")
            .expect("failed to decode iv");
        let plaintext = hex::decode(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223"
        )
        .expect("failed to decode plaintext");
        let ciphertext = hex::decode(
            "96893fc55e5c722f540b7dd1ddf7e758d288bc95c69165884536c811662f2188abee0935"
        )
        .expect("failed to decode ciphertext");

        let mut param = CK_AES_CTR_PARAMS {
            ulCounterBits: 32,
            cb: [0u8; 16],
        };
        param.cb.copy_from_slice(iv.as_slice());

        let mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_CTR,
            pParameter: void_ptr!(&param),
            ulParameterLen: sizeof!(CK_AES_CTR_PARAMS),
        };

        let enc = ret_or_panic!(encrypt(
            session,
            key_handle,
            plaintext.as_slice(),
            &mechanism,
        ));
        assert_eq!(&enc, &ciphertext);
    }

    for mech in [
        CKM_AES_KEY_WRAP,
        CKM_AES_KEY_WRAP_KWP,
        CKM_AES_KEY_WRAP_PKCS7,
    ] {
        /* AES KEY WRAP */

        /* encryption and key wrapping operations should give the same
         * result, so we try both and compare */

        let data = [0x55u8; AES_BLOCK_SIZE];
        let iv = [0xCCu8; 8];
        let iv_len = match mech {
            CKM_AES_KEY_WRAP | CKM_AES_KEY_WRAP_PKCS7 => 8,
            CKM_AES_KEY_WRAP_KWP => 4,
            _ => panic!("uh?"),
        };

        let mut wrapped = [0u8; AES_BLOCK_SIZE * 2];
        let mut mechanism = CK_MECHANISM {
            mechanism: mech,
            pParameter: void_ptr!(&iv),
            ulParameterLen: iv_len,
        };

        /* key to be wrapped */
        let wp_handle = ret_or_panic!(import_object(
            session,
            CKO_SECRET_KEY,
            &[(CKA_KEY_TYPE, CKK_AES)],
            &[(CKA_VALUE, &data)],
            &[(CKA_EXTRACTABLE, true)],
        ));

        /* get length */
        let mut wraplen = 0;
        let ret = fn_wrap_key(
            session,
            &mut mechanism,
            handle,
            wp_handle,
            std::ptr::null_mut(),
            &mut wraplen,
        );
        assert_eq!(ret, CKR_OK);
        let ret = fn_wrap_key(
            session,
            &mut mechanism,
            handle,
            wp_handle,
            wrapped.as_mut_ptr(),
            &mut wraplen,
        );
        assert_eq!(ret, CKR_OK);

        let dec = ret_or_panic!(decrypt(
            session,
            handle,
            &wrapped[..(wraplen as usize)],
            &mechanism,
        ));
        assert_eq!(data, dec.as_slice());

        let mut enc =
            ret_or_panic!(encrypt(session, handle, &data, &mechanism,));

        let mut template = make_attr_template(
            &[
                (CKA_CLASS, CKO_SECRET_KEY),
                (CKA_KEY_TYPE, CKK_AES),
                (CKA_VALUE_LEN, 16),
            ],
            &[],
            &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
        );

        let mut wp_handle2 = CK_INVALID_HANDLE;
        let ret = fn_unwrap_key(
            session,
            &mut mechanism,
            handle,
            enc.as_mut_ptr(),
            enc.len() as CK_ULONG,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut wp_handle2,
        );
        assert_eq!(ret, CKR_OK);
        let approval = match mech {
            CKM_AES_KEY_WRAP_PKCS7 => 0,
            _ => 1,
        };
        assert_eq!(
            check_object_validation(session, wp_handle2, approval),
            true
        );

        let mut value = [0u8; AES_BLOCK_SIZE];
        let mut extract_template = make_ptrs_template(&[(
            CKA_VALUE,
            void_ptr!(value.as_mut_ptr()),
            value.len(),
        )]);

        let ret = fn_get_attribute_value(
            session,
            wp_handle2,
            extract_template.as_mut_ptr(),
            extract_template.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(value, data);

        if mech == CKM_AES_KEY_WRAP {
            // C_Encrypt must reject inputs that are not multiple of 8 or < 16
            let short_data = [0x55u8; 7];
            err_or_panic!(
                encrypt(session, handle, &short_data, &mechanism),
                CKR_DATA_LEN_RANGE
            );
            let unaligned_data = [0x55u8; 17];
            err_or_panic!(
                encrypt(session, handle, &unaligned_data, &mechanism),
                CKR_DATA_LEN_RANGE
            );

            // C_WrapKey accepts keys of any length; C_Decrypt returns 0-padded data
            let short_key_data = [0x33u8; 7];
            let short_key = ret_or_panic!(import_object(
                session,
                CKO_SECRET_KEY,
                &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
                &[(CKA_VALUE, &short_key_data)],
                &[(CKA_EXTRACTABLE, true)],
            ));
            let mut short_wrapped = [0u8; 32];
            let mut short_wraplen = short_wrapped.len() as CK_ULONG;
            let ret = fn_wrap_key(
                session,
                &mut mechanism,
                handle,
                short_key,
                short_wrapped.as_mut_ptr(),
                &mut short_wraplen,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(short_wraplen, 24);

            let short_dec = ret_or_panic!(decrypt(
                session,
                handle,
                &short_wrapped[..short_wraplen as usize],
                &mechanism
            ));
            assert_eq!(short_dec.len(), 16);
            assert_eq!(&short_dec[..7], &short_key_data);
            assert_eq!(&short_dec[7..], &[0u8; 9]);
        }
    }

    {
        /* GCM via AEAD MessageEncrypt/MessageDecrypt API */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        /* IV needs to be of size 12 for the test to work in FIPS mode as well,
         * the tag needs to be 64b to pass FIPS requirement */
        let iv = "BA0987654321";
        let aad = "AUTH ME";
        let mut tag = [0u8; 8];
        let mut param = CK_GCM_MESSAGE_PARAMS {
            pIv: iv.as_ptr() as *mut CK_BYTE,
            ulIvLen: iv.len() as CK_ULONG,
            ulIvFixedBits: 0,
            ivGenerator: CKG_NO_GENERATE,
            pTag: tag.as_mut_ptr(),
            ulTagBits: (tag.len() * 8) as CK_ULONG,
        };

        let ret = fn_encrypt_message_begin(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            byte_ptr!(aad.as_ptr()),
            aad.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);

        /* Stream mode, so arbitrary data size and matching output */
        let data = "01234567";
        let enc: [u8; 8] = [0; 8];
        let mut enc_len = enc.len() as CK_ULONG;
        let ret = fn_encrypt_message_next(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            data.as_ptr() as *mut CK_BYTE,
            (data.len() - 1) as CK_ULONG,
            enc.as_ptr() as *mut _,
            &mut enc_len,
            0,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(enc_len as usize, data.len() - 1);

        enc_len = 1 as CK_ULONG;
        let ret = fn_encrypt_message_next(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            unsafe { data.as_ptr().offset(7) } as *mut CK_BYTE,
            1 as CK_ULONG,
            unsafe { enc.as_ptr().offset(7) } as *mut _,
            &mut enc_len,
            CKF_END_OF_MESSAGE,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(enc_len, 1);

        /* test that we can get correct indicators based on inputs */
        assert_eq!(check_validation(session, 0), true);

        let ret = fn_message_encrypt_final(session);
        assert_eq!(ret, CKR_OK);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        let mut dec: [u8; 8] = [0; 8];
        let mut dec_len = dec.len() as CK_ULONG;

        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            byte_ptr!(aad.as_ptr()),
            aad.len() as CK_ULONG,
            byte_ptr!(enc.as_ptr()),
            enc.len() as CK_ULONG,
            dec.as_mut_ptr(),
            &mut dec_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec.len(), data.len());
        assert_eq!(data.as_bytes(), dec.as_slice());

        /* test that we can get correct indicators based on inputs */
        assert_eq!(check_validation(session, 1), true);

        let ret = fn_message_decrypt_final(session);
        assert_eq!(ret, CKR_OK);

        let testname = "gcmDecrypt128 96,104,128,128 0";
        let key_handle =
            match get_test_key_handle(session, testname, CKO_SECRET_KEY) {
                Ok(k) => k,
                Err(e) => panic!("{}", e),
            };
        assert_eq!(check_object_validation(session, key_handle, 1), true);
        let (iv, aad, tag, ct, plaintext) = get_gcm_test_data();

        let ret = fn_message_decrypt_init(session, &mut mechanism, key_handle);
        assert_eq!(ret, CKR_OK);

        let mut param = CK_GCM_MESSAGE_PARAMS {
            pIv: byte_ptr!(iv.as_ptr()),
            ulIvLen: iv.len() as CK_ULONG,
            ulIvFixedBits: 0,
            ivGenerator: CKG_NO_GENERATE,
            pTag: byte_ptr!(tag.as_ptr()),
            ulTagBits: (tag.len() * 8) as CK_ULONG,
        };

        let ret = fn_decrypt_message_begin(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            byte_ptr!(aad.as_ptr()),
            aad.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);

        let mut dec = vec![0u8; plaintext.len()];
        let mut dec_len = dec.len() as CK_ULONG;

        let ret = fn_decrypt_message_next(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            byte_ptr!(ct.as_ptr()),
            ct.len() as CK_ULONG,
            dec.as_mut_ptr(),
            &mut dec_len,
            CKF_END_OF_MESSAGE,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec, plaintext);

        let ret = fn_message_decrypt_final(session);
        assert_eq!(ret, CKR_OK);

        /* once more but FIPS compliant */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        /* IV needs to be of size 12 for the test to work in FIPS mode as well */
        let mut iv = [0u8; 12];
        let aad = "AUTH ME FIPS";
        let mut tag = [0u8; 16];
        let mut param = CK_GCM_MESSAGE_PARAMS {
            pIv: iv.as_mut_ptr(),
            ulIvLen: iv.len() as CK_ULONG,
            ulIvFixedBits: 0,
            ivGenerator: CKG_GENERATE_RANDOM,
            pTag: tag.as_mut_ptr(),
            ulTagBits: (tag.len() * 8) as CK_ULONG,
        };

        let data = "01234567";
        let enc: [u8; 8] = [0; 8];
        let mut enc_len = enc.len() as CK_ULONG;
        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            byte_ptr!(aad.as_ptr()),
            aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc.as_ptr() as *mut _,
            &mut enc_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_ne!(iv, [0u8; 12]);
        assert_eq!(enc_len as usize, data.len());

        /* test that we can get correct indicators based on inputs */
        assert_eq!(check_validation(session, 1), true);

        let ret = fn_message_encrypt_final(session);
        assert_eq!(ret, CKR_OK);

        let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        /* GCM without TAG should fail */
        let mut param = CK_GCM_MESSAGE_PARAMS {
            pIv: iv.as_ptr() as *mut CK_BYTE,
            ulIvLen: iv.len() as CK_ULONG,
            ulIvFixedBits: 0,
            ivGenerator: CKG_NO_GENERATE,
            pTag: std::ptr::null_mut(),
            ulTagBits: 0,
        };

        let ret = fn_encrypt_message_begin(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            std::ptr::null_mut(),
            0,
        );
        assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

        let ret = fn_message_encrypt_final(session);
        assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);
    }

    {
        /* CCM via AEAD MessageEncrypt/MessageDecrypt API */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_CCM,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        /* Data Len needs to be known in advance for CCM */
        let data = "01234567";

        let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        /* IV needs to be of size 12 for the test to work in FIPS mode as well */
        let iv = "BA0987654321";
        let aad = "AUTH ME";
        let mut tag = [0u8; 4];
        let mut param = CK_CCM_MESSAGE_PARAMS {
            ulDataLen: data.len() as CK_ULONG,
            pNonce: iv.as_ptr() as *mut CK_BYTE,
            ulNonceLen: iv.len() as CK_ULONG,
            ulNonceFixedBits: 0,
            nonceGenerator: CKG_NO_GENERATE,
            pMAC: tag.as_mut_ptr(),
            ulMACLen: tag.len() as CK_ULONG,
        };

        let ret = fn_encrypt_message_begin(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_CCM_MESSAGE_PARAMS),
            byte_ptr!(aad.as_ptr()),
            aad.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);

        /* Stream mode, so arbitrary data size and matching output */
        let mut enc: [u8; 8] = [0; 8];
        let mut enc_len = enc.len() as CK_ULONG;
        let ret = fn_encrypt_message_next(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_CCM_MESSAGE_PARAMS),
            data.as_ptr() as *mut CK_BYTE,
            (data.len() - 1) as CK_ULONG,
            enc.as_mut_ptr(),
            &mut enc_len,
            0,
        );
        assert_eq!(ret, CKR_OK);
        /* CCM is one shot, and returns nothing until the final */
        assert_eq!(enc_len as usize, 0);

        let mut enc_len = enc.len() as CK_ULONG;
        let ret = fn_encrypt_message_next(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_CCM_MESSAGE_PARAMS),
            unsafe { data.as_ptr().offset(7) } as *mut CK_BYTE,
            1 as CK_ULONG,
            enc.as_mut_ptr(),
            &mut enc_len,
            CKF_END_OF_MESSAGE,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(enc_len, enc.len() as CK_ULONG);

        /* test that we can get correct indicators based on inputs */
        assert_eq!(check_validation(session, 0), true);

        let ret = fn_message_encrypt_final(session);
        assert_eq!(ret, CKR_OK);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        let mut dec: [u8; 8] = [0; 8];
        let mut dec_len = dec.len() as CK_ULONG;

        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_CCM_MESSAGE_PARAMS),
            byte_ptr!(aad.as_ptr()),
            aad.len() as CK_ULONG,
            byte_ptr!(enc.as_ptr()),
            enc.len() as CK_ULONG,
            dec.as_mut_ptr(),
            &mut dec_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec.len(), data.len());
        assert_eq!(data.as_bytes(), dec.as_slice());

        /* test that we can get correct indicators based on inputs */
        assert_eq!(check_validation(session, 0), true);

        let ret = fn_message_decrypt_final(session);
        assert_eq!(ret, CKR_OK);
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_macs() {
    let mut testtokn = TestToken::initialized("test_aes_macs", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    /* Generate AES key */
    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_SIGN, true), (CKA_VERIFY, true),],
    ));
    assert_eq!(check_object_validation(session, handle, 1), true);

    #[cfg(not(feature = "fips"))]
    {
        /* AES MAC */

        let data = "01234567";

        let mac = ret_or_panic!(sig_gen(
            session,
            handle,
            data.as_bytes(),
            &CK_MECHANISM {
                mechanism: CKM_AES_MAC,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            }
        ));
        assert_eq!(mac.len(), AES_BLOCK_SIZE / 2);

        assert_eq!(
            CKR_OK,
            sig_verify(
                session,
                handle,
                data.as_bytes(),
                mac.as_slice(),
                &CK_MECHANISM {
                    mechanism: CKM_AES_MAC,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                }
            )
        );

        /* too long */
        let size: CK_ULONG = (AES_BLOCK_SIZE + 1) as CK_ULONG;
        err_or_panic!(
            sig_gen(
                session,
                handle,
                data.as_bytes(),
                &CK_MECHANISM {
                    mechanism: CKM_AES_MAC_GENERAL,
                    pParameter: void_ptr!(&size),
                    ulParameterLen: CK_ULONG_SIZE as CK_ULONG,
                }
            ),
            CKR_MECHANISM_PARAM_INVALID
        );

        let size: CK_ULONG = (AES_BLOCK_SIZE - 1) as CK_ULONG;
        let mac = ret_or_panic!(sig_gen(
            session,
            handle,
            data.as_bytes(),
            &CK_MECHANISM {
                mechanism: CKM_AES_MAC_GENERAL,
                pParameter: void_ptr!(&size),
                ulParameterLen: CK_ULONG_SIZE as CK_ULONG,
            }
        ));
        assert_eq!(mac.len(), size as usize);

        assert_eq!(
            CKR_OK,
            sig_verify(
                session,
                handle,
                data.as_bytes(),
                mac.as_slice(),
                &CK_MECHANISM {
                    mechanism: CKM_AES_MAC_GENERAL,
                    pParameter: void_ptr!(&size),
                    ulParameterLen: CK_ULONG_SIZE as CK_ULONG,
                }
            )
        );

        /* Again with SignatureVerify API */
        assert_eq!(
            CKR_OK,
            sig_verifysig(
                session,
                handle,
                data.as_bytes(),
                mac.as_slice(),
                &CK_MECHANISM {
                    mechanism: CKM_AES_MAC_GENERAL,
                    pParameter: void_ptr!(&size),
                    ulParameterLen: CK_ULONG_SIZE as CK_ULONG,
                }
            )
        );
    }

    {
        /* AES CMAC */

        let data = "01234567";

        let mac = ret_or_panic!(sig_gen(
            session,
            handle,
            data.as_bytes(),
            &CK_MECHANISM {
                mechanism: CKM_AES_CMAC,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            }
        ));
        assert_eq!(mac.len(), AES_BLOCK_SIZE);

        assert_eq!(
            CKR_OK,
            sig_verify(
                session,
                handle,
                data.as_bytes(),
                mac.as_slice(),
                &CK_MECHANISM {
                    mechanism: CKM_AES_CMAC,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                }
            )
        );

        /* test that we can get correct indicators based on inputs */
        assert_eq!(check_validation(session, 1), true);

        /* too long */
        let size: CK_ULONG = (AES_BLOCK_SIZE + 1) as CK_ULONG;
        err_or_panic!(
            sig_gen(
                session,
                handle,
                data.as_bytes(),
                &CK_MECHANISM {
                    mechanism: CKM_AES_CMAC_GENERAL,
                    pParameter: void_ptr!(&size),
                    ulParameterLen: CK_ULONG_SIZE as CK_ULONG,
                }
            ),
            CKR_MECHANISM_PARAM_INVALID
        );

        let size: CK_ULONG = (AES_BLOCK_SIZE - 1) as CK_ULONG;

        let mac = ret_or_panic!(sig_gen(
            session,
            handle,
            data.as_bytes(),
            &CK_MECHANISM {
                mechanism: CKM_AES_CMAC_GENERAL,
                pParameter: void_ptr!(&size),
                ulParameterLen: CK_ULONG_SIZE as CK_ULONG,
            }
        ));
        assert_eq!(mac.len(), size as usize);

        assert_eq!(
            CKR_OK,
            sig_verify(
                session,
                handle,
                data.as_bytes(),
                mac.as_slice(),
                &CK_MECHANISM {
                    mechanism: CKM_AES_CMAC_GENERAL,
                    pParameter: void_ptr!(&size),
                    ulParameterLen: CK_ULONG_SIZE as CK_ULONG,
                }
            )
        );

        /* test that we can get correct indicators based on inputs */
        assert_eq!(check_validation(session, 1), true);

        /* 16b or 2B is too small for FIPS */
        let size: CK_ULONG = 2 as CK_ULONG;

        let mac = ret_or_panic!(sig_gen(
            session,
            handle,
            data.as_bytes(),
            &CK_MECHANISM {
                mechanism: CKM_AES_CMAC_GENERAL,
                pParameter: void_ptr!(&size),
                ulParameterLen: CK_ULONG_SIZE as CK_ULONG,
            }
        ));
        assert_eq!(mac.len(), size as usize);

        assert_eq!(
            CKR_OK,
            sig_verify(
                session,
                handle,
                data.as_bytes(),
                mac.as_slice(),
                &CK_MECHANISM {
                    mechanism: CKM_AES_CMAC_GENERAL,
                    pParameter: void_ptr!(&size),
                    ulParameterLen: CK_ULONG_SIZE as CK_ULONG,
                }
            )
        );

        /* test that we can get correct indicators based on inputs */
        assert_eq!(check_validation(session, 0), true);

        /* Again with SignatureVerify API */
        assert_eq!(
            CKR_OK,
            sig_verifysig(
                session,
                handle,
                data.as_bytes(),
                mac.as_slice(),
                &CK_MECHANISM {
                    mechanism: CKM_AES_CMAC_GENERAL,
                    pParameter: void_ptr!(&size),
                    ulParameterLen: CK_ULONG_SIZE as CK_ULONG,
                }
            )
        );
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_iv_generators() {
    let mut testtokn = TestToken::initialized("test_aes_iv_generators", None);
    let session = testtokn.get_session(true);

    /* login */
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let src_iv = hex::decode("a1b2c3d4e5f67890abcdef12").unwrap();
    let src_aad = b"associated-data".to_vec();
    let src_plaintext = b"Hello world!".to_vec();

    {
        /* AES GCM IV counter generator */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        let mut iv1 = [0u8; 12];
        iv1.copy_from_slice(&src_iv);
        let mut tag1 = [0u8; 12];
        let mut param1 = CK_GCM_MESSAGE_PARAMS {
            pIv: iv1.as_mut_ptr(),
            ulIvLen: iv1.len() as CK_ULONG,
            ulIvFixedBits: 64, // 8 bytes fixed, 4 bytes counter
            ivGenerator: CKG_GENERATE_COUNTER,
            pTag: tag1.as_mut_ptr(),
            ulTagBits: (tag1.len() * 8) as CK_ULONG,
        };

        let data = &src_plaintext;
        let mut enc1 = [0u8; 12];
        let mut enc1_len = enc1.len() as CK_ULONG;

        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param1),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc1.as_mut_ptr(),
            &mut enc1_len,
        );
        assert_eq!(ret, CKR_OK);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);
        let mut dec = vec![0u8; data.len()];
        let mut dec_len = dec.len() as CK_ULONG;
        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param1),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            enc1.as_ptr() as *mut CK_BYTE,
            enc1_len,
            dec.as_mut_ptr(),
            &mut dec_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec, *data);
        assert_eq!(fn_message_decrypt_final(session), CKR_OK);

        // Verify IV has been updated (first 8 bytes preserved, last 4 cleared to 0)
        assert_eq!(iv1[0..8], src_iv[0..8]);
        assert_eq!(iv1[8..12], [0, 0, 0, 0]);

        // Second call: counter is 1
        let mut iv2 = [0u8; 12];
        iv2.copy_from_slice(&src_iv);
        let mut tag2 = [0u8; 12];
        let mut param2 = CK_GCM_MESSAGE_PARAMS {
            pIv: iv2.as_mut_ptr(),
            ulIvLen: iv2.len() as CK_ULONG,
            ulIvFixedBits: 64,
            ivGenerator: CKG_GENERATE_COUNTER,
            pTag: tag2.as_mut_ptr(),
            ulTagBits: (tag2.len() * 8) as CK_ULONG,
        };

        let mut enc2 = [0u8; 12];
        let mut enc2_len = enc2.len() as CK_ULONG;
        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param2),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc2.as_mut_ptr(),
            &mut enc2_len,
        );
        assert_eq!(ret, CKR_OK);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);
        let mut dec = vec![0u8; data.len()];
        let mut dec_len = dec.len() as CK_ULONG;
        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param2),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            enc2.as_ptr() as *mut CK_BYTE,
            enc2_len,
            dec.as_mut_ptr(),
            &mut dec_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec, *data);
        assert_eq!(fn_message_decrypt_final(session), CKR_OK);

        // Verify IV has changed and is different from first one
        assert_eq!(iv2[0..8], src_iv[0..8]);
        assert_eq!(iv2[8..12], [0, 0, 0, 1]);

        let ret = fn_message_encrypt_init(session, std::ptr::null_mut(), 0);
        assert_eq!(ret, CKR_OK);
    }

    {
        /* AES GCM IV XOR counter generator */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        let mut iv1 = [0u8; 12];
        iv1.copy_from_slice(&src_iv);

        let mut tag1 = [0u8; 16];
        let mut param1 = CK_GCM_MESSAGE_PARAMS {
            pIv: iv1.as_mut_ptr(),
            ulIvLen: iv1.len() as CK_ULONG,
            ulIvFixedBits: 64, // 8 bytes fixed, 4 bytes counter
            ivGenerator: CKG_GENERATE_COUNTER_XOR,
            pTag: tag1.as_mut_ptr(),
            ulTagBits: (tag1.len() * 8) as CK_ULONG,
        };

        let data = &src_plaintext;
        let mut enc1 = [0u8; 12];
        let mut enc1_len = enc1.len() as CK_ULONG;

        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param1),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc1.as_mut_ptr(),
            &mut enc1_len,
        );
        assert_eq!(ret, CKR_OK);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);
        let mut dec1 = vec![0u8; data.len()];
        let mut dec1_len = dec1.len() as CK_ULONG;
        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param1),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            enc1.as_ptr() as *mut CK_BYTE,
            enc1_len,
            dec1.as_mut_ptr(),
            &mut dec1_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec1, *data);
        assert_eq!(fn_message_decrypt_final(session), CKR_OK);

        // First call: counter is 0, so XOR should leave IV untouched
        assert_eq!(iv1, src_iv.as_slice());

        // Second call: counter is 1
        let mut iv2 = [0u8; 12];
        iv2.copy_from_slice(&src_iv);
        let mut tag2 = [0u8; 16];
        let mut param2 = CK_GCM_MESSAGE_PARAMS {
            pIv: iv2.as_mut_ptr(),
            ulIvLen: iv2.len() as CK_ULONG,
            ulIvFixedBits: 64,
            ivGenerator: CKG_GENERATE_COUNTER_XOR,
            pTag: tag2.as_mut_ptr(),
            ulTagBits: (tag2.len() * 8) as CK_ULONG,
        };

        let mut enc2 = [0u8; 12];
        let mut enc2_len = enc2.len() as CK_ULONG;
        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param2),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc2.as_mut_ptr(),
            &mut enc2_len,
        );
        assert_eq!(ret, CKR_OK);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);
        let mut dec2 = vec![0u8; data.len()];
        let mut dec2_len = dec2.len() as CK_ULONG;
        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param2),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            enc2.as_ptr() as *mut CK_BYTE,
            enc2_len,
            dec2.as_mut_ptr(),
            &mut dec2_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec2, *data);
        assert_eq!(fn_message_decrypt_final(session), CKR_OK);

        // Verify IV has been XORed with 1
        let mut expected_iv = src_iv.clone();
        expected_iv[11] ^= 1;
        assert_eq!(iv2, expected_iv.as_slice());

        let ret = fn_message_encrypt_init(session, std::ptr::null_mut(), 0);
        assert_eq!(ret, CKR_OK);
    }

    {
        /* AES CCM Nonce counter generator */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_CCM,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        let data = &src_plaintext;
        let mut nonce1 = [0u8; 12];
        nonce1.copy_from_slice(&src_iv);
        let mut tag1 = [0u8; 16];
        let mut param1 = CK_CCM_MESSAGE_PARAMS {
            ulDataLen: data.len() as CK_ULONG,
            pNonce: nonce1.as_mut_ptr(),
            ulNonceLen: nonce1.len() as CK_ULONG,
            ulNonceFixedBits: 64, // 8 bytes fixed, 4 bytes counter
            nonceGenerator: CKG_GENERATE_COUNTER,
            pMAC: tag1.as_mut_ptr(),
            ulMACLen: tag1.len() as CK_ULONG,
        };

        let mut enc1 = [0u8; 12];
        let mut enc1_len = enc1.len() as CK_ULONG;

        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param1),
            sizeof!(CK_CCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc1.as_mut_ptr(),
            &mut enc1_len,
        );
        assert_eq!(ret, CKR_OK);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);
        let mut dec1 = vec![0u8; data.len()];
        let mut dec1_len = dec1.len() as CK_ULONG;
        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param1),
            sizeof!(CK_CCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            enc1.as_ptr() as *mut CK_BYTE,
            enc1_len,
            dec1.as_mut_ptr(),
            &mut dec1_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec1, *data);
        assert_eq!(fn_message_decrypt_final(session), CKR_OK);

        // IV should have the non-fixed bits set to zero
        assert_eq!(nonce1[0..8], src_iv[0..8]);
        assert_eq!(nonce1[8..12], [0, 0, 0, 0]);

        // Second call: counter is 1.
        let mut nonce2 = [0u8; 12];
        nonce2.copy_from_slice(&src_iv);
        let mut tag2 = [0u8; 16];
        let mut param2 = CK_CCM_MESSAGE_PARAMS {
            ulDataLen: data.len() as CK_ULONG,
            pNonce: nonce2.as_mut_ptr(),
            ulNonceLen: nonce2.len() as CK_ULONG,
            ulNonceFixedBits: 64,
            nonceGenerator: CKG_GENERATE_COUNTER,
            pMAC: tag2.as_mut_ptr(),
            ulMACLen: tag2.len() as CK_ULONG,
        };

        let mut enc2 = [0u8; 12];
        let mut enc2_len = enc2.len() as CK_ULONG;
        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param2),
            sizeof!(CK_CCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc2.as_mut_ptr(),
            &mut enc2_len,
        );
        assert_eq!(ret, CKR_OK);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);
        let mut dec2 = vec![0u8; data.len()];
        let mut dec2_len = dec2.len() as CK_ULONG;
        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param2),
            sizeof!(CK_CCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            enc2.as_ptr() as *mut CK_BYTE,
            enc2_len,
            dec2.as_mut_ptr(),
            &mut dec2_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec2, *data);
        assert_eq!(fn_message_decrypt_final(session), CKR_OK);

        // Check the increment
        assert_eq!(nonce2[0..8], src_iv[0..8]);
        assert_eq!(nonce2[8..12], [0, 0, 0, 1]);

        let ret = fn_message_encrypt_init(session, std::ptr::null_mut(), 0);
        assert_eq!(ret, CKR_OK);
    }

    {
        /* Unaligned boundary: 67 fixed bits, 29 counter bits (12 bytes IV) */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        let mut iv1 = [0u8; 12];
        iv1.copy_from_slice(&src_iv);

        // XXX0 0000 (3bits fixed, 5 bits counter)
        let expected_split = iv1[8] & (((1u8 << 3) - 1) << 5);

        let mut tag1 = [0u8; 12];
        let mut param = CK_GCM_MESSAGE_PARAMS {
            pIv: iv1.as_mut_ptr(),
            ulIvLen: iv1.len() as CK_ULONG,
            ulIvFixedBits: 67,
            ivGenerator: CKG_GENERATE_COUNTER,
            pTag: tag1.as_mut_ptr(),
            ulTagBits: (tag1.len() * 8) as CK_ULONG,
        };

        let data = &src_plaintext;
        let mut enc = [0u8; 12];
        let mut enc_len = enc.len() as CK_ULONG;

        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc.as_mut_ptr(),
            &mut enc_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(iv1[8], expected_split);
        assert_eq!(iv1[9..12], [0, 0, 0]);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);
        let mut dec = vec![0u8; data.len()];
        let mut dec_len = dec.len() as CK_ULONG;
        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            enc.as_ptr() as *mut CK_BYTE,
            enc_len,
            dec.as_mut_ptr(),
            &mut dec_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec, *data);
        assert_eq!(fn_message_decrypt_final(session), CKR_OK);

        assert_eq!(iv1[8], expected_split);
        assert_eq!(iv1[9..12], [0, 0, 0]);

        let mut iv2 = [0u8; 12];
        iv2.copy_from_slice(&src_iv);

        // Second call: counter is 1.
        let mut tag2 = [0u8; 16];
        let mut param = CK_GCM_MESSAGE_PARAMS {
            pIv: iv2.as_mut_ptr(),
            ulIvLen: iv2.len() as CK_ULONG,
            ulIvFixedBits: 67,
            ivGenerator: CKG_GENERATE_COUNTER,
            pTag: tag2.as_mut_ptr(),
            ulTagBits: (tag2.len() * 8) as CK_ULONG,
        };

        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc.as_mut_ptr(),
            &mut enc_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(iv2[8], expected_split);
        assert_eq!(iv2[9..12], [0, 0, 1]);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);
        let mut dec = vec![0u8; data.len()];
        let mut dec_len = dec.len() as CK_ULONG;
        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            enc.as_ptr() as *mut CK_BYTE,
            enc_len,
            dec.as_mut_ptr(),
            &mut dec_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec, *data);
        assert_eq!(fn_message_decrypt_final(session), CKR_OK);

        assert_eq!(iv2[8], expected_split);
        assert_eq!(iv2[9..12], [0, 0, 1]);

        let ret = fn_message_encrypt_init(session, std::ptr::null_mut(), 0);
        assert_eq!(ret, CKR_OK);
    }

    {
        /* Aligned boundary: 88 fixed bits, 8 counter bits (12 bytes IV) */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        let mut iv = [0x55u8; 12];
        let mut tag1 = [0u8; 16];
        let mut param = CK_GCM_MESSAGE_PARAMS {
            pIv: iv.as_mut_ptr(),
            ulIvLen: iv.len() as CK_ULONG,
            ulIvFixedBits: 88,
            ivGenerator: CKG_GENERATE_COUNTER,
            pTag: tag1.as_mut_ptr(),
            ulTagBits: (tag1.len() * 8) as CK_ULONG,
        };

        let data = &src_plaintext;
        let mut enc = [0u8; 12];
        let mut enc_len = enc.len() as CK_ULONG;

        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc.as_mut_ptr(),
            &mut enc_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(iv[0..11], [0x55; 11]);
        assert_eq!(iv[11], 0);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);
        let mut dec = vec![0u8; data.len()];
        let mut dec_len = dec.len() as CK_ULONG;
        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            enc.as_ptr() as *mut CK_BYTE,
            enc_len,
            dec.as_mut_ptr(),
            &mut dec_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec, *data);
        assert_eq!(fn_message_decrypt_final(session), CKR_OK);

        // Byte 11 should be 0 (counter 0). Bytes 0-10 should be 0x55.
        assert_eq!(iv[0..11], [0x55; 11]);
        assert_eq!(iv[11], 0);

        // Second call: counter is 1.
        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc.as_mut_ptr(),
            &mut enc_len,
        );
        assert_eq!(ret, CKR_OK);

        let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);
        let mut dec = vec![0u8; data.len()];
        let mut dec_len = dec.len() as CK_ULONG;
        let ret = fn_decrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            enc.as_ptr() as *mut CK_BYTE,
            enc_len,
            dec.as_mut_ptr(),
            &mut dec_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(dec, *data);
        assert_eq!(fn_message_decrypt_final(session), CKR_OK);

        assert_eq!(iv[0..11], [0x55; 11]);
        assert_eq!(iv[11], 1);

        let ret = fn_message_encrypt_init(session, std::ptr::null_mut(), 0);
        assert_eq!(ret, CKR_OK);
    }

    {
        /* Counter Limit: 3 bits counter (93 fixed bits, 12 bytes IV) */
        let mut mechanism: CK_MECHANISM = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        let mut iv = [0u8; 12];
        let mut tag1 = [0u8; 16];
        let mut param = CK_GCM_MESSAGE_PARAMS {
            pIv: iv.as_mut_ptr(),
            ulIvLen: iv.len() as CK_ULONG,
            ulIvFixedBits: 93,
            ivGenerator: CKG_GENERATE_COUNTER,
            pTag: tag1.as_mut_ptr(),
            ulTagBits: (tag1.len() * 8) as CK_ULONG,
        };

        let data = &src_plaintext;
        let mut enc = [0u8; 12];
        let mut enc_len = enc.len() as CK_ULONG;

        // Run 8 times (0 to 7)
        let mut next_iv_tail = iv[11];
        for _ in 0..8 {
            let ret = fn_encrypt_message(
                session,
                void_ptr!(&mut param),
                sizeof!(CK_GCM_MESSAGE_PARAMS),
                src_aad.as_ptr() as *mut CK_BYTE,
                src_aad.len() as CK_ULONG,
                data.as_ptr() as *mut CK_BYTE,
                data.len() as CK_ULONG,
                enc.as_mut_ptr(),
                &mut enc_len,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(iv[11], next_iv_tail);

            let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
            assert_eq!(ret, CKR_OK);
            let mut dec = vec![0u8; data.len()];
            let mut dec_len = dec.len() as CK_ULONG;
            let ret = fn_decrypt_message(
                session,
                void_ptr!(&mut param),
                sizeof!(CK_GCM_MESSAGE_PARAMS),
                src_aad.as_ptr() as *mut CK_BYTE,
                src_aad.len() as CK_ULONG,
                enc.as_ptr() as *mut CK_BYTE,
                enc_len,
                dec.as_mut_ptr(),
                &mut dec_len,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(dec, *data);
            assert_eq!(fn_message_decrypt_final(session), CKR_OK);

            assert_eq!(iv[11], next_iv_tail);
            next_iv_tail += 1;
        }

        // 9th time should fail with CKR_DATA_LEN_RANGE
        let ret = fn_encrypt_message(
            session,
            void_ptr!(&mut param),
            sizeof!(CK_GCM_MESSAGE_PARAMS),
            src_aad.as_ptr() as *mut CK_BYTE,
            src_aad.len() as CK_ULONG,
            data.as_ptr() as *mut CK_BYTE,
            data.len() as CK_ULONG,
            enc.as_mut_ptr(),
            &mut enc_len,
        );
        assert_eq!(ret, CKR_DATA_LEN_RANGE);

        let ret = fn_message_encrypt_init(session, std::ptr::null_mut(), 0);
        assert_eq!(ret, CKR_OK);
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_gcm_multipart_decryption() {
    let mut testtokn =
        TestToken::initialized("test_aes_gcm_multipart_decryption", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16)],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let iv = b"123456789012";
    let aad = b"test aad";
    let tag_len = 16usize;
    let param = CK_GCM_PARAMS {
        pIv: iv.as_ptr() as *mut CK_BYTE,
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: (iv.len() * 8) as CK_ULONG,
        pAAD: aad.as_ptr() as *mut CK_BYTE,
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: (tag_len * 8) as CK_ULONG,
    };

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: void_ptr!(&param),
        ulParameterLen: sizeof!(CK_GCM_PARAMS),
    };

    // 128 bytes plaintext: 00, 01, 02, ...
    let plaintext: Vec<u8> = (0..128).map(|i| i as u8).collect();

    let ct = ret_or_panic!(encrypt(session, handle, &plaintext, &mechanism,));
    assert_eq!(ct.len(), plaintext.len() + tag_len);

    // Test decrypting with various chunk sizes (including chunks > taglen)
    for chunk_size in [17, 32, 48, 64, 100] {
        let ret = fn_decrypt_init(session, &mut mechanism, handle);
        assert_eq!(ret, CKR_OK);

        let mut decrypted = Vec::new();
        let mut offset = 0;
        while offset < ct.len() {
            let end = std::cmp::min(offset + chunk_size, ct.len());
            let chunk = &ct[offset..end];
            let mut dec_part = ret_or_panic!(decrypt_update(session, chunk));
            decrypted.append(&mut dec_part);
            offset = end;
        }
        let mut dec_final = ret_or_panic!(decrypt_final(session));
        decrypted.append(&mut dec_final);

        assert_eq!(
            decrypted, plaintext,
            "failed to decrypt correctly with chunk size {}",
            chunk_size
        );
    }

    testtokn.finalize();
}

/// Regression test for the null-buffer length-probe of the one-shot
/// C_EncryptMessage/C_DecryptMessage functions on CKM_AES_CCM: calling
/// either with a NULL output pointer (to learn the required buffer size,
/// per PKCS#11's usual "call once with NULL to get the length" idiom) must
/// report the real length rather than 0. Before the fix, self.params
/// (populated only by msg_encrypt_new/msg_decrypt_new, which the one-shot
/// entry point only reaches on the *second*, real call) hadn't been set
/// yet at probe time, so CCM's msg_encryption_len/msg_decryption_len read
/// a stale/default datalen of 0.
#[test]
#[parallel]
fn test_aes_ccm_message_one_shot_length_probe() {
    let mut testtokn = TestToken::initialized(
        "test_aes_ccm_message_one_shot_length_probe",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let nonce = b"BA0987654321".to_vec();
    let aad = b"AUTH ME".to_vec();
    let plaintext = b"01234567".to_vec();

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    /* --- Encrypt: probe, then the real call --- */
    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut nonce_buf = nonce.clone();
    let mut tag = [0u8; 8];
    let mut params = CK_CCM_MESSAGE_PARAMS {
        ulDataLen: plaintext.len() as CK_ULONG,
        pNonce: nonce_buf.as_mut_ptr(),
        ulNonceLen: nonce_buf.len() as CK_ULONG,
        ulNonceFixedBits: 0,
        nonceGenerator: CKG_NO_GENERATE,
        pMAC: tag.as_mut_ptr(),
        ulMACLen: tag.len() as CK_ULONG,
    };

    let mut probed_len: CK_ULONG = 0;
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_CCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        std::ptr::null_mut(),
        &mut probed_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(probed_len as usize, plaintext.len());

    let mut enc = vec![0u8; probed_len as usize];
    let mut enc_len = enc.len() as CK_ULONG;
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_CCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(enc_len as usize, plaintext.len());

    /* --- Decrypt: probe, then the real call, and check the round-trip --- */
    let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut probed_len: CK_ULONG = 0;
    let ret = fn_decrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_CCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        enc.as_ptr() as *mut CK_BYTE,
        enc_len,
        std::ptr::null_mut(),
        &mut probed_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(probed_len as usize, plaintext.len());

    let mut dec = vec![0u8; probed_len as usize];
    let mut dec_len = dec.len() as CK_ULONG;
    let ret = fn_decrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_CCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        enc.as_ptr() as *mut CK_BYTE,
        enc_len,
        dec.as_mut_ptr(),
        &mut dec_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(dec_len as usize, plaintext.len());
    assert_eq!(dec, plaintext);

    testtokn.finalize();
}

/// Regression test: CKM_AES_CCM must support a zero-length payload -- authenticating only the
/// associated data, with no plaintext at all (NIST SP 800-38C explicitly permits this). This
/// exercises the classic, non-message-mode CK_CCM_PARAMS path via C_Encrypt/C_Decrypt.
/// AesOperation::encrypt_update's buffering condition (`plain.len() < self.params.datalen`)
/// never fires when datalen == 0, so no OpenSSL update() call ever happened and encrypt_final's
/// tag retrieval failed downstream with a confusing CKR_DEVICE_ERROR ("tag not set").
#[test]
#[parallel]
fn test_aes_ccm_classic_empty_data_authenticates_aad() {
    let mut testtokn = TestToken::initialized(
        "test_aes_ccm_classic_empty_data_authenticates_aad",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let iv = "BA0987654321";
    let aad = "AAD only, no payload";
    let tag_len = 16usize;
    let mut param = CK_CCM_PARAMS {
        ulDataLen: 0,
        pNonce: iv.as_ptr() as *mut CK_BYTE,
        ulNonceLen: iv.len() as CK_ULONG,
        pAAD: aad.as_ptr() as *mut CK_BYTE,
        ulAADLen: aad.len() as CK_ULONG,
        ulMACLen: tag_len as CK_ULONG,
    };
    let mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: &mut param as *mut CK_CCM_PARAMS as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_CCM_PARAMS),
    };

    let enc = ret_or_panic!(encrypt(session, handle, &[], &mechanism));
    assert_eq!(
        enc.len(),
        tag_len,
        "an AAD-only CCM ciphertext is just the authentication tag"
    );

    let dec = ret_or_panic!(decrypt(session, handle, &enc, &mechanism));
    assert_eq!(dec.len(), 0);

    testtokn.finalize();
}

/// Same as test_aes_ccm_classic_empty_data_authenticates_aad, but for the message-mode
/// CK_CCM_MESSAGE_PARAMS call sites (fns/encryption.rs's fn_encrypt_message/fn_decrypt_message,
/// where `plaintext_len == 0`/`ciphertext_len == 0` were bundled into the same reject-condition
/// as a genuinely null pointer).
#[test]
#[parallel]
fn test_aes_ccm_message_empty_data_authenticates_aad() {
    let mut testtokn = TestToken::initialized(
        "test_aes_ccm_message_empty_data_authenticates_aad",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let mut nonce = b"BA0987654321".to_vec();
    let aad = b"AAD only, no payload".to_vec();
    let plaintext: Vec<u8> = vec![];

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut tag = [0u8; 16];
    let mut params = CK_CCM_MESSAGE_PARAMS {
        ulDataLen: plaintext.len() as CK_ULONG,
        pNonce: nonce.as_mut_ptr(),
        ulNonceLen: nonce.len() as CK_ULONG,
        ulNonceFixedBits: 0,
        nonceGenerator: CKG_NO_GENERATE,
        pMAC: tag.as_mut_ptr(),
        ulMACLen: tag.len() as CK_ULONG,
    };

    // The wrapper's usual idiom: probe first (NULL ciphertext) with the real, empty,
    // non-null plaintext pointer -- this is exactly the call the fix must not reject.
    let mut probed_len: CK_ULONG = 0;
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_CCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        std::ptr::null_mut(),
        &mut probed_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(
        probed_len, 0,
        "an AAD-only CCM message produces no ciphertext bytes"
    );

    let mut enc: Vec<u8> = vec![];
    let mut enc_len: CK_ULONG = 0;
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_CCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(enc_len, 0);

    let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut dec: Vec<u8> = vec![];
    let mut dec_len: CK_ULONG = 0;
    let ret = fn_decrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_CCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        enc.as_ptr() as *mut CK_BYTE,
        enc_len,
        dec.as_mut_ptr(),
        &mut dec_len,
    );
    assert_eq!(
        ret, CKR_OK,
        "AAD-only decrypt must verify the tag and succeed"
    );
    assert_eq!(dec_len, 0);

    testtokn.finalize();
}

/// Regression test: CKM_AES_CCM with a 7-byte nonce (the maximum-length nonce, giving the
/// SP800-38C length field L = 15 - 7 = 8) must accept messages longer than 1 byte.
///
/// AesOperation::init_params computed the per-nonce-length data cap as `1 << (8 * l)`. CK_ULONG
/// is 64 bits wide on this (LP64) target, and for l == 8 that shift amount is 64 -- out of range
/// for a u64 shift, which silently wraps to `1 << 0 == 1` in a release build (no panic, since
/// overflow-checks are off). The cap then rejected any data longer than 1 byte for exactly the
/// nonce length meant to be the *least* restrictive one.
#[test]
#[parallel]
fn test_aes_ccm_nonce7_allows_data_longer_than_one_byte() {
    let mut testtokn = TestToken::initialized(
        "test_aes_ccm_nonce7_allows_data_longer_than_one_byte",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let data = b"this plaintext is well over one byte long".to_vec();
    let tag_len = 16usize;
    let nonce = b"1234567".to_vec();
    assert_eq!(nonce.len(), 7);
    let aad = b"AUTH ME".to_vec();

    let mut param = CK_CCM_PARAMS {
        ulDataLen: data.len() as CK_ULONG,
        pNonce: nonce.as_ptr() as *mut CK_BYTE,
        ulNonceLen: nonce.len() as CK_ULONG,
        pAAD: aad.as_ptr() as *mut CK_BYTE,
        ulAADLen: aad.len() as CK_ULONG,
        ulMACLen: tag_len as CK_ULONG,
    };
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: &mut param as *mut CK_CCM_PARAMS as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_CCM_PARAMS),
    };

    let ret = fn_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut enc = ret_or_panic!(encrypt_update(session, &data));
    let mut enc_final = ret_or_panic!(encrypt_final(session));
    enc.append(&mut enc_final);
    assert_eq!(enc.len(), data.len() + tag_len);

    let dec = ret_or_panic!(decrypt(session, handle, &enc, &mechanism));
    assert_eq!(dec, data);

    testtokn.finalize();
}

/// Same as test_aes_ccm_nonce7_allows_data_longer_than_one_byte, but for the message-mode
/// CK_CCM_MESSAGE_PARAMS call site (fns/dualcrypto.rs's fn_encrypt_message/fn_decrypt_message
/// via AesOperation::init_msg_params) -- a distinct place the identical shift-overflow bug was
/// duplicated.
#[test]
#[parallel]
fn test_aes_ccm_message_nonce7_allows_data_longer_than_one_byte() {
    let mut testtokn = TestToken::initialized(
        "test_aes_ccm_message_nonce7_allows_data_longer_than_one_byte",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let mut nonce = b"1234567".to_vec();
    assert_eq!(nonce.len(), 7);
    let aad = b"AUTH ME".to_vec();
    let plaintext = b"this plaintext is well over one byte long".to_vec();

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut tag = [0u8; 16];
    let mut params = CK_CCM_MESSAGE_PARAMS {
        ulDataLen: plaintext.len() as CK_ULONG,
        pNonce: nonce.as_mut_ptr(),
        ulNonceLen: nonce.len() as CK_ULONG,
        ulNonceFixedBits: 0,
        nonceGenerator: CKG_NO_GENERATE,
        pMAC: tag.as_mut_ptr(),
        ulMACLen: tag.len() as CK_ULONG,
    };

    let mut enc = vec![0u8; plaintext.len()];
    let mut enc_len = enc.len() as CK_ULONG;
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_CCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(enc_len as usize, plaintext.len());

    let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut dec = vec![0u8; plaintext.len()];
    let mut dec_len = dec.len() as CK_ULONG;
    let ret = fn_decrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_CCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        enc.as_ptr() as *mut CK_BYTE,
        enc_len,
        dec.as_mut_ptr(),
        &mut dec_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(dec_len as usize, plaintext.len());
    assert_eq!(dec, plaintext);

    testtokn.finalize();
}

/// Regression test for the streaming C_EncryptUpdate call site (fns/encryption.rs
/// internal_encrypt_update, a distinct place the CKR_BUFFER_TOO_SMALL reqsize fix could have
/// been missed vs. the one-shot C_Encrypt / C_Decrypt call sites).
#[test]
#[parallel]
fn test_aes_encrypt_update_buffer_too_small_reports_required_len() {
    let mut testtokn = TestToken::initialized(
        "test_aes_encrypt_update_buffer_too_small_reports_required_len",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let iv = "FEDCBA0987654321";
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC,
        pParameter: void_ptr!(iv.as_bytes()),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    let ret = fn_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    /* Exactly one block: CBC (no padding) always emits AES_BLOCK_SIZE bytes for it. */
    let data = "0123456789ABCDEF";
    let mut enc: [u8; 4] = [0; 4];
    let mut enc_len: CK_ULONG = enc.len() as CK_ULONG;
    let ret = fn_encrypt_update(
        session,
        data.as_ptr() as *mut u8,
        data.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    assert_eq!(
        enc_len, AES_BLOCK_SIZE as CK_ULONG,
        "CKR_BUFFER_TOO_SMALL must report the real required length ({} \
         bytes), not leave *pulEncryptedPartLen at whatever the caller \
         originally passed in (4)",
        AES_BLOCK_SIZE
    );

    let mut enc2 = vec![0u8; enc_len as usize];
    let mut enc2_len = enc2.len() as CK_ULONG;
    let ret = fn_encrypt_update(
        session,
        data.as_ptr() as *mut u8,
        data.len() as CK_ULONG,
        enc2.as_mut_ptr(),
        &mut enc2_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(enc2_len, AES_BLOCK_SIZE as CK_ULONG);

    testtokn.finalize();
}

/// Regression test for the streaming C_EncryptFinal call site (fns/encryption.rs
/// encrypt_final), distinct from C_EncryptUpdate above -- CBC_PAD's finalize path has its own
/// buf_too_small(AES_BLOCK_SIZE) check for the padding block.
#[test]
#[parallel]
fn test_aes_encrypt_final_buffer_too_small_reports_required_len() {
    let mut testtokn = TestToken::initialized(
        "test_aes_encrypt_final_buffer_too_small_reports_required_len",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let iv = "FEDCBA0987654321";
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: void_ptr!(iv.as_bytes()),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    let ret = fn_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    /* One full block via the safe null-probe helper (unaffected by the bug); CBC_PAD always
     * adds a full dummy padding block on Final for block-aligned input. */
    let data = vec![0x0Au8; AES_BLOCK_SIZE];
    let enc = ret_or_panic!(encrypt_update(session, &data));
    assert_eq!(enc.len(), AES_BLOCK_SIZE);

    let mut fin: [u8; 4] = [0; 4];
    let mut fin_len: CK_ULONG = fin.len() as CK_ULONG;
    let ret = fn_encrypt_final(session, fin.as_mut_ptr(), &mut fin_len);
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    assert_eq!(
        fin_len, AES_BLOCK_SIZE as CK_ULONG,
        "CKR_BUFFER_TOO_SMALL must report the real required length ({} \
         bytes), not leave *pulLastEncryptedPartLen at whatever the \
         caller originally passed in (4)",
        AES_BLOCK_SIZE
    );

    let mut fin2 = vec![0u8; fin_len as usize];
    let mut fin2_len = fin2.len() as CK_ULONG;
    let ret = fn_encrypt_final(session, fin2.as_mut_ptr(), &mut fin2_len);
    assert_eq!(ret, CKR_OK);
    assert_eq!(fin2_len, AES_BLOCK_SIZE as CK_ULONG);

    testtokn.finalize();
}

/// Regression test for #652: one-shot C_Encrypt with CKM_AES_CBC_PAD
/// into a short buffer must report the padded length, not the whole
/// blocks encrypt_update would emit (48 instead of 64 for 56 bytes
/// of input), so a caller allocating the reported length can retry.
#[test]
#[parallel]
fn test_aes_cbc_pad_encrypt_buffer_too_small_reports_padded_len() {
    let mut testtokn = TestToken::initialized(
        "test_aes_cbc_pad_encrypt_buffer_too_small_reports_padded_len",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let iv = "FEDCBA0987654321";
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: void_ptr!(iv.as_bytes()),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    let ret = fn_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let data = vec![0x0Au8; 56];
    let mut enc: [u8; 16] = [0; 16];
    let mut enc_len: CK_ULONG = enc.len() as CK_ULONG;
    let ret = fn_encrypt(
        session,
        data.as_ptr() as *mut CK_BYTE,
        data.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    assert_eq!(enc_len, 64);

    /* A 48-byte buffer (the length the old code reported) must also
     * fail without consuming the input. */
    let mut enc48: [u8; 48] = [0; 48];
    let mut enc48_len: CK_ULONG = enc48.len() as CK_ULONG;
    let ret = fn_encrypt(
        session,
        data.as_ptr() as *mut CK_BYTE,
        data.len() as CK_ULONG,
        enc48.as_mut_ptr(),
        &mut enc48_len,
    );
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    assert_eq!(enc48_len, 64);

    /* The operation must still be usable with the reported size. */
    let mut enc2 = vec![0u8; enc_len as usize];
    let mut enc2_len = enc2.len() as CK_ULONG;
    let ret = fn_encrypt(
        session,
        data.as_ptr() as *mut CK_BYTE,
        data.len() as CK_ULONG,
        enc2.as_mut_ptr(),
        &mut enc2_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(enc2_len, 64);

    testtokn.finalize();
}

/// Regression test: unlike CCM (see test_aes_ccm_message_empty_data_authenticates_aad), GCM's
/// message-mode msg_encrypt_next/msg_decrypt_next already guarded their ctx.update() calls
/// behind `plain.len() > 0` / `cipher.len() > 0` before the fns/encryption.rs-level zero-length
/// fix -- so removing that fix's now-shared, mechanism-agnostic `_len == 0` argument check could
/// not have newly exposed a GCM-specific bug the way it needed a CCM-specific one (see the other
/// commit in this fix). This confirms a zero-length, AAD-only message round-trips correctly for
/// CKM_AES_GCM's message-mode API too.
#[test]
#[parallel]
fn test_aes_gcm_message_empty_data_authenticates_aad() {
    let mut testtokn = TestToken::initialized(
        "test_aes_gcm_message_empty_data_authenticates_aad",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let aad = b"AAD only, no payload".to_vec();
    let plaintext: Vec<u8> = vec![];

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut iv = [0u8; 12];
    let mut tag = [0u8; 16];
    let mut params = CK_GCM_MESSAGE_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvFixedBits: 0,
        ivGenerator: CKG_NO_GENERATE,
        pTag: tag.as_mut_ptr(),
        ulTagBits: (tag.len() * 8) as CK_ULONG,
    };

    let mut enc: Vec<u8> = vec![];
    let mut enc_len: CK_ULONG = 0;
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_OK, "GCM AAD-only encrypt");
    assert_eq!(enc_len, 0);

    let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut dec: Vec<u8> = vec![];
    let mut dec_len: CK_ULONG = 0;
    let ret = fn_decrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        enc.as_ptr() as *mut CK_BYTE,
        enc_len,
        dec.as_mut_ptr(),
        &mut dec_len,
    );
    assert_eq!(
        ret, CKR_OK,
        "GCM AAD-only decrypt must verify the tag and succeed"
    );
    assert_eq!(dec_len, 0);

    testtokn.finalize();
}

/// Regression test for the one-shot C_EncryptMessage call site (fns/encryption.rs
/// encrypt_message -> operation.msg_encrypt, which for CKM_AES_GCM delegates internally to
/// msg_encrypt_next's own buf_too_small(plain.len()) check).
#[test]
#[parallel]
fn test_aes_gcm_encrypt_message_buffer_too_small_reports_required_len() {
    let mut testtokn = TestToken::initialized(
        "test_aes_gcm_encrypt_message_buffer_too_small_reports_required_len",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut iv = [0u8; 12];
    let mut tag = [0u8; 16];
    let mut params = CK_GCM_MESSAGE_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvFixedBits: 0,
        ivGenerator: CKG_NO_GENERATE,
        pTag: tag.as_mut_ptr(),
        ulTagBits: (tag.len() * 8) as CK_ULONG,
    };
    let plaintext = b"Hello world!";
    let mut enc: [u8; 4] = [0; 4];
    let mut enc_len: CK_ULONG = enc.len() as CK_ULONG;
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        std::ptr::null_mut(),
        0,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    assert_eq!(
        enc_len,
        plaintext.len() as CK_ULONG,
        "CKR_BUFFER_TOO_SMALL must report the real required length ({} \
         bytes), not leave *pulCiphertextLen at whatever the caller \
         originally passed in (4)",
        plaintext.len()
    );

    testtokn.finalize();
}

/// Regression test for the streaming C_EncryptMessageNext call site (fns/encryption.rs
/// encrypt_message_next -> operation.msg_encrypt_next), distinct from the one-shot
/// C_EncryptMessage above -- reached only through the explicit Begin/Next API, never through
/// the one-shot entry point.
#[test]
#[parallel]
fn test_aes_gcm_encrypt_message_next_buffer_too_small_reports_required_len() {
    let mut testtokn = TestToken::initialized(
        "test_aes_gcm_encrypt_message_next_buffer_too_small_reports_required_len",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut iv = [0u8; 12];
    let mut tag = [0u8; 16];
    let mut params = CK_GCM_MESSAGE_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvFixedBits: 0,
        ivGenerator: CKG_NO_GENERATE,
        pTag: tag.as_mut_ptr(),
        ulTagBits: (tag.len() * 8) as CK_ULONG,
    };

    let ret = fn_encrypt_message_begin(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        std::ptr::null_mut(),
        0,
    );
    assert_eq!(ret, CKR_OK);

    let plaintext = b"Hello world!";
    let mut enc: [u8; 4] = [0; 4];
    let mut enc_len: CK_ULONG = enc.len() as CK_ULONG;
    let ret = fn_encrypt_message_next(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
        0, /* not CKF_END_OF_MESSAGE */
    );
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    assert_eq!(
        enc_len,
        plaintext.len() as CK_ULONG,
        "CKR_BUFFER_TOO_SMALL must report the real required length ({} \
         bytes), not leave *pulCiphertextPartLen at whatever the caller \
         originally passed in (4)",
        plaintext.len()
    );

    testtokn.finalize();
}

/// Regression test for the C_WrapKey call site (fns/keymgmt.rs wrap_key), the only affected
/// site outside fns/encryption.rs -- it converts its Result via a bare
/// `Err(e) => return Err(e)?` (not even `Err(e) => e.rv()`, but the same effect: the
/// output-length pointer is never written to on this path either).
#[test]
#[parallel]
fn test_aes_wrap_key_buffer_too_small_reports_required_len() {
    let mut testtokn = TestToken::initialized(
        "test_aes_wrap_key_buffer_too_small_reports_required_len",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let wrapping_handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32),],
        &[],
        &[(CKA_WRAP, true), (CKA_UNWRAP, true),],
    ));
    let target_handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32),],
        &[],
        &[(CKA_EXTRACTABLE, true),],
    ));

    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP_KWP,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    let mut wrapped: [u8; 4] = [0; 4];
    let mut wrapped_len: CK_ULONG = wrapped.len() as CK_ULONG;
    let ret = fn_wrap_key(
        session,
        &mut mechanism,
        wrapping_handle,
        target_handle,
        wrapped.as_mut_ptr(),
        &mut wrapped_len,
    );
    assert_eq!(ret, CKR_BUFFER_TOO_SMALL);
    /* AES-KWP wraps a 32-byte key into 40 bytes. */
    assert_eq!(
        wrapped_len, 40,
        "CKR_BUFFER_TOO_SMALL must report the real required length (40 \
         bytes), not leave *pulWrappedKeyLen at whatever the caller \
         originally passed in (4)"
    );

    let mut wrapped2 = vec![0u8; wrapped_len as usize];
    let mut wrapped2_len = wrapped2.len() as CK_ULONG;
    let ret = fn_wrap_key(
        session,
        &mut mechanism,
        wrapping_handle,
        target_handle,
        wrapped2.as_mut_ptr(),
        &mut wrapped2_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(wrapped2_len, 40);

    testtokn.finalize();
}

#[test]
#[parallel]
#[cfg(not(feature = "fips"))]
fn test_aes_key_wrap_pkcs7() {
    let mut testtokn = TestToken::initialized("test_aes_key_wrap_pkcs7", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let wrapping_handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32)],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
        ],
    ));

    let custom_iv = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    // 1. Test round-trip across various payload lengths (>= 8 bytes) with
    // default and custom IVs.
    // Note: PKCS#7 pads to semiblock (8 bytes), but 16 bytes is always the
    // minimum paddedlength to match AES KW input requirements.
    let test_lengths = [
        1, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 24, 31, 32, 48, 64,
    ];
    for &len in &test_lengths {
        let plaintext: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();

        for use_custom_iv in [false, true] {
            let mechanism = if use_custom_iv {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP_PKCS7,
                    pParameter: void_ptr!(custom_iv.as_ptr()),
                    ulParameterLen: custom_iv.len() as CK_ULONG,
                }
            } else {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP_PKCS7,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                }
            };

            // Expected ciphertext length: padded to multiple of 8 (semiblock)
            // + 8 bytes (IV)
            let expected_padded = if len < 8 {
                ((len + 16) / 8) * 8
            } else {
                ((len + 8) / 8) * 8
            };

            let expected_ct_len = expected_padded + 8;

            // One-shot Encrypt
            let ct = ret_or_panic!(encrypt(
                session,
                wrapping_handle,
                &plaintext,
                &mechanism
            ));
            assert_eq!(ct.len(), expected_ct_len);

            // One-shot Decrypt
            let pt = ret_or_panic!(decrypt(
                session,
                wrapping_handle,
                &ct,
                &mechanism
            ));
            assert_eq!(pt, plaintext);
        }
    }

    // 2. Test invalid parameter lengths (must be 0 or 8)
    for bad_len in [1, 4, 7, 9, 16] {
        let bad_iv = vec![0xAAu8; bad_len];
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_KEY_WRAP_PKCS7,
            pParameter: void_ptr!(bad_iv.as_ptr()),
            ulParameterLen: bad_len as CK_ULONG,
        };
        let ret = fn_encrypt_init(session, &mut mechanism, wrapping_handle);
        assert_eq!(ret, CKR_ARGUMENTS_BAD);

        let ret = fn_decrypt_init(session, &mut mechanism, wrapping_handle);
        assert_eq!(ret, CKR_ARGUMENTS_BAD);
    }

    // 3. Test invalid ciphertext lengths (< 24 bytes, or not multiple of 8)
    let default_mech = CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP_PKCS7,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    for bad_ct_len in [0, 7, 8, 15, 16, 20, 23, 25, 27, 31] {
        let bad_ct = vec![0x42u8; bad_ct_len];
        let res = decrypt(session, wrapping_handle, &bad_ct, &default_mech);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().rv(), CKR_ENCRYPTED_DATA_LEN_RANGE);
    }

    // 4. Test corrupted ciphertext (RFC 3394 integrity failure)
    let valid_pt = b"Hello, PKCS#7 Key Wrap!";
    let mut ct = ret_or_panic!(encrypt(
        session,
        wrapping_handle,
        valid_pt,
        &default_mech
    ));
    // Flip a bit in the ciphertext
    ct[0] ^= 0x01;
    let res = decrypt(session, wrapping_handle, &ct, &default_mech);
    assert!(res.is_err());
    assert_eq!(res.unwrap_err().rv(), CKR_ENCRYPTED_DATA_INVALID);

    // 6. Test with known RFC 3394 test vector:
    // RFC 3394 §4.1:
    // K = 000102030405060708090a0b0c0d0e0f
    // Plaintext = 00112233445566778899aabbccddee (15 bytes)
    // With 8-byte PKCS#7 padding: 1 byte of 0x01 is appended -> 16 bytes:
    // P_padded = 00112233445566778899aabbccddee01 (2 semiblocks)
    // RFC 3394 Key Wrap of P_padded produces 3 semiblocks (24 bytes):
    // C = 79ceb64913b3d068aa92a2cea546fcb3154a3f9ba5e0a2bc
    let rfc_key_bytes =
        hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let rfc_key_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &rfc_key_bytes)],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true)],
    ));
    let rfc_pt = hex::decode("00112233445566778899aabbccddee").unwrap();
    let expected_rfc_ct =
        hex::decode("79ceb64913b3d068aa92a2cea546fcb3154a3f9ba5e0a2bc")
            .unwrap();

    let rfc_ct =
        ret_or_panic!(encrypt(session, rfc_key_handle, &rfc_pt, &default_mech));
    assert_eq!(rfc_ct, expected_rfc_ct);

    let decrypted_rfc_pt =
        ret_or_panic!(decrypt(session, rfc_key_handle, &rfc_ct, &default_mech));
    assert_eq!(decrypted_rfc_pt, rfc_pt);

    // 7. Test FIPS indicator (under FIPS mode, CKM_AES_KEY_WRAP_PKCS7 is not approved)
    #[cfg(feature = "fips")]
    {
        assert_eq!(check_validation(session, 0), true);
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_key_wrap() {
    let mut testtokn = TestToken::initialized("test_aes_key_wrap", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let wrapping_handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32)],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
        ],
    ));

    let custom_iv = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];

    // 1. C_Encrypt with CKM_AES_KEY_WRAP only accepts inputs that are
    // multiples of AES_KW_SEMIBLOCK (8 bytes) with a minimum of 2 blocks (16 bytes).
    // Test invalid plaintext lengths:
    // a) Lengths < 16 bytes: 0, 1, 4, 7, 8, 9, 15 bytes
    // b) Lengths >= 16 bytes but not a multiple of 8: 17, 19, 21, 23, 25, 31, 33 bytes
    for bad_len in [0, 1, 4, 7, 8, 9, 15, 17, 19, 21, 23, 25, 31, 33] {
        let bad_pt = vec![0x42u8; bad_len];
        for use_custom_iv in [false, true] {
            let mut mechanism = if use_custom_iv {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP,
                    pParameter: void_ptr!(custom_iv.as_ptr()),
                    ulParameterLen: custom_iv.len() as CK_ULONG,
                }
            } else {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                }
            };

            // One-shot encrypt must fail with CKR_DATA_LEN_RANGE
            let res = encrypt(session, wrapping_handle, &bad_pt, &mechanism);
            assert!(res.is_err());
            assert_eq!(res.unwrap_err().rv(), CKR_DATA_LEN_RANGE);

            // C_EncryptUpdate must also fail with CKR_DATA_LEN_RANGE
            assert_eq!(
                fn_encrypt_init(session, &mut mechanism, wrapping_handle),
                CKR_OK
            );
            let mut enc_buf = [0u8; 64];
            let mut enc_len = enc_buf.len() as CK_ULONG;
            let ret = fn_encrypt_update(
                session,
                bad_pt.as_ptr() as *mut u8,
                bad_pt.len() as CK_ULONG,
                enc_buf.as_mut_ptr(),
                &mut enc_len,
            );
            assert_eq!(ret, CKR_DATA_LEN_RANGE);
        }
    }

    // 2. C_Encrypt with CKM_AES_KEY_WRAP accepts inputs that are
    // multiples of 8 bytes with a minimum of 16 bytes.
    let valid_lengths = [16, 24, 32, 40, 48, 64];
    for &len in &valid_lengths {
        let plaintext: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        for use_custom_iv in [false, true] {
            let mechanism = if use_custom_iv {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP,
                    pParameter: void_ptr!(custom_iv.as_ptr()),
                    ulParameterLen: custom_iv.len() as CK_ULONG,
                }
            } else {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                }
            };

            let ct = ret_or_panic!(encrypt(
                session,
                wrapping_handle,
                &plaintext,
                &mechanism
            ));
            assert_eq!(ct.len(), len + 8);

            let pt = ret_or_panic!(decrypt(
                session,
                wrapping_handle,
                &ct,
                &mechanism
            ));
            assert_eq!(pt, plaintext);
        }
    }

    // 3. Test C_WrapKey accepts keys of any length, and test interop between
    // C_WrapKey + C_Decrypt.
    // Keys of any length are accepted by C_WrapKey.
    // If key length <= 8: 0-padded to 16 bytes (2 semiblocks).
    // If key length > 8: 0-padded to the next multiple of 8 (semiblock).
    // In both cases, C_Decrypt recovers the 0-padded plaintext.
    let any_key_lengths =
        [1, 2, 4, 7, 8, 9, 12, 15, 16, 17, 20, 23, 24, 31, 32, 48, 64];
    for &key_len in &any_key_lengths {
        let key_data: Vec<u8> =
            (0..key_len).map(|i| (i * 11 + 5) as u8).collect();
        let key_handle = ret_or_panic!(import_object(
            session,
            CKO_SECRET_KEY,
            &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
            &[(CKA_VALUE, &key_data)],
            &[(CKA_EXTRACTABLE, true)],
        ));

        let pad = if key_len <= 8 {
            16 - key_len
        } else {
            (8 - (key_len % 8)) % 8
        };
        let expected_padded_len = key_len + pad;
        let expected_wrapped_len = expected_padded_len + 8;

        for use_custom_iv in [false, true] {
            let mut mechanism = if use_custom_iv {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP,
                    pParameter: void_ptr!(custom_iv.as_ptr()),
                    ulParameterLen: custom_iv.len() as CK_ULONG,
                }
            } else {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                }
            };

            // Probe wrapped key length
            let mut wraplen: CK_ULONG = 0;
            let ret = fn_wrap_key(
                session,
                &mut mechanism,
                wrapping_handle,
                key_handle,
                std::ptr::null_mut(),
                &mut wraplen,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(wraplen as usize, expected_wrapped_len);

            // Wrap key
            let mut wrapped = vec![0u8; wraplen as usize];
            let ret = fn_wrap_key(
                session,
                &mut mechanism,
                wrapping_handle,
                key_handle,
                wrapped.as_mut_ptr(),
                &mut wraplen,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(wraplen as usize, expected_wrapped_len);

            // Interop: C_WrapKey + C_Decrypt
            // Decrypt the wrapped key using C_Decrypt with CKM_AES_KEY_WRAP
            let decrypted = ret_or_panic!(decrypt(
                session,
                wrapping_handle,
                &wrapped,
                &mechanism
            ));
            assert_eq!(decrypted.len(), expected_padded_len);
            assert_eq!(&decrypted[..key_len], &key_data);
            assert!(
                decrypted[key_len..].iter().all(|&b| b == 0),
                "padding bytes must be zero"
            );
        }
    }

    // 4. Test interop between C_Encrypt + C_UnwrapKey.
    // C_Encrypt encrypts valid inputs (multiples of 8, >= 16 bytes), and C_UnwrapKey
    // unwraps the resulting ciphertext into key objects.
    // 4a. Unwrap as CKK_AES (16, 24, 32 bytes)
    for &aes_len in &[16, 24, 32] {
        let key_bytes: Vec<u8> =
            (0..aes_len).map(|i| (i * 13 + 1) as u8).collect();

        for use_custom_iv in [false, true] {
            let mut mechanism = if use_custom_iv {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP,
                    pParameter: void_ptr!(custom_iv.as_ptr()),
                    ulParameterLen: custom_iv.len() as CK_ULONG,
                }
            } else {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                }
            };

            // Encrypt raw key bytes with C_Encrypt
            let ct = ret_or_panic!(encrypt(
                session,
                wrapping_handle,
                &key_bytes,
                &mechanism
            ));
            assert_eq!(ct.len(), aes_len + 8);

            // Unwrap ciphertext with C_UnwrapKey
            let mut template = make_attr_template(
                &[
                    (CKA_CLASS, CKO_SECRET_KEY),
                    (CKA_KEY_TYPE, CKK_AES),
                    (CKA_VALUE_LEN, aes_len as CK_ULONG),
                ],
                &[],
                &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
            );
            let mut unwrapped_handle = CK_INVALID_HANDLE;
            let ret = fn_unwrap_key(
                session,
                &mut mechanism,
                wrapping_handle,
                ct.as_ptr() as *mut u8,
                ct.len() as CK_ULONG,
                template.as_mut_ptr(),
                template.len() as CK_ULONG,
                &mut unwrapped_handle,
            );
            assert_eq!(ret, CKR_OK);

            let val =
                ret_or_panic!(extract_key_value(session, unwrapped_handle));
            assert_eq!(val, key_bytes);

            // Cross-check: C_WrapKey of the imported key produces identical ciphertext to C_Encrypt
            let imported_handle = ret_or_panic!(import_object(
                session,
                CKO_SECRET_KEY,
                &[(CKA_KEY_TYPE, CKK_AES)],
                &[(CKA_VALUE, &key_bytes)],
                &[(CKA_EXTRACTABLE, true)],
            ));
            let mut wrapped = vec![0u8; ct.len()];
            let mut wrapped_len = wrapped.len() as CK_ULONG;
            let ret = fn_wrap_key(
                session,
                &mut mechanism,
                wrapping_handle,
                imported_handle,
                wrapped.as_mut_ptr(),
                &mut wrapped_len,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(wrapped, ct);
        }
    }

    // 4b. Unwrap as CKK_GENERIC_SECRET for various block-aligned lengths (16, 24, 32, 48, 64)
    for &gen_len in &[16, 24, 32, 48, 64] {
        let key_bytes: Vec<u8> =
            (0..gen_len).map(|i| (i * 17 + 2) as u8).collect();

        for use_custom_iv in [false, true] {
            let mut mechanism = if use_custom_iv {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP,
                    pParameter: void_ptr!(custom_iv.as_ptr()),
                    ulParameterLen: custom_iv.len() as CK_ULONG,
                }
            } else {
                CK_MECHANISM {
                    mechanism: CKM_AES_KEY_WRAP,
                    pParameter: std::ptr::null_mut(),
                    ulParameterLen: 0,
                }
            };

            let ct = ret_or_panic!(encrypt(
                session,
                wrapping_handle,
                &key_bytes,
                &mechanism
            ));

            let mut template = make_attr_template(
                &[
                    (CKA_CLASS, CKO_SECRET_KEY),
                    (CKA_KEY_TYPE, CKK_GENERIC_SECRET),
                    (CKA_VALUE_LEN, gen_len as CK_ULONG),
                ],
                &[],
                &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
            );
            let mut unwrapped_handle = CK_INVALID_HANDLE;
            let ret = fn_unwrap_key(
                session,
                &mut mechanism,
                wrapping_handle,
                ct.as_ptr() as *mut u8,
                ct.len() as CK_ULONG,
                template.as_mut_ptr(),
                template.len() as CK_ULONG,
                &mut unwrapped_handle,
            );
            assert_eq!(ret, CKR_OK);

            let val =
                ret_or_panic!(extract_key_value(session, unwrapped_handle));
            assert_eq!(val, key_bytes);
        }
    }

    // 5. Test invalid parameter lengths (must be 0 or 8)
    for bad_len in [1, 4, 7, 9, 16] {
        let bad_iv = vec![0xAAu8; bad_len];
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_KEY_WRAP,
            pParameter: void_ptr!(bad_iv.as_ptr()),
            ulParameterLen: bad_len as CK_ULONG,
        };
        let ret = fn_encrypt_init(session, &mut mechanism, wrapping_handle);
        assert_eq!(ret, CKR_ARGUMENTS_BAD);

        let ret = fn_decrypt_init(session, &mut mechanism, wrapping_handle);
        assert_eq!(ret, CKR_ARGUMENTS_BAD);
    }

    // 6. Test invalid ciphertext lengths (< 24 bytes, or not multiple of 8)
    let default_mech = CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    for bad_ct_len in [0, 7, 8, 15, 16, 20, 23, 25, 27, 31] {
        let bad_ct = vec![0x42u8; bad_ct_len];
        let res = decrypt(session, wrapping_handle, &bad_ct, &default_mech);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().rv(), CKR_ENCRYPTED_DATA_LEN_RANGE);
    }

    // 7. Test corrupted ciphertext (RFC 3394 integrity failure)
    let valid_pt = [0x55u8; 16];
    let mut ct = ret_or_panic!(encrypt(
        session,
        wrapping_handle,
        &valid_pt,
        &default_mech
    ));
    ct[0] ^= 0x01;
    let res = decrypt(session, wrapping_handle, &ct, &default_mech);
    assert!(res.is_err());
    assert_eq!(res.unwrap_err().rv(), CKR_ENCRYPTED_DATA_INVALID);

    // Also C_UnwrapKey with corrupted ciphertext must fail
    let mut template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    let mut fail_handle = CK_INVALID_HANDLE;
    let mut default_mech_clone = default_mech;
    let ret = fn_unwrap_key(
        session,
        &mut default_mech_clone,
        wrapping_handle,
        ct.as_mut_ptr(),
        ct.len() as CK_ULONG,
        template.as_mut_ptr(),
        template.len() as CK_ULONG,
        &mut fail_handle,
    );
    assert_eq!(ret, CKR_WRAPPED_KEY_INVALID);

    // 8. Test with RFC 3394 §4.1 test vector:
    // KEK = 000102030405060708090a0b0c0d0e0f
    // Key Data = 00112233445566778899aabbccddeeff
    // Ciphertext = 1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5
    let rfc_kek = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
    let rfc_key_data = hex::decode("00112233445566778899aabbccddeeff").unwrap();
    let expected_ct =
        hex::decode("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5")
            .unwrap();

    let rfc_kek_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &rfc_kek)],
        &[
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
        ],
    ));
    let rfc_target_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &rfc_key_data)],
        &[(CKA_EXTRACTABLE, true)],
    ));

    // C_Encrypt produces expected RFC 3394 ciphertext
    let rfc_enc_ct = ret_or_panic!(encrypt(
        session,
        rfc_kek_handle,
        &rfc_key_data,
        &default_mech
    ));
    assert_eq!(rfc_enc_ct, expected_ct);

    // C_WrapKey produces expected RFC 3394 ciphertext
    let mut rfc_wrapped = vec![0u8; 24];
    let mut rfc_wrapped_len = rfc_wrapped.len() as CK_ULONG;
    let mut mech_wrap = default_mech;
    let ret = fn_wrap_key(
        session,
        &mut mech_wrap,
        rfc_kek_handle,
        rfc_target_handle,
        rfc_wrapped.as_mut_ptr(),
        &mut rfc_wrapped_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(rfc_wrapped, expected_ct);

    // C_Decrypt recovers original key data from ciphertext
    let rfc_dec = ret_or_panic!(decrypt(
        session,
        rfc_kek_handle,
        &expected_ct,
        &default_mech
    ));
    assert_eq!(rfc_dec, rfc_key_data);

    // C_UnwrapKey recovers original key object from ciphertext
    let mut rfc_unwrap_mech = default_mech;
    let mut rfc_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );
    let mut rfc_unwrapped_handle = CK_INVALID_HANDLE;
    let mut ct_copy = expected_ct.clone();
    let ret = fn_unwrap_key(
        session,
        &mut rfc_unwrap_mech,
        rfc_kek_handle,
        ct_copy.as_mut_ptr(),
        ct_copy.len() as CK_ULONG,
        rfc_template.as_mut_ptr(),
        rfc_template.len() as CK_ULONG,
        &mut rfc_unwrapped_handle,
    );
    assert_eq!(ret, CKR_OK);
    let val = ret_or_panic!(extract_key_value(session, rfc_unwrapped_handle));
    assert_eq!(val, rfc_key_data);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_key_wrap_kwp() {
    let mut testtokn = TestToken::initialized("test_aes_key_wrap_kwp", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let wrapping_handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32)],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
        ],
    ));

    let custom_iv = [0x11u8, 0x22, 0x33, 0x44];

    let mut unwrap_template = make_attr_template(
        &[
            (CKA_CLASS, CKO_SECRET_KEY),
            (CKA_KEY_TYPE, CKK_AES),
            (CKA_VALUE_LEN, 16),
        ],
        &[],
        &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
    );

    for use_custom_iv in [false, true] {
        let mut mechanism = if use_custom_iv {
            CK_MECHANISM {
                mechanism: CKM_AES_KEY_WRAP_KWP,
                pParameter: void_ptr!(custom_iv.as_ptr()),
                ulParameterLen: custom_iv.len() as CK_ULONG,
            }
        } else {
            CK_MECHANISM {
                mechanism: CKM_AES_KEY_WRAP_KWP,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            }
        };

        // 1. Test invalid ciphertext lengths:
        // C_Decrypt must return CKR_ENCRYPTED_DATA_LEN_RANGE,
        // C_UnwrapKey must return CKR_WRAPPED_KEY_LEN_RANGE.
        // For CKM_AES_KEY_WRAP_KWP, ciphertext must be >= 16 bytes and a multiple of 8.
        let bad_lengths = [0, 1, 4, 7, 8, 9, 15, 17, 19, 21, 23, 25, 31, 33];
        for bad_len in bad_lengths {
            let mut dummy = [0x42u8; 1];
            let mut bad_ct = vec![0x42u8; bad_len];
            let bad_ptr = if bad_len == 0 {
                dummy.as_mut_ptr()
            } else {
                bad_ct.as_mut_ptr()
            };

            // C_Decrypt returns CKR_ENCRYPTED_DATA_LEN_RANGE
            let dec_res =
                decrypt(session, wrapping_handle, &bad_ct, &mechanism);
            assert!(dec_res.is_err());
            assert_eq!(dec_res.unwrap_err().rv(), CKR_ENCRYPTED_DATA_LEN_RANGE);

            // C_UnwrapKey returns CKR_WRAPPED_KEY_LEN_RANGE
            let mut unwrapped_handle = CK_INVALID_HANDLE;
            let ret = fn_unwrap_key(
                session,
                &mut mechanism,
                wrapping_handle,
                bad_ptr,
                bad_len as CK_ULONG,
                unwrap_template.as_mut_ptr(),
                unwrap_template.len() as CK_ULONG,
                &mut unwrapped_handle,
            );
            assert_eq!(ret, CKR_WRAPPED_KEY_LEN_RANGE);
        }

        // 2. Test corrupted ciphertext (integrity verification / padding failure):
        // C_Decrypt must return CKR_ENCRYPTED_DATA_INVALID,
        // C_UnwrapKey must return CKR_WRAPPED_KEY_INVALID.
        let valid_pt = [0x55u8; 16];
        let ct = ret_or_panic!(encrypt(
            session,
            wrapping_handle,
            &valid_pt,
            &mechanism
        ));
        assert_eq!(ct.len(), 24);

        // Sanity check: valid ciphertext can be decrypted and unwrapped
        let pt =
            ret_or_panic!(decrypt(session, wrapping_handle, &ct, &mechanism));
        assert_eq!(pt, valid_pt);

        // Test corruption of first byte and last byte
        for &corrupt_idx in &[0, ct.len() - 1] {
            let mut bad_ct = ct.clone();
            bad_ct[corrupt_idx] ^= 0x01;

            // C_Decrypt returns CKR_ENCRYPTED_DATA_INVALID
            let dec_res =
                decrypt(session, wrapping_handle, &bad_ct, &mechanism);
            assert!(dec_res.is_err());
            assert_eq!(dec_res.unwrap_err().rv(), CKR_ENCRYPTED_DATA_INVALID);

            // C_UnwrapKey returns CKR_WRAPPED_KEY_INVALID
            let mut unwrapped_handle = CK_INVALID_HANDLE;
            let ret = fn_unwrap_key(
                session,
                &mut mechanism,
                wrapping_handle,
                bad_ct.as_mut_ptr(),
                bad_ct.len() as CK_ULONG,
                unwrap_template.as_mut_ptr(),
                unwrap_template.len() as CK_ULONG,
                &mut unwrapped_handle,
            );
            assert_eq!(ret, CKR_WRAPPED_KEY_INVALID);
        }
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_gcm_fips_indicators() {
    let mut testtokn =
        TestToken::initialized("test_aes_gcm_fips_indicators", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16)],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
        ],
    ));

    let plaintext = b"Hello world!";
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    // 1. C_EncryptMessage with CKG_GENERATE_RANDOM and 32 fixed bits (64 random bits) -> non-approved (Issue #3)
    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut iv_rnd = [0u8; 12];
    let mut tag_rnd = [0u8; 16];
    let mut param_rnd_64 = CK_GCM_MESSAGE_PARAMS {
        pIv: iv_rnd.as_mut_ptr(),
        ulIvLen: iv_rnd.len() as CK_ULONG,
        ulIvFixedBits: 32, // 32 fixed bits -> 64 random bits (non-compliant with IG C.H, requires >= 96 bits)
        ivGenerator: CKG_GENERATE_RANDOM,
        pTag: tag_rnd.as_mut_ptr(),
        ulTagBits: (tag_rnd.len() * 8) as CK_ULONG,
    };
    let mut enc = vec![0u8; plaintext.len()];
    let mut enc_len = enc.len() as CK_ULONG;
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut param_rnd_64),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        std::ptr::null_mut(),
        0,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_OK);
    // 64 random bits is non-compliant with IG C.H (requires >= 96 bits)
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(fn_message_encrypt_final(session), CKR_OK);

    // Compliant CKG_GENERATE_RANDOM with 0 fixed bits (96 random bits)
    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);
    let mut param_rnd_96 = CK_GCM_MESSAGE_PARAMS {
        pIv: iv_rnd.as_mut_ptr(),
        ulIvLen: iv_rnd.len() as CK_ULONG,
        ulIvFixedBits: 0, // 0 fixed bits -> 96 random bits (compliant with IG C.H)
        ivGenerator: CKG_GENERATE_RANDOM,
        pTag: tag_rnd.as_mut_ptr(),
        ulTagBits: (tag_rnd.len() * 8) as CK_ULONG,
    };
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut param_rnd_96),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        std::ptr::null_mut(),
        0,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(fn_message_encrypt_final(session), CKR_OK);

    // 2. C_EncryptMessage with CKG_GENERATE_COUNTER_XOR and 32 counter bits (64 fixed bits) -> non-approved (Issue #4)
    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);
    let mut iv_xor = [0u8; 12];
    let mut tag_xor = [0u8; 16];
    let mut param_xor_32 = CK_GCM_MESSAGE_PARAMS {
        pIv: iv_xor.as_mut_ptr(),
        ulIvLen: iv_xor.len() as CK_ULONG,
        ulIvFixedBits: 64, // 64 fixed bits -> 32 counter bits (non-compliant for TLS 1.3)
        ivGenerator: CKG_GENERATE_COUNTER_XOR,
        pTag: tag_xor.as_mut_ptr(),
        ulTagBits: (tag_xor.len() * 8) as CK_ULONG,
    };
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut param_xor_32),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        std::ptr::null_mut(),
        0,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_OK);
    // 32 counter bits for CKG_GENERATE_COUNTER_XOR is non-compliant
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(fn_message_encrypt_final(session), CKR_OK);

    // Compliant CKG_GENERATE_COUNTER_XOR with 64 counter bits (32 fixed bits)
    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);
    let mut param_xor_64 = CK_GCM_MESSAGE_PARAMS {
        pIv: iv_xor.as_mut_ptr(),
        ulIvLen: iv_xor.len() as CK_ULONG,
        ulIvFixedBits: 32, // 32 fixed bits -> 64 counter bits (compliant with IG C.H for TLS 1.3)
        ivGenerator: CKG_GENERATE_COUNTER_XOR,
        pTag: tag_xor.as_mut_ptr(),
        ulTagBits: (tag_xor.len() * 8) as CK_ULONG,
    };
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut param_xor_64),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        std::ptr::null_mut(),
        0,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(fn_message_encrypt_final(session), CKR_OK);

    // CKG_GENERATE_COUNTER_XOR counter bit length must be exactly 64 bits.
    // Fixed bits < 32 (counter bits > 64) -> non-approved
    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);
    let mut param_xor_80 = CK_GCM_MESSAGE_PARAMS {
        pIv: iv_xor.as_mut_ptr(),
        ulIvLen: iv_xor.len() as CK_ULONG,
        ulIvFixedBits: 16, // 16 fixed bits -> 80 counter bits != 64
        ivGenerator: CKG_GENERATE_COUNTER_XOR,
        pTag: tag_xor.as_mut_ptr(),
        ulTagBits: (tag_xor.len() * 8) as CK_ULONG,
    };
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut param_xor_80),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        std::ptr::null_mut(),
        0,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(fn_message_encrypt_final(session), CKR_OK);

    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);
    let mut param_xor_96 = CK_GCM_MESSAGE_PARAMS {
        pIv: iv_xor.as_mut_ptr(),
        ulIvLen: iv_xor.len() as CK_ULONG,
        ulIvFixedBits: 0, // 0 fixed bits -> 96 counter bits != 64
        ivGenerator: CKG_GENERATE_COUNTER_XOR,
        pTag: tag_xor.as_mut_ptr(),
        ulTagBits: (tag_xor.len() * 8) as CK_ULONG,
    };
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut param_xor_96),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        std::ptr::null_mut(),
        0,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc.as_mut_ptr(),
        &mut enc_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);
    assert_eq!(fn_message_encrypt_final(session), CKR_OK);

    // 3. C_DecryptMessage with non-compliant 24-bit tag (3 bytes) -> non-approved (Issue #5)
    let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);
    let mut tag_24 = [0u8; 3]; // 24 bits = 3 bytes
    let mut param_24 = CK_GCM_MESSAGE_PARAMS {
        pIv: iv_rnd.as_mut_ptr(),
        ulIvLen: iv_rnd.len() as CK_ULONG,
        ulIvFixedBits: 0,
        ivGenerator: CKG_GENERATE_RANDOM,
        pTag: tag_24.as_mut_ptr(),
        ulTagBits: 24,
    };
    let mut dec = vec![0u8; enc_len as usize];
    let mut dec_len = dec.len() as CK_ULONG;
    let _ = fn_decrypt_message(
        session,
        void_ptr!(&mut param_24),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        std::ptr::null_mut(),
        0,
        enc.as_ptr() as *mut CK_BYTE,
        enc_len,
        dec.as_mut_ptr(),
        &mut dec_len,
    );
    // Non-compliant tag (24 bits < 64 bits) must report non-approved indicator (0)
    assert_eq!(check_validation(session, 0), true);

    // 4. C_Encrypt with CKM_AES_GCM and external IV -> non-approved (Issue #2)
    let iv_ext = [0x42u8; 12];
    let aad = b"AAD";
    let param_ext = CK_GCM_PARAMS {
        pIv: iv_ext.as_ptr() as *mut CK_BYTE,
        ulIvLen: iv_ext.len() as CK_ULONG,
        ulIvBits: (iv_ext.len() * 8) as CK_ULONG,
        pAAD: aad.as_ptr() as *mut CK_BYTE,
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 128,
    };
    let mut gcm_mechanism = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: void_ptr!(&param_ext),
        ulParameterLen: sizeof!(CK_GCM_PARAMS),
    };
    let ret = fn_encrypt_init(session, &mut gcm_mechanism, handle);
    assert_eq!(ret, CKR_OK);
    let mut enc_ext = vec![0u8; plaintext.len() + 16];
    let mut enc_ext_len = enc_ext.len() as CK_ULONG;
    let ret = fn_encrypt(
        session,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc_ext.as_mut_ptr(),
        &mut enc_ext_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);

    // 5. C_Decrypt with CKM_AES_GCM and external IV -> approved
    // Restrictions on the IV generator only apply to encryption, since decryption relies on external IVs.
    let ret = fn_decrypt_init(session, &mut gcm_mechanism, handle);
    assert_eq!(ret, CKR_OK);
    let mut dec_ext = vec![0u8; enc_ext_len as usize];
    let mut dec_ext_len = dec_ext.len() as CK_ULONG;
    let ret = fn_decrypt(
        session,
        enc_ext.as_ptr() as *mut CK_BYTE,
        enc_ext_len,
        dec_ext.as_mut_ptr(),
        &mut dec_ext_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(&dec_ext[..dec_ext_len as usize], plaintext);
    assert_eq!(check_validation(session, 1), true);

    // 6. C_DecryptMessage with CKM_AES_GCM and external IV (CKG_NO_GENERATE) -> approved
    let ret = fn_message_decrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);
    let mut iv_msg_dec = [0x42u8; 12];
    let tag_offset = enc_ext_len as usize - 16;
    let mut tag_msg_dec = [0u8; 16];
    tag_msg_dec.copy_from_slice(&enc_ext[tag_offset..]);
    let mut param_msg_dec = CK_GCM_MESSAGE_PARAMS {
        pIv: iv_msg_dec.as_mut_ptr(),
        ulIvLen: iv_msg_dec.len() as CK_ULONG,
        ulIvFixedBits: 0,
        ivGenerator: CKG_NO_GENERATE,
        pTag: tag_msg_dec.as_mut_ptr(),
        ulTagBits: 128,
    };
    let mut dec_msg = vec![0u8; plaintext.len()];
    let mut dec_msg_len = dec_msg.len() as CK_ULONG;
    let ret = fn_decrypt_message(
        session,
        void_ptr!(&mut param_msg_dec),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        enc_ext[..tag_offset].as_ptr() as *mut CK_BYTE,
        tag_offset as CK_ULONG,
        dec_msg.as_mut_ptr(),
        &mut dec_msg_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(&dec_msg[..dec_msg_len as usize], plaintext);
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(fn_message_decrypt_final(session), CKR_OK);

    // 7. CKM_AES_GCM with IV size != 12 (e.g. 16 bytes) -> non-approved for both encrypt and decrypt
    let iv_16 = [0x42u8; 16];
    let param_iv16 = CK_GCM_PARAMS {
        pIv: iv_16.as_ptr() as *mut CK_BYTE,
        ulIvLen: iv_16.len() as CK_ULONG,
        ulIvBits: (iv_16.len() * 8) as CK_ULONG,
        pAAD: aad.as_ptr() as *mut CK_BYTE,
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 128,
    };
    let mut gcm_iv16_mech = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: void_ptr!(&param_iv16),
        ulParameterLen: sizeof!(CK_GCM_PARAMS),
    };
    let ret = fn_encrypt_init(session, &mut gcm_iv16_mech, handle);
    assert_eq!(ret, CKR_OK);
    let mut enc_iv16 = vec![0u8; plaintext.len() + 16];
    let mut enc_iv16_len = enc_iv16.len() as CK_ULONG;
    let ret = fn_encrypt(
        session,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc_iv16.as_mut_ptr(),
        &mut enc_iv16_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);

    let ret = fn_decrypt_init(session, &mut gcm_iv16_mech, handle);
    assert_eq!(ret, CKR_OK);
    let mut dec_iv16 = vec![0u8; enc_iv16_len as usize];
    let mut dec_iv16_len = dec_iv16.len() as CK_ULONG;
    let ret = fn_decrypt(
        session,
        enc_iv16.as_ptr() as *mut CK_BYTE,
        enc_iv16_len,
        dec_iv16.as_mut_ptr(),
        &mut dec_iv16_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(&dec_iv16[..dec_iv16_len as usize], plaintext);
    assert_eq!(check_validation(session, 0), true);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_ccm_fips_indicators() {
    let mut testtokn =
        TestToken::initialized("test_aes_ccm_fips_indicators", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16)],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
        ],
    ));

    let plaintext = b"Hello world!";
    let aad = b"AUTH ME CCM";

    // 1. CCM encryption and decryption with external nonce (12 bytes) and compliant tag (16 bytes) -> approved
    // CCM nonces do not share GCM IV generation restrictions, so external nonce is approved.
    let nonce_12 = [0x55u8; 12];
    let tag_len = 16usize;
    let mut param_12 = CK_CCM_PARAMS {
        ulDataLen: plaintext.len() as CK_ULONG,
        pNonce: nonce_12.as_ptr() as *mut CK_BYTE,
        ulNonceLen: nonce_12.len() as CK_ULONG,
        pAAD: aad.as_ptr() as *mut CK_BYTE,
        ulAADLen: aad.len() as CK_ULONG,
        ulMACLen: tag_len as CK_ULONG,
    };
    let mut ccm_mech_12 = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: void_ptr!(&mut param_12),
        ulParameterLen: sizeof!(CK_CCM_PARAMS),
    };

    let ret = fn_encrypt_init(session, &mut ccm_mech_12, handle);
    assert_eq!(ret, CKR_OK);
    let mut enc_12 = vec![0u8; plaintext.len() + tag_len];
    let mut enc_12_len = enc_12.len() as CK_ULONG;
    let ret = fn_encrypt(
        session,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc_12.as_mut_ptr(),
        &mut enc_12_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 1), true);

    let ret = fn_decrypt_init(session, &mut ccm_mech_12, handle);
    assert_eq!(ret, CKR_OK);
    let mut dec_12 = vec![0u8; plaintext.len()];
    let mut dec_12_len = dec_12.len() as CK_ULONG;
    let ret = fn_decrypt(
        session,
        enc_12.as_ptr() as *mut CK_BYTE,
        enc_12_len,
        dec_12.as_mut_ptr(),
        &mut dec_12_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(&dec_12[..dec_12_len as usize], plaintext);
    assert_eq!(check_validation(session, 1), true);

    // 2. CCM with nonce length != 12 (7-byte nonce, allowed by SP 800-38C) -> approved
    // CCM nonces do not share GCM 12-byte IV restriction.
    let nonce_7 = [0x77u8; 7];
    let mut param_7 = CK_CCM_PARAMS {
        ulDataLen: plaintext.len() as CK_ULONG,
        pNonce: nonce_7.as_ptr() as *mut CK_BYTE,
        ulNonceLen: nonce_7.len() as CK_ULONG,
        pAAD: aad.as_ptr() as *mut CK_BYTE,
        ulAADLen: aad.len() as CK_ULONG,
        ulMACLen: tag_len as CK_ULONG,
    };
    let mut ccm_mech_7 = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: void_ptr!(&mut param_7),
        ulParameterLen: sizeof!(CK_CCM_PARAMS),
    };

    let ret = fn_encrypt_init(session, &mut ccm_mech_7, handle);
    assert_eq!(ret, CKR_OK);
    let mut enc_7 = vec![0u8; plaintext.len() + tag_len];
    let mut enc_7_len = enc_7.len() as CK_ULONG;
    let ret = fn_encrypt(
        session,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc_7.as_mut_ptr(),
        &mut enc_7_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 1), true);

    let ret = fn_decrypt_init(session, &mut ccm_mech_7, handle);
    assert_eq!(ret, CKR_OK);
    let mut dec_7 = vec![0u8; plaintext.len()];
    let mut dec_7_len = dec_7.len() as CK_ULONG;
    let ret = fn_decrypt(
        session,
        enc_7.as_ptr() as *mut CK_BYTE,
        enc_7_len,
        dec_7.as_mut_ptr(),
        &mut dec_7_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(&dec_7[..dec_7_len as usize], plaintext);
    assert_eq!(check_validation(session, 1), true);

    // 3. CCM in message mode with CKG_NO_GENERATE and compliant tag (16 bytes) -> approved
    let mut msg_mech = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    let ret = fn_message_encrypt_init(session, &mut msg_mech, handle);
    assert_eq!(ret, CKR_OK);
    let mut nonce_msg = [0x88u8; 12];
    let mut tag_msg = [0u8; 16];
    let mut param_msg = CK_CCM_MESSAGE_PARAMS {
        ulDataLen: plaintext.len() as CK_ULONG,
        pNonce: nonce_msg.as_mut_ptr(),
        ulNonceLen: nonce_msg.len() as CK_ULONG,
        ulNonceFixedBits: 0,
        nonceGenerator: CKG_NO_GENERATE,
        pMAC: tag_msg.as_mut_ptr(),
        ulMACLen: tag_msg.len() as CK_ULONG,
    };
    let mut enc_msg = vec![0u8; plaintext.len()];
    let mut enc_msg_len = enc_msg.len() as CK_ULONG;
    let ret = fn_encrypt_message(
        session,
        void_ptr!(&mut param_msg),
        sizeof!(CK_CCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc_msg.as_mut_ptr(),
        &mut enc_msg_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(fn_message_encrypt_final(session), CKR_OK);

    let ret = fn_message_decrypt_init(session, &mut msg_mech, handle);
    assert_eq!(ret, CKR_OK);
    let mut dec_msg = vec![0u8; plaintext.len()];
    let mut dec_msg_len = dec_msg.len() as CK_ULONG;
    let ret = fn_decrypt_message(
        session,
        void_ptr!(&mut param_msg),
        sizeof!(CK_CCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
        enc_msg.as_ptr() as *mut CK_BYTE,
        enc_msg_len,
        dec_msg.as_mut_ptr(),
        &mut dec_msg_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(&dec_msg[..dec_msg_len as usize], plaintext);
    assert_eq!(check_validation(session, 1), true);
    assert_eq!(fn_message_decrypt_final(session), CKR_OK);

    // 4. CCM with non-compliant tag (< 8 bytes, e.g. 6 bytes) -> non-approved
    let nonce_short_tag = [0x99u8; 12];
    let mut param_short_tag = CK_CCM_PARAMS {
        ulDataLen: plaintext.len() as CK_ULONG,
        pNonce: nonce_short_tag.as_ptr() as *mut CK_BYTE,
        ulNonceLen: nonce_short_tag.len() as CK_ULONG,
        pAAD: aad.as_ptr() as *mut CK_BYTE,
        ulAADLen: aad.len() as CK_ULONG,
        ulMACLen: 6, // 6 bytes < 8 bytes -> non-approved per NIST SP 800-38C
    };
    let mut ccm_mech_short = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: void_ptr!(&mut param_short_tag),
        ulParameterLen: sizeof!(CK_CCM_PARAMS),
    };

    let ret = fn_encrypt_init(session, &mut ccm_mech_short, handle);
    assert_eq!(ret, CKR_OK);
    let mut enc_short =
        vec![0u8; plaintext.len() + param_short_tag.ulMACLen as usize];
    let mut enc_short_len = enc_short.len() as CK_ULONG;
    let ret = fn_encrypt(
        session,
        plaintext.as_ptr() as *mut CK_BYTE,
        plaintext.len() as CK_ULONG,
        enc_short.as_mut_ptr(),
        &mut enc_short_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);

    let ret = fn_decrypt_init(session, &mut ccm_mech_short, handle);
    assert_eq!(ret, CKR_OK);
    let mut dec_short = vec![0u8; plaintext.len()];
    let mut dec_short_len = dec_short.len() as CK_ULONG;
    let ret = fn_decrypt(
        session,
        enc_short.as_ptr() as *mut CK_BYTE,
        enc_short_len,
        dec_short.as_mut_ptr(),
        &mut dec_short_len,
    );
    assert_eq!(ret, CKR_OK);
    assert_eq!(check_validation(session, 0), true);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_aead_key_wrap() {
    let mut testtokn = TestToken::initialized("test_aes_aead_key_wrap", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    // Wrapping key: AES-256 with CKA_WRAP and CKA_UNWRAP
    let wrapping_handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32)],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
        ],
    ));

    // Target key to wrap: AES-128
    let key_data = [0x42u8; 16];
    let target_handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &key_data)],
        &[(CKA_EXTRACTABLE, true)],
    ));

    // 1. C_WrapKey and C_UnwrapKey with CKM_AES_GCM
    {
        let iv = [0x11u8; 12];
        let aad = b"gcm-key-wrap-aad";
        let param = CK_GCM_PARAMS {
            pIv: iv.as_ptr() as *mut CK_BYTE,
            ulIvLen: iv.len() as CK_ULONG,
            ulIvBits: (iv.len() * 8) as CK_ULONG,
            pAAD: aad.as_ptr() as *mut CK_BYTE,
            ulAADLen: aad.len() as CK_ULONG,
            ulTagBits: 128,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_GCM,
            pParameter: void_ptr!(&param),
            ulParameterLen: sizeof!(CK_GCM_PARAMS),
        };

        // Probe length
        let mut wraplen: CK_ULONG = 0;
        let ret = fn_wrap_key(
            session,
            &mut mechanism,
            wrapping_handle,
            target_handle,
            std::ptr::null_mut(),
            &mut wraplen,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(wraplen, 32); // 16 bytes key + 16 bytes tag

        let mut wrapped = vec![0u8; wraplen as usize];
        let ret = fn_wrap_key(
            session,
            &mut mechanism,
            wrapping_handle,
            target_handle,
            wrapped.as_mut_ptr(),
            &mut wraplen,
        );
        assert_eq!(ret, CKR_OK);
        // CKM_AES_GCM wrapping uses external IV (CK_GCM_PARAMS) -> non-approved in FIPS mode
        assert_eq!(check_validation(session, 0), true);

        // Unwrap key
        let mut template = make_attr_template(
            &[
                (CKA_CLASS, CKO_SECRET_KEY),
                (CKA_KEY_TYPE, CKK_AES),
                (CKA_VALUE_LEN, 16),
            ],
            &[],
            &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
        );

        let mut unwrapped_handle = CK_INVALID_HANDLE;
        let ret = fn_unwrap_key(
            session,
            &mut mechanism,
            wrapping_handle,
            wrapped.as_mut_ptr(),
            wraplen,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut unwrapped_handle,
        );
        assert_eq!(ret, CKR_OK);
        // CKM_AES_GCM unwrapping relies on external IV -> approved in FIPS mode
        assert_eq!(check_validation(session, 1), true);
        assert_eq!(check_object_validation(session, unwrapped_handle, 1), true);

        // Verify key value
        let mut extracted = [0u8; 16];
        let mut extract_template = make_ptrs_template(&[(
            CKA_VALUE,
            void_ptr!(extracted.as_mut_ptr()),
            extracted.len(),
        )]);
        let ret = fn_get_attribute_value(
            session,
            unwrapped_handle,
            extract_template.as_mut_ptr(),
            extract_template.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(extracted, key_data);
    }

    // 2. C_WrapKey and C_UnwrapKey with CKM_AES_CCM (12-byte nonce)
    {
        let nonce = [0x22u8; 12];
        let aad = b"ccm-key-wrap-aad";
        let mut param = CK_CCM_PARAMS {
            ulDataLen: 16,
            pNonce: nonce.as_ptr() as *mut CK_BYTE,
            ulNonceLen: nonce.len() as CK_ULONG,
            pAAD: aad.as_ptr() as *mut CK_BYTE,
            ulAADLen: aad.len() as CK_ULONG,
            ulMACLen: 16,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CCM,
            pParameter: void_ptr!(&mut param),
            ulParameterLen: sizeof!(CK_CCM_PARAMS),
        };

        let mut wraplen: CK_ULONG = 0;
        let ret = fn_wrap_key(
            session,
            &mut mechanism,
            wrapping_handle,
            target_handle,
            std::ptr::null_mut(),
            &mut wraplen,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(wraplen, 32);

        let mut wrapped = vec![0u8; wraplen as usize];
        let ret = fn_wrap_key(
            session,
            &mut mechanism,
            wrapping_handle,
            target_handle,
            wrapped.as_mut_ptr(),
            &mut wraplen,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(check_validation(session, 1), true);

        let mut template = make_attr_template(
            &[
                (CKA_CLASS, CKO_SECRET_KEY),
                (CKA_KEY_TYPE, CKK_AES),
                (CKA_VALUE_LEN, 16),
            ],
            &[],
            &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
        );

        let mut unwrapped_handle = CK_INVALID_HANDLE;
        let ret = fn_unwrap_key(
            session,
            &mut mechanism,
            wrapping_handle,
            wrapped.as_mut_ptr(),
            wraplen,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut unwrapped_handle,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(check_validation(session, 1), true);
        assert_eq!(check_object_validation(session, unwrapped_handle, 1), true);

        let mut extracted = [0u8; 16];
        let mut extract_template = make_ptrs_template(&[(
            CKA_VALUE,
            void_ptr!(extracted.as_mut_ptr()),
            extracted.len(),
        )]);
        let ret = fn_get_attribute_value(
            session,
            unwrapped_handle,
            extract_template.as_mut_ptr(),
            extract_template.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(extracted, key_data);
    }

    // 3. C_WrapKey and C_UnwrapKey with CKM_AES_CCM (7-byte nonce, nonce != 12)
    {
        let nonce = [0x33u8; 7];
        let aad = b"ccm-7-key-wrap-aad";
        let mut param = CK_CCM_PARAMS {
            ulDataLen: 16,
            pNonce: nonce.as_ptr() as *mut CK_BYTE,
            ulNonceLen: nonce.len() as CK_ULONG,
            pAAD: aad.as_ptr() as *mut CK_BYTE,
            ulAADLen: aad.len() as CK_ULONG,
            ulMACLen: 16,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_AES_CCM,
            pParameter: void_ptr!(&mut param),
            ulParameterLen: sizeof!(CK_CCM_PARAMS),
        };

        let mut wraplen: CK_ULONG = 0;
        let ret = fn_wrap_key(
            session,
            &mut mechanism,
            wrapping_handle,
            target_handle,
            std::ptr::null_mut(),
            &mut wraplen,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(wraplen, 32);

        let mut wrapped = vec![0u8; wraplen as usize];
        let ret = fn_wrap_key(
            session,
            &mut mechanism,
            wrapping_handle,
            target_handle,
            wrapped.as_mut_ptr(),
            &mut wraplen,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(check_validation(session, 1), true);

        let mut template = make_attr_template(
            &[
                (CKA_CLASS, CKO_SECRET_KEY),
                (CKA_KEY_TYPE, CKK_AES),
                (CKA_VALUE_LEN, 16),
            ],
            &[],
            &[(CKA_SENSITIVE, false), (CKA_EXTRACTABLE, true)],
        );

        let mut unwrapped_handle = CK_INVALID_HANDLE;
        let ret = fn_unwrap_key(
            session,
            &mut mechanism,
            wrapping_handle,
            wrapped.as_mut_ptr(),
            wraplen,
            template.as_mut_ptr(),
            template.len() as CK_ULONG,
            &mut unwrapped_handle,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(check_validation(session, 1), true);
        assert_eq!(check_object_validation(session, unwrapped_handle, 1), true);

        let mut extracted = [0u8; 16];
        let mut extract_template = make_ptrs_template(&[(
            CKA_VALUE,
            void_ptr!(extracted.as_mut_ptr()),
            extracted.len(),
        )]);
        let ret = fn_get_attribute_value(
            session,
            unwrapped_handle,
            extract_template.as_mut_ptr(),
            extract_template.len() as CK_ULONG,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(extracted, key_data);
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_final_null_len_arguments_bad() {
    let mut testtokn =
        TestToken::initialized("test_final_null_len_arguments_bad", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_TOKEN, false), (CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let mut iv = [0u8; 16];
    let mut mech = CK_MECHANISM {
        mechanism: CKM_AES_CBC,
        pParameter: void_ptr!(iv.as_mut_ptr()),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    let mut data = [0u8; 16];
    let mut out = [0u8; 16];
    let mut outlen: CK_ULONG = out.len() as CK_ULONG;

    /* C_EncryptFinal with a NULL length pointer */
    assert_eq!(fn_encrypt_init(session, &mut mech, handle), CKR_OK);
    assert_eq!(
        fn_encrypt_final(session, out.as_mut_ptr(), std::ptr::null_mut()),
        CKR_ARGUMENTS_BAD
    );
    /* the operation must have been terminated */
    assert_eq!(
        fn_encrypt_update(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            out.as_mut_ptr(),
            &mut outlen
        ),
        CKR_OPERATION_NOT_INITIALIZED
    );

    /* C_DecryptFinal with a NULL length pointer */
    assert_eq!(fn_decrypt_init(session, &mut mech, handle), CKR_OK);
    assert_eq!(
        fn_decrypt_final(session, out.as_mut_ptr(), std::ptr::null_mut()),
        CKR_ARGUMENTS_BAD
    );
    outlen = out.len() as CK_ULONG;
    assert_eq!(
        fn_decrypt_update(
            session,
            data.as_mut_ptr(),
            data.len() as CK_ULONG,
            out.as_mut_ptr(),
            &mut outlen
        ),
        CKR_OPERATION_NOT_INITIALIZED
    );

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_finalize_without_updates() {
    let mut testtokn =
        TestToken::initialized("test_aes_finalize_without_updates", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_TOKEN, false), (CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    // 1. AES CBC_PAD: should allow finalize without update, producing 1 full block of padding
    let iv = [0u8; 16];
    let mut mech_cbc_pad = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: void_ptr!(iv.as_ptr()),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    assert_eq!(fn_encrypt_init(session, &mut mech_cbc_pad, handle), CKR_OK);
    let ct = ret_or_panic!(encrypt_final(session));
    assert_eq!(ct.len(), AES_BLOCK_SIZE);
    // Decrypting the 16-byte padding block should yield empty plaintext
    let pt = ret_or_panic!(decrypt(session, handle, &ct, &mech_cbc_pad));
    assert_eq!(pt.len(), 0);

    // 2. AES GCM: should allow finalize without update, producing the tag
    let iv_gcm = [0u8; 12];
    let aad = b"AAD";
    let tag_len = 16usize;
    let param_gcm = CK_GCM_PARAMS {
        pIv: byte_ptr!(iv_gcm.as_ptr()),
        ulIvLen: iv_gcm.len() as CK_ULONG,
        ulIvBits: (iv_gcm.len() * 8) as CK_ULONG,
        pAAD: byte_ptr!(aad.as_ptr()),
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: (tag_len * 8) as CK_ULONG,
    };
    let mut mech_gcm = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: void_ptr!(&param_gcm),
        ulParameterLen: sizeof!(CK_GCM_PARAMS),
    };
    assert_eq!(fn_encrypt_init(session, &mut mech_gcm, handle), CKR_OK);
    let ct_gcm = ret_or_panic!(encrypt_final(session));
    assert_eq!(ct_gcm.len(), tag_len);
    // Decrypting with GCM should succeed and yield empty plaintext
    let pt_gcm = ret_or_panic!(decrypt(session, handle, &ct_gcm, &mech_gcm));
    assert_eq!(pt_gcm.len(), 0);

    // 3. AES CCM:
    // With ulDataLen == 0: should allow finalize without update, producing the MAC tag
    let nonce_ccm = [0u8; 12];
    let mut param_ccm_0 = CK_CCM_PARAMS {
        ulDataLen: 0,
        pNonce: byte_ptr!(nonce_ccm.as_ptr()),
        ulNonceLen: nonce_ccm.len() as CK_ULONG,
        pAAD: byte_ptr!(aad.as_ptr()),
        ulAADLen: aad.len() as CK_ULONG,
        ulMACLen: tag_len as CK_ULONG,
    };
    let mut mech_ccm_0 = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: void_ptr!(&mut param_ccm_0),
        ulParameterLen: sizeof!(CK_CCM_PARAMS),
    };
    assert_eq!(fn_encrypt_init(session, &mut mech_ccm_0, handle), CKR_OK);
    let ct_ccm = ret_or_panic!(encrypt_final(session));
    assert_eq!(ct_ccm.len(), tag_len);
    // Decrypting with CCM should succeed and yield empty plaintext
    let pt_ccm = ret_or_panic!(decrypt(session, handle, &ct_ccm, &mech_ccm_0));
    assert_eq!(pt_ccm.len(), 0);

    // With ulDataLen > 0: finalize without update must fail with CKR_DATA_LEN_RANGE
    let mut param_ccm_16 = CK_CCM_PARAMS {
        ulDataLen: 16,
        pNonce: byte_ptr!(nonce_ccm.as_ptr()),
        ulNonceLen: nonce_ccm.len() as CK_ULONG,
        pAAD: byte_ptr!(aad.as_ptr()),
        ulAADLen: aad.len() as CK_ULONG,
        ulMACLen: tag_len as CK_ULONG,
    };
    let mut mech_ccm_16 = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: void_ptr!(&mut param_ccm_16),
        ulParameterLen: sizeof!(CK_CCM_PARAMS),
    };
    assert_eq!(fn_encrypt_init(session, &mut mech_ccm_16, handle), CKR_OK);
    let mut out = [0u8; 32];
    let mut out_len: CK_ULONG = out.len() as CK_ULONG;
    assert_eq!(
        fn_encrypt_final(session, out.as_mut_ptr(), &mut out_len),
        CKR_DATA_LEN_RANGE
    );

    // 4. Other modes (AES-CBC without padding, AES-ECB, AES-CTR) must NOT finalize without updates
    let mut mech_cbc = CK_MECHANISM {
        mechanism: CKM_AES_CBC,
        pParameter: void_ptr!(iv.as_ptr()),
        ulParameterLen: iv.len() as CK_ULONG,
    };
    assert_eq!(fn_encrypt_init(session, &mut mech_cbc, handle), CKR_OK);
    let ret = encrypt_final(session);
    assert_eq!(ret.unwrap_err().rv(), CKR_OPERATION_NOT_INITIALIZED);

    let mut mech_ecb = CK_MECHANISM {
        mechanism: CKM_AES_ECB,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    assert_eq!(fn_encrypt_init(session, &mut mech_ecb, handle), CKR_OK);
    let ret = encrypt_final(session);
    assert_eq!(ret.unwrap_err().rv(), CKR_OPERATION_NOT_INITIALIZED);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_wrap_key_non_aes_wrapping_key() {
    let mut testtokn =
        TestToken::initialized("test_aes_wrap_key_non_aes_wrapping_key", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    // Target key to wrap: AES-128
    let key_data = [0x42u8; 16];
    let target_key = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &key_data)],
        &[(CKA_EXTRACTABLE, true)],
    ));

    // Non-AES key with CKA_WRAP = true
    let generic_key = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_GENERIC_SECRET)],
        &[(CKA_VALUE, b"0123456789abcdef")],
        &[(CKA_WRAP, true)],
    ));

    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_KEY_WRAP,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };

    let mut wrapped = [0u8; 64];
    let mut wraplen: CK_ULONG = wrapped.len() as CK_ULONG;
    let ret = fn_wrap_key(
        session,
        &mut mechanism,
        generic_key,
        target_key,
        wrapped.as_mut_ptr(),
        &mut wraplen,
    );
    assert_eq!(ret, CKR_WRAPPING_KEY_TYPE_INCONSISTENT);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_cbc_pad_multipart_length_probe() {
    let mut testtokn =
        TestToken::initialized("test_aes_cbc_pad_multipart_length_probe", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_TOKEN, false), (CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let iv = [0x55u8; 16];
    let mut mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: void_ptr!(iv.as_ptr()),
        ulParameterLen: iv.len() as CK_ULONG,
    };

    for size in 0..=31 {
        let plaintext: Vec<u8> = (0..size).map(|i| (i * 7 + 3) as u8).collect();

        // Multi-shot encryption
        assert_eq!(fn_encrypt_init(session, &mut mechanism, handle), CKR_OK);

        // Probe length for EncryptUpdate
        let mut probed_len: CK_ULONG = 0;
        assert_eq!(
            fn_encrypt_update(
                session,
                plaintext.as_ptr() as *mut u8,
                plaintext.len() as CK_ULONG,
                std::ptr::null_mut(),
                &mut probed_len,
            ),
            CKR_OK
        );

        // Always provide 1-byte buffer on first attempt and handle CKR_BUFFER_TOO_SMALL
        let mut enc_part = vec![0u8; 1];
        let mut enc_part_len: CK_ULONG = 1;
        let ret = fn_encrypt_update(
            session,
            plaintext.as_ptr() as *mut u8,
            plaintext.len() as CK_ULONG,
            enc_part.as_mut_ptr(),
            &mut enc_part_len,
        );
        if ret == CKR_BUFFER_TOO_SMALL {
            enc_part.resize(enc_part_len as usize, 0);
            assert_eq!(
                fn_encrypt_update(
                    session,
                    plaintext.as_ptr() as *mut u8,
                    plaintext.len() as CK_ULONG,
                    enc_part.as_mut_ptr(),
                    &mut enc_part_len,
                ),
                CKR_OK
            );
        } else {
            assert_eq!(ret, CKR_OK);
        }
        enc_part.truncate(enc_part_len as usize);

        // Probe length for EncryptFinal
        let mut probed_len: CK_ULONG = 0;
        assert_eq!(
            fn_encrypt_final(session, std::ptr::null_mut(), &mut probed_len),
            CKR_OK
        );

        // Always provide 1-byte buffer on first attempt and handle CKR_BUFFER_TOO_SMALL
        let mut enc_final = vec![0u8; 1];
        let mut enc_final_len: CK_ULONG = 1;
        let ret = fn_encrypt_final(
            session,
            enc_final.as_mut_ptr(),
            &mut enc_final_len,
        );
        if ret == CKR_BUFFER_TOO_SMALL {
            enc_final.resize(enc_final_len as usize, 0);
            assert_eq!(
                fn_encrypt_final(
                    session,
                    enc_final.as_mut_ptr(),
                    &mut enc_final_len,
                ),
                CKR_OK
            );
        } else {
            assert_eq!(ret, CKR_OK);
        }
        enc_final.truncate(enc_final_len as usize);

        let ciphertext = [enc_part, enc_final].concat();

        // Multi-shot decryption
        assert_eq!(fn_decrypt_init(session, &mut mechanism, handle), CKR_OK);

        // Probe length for DecryptUpdate
        let mut probed_update_len: CK_ULONG = 0;
        assert_eq!(
            fn_decrypt_update(
                session,
                ciphertext.as_ptr() as *mut u8,
                ciphertext.len() as CK_ULONG,
                std::ptr::null_mut(),
                &mut probed_update_len,
            ),
            CKR_OK
        );

        // Always provide 1-byte buffer on first attempt and handle CKR_BUFFER_TOO_SMALL
        let mut dec_part = vec![0u8; 1];
        let mut dec_part_len: CK_ULONG = 1;
        let ret = fn_decrypt_update(
            session,
            ciphertext.as_ptr() as *mut u8,
            ciphertext.len() as CK_ULONG,
            dec_part.as_mut_ptr(),
            &mut dec_part_len,
        );
        if ret == CKR_BUFFER_TOO_SMALL {
            dec_part.resize(dec_part_len as usize, 0);
            assert_eq!(
                fn_decrypt_update(
                    session,
                    ciphertext.as_ptr() as *mut u8,
                    ciphertext.len() as CK_ULONG,
                    dec_part.as_mut_ptr(),
                    &mut dec_part_len,
                ),
                CKR_OK
            );
        } else {
            assert_eq!(ret, CKR_OK);
        }
        dec_part.truncate(dec_part_len as usize);
        assert!(probed_update_len >= dec_part.len() as CK_ULONG);

        // Probe length for DecryptFinal
        let mut probed_final_len: CK_ULONG = 0;
        assert_eq!(
            fn_decrypt_final(
                session,
                std::ptr::null_mut(),
                &mut probed_final_len
            ),
            CKR_OK
        );

        // Always provide 1-byte buffer on first attempt and handle CKR_BUFFER_TOO_SMALL
        let mut dec_final = vec![0u8; 1];
        let mut dec_final_len: CK_ULONG = 1;
        let ret = fn_decrypt_final(
            session,
            dec_final.as_mut_ptr(),
            &mut dec_final_len,
        );
        if ret == CKR_BUFFER_TOO_SMALL {
            dec_final.resize(dec_final_len as usize, 0);
            assert_eq!(
                fn_decrypt_final(
                    session,
                    dec_final.as_mut_ptr(),
                    &mut dec_final_len,
                ),
                CKR_OK
            );
        } else {
            assert_eq!(ret, CKR_OK);
        }
        dec_final.truncate(dec_final_len as usize);

        assert!(
            probed_final_len >= dec_final.len() as CK_ULONG,
            "length query under-reported: probed {} < actual {}",
            probed_final_len,
            dec_final.len()
        );

        let decrypted = [dec_part, dec_final].concat();
        assert_eq!(
            decrypted, plaintext,
            "decrypted data mismatch for size {}",
            size
        );
    }

    testtokn.finalize();
}

/// Regression test: When an AEAD decryption (AES-CCM or AES-GCM) fails authentication
/// (wrong tag, modified ciphertext, or wrong AAD), C_Decrypt and C_DecryptMessage
/// must return CKR_AEAD_DECRYPT_FAILED (not CKR_DEVICE_ERROR), and the output
/// plaintext buffer must be zeroized.
#[test]
#[parallel]
fn test_aes_aead_decrypt_tampered() {
    let mut testtokn =
        TestToken::initialized("test_aes_aead_decrypt_tampered", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32)],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true)],
    ));

    let plaintext = b"0123456789abcdef0123456789abcdef"; // 32 bytes
    let iv = b"123456789012"; // 12 bytes
    let aad = b"16 bytes of aad!"; // 16 bytes
    let tag_len = 16usize;

    for &mech in &[CKM_AES_GCM, CKM_AES_CCM] {
        // --- 1. Classic API (C_Encrypt / C_Decrypt) ---
        let mut gcm_param = CK_GCM_PARAMS {
            pIv: iv.as_ptr() as *mut CK_BYTE,
            ulIvLen: iv.len() as CK_ULONG,
            ulIvBits: (iv.len() * 8) as CK_ULONG,
            pAAD: aad.as_ptr() as *mut CK_BYTE,
            ulAADLen: aad.len() as CK_ULONG,
            ulTagBits: (tag_len * 8) as CK_ULONG,
        };
        let mut ccm_param = CK_CCM_PARAMS {
            ulDataLen: plaintext.len() as CK_ULONG,
            pNonce: iv.as_ptr() as *mut CK_BYTE,
            ulNonceLen: iv.len() as CK_ULONG,
            pAAD: aad.as_ptr() as *mut CK_BYTE,
            ulAADLen: aad.len() as CK_ULONG,
            ulMACLen: tag_len as CK_ULONG,
        };

        let mut mechanism = CK_MECHANISM {
            mechanism: mech,
            pParameter: if mech == CKM_AES_GCM {
                void_ptr!(&mut gcm_param)
            } else {
                void_ptr!(&mut ccm_param)
            },
            ulParameterLen: if mech == CKM_AES_GCM {
                sizeof!(CK_GCM_PARAMS)
            } else {
                sizeof!(CK_CCM_PARAMS)
            },
        };

        let ct = ret_or_panic!(encrypt(session, handle, plaintext, &mechanism));
        assert_eq!(ct.len(), plaintext.len() + tag_len);

        // Normal decrypt recovers plaintext
        let dec = ret_or_panic!(decrypt(session, handle, &ct, &mechanism));
        assert_eq!(dec, plaintext);

        // 1a. Classic: Tampered tag (flip one bit in the tag at the end of ciphertext)
        {
            let mut ct_bad_tag = ct.clone();
            let last = ct_bad_tag.len() - 1;
            ct_bad_tag[last] ^= 0x01;

            let ret = fn_decrypt_init(session, &mut mechanism, handle);
            assert_eq!(ret, CKR_OK);

            let mut dec_len: CK_ULONG = 0;
            let ret = fn_decrypt(
                session,
                ct_bad_tag.as_ptr() as *mut CK_BYTE,
                ct_bad_tag.len() as CK_ULONG,
                std::ptr::null_mut(),
                &mut dec_len,
            );
            assert_eq!(ret, CKR_OK);
            assert!(dec_len as usize >= plaintext.len());

            let mut dec_buf = vec![0xAAu8; dec_len as usize];
            let ret = fn_decrypt(
                session,
                ct_bad_tag.as_ptr() as *mut CK_BYTE,
                ct_bad_tag.len() as CK_ULONG,
                dec_buf.as_mut_ptr(),
                &mut dec_len,
            );
            assert_eq!(ret, CKR_ENCRYPTED_DATA_INVALID);
            assert_eq!(dec_buf, vec![0u8; dec_buf.len()]);

            // Operation must be terminated
            let mut dummy = [0u8; 16];
            let mut dummy_len = dummy.len() as CK_ULONG;
            assert_eq!(
                fn_decrypt_update(
                    session,
                    dummy.as_mut_ptr(),
                    dummy.len() as CK_ULONG,
                    dummy.as_mut_ptr(),
                    &mut dummy_len,
                ),
                CKR_OPERATION_NOT_INITIALIZED
            );
        }

        // 1b. Classic: Tampered AAD
        {
            let mut bad_aad = aad.to_vec();
            bad_aad[0] ^= 0x01;

            let mut bad_gcm_param = CK_GCM_PARAMS {
                pIv: iv.as_ptr() as *mut CK_BYTE,
                ulIvLen: iv.len() as CK_ULONG,
                ulIvBits: (iv.len() * 8) as CK_ULONG,
                pAAD: bad_aad.as_ptr() as *mut CK_BYTE,
                ulAADLen: bad_aad.len() as CK_ULONG,
                ulTagBits: (tag_len * 8) as CK_ULONG,
            };
            let mut bad_ccm_param = CK_CCM_PARAMS {
                ulDataLen: plaintext.len() as CK_ULONG,
                pNonce: iv.as_ptr() as *mut CK_BYTE,
                ulNonceLen: iv.len() as CK_ULONG,
                pAAD: bad_aad.as_ptr() as *mut CK_BYTE,
                ulAADLen: bad_aad.len() as CK_ULONG,
                ulMACLen: tag_len as CK_ULONG,
            };
            let mut bad_mechanism = CK_MECHANISM {
                mechanism: mech,
                pParameter: if mech == CKM_AES_GCM {
                    void_ptr!(&mut bad_gcm_param)
                } else {
                    void_ptr!(&mut bad_ccm_param)
                },
                ulParameterLen: if mech == CKM_AES_GCM {
                    sizeof!(CK_GCM_PARAMS)
                } else {
                    sizeof!(CK_CCM_PARAMS)
                },
            };

            let ret = fn_decrypt_init(session, &mut bad_mechanism, handle);
            assert_eq!(ret, CKR_OK);

            let mut dec_len: CK_ULONG = 0;
            let ret = fn_decrypt(
                session,
                ct.as_ptr() as *mut CK_BYTE,
                ct.len() as CK_ULONG,
                std::ptr::null_mut(),
                &mut dec_len,
            );
            assert_eq!(ret, CKR_OK);

            let mut dec_buf = vec![0xAAu8; dec_len as usize];
            let ret = fn_decrypt(
                session,
                ct.as_ptr() as *mut CK_BYTE,
                ct.len() as CK_ULONG,
                dec_buf.as_mut_ptr(),
                &mut dec_len,
            );
            assert_eq!(ret, CKR_ENCRYPTED_DATA_INVALID);
            assert_eq!(dec_buf, vec![0u8; dec_buf.len()]);
        }

        // 1c. Classic: Tampered ciphertext payload
        {
            let mut ct_bad_payload = ct.clone();
            ct_bad_payload[0] ^= 0x01;

            let ret = fn_decrypt_init(session, &mut mechanism, handle);
            assert_eq!(ret, CKR_OK);

            let mut dec_len: CK_ULONG = 0;
            let ret = fn_decrypt(
                session,
                ct_bad_payload.as_ptr() as *mut CK_BYTE,
                ct_bad_payload.len() as CK_ULONG,
                std::ptr::null_mut(),
                &mut dec_len,
            );
            assert_eq!(ret, CKR_OK);

            let mut dec_buf = vec![0xAAu8; dec_len as usize];
            let ret = fn_decrypt(
                session,
                ct_bad_payload.as_ptr() as *mut CK_BYTE,
                ct_bad_payload.len() as CK_ULONG,
                dec_buf.as_mut_ptr(),
                &mut dec_len,
            );
            assert_eq!(ret, CKR_ENCRYPTED_DATA_INVALID);
            assert_eq!(dec_buf, vec![0u8; dec_buf.len()]);
        }

        // --- 2. Message API (C_MessageEncryptInit / C_EncryptMessage / C_DecryptMessage) ---
        let mut msg_mech = CK_MECHANISM {
            mechanism: mech,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        let ret = fn_message_encrypt_init(session, &mut msg_mech, handle);
        assert_eq!(ret, CKR_OK);

        let mut iv_msg = iv.to_vec();
        let mut tag_msg = [0u8; 16];

        let mut gcm_msg_param = CK_GCM_MESSAGE_PARAMS {
            pIv: iv_msg.as_mut_ptr(),
            ulIvLen: iv_msg.len() as CK_ULONG,
            ulIvFixedBits: 0,
            ivGenerator: CKG_NO_GENERATE,
            pTag: tag_msg.as_mut_ptr(),
            ulTagBits: (tag_len * 8) as CK_ULONG,
        };
        let mut ccm_msg_param = CK_CCM_MESSAGE_PARAMS {
            ulDataLen: plaintext.len() as CK_ULONG,
            pNonce: iv_msg.as_mut_ptr(),
            ulNonceLen: iv_msg.len() as CK_ULONG,
            ulNonceFixedBits: 0,
            nonceGenerator: CKG_NO_GENERATE,
            pMAC: tag_msg.as_mut_ptr(),
            ulMACLen: tag_len as CK_ULONG,
        };

        let (param_ptr, param_size) = if mech == CKM_AES_GCM {
            (
                void_ptr!(&mut gcm_msg_param),
                sizeof!(CK_GCM_MESSAGE_PARAMS),
            )
        } else {
            (
                void_ptr!(&mut ccm_msg_param),
                sizeof!(CK_CCM_MESSAGE_PARAMS),
            )
        };

        let mut ct_msg = vec![0u8; plaintext.len()];
        let mut ct_msg_len = ct_msg.len() as CK_ULONG;
        let ret = fn_encrypt_message(
            session,
            param_ptr,
            param_size,
            byte_ptr!(aad.as_ptr()),
            aad.len() as CK_ULONG,
            plaintext.as_ptr() as *mut CK_BYTE,
            plaintext.len() as CK_ULONG,
            ct_msg.as_mut_ptr(),
            &mut ct_msg_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(ct_msg_len as usize, plaintext.len());
        assert_eq!(fn_message_encrypt_final(session), CKR_OK);

        // Normal message decrypt recovers plaintext
        {
            let ret = fn_message_decrypt_init(session, &mut msg_mech, handle);
            assert_eq!(ret, CKR_OK);

            let mut dec_msg = vec![0u8; plaintext.len()];
            let mut dec_msg_len = dec_msg.len() as CK_ULONG;
            let ret = fn_decrypt_message(
                session,
                param_ptr,
                param_size,
                byte_ptr!(aad.as_ptr()),
                aad.len() as CK_ULONG,
                ct_msg.as_ptr() as *mut CK_BYTE,
                ct_msg.len() as CK_ULONG,
                dec_msg.as_mut_ptr(),
                &mut dec_msg_len,
            );
            assert_eq!(ret, CKR_OK);
            assert_eq!(dec_msg, plaintext);
            assert_eq!(fn_message_decrypt_final(session), CKR_OK);
        }

        // 2a. Message: Tampered tag
        {
            let ret = fn_message_decrypt_init(session, &mut msg_mech, handle);
            assert_eq!(ret, CKR_OK);

            let mut bad_tag = tag_msg;
            bad_tag[15] ^= 0x01;

            let mut bad_gcm_msg = CK_GCM_MESSAGE_PARAMS {
                pIv: iv_msg.as_mut_ptr(),
                ulIvLen: iv_msg.len() as CK_ULONG,
                ulIvFixedBits: 0,
                ivGenerator: CKG_NO_GENERATE,
                pTag: bad_tag.as_mut_ptr(),
                ulTagBits: (tag_len * 8) as CK_ULONG,
            };
            let mut bad_ccm_msg = CK_CCM_MESSAGE_PARAMS {
                ulDataLen: plaintext.len() as CK_ULONG,
                pNonce: iv_msg.as_mut_ptr(),
                ulNonceLen: iv_msg.len() as CK_ULONG,
                ulNonceFixedBits: 0,
                nonceGenerator: CKG_NO_GENERATE,
                pMAC: bad_tag.as_mut_ptr(),
                ulMACLen: tag_len as CK_ULONG,
            };
            let (bad_param_ptr, bad_param_size) = if mech == CKM_AES_GCM {
                (void_ptr!(&mut bad_gcm_msg), sizeof!(CK_GCM_MESSAGE_PARAMS))
            } else {
                (void_ptr!(&mut bad_ccm_msg), sizeof!(CK_CCM_MESSAGE_PARAMS))
            };

            let mut dec_buf = vec![0xAAu8; plaintext.len()];
            let mut dec_len = dec_buf.len() as CK_ULONG;
            let ret = fn_decrypt_message(
                session,
                bad_param_ptr,
                bad_param_size,
                byte_ptr!(aad.as_ptr()),
                aad.len() as CK_ULONG,
                ct_msg.as_ptr() as *mut CK_BYTE,
                ct_msg.len() as CK_ULONG,
                dec_buf.as_mut_ptr(),
                &mut dec_len,
            );
            assert_eq!(ret, CKR_AEAD_DECRYPT_FAILED);
            assert_eq!(dec_buf, vec![0u8; plaintext.len()]);

            // Further message decrypt calls without re-init must fail
            assert_eq!(
                fn_decrypt_message(
                    session,
                    bad_param_ptr,
                    bad_param_size,
                    byte_ptr!(aad.as_ptr()),
                    aad.len() as CK_ULONG,
                    ct_msg.as_ptr() as *mut CK_BYTE,
                    ct_msg.len() as CK_ULONG,
                    dec_buf.as_mut_ptr(),
                    &mut dec_len,
                ),
                CKR_OPERATION_NOT_INITIALIZED
            );
            let _ = fn_message_decrypt_final(session);
        }

        // 2b. Message: Tampered AAD
        {
            let ret = fn_message_decrypt_init(session, &mut msg_mech, handle);
            assert_eq!(ret, CKR_OK);

            let mut bad_aad = aad.to_vec();
            bad_aad[0] ^= 0x01;

            let mut dec_buf = vec![0xAAu8; plaintext.len()];
            let mut dec_len = dec_buf.len() as CK_ULONG;
            let ret = fn_decrypt_message(
                session,
                param_ptr,
                param_size,
                byte_ptr!(bad_aad.as_ptr()),
                bad_aad.len() as CK_ULONG,
                ct_msg.as_ptr() as *mut CK_BYTE,
                ct_msg.len() as CK_ULONG,
                dec_buf.as_mut_ptr(),
                &mut dec_len,
            );
            assert_eq!(ret, CKR_AEAD_DECRYPT_FAILED);
            assert_eq!(dec_buf, vec![0u8; plaintext.len()]);
            let _ = fn_message_decrypt_final(session);
        }

        // 2c. Message: Tampered ciphertext payload
        {
            let ret = fn_message_decrypt_init(session, &mut msg_mech, handle);
            assert_eq!(ret, CKR_OK);

            let mut bad_ct = ct_msg.clone();
            bad_ct[0] ^= 0x01;

            let mut dec_buf = vec![0xAAu8; plaintext.len()];
            let mut dec_len = dec_buf.len() as CK_ULONG;
            let ret = fn_decrypt_message(
                session,
                param_ptr,
                param_size,
                byte_ptr!(aad.as_ptr()),
                aad.len() as CK_ULONG,
                bad_ct.as_ptr() as *mut CK_BYTE,
                bad_ct.len() as CK_ULONG,
                dec_buf.as_mut_ptr(),
                &mut dec_len,
            );
            assert_eq!(ret, CKR_AEAD_DECRYPT_FAILED);
            assert_eq!(dec_buf, vec![0u8; plaintext.len()]);
            let _ = fn_message_decrypt_final(session);
        }
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_key_wrap_multipart_fails() {
    let mut testtokn =
        TestToken::initialized("test_aes_key_wrap_multipart_fails", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32)],
        &[],
        &[
            (CKA_ENCRYPT, true),
            (CKA_DECRYPT, true),
            (CKA_WRAP, true),
            (CKA_UNWRAP, true),
        ],
    ));

    let plaintext = [0x55u8; 32];

    for mech in [
        CKM_AES_KEY_WRAP,
        CKM_AES_KEY_WRAP_KWP,
        CKM_AES_KEY_WRAP_PKCS7,
    ] {
        let mut mechanism = CK_MECHANISM {
            mechanism: mech,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };

        // 1. Calling C_EncryptFinal or C_DecryptFinal directly after Init (without updates) must fail
        assert_eq!(fn_encrypt_init(session, &mut mechanism, handle), CKR_OK);
        let mut out = [0u8; 64];
        let mut out_len: CK_ULONG = out.len() as CK_ULONG;
        assert_eq!(
            fn_encrypt_final(session, out.as_mut_ptr(), &mut out_len),
            CKR_OPERATION_NOT_INITIALIZED
        );

        assert_eq!(fn_decrypt_init(session, &mut mechanism, handle), CKR_OK);
        let mut out_len: CK_ULONG = out.len() as CK_ULONG;
        assert_eq!(
            fn_decrypt_final(session, out.as_mut_ptr(), &mut out_len),
            CKR_OPERATION_NOT_INITIALIZED
        );

        // 2. Multi-part streaming encryption:
        // Since AES KEY WRAP mechanisms are single-shot only, streaming updates must fail.
        // When feeding data in multiple parts via C_EncryptUpdate:
        // The first update call processes the first chunk in a single-shot manner.
        // Any subsequent C_EncryptUpdate call must fail with CKR_OPERATION_NOT_INITIALIZED.
        assert_eq!(fn_encrypt_init(session, &mut mechanism, handle), CKR_OK);
        let half = plaintext.len() / 2;
        let mut enc_buf = [0u8; 64];
        let mut enc_len: CK_ULONG = enc_buf.len() as CK_ULONG;
        let ret = fn_encrypt_update(
            session,
            plaintext.as_ptr() as *mut u8,
            half as CK_ULONG,
            enc_buf.as_mut_ptr(),
            &mut enc_len,
        );
        assert_eq!(ret, CKR_OK);

        // Second update call must fail
        let mut enc_len2: CK_ULONG = enc_buf.len() as CK_ULONG;
        let ret = fn_encrypt_update(
            session,
            plaintext[half..].as_ptr() as *mut u8,
            (plaintext.len() - half) as CK_ULONG,
            enc_buf.as_mut_ptr(),
            &mut enc_len2,
        );
        assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);

        // Once an operation fails, it must be terminated; subsequent C_EncryptFinal must fail
        let ret = fn_encrypt_final(session, enc_buf.as_mut_ptr(), &mut enc_len);
        assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);

        // 3. Multi-part streaming decryption:
        // First get a valid ciphertext using one-shot encryption
        let ct =
            ret_or_panic!(encrypt(session, handle, &plaintext, &mechanism));

        // 3a. Splitting ciphertext into chunks fails
        assert_eq!(fn_decrypt_init(session, &mut mechanism, handle), CKR_OK);
        let ct_half = ct.len() / 2;
        let mut dec_buf = [0u8; 64];
        let mut dec_len: CK_ULONG = dec_buf.len() as CK_ULONG;
        let ret = fn_decrypt_update(
            session,
            ct.as_ptr() as *mut u8,
            ct_half as CK_ULONG,
            dec_buf.as_mut_ptr(),
            &mut dec_len,
        );
        assert!(
            ret == CKR_ENCRYPTED_DATA_LEN_RANGE
                || ret == CKR_ENCRYPTED_DATA_INVALID
        );

        // Once failed, subsequent C_DecryptUpdate and C_DecryptFinal must fail
        let ret = fn_decrypt_update(
            session,
            ct[ct_half..].as_ptr() as *mut u8,
            (ct.len() - ct_half) as CK_ULONG,
            dec_buf.as_mut_ptr(),
            &mut dec_len,
        );
        assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);

        let ret = fn_decrypt_final(session, dec_buf.as_mut_ptr(), &mut dec_len);
        assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);

        // 3b. Calling C_DecryptUpdate a second time after a first update call
        assert_eq!(fn_decrypt_init(session, &mut mechanism, handle), CKR_OK);
        let mut dec_len: CK_ULONG = dec_buf.len() as CK_ULONG;
        let ret = fn_decrypt_update(
            session,
            ct.as_ptr() as *mut u8,
            ct.len() as CK_ULONG,
            dec_buf.as_mut_ptr(),
            &mut dec_len,
        );
        assert_eq!(ret, CKR_OK);
        assert_eq!(&dec_buf[..dec_len as usize], &plaintext);

        // Second update call must fail because key wrap mechanisms are single-shot only
        let ret = fn_decrypt_update(
            session,
            ct.as_ptr() as *mut u8,
            ct.len() as CK_ULONG,
            dec_buf.as_mut_ptr(),
            &mut dec_len,
        );
        assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);

        // Finalizing after failed second update must fail
        let ret = fn_decrypt_final(session, dec_buf.as_mut_ptr(), &mut dec_len);
        assert_eq!(ret, CKR_OPERATION_NOT_INITIALIZED);
    }

    testtokn.finalize();
}

/// OpenSSL does not accept GCM IVs longer than 128 bytes, so such an IV
/// must be refused as an invalid mechanism parameter rather than end up
/// as a device error from the cipher setup.
#[test]
#[parallel]
fn test_aes_gcm_iv_too_long() {
    let mut testtokn = TestToken::initialized("test_aes_gcm_iv_too_long", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32),],
        &[],
        &[(CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let mut iv = [0u8; 129];
    let aad = b"AUTH ME";

    let param = CK_GCM_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvBits: (iv.len() * 8) as CK_ULONG,
        pAAD: aad.as_ptr() as *mut CK_BYTE,
        ulAADLen: aad.len() as CK_ULONG,
        ulTagBits: 128,
    };
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: void_ptr!(&param),
        ulParameterLen: sizeof!(CK_GCM_PARAMS),
    };
    let ret = fn_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);
    let ret = fn_decrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_MECHANISM_PARAM_INVALID);

    /* The message-based API has the same limit */
    let mut mechanism: CK_MECHANISM = CK_MECHANISM {
        mechanism: CKM_AES_GCM,
        pParameter: std::ptr::null_mut(),
        ulParameterLen: 0,
    };
    let ret = fn_message_encrypt_init(session, &mut mechanism, handle);
    assert_eq!(ret, CKR_OK);

    let mut tag = [0u8; 16];
    let mut params = CK_GCM_MESSAGE_PARAMS {
        pIv: iv.as_mut_ptr(),
        ulIvLen: iv.len() as CK_ULONG,
        ulIvFixedBits: 0,
        ivGenerator: CKG_NO_GENERATE,
        pTag: tag.as_mut_ptr(),
        ulTagBits: (tag.len() * 8) as CK_ULONG,
    };
    let ret = fn_encrypt_message_begin(
        session,
        void_ptr!(&mut params),
        sizeof!(CK_GCM_MESSAGE_PARAMS),
        byte_ptr!(aad.as_ptr()),
        aad.len() as CK_ULONG,
    );
    assert_eq!(ret, CKR_ARGUMENTS_BAD);

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_cbc_pad_multipart_decrypt_short_first_part() {
    let mut testtokn = TestToken::initialized(
        "test_aes_cbc_pad_multipart_decrypt_short_first_part",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_TOKEN, false), (CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let iv = [0x55u8; 16];
    let mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CBC_PAD,
        pParameter: void_ptr!(iv.as_ptr()),
        ulParameterLen: iv.len() as CK_ULONG,
    };

    let plaintext: Vec<u8> = (0..40).map(|i| (i * 7 + 3) as u8).collect();
    let ciphertext =
        ret_or_panic!(encrypt(session, handle, &plaintext, &mechanism));

    /* The first part is shorter than a block, so it is held back until
     * the second part completes the block */
    for first in 1..AES_BLOCK_SIZE {
        assert_eq!(
            fn_decrypt_init(
                session,
                &mechanism as *const _ as CK_MECHANISM_PTR,
                handle
            ),
            CKR_OK
        );
        let mut decrypted =
            ret_or_panic!(decrypt_update(session, &ciphertext[..first]));
        decrypted.extend(ret_or_panic!(decrypt_update(
            session,
            &ciphertext[first..]
        )));
        decrypted.extend(ret_or_panic!(decrypt_final(session)));
        assert_eq!(decrypted, plaintext, "first part of {} bytes", first);
    }

    testtokn.finalize();
}

/// The input and the output of an update may be the same location
#[test]
#[parallel]
fn test_aes_update_in_place() {
    let mut testtokn = TestToken::initialized("test_aes_update_in_place", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 32),],
        &[],
        &[(CKA_TOKEN, false), (CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let iv = [0x55u8; 16];
    let ctr = CK_AES_CTR_PARAMS {
        ulCounterBits: 128,
        cb: iv,
    };
    let gcm = CK_GCM_PARAMS {
        pIv: iv.as_ptr() as *mut CK_BYTE,
        ulIvLen: 12,
        ulIvBits: 96,
        pAAD: std::ptr::null_mut(),
        ulAADLen: 0,
        ulTagBits: 128,
    };
    let ccm = CK_CCM_PARAMS {
        ulDataLen: 83,
        pNonce: iv.as_ptr() as *mut CK_BYTE,
        ulNonceLen: 12,
        pAAD: std::ptr::null_mut(),
        ulAADLen: 0,
        ulMACLen: 16,
    };

    for (mech, param, param_len, size) in [
        (CKM_AES_ECB, std::ptr::null_mut(), 0, 80),
        (CKM_AES_CBC, void_ptr!(iv.as_ptr()), sizeof!([u8; 16]), 80),
        (
            CKM_AES_CBC_PAD,
            void_ptr!(iv.as_ptr()),
            sizeof!([u8; 16]),
            83,
        ),
        (CKM_AES_CTR, void_ptr!(&ctr), sizeof!(CK_AES_CTR_PARAMS), 83),
        (CKM_AES_GCM, void_ptr!(&gcm), sizeof!(CK_GCM_PARAMS), 83),
        (CKM_AES_CCM, void_ptr!(&ccm), sizeof!(CK_CCM_PARAMS), 83),
    ] {
        let mut mechanism = CK_MECHANISM {
            mechanism: mech,
            pParameter: param,
            ulParameterLen: param_len,
        };
        let plaintext: Vec<u8> = (0..size).map(|i| (i * 7 + 3) as u8).collect();
        let ciphertext =
            ret_or_panic!(encrypt(session, handle, &plaintext, &mechanism));

        for parts in [&[5usize, 19, 1, 31][..], &[16, 32][..], &[128][..]] {
            let ret = fn_encrypt_init(session, &mut mechanism, handle);
            assert_eq!(ret, CKR_OK);
            let mut enc =
                update_in_place(session, fn_encrypt_update, &plaintext, parts);
            enc.extend(ret_or_panic!(encrypt_final(session)));
            assert_eq!(enc, ciphertext, "{} {:?}", mech, parts);

            let ret = fn_decrypt_init(session, &mut mechanism, handle);
            assert_eq!(ret, CKR_OK);
            let mut dec =
                update_in_place(session, fn_decrypt_update, &ciphertext, parts);
            dec.extend(ret_or_panic!(decrypt_final(session)));
            assert_eq!(dec, plaintext, "{} {:?}", mech, parts);
        }
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_ccm_multipart_decrypt_length_query() {
    let mut testtokn = TestToken::initialized(
        "test_aes_ccm_multipart_decrypt_length_query",
        None,
    );
    let session = testtokn.get_session(true);
    testtokn.login();

    let handle = ret_or_panic!(generate_key(
        session,
        CKM_AES_KEY_GEN,
        std::ptr::null_mut(),
        0,
        &[(CKA_VALUE_LEN, 16),],
        &[],
        &[(CKA_TOKEN, false), (CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let plaintext: Vec<u8> = (0..24).map(|i| (i * 5 + 1) as u8).collect();
    let nonce = [0x33u8; 12];
    let aad = [0x44u8; 8];
    let tag_len = 16usize;
    let mut param = CK_CCM_PARAMS {
        ulDataLen: plaintext.len() as CK_ULONG,
        pNonce: nonce.as_ptr() as *mut CK_BYTE,
        ulNonceLen: nonce.len() as CK_ULONG,
        pAAD: aad.as_ptr() as *mut CK_BYTE,
        ulAADLen: aad.len() as CK_ULONG,
        ulMACLen: tag_len as CK_ULONG,
    };
    let mechanism = CK_MECHANISM {
        mechanism: CKM_AES_CCM,
        pParameter: &mut param as *mut CK_CCM_PARAMS as CK_VOID_PTR,
        ulParameterLen: sizeof!(CK_CCM_PARAMS),
    };

    let ciphertext =
        ret_or_panic!(encrypt(session, handle, &plaintext, &mechanism));
    assert_eq!(ciphertext.len(), plaintext.len() + tag_len);

    /* decrypt_update() wants room for the whole plaintext on every call,
     * so the length query must ask for that much, including when the
     * first part is shorter than the tag */
    for first in [1, 5, tag_len, plaintext.len(), ciphertext.len() - 1] {
        assert_eq!(
            fn_decrypt_init(
                session,
                &mechanism as *const _ as CK_MECHANISM_PTR,
                handle
            ),
            CKR_OK
        );
        let mut decrypted =
            ret_or_panic!(decrypt_update(session, &ciphertext[..first]));
        decrypted.extend(ret_or_panic!(decrypt_update(
            session,
            &ciphertext[first..]
        )));
        decrypted.extend(ret_or_panic!(decrypt_final(session)));
        assert_eq!(decrypted, plaintext, "first part of {} bytes", first);
    }

    testtokn.finalize();
}

#[test]
#[parallel]
fn test_aes_ctr_counter_overflow() {
    let mut testtokn =
        TestToken::initialized("test_aes_ctr_counter_overflow", None);
    let session = testtokn.get_session(true);
    testtokn.login();

    let key_bytes = [0u8; 32];
    let handle = ret_or_panic!(import_object(
        session,
        CKO_SECRET_KEY,
        &[(CKA_KEY_TYPE, CKK_AES)],
        &[(CKA_VALUE, &key_bytes)],
        &[(CKA_TOKEN, false), (CKA_ENCRYPT, true), (CKA_DECRYPT, true),],
    ));

    let top_cb = [0xFFu8; 16];
    let zero_cb = [0x00u8; 16];
    let expected_top_ks =
        hex::decode("acdace8078a32b1a182bfa4987ca1347").unwrap();

    /* 1. ulCounterBits == 128 at FF..FF (1 block left) */
    {
        let param = CK_AES_CTR_PARAMS {
            ulCounterBits: 128,
            cb: top_cb,
        };
        let mut mech = CK_MECHANISM {
            mechanism: CKM_AES_CTR,
            pParameter: void_ptr!(&param),
            ulParameterLen: sizeof!(CK_AES_CTR_PARAMS),
        };

        /* One-shot 16 bytes (1 block) succeeds and round-trips */
        let zeros16 = [0u8; 16];
        let enc = ret_or_panic!(encrypt(session, handle, &zeros16, &mech));
        assert_eq!(enc, expected_top_ks);
        let dec = ret_or_panic!(decrypt(session, handle, &enc, &mech));
        assert_eq!(dec, zeros16);

        /* One-shot 17 bytes and 32 bytes fail on encrypt and decrypt */
        for bad_len in [17usize, 32] {
            let data = vec![0u8; bad_len];
            err_or_panic!(
                encrypt(session, handle, &data, &mech),
                CKR_DATA_LEN_RANGE
            );
            err_or_panic!(
                decrypt(session, handle, &data, &mech),
                CKR_ENCRYPTED_DATA_LEN_RANGE
            );
        }

        /* Multi-part: 16 bytes + final succeeds */
        assert_eq!(fn_encrypt_init(session, &mut mech, handle), CKR_OK);
        let enc_part = ret_or_panic!(encrypt_update(session, &zeros16));
        assert_eq!(enc_part, expected_top_ks);
        let enc_fin = ret_or_panic!(encrypt_final(session));
        assert!(enc_fin.is_empty());

        assert_eq!(fn_decrypt_init(session, &mut mech, handle), CKR_OK);
        let dec_part = ret_or_panic!(decrypt_update(session, &enc_part));
        assert_eq!(dec_part, zeros16);
        let dec_fin = ret_or_panic!(decrypt_final(session));
        assert!(dec_fin.is_empty());

        /* Multi-part: 16 bytes + 1 byte overflows on 2nd update */
        assert_eq!(fn_encrypt_init(session, &mut mech, handle), CKR_OK);
        let _ = ret_or_panic!(encrypt_update(session, &zeros16));
        err_or_panic!(encrypt_update(session, &[0u8; 1]), CKR_DATA_LEN_RANGE);

        assert_eq!(fn_decrypt_init(session, &mut mech, handle), CKR_OK);
        let _ = ret_or_panic!(decrypt_update(session, &enc_part));
        err_or_panic!(
            decrypt_update(session, &[0u8; 1]),
            CKR_ENCRYPTED_DATA_LEN_RANGE
        );

        /* Multi-part partial blocks: 8 + 8 bytes fits in 1 block */
        assert_eq!(fn_encrypt_init(session, &mut mech, handle), CKR_OK);
        let mut enc_split =
            ret_or_panic!(encrypt_update(session, &zeros16[..8]));
        enc_split.extend(ret_or_panic!(encrypt_update(session, &zeros16[8..])));
        enc_split.extend(ret_or_panic!(encrypt_final(session)));
        assert_eq!(enc_split, expected_top_ks);

        assert_eq!(fn_decrypt_init(session, &mut mech, handle), CKR_OK);
        let mut dec_split =
            ret_or_panic!(decrypt_update(session, &enc_split[..8]));
        dec_split
            .extend(ret_or_panic!(decrypt_update(session, &enc_split[8..])));
        dec_split.extend(ret_or_panic!(decrypt_final(session)));
        assert_eq!(dec_split, zeros16);

        /* Multi-part partial blocks: 8 + 9 bytes overflows on 2nd update */
        assert_eq!(fn_encrypt_init(session, &mut mech, handle), CKR_OK);
        let _ = ret_or_panic!(encrypt_update(session, &[0u8; 8]));
        err_or_panic!(encrypt_update(session, &[0u8; 9]), CKR_DATA_LEN_RANGE);

        assert_eq!(fn_decrypt_init(session, &mut mech, handle), CKR_OK);
        let _ = ret_or_panic!(decrypt_update(session, &[0u8; 8]));
        err_or_panic!(
            decrypt_update(session, &[0u8; 9]),
            CKR_ENCRYPTED_DATA_LEN_RANGE
        );

        /* CKR_BUFFER_TOO_SMALL retry must not double-count blocks */
        assert_eq!(fn_encrypt_init(session, &mut mech, handle), CKR_OK);
        let mut short_out = [0u8; 4];
        let mut out_len = short_out.len() as CK_ULONG;
        assert_eq!(
            fn_encrypt_update(
                session,
                zeros16.as_ptr() as *mut u8,
                zeros16.len() as CK_ULONG,
                short_out.as_mut_ptr(),
                &mut out_len,
            ),
            CKR_BUFFER_TOO_SMALL
        );
        assert_eq!(out_len, 16);
        let mut full_out = [0u8; 16];
        assert_eq!(
            fn_encrypt_update(
                session,
                zeros16.as_ptr() as *mut u8,
                zeros16.len() as CK_ULONG,
                full_out.as_mut_ptr(),
                &mut out_len,
            ),
            CKR_OK
        );
        assert_eq!(full_out.as_slice(), expected_top_ks.as_slice());
        let fin = ret_or_panic!(encrypt_final(session));
        assert!(fin.is_empty());

        assert_eq!(fn_decrypt_init(session, &mut mech, handle), CKR_OK);
        let mut out_len = short_out.len() as CK_ULONG;
        assert_eq!(
            fn_decrypt_update(
                session,
                full_out.as_ptr() as *mut u8,
                full_out.len() as CK_ULONG,
                short_out.as_mut_ptr(),
                &mut out_len,
            ),
            CKR_BUFFER_TOO_SMALL
        );
        assert_eq!(out_len, 16);
        let mut dec_out = [0u8; 16];
        assert_eq!(
            fn_decrypt_update(
                session,
                full_out.as_ptr() as *mut u8,
                full_out.len() as CK_ULONG,
                dec_out.as_mut_ptr(),
                &mut out_len,
            ),
            CKR_OK
        );
        assert_eq!(dec_out, zeros16);
        let fin = ret_or_panic!(decrypt_final(session));
        assert!(fin.is_empty());
    }

    /* 2. ulCounterBits == 128 at FF..FE (2 blocks left) and 00..00 (no limit) */
    {
        let mut fe_cb = [0xFFu8; 16];
        fe_cb[15] = 0xFE;
        let param = CK_AES_CTR_PARAMS {
            ulCounterBits: 128,
            cb: fe_cb,
        };
        let mech = CK_MECHANISM {
            mechanism: CKM_AES_CTR,
            pParameter: void_ptr!(&param),
            ulParameterLen: sizeof!(CK_AES_CTR_PARAMS),
        };

        let data32 = [0x42u8; 32];
        let enc = ret_or_panic!(encrypt(session, handle, &data32, &mech));
        let dec = ret_or_panic!(decrypt(session, handle, &enc, &mech));
        assert_eq!(dec, data32);

        let data33 = [0x42u8; 33];
        err_or_panic!(
            encrypt(session, handle, &data33, &mech),
            CKR_DATA_LEN_RANGE
        );
        err_or_panic!(
            decrypt(session, handle, &data33, &mech),
            CKR_ENCRYPTED_DATA_LEN_RANGE
        );

        let zero_param = CK_AES_CTR_PARAMS {
            ulCounterBits: 128,
            cb: zero_cb,
        };
        let zero_mech = CK_MECHANISM {
            mechanism: CKM_AES_CTR,
            pParameter: void_ptr!(&zero_param),
            ulParameterLen: sizeof!(CK_AES_CTR_PARAMS),
        };
        let enc = ret_or_panic!(encrypt(session, handle, &data32, &zero_mech));
        let dec = ret_or_panic!(decrypt(session, handle, &enc, &zero_mech));
        assert_eq!(dec, data32);

        /* Multi-part streaming with zero counter (unlimited) across partial blocks */
        let mut stream_mech = zero_mech;
        assert_eq!(fn_encrypt_init(session, &mut stream_mech, handle), CKR_OK);
        let mut enc_stream =
            ret_or_panic!(encrypt_update(session, &data32[..10]));
        enc_stream
            .extend(ret_or_panic!(encrypt_update(session, &data32[10..25])));
        enc_stream
            .extend(ret_or_panic!(encrypt_update(session, &data32[25..])));
        enc_stream.extend(ret_or_panic!(encrypt_final(session)));
        assert_eq!(enc_stream, enc);

        assert_eq!(fn_decrypt_init(session, &mut stream_mech, handle), CKR_OK);
        let mut dec_stream =
            ret_or_panic!(decrypt_update(session, &enc_stream[..10]));
        dec_stream.extend(ret_or_panic!(decrypt_update(
            session,
            &enc_stream[10..25]
        )));
        dec_stream
            .extend(ret_or_panic!(decrypt_update(session, &enc_stream[25..])));
        dec_stream.extend(ret_or_panic!(decrypt_final(session)));
        assert_eq!(dec_stream, data32);
    }

    /* 3. Non-byte-aligned ulCounterBits (11 and 12 bits) */
    for (bits, hi_byte) in [(11 as CK_ULONG, 0x07u8), (12 as CK_ULONG, 0x0Fu8)]
    {
        /* Max counter value (1 block remaining), with upper nonce bits set */
        let mut cb = [0xFFu8; 16];
        cb[14] = 0xF0 | hi_byte;
        cb[15] = 0xFF;
        let param = CK_AES_CTR_PARAMS {
            ulCounterBits: bits,
            cb,
        };
        let mech = CK_MECHANISM {
            mechanism: CKM_AES_CTR,
            pParameter: void_ptr!(&param),
            ulParameterLen: sizeof!(CK_AES_CTR_PARAMS),
        };

        let data16 = [0x5Au8; 16];
        let enc = ret_or_panic!(encrypt(session, handle, &data16, &mech));
        let dec = ret_or_panic!(decrypt(session, handle, &enc, &mech));
        assert_eq!(dec, data16);

        let data17 = [0x5Au8; 17];
        err_or_panic!(
            encrypt(session, handle, &data17, &mech),
            CKR_DATA_LEN_RANGE
        );
        err_or_panic!(
            decrypt(session, handle, &data17, &mech),
            CKR_ENCRYPTED_DATA_LEN_RANGE
        );
    }

    /* 4. Invalid ulCounterBits (0 and 129) */
    for bad_bits in [0 as CK_ULONG, 129 as CK_ULONG] {
        let param = CK_AES_CTR_PARAMS {
            ulCounterBits: bad_bits,
            cb: zero_cb,
        };
        let mut mech = CK_MECHANISM {
            mechanism: CKM_AES_CTR,
            pParameter: void_ptr!(&param),
            ulParameterLen: sizeof!(CK_AES_CTR_PARAMS),
        };
        assert_eq!(
            fn_encrypt_init(session, &mut mech, handle),
            CKR_MECHANISM_PARAM_INVALID
        );
        assert_eq!(
            fn_decrypt_init(session, &mut mech, handle),
            CKR_MECHANISM_PARAM_INVALID
        );
    }

    testtokn.finalize();
}
