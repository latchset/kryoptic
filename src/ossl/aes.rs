// Copyright 2024 Simo Sorce
// See LICENSE.txt file for terms

//! This module implements access to the OpenSSL implementation of AES

use crate::aes::*;
use crate::error;
use crate::error::Result;
use crate::get_random_data;
use crate::mechanism::*;
use crate::misc::{
    bytes_to_slice, bytes_to_slice_mut, input_apart_from, void_ptr, zeromem,
    SecVec,
};
use crate::object::Object;
use crate::ossl::common::osslctx;
use crate::pkcs11::*;
use crate::session::OpIntState;

use constant_time_eq::constant_time_eq;
use ossl::cipher::{AeadParams, AesCtsMode, AesSize, EncAlg, OsslCipher};
use ossl::mac::{MacAlg, OsslMac};
use ossl::OsslSecret;

#[cfg(feature = "fips")]
use crate::fips::FipsApproval;

/// Maximum buffer size for accumulating data in CCM mode (1 MiB).
const MAX_CCM_BUF: usize = 1 << 20; /* 1MiB */
/// Minimum number of bits required for random IV generation.
const MIN_RANDOM_IV_BITS: usize = 64;
/// Maximum GCM IV length in bytes accepted by OpenSSL (1024 bits).
const MAX_GCM_IV_LEN: CK_ULONG = 128;

const AES_KW_SEMIBLOCK: usize = AES_BLOCK_SIZE / 2;
// 32-bit target compatible max
const MAX_AES_KW_DATA: usize = u32::MAX as usize - AES_BLOCK_SIZE;

/// Extracts the raw key bytes from a PKCS#11 `Object` into an `AesKey`.
/// Validates the key length.
fn object_to_raw_key(key: &Object) -> Result<OsslSecret> {
    let val = key.get_attr_as_bytes(CKA_VALUE)?;
    check_key_len(val.len())?;
    Ok(OsslSecret::from_slice(&val))
}

/// AES Initialization Vector Object
///
/// Defines the characteristics of the IV to be used in the AES operation
/// it is referenced from. Size, generation method, counter, etc..
#[derive(Debug)]
struct AesIvData {
    /// The IV buffer. May hold the initial value or be updated by a generator.
    buf: SecVec,
    /// Number of fixed bits at the start of the IV (for counter modes).
    fixedbits: usize,
    /// IV generation method (e.g., `CKG_GENERATE_COUNTER`).
    generator: CK_GENERATOR_FUNCTION,
    /// Current counter value (if applicable).
    counter: u64,
    /// Maximum counter value before wrapping/error (if applicable).
    maxcount: u64,
}

impl AesIvData {
    /// Returns an empty IV container
    fn none() -> Result<AesIvData> {
        Ok(AesIvData {
            buf: SecVec::new(),
            fixedbits: 0,
            generator: CKG_NO_GENERATE,
            counter: 0,
            maxcount: 0,
        })
    }

    /// Returns an IV container with the specified IV
    fn simple(iv: SecVec) -> Result<AesIvData> {
        Ok(AesIvData {
            buf: iv,
            fixedbits: 0,
            generator: CKG_NO_GENERATE,
            counter: 0,
            maxcount: 0,
        })
    }
}

/// AES Parameters Object
///
/// Defines the parameters used for the associated AES operation. Holds
/// the IV definitions, maximum number of blocks that can be encrypted,
/// whether Cipher stealing mode is on. As well as data length, Additional
/// Authenticated Data and the Tag length for authenticated modes.
#[derive(Debug)]
struct AesParams {
    /// Initialization Vector data and generation parameters.
    iv: AesIvData,
    /// Maximum number of blocks allowed for CTR mode before counter wraps.
    maxblocks: u128,
    /// Cipher Text Stealing mode (0=off, 1=CS1, 2=CS2, 3=CS3).
    ctsmode: u8,
    /// Expected total data length for CCM mode.
    datalen: usize,
    /// Additional Authenticated Data (AAD) for AEAD modes (GCM, CCM).
    aad: SecVec,
    /// Expected tag length for AEAD modes (GCM, CCM).
    taglen: usize,
}

/// The Generic AES Operation data structure
///
/// Provides access to all the low level encryption/decryption/etc functions
/// required to implement the AES cryptosystem
#[derive(Debug)]
pub struct AesOperation {
    /// The specific AES mechanism being used (e.g., CKM_AES_CBC_PAD).
    mech: CK_MECHANISM_TYPE,
    /// The operation type flags (CKF_ENCRYPT, CKF_DECRYPT, etc.).
    op: CK_FLAGS,
    /// The wrapped AES key being used.
    key: OsslSecret,
    /// Parameters specific to the current operation (IV, AAD, etc.).
    params: AesParams,
    /// Enum indicating the internal operation state.
    state: OpIntState,
    /// The underlying ossl cipher context.
    ctx: Option<OsslCipher>,
    /// Internal buffer for handling partial blocks or accumulating data.
    buffer: SecVec,
    /// Counter for blocks processed (used for CTR mode limits).
    blockctr: u128,
    /// Partial block byte offset within the current CTR block (0..AES_BLOCK_SIZE).
    ctr_rem: u8,
    /// Option to report fips indicator status
    #[cfg(feature = "fips")]
    fips_approval: FipsApproval,
}

#[cfg(feature = "fips")]
const IMPL_MECHS_LEN: usize = 11;
#[cfg(not(feature = "fips"))]
const IMPL_MECHS_LEN: usize = 15;

impl AesOperation {
    pub const IMPL_MECHS: [CK_MECHANISM_TYPE; IMPL_MECHS_LEN] = [
        CKM_AES_KEY_GEN,
        CKM_AES_ECB,
        CKM_AES_CBC,
        CKM_AES_CBC_PAD,
        CKM_AES_CTR,
        CKM_AES_CTS,
        CKM_AES_KEY_WRAP,
        CKM_AES_KEY_WRAP_KWP,
        CKM_AES_KEY_WRAP_PKCS7,
        CKM_AES_GCM,
        CKM_AES_CCM,
        #[cfg(not(feature = "fips"))]
        CKM_AES_OFB,
        #[cfg(not(feature = "fips"))]
        CKM_AES_CFB128,
        #[cfg(not(feature = "fips"))]
        CKM_AES_CFB1,
        #[cfg(not(feature = "fips"))]
        CKM_AES_CFB8,
        /* OpenSSL does not implement AES CFB-64 */
    ];

    /// Parses the PKCS#11 mechanism parameters (`CK_MECHANISM`) and initializes
    /// an `AesParams` struct based on the specific AES mechanism type.
    fn init_params(mech: &CK_MECHANISM) -> Result<AesParams> {
        match mech.mechanism {
            CKM_AES_CCM => {
                let params = mech.get_parameters::<CK_CCM_PARAMS>()?;
                if params.ulNonceLen < 7 || params.ulNonceLen > 13 {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                let l = 15 - params.ulNonceLen;
                /* l can be as large as 8 (nonceLen == 7), and CK_ULONG's
                 * width varies by platform (32 bits on i686, 64 on
                 * x86_64/aarch64/...), so a plain `1 << (8 * l)` can shift
                 * out of range. checked_shl()'s contract is exactly "None
                 * if the shift amount is >= the type's own bit width",
                 * which is precisely "no representable cap, i.e. every
                 * CK_ULONG value fits" -- correct on any width without
                 * needing to reason about any other type. */
                let max_data_len: CK_ULONG = (1 as CK_ULONG)
                    .checked_shl(8 * l as u32)
                    .unwrap_or(CK_ULONG::MAX);
                /* ulDataLen == 0 (an AAD-only message, authenticating no payload) is
                 * spec-legal per NIST SP 800-38C and not rejected here. */
                if params.ulDataLen > max_data_len
                    || params.ulDataLen > (CK_ULONG::MAX - params.ulMACLen)
                {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                if params.ulAADLen > CK_ULONG::try_from(u32::MAX - 1)? {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                match params.ulMACLen {
                    4 | 6 | 8 | 10 | 12 | 14 | 16 => (),
                    _ => return Err(CKR_MECHANISM_PARAM_INVALID)?,
                }
                Ok(AesParams {
                    iv: AesIvData::simple(
                        SecVec::from_raw_bytes(
                            params.pNonce,
                            params.ulNonceLen,
                        )
                        .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                    )?,
                    maxblocks: 0,
                    ctsmode: 0,
                    datalen: usize::try_from(params.ulDataLen)
                        .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                    aad: SecVec::from_raw_bytes(params.pAAD, params.ulAADLen)
                        .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                    taglen: usize::try_from(params.ulMACLen)
                        .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                })
            }
            CKM_AES_GCM => {
                let params = mech.get_parameters::<CK_GCM_PARAMS>()?;
                if params.ulIvLen == 0
                    || params.ulIvLen > CK_ULONG::try_from(u32::MAX)?
                {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                if params.ulAADLen > CK_ULONG::try_from(u32::MAX)? {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                if params.ulTagBits > 128 {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                // The PKCS#11 specification allows 0-length tags, but OpenSSL
                // does not so we restrict the params to sensible values only
                if params.ulTagBits < 8 {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                // OpenSSL does not accept IVs longer than MAX_GCM_IV_LEN
                if params.ulIvLen < 1
                    || params.ulIvLen > MAX_GCM_IV_LEN
                    || params.pIv == std::ptr::null_mut()
                {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                let tagbits = usize::try_from(params.ulTagBits)
                    .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?;
                Ok(AesParams {
                    iv: AesIvData::simple(
                        SecVec::from_raw_bytes(params.pIv, params.ulIvLen)
                            .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                    )?,
                    maxblocks: 0,
                    ctsmode: 0,
                    datalen: 0,
                    aad: SecVec::from_raw_bytes(params.pAAD, params.ulAADLen)
                        .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                    taglen: (tagbits + 7) / 8,
                })
            }
            CKM_AES_CTR => {
                let params = mech.get_parameters::<CK_AES_CTR_PARAMS>()?;
                let iv = params.cb.to_vec();
                let ctrbits = usize::try_from(params.ulCounterBits)
                    .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?;
                if ctrbits == 0 || ctrbits > (AES_BLOCK_SIZE * 8) {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                /* Per PKCS#11 (v2.40/v3.0 Section 2.1.7 CKM_AES_CTR), if the
                 * counter increments past its maximum value (all counter bits
                 * become 0), the counter has overflowed and operations must
                 * return CKR_DATA_LEN_RANGE (or CKR_ENCRYPTED_DATA_LEN_RANGE).
                 * Wrapping within the counter bit space is explicitly forbidden.
                 * OpenSSL CTR mode treats the entire 128-bit block as a single
                 * big-endian counter unconditionally, incrementing into the nonce
                 * for ctrbits < 128 and wrapping FF..FF to 00..00 for ctrbits == 128.
                 * We therefore compute the maximum number of blocks that can be
                 * processed before overflow and enforce this limit to comply with
                 * the PKCS#11 specification. */
                let counter = u128::from_be_bytes(params.cb);
                let maxblocks = if ctrbits == (AES_BLOCK_SIZE * 8) {
                    /* 2^128 - counter; wraps to 0 iff counter == 0,
                     * which means 2^128 blocks (effectively no limit). */
                    (!counter).wrapping_add(1)
                } else {
                    let mask = (1u128 << ctrbits) - 1;
                    (1u128 << ctrbits) - (counter & mask)
                };

                Ok(AesParams {
                    iv: AesIvData::simple(iv.into())?,
                    maxblocks: maxblocks,
                    ctsmode: 0,
                    datalen: 0,
                    aad: SecVec::new(),
                    taglen: 0,
                })
            }
            CKM_AES_CTS | CKM_AES_CBC | CKM_AES_CBC_PAD => {
                if mech.ulParameterLen != CK_ULONG::try_from(AES_BLOCK_SIZE)? {
                    return Err(CKR_ARGUMENTS_BAD)?;
                }
                let mut ctsmode = 0u8;
                if mech.mechanism == CKM_AES_CTS {
                    ctsmode = 1u8;
                }
                Ok(AesParams {
                    iv: AesIvData::simple(
                        SecVec::from_raw_bytes(
                            mech.pParameter,
                            mech.ulParameterLen,
                        )
                        .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                    )?,
                    maxblocks: 0,
                    ctsmode: ctsmode,
                    datalen: 0,
                    aad: SecVec::new(),
                    taglen: 0,
                })
            }
            CKM_AES_ECB => Ok(AesParams {
                iv: AesIvData::none()?,
                maxblocks: 0,
                ctsmode: 0,
                datalen: 0,
                aad: SecVec::new(),
                taglen: 0,
            }),
            #[cfg(not(feature = "fips"))]
            CKM_AES_CFB8 | CKM_AES_CFB1 | CKM_AES_CFB128 | CKM_AES_OFB => {
                if mech.ulParameterLen != CK_ULONG::try_from(AES_BLOCK_SIZE)? {
                    return Err(CKR_ARGUMENTS_BAD)?;
                }
                Ok(AesParams {
                    iv: AesIvData::simple(
                        SecVec::from_raw_bytes(
                            mech.pParameter,
                            mech.ulParameterLen,
                        )
                        .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                    )?,
                    maxblocks: 0,
                    ctsmode: 0,
                    datalen: 0,
                    aad: SecVec::new(),
                    taglen: 0,
                })
            }
            CKM_AES_KEY_WRAP | CKM_AES_KEY_WRAP_PKCS7 => {
                let iv = match mech.ulParameterLen {
                    0 => AesIvData::none()?,
                    8 => AesIvData::simple(
                        SecVec::from_raw_bytes(
                            mech.pParameter,
                            mech.ulParameterLen,
                        )
                        .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                    )?,
                    _ => return Err(CKR_ARGUMENTS_BAD)?,
                };
                Ok(AesParams {
                    iv: iv,
                    maxblocks: 0,
                    ctsmode: 0,
                    datalen: 0,
                    aad: SecVec::new(),
                    taglen: 0,
                })
            }
            CKM_AES_KEY_WRAP_KWP => {
                let iv = match mech.ulParameterLen {
                    0 => AesIvData::none()?,
                    4 => AesIvData::simple(
                        SecVec::from_raw_bytes(
                            mech.pParameter,
                            mech.ulParameterLen,
                        )
                        .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                    )?,
                    _ => return Err(CKR_ARGUMENTS_BAD)?,
                };
                Ok(AesParams {
                    iv: iv,
                    maxblocks: 0,
                    ctsmode: 0,
                    datalen: 0,
                    aad: SecVec::new(),
                    taglen: 0,
                })
            }
            /* MessageEncrypt/Decrypt uses this at init */
            CK_UNAVAILABLE_INFORMATION => {
                if mech.pParameter != std::ptr::null_mut()
                    || mech.ulParameterLen != 0
                {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                Ok(AesParams {
                    iv: AesIvData::none()?,
                    maxblocks: 0,
                    ctsmode: 0,
                    datalen: 0,
                    aad: SecVec::new(),
                    taglen: 0,
                })
            }
            _ => Err(CKR_MECHANISM_INVALID)?,
        }
    }

    /// Helper function to get the correct EncAlg from the provided
    /// AES mechanism type.
    fn get_cipher(
        mech: CK_MECHANISM_TYPE,
        params: &AesParams,
        keylen: usize,
    ) -> Result<EncAlg> {
        let size = match keylen {
            16 => AesSize::Aes128,
            24 => AesSize::Aes192,
            32 => AesSize::Aes256,
            _ => return Err(CKR_KEY_INDIGESTIBLE)?,
        };
        Ok(match mech {
            CKM_AES_CCM => EncAlg::AesCcm(size),
            CKM_AES_GCM => EncAlg::AesGcm(size),
            CKM_AES_CTS => match params.ctsmode {
                1 => EncAlg::AesCts(size, AesCtsMode::CtsModeCS1),
                2 => EncAlg::AesCts(size, AesCtsMode::CtsModeCS2),
                3 => EncAlg::AesCts(size, AesCtsMode::CtsModeCS3),
                _ => return Err(CKR_GENERAL_ERROR)?,
            },
            CKM_AES_CTR => EncAlg::AesCtr(size),
            CKM_AES_CBC | CKM_AES_CBC_PAD => EncAlg::AesCbc(size),
            CKM_AES_ECB => EncAlg::AesEcb(size),
            #[cfg(not(feature = "fips"))]
            CKM_AES_CFB8 => EncAlg::AesCfb8(size),
            #[cfg(not(feature = "fips"))]
            CKM_AES_CFB1 => EncAlg::AesCfb1(size),
            #[cfg(not(feature = "fips"))]
            CKM_AES_CFB128 => EncAlg::AesCfb128(size),
            #[cfg(not(feature = "fips"))]
            CKM_AES_OFB => EncAlg::AesOfb(size),
            CKM_AES_KEY_WRAP | CKM_AES_KEY_WRAP_PKCS7 => EncAlg::AesWrap(size),
            CKM_AES_KEY_WRAP_KWP => EncAlg::AesWrapPad(size),
            _ => return Err(CKR_MECHANISM_INVALID)?,
        })
    }

    /// Helper function that generate IVs according to the parameters
    /// stored in the object.
    ///
    /// Each call returns the next IV and updates counters or any other
    /// data in the operation object as needed.
    fn generate_iv(params: &mut AesParams) -> Result<()> {
        let genbits = params.iv.buf.len() * 8 - params.iv.fixedbits;
        if params.iv.counter == 0 {
            params.iv.maxcount = if genbits >= 64 {
                u64::MAX
            } else {
                1u64 << genbits
            }
        }

        if params.iv.counter >= params.iv.maxcount {
            return Err(CKR_DATA_LEN_RANGE)?;
        }

        let mut genidx = params.iv.fixedbits / 8;
        let bits = genbits % 8;
        let mask = if bits == 0 { 0xff } else { (1u8 << bits) - 1 };
        let genbytes = (genbits + 7) / 8;

        match params.iv.generator {
            CKG_GENERATE | CKG_GENERATE_COUNTER => {
                let cntbuf = params.iv.counter.to_be_bytes();
                params.iv.buf[genidx] &= !mask;
                if genbytes > cntbuf.len() {
                    genidx += 1;
                    let cntidx = params.iv.buf.len() - cntbuf.len();
                    params.iv.buf[genidx..cntidx].fill(0);
                    params.iv.buf[cntidx..].copy_from_slice(&cntbuf);
                } else {
                    let cntidx = cntbuf.len() - genbytes;
                    params.iv.buf[genidx] |= cntbuf[cntidx] & mask;
                    params.iv.buf[(genidx + 1)..]
                        .copy_from_slice(&cntbuf[(cntidx + 1)..]);
                }
            }
            CKG_GENERATE_COUNTER_XOR => {
                let cntbuf = params.iv.counter.to_be_bytes();
                if genbytes > cntbuf.len() {
                    let cntidx = params.iv.buf.len() - cntbuf.len();
                    params.iv.buf[cntidx..]
                        .iter_mut()
                        .zip(cntbuf.iter())
                        .for_each(|(iv, cn)| *iv ^= *cn);
                } else {
                    let cntidx = cntbuf.len() - genbytes;
                    params.iv.buf[genidx] ^= cntbuf[cntidx] & mask;
                    params.iv.buf[(genidx + 1)..]
                        .iter_mut()
                        .zip(cntbuf[(cntidx + 1)..].iter())
                        .for_each(|(iv, cn)| *iv ^= *cn);
                }
            }
            CKG_GENERATE_RANDOM => {
                let mut genbuf = vec![0u8; (genbits + 7) / 8];
                get_random_data(&mut genbuf)?;
                params.iv.buf[genidx] ^= genbuf[0] & mask;
                params.iv.buf[(genidx + 1)..].copy_from_slice(&genbuf[1..]);
            }
            _ => return Err(CKR_GENERAL_ERROR)?,
        }

        params.iv.counter += 1;
        Ok(())
    }

    /// Encryption/Decryption Initialization helper
    ///
    /// Sets up all the required context or parameters setting to direct
    /// the underlying OpenSSL crypto library, based on the configured
    /// mechanism and all the parameters stored on the object.
    fn cipher_initialize(
        mech: CK_MECHANISM_TYPE,
        params: &mut AesParams,
        key: &[u8],
        enc: bool,
    ) -> Result<OsslCipher> {
        /* Generates IV for some AEAD modes */
        if params.iv.generator != CKG_NO_GENERATE {
            Self::generate_iv(params)?;
        }

        let mut ctx = OsslCipher::new(
            osslctx(),
            Self::get_cipher(mech, params, key.len())?,
            enc,
            OsslSecret::from_slice(key),
            if params.iv.buf.len() > 0 {
                Some(params.iv.buf.to_vec())
            } else {
                None
            },
            match mech {
                CKM_AES_CCM | CKM_AES_GCM => Some(AeadParams::new(
                    if params.aad.len() > 0 {
                        Some(params.aad.to_vec())
                    } else {
                        None
                    },
                    params.taglen,
                    params.datalen,
                )),
                _ => None,
            },
        )?;

        /* OpenSSL defaults to padding on, so we need to turn it explicitly
         * off for mechanisms that do not use it because PKCS#11 does not
         * implicitly provide padding. */
        match mech {
            CKM_AES_ECB | CKM_AES_CBC => ctx.set_padding(false)?,
            CKM_AES_CBC_PAD => ctx.set_padding(true)?,
            _ => (),
        }

        Ok(ctx)
    }

    /// Encryption/Decryption Operation initialization helper
    fn cipher_new(
        mech: &CK_MECHANISM,
        key: &Object,
        op_flag: CK_FLAGS,
    ) -> Result<AesOperation> {
        #[cfg(feature = "fips")]
        let mut fips_approval = FipsApproval::init();

        let mut params = Self::init_params(mech)?;
        let aeskey = object_to_raw_key(key)?;

        #[cfg(feature = "fips")]
        fips_approval.clear();

        let enc = match op_flag {
            CKF_ENCRYPT | CKF_WRAP | CKF_MESSAGE_ENCRYPT => true,
            _ => false,
        };
        let ctx =
            Self::cipher_initialize(mech.mechanism, &mut params, &aeskey, enc)?;

        #[cfg(feature = "fips")]
        fips_approval.update();

        #[allow(unused_mut)]
        let mut op = AesOperation {
            mech: mech.mechanism,
            op: op_flag,
            key: aeskey,
            params: params,
            state: OpIntState::Initialized,
            ctx: Some(ctx),
            buffer: SecVec::new(),
            blockctr: 0,
            ctr_rem: 0,
            #[cfg(feature = "fips")]
            fips_approval: fips_approval,
        };

        #[cfg(feature = "fips")]
        if op.mech == CKM_AES_GCM || op.mech == CKM_AES_CCM {
            op.fips_approval_aead()?;
        }

        Ok(op)
    }

    /// Instantiates a new Encryption AES Operation
    pub fn encrypt_new(
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<AesOperation> {
        Self::cipher_new(mech, key, CKF_ENCRYPT)
    }

    /// Instantiates a new Decryption AES Operation
    pub fn decrypt_new(
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<AesOperation> {
        Self::cipher_new(mech, key, CKF_DECRYPT)
    }

    /// Instantiates a new AES Key-Wrap Operation
    pub(crate) fn wrap(
        mech: &CK_MECHANISM,
        wrapping_key: &Object,
        mut keydata: SecVec,
        output: &mut [u8],
    ) -> Result<usize> {
        let mut op = Self::cipher_new(mech, wrapping_key, CKF_WRAP)?;

        match mech.mechanism {
            CKM_AES_CBC | CKM_AES_ECB => {
                /* non-padding block modes needs 0 padding for the input */
                let pad = keydata.len() % AES_BLOCK_SIZE;
                if pad != 0 {
                    keydata.resize(keydata.len() + AES_BLOCK_SIZE - pad, 0);
                }
            }
            CKM_AES_CCM => {
                /* Check the data length in CCM matches the provided data -- this is one-shot
                 * operation only */
                if op.params.datalen != keydata.len() {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
            }
            CKM_AES_KEY_WRAP => {
                let mut pad =
                    AES_KW_SEMIBLOCK - (keydata.len() % AES_KW_SEMIBLOCK);
                if pad == AES_KW_SEMIBLOCK {
                    pad = 0;
                }
                if keydata.len() <= AES_KW_SEMIBLOCK {
                    pad += AES_KW_SEMIBLOCK;
                }
                if pad > 0 {
                    keydata.resize(keydata.len() + pad, 0);
                }
            }
            _ => (),
        }

        let needed_len = op.encryption_len(keydata.len(), true)?;
        if output.len() == 0 {
            return Ok(needed_len);
        }
        if output.len() < needed_len {
            return Err(error::Error::buf_too_small(needed_len));
        }

        op.encrypt(&keydata, output)
    }

    /// Instantiates a new AES Key-Unwrap Operation
    pub(crate) fn unwrap(
        mech: &CK_MECHANISM,
        wrapping_key: &Object,
        data: &[u8],
    ) -> Result<SecVec> {
        let mut op = Self::cipher_new(mech, wrapping_key, CKF_UNWRAP)?;
        let mut result = SecVec::sized(data.len());
        let outlen = match op.decrypt(data, &mut result) {
            Ok(n) => n,
            Err(e) => match e.rv() {
                CKR_ENCRYPTED_DATA_LEN_RANGE => {
                    return Err(CKR_WRAPPED_KEY_LEN_RANGE)?
                }
                CKR_ENCRYPTED_DATA_INVALID => {
                    return Err(CKR_WRAPPED_KEY_INVALID)?
                }
                _ => return Err(e),
            },
        };
        result.reduce(outlen)?;
        Ok(result)
    }

    /// Internal helper for dealing with fatal errors
    fn op_err(&mut self, err: CK_RV) -> error::Error {
        self.state = OpIntState::Finalized;
        error::Error::ck_rv(err)
    }

    /// Checks whether processing `len` additional bytes in CTR mode would
    /// overflow the counter. Returns the updated `(blockctr, ctr_rem)` if
    /// within limits, or `None` if it would overflow.
    fn ctr_next_pos(&self, len: usize) -> Option<(u128, u8)> {
        let total_rem = u128::from(self.ctr_rem) + (len as u128);
        let add_blocks = total_rem / (AES_BLOCK_SIZE as u128);
        let new_rem = (total_rem % (AES_BLOCK_SIZE as u128)) as u8;
        let new_blocks = self.blockctr.checked_add(add_blocks)?;
        if self.params.maxblocks != 0 {
            let used_blocks =
                new_blocks.checked_add(u128::from(new_rem > 0))?;
            if used_blocks > self.params.maxblocks {
                return None;
            }
        }
        Some((new_blocks, new_rem))
    }

    /// Helper to set parameters for message based operations
    ///
    /// Returns a pointer to the IV/Nonce buffer provided by the application
    fn init_msg_params(
        &mut self,
        parameter: CK_VOID_PTR,
        parameter_len: CK_ULONG,
        aad: &[u8],
    ) -> Result<CK_BYTE_PTR> {
        #[cfg(feature = "fips")]
        {
            zeromem(&mut self.params.iv.buf);
            zeromem(&mut self.params.aad);
        }
        match self.mech {
            CKM_AES_CCM => {
                let params = cast_params::<CK_CCM_MESSAGE_PARAMS>(
                    parameter,
                    parameter_len,
                )?;
                if params.ulNonceLen < 7 || params.ulNonceLen > 13 {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                let l = 15 - params.ulNonceLen;
                /* l can be as large as 8 (nonceLen == 7), and CK_ULONG's
                 * width varies by platform (32 bits on i686, 64 on
                 * x86_64/aarch64/...), so a plain `1 << (8 * l)` can shift
                 * out of range. checked_shl()'s contract is exactly "None
                 * if the shift amount is >= the type's own bit width",
                 * which is precisely "no representable cap, i.e. every
                 * CK_ULONG value fits" -- correct on any width without
                 * needing to reason about any other type. */
                let max_data_len: CK_ULONG = (1 as CK_ULONG)
                    .checked_shl(8 * l as u32)
                    .unwrap_or(CK_ULONG::MAX);
                /* ulDataLen == 0 (an AAD-only message, authenticating no payload) is
                 * spec-legal per NIST SP 800-38C and not rejected here. */
                if params.ulDataLen > max_data_len
                    || params.ulDataLen > (CK_ULONG::MAX - params.ulMACLen)
                {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                if aad.len() > usize::try_from(u32::MAX - 1)? {
                    return Err(CKR_ARGUMENTS_BAD)?;
                }
                match params.ulMACLen {
                    4 | 6 | 8 | 10 | 12 | 14 | 16 => (),
                    _ => return Err(CKR_ARGUMENTS_BAD)?,
                }
                if params.pNonce == std::ptr::null_mut() {
                    return Err(CKR_ARGUMENTS_BAD)?;
                }
                let noncelen = usize::try_from(params.ulNonceLen)
                    .map_err(|_| CKR_ARGUMENTS_BAD)?;
                if self.op == CKF_MESSAGE_ENCRYPT {
                    if params.ulNonceFixedBits > params.ulNonceLen * 8 {
                        return Err(CKR_ARGUMENTS_BAD)?;
                    }
                    let noncefixedbits =
                        usize::try_from(params.ulNonceFixedBits)
                            .map_err(|_| CKR_ARGUMENTS_BAD)?;
                    if params.nonceGenerator == CKG_GENERATE_RANDOM {
                        if noncelen * 8 - noncefixedbits < MIN_RANDOM_IV_BITS {
                            return Err(CKR_ARGUMENTS_BAD)?;
                        }
                    }
                    if params.nonceGenerator != CKG_NO_GENERATE {
                        if noncelen * 8 - noncefixedbits == 0 {
                            return Err(CKR_ARGUMENTS_BAD)?;
                        }
                    }
                    self.params.iv = AesIvData {
                        buf: SecVec::from_raw_bytes(params.pNonce, noncelen)
                            .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                        fixedbits: noncefixedbits,
                        generator: params.nonceGenerator,
                        counter: self.params.iv.counter,
                        maxcount: self.params.iv.maxcount,
                    };
                } else {
                    self.params.iv = AesIvData {
                        buf: SecVec::from_raw_bytes(params.pNonce, noncelen)
                            .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                        fixedbits: 0,
                        generator: CKG_NO_GENERATE,
                        counter: 0,
                        maxcount: 0,
                    };
                }
                self.params.maxblocks = 0;
                self.params.ctsmode = 0;
                self.params.datalen = usize::try_from(params.ulDataLen)
                    .map_err(|_| CKR_ARGUMENTS_BAD)?;
                self.params.aad = SecVec::from(aad);
                self.params.taglen = usize::try_from(params.ulMACLen)
                    .map_err(|_| CKR_ARGUMENTS_BAD)?;
                Ok(params.pNonce)
            }
            CKM_AES_GCM => {
                let params = cast_params::<CK_GCM_MESSAGE_PARAMS>(
                    parameter,
                    parameter_len,
                )?;
                // OpenSSL does not accept IVs longer than MAX_GCM_IV_LEN
                if params.ulIvLen == 0 || params.ulIvLen > MAX_GCM_IV_LEN {
                    return Err(CKR_ARGUMENTS_BAD)?;
                }
                if params.pIv == std::ptr::null_mut() {
                    return Err(CKR_ARGUMENTS_BAD)?;
                }
                if params.ulTagBits > 128 {
                    return Err(CKR_ARGUMENTS_BAD)?;
                }
                // The PKCS#11 specification allows 0-length tags, but OpenSSL
                // does not so we restrict the params to sensible values only
                if params.ulTagBits < 8 {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                let tagbits = usize::try_from(params.ulTagBits)
                    .map_err(|_| CKR_ARGUMENTS_BAD)?;
                let ivlen = usize::try_from(params.ulIvLen)
                    .map_err(|_| CKR_ARGUMENTS_BAD)?;
                if aad.len() > usize::try_from(u32::MAX)? {
                    return Err(CKR_ARGUMENTS_BAD)?;
                }
                if self.op == CKF_MESSAGE_ENCRYPT {
                    if params.ulIvFixedBits > params.ulIvLen * 8 {
                        return Err(CKR_ARGUMENTS_BAD)?;
                    }
                    let ivfixedbits = usize::try_from(params.ulIvFixedBits)
                        .map_err(|_| CKR_ARGUMENTS_BAD)?;
                    if params.ivGenerator == CKG_GENERATE_RANDOM {
                        if ivlen * 8 - ivfixedbits < MIN_RANDOM_IV_BITS {
                            return Err(CKR_ARGUMENTS_BAD)?;
                        }
                    }
                    if params.ivGenerator != CKG_NO_GENERATE {
                        if ivlen * 8 - ivfixedbits == 0 {
                            return Err(CKR_ARGUMENTS_BAD)?;
                        }
                    }
                    self.params.iv = AesIvData {
                        buf: SecVec::from_raw_bytes(params.pIv, ivlen)
                            .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                        fixedbits: ivfixedbits,
                        generator: params.ivGenerator,
                        counter: self.params.iv.counter,
                        maxcount: self.params.iv.maxcount,
                    };
                } else {
                    self.params.iv = AesIvData {
                        buf: SecVec::from_raw_bytes(params.pIv, ivlen)
                            .map_err(|_| CKR_MECHANISM_PARAM_INVALID)?,
                        fixedbits: 0,
                        generator: CKG_NO_GENERATE,
                        counter: 0,
                        maxcount: 0,
                    };
                }
                self.params.maxblocks = 0;
                self.params.ctsmode = 0;
                self.params.datalen = 0;
                self.params.aad = SecVec::from(aad);
                self.params.taglen = (tagbits + 7) / 8;
                Ok(params.pIv)
            }
            _ => Err(CKR_MECHANISM_INVALID)?,
        }
    }

    /// Verifies the message encryption parameters on subsequent calls
    ///
    /// Returns a pointer to the Tag/Mac buffer provided by the application
    fn check_msg_params(
        &mut self,
        parameter: CK_VOID_PTR,
        parameter_len: CK_ULONG,
    ) -> Result<CK_BYTE_PTR> {
        match self.mech {
            CKM_AES_CCM => {
                let params = cast_params::<CK_CCM_MESSAGE_PARAMS>(
                    parameter,
                    parameter_len,
                )?;
                if params.pNonce == std::ptr::null_mut() {
                    return Err(self.op_err(CKR_ARGUMENTS_BAD));
                }
                let noncelen = usize::try_from(params.ulNonceLen)
                    .map_err(|_| CKR_ARGUMENTS_BAD)?;
                if self.params.iv.buf.len() != noncelen {
                    return Err(self.op_err(CKR_ARGUMENTS_BAD));
                }
                if self.op == CKF_MESSAGE_ENCRYPT {
                    let noncefixedbits =
                        usize::try_from(params.ulNonceFixedBits)
                            .map_err(|_| CKR_ARGUMENTS_BAD)?;
                    if self.params.iv.fixedbits != noncefixedbits {
                        return Err(self.op_err(CKR_ARGUMENTS_BAD));
                    }
                    if self.params.iv.generator != params.nonceGenerator {
                        return Err(self.op_err(CKR_ARGUMENTS_BAD));
                    }
                }
                if self.params.taglen
                    != usize::try_from(params.ulMACLen)
                        .map_err(|_| CKR_ARGUMENTS_BAD)?
                {
                    return Err(self.op_err(CKR_ARGUMENTS_BAD));
                }
                Ok(params.pMAC)
            }
            CKM_AES_GCM => {
                let params = cast_params::<CK_GCM_MESSAGE_PARAMS>(
                    parameter,
                    parameter_len,
                )?;
                if params.pIv == std::ptr::null_mut() {
                    return Err(self.op_err(CKR_ARGUMENTS_BAD));
                }
                let tagbits = usize::try_from(params.ulTagBits)
                    .map_err(|_| CKR_ARGUMENTS_BAD)?;
                let ivlen = usize::try_from(params.ulIvLen)
                    .map_err(|_| CKR_ARGUMENTS_BAD)?;
                if self.params.iv.buf.len() != ivlen {
                    return Err(self.op_err(CKR_ARGUMENTS_BAD));
                }
                if self.op == CKF_MESSAGE_ENCRYPT {
                    let ivfixedbits = usize::try_from(params.ulIvFixedBits)
                        .map_err(|_| CKR_ARGUMENTS_BAD)?;
                    if self.params.iv.fixedbits != ivfixedbits {
                        return Err(self.op_err(CKR_ARGUMENTS_BAD));
                    }
                    if self.params.iv.generator != params.ivGenerator {
                        return Err(self.op_err(CKR_ARGUMENTS_BAD));
                    }
                }
                if self.params.taglen != (tagbits + 7) / 8 {
                    return Err(self.op_err(CKR_ARGUMENTS_BAD));
                }
                Ok(params.pTag)
            }
            _ => return Err(self.op_err(CKR_GENERAL_ERROR)),
        }
    }

    /// Instantiates a Messaged Based encryption operation
    pub fn msg_encrypt_init(
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<AesOperation> {
        Ok(AesOperation {
            mech: mech.mechanism,
            op: CKF_MESSAGE_ENCRYPT,
            key: object_to_raw_key(key)?,
            /* params are not set until later */
            params: Self::init_params(&CK_MECHANISM {
                mechanism: CK_UNAVAILABLE_INFORMATION,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            })?,
            state: OpIntState::Initialized,
            ctx: None,
            buffer: SecVec::new(),
            blockctr: 0,
            ctr_rem: 0,
            #[cfg(feature = "fips")]
            fips_approval: FipsApproval::init(),
        })
    }

    /// Initializes a new messaged-based encryption
    fn msg_encrypt_new(
        &mut self,
        parameter: CK_VOID_PTR,
        parameter_len: CK_ULONG,
        aad: &[u8],
    ) -> Result<()> {
        if self.op != CKF_MESSAGE_ENCRYPT {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        if self.state == OpIntState::Updated {
            return Err(CKR_OPERATION_ACTIVE)?;
        }

        self.buffer.clear();

        #[cfg(feature = "fips")]
        self.fips_approval.reset();

        let iv_ptr = self.init_msg_params(parameter, parameter_len, aad)?;

        self.state = OpIntState::Updated;

        self.ctx = Some(Self::cipher_initialize(
            self.mech,
            &mut self.params,
            &self.key,
            true,
        )?);

        if self.params.iv.generator != CKG_NO_GENERATE {
            let iv = bytes_to_slice_mut(
                iv_ptr as *mut u8,
                self.params.iv.buf.len(),
            )?;
            iv.copy_from_slice(&self.params.iv.buf);
        }

        #[cfg(feature = "fips")]
        self.fips_approval_aead()?;

        Ok(())
    }

    /// Instantiates a messaged-based decryption operation
    pub fn msg_decrypt_init(
        mech: &CK_MECHANISM,
        key: &Object,
    ) -> Result<AesOperation> {
        Ok(AesOperation {
            mech: mech.mechanism,
            op: CKF_MESSAGE_DECRYPT,
            key: object_to_raw_key(key)?,
            /* params are not set until later */
            params: Self::init_params(&CK_MECHANISM {
                mechanism: CK_UNAVAILABLE_INFORMATION,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            })?,
            state: OpIntState::Initialized,
            ctx: None,
            buffer: SecVec::new(),
            blockctr: 0,
            ctr_rem: 0,
            #[cfg(feature = "fips")]
            fips_approval: FipsApproval::init(),
        })
    }

    /// Initializes a new messaged-based decryption
    fn msg_decrypt_new(
        &mut self,
        parameter: CK_VOID_PTR,
        parameter_len: CK_ULONG,
        aad: &[u8],
    ) -> Result<()> {
        if self.op != CKF_MESSAGE_DECRYPT {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        if self.state == OpIntState::Updated {
            return Err(CKR_OPERATION_ACTIVE)?;
        }

        self.buffer.clear();

        #[cfg(feature = "fips")]
        self.fips_approval.reset();

        let _ = self.init_msg_params(parameter, parameter_len, aad)?;

        self.state = OpIntState::Updated;

        self.ctx = Some(Self::cipher_initialize(
            self.mech,
            &mut self.params,
            &self.key,
            false,
        )?);

        #[cfg(feature = "fips")]
        self.fips_approval_aead()?;

        Ok(())
    }

    /// AEAD specific FIPS checks
    #[cfg(feature = "fips")]
    fn fips_approval_aead(&mut self) -> Result<()> {
        if self.fips_approval.is_not_approved() {
            /* if the indicator is already set as not approved,
             * just return, there is no point testing further
             * as we should never overwrite an unapproved state
             */
            return Ok(());
        }

        /* For AEAD we handle indicators directly because OpenSSL has an
         * inflexible API that provides incorrect answers when we
         * generate the IV outside of that code */
        if self.mech == CKM_AES_GCM {
            /* The IV size must be 12 in FIPS mode for GCM */
            if self.params.iv.buf.len() != 12 {
                self.fips_approval.set(false);
                return Ok(());
            }

            /* For decryption, the IV always comes from the outside, so
             * restrictions on the IV generator only apply to encryption. */
            match self.op {
                CKF_DECRYPT | CKF_UNWRAP | CKF_MESSAGE_DECRYPT => {
                    self.fips_approval.set(true);
                }
                CKF_ENCRYPT | CKF_WRAP | CKF_MESSAGE_ENCRYPT => {
                    match self.params.iv.generator {
                        CKG_NO_GENERATE => {
                            self.fips_approval.set(false);
                        }
                        CKG_GENERATE_RANDOM => {
                            let random_bits = self.params.iv.buf.len() * 8
                                - self.params.iv.fixedbits;
                            if random_bits < 96 {
                                self.fips_approval.set(false);
                            } else {
                                self.fips_approval.set(true);
                            }
                        }
                        CKG_GENERATE | CKG_GENERATE_COUNTER => {
                            if self.params.iv.fixedbits < 32 {
                                self.fips_approval.set(false);
                            } else {
                                self.fips_approval.set(true);
                            }
                        }
                        CKG_GENERATE_COUNTER_XOR => {
                            let counter_bits = self.params.iv.buf.len() * 8
                                - self.params.iv.fixedbits;
                            if counter_bits != 64 {
                                self.fips_approval.set(false);
                            } else {
                                self.fips_approval.set(true);
                            }
                        }
                        _ => return Err(self.op_err(CKR_GENERAL_ERROR)),
                    }
                }
                _ => return Err(self.op_err(CKR_GENERAL_ERROR)),
            }
        } else if self.mech == CKM_AES_CCM {
            /* CCM nonce does not have GCM IV generation requirements */
            match self.op {
                CKF_ENCRYPT | CKF_DECRYPT | CKF_WRAP | CKF_UNWRAP
                | CKF_MESSAGE_ENCRYPT | CKF_MESSAGE_DECRYPT => {
                    self.fips_approval.set(true);
                }
                _ => return Err(self.op_err(CKR_GENERAL_ERROR)),
            }
        }

        /*
         * NIST SP 800-38D: 5.2.1.2 Output Data
         * > t may be any one of the following five values: 128, 120, 112,
         * > 104, or 96. For certain applications, t may be 64 or 32;
         *
         * We assume here that 64b (8B) is still acceptable value and since
         * we take the length from user in bytes, we do not have to bother
         * about values non-dividable by 8.
         */
        if self.params.taglen < 8 {
            self.fips_approval.set(false);
        }
        Ok(())
    }
}

impl MechOperation for AesOperation {
    fn mechanism(&self) -> Result<CK_MECHANISM_TYPE> {
        Ok(self.mech)
    }

    fn finalized(&self) -> bool {
        self.state == OpIntState::Finalized
    }
    #[cfg(feature = "fips")]
    fn fips_approved(&self) -> Option<bool> {
        self.fips_approval.approval()
    }
}

impl Encryption for AesOperation {
    /// One shot encryption implementation
    ///
    /// Internally calls [AesOperation::encrypt_update] and
    /// [AesOperation::encrypt_final]
    fn encrypt(&mut self, plain: &[u8], cipher: &mut [u8]) -> Result<usize> {
        if self.state != OpIntState::Initialized {
            self.state = OpIntState::Finalized;
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        /* One-shot encryption must report the full output length (for CBC_PAD, the padded length) on
         * CKR_BUFFER_TOO_SMALL, not just the whole blocks that
         * encrypt_update would emit. Check before consuming any
         * input so the caller can retry with the reported size. */
        let needed = self.encryption_len(plain.len(), true)?;
        if cipher.len() < needed {
            return Err(error::Error::buf_too_small(needed));
        }
        let outl = self.encrypt_update(plain, cipher)?;
        if outl > cipher.len() {
            return Err(self.op_err(CKR_GENERAL_ERROR));
        }
        Ok(outl + self.encrypt_final(&mut cipher[outl..])?)
    }

    /// Calls the underlying OpenSSL function to encrypt the plaintext buffer
    /// provided, according to the configured mode
    fn encrypt_update(
        &mut self,
        plain: &[u8],
        cipher: &mut [u8],
    ) -> Result<usize> {
        if self.state == OpIntState::Finalized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }

        let mut outlen = self.encryption_len(plain.len(), false)?;
        let mut ctr_pos = None;
        match self.mech {
            CKM_AES_CTS => {
                if plain.len() < AES_BLOCK_SIZE {
                    return Err(self.op_err(CKR_DATA_LEN_RANGE));
                }
                /* some modes are one shot, and we use blockctr to mark that update
                 * has already been called once */
                if self.blockctr == 0 {
                    self.blockctr = 1;
                } else {
                    return Err(self.op_err(CKR_OPERATION_NOT_INITIALIZED));
                }
            }
            CKM_AES_CCM => {
                /* This should allow smaller plain length to update
                 * piecemeal, but CCM is one shot in OpenSSL so we
                 * have to force a full update for large datalens
                 * (we accumulate on behalf of OpenSSL up to 1 MiB)
                 */
                if self.params.datalen > MAX_CCM_BUF {
                    if plain.len() != self.params.datalen {
                        return Err(self.op_err(CKR_DATA_LEN_RANGE));
                    }
                }
                if plain.len() + self.buffer.len() > self.params.datalen {
                    return Err(self.op_err(CKR_DATA_LEN_RANGE));
                }
                if plain.len() + self.buffer.len() < self.params.datalen {
                    outlen = 0;
                }
            }
            CKM_AES_CTR => {
                ctr_pos = Some(
                    self.ctr_next_pos(plain.len())
                        .ok_or_else(|| self.op_err(CKR_DATA_LEN_RANGE))?,
                );
            }
            CKM_AES_KEY_WRAP
            | CKM_AES_KEY_WRAP_KWP
            | CKM_AES_KEY_WRAP_PKCS7 => {
                /* These functions are defined as single-shot in PKCS#11
                 * so we do it all in one shot and fail otherwise */
                if self.state == OpIntState::Updated {
                    return Err(self.op_err(CKR_OPERATION_NOT_INITIALIZED));
                }
                outlen = self.encryption_len(plain.len(), true)?;
            }
            _ => (),
        }
        if cipher.len() < outlen {
            /* This is the only, non-fatal error */
            return Err(error::Error::buf_too_small(outlen));
        }

        self.state = OpIntState::Updated;

        let ctx = match &mut self.ctx {
            Some(c) => c,
            None => return Err(self.op_err(CKR_GENERAL_ERROR)),
        };

        #[cfg(feature = "fips")]
        self.fips_approval.clear();

        let mut copy = SecVec::new();
        let plain = match self.mech {
            /* the block completed from the auxiliary buffer is written
             * before the rest of the input is read */
            CKM_AES_ECB | CKM_AES_CBC | CKM_AES_CBC_PAD
                if self.buffer.len() > 0 =>
            {
                input_apart_from(plain, cipher, &mut copy)
            }
            _ => plain,
        };

        let mut plain_buf = plain;
        let mut cipher_offset = 0;
        let mut plain_offset = 0;
        let mut plain_end = plain.len();
        match self.mech {
            CKM_AES_CCM => {
                if self.params.datalen == 0 {
                    /* A zero-length CCM message (AAD-only, no payload) never
                     * satisfies `plain.len() < self.params.datalen` below --
                     * there is nothing left to wait for -- so without this,
                     * no update() call ever reaches OpenSSL, and
                     * encrypt_final's tag retrieval fails downstream with
                     * "tag not set". OpenSSL's CCM provider needs at least
                     * one EVP_EncryptUpdate call, even with zero-length
                     * data, to leave the AAD phase and compute the tag. */
                    cipher_offset = ctx.update(&[], cipher).or_else(|_| {
                        self.state = OpIntState::Finalized;
                        Err(CKR_DEVICE_ERROR)
                    })?;
                    if cipher_offset != 0 {
                        return Err(self.op_err(CKR_DEVICE_ERROR));
                    }
                    plain_offset = plain_end;
                } else if plain.len() < self.params.datalen {
                    self.buffer.extend_from_slice(plain);
                    if self.buffer.len() == self.params.datalen {
                        cipher_offset =
                            ctx.update(&self.buffer, cipher).or_else(|_| {
                                self.state = OpIntState::Finalized;
                                Err(CKR_DEVICE_ERROR)
                            })?;
                        if cipher_offset != self.params.datalen {
                            return Err(self.op_err(CKR_DEVICE_ERROR));
                        }
                        self.buffer.clear();
                    }
                    plain_offset = plain_end;
                }
            }
            CKM_AES_ECB | CKM_AES_CBC | CKM_AES_CBC_PAD => {
                if self.buffer.len() > 0 {
                    /* we do not want to allocate huge buffers, so we deal
                     * with the first block on the auxiliary buffer and
                     * then do the bulk of the data string from the caller
                     * provided buffer */
                    if self.buffer.len() + plain_end >= AES_BLOCK_SIZE {
                        plain_offset = AES_BLOCK_SIZE - self.buffer.len();
                        self.buffer.extend_from_slice(&plain[..plain_offset]);
                        cipher_offset =
                            ctx.update(&self.buffer, cipher).or_else(|_| {
                                self.state = OpIntState::Finalized;
                                Err(CKR_DEVICE_ERROR)
                            })?;
                        if cipher_offset != AES_BLOCK_SIZE {
                            return Err(self.op_err(CKR_DEVICE_ERROR));
                        }
                        self.buffer.clear();
                    }
                }
                /* we only ever encrypt entire blocks, even for Padded CBC, so
                 * we are sure OpenSSL will always encrypt all the data, and we
                 * can predict the outcome correctly */
                let trailer = (plain_end - plain_offset) % AES_BLOCK_SIZE;
                if trailer != 0 {
                    plain_end -= trailer;
                    self.buffer.extend_from_slice(&plain[plain_end..]);
                }
            }
            CKM_AES_CTS => {
                /* CTS requires a minimum of 2 blocks to perform stealing
                 * so if the output is smaller we need to use a support buffer
                 * to call into OpenSSL */
                if cipher.len() < AES_BLOCK_SIZE * 2 {
                    let mut buffer = [0u8; AES_BLOCK_SIZE * 2];
                    cipher_offset =
                        ctx.update(plain, &mut buffer).or_else(|_| {
                            self.state = OpIntState::Finalized;
                            Err(CKR_DEVICE_ERROR)
                        })?;
                    if cipher_offset != plain.len() {
                        return Err(self.op_err(CKR_DEVICE_ERROR));
                    }
                    cipher.copy_from_slice(&buffer[..cipher_offset]);
                    zeromem(&mut buffer);
                    /* input fully consumed */
                    plain_offset = plain_end;
                }
            }
            CKM_AES_KEY_WRAP_PKCS7 => {
                let mut pad =
                    AES_KW_SEMIBLOCK - (plain.len() % AES_KW_SEMIBLOCK);
                if plain.len() < AES_KW_SEMIBLOCK {
                    pad += AES_KW_SEMIBLOCK;
                }

                self.buffer.extend_from_slice(plain);
                self.buffer.resize(plain.len() + pad, pad as u8);
                plain_buf = &self.buffer;
                plain_end = self.buffer.len();
            }
            _ => (),
        }

        if plain_end - plain_offset > 0 {
            let outlen = ctx
                .update(
                    &plain_buf[plain_offset..plain_end],
                    &mut cipher[cipher_offset..],
                )
                .or_else(|_| Err(self.op_err(CKR_DEVICE_ERROR)))?;
            cipher_offset += outlen;
        }

        if let Some((blocks, rem)) = ctr_pos {
            self.blockctr = blocks;
            self.ctr_rem = rem;
        }

        #[cfg(feature = "fips")]
        self.fips_approval.update();

        Ok(cipher_offset)
    }

    /// Calls the underlying OpenSSL function to finalize the encryption
    /// operation, according to the configured mode
    ///
    /// May return additional data in the cipher buffer
    fn encrypt_final(&mut self, cipher: &mut [u8]) -> Result<usize> {
        match self.state {
            OpIntState::Updated => (),
            OpIntState::Initialized => match self.mech {
                CKM_AES_GCM | CKM_AES_CCM | CKM_AES_CBC_PAD => (),
                _ => return Err(CKR_OPERATION_NOT_INITIALIZED)?,
            },
            OpIntState::Finalized => {
                return Err(CKR_OPERATION_NOT_INITIALIZED)?
            }
        }

        let ctx = match &mut self.ctx {
            Some(c) => c,
            None => return Err(self.op_err(CKR_GENERAL_ERROR)),
        };

        #[cfg(feature = "fips")]
        self.fips_approval.clear();

        let mut outlen = 0;
        match self.mech {
            CKM_AES_CCM => {
                if self.buffer.len() > 0
                    || (self.state == OpIntState::Initialized
                        && self.params.datalen != 0)
                {
                    self.state = OpIntState::Finalized;
                    return Err(CKR_DATA_LEN_RANGE)?;
                }
                if cipher.len() < self.params.taglen {
                    /* This is the only, non-fatal error */
                    return Err(error::Error::buf_too_small(
                        self.params.taglen,
                    ));
                }

                if self.state == OpIntState::Initialized {
                    let offset = ctx.update(&[], cipher).or_else(|_| {
                        self.state = OpIntState::Finalized;
                        Err(CKR_DEVICE_ERROR)
                    })?;
                    if offset != 0 {
                        return Err(self.op_err(CKR_DEVICE_ERROR));
                    }
                }

                outlen = ctx.finalize(cipher)?;
                if outlen != 0 {
                    self.state = OpIntState::Finalized;
                    return Err(CKR_DEVICE_ERROR)?;
                }
                outlen = self.params.taglen;
                ctx.get_tag(&mut cipher[..outlen])?;
            }
            CKM_AES_GCM => {
                if cipher.len() < self.params.taglen {
                    /* This is the only, non-fatal error */
                    return Err(error::Error::buf_too_small(
                        self.params.taglen,
                    ));
                }

                outlen = ctx.finalize(cipher)?;
                if outlen != 0 {
                    self.state = OpIntState::Finalized;
                    return Err(CKR_DEVICE_ERROR)?;
                }
                outlen = self.params.taglen;
                ctx.get_tag(&mut cipher[..outlen])?;
            }
            CKM_AES_CTR => (),
            CKM_AES_CTS => (),
            #[cfg(not(feature = "fips"))]
            CKM_AES_CFB8 | CKM_AES_CFB1 | CKM_AES_CFB128 | CKM_AES_OFB => (),
            CKM_AES_ECB | CKM_AES_CBC => {
                self.state = OpIntState::Finalized;
                if self.buffer.len() > 0 {
                    self.state = OpIntState::Finalized;
                    return Err(CKR_DATA_LEN_RANGE)?;
                }
                let mut buffer = SecVec::sized(AES_BLOCK_SIZE);
                outlen = ctx.finalize(&mut buffer)?;
                if outlen != 0 {
                    self.state = OpIntState::Finalized;
                    return Err(CKR_DEVICE_ERROR)?;
                }
            }
            CKM_AES_CBC_PAD => {
                if cipher.len() < AES_BLOCK_SIZE {
                    return Err(error::Error::buf_too_small(AES_BLOCK_SIZE));
                }

                self.state = OpIntState::Finalized;

                if self.buffer.len() > 0 {
                    outlen = ctx.update(&self.buffer, cipher)?;
                    /* we do not expect anything in output because
                     * this is a partial block, so the CBC PAD
                     * algorithm update can't return anything until
                     * final is called, where padding is applied */
                    if outlen != 0 {
                        self.state = OpIntState::Finalized;
                        return Err(CKR_DEVICE_ERROR)?;
                    }
                }

                outlen = ctx.finalize(cipher)?;
                if outlen != AES_BLOCK_SIZE {
                    self.state = OpIntState::Finalized;
                    return Err(CKR_DEVICE_ERROR)?;
                }
            }
            CKM_AES_KEY_WRAP
            | CKM_AES_KEY_WRAP_KWP
            | CKM_AES_KEY_WRAP_PKCS7 => {
                /* no need to zeroize this, openssl does not even read
                 * the buffer in aes_wrap_final() */
                let mut dummy = [0; AES_BLOCK_SIZE];
                outlen = ctx.finalize(&mut dummy)?;
                if outlen != 0 {
                    return Err(self.op_err(CKR_DEVICE_ERROR))?;
                }
            }
            _ => {
                self.state = OpIntState::Finalized;
                return Err(CKR_GENERAL_ERROR)?;
            }
        };

        #[cfg(feature = "fips")]
        self.fips_approval.finalize();

        self.state = OpIntState::Finalized;
        Ok(outlen)
    }

    /// Provides the expected output buffer size for the provided input
    /// plaintext length based on the selected mode of operation.
    ///
    /// May return different values depending on the internal status and the
    /// mode of operation.
    fn encryption_len(&mut self, data_len: usize, fin: bool) -> Result<usize> {
        let outlen = if fin {
            match self.mech {
                CKM_AES_CCM => {
                    if data_len + self.buffer.len() > self.params.datalen {
                        return Err(self.op_err(CKR_DATA_LEN_RANGE));
                    }
                    self.buffer.len() + data_len + self.params.taglen
                }
                CKM_AES_GCM => data_len + self.params.taglen,
                CKM_AES_CTR | CKM_AES_CTS => data_len,
                CKM_AES_CBC | CKM_AES_ECB => {
                    if (self.buffer.len() + data_len) % AES_BLOCK_SIZE != 0 {
                        return Err(self.op_err(CKR_DATA_LEN_RANGE));
                    }
                    self.buffer.len() + data_len
                }
                CKM_AES_CBC_PAD => {
                    /*
                     * The PKCS#7 padding adds always at least 1 byte, so it
                     * can emit up to a full block of padding even if there
                     * is no final block data to parse.
                     */
                    ((self.buffer.len() + data_len + AES_BLOCK_SIZE)
                        / AES_BLOCK_SIZE)
                        * AES_BLOCK_SIZE
                }
                #[cfg(not(feature = "fips"))]
                CKM_AES_CFB8 | CKM_AES_CFB1 | CKM_AES_CFB128 | CKM_AES_OFB => {
                    data_len
                }
                CKM_AES_KEY_WRAP => {
                    /* we impose a maximum length of 2^32 */
                    if data_len < 2 * AES_KW_SEMIBLOCK
                        || data_len % AES_KW_SEMIBLOCK != 0
                        || data_len > MAX_AES_KW_DATA
                    {
                        return Err(self.op_err(CKR_DATA_LEN_RANGE));
                    }
                    data_len + AES_KW_SEMIBLOCK
                }
                CKM_AES_KEY_WRAP_KWP => {
                    /* we impose a maximum length of 2^32  - 1 semiblock */
                    if data_len == 0 || data_len > MAX_AES_KW_DATA {
                        return Err(self.op_err(CKR_DATA_LEN_RANGE));
                    }
                    /* input can be any length, the input is padded to a
                     * semiblock and there is always an additional semiblock
                     * emitted, for a minimum of 16 bytes */
                    ((data_len + AES_KW_SEMIBLOCK - 1) / AES_KW_SEMIBLOCK)
                        * AES_KW_SEMIBLOCK
                        + AES_KW_SEMIBLOCK
                }
                CKM_AES_KEY_WRAP_PKCS7 => {
                    /* we impose a maximum length of 2^32 */
                    if data_len == 0 || data_len > MAX_AES_KW_DATA {
                        return Err(self.op_err(CKR_DATA_LEN_RANGE));
                    }
                    /* input can be any length and is always padded even when
                     * it is a multiple of a semiblock, then it is encrypted
                     * with the same rules adopted for CKM_AES_KEY_WRAP */
                    let mut sbs =
                        (data_len + AES_KW_SEMIBLOCK) / AES_KW_SEMIBLOCK;
                    if sbs < 2 {
                        sbs = 2;
                    }
                    sbs * AES_KW_SEMIBLOCK + AES_KW_SEMIBLOCK
                }
                _ => return Err(self.op_err(CKR_GENERAL_ERROR)),
            }
        } else {
            match self.mech {
                CKM_AES_CCM => self.params.datalen + self.params.taglen,
                CKM_AES_GCM => data_len + self.params.taglen,
                CKM_AES_CTR | CKM_AES_CTS => data_len,
                CKM_AES_CBC | CKM_AES_ECB | CKM_AES_CBC_PAD => {
                    ((self.buffer.len() + data_len) / AES_BLOCK_SIZE)
                        * AES_BLOCK_SIZE
                }
                #[cfg(not(feature = "fips"))]
                CKM_AES_CFB8 | CKM_AES_CFB1 | CKM_AES_CFB128 | CKM_AES_OFB => {
                    data_len
                }
                CKM_AES_KEY_WRAP
                | CKM_AES_KEY_WRAP_KWP
                | CKM_AES_KEY_WRAP_PKCS7 => 0,
                _ => return Err(self.op_err(CKR_GENERAL_ERROR)),
            }
        };
        Ok(outlen)
    }
}

impl Decryption for AesOperation {
    /// One shot decryption implementation
    ///
    /// Internally calls [AesOperation::decrypt_update] and
    /// [AesOperation::decrypt_final]
    fn decrypt(&mut self, cipher: &[u8], plain: &mut [u8]) -> Result<usize> {
        let needed = self.decryption_len(cipher.len(), true)?;
        if plain.len() < needed {
            return Err(error::Error::buf_too_small(needed));
        }
        if self.state != OpIntState::Initialized {
            self.state = OpIntState::Finalized;
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        let outl = match self.decrypt_update(cipher, plain) {
            Ok(len) => len,
            Err(e) => {
                zeromem(plain);
                return Err(e);
            }
        };
        if outl > plain.len() {
            zeromem(plain);
            return Err(self.op_err(CKR_GENERAL_ERROR));
        }
        let fin = match self.decrypt_final(&mut plain[outl..]) {
            Ok(len) => len,
            Err(e) => {
                zeromem(plain);
                return Err(e);
            }
        };
        Ok(outl + fin)
    }

    /// Calls the underlying OpenSSL function to decrypt the ciphertext buffer
    /// provided, according to the configured mode
    fn decrypt_update(
        &mut self,
        cipher: &[u8],
        plain: &mut [u8],
    ) -> Result<usize> {
        if self.state == OpIntState::Finalized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }

        match self.mech {
            CKM_AES_CTS => {
                if cipher.len() < AES_BLOCK_SIZE {
                    return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                }

                /* CTS mode is one shot, and we use blockctr to mark that update
                 * has already been called once */
                if self.blockctr == 0 {
                    self.blockctr = 1;
                } else {
                    return Err(self.op_err(CKR_OPERATION_NOT_INITIALIZED));
                }
            }
            CKM_AES_CCM => {
                if cipher.len() + self.buffer.len()
                    > self.params.datalen + self.params.taglen
                {
                    return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                }
            }
            CKM_AES_KEY_WRAP
            | CKM_AES_KEY_WRAP_KWP
            | CKM_AES_KEY_WRAP_PKCS7 => {
                /* These functions are defined as single-shot in PKCS#11
                 * so we do it all in one shot and fail otherwise */
                if self.state == OpIntState::Updated {
                    return Err(self.op_err(CKR_OPERATION_NOT_INITIALIZED));
                }
            }
            _ => (),
        }

        let mut ctr_pos = None;
        let outlen = match self.mech {
            CKM_AES_CCM => {
                let needlen = self.params.datalen + self.params.taglen;
                /* This should allow smaller plain length to update
                 * piecemeal, but CCM is one shot in OpenSSL so we
                 * have to force a full update for large datalens
                 * (we accumulate on behalf of OpenSSL up to 1 MiB)
                 */
                if self.params.datalen > MAX_CCM_BUF {
                    if cipher.len() != needlen {
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                    }
                }
                if cipher.len() + self.buffer.len() > needlen {
                    return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                }
                /* always return the amount we know will be
                 * ultimately needed */
                self.params.datalen
            }
            CKM_AES_CTR => {
                ctr_pos =
                    Some(self.ctr_next_pos(cipher.len()).ok_or_else(|| {
                        self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE)
                    })?);
                cipher.len()
            }
            CKM_AES_GCM => {
                let tlen = cipher.len() + self.buffer.len();
                if tlen > self.params.taglen {
                    tlen - self.params.taglen
                } else {
                    0
                }
            }
            CKM_AES_ECB | CKM_AES_CBC | CKM_AES_CBC_PAD => {
                ((self.buffer.len() + cipher.len()) / AES_BLOCK_SIZE)
                    * AES_BLOCK_SIZE
            }
            CKM_AES_KEY_WRAP
            | CKM_AES_KEY_WRAP_KWP
            | CKM_AES_KEY_WRAP_PKCS7 => {
                self.decryption_len(cipher.len(), true)?
            }
            _ => cipher.len(),
        };
        if plain.len() < outlen {
            /* This is the only, non-fatal error */
            return Err(error::Error::buf_too_small(outlen));
        }

        let mut copy = SecVec::new();
        let cipher = match self.mech {
            /* the data held back in the auxiliary buffer is written before
             * the rest of the input is read */
            CKM_AES_ECB | CKM_AES_CBC | CKM_AES_GCM
                if self.buffer.len() > 0 =>
            {
                input_apart_from(cipher, plain, &mut copy)
            }
            /* OpenSSL may also hold back a block from a previous update */
            CKM_AES_CBC_PAD if self.state == OpIntState::Updated => {
                input_apart_from(cipher, plain, &mut copy)
            }
            _ => cipher,
        };

        self.state = OpIntState::Updated;

        let ctx = match &mut self.ctx {
            Some(c) => c,
            None => return Err(self.op_err(CKR_GENERAL_ERROR)),
        };

        #[cfg(feature = "fips")]
        self.fips_approval.clear();

        let mut plain_offset = 0;
        let mut cipher_offset = 0;
        let mut cipher_end = cipher.len();
        match self.mech {
            CKM_AES_CCM => {
                let needlen = self.params.datalen + self.params.taglen;
                let cbuf = if cipher_end < needlen {
                    self.buffer.extend_from_slice(cipher);
                    &self.buffer
                } else {
                    if cipher.len() != needlen {
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                    }
                    cipher
                };

                if cbuf.len() == needlen {
                    /* if we have the whole buffer, set the tag now,
                     * openssl requires this order of operations for CCM */
                    /* The tag is at the tail of the cipher buffer */
                    cipher_end = self.params.datalen;
                    if ctx.set_tag(&cbuf[cipher_end..]).is_err() {
                        return Err(self.op_err(CKR_DEVICE_ERROR));
                    }

                    plain_offset = match ctx.update(&cbuf[..cipher_end], plain)
                    {
                        Ok(offset) => offset,
                        Err(_) => {
                            zeromem(plain);
                            return Err(self.op_err(CKR_ENCRYPTED_DATA_INVALID));
                        }
                    };

                    self.buffer.clear();
                }

                /* One way or another the cipher buffer has been utilized */
                cipher_offset = cipher_end;
            }
            CKM_AES_GCM => {
                /* the tag is appended at the end of the ciphertext,
                 * but we do not know how long the ciphertext is */
                if self.buffer.len() > 0 {
                    if cipher_end > self.params.taglen {
                        /* consume the saved buffer now,
                         * so we avoid unnecessary data copy */
                        plain_offset =
                            ctx.update(&self.buffer, plain).or_else(|_| {
                                self.state = OpIntState::Finalized;
                                Err(CKR_DEVICE_ERROR)
                            })?;
                        self.buffer.clear();
                        cipher_end -= self.params.taglen;
                        self.buffer.extend_from_slice(&cipher[cipher_end..]);
                    } else {
                        self.buffer.extend_from_slice(cipher);
                        if self.buffer.len() > self.params.taglen {
                            let buflen = self.buffer.len() - self.params.taglen;
                            plain_offset = ctx
                                .update(&self.buffer[..buflen], plain)
                                .or_else(|_| {
                                    self.state = OpIntState::Finalized;
                                    Err(CKR_DEVICE_ERROR)
                                })?;
                            self.buffer.retain_range(buflen..).or_else(
                                |_| {
                                    self.state = OpIntState::Finalized;
                                    Err(CKR_DEVICE_ERROR)
                                },
                            )?;
                        }
                        /* The cipher buffer has been utilized */
                        cipher_offset = cipher_end;
                    }
                } else if cipher_end > self.params.taglen {
                    cipher_end -= self.params.taglen;
                    self.buffer.extend_from_slice(&cipher[cipher_end..]);
                } else {
                    self.buffer.extend_from_slice(cipher);
                    /* The cipher buffer has been utilized */
                    cipher_offset = cipher_end;
                }
            }
            CKM_AES_ECB | CKM_AES_CBC | CKM_AES_CBC_PAD => {
                if self.buffer.len() > 0 {
                    /* we do not want to allocate huge buffers, so we deal
                     * with the first block on the auxiliary buffer and
                     * then do the bulk of the data string from the caller
                     * provided buffer */
                    if self.buffer.len() + cipher_end >= AES_BLOCK_SIZE {
                        cipher_offset = AES_BLOCK_SIZE - self.buffer.len();
                        self.buffer.extend_from_slice(&cipher[..cipher_offset]);
                        plain_offset =
                            ctx.update(&self.buffer, plain).or_else(|_| {
                                self.state = OpIntState::Finalized;
                                Err(CKR_DEVICE_ERROR)
                            })?;
                        /* With padding OpenSSL holds back the last full
                         * block it was given, so the first block may not
                         * produce any output yet */
                        if plain_offset != AES_BLOCK_SIZE
                            && !(self.mech == CKM_AES_CBC_PAD
                                && plain_offset == 0)
                        {
                            return Err(self.op_err(CKR_DEVICE_ERROR));
                        }
                        self.buffer.clear();
                    }
                }
                /* we only ever decrypt entire blocks, even for Padded CBC, so
                 * we are sure OpenSSL will always decrypt all the data, and we
                 * can predict the outcome correctly */
                let remainder = (cipher_end - cipher_offset) % AES_BLOCK_SIZE;
                if remainder != 0 {
                    cipher_end -= remainder;
                    self.buffer.extend_from_slice(&cipher[cipher_end..]);
                }
            }
            CKM_AES_CTS => {
                /* CTS requires a minimum of 2 blocks to perform stealing
                 * so if the output is smaller we need to use a support buffer
                 * to call into OpenSSL */
                if plain.len() < AES_BLOCK_SIZE * 2 {
                    let mut buffer = SecVec::sized(AES_BLOCK_SIZE * 2);
                    plain_offset =
                        ctx.update(cipher, &mut buffer).or_else(|_| {
                            self.state = OpIntState::Finalized;
                            Err(CKR_DEVICE_ERROR)
                        })?;
                    if plain_offset != cipher.len() {
                        return Err(self.op_err(CKR_DEVICE_ERROR));
                    }
                    plain.copy_from_slice(&buffer[..plain_offset]);
                    /* input fully consumed */
                    cipher_offset = cipher_end;
                }
            }
            CKM_AES_KEY_WRAP_KWP | CKM_AES_KEY_WRAP_PKCS7 => {
                /* For KWP OpenSSL's unwrap function (CRYPTO_128_unwrap_pad)
                 * up to OpenSSL 4.1 zeroizes outputs by calling
                 * OPENSSL_cleanse(out, inlen). So the output buffer
                 * needs to be always at least as large as the input
                 * buffer regardless of the actual final length, and
                 * needs to be a multiple of 8.
                 * For PKCS7 we have to handle unpadding internally so we
                 * need a larger internal buffer than the plaintext we
                 * return to the application */
                if cipher.len() > plain.len() {
                    self.buffer.resize(cipher.len(), 0);
                    plain_offset = match ctx.update(cipher, &mut self.buffer) {
                        Ok(n) => n,
                        Err(_) => {
                            return Err(self.op_err(CKR_ENCRYPTED_DATA_INVALID))
                        }
                    };
                    /* input fully consumed */
                    cipher_offset = cipher_end;
                }
            }
            _ => (),
        }

        if cipher_end - cipher_offset > 0 {
            let outlen = ctx
                .update(
                    &cipher[cipher_offset..cipher_end],
                    &mut plain[plain_offset..],
                )
                .or_else(|_| match self.mech {
                    CKM_AES_KEY_WRAP
                    | CKM_AES_KEY_WRAP_KWP
                    | CKM_AES_KEY_WRAP_PKCS7 => {
                        Err(self.op_err(CKR_ENCRYPTED_DATA_INVALID))
                    }
                    _ => Err(self.op_err(CKR_DEVICE_ERROR)),
                })?;
            plain_offset += outlen;
        }

        if let Some((blocks, rem)) = ctr_pos {
            self.blockctr = blocks;
            self.ctr_rem = rem;
        }

        match self.mech {
            CKM_AES_KEY_WRAP_KWP => {
                if cipher.len() > plain.len() {
                    if plain_offset > plain.len() {
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_INVALID));
                    }
                    plain[..plain_offset]
                        .copy_from_slice(&self.buffer[..plain_offset]);
                }
            }
            CKM_AES_KEY_WRAP_PKCS7 => {
                if plain_offset < 16 || plain_offset % AES_KW_SEMIBLOCK != 0 {
                    zeromem(plain);
                    return Err(self.op_err(CKR_ENCRYPTED_DATA_INVALID));
                }

                // Constant-time candidate suffix matching: Evaluates all
                // max_pad valid padding patterns unconditionally.
                let max_pad = if plain_offset <= 16 {
                    2 * AES_KW_SEMIBLOCK - 1
                } else {
                    AES_KW_SEMIBLOCK
                };
                let tail = if cipher.len() > plain.len() {
                    &self.buffer[(plain_offset - max_pad)..plain_offset]
                } else {
                    &plain[(plain_offset - max_pad)..plain_offset]
                };
                let mut pad_len = 0usize;
                let mut valid = 0usize;

                for k in 1..=max_pad {
                    let expected = [k as u8; 2 * AES_KW_SEMIBLOCK - 1];
                    let matches =
                        constant_time_eq(&tail[max_pad - k..], &expected[..k])
                            as usize;
                    pad_len |= k * matches;
                    valid |= matches;
                }

                if valid != 1 {
                    zeromem(plain);
                    return Err(self.op_err(CKR_ENCRYPTED_DATA_INVALID));
                }

                plain_offset -= pad_len;
                if plain.len() < plain_offset {
                    zeromem(plain);
                    return Err(self.op_err(CKR_ENCRYPTED_DATA_INVALID));
                }

                if cipher.len() > plain.len() {
                    plain[..plain_offset]
                        .copy_from_slice(&self.buffer[..plain_offset]);
                }
            }
            _ => (),
        }

        #[cfg(feature = "fips")]
        self.fips_approval.update();

        Ok(plain_offset)
    }

    /// Calls the underlying OpenSSL function to finalize the decryption
    /// operation, according to the configured mode
    ///
    /// May return additional data in the plain buffer
    fn decrypt_final(&mut self, plain: &mut [u8]) -> Result<usize> {
        if self.state != OpIntState::Updated {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }

        let ctx = match &mut self.ctx {
            Some(c) => c,
            None => return Err(self.op_err(CKR_GENERAL_ERROR)),
        };

        #[cfg(feature = "fips")]
        self.fips_approval.clear();

        let mut outlen = 0;
        match self.mech {
            CKM_AES_CCM => {
                if self.buffer.len() > 0 {
                    return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE))?;
                }
            }
            CKM_AES_GCM => {
                if self.buffer.len() != self.params.taglen {
                    return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE))?;
                }
                ctx.set_tag(&self.buffer)?;
                match ctx.finalize(plain) {
                    Ok(len) => {
                        if len != 0 {
                            zeromem(plain);
                            return Err(self.op_err(CKR_DEVICE_ERROR));
                        }
                    }
                    Err(_) => {
                        zeromem(plain);
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_INVALID));
                    }
                }
            }
            CKM_AES_CTR => (),
            CKM_AES_CTS => (),
            CKM_AES_ECB | CKM_AES_CBC => {
                if self.buffer.len() != 0 {
                    return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE))?;
                }
                self.buffer.resize(AES_BLOCK_SIZE, 0);
                match ctx.finalize(&mut self.buffer) {
                    Ok(len) => {
                        if len != 0 {
                            return Err(self.op_err(CKR_DEVICE_ERROR))?;
                        }
                    }
                    Err(_) => {
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_INVALID))?
                    }
                }
                self.buffer.clear();
            }
            CKM_AES_CBC_PAD => {
                // We use blockctr as a signal that we put the last
                // decrypted block in self.buffer in a previous call if
                // the plain buffer was too short
                if self.blockctr == 1 {
                    outlen = self.buffer.len();
                } else {
                    if self.buffer.len() != 0 {
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE))?;
                    }

                    self.buffer.resize(AES_BLOCK_SIZE, 0);
                    outlen = match ctx.finalize(&mut self.buffer) {
                        Ok(len) => len,
                        Err(_) => {
                            return Err(self.op_err(CKR_ENCRYPTED_DATA_INVALID))?
                        }
                    };
                    self.buffer.reduce(outlen)?;
                    self.blockctr = 1;
                }
                if plain.len() < outlen {
                    return Err(error::Error::buf_too_small(outlen));
                }
                plain[..outlen].copy_from_slice(&self.buffer);
                self.buffer.clear();
            }
            #[cfg(not(feature = "fips"))]
            CKM_AES_CFB8 | CKM_AES_CFB1 | CKM_AES_CFB128 | CKM_AES_OFB => (),
            CKM_AES_KEY_WRAP
            | CKM_AES_KEY_WRAP_KWP
            | CKM_AES_KEY_WRAP_PKCS7 => {
                /* no need to zeroize this, openssl does not even read
                 * the buffer in aes_wrap_final() */
                let mut dummy = [0; AES_BLOCK_SIZE];
                outlen = ctx.finalize(&mut dummy)?;
                if outlen != 0 {
                    return Err(self.op_err(CKR_DEVICE_ERROR))?;
                }
            }
            _ => return Err(self.op_err(CKR_GENERAL_ERROR))?,
        }

        self.state = OpIntState::Finalized;

        #[cfg(feature = "fips")]
        self.fips_approval.finalize();

        Ok(outlen)
    }

    /// Provides the expected output buffer size for the provided input
    /// ciphertext length based on the selected mode of operation.
    ///
    /// May return different values depending on the internal status and the
    /// mode of operation.
    fn decryption_len(&mut self, data_len: usize, fin: bool) -> Result<usize> {
        let outlen = if fin {
            match self.mech {
                CKM_AES_GCM => {
                    if self.buffer.len() + data_len < self.params.taglen {
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                    }
                    self.buffer.len() + data_len - self.params.taglen
                }
                CKM_AES_CCM => {
                    if self.buffer.len() + data_len
                        > self.params.datalen + self.params.taglen
                    {
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                    }
                    self.params.datalen
                }
                CKM_AES_CTR | CKM_AES_CTS => data_len,
                CKM_AES_CBC | CKM_AES_ECB => {
                    if (self.buffer.len() + data_len) % AES_BLOCK_SIZE != 0 {
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                    }
                    self.buffer.len() + data_len
                }
                #[cfg(not(feature = "fips"))]
                CKM_AES_CFB8 | CKM_AES_CFB1 | CKM_AES_CFB128 | CKM_AES_OFB => {
                    data_len
                }
                CKM_AES_CBC_PAD => {
                    if self.blockctr == 1 {
                        /* self.buffer contains the decrypted buffer after we
                         * returned CKR_BUFFER_TOO_SMALL, just return its length
                         * as the required outlen */
                        self.buffer.len()
                    } else {
                        if (self.buffer.len() + data_len) % AES_BLOCK_SIZE != 0
                        {
                            return Err(
                                self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE)
                            );
                        }
                        // Padding ciphers will always hold back one block, as
                        // they can't know it is the last one until finalization,
                        // so when there is no data it means there needs to be at
                        // least a block (-1 byte) to hold the possible data.
                        // The last block can never be a full AES_BLOCK_SIZE, as
                        // there must be at least one byte of padding up to
                        // AES_BLOCK_SIZE bytes of padding (ie 0 bytes of output,
                        // all padding), so the max actual data that can be
                        // returned is AES_BLOCK_SIZE - 1
                        let mut outlen = self.buffer.len() + data_len;
                        if outlen == 0 {
                            outlen = AES_BLOCK_SIZE - 1;
                        }
                        outlen
                    }
                }
                CKM_AES_KEY_WRAP_KWP => {
                    if data_len % AES_KW_SEMIBLOCK != 0 || data_len < 16 {
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                    }
                    data_len - AES_KW_SEMIBLOCK
                }
                CKM_AES_KEY_WRAP | CKM_AES_KEY_WRAP_PKCS7 => {
                    if data_len % AES_KW_SEMIBLOCK != 0 || data_len < 24 {
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                    }
                    data_len - AES_KW_SEMIBLOCK
                }
                _ => return Err(self.op_err(CKR_GENERAL_ERROR)),
            }
        } else {
            match self.mech {
                CKM_AES_CCM => {
                    /* Match decrypt_update(), which asks for the whole
                     * plaintext on every call and returns it only once
                     * the last part, with the tag, has arrived. */
                    if self.buffer.len() + data_len
                        > self.params.datalen + self.params.taglen
                    {
                        return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                    }
                    self.params.datalen
                }
                CKM_AES_GCM => {
                    if self.buffer.len() + data_len < self.params.taglen {
                        0
                    } else {
                        self.buffer.len() + data_len
                    }
                }
                CKM_AES_CTR | CKM_AES_CTS => data_len,
                CKM_AES_CBC | CKM_AES_CBC_PAD | CKM_AES_ECB => {
                    ((self.buffer.len() + data_len) / AES_BLOCK_SIZE)
                        * AES_BLOCK_SIZE
                }
                #[cfg(not(feature = "fips"))]
                CKM_AES_CFB8 | CKM_AES_CFB1 | CKM_AES_CFB128 | CKM_AES_OFB => {
                    data_len
                }
                CKM_AES_KEY_WRAP
                | CKM_AES_KEY_WRAP_KWP
                | CKM_AES_KEY_WRAP_PKCS7 => 0,
                _ => return Err(self.op_err(CKR_GENERAL_ERROR)),
            }
        };
        Ok(outlen)
    }
}

impl MessageOperation for AesOperation {
    fn busy(&self) -> bool {
        self.state == OpIntState::Updated
    }
    fn finalize(&mut self) -> Result<()> {
        if self.state == OpIntState::Updated {
            return Err(CKR_OPERATION_ACTIVE)?;
        }
        self.state = OpIntState::Finalized;
        Ok(())
    }
}

impl MsgEncryption for AesOperation {
    /// One Shot message based encryption implementation
    ///
    /// Internally calls [AesOperation::msg_encrypt_begin] and
    /// [AesOperation::msg_encrypt_final]
    fn msg_encrypt(
        &mut self,
        param: CK_VOID_PTR,
        paramlen: CK_ULONG,
        aad: &[u8],
        plain: &[u8],
        cipher: &mut [u8],
    ) -> Result<usize> {
        self.msg_encrypt_begin(param, paramlen, aad)?;
        self.msg_encrypt_final(param, paramlen, plain, cipher)
    }

    /// Begin a new message based encryption
    fn msg_encrypt_begin(
        &mut self,
        param: CK_VOID_PTR,
        paramlen: CK_ULONG,
        aad: &[u8],
    ) -> Result<()> {
        match self.state {
            OpIntState::Initialized => (),
            OpIntState::Updated => return Err(CKR_OPERATION_ACTIVE)?,
            OpIntState::Finalized => {
                return Err(CKR_OPERATION_NOT_INITIALIZED)?
            }
        }
        self.msg_encrypt_new(param, paramlen, aad)
    }

    /// Feeds in the next plaintext buffer to be encrypted
    ///
    /// Returns output data in the provided cipher buffer
    fn msg_encrypt_next(
        &mut self,
        param: CK_VOID_PTR,
        paramlen: CK_ULONG,
        plain: &[u8],
        cipher: &mut [u8],
    ) -> Result<usize> {
        if self.state != OpIntState::Updated {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        let _ = self.check_msg_params(param, paramlen)?;

        if self.mech == CKM_AES_CCM {
            if self.params.datalen > MAX_CCM_BUF {
                return Err(self.op_err(CKR_DATA_LEN_RANGE));
            }
            if plain.len() + self.buffer.len() > self.params.datalen {
                return Err(self.op_err(CKR_DATA_LEN_RANGE));
            }

            /* accumulate for CCM case */
            self.buffer.extend_from_slice(plain);
            return Ok(0);
        }

        /* AES GCM */
        if cipher.len() < plain.len() {
            /* This is the only non-fatal error */
            return Err(error::Error::buf_too_small(plain.len()));
        }

        let ctx = match &mut self.ctx {
            Some(c) => c,
            None => return Err(self.op_err(CKR_GENERAL_ERROR)),
        };

        #[cfg(feature = "fips")]
        self.fips_approval.clear();

        let mut outlen = 0;
        if plain.len() > 0 {
            outlen = ctx
                .update(plain, cipher)
                .or_else(|_| Err(self.op_err(CKR_DEVICE_ERROR)))?;
        }

        #[cfg(feature = "fips")]
        self.fips_approval.update();

        Ok(outlen)
    }

    /// Feeds the final plaintext buffer to be encrypted
    ///
    /// Returns output data in the provided cipher buffer
    fn msg_encrypt_final(
        &mut self,
        param: CK_VOID_PTR,
        paramlen: CK_ULONG,
        plain: &[u8],
        cipher: &mut [u8],
    ) -> Result<usize> {
        if self.state != OpIntState::Updated {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }

        #[cfg(feature = "fips")]
        self.fips_approval.clear();

        if self.mech == CKM_AES_CCM {
            if plain.len() + self.buffer.len() != self.params.datalen {
                return Err(self.op_err(CKR_DATA_LEN_RANGE));
            }
            if cipher.len() < self.params.datalen {
                /* This is the only non-fatal error */
                return Err(error::Error::buf_too_small(self.params.datalen));
            }
        }

        let tagptr = self.check_msg_params(param, paramlen)?;

        let outlen = match self.mech {
            CKM_AES_CCM => {
                let pbuf = if plain.len() < self.params.datalen {
                    self.buffer.extend_from_slice(plain);
                    &self.buffer
                } else {
                    plain
                };
                if pbuf.len() != self.params.datalen {
                    return Err(self.op_err(CKR_DATA_LEN_RANGE));
                }
                if let Some(ctx) = &mut self.ctx {
                    ctx.update(pbuf, cipher).or_else(|_| {
                        self.state = OpIntState::Finalized;
                        Err(CKR_DEVICE_ERROR)
                    })?
                } else {
                    return Err(self.op_err(CKR_GENERAL_ERROR));
                }
            }
            CKM_AES_GCM => {
                self.msg_encrypt_next(param, paramlen, plain, cipher)?
            }
            _ => return Err(self.op_err(CKR_GENERAL_ERROR)),
        };

        let ctx = match &mut self.ctx {
            Some(c) => c,
            None => return Err(self.op_err(CKR_GENERAL_ERROR)),
        };

        if !ctx.finalize(cipher).is_ok_and(|len| len == 0) {
            zeromem(cipher);
            return Err(self.op_err(CKR_DEVICE_ERROR));
        }

        let tagbuf =
            bytes_to_slice_mut(tagptr as *mut u8, self.params.taglen as usize)?;

        if !ctx.get_tag(tagbuf).is_ok() {
            zeromem(cipher);
            return Err(self.op_err(CKR_DEVICE_ERROR));
        }

        #[cfg(feature = "fips")]
        self.fips_approval.finalize();

        self.state = OpIntState::Initialized;
        Ok(outlen)
    }

    /// Provides the expected output buffer size for the provided input
    /// plaintext length based on the selected mode of operation.
    fn msg_encryption_len(
        &mut self,
        data_len: usize,
        fin: bool,
    ) -> Result<usize> {
        if self.state == OpIntState::Finalized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        match self.mech {
            CKM_AES_CCM => {
                if fin {
                    /* CCM is one-shot in OpenSSL: nothing is written to the
                     * cipher buffer until the whole message (whatever was
                     * already buffered by prior msg_encrypt_next calls, plus
                     * this final chunk) has been accumulated. Using
                     * self.params.datalen here would be wrong (and, for the
                     * one-step msg_encrypt entry point, simply unset) before
                     * the per-message CK_CCM_MESSAGE_PARAMS have been parsed
                     * by msg_encrypt_begin/msg_encrypt_new -- buffer.len() +
                     * data_len is always the correct total regardless of
                     * whether that has happened yet. */
                    Ok(self.buffer.len() + data_len)
                } else {
                    /* Intermediate (non-final) chunks are only buffered;
                     * msg_encrypt_next never writes any output for CCM. */
                    Ok(0)
                }
            }
            CKM_AES_GCM => Ok(data_len),
            _ => Err(self.op_err(CKR_GENERAL_ERROR)),
        }
    }
}

impl MsgDecryption for AesOperation {
    /// One Shot message based decryption implementation
    ///
    /// Internally calls [AesOperation::msg_decrypt_begin] and
    /// [AesOperation::msg_decrypt_final]
    fn msg_decrypt(
        &mut self,
        param: CK_VOID_PTR,
        paramlen: CK_ULONG,
        aad: &[u8],
        cipher: &[u8],
        plain: &mut [u8],
    ) -> Result<usize> {
        self.msg_decrypt_begin(param, paramlen, aad)?;
        self.msg_decrypt_final(param, paramlen, cipher, plain)
    }

    /// Begin a new message based decryption
    fn msg_decrypt_begin(
        &mut self,
        param: CK_VOID_PTR,
        paramlen: CK_ULONG,
        aad: &[u8],
    ) -> Result<()> {
        match self.state {
            OpIntState::Initialized => (),
            OpIntState::Updated => return Err(CKR_OPERATION_ACTIVE)?,
            OpIntState::Finalized => {
                return Err(CKR_OPERATION_NOT_INITIALIZED)?
            }
        }
        self.msg_decrypt_new(param, paramlen, aad)
    }

    /// Feeds in the next ciphertext buffer to be decrypted
    ///
    /// Returns output data in the provided plain buffer
    fn msg_decrypt_next(
        &mut self,
        param: CK_VOID_PTR,
        paramlen: CK_ULONG,
        cipher: &[u8],
        plain: &mut [u8],
    ) -> Result<usize> {
        if self.state != OpIntState::Updated {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        let _ = self.check_msg_params(param, paramlen)?;

        if self.mech == CKM_AES_CCM {
            if self.params.datalen > MAX_CCM_BUF {
                return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
            }
            if cipher.len() + self.buffer.len() > self.params.datalen {
                return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
            }

            /* accumulate for CCM case */
            self.buffer.extend_from_slice(cipher);
            return Ok(0);
        }

        /* AES GCM */
        if plain.len() < cipher.len() {
            /* This is the only non-fatal error */
            return Err(error::Error::buf_too_small(cipher.len()));
        }

        let ctx = match &mut self.ctx {
            Some(c) => c,
            None => return Err(self.op_err(CKR_GENERAL_ERROR)),
        };

        #[cfg(feature = "fips")]
        self.fips_approval.clear();

        let mut outlen = 0;
        if cipher.len() > 0 {
            outlen = ctx
                .update(cipher, plain)
                .or_else(|_| Err(self.op_err(CKR_DEVICE_ERROR)))?;
        }

        #[cfg(feature = "fips")]
        self.fips_approval.update();

        Ok(outlen)
    }

    /// Feeds in the final ciphertext buffer to be decrypted
    ///
    /// Returns output data in the provided plain buffer
    fn msg_decrypt_final(
        &mut self,
        param: CK_VOID_PTR,
        paramlen: CK_ULONG,
        cipher: &[u8],
        plain: &mut [u8],
    ) -> Result<usize> {
        if self.state != OpIntState::Updated {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }

        let tagptr = self.check_msg_params(param, paramlen)?;

        #[cfg(feature = "fips")]
        self.fips_approval.clear();

        if self.mech == CKM_AES_CCM {
            if cipher.len() + self.buffer.len() != self.params.datalen {
                return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
            }
            if plain.len() < self.params.datalen {
                /* This is the only non-fatal error */
                return Err(error::Error::buf_too_small(self.params.datalen));
            }
        }

        let tagbuf =
            bytes_to_slice(tagptr as *const u8, self.params.taglen as usize);

        /* The tag must be set first for CCM and does not hurt GCM */
        if let Some(ctx) = &mut self.ctx {
            if ctx.set_tag(tagbuf).is_err() {
                return Err(self.op_err(CKR_DEVICE_ERROR));
            }
        } else {
            return Err(self.op_err(CKR_GENERAL_ERROR));
        }

        let outlen = match self.mech {
            CKM_AES_CCM => {
                let cbuf = if cipher.len() < self.params.datalen {
                    self.buffer.extend_from_slice(cipher);
                    &self.buffer
                } else {
                    cipher
                };
                if cbuf.len() != self.params.datalen {
                    return Err(self.op_err(CKR_ENCRYPTED_DATA_LEN_RANGE));
                }
                if let Some(ctx) = &mut self.ctx {
                    ctx.update(cbuf, plain).or_else(|_| {
                        zeromem(plain);
                        Err(self.op_err(CKR_AEAD_DECRYPT_FAILED))
                    })?
                } else {
                    zeromem(plain);
                    return Err(self.op_err(CKR_GENERAL_ERROR));
                }
            }
            CKM_AES_GCM => {
                let len =
                    self.msg_decrypt_next(param, paramlen, cipher, plain)?;

                /* only AES GCM must and can do this */
                if let Some(ctx) = &mut self.ctx {
                    match ctx.finalize(&mut []) {
                        Ok(len) => {
                            if len != 0 {
                                zeromem(plain);
                                return Err(self.op_err(CKR_DEVICE_ERROR));
                            }
                        }
                        Err(_) => {
                            zeromem(plain);
                            return Err(self.op_err(CKR_AEAD_DECRYPT_FAILED));
                        }
                    }
                } else {
                    return Err(self.op_err(CKR_GENERAL_ERROR));
                }

                len
            }
            _ => return Err(self.op_err(CKR_GENERAL_ERROR)),
        };

        #[cfg(feature = "fips")]
        self.fips_approval.finalize();

        self.state = OpIntState::Initialized;
        Ok(outlen)
    }

    /// Provides the expected output buffer size for the provided input
    /// plaintext length based on the selected mode of operation.
    fn msg_decryption_len(
        &mut self,
        data_len: usize,
        fin: bool,
    ) -> Result<usize> {
        if self.state == OpIntState::Finalized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        match self.mech {
            CKM_AES_CCM => {
                // See the identical comment in msg_encryption_len: CCM is
                // one-shot in OpenSSL, nothing is written to the plaintext
                // buffer until the whole message is available, and
                // self.params.datalen is unset until msg_decrypt_begin has
                // parsed the per-message CK_CCM_MESSAGE_PARAMS -- which,
                // for the one-step msg_decrypt entry point, hasn't happened
                // yet when this is called to probe the required length.
                if fin {
                    Ok(self.buffer.len() + data_len)
                } else {
                    Ok(0)
                }
            }
            CKM_AES_GCM => Ok(data_len),
            _ => Err(self.op_err(CKR_GENERAL_ERROR)),
        }
    }
}

/// Represents an active AES-CMAC operation (RFC 4493).
///
/// _key and _mac as stored in order to make sure the pointers they
/// hold survive for as long as the operations are going on, as we
/// can't be sure openssl is not holding live pointers to the
/// parameters passed into the init functions
#[derive(Debug)]
pub struct AesCmacOperation {
    /// The specific CMAC mechanism being used.
    mech: CK_MECHANISM_TYPE,
    /// Enum indicating the internal operation state.
    state: OpIntState,
    /// The OsslMac context
    ctx: OsslMac,
    /// The MAC length
    maclen: usize,
    /// Option that holds the FIPS indicator
    #[cfg(feature = "fips")]
    fips_approval: FipsApproval,
    /// Optional storage for signatures, used when the signature to verify
    /// is provided at initialization
    signature: Option<Vec<u8>>,
}

impl AesCmacOperation {
    pub const IMPL_MECHS: [CK_MECHANISM_TYPE; 2] =
        [CKM_AES_CMAC, CKM_AES_CMAC_GENERAL];

    /// Initializes and returns a CMAC operation
    pub fn init(
        mech: &CK_MECHANISM,
        key: &Object,
        signature: Option<&[u8]>,
    ) -> Result<AesCmacOperation> {
        let maclen = match mech.mechanism {
            CKM_AES_CMAC_GENERAL => {
                let params = mech.get_parameters::<CK_MAC_GENERAL_PARAMS>()?;
                let val = params as usize;
                if val > AES_BLOCK_SIZE {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                val
            }
            CKM_AES_CMAC => {
                if mech.ulParameterLen != 0 {
                    return Err(CKR_ARGUMENTS_BAD)?;
                }
                AES_BLOCK_SIZE
            }
            _ => return Err(CKR_MECHANISM_INVALID)?,
        };

        let key_data = key.get_attr_as_bytes(CKA_VALUE)?;
        let mac = match key_data.len() {
            16 => MacAlg::CmacAes128,
            24 => MacAlg::CmacAes192,
            32 => MacAlg::CmacAes256,
            _ => return Err(CKR_KEY_INDIGESTIBLE)?,
        };

        #[cfg(feature = "fips")]
        let mut fips_approval = FipsApproval::init();

        let ctx =
            OsslMac::new(osslctx(), mac, OsslSecret::from_slice(&key_data))?;

        #[cfg(feature = "fips")]
        fips_approval.update();

        Ok(AesCmacOperation {
            mech: mech.mechanism,
            state: OpIntState::Initialized,
            ctx: ctx,
            maclen: maclen,
            #[cfg(feature = "fips")]
            fips_approval: fips_approval,
            signature: match signature {
                Some(s) => {
                    if s.len() != maclen {
                        return Err(CKR_SIGNATURE_LEN_RANGE)?;
                    }
                    Some(s.to_vec())
                }
                None => None,
            },
        })
    }

    /// Begins a CMAC computation
    fn begin(&mut self) -> Result<()> {
        if self.state != OpIntState::Initialized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        Ok(())
    }

    /// Feeds in the next data buffer into the CMAC computation
    fn update(&mut self, data: &[u8]) -> Result<()> {
        if self.state == OpIntState::Finalized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        self.state = OpIntState::Updated;

        #[cfg(feature = "fips")]
        self.fips_approval.clear();

        let ret = self.ctx.update(data);

        #[cfg(feature = "fips")]
        self.fips_approval.update();

        Ok(ret?)
    }

    /// Finalizes the CMAC computation and returns the output in the
    /// provided buffer
    fn finalize(&mut self, output: &mut [u8]) -> Result<()> {
        if self.state == OpIntState::Finalized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        /* It is valid to finalize without any update */
        self.state = OpIntState::Finalized;

        #[cfg(feature = "fips")]
        self.fips_approval.clear();

        let mut buf = SecVec::sized(AES_BLOCK_SIZE);
        let outlen = self.ctx.finalize(&mut buf)?;
        if outlen != AES_BLOCK_SIZE {
            return Err(CKR_GENERAL_ERROR)?;
        }

        output.copy_from_slice(&buf[..output.len()]);

        #[cfg(feature = "fips")]
        self.fips_approval_cmac();

        Ok(())
    }

    /// CMAC specific FIPS checks
    #[cfg(feature = "fips")]
    fn fips_approval_cmac(&mut self) {
        /*
         * NIST SP 800-38B A.2:
         * > For most applications, a value for Tlen that is at least 64
         * > should provide sufficient protection against guessing attacks.
         *
         * 64b == 8B
         */
        if self.maclen < 8 {
            self.fips_approval.set(false);
        }
        self.fips_approval.finalize();
    }

    /// Finalizes the CMAC computation and checks the signature
    fn finalize_ver(&mut self, signature: Option<&[u8]>) -> Result<()> {
        let mut computed = vec![0u8; self.maclen];
        self.finalize(computed.as_mut_slice())?;

        let sig = match signature {
            Some(sig) => sig,
            None => match &self.signature {
                Some(sig) => sig.as_slice(),
                None => return Err(CKR_GENERAL_ERROR)?,
            },
        };
        if !constant_time_eq(&computed, sig) {
            return Err(CKR_SIGNATURE_INVALID)?;
        }
        Ok(())
    }
}

impl MechOperation for AesCmacOperation {
    fn mechanism(&self) -> Result<CK_MECHANISM_TYPE> {
        Ok(self.mech)
    }

    fn finalized(&self) -> bool {
        self.state == OpIntState::Finalized
    }
    #[cfg(feature = "fips")]
    fn fips_approved(&self) -> Option<bool> {
        self.fips_approval.approval()
    }
}

/// Implements the (internal) Mac interface for the AES CMAC operation
///
/// All methods just call the related the internal method
impl Mac for AesCmacOperation {
    fn mac(&mut self, data: &[u8], mac: &mut [u8]) -> Result<()> {
        self.begin()?;
        if data.len() > 0 {
            self.update(data)?;
        }
        self.finalize(mac)
    }

    fn mac_update(&mut self, data: &[u8]) -> Result<()> {
        self.update(data)
    }

    fn mac_final(&mut self, mac: &mut [u8]) -> Result<()> {
        self.finalize(mac)
    }

    fn mac_len(&self) -> Result<usize> {
        Ok(self.maclen)
    }
}

/// Implements the Sign interface for the AES CMAC operation
///
/// All methods just call the related the internal method
impl Sign for AesCmacOperation {
    fn sign(&mut self, data: &[u8], signature: &mut [u8]) -> Result<()> {
        self.begin()?;
        if data.len() > 0 {
            self.update(data)?;
        }
        self.finalize(signature)
    }

    fn sign_update(&mut self, data: &[u8]) -> Result<()> {
        self.update(data)
    }

    fn sign_final(&mut self, signature: &mut [u8]) -> Result<()> {
        self.finalize(signature)
    }

    fn signature_len(&self) -> Result<usize> {
        Ok(self.maclen)
    }
}

/// Implements the Verify interface for the AES CMAC operation
///
/// All methods just call the related the internal method
impl Verify for AesCmacOperation {
    fn verify(&mut self, data: &[u8], signature: &[u8]) -> Result<()> {
        self.begin()?;
        if data.len() > 0 {
            self.update(data)?;
        }
        Verify::verify_final(self, signature)
    }

    fn verify_update(&mut self, data: &[u8]) -> Result<()> {
        self.update(data)
    }

    fn verify_final(&mut self, signature: &[u8]) -> Result<()> {
        self.finalize_ver(Some(signature))
    }

    fn signature_len(&self) -> Result<usize> {
        Ok(self.maclen)
    }
}

/// Implements the VerifySignature interface for the AES CMAC operation
///
/// All methods call the internal methods for computation, and then compare
/// the result with the signature stashed by the init function
impl VerifySignature for AesCmacOperation {
    fn verify(&mut self, data: &[u8]) -> Result<()> {
        self.begin()?;
        if data.len() > 0 {
            self.update(data)?;
        }
        VerifySignature::verify_final(self)
    }

    fn verify_update(&mut self, data: &[u8]) -> Result<()> {
        self.update(data)
    }

    fn verify_final(&mut self) -> Result<()> {
        self.finalize_ver(None)
    }
}

/// The AES MAC operation object
///
/// This object is used to hold data for any AES MAC operation
#[derive(Debug)]
pub struct AesMacOperation {
    /// The specific MAC mechanism being used.
    mech: CK_MECHANISM_TYPE,
    /// Enum indicating the internal operation state.
    state: OpIntState,
    /// Buffer to hold one full block of data, will be padded
    padbuf: [u8; AES_BLOCK_SIZE],
    /// Size of the data stiore in the padbuf at any give time
    padlen: usize,
    /// Temporary buffer to hold the output until the last block is returned
    macbuf: [u8; AES_BLOCK_SIZE],
    /// Size of the requested MAC output
    maclen: usize,
    /// Internal encryption operation
    op: AesOperation,
    /// FIPS approval status for the operation.
    #[cfg(feature = "fips")]
    fips_approval: FipsApproval,
    /// Optional storage for signatures, used when the signature to verify
    /// is provided at initialization
    signature: Option<Vec<u8>>,
}

impl Drop for AesMacOperation {
    fn drop(&mut self) {
        zeromem(&mut self.padbuf);
        zeromem(&mut self.macbuf);
    }
}

#[allow(dead_code)]
impl AesMacOperation {
    pub const IMPL_MECHS: [CK_MECHANISM_TYPE; 2] =
        [CKM_AES_MAC, CKM_AES_MAC_GENERAL];

    /// Initializes and returns a MAC operation
    pub fn init(
        mech: &CK_MECHANISM,
        key: &Object,
        signature: Option<&[u8]>,
    ) -> Result<AesMacOperation> {
        let maclen = match mech.mechanism {
            CKM_AES_MAC_GENERAL => {
                let params = mech.get_parameters::<CK_MAC_GENERAL_PARAMS>()?;
                let val = params as usize;

                if val > AES_BLOCK_SIZE {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                val
            }
            CKM_AES_MAC => {
                if mech.ulParameterLen != 0 {
                    return Err(CKR_ARGUMENTS_BAD)?;
                }
                AES_BLOCK_SIZE / 2
            }
            _ => return Err(CKR_MECHANISM_INVALID)?,
        };
        let iv = [0u8; AES_BLOCK_SIZE];
        Ok(AesMacOperation {
            mech: mech.mechanism,
            state: OpIntState::Initialized,
            padbuf: [0; AES_BLOCK_SIZE],
            padlen: 0,
            macbuf: [0; AES_BLOCK_SIZE],
            maclen: maclen,
            op: AesOperation::encrypt_new(
                &CK_MECHANISM {
                    mechanism: CKM_AES_CBC,
                    pParameter: void_ptr!(iv.as_ptr()),
                    ulParameterLen: iv.len() as CK_ULONG,
                },
                key,
            )?,
            #[cfg(feature = "fips")]
            fips_approval: FipsApproval::init(),
            signature: match signature {
                Some(s) => {
                    if s.len() != maclen {
                        return Err(CKR_SIGNATURE_LEN_RANGE)?;
                    }
                    Some(s.to_vec())
                }
                None => None,
            },
        })
    }

    /// Begins a MAC computation
    fn begin(&mut self) -> Result<()> {
        if self.state != OpIntState::Initialized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        Ok(())
    }

    /// Feeds in the next data buffer into the MAC computation
    fn update(&mut self, data: &[u8]) -> Result<()> {
        if self.state == OpIntState::Finalized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        self.state = OpIntState::Updated;

        let mut data_len = self.padlen + data.len();
        let mut cursor = 0;

        if data_len < AES_BLOCK_SIZE {
            self.padbuf[self.padlen..data_len].copy_from_slice(data);
            self.padlen = data_len;
            return Ok(());
        }
        if self.padlen > 0 {
            /* first full block */
            cursor = AES_BLOCK_SIZE - self.padlen;
            self.padbuf[self.padlen..].copy_from_slice(&data[..cursor]);
            let outlen =
                self.op.encrypt_update(&self.padbuf, &mut self.macbuf)?;
            if outlen != AES_BLOCK_SIZE {
                self.state = OpIntState::Finalized;
                return Err(CKR_GENERAL_ERROR)?;
            }
            data_len -= AES_BLOCK_SIZE;
        }

        /* whole blocks */
        while data_len > AES_BLOCK_SIZE {
            let outlen = self.op.encrypt_update(
                &data[cursor..(cursor + AES_BLOCK_SIZE)],
                &mut self.macbuf,
            )?;
            if outlen != AES_BLOCK_SIZE {
                self.state = OpIntState::Finalized;
                return Err(CKR_GENERAL_ERROR)?;
            }
            cursor += AES_BLOCK_SIZE;
            data_len -= AES_BLOCK_SIZE;
        }

        if data_len > 0 {
            self.padbuf[..data_len].copy_from_slice(&data[cursor..]);
        }
        self.padlen = data_len;
        Ok(())
    }

    /// Finalizes the MAC computation and returns the output in the
    /// provided buffer
    fn finalize(&mut self, output: &mut [u8]) -> Result<()> {
        if self.state != OpIntState::Updated {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        self.state = OpIntState::Finalized;

        if output.len() != self.maclen {
            return Err(CKR_GENERAL_ERROR)?;
        }

        if self.padlen > 0 {
            /* last full block */
            self.padbuf[self.padlen..].fill(0);
            let outlen =
                self.op.encrypt_update(&self.padbuf, &mut self.macbuf)?;
            if outlen != AES_BLOCK_SIZE {
                return Err(CKR_GENERAL_ERROR)?;
            }
        }

        output.copy_from_slice(&self.macbuf[..output.len()]);

        #[cfg(feature = "fips")]
        {
            if self.op.fips_approved().is_some_and(|b| b == false) {
                self.fips_approval.set(false);
            }
            self.fips_approval.finalize();
        }
        Ok(())
    }

    /// Finalizes the MAC computation and checks the signature
    fn finalize_ver(&mut self, signature: Option<&[u8]>) -> Result<()> {
        let mut computed = vec![0u8; self.maclen];
        self.finalize(computed.as_mut_slice())?;

        let sig = match signature {
            Some(sig) => sig,
            None => match &self.signature {
                Some(sig) => sig.as_slice(),
                None => return Err(CKR_GENERAL_ERROR)?,
            },
        };
        if !constant_time_eq(&computed, sig) {
            return Err(CKR_SIGNATURE_INVALID)?;
        }
        Ok(())
    }
}

impl MechOperation for AesMacOperation {
    fn mechanism(&self) -> Result<CK_MECHANISM_TYPE> {
        Ok(self.mech)
    }

    fn finalized(&self) -> bool {
        self.state == OpIntState::Finalized
    }
    #[cfg(feature = "fips")]
    fn fips_approved(&self) -> Option<bool> {
        self.fips_approval.approval()
    }
}

/// Implements the Sign interface for the AES MAC operation
///
/// All methods just call the related the internal method
impl Sign for AesMacOperation {
    fn sign(&mut self, data: &[u8], signature: &mut [u8]) -> Result<()> {
        self.begin()?;
        self.update(data)?;
        self.finalize(signature)
    }

    fn sign_update(&mut self, data: &[u8]) -> Result<()> {
        self.update(data)
    }

    fn sign_final(&mut self, signature: &mut [u8]) -> Result<()> {
        self.finalize(signature)
    }

    fn signature_len(&self) -> Result<usize> {
        Ok(self.maclen)
    }
}

/// Implements the Verify interface for the AES MAC operation
///
/// All methods just call the related the internal method
impl Verify for AesMacOperation {
    fn verify(&mut self, data: &[u8], signature: &[u8]) -> Result<()> {
        self.begin()?;
        self.update(data)?;
        Verify::verify_final(self, signature)
    }

    fn verify_update(&mut self, data: &[u8]) -> Result<()> {
        self.update(data)
    }

    fn verify_final(&mut self, signature: &[u8]) -> Result<()> {
        self.finalize_ver(Some(signature))
    }

    fn signature_len(&self) -> Result<usize> {
        Ok(self.maclen)
    }
}

/// Implements the VerifySignature interface for the AES MAC operation
///
/// All methods call the internal methods for computation, and then compare
/// the result with the signature stashed by the init function
impl VerifySignature for AesMacOperation {
    fn verify(&mut self, data: &[u8]) -> Result<()> {
        self.begin()?;
        self.update(data)?;
        VerifySignature::verify_final(self)
    }

    fn verify_update(&mut self, data: &[u8]) -> Result<()> {
        self.update(data)
    }

    fn verify_final(&mut self) -> Result<()> {
        self.finalize_ver(None)
    }
}
