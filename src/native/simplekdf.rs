// Copyright 2025 Jakub Jelen
// See LICENSE.txt file for terms

//! This module implements Simple Key Derivation Functions (KDF)

use std::fmt::Debug;

use crate::attribute::{merge_template_attribute, Attribute, CkAttrs};
use crate::config::SimpleKdfPolicy;
use crate::error::Result;
use crate::mechanism::*;
use crate::misc::{bytes_to_vec, SecVec};
use crate::object::{
    DerivePolicy, KeyOrigin, Object, ObjectFactories, ObjectType,
};
use crate::pkcs11::*;
use crate::session::OpIntState;

#[cfg(feature = "fips")]
use crate::fips::FipsApproval;

#[cfg(feature = "fips")]
use crate::fips::indicators::is_key_approved;

/// Minimum number of bytes of a sensitive or unextractable key that
/// `CKM_EXTRACT_KEY_FROM_KEY` may place in a derived key under
/// `SimpleKdfPolicy::Strict` (or the full key length if shorter).
const MIN_PROTECTED_DERIVE_LEN: usize = 16;

/// Returns true if `mech` is one of the legacy Simple KDF mechanisms that
/// manipulate raw secret key bytes.
fn is_simple_kdf_mech(mech: CK_MECHANISM_TYPE) -> bool {
    matches!(
        mech,
        CKM_CONCATENATE_BASE_AND_KEY
            | CKM_CONCATENATE_BASE_AND_DATA
            | CKM_CONCATENATE_DATA_AND_BASE
            | CKM_XOR_BASE_AND_DATA
            | CKM_EXTRACT_KEY_FROM_KEY
    )
}

/// Represents the information about a key we use to derive other keys.
///
/// This is extracted at one place to be able to safely zeroize the
/// key value, rather than exporting it and keeping it around for
/// longer time
#[derive(Debug)]
struct KeyInfo {
    /// Value of the key `CKA_SENSITIVE` attribute
    sensitive: bool,
    /// Value of the key `CKA_EXTRACTABLE` attribute
    extractable: bool,
    /// Value of the key `CKA_ALWAYS_SENSITIVE` attribute
    always_sensitive: bool,
    /// Value of the key `CKA_NEVER_EXTRACTABLE` attribute
    never_extractable: bool,
    /// Value of the key `CKA_KEY_GEN_MECHANISM` attribute
    key_gen_mech: CK_MECHANISM_TYPE,
    /// Value of the key `CKA_DERIVE_TEMPLATE` attribute, if present
    derive_template: Option<Attribute>,
    /// Value of the key itself (`CKA_VALUE` attribute)
    value: SecVec,
}

impl KeyInfo {
    /// Create a new key info from the given kkey `Object`
    pub fn new_from_object(obj: &Object) -> Result<KeyInfo> {
        Ok(KeyInfo {
            sensitive: obj.is_sensitive(),
            extractable: obj.is_extractable(),
            always_sensitive: obj.is_always_sensitive(),
            never_extractable: obj.is_never_extractable(),
            key_gen_mech: obj
                .get_attr_as_ulong(CKA_KEY_GEN_MECHANISM)
                .unwrap_or(CK_UNAVAILABLE_INFORMATION),
            derive_template: obj.get_attr(CKA_DERIVE_TEMPLATE).cloned(),
            value: obj.get_attr_as_bytes(CKA_VALUE)?.into(),
        })
    }

    /// Returns true if the key must not be revealed in plaintext
    fn is_protected(&self) -> bool {
        self.sensitive || !self.extractable
    }
}

/// Represents a Simple Key Derivation Function (KDF) operation
///
/// This handles mechanisms like `CKM_CONCATENATE_*`, and
/// `CKM_XOR_BASE_AND_DATA`.
#[derive(Debug)]
pub struct SimpleKDFOperation {
    /// The specific PKCS#11 Simple KDF mechanism being used
    mechinfo: &'static MechanismInfo,
    /// Enum indicating the internal operation state.
    state: OpIntState,
    /// The additional key handle in CKM_CONCATENATE_BASE_AND_KEY
    key_handle: Option<[CK_OBJECT_HANDLE; 1]>,
    /// The additional key in CKM_CONCATENATE_BASE_AND_KEY
    key_info: Option<KeyInfo>,
    /// The additional data to concatenate
    data: Option<Vec<u8>>,
    /// The bit offset for CKM_EXTRACT_KEY_FROM_KEY
    bit_offset: Option<CK_ULONG>,
    #[cfg(feature = "fips")]
    fips_approval: FipsApproval,
}

unsafe impl Send for SimpleKDFOperation {}
unsafe impl Sync for SimpleKDFOperation {}

impl SimpleKDFOperation {
    /// Creates a new Simple KDF operation based on the provided mechanism
    ///
    /// Dispatches to specific constructors based on the mechanism type.
    pub fn new(
        mech: &CK_MECHANISM,
        mechinfo: &'static MechanismInfo,
    ) -> Result<SimpleKDFOperation> {
        match mech.mechanism {
            CKM_CONCATENATE_BASE_AND_KEY => {
                let object_handle =
                    mech.get_parameters::<CK_OBJECT_HANDLE>()?;
                Ok(SimpleKDFOperation {
                    mechinfo: mechinfo,
                    state: OpIntState::Initialized,
                    key_handle: Some([object_handle]),
                    key_info: None,
                    data: None,
                    bit_offset: None,
                    #[cfg(feature = "fips")]
                    fips_approval: FipsApproval::init(),
                })
            }
            CKM_CONCATENATE_BASE_AND_DATA
            | CKM_CONCATENATE_DATA_AND_BASE
            | CKM_XOR_BASE_AND_DATA => {
                let params =
                    mech.get_parameters::<CK_KEY_DERIVATION_STRING_DATA>()?;

                let data = bytes_to_vec(params.pData, params.ulLen as usize);
                if data.len() < 1 {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                Ok(SimpleKDFOperation {
                    mechinfo: mechinfo,
                    state: OpIntState::Initialized,
                    key_handle: None,
                    key_info: None,
                    data: Some(data),
                    bit_offset: None,
                    #[cfg(feature = "fips")]
                    fips_approval: FipsApproval::init(),
                })
            }
            CKM_EXTRACT_KEY_FROM_KEY => {
                let params = mech.get_parameters::<CK_EXTRACT_PARAMS>()?;
                Ok(SimpleKDFOperation {
                    mechinfo: mechinfo,
                    state: OpIntState::Initialized,
                    key_handle: None,
                    key_info: None,

                    data: None,
                    bit_offset: Some(params),
                    #[cfg(feature = "fips")]
                    fips_approval: FipsApproval::init(),
                })
            }
            _ => return Err(CKR_MECHANISM_INVALID)?,
        }
    }
}

impl MechOperation for SimpleKDFOperation {
    fn mechinfo(&self) -> Result<&MechanismInfo> {
        Ok(self.mechinfo)
    }

    fn finalized(&self) -> bool {
        self.state == OpIntState::Finalized
    }
    #[cfg(feature = "fips")]
    fn fips_approved(&self) -> Option<bool> {
        self.fips_approval.approval()
    }
    fn requires_objects(&self) -> Result<&[CK_OBJECT_HANDLE]> {
        if let Some(h) = &self.key_handle {
            return Ok(h);
        }
        Err(CKR_OK)?
    }
    fn receives_objects(&mut self, objs: &[&Object]) -> Result<()> {
        if objs.len() != 1 {
            return Err(CKR_GENERAL_ERROR)?;
        }
        objs[0].check_key_ops(
            CKO_SECRET_KEY,
            CK_UNAVAILABLE_INFORMATION,
            CKA_DERIVE,
        )?;
        self.key_info = Some(KeyInfo::new_from_object(objs[0])?);

        #[cfg(feature = "fips")]
        self.fips_approval.set(is_key_approved(objs[0], CKF_DERIVE));

        Ok(())
    }
}

impl Derive for SimpleKDFOperation {
    /// Performs the appropriate Simple KDF derivation based on the mechanism used
    fn derive(
        &mut self,
        key: &Object,
        template: &[CK_ATTRIBUTE],
        _mechanisms: &Mechanisms,
        objfactories: &ObjectFactories,
    ) -> Result<Vec<Object>> {
        if self.state == OpIntState::Finalized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        self.state = OpIntState::Finalized;

        let policy = SimpleKdfPolicy::active();
        if policy == SimpleKdfPolicy::Disabled {
            return Err(CKR_MECHANISM_INVALID)?;
        }

        key.check_key_ops(
            CKO_SECRET_KEY,
            CK_UNAVAILABLE_INFORMATION,
            CKA_DERIVE,
        )?;
        let base_key_info = KeyInfo::new_from_object(key)?;

        let any_protected = base_key_info.is_protected()
            || self.key_info.as_ref().map_or(false, |k| k.is_protected());
        /* Merge CKA_DERIVE_TEMPLATE attributes from both the base key and
         * (for CKM_CONCATENATE_BASE_AND_KEY) the secondary key into the
         * caller's template before defaulting attributes or selecting factory.
         * Note: factory.key_derive() / internal_key_derive() will merge the
         * base key's CKA_DERIVE_TEMPLATE a second time, which is an expected
         * idempotent no-op because match_ck_attr finds identical values.
         * Merging here before factory selection is necessary so CKA_CLASS
         * and CKA_KEY_TYPE in the derive template can influence factory resolution. */
        let merged_base_tmpl;
        let tmpl_after_base: &[CK_ATTRIBUTE] =
            match &base_key_info.derive_template {
                Some(dt) => {
                    merged_base_tmpl = merge_template_attribute(dt, template)?;
                    merged_base_tmpl.as_slice()
                }
                None => template,
            };

        let merged_other_tmpl;
        let effective_template: &[CK_ATTRIBUTE] = match self
            .key_info
            .as_ref()
            .and_then(|k| k.derive_template.as_ref())
        {
            Some(dt) => {
                merged_other_tmpl =
                    merge_template_attribute(dt, tmpl_after_base)?;
                merged_other_tmpl.as_slice()
            }
            None => tmpl_after_base,
        };

        let mut tmpl = CkAttrs::from(effective_template);
        tmpl.add_missing_ulong(CKA_CLASS, &CKO_SECRET_KEY);
        tmpl.add_missing_ulong(CKA_KEY_TYPE, &CKK_GENERIC_SECRET);
        let factory =
            objfactories.get_obj_factory_from_key_template(tmpl.as_slice())?;
        let mut dkey = factory.as_key_factory()?.key_derive(
            tmpl.as_slice(),
            KeyOrigin::Derive(
                self.mechinfo.mech_type,
                key,
                DerivePolicy::Inherited,
            ),
        )?;

        let other_data_len = match self.mechinfo.mech_type {
            CKM_CONCATENATE_BASE_AND_KEY => {
                let another_key_info = match &self.key_info {
                    Some(k) => k,
                    None => return Err(CKR_MECHANISM_PARAM_INVALID)?,
                };
                another_key_info.value.len()
            }
            CKM_CONCATENATE_BASE_AND_DATA
            | CKM_CONCATENATE_DATA_AND_BASE
            | CKM_XOR_BASE_AND_DATA => match &self.data {
                Some(d) => d.len(),
                None => return Err(CKR_MECHANISM_PARAM_INVALID)?,
            },
            CKM_EXTRACT_KEY_FROM_KEY => 0,
            _ => return Err(CKR_MECHANISM_INVALID)?,
        };

        let key_sensitive = base_key_info.sensitive
            || self.key_info.as_ref().map_or(false, |k| k.sensitive);
        let key_extractable = base_key_info.extractable
            && self.key_info.as_ref().map_or(true, |k| k.extractable);
        let key_always_sensitive = base_key_info.always_sensitive
            && self.key_info.as_ref().map_or(true, |k| k.always_sensitive);
        let key_never_extractable = base_key_info.never_extractable
            && self.key_info.as_ref().map_or(true, |k| k.never_extractable);

        /* We need an additional test for sensitivity/extractability because
         * for CKM_CONCATENATE_BASE_AND_KEY the result depends on both keys
         * but KeyOrigin only includes the base key, so this takes into
         * account the contribution of the "other" key (self.key_info) */
        let sensitive = match tmpl.find_attr(CKA_SENSITIVE) {
            Some(attr) => {
                let s = attr.to_bool()?;
                if key_sensitive && !s {
                    return Err(CKR_TEMPLATE_INCONSISTENT)?;
                }
                s
            }
            None => key_sensitive || dkey.is_sensitive(),
        };
        dkey.set_attr(Attribute::from_bool(CKA_SENSITIVE, sensitive))?;

        let extractable = match tmpl.find_attr(CKA_EXTRACTABLE) {
            Some(attr) => {
                let e = attr.to_bool()?;
                if !key_extractable && e {
                    return Err(CKR_TEMPLATE_INCONSISTENT)?;
                }
                e
            }
            None => key_extractable && dkey.is_extractable(),
        };
        dkey.set_attr(Attribute::from_bool(CKA_EXTRACTABLE, extractable))?;

        let always_sensitive = key_always_sensitive && sensitive;
        dkey.set_attr(Attribute::from_bool(
            CKA_ALWAYS_SENSITIVE,
            always_sensitive,
        ))?;
        let never_extractable = key_never_extractable && !extractable;
        dkey.set_attr(Attribute::from_bool(
            CKA_NEVER_EXTRACTABLE,
            never_extractable,
        ))?;

        let outlen = match self.mechinfo.mech_type {
            CKM_XOR_BASE_AND_DATA => {
                std::cmp::min(base_key_info.value.len(), other_data_len)
            }
            CKM_EXTRACT_KEY_FROM_KEY => base_key_info.value.len(),
            _ => base_key_info.value.len() + other_data_len,
        };

        // check the length is compatible with the key type. Add default if missing
        let keylen = if let Some(a) = tmpl.find_attr(CKA_VALUE_LEN) {
            usize::try_from(a.to_ulong()?)?
        } else if let Some(a) = dkey.get_attr(CKA_VALUE_LEN) {
            usize::try_from(a.to_ulong()?)?
        } else {
            match factory.as_secret_key_factory()?.recommend_key_size(outlen) {
                Ok(len) => len,
                Err(_) => return Err(CKR_TEMPLATE_INCONSISTENT)?,
            }
        };

        /* Per PKCS#11 §6.43.5, CKM_EXTRACT_KEY_FROM_KEY wraps around to bit 0
         * when extraction passes the end of the base key. Only bit_offset must
         * lie within the base key and keylen must not exceed the base key
         * length (so no bit is extracted twice). */
        if self.mechinfo.mech_type == CKM_EXTRACT_KEY_FROM_KEY {
            let bit_offset =
                self.bit_offset.ok_or(CKR_MECHANISM_PARAM_INVALID)?;
            let available_bits = CK_ULONG::try_from(base_key_info.value.len())?
                .checked_mul(8)
                .ok_or(CKR_MECHANISM_PARAM_INVALID)?;
            if bit_offset >= available_bits {
                return Err(CKR_MECHANISM_PARAM_INVALID)?;
            }
            if keylen > base_key_info.value.len() {
                return Err(CKR_TEMPLATE_INCONSISTENT)?;
            }
        } else if keylen > outlen {
            return Err(CKR_TEMPLATE_INCONSISTENT)?;
        }

        /* Under Strict policy, protect sensitive/unextractable keys against
         * Clulow short-derived-key oracle attacks (including multi-step
         * pad+extract and chained shift+truncate bypasses):
         *  1. Concatenation and XOR may never truncate a protected input key.
         *  2. CKM_EXTRACT_KEY_FROM_KEY may not extract from a key produced
         *     by a simple KDF (which could contain attacker-known padding)
         *     and must retain at least MIN_PROTECTED_DERIVE_LEN bytes (or
         *     the entire key if shorter). */
        if any_protected && policy != SimpleKdfPolicy::Legacy {
            match self.mechinfo.mech_type {
                CKM_CONCATENATE_BASE_AND_KEY
                | CKM_CONCATENATE_BASE_AND_DATA
                | CKM_CONCATENATE_DATA_AND_BASE => {
                    if keylen < outlen {
                        return Err(CKR_TEMPLATE_INCONSISTENT)?;
                    }
                }
                CKM_XOR_BASE_AND_DATA => {
                    if other_data_len < base_key_info.value.len()
                        || keylen < base_key_info.value.len()
                    {
                        return Err(CKR_TEMPLATE_INCONSISTENT)?;
                    }
                }
                CKM_EXTRACT_KEY_FROM_KEY => {
                    if is_simple_kdf_mech(base_key_info.key_gen_mech) {
                        return Err(CKR_KEY_FUNCTION_NOT_PERMITTED)?;
                    }
                    let floor = std::cmp::min(
                        MIN_PROTECTED_DERIVE_LEN,
                        base_key_info.value.len(),
                    );
                    if keylen < floor {
                        return Err(CKR_TEMPLATE_INCONSISTENT)?;
                    }
                }
                _ => (),
            }
        }

        let mut secret = SecVec::with_capacity(outlen);
        match self.mechinfo.mech_type {
            CKM_CONCATENATE_BASE_AND_KEY => {
                secret.extend_from_slice(&base_key_info.value);
                if let Some(k) = &self.key_info {
                    secret.extend_from_slice(&k.value);
                } else {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                secret.reduce(keylen)?;
            }
            CKM_CONCATENATE_BASE_AND_DATA => {
                secret.extend_from_slice(&base_key_info.value);
                if let Some(d) = &self.data {
                    secret.extend_from_slice(&d);
                } else {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                secret.reduce(keylen)?;
            }
            CKM_CONCATENATE_DATA_AND_BASE => {
                if let Some(d) = &self.data {
                    secret.extend_from_slice(&d);
                } else {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                secret.extend_from_slice(&base_key_info.value);
                secret.reduce(keylen)?;
            }
            CKM_XOR_BASE_AND_DATA => {
                if let Some(d) = &self.data {
                    secret.extend_from_slice(&d);
                } else {
                    return Err(CKR_MECHANISM_PARAM_INVALID)?;
                }
                secret
                    .iter_mut()
                    .zip(base_key_info.value.iter())
                    .for_each(|(k, b)| *k ^= *b);
                secret.reduce(keylen)?;
            }
            CKM_EXTRACT_KEY_FROM_KEY => {
                let bit_offset =
                    self.bit_offset.ok_or(CKR_MECHANISM_PARAM_INVALID)?
                        as usize;
                secret.resize(keylen, 0);

                /* TODO: optimize this using u128::rotate_left() */
                let bit_shift = bit_offset % 8;
                let base_byte = (bit_offset - bit_shift) / 8;

                for i in 0..keylen {
                    /* take each output byte from a 16 bit window over
                     * two consecutive base bytes, so that no shift is
                     * ever as wide as a byte, even when bit_shift is 0 */
                    let window = u16::from_be_bytes([
                        base_key_info.value[(base_byte + i) % outlen],
                        base_key_info.value[(base_byte + i + 1) % outlen],
                    ]);
                    secret[i] = (window >> (8 - bit_shift)) as u8;
                }
            }
            _ => return Err(CKR_MECHANISM_INVALID)?,
        }

        factory
            .as_secret_key_factory()?
            .set_key(&mut dkey, secret)?;

        #[cfg(feature = "fips")]
        self.fips_approval.finalize();

        Ok(vec![dkey])
    }
}

enum AttrSource {
    DefaultBool(&'static CK_BBOOL),
    CopyFrom(CK_ATTRIBUTE_TYPE),
}

struct PubkeyAttrRule {
    pub_attr: CK_ATTRIBUTE_TYPE,
    source: AttrSource,
}

macro_rules! attr_init {
    ($attr:expr => false) => {
        PubkeyAttrRule {
            pub_attr: $attr,
            source: AttrSource::DefaultBool(&CK_FALSE),
        }
    };
    ($attr:expr => true) => {
        PubkeyAttrRule {
            pub_attr: $attr,
            source: AttrSource::DefaultBool(&CK_TRUE),
        }
    };
    ($attr:expr => $src:expr) => {
        PubkeyAttrRule {
            pub_attr: $attr,
            source: AttrSource::CopyFrom($src),
        }
    };
}

const PUBKEY_ATTR_DEFAULTS: &[PubkeyAttrRule] = &[
    attr_init!(CKA_TOKEN => false),
    attr_init!(CKA_PRIVATE => false),
    attr_init!(CKA_MODIFIABLE => true),
    // The following are specified in 6.43.8 as defaults, but elsewhere it
    // says they can never be set in a template, and they are fully handled
    // internally by our object creation code. We leave them here commented
    // to avoid later attempts at "fixing" this list. Some of these
    // attributes, furthermore, exists only for private keys and not public
    // keys in our implementation.
    // attr_init!(CKA_LOCAL => false),
    // attr_init!(CKA_SENSITIVE => false),
    // attr_init!(CKA_ALWAYS_SENSITIVE => false),
    // attr_init!(CKA_EXTRACTABLE => true),
    // attr_init!(CKA_NEVER_EXTRACTABLE => false),
    attr_init!(CKA_COPYABLE => true),
    attr_init!(CKA_DESTROYABLE => false),
    attr_init!(CKA_ENCRYPT => CKA_DECRYPT),
    attr_init!(CKA_VERIFY => CKA_SIGN),
    attr_init!(CKA_VERIFY_RECOVER => CKA_SIGN_RECOVER),
    attr_init!(CKA_WRAP => CKA_UNWRAP),
    attr_init!(CKA_DERIVE => CKA_DERIVE),
    attr_init!(CKA_ID => CKA_ID),
    attr_init!(CKA_START_DATE => CKA_START_DATE),
    attr_init!(CKA_END_DATE => CKA_END_DATE),
    attr_init!(CKA_SUBJECT => CKA_SUBJECT),
    attr_init!(CKA_PUBLIC_KEY_INFO => CKA_PUBLIC_KEY_INFO),
    // We need to handle this manually post-facto because the object
    // creation rules prohibit adding this to the template
    // attr_init!(CKA_KEY_GEN_MECHANISM => CKA_KEY_GEN_MECHANISM),

    // This is not handled yet, setting it will always result in an error
    // attr_init!(CKA_TRUSTED => CKA_TRUSTED),

    // Not mentioned in 6.43.8 but necessary for ML-KEM
    attr_init!(CKA_ENCAPSULATE => CKA_DECAPSULATE),
];

/// Represents a public key from private key derivation operation
#[derive(Debug)]
pub struct PubFromPrivOperation {
    /// The specific PKCS#11 Simple KDF mechanism being used
    mechinfo: &'static MechanismInfo,
    /// Enum indicating the internal operation state.
    state: OpIntState,
    #[cfg(feature = "fips")]
    fips_approval: FipsApproval,
}

unsafe impl Send for PubFromPrivOperation {}
unsafe impl Sync for PubFromPrivOperation {}

impl PubFromPrivOperation {
    /// Creates a new public key from private key derivation operation
    pub fn new(
        mech: &CK_MECHANISM,
        mechinfo: &'static MechanismInfo,
    ) -> Result<Self> {
        if mech.mechanism != CKM_PUB_KEY_FROM_PRIV_KEY {
            return Err(CKR_MECHANISM_INVALID)?;
        }
        // This mechanism has no parameters
        if !mech.pParameter.is_null() || mech.ulParameterLen != 0 {
            return Err(CKR_MECHANISM_PARAM_INVALID)?;
        }

        Ok(PubFromPrivOperation {
            mechinfo: mechinfo,
            state: OpIntState::Initialized,
            #[cfg(feature = "fips")]
            fips_approval: FipsApproval::init(),
        })
    }
}

impl MechOperation for PubFromPrivOperation {
    fn mechinfo(&self) -> Result<&MechanismInfo> {
        Ok(self.mechinfo)
    }

    fn finalized(&self) -> bool {
        self.state == OpIntState::Finalized
    }
    #[cfg(feature = "fips")]
    fn fips_approved(&self) -> Option<bool> {
        self.fips_approval.approval()
    }
    fn requires_objects(&self) -> Result<&[CK_OBJECT_HANDLE]> {
        Err(CKR_OK)?
    }
    fn receives_objects(&mut self, objs: &[&Object]) -> Result<()> {
        if !objs.is_empty() {
            Err(CKR_GENERAL_ERROR)?
        }
        Ok(())
    }
}

impl Derive for PubFromPrivOperation {
    fn derive(
        &mut self,
        key: &Object,
        template: &[CK_ATTRIBUTE],
        _mechanisms: &Mechanisms,
        objfactories: &ObjectFactories,
    ) -> Result<Vec<Object>> {
        if self.state == OpIntState::Finalized {
            return Err(CKR_OPERATION_NOT_INITIALIZED)?;
        }
        self.state = OpIntState::Finalized;

        // key must be a private key
        // It does not need to allow derivation, as this is a pseudo
        // mechanism that is alaways usable for any private key
        if key.get_class() != CKO_PRIVATE_KEY {
            return Err(CKR_KEY_TYPE_INCONSISTENT)?;
        }

        let key_type = match key.get_attr_as_ulong(CKA_KEY_TYPE) {
            Ok(k) => k,
            Err(_) => return Err(CKR_KEY_HANDLE_INVALID)?,
        };

        let mut pub_tmpl = CkAttrs::from(template);

        // Ensure class and key type are set correctly.
        // If template has them, they must be correct. If not, we add them.
        if let Some(attr) = pub_tmpl.get_ulong(CKA_CLASS)? {
            if attr != CKO_PUBLIC_KEY {
                return Err(CKR_TEMPLATE_INCONSISTENT)?;
            }
        } else {
            pub_tmpl.add_ulong(CKA_CLASS, &CKO_PUBLIC_KEY);
        }
        if let Some(val) = pub_tmpl.get_ulong(CKA_KEY_TYPE)? {
            if val != key_type {
                return Err(CKR_TEMPLATE_INCONSISTENT)?;
            }
        } else {
            pub_tmpl.add_ulong(CKA_KEY_TYPE, &key_type);
        }

        // Apply rules for default values or copying from private key
        for rule in PUBKEY_ATTR_DEFAULTS {
            match rule.source {
                AttrSource::DefaultBool(val) => {
                    pub_tmpl.add_missing_bool(rule.pub_attr, val);
                }
                AttrSource::CopyFrom(priv_attr) => {
                    if let Some(attr) = key.get_attr(priv_attr) {
                        pub_tmpl.add_missing_slice(
                            rule.pub_attr,
                            attr.get_value().as_slice(),
                        )?;
                    }
                }
            }
        }

        let pubtype = ObjectType::new(CKO_PUBLIC_KEY, key_type);
        let key_factory =
            objfactories.get_factory(pubtype)?.as_public_key_factory()?;
        let mut pub_key = key_factory.pub_from_private(key, pub_tmpl)?;

        if let Some(attr) = key.get_attr(CKA_KEY_GEN_MECHANISM) {
            pub_key.set_attr(attr.clone())?;
        }

        Ok(vec![pub_key])
    }
}
