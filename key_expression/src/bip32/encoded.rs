// SPDX-License-Identifier: CC0-1.0

#[cfg(feature = "alloc")]
use alloc::string::{String, ToString as _};
use core::fmt;
use core::str::FromStr;

#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Unstructured};
use crypto::secp256k1;

use super::{
    encode_xkey_header, private_key_payload, ChainCode, ChildNumber, DecodedXkey,
    EncodedXprivDecodeError, EncodedXpubDecodeError, Fingerprint, ParseEncodedXprivError,
    ParseEncodedXpubError, UnknownXkeyVersionError, Xpriv, Xpub,
};

/// An extended private key with uninterpreted version bytes.
///
/// The payload follows BIP-0032. Only the two standard private-key versions can be converted to
/// [`Xpriv`]. This type does not infer a network or script policy from other versions.
///
/// `Debug` is constant. Explicit base58 and binary exports expose the private key,
/// just as they do with [`Xpriv`].
#[derive(Clone, PartialEq, Eq)]
pub struct EncodedXpriv {
    version: [u8; 4],
    depth: u8,
    parent_fingerprint: Fingerprint,
    child_number: ChildNumber,
    chain_code: ChainCode,
    private_key: secp256k1::SecretKey,
}

impl EncodedXpriv {
    /// Decodes a 78-byte extended private key without interpreting the version bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if master metadata is invalid, the private-key prefix is not zero, or
    /// the scalar is invalid.
    pub fn from_byte_array(data: &[u8; 78]) -> Result<Self, EncodedXprivDecodeError> {
        let DecodedXkey { version, depth, parent_fingerprint, child_number, chain_code, key_bytes } =
            DecodedXkey::decode(data).map_err(EncodedXprivDecodeError::Xkey)?;
        let private_key = private_key_payload(key_bytes)
            .ok_or(EncodedXprivDecodeError::InvalidPrivateKeyPrefix)?;
        Ok(Self {
            version,
            depth,
            parent_fingerprint,
            child_number,
            chain_code,
            private_key: secp256k1::SecretKey::from_secret_bytes(*private_key).map_err(|_| {
                EncodedXprivDecodeError::Secp256k1(secp256k1::Error::InvalidSecretKey)
            })?,
        })
    }

    /// Returns the four version bytes in wire order.
    pub fn version_bytes(&self) -> [u8; 4] { self.version }

    /// Returns the 78-byte encoding, including the private key and original version bytes.
    pub fn encode(&self) -> [u8; 78] {
        let mut ret = encode_xkey_header(
            self.version,
            self.depth,
            self.parent_fingerprint,
            self.child_number,
            &self.chain_code,
        );
        ret[46..78].copy_from_slice(self.private_key.as_secret_bytes());
        ret
    }

    /// Formats this private key as an explicit base58check export.
    ///
    /// # Errors
    ///
    /// Returns an error if `fmt` cannot be written to.
    #[allow(clippy::missing_panics_doc)] // A fixed 78-byte payload fits the encoder's small buffer.
    pub fn fmt_base58(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        let mut bytes = self.encode();
        let encoded = base58::Base58CkString::encode(&bytes)
            .expect("78 bytes encode to less than the length limit");
        secp256k1::ffi::non_secure_erase_impl(&mut bytes, [0u8; 78]);
        fmt.write_str(encoded.as_str())
    }

    /// Returns an explicit base58check text export of this private key.
    #[cfg(feature = "alloc")]
    pub fn to_base58(&self) -> String {
        struct Base58String<'a>(&'a EncodedXpriv);
        impl fmt::Display for Base58String<'_> {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { self.0.fmt_base58(f) }
        }
        Base58String(self).to_string()
    }
}

impl From<Xpriv> for EncodedXpriv {
    fn from(key: Xpriv) -> Self {
        Self {
            version: key.version_bytes(),
            depth: key.depth,
            parent_fingerprint: key.parent_fingerprint,
            child_number: key.child_number,
            chain_code: key.chain_code,
            private_key: key.private_key,
        }
    }
}

impl TryFrom<EncodedXpriv> for Xpriv {
    type Error = UnknownXkeyVersionError;

    fn try_from(key: EncodedXpriv) -> Result<Self, Self::Error> {
        let network = Self::network_from_version(key.version)
            .ok_or_else(|| UnknownXkeyVersionError::new(key.version))?;
        Ok(Self {
            network,
            depth: key.depth,
            parent_fingerprint: key.parent_fingerprint,
            child_number: key.child_number,
            chain_code: key.chain_code,
            private_key: key.private_key,
        })
    }
}

impl fmt::Debug for EncodedXpriv {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("EncodedXpriv(<redacted>)") }
}

impl FromStr for EncodedXpriv {
    type Err = ParseEncodedXprivError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut data = base58::decode_check_to_array::<78>(s).map_err(Self::Err::Base58)?;
        let result = Self::from_byte_array(&data).map_err(Self::Err::Decode);
        secp256k1::ffi::non_secure_erase_impl(&mut data, [0u8; 78]);
        result
    }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "serde")]
internals::serde_string_deserialize_impl!(
    EncodedXpriv,
    "a version-preserving extended private key"
);

#[cfg(feature = "alloc")]
#[cfg(feature = "serde")]
impl serde::Serialize for EncodedXpriv {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        struct ExplicitBase58<'a>(&'a EncodedXpriv);
        impl fmt::Display for ExplicitBase58<'_> {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { self.0.fmt_base58(f) }
        }
        serializer.collect_str(&ExplicitBase58(self))
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for EncodedXpriv {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut key = Self::from(u.arbitrary::<Xpriv>()?);
        key.version = u.arbitrary()?;
        Ok(key)
    }
}

/// An extended public key with uninterpreted version bytes.
///
/// The payload follows BIP-0032. Only the two standard public-key versions can be converted to
/// [`Xpub`]. This type does not infer a network or script policy from other versions.
///
/// Use this type to import and re-export keys that use nonstandard version bytes, such as a
/// `zpub` from another wallet. For derivation with a standard `xpub` or `tpub`, convert to
/// [`Xpub`] with [`TryFrom`].
///
/// # Examples
///
/// ```
/// use bitcoin_key_expression::bip32::{EncodedXpub, Xpub};
///
/// let imported = "zpub6jftahH18ngZxUuv6oSniLNrBCSSE1B4EEU59bwTCEt8x6aS6b2mdfLxbS4QS53g\
///                 85SWWP6wexqeer516433gYpZQoJie2tcMYdJ1SYYYAL";
/// let encoded: EncodedXpub = imported.parse().unwrap();
/// let version = encoded.version_bytes();
/// assert_eq!(version, [0x04, 0xb2, 0x47, 0x46]);
/// assert_eq!(encoded.to_string(), imported);
/// assert_eq!(Xpub::try_from(encoded).unwrap_err().version_bytes(), version);
/// ```
#[derive(Copy, Clone, PartialEq, Eq, Debug, PartialOrd, Ord, Hash)]
pub struct EncodedXpub {
    version: [u8; 4],
    depth: u8,
    parent_fingerprint: Fingerprint,
    child_number: ChildNumber,
    chain_code: ChainCode,
    public_key: secp256k1::PublicKey,
}

impl EncodedXpub {
    /// Decodes a 78-byte extended public key without interpreting the version bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if master metadata is invalid or the key is not a valid compressed
    /// public key.
    pub fn from_byte_array(data: &[u8; 78]) -> Result<Self, EncodedXpubDecodeError> {
        let DecodedXkey { version, depth, parent_fingerprint, child_number, chain_code, key_bytes } =
            DecodedXkey::decode(data).map_err(EncodedXpubDecodeError::Xkey)?;
        Ok(Self {
            version,
            depth,
            parent_fingerprint,
            child_number,
            chain_code,
            public_key: secp256k1::PublicKey::from_slice(key_bytes).map_err(|_| {
                EncodedXpubDecodeError::Secp256k1(secp256k1::Error::InvalidPublicKey)
            })?,
        })
    }

    /// Returns the four version bytes in wire order.
    pub fn version_bytes(&self) -> [u8; 4] { self.version }

    /// Returns the 78-byte encoding, including the original version bytes.
    pub fn encode(&self) -> [u8; 78] {
        let mut ret = encode_xkey_header(
            self.version,
            self.depth,
            self.parent_fingerprint,
            self.child_number,
            &self.chain_code,
        );
        ret[45..78].copy_from_slice(&self.public_key.serialize());
        ret
    }
}

impl From<Xpub> for EncodedXpub {
    fn from(key: Xpub) -> Self {
        Self {
            version: key.version_bytes(),
            depth: key.depth,
            parent_fingerprint: key.parent_fingerprint,
            child_number: key.child_number,
            chain_code: key.chain_code,
            public_key: key.public_key,
        }
    }
}

impl TryFrom<EncodedXpub> for Xpub {
    type Error = UnknownXkeyVersionError;

    fn try_from(key: EncodedXpub) -> Result<Self, Self::Error> {
        let network = Self::network_from_version(key.version)
            .ok_or_else(|| UnknownXkeyVersionError::new(key.version))?;
        Ok(Self {
            network,
            depth: key.depth,
            parent_fingerprint: key.parent_fingerprint,
            child_number: key.child_number,
            chain_code: key.chain_code,
            public_key: key.public_key,
        })
    }
}

impl fmt::Display for EncodedXpub {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        base58::Base58CkString::encode(&self.encode())
            .expect("78 bytes encode to less than the length limit")
            .fmt(f)
    }
}

impl FromStr for EncodedXpub {
    type Err = ParseEncodedXpubError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let data = base58::decode_check_to_array::<78>(s).map_err(Self::Err::Base58)?;
        Self::from_byte_array(&data).map_err(Self::Err::Decode)
    }
}

#[cfg(feature = "alloc")]
#[cfg(feature = "serde")]
internals::serde_string_impl!(EncodedXpub, "a version-preserving extended public key");

#[cfg(feature = "arbitrary")]
impl<'a> Arbitrary<'a> for EncodedXpub {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut key = Self::from(u.arbitrary::<Xpub>()?);
        key.version = u.arbitrary()?;
        Ok(key)
    }
}
