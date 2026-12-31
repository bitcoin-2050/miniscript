// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The form of a signature in a script, and whether it is right.

use secp256k1::{Message, PublicKey, XOnlyPublicKey, ecdsa, schnorr};

use crate::sighash::SighashType;

/// The shortest and the longest ECDSA signature, their hash type included (BIP66).
const ECDSA_BYTES: core::ops::RangeInclusive<usize> = 9..=73;
/// A signature of BIP340, without its hash type.
const SCHNORR_BYTES: usize = 64;
/// The marks of a list and of a number in DER.
const DER_LIST: u8 = 0x30;
const DER_NUMBER: u8 = 0x02;
const SIGN_BIT: u8 = 0x80;

/// Whether `signature` is written as BIP66 asks, with a hash type that nodes relay behind it.
pub(crate) fn is_ecdsa_signature(signature: &[u8]) -> bool {
    let Some((sighash_type, der)) = signature.split_last() else {
        return false;
    };
    let has_a_known_type = SighashType(u32::from(*sighash_type)).is_ecdsa();
    has_a_known_type && ECDSA_BYTES.contains(&signature.len()) && is_strict_der(der)
}

/// A list of two numbers, and nothing after them.
fn is_strict_der(der: &[u8]) -> bool {
    let [DER_LIST, length, numbers @ ..] = der else {
        return false;
    };
    if usize::from(*length) != numbers.len() {
        return false;
    }
    let after_both = after_a_number(numbers).and_then(after_a_number);
    after_both.is_some_and(<[u8]>::is_empty)
}

/// What follows a number above zero, written in no more bytes than it needs.
fn after_a_number(der: &[u8]) -> Option<&[u8]> {
    let [DER_NUMBER, length, rest @ ..] = der else {
        return None;
    };
    let (number, after) = rest.split_at_checked(usize::from(*length))?;
    let is_well_written = match number {
        [] => false,
        [0, next, ..] => next & SIGN_BIT != 0,
        [first, ..] => first & SIGN_BIT == 0,
    };
    is_well_written.then_some(after)
}

/// Whether `signature` is as long as one of BIP340, with or without a hash type that taproot knows. The default one is never written.
pub(crate) fn is_schnorr_signature(signature: &[u8]) -> bool {
    schnorr_parts(signature).is_some()
}

fn schnorr_parts(signature: &[u8]) -> Option<([u8; SCHNORR_BYTES], SighashType)> {
    let (signature, sighash_type) = signature.split_first_chunk::<SCHNORR_BYTES>()?;
    let sighash_type = match sighash_type {
        [] => SighashType::DEFAULT,
        [written] => Some(SighashType(u32::from(*written))).filter(|written| written.is_ecdsa())?,
        _ => return None,
    };
    Some((*signature, sighash_type))
}

/// Whether `signature` is one of `key` over the hash that `hash_for` gives for its type.
pub(crate) fn verify_ecdsa(
    key: &[u8],
    signature: &[u8],
    hash_for: impl FnOnce(SighashType) -> Option<[u8; 32]>,
) -> bool {
    if !is_ecdsa_signature(signature) {
        return false;
    }
    let Some((sighash_type, der)) = signature.split_last() else {
        return false;
    };
    let (Ok(key), Ok(mut read)) = (PublicKey::from_slice(key), ecdsa::Signature::from_der(der))
    else {
        return false;
    };
    // The network takes both forms of a signature in a block; the library, the smaller one alone.
    read.normalize_s();
    let hash = hash_for(SighashType(u32::from(*sighash_type)));
    hash.is_some_and(|hash| ecdsa::verify(&read, Message::from_digest(hash), &key).is_ok())
}

/// The same for a signature of BIP340.
pub(crate) fn verify_schnorr(
    key: &[u8],
    signature: &[u8],
    hash_for: impl FnOnce(SighashType) -> Option<[u8; 32]>,
) -> bool {
    let Some((signature, sighash_type)) = schnorr_parts(signature) else {
        return false;
    };
    let key: Result<[u8; 32], _> = key.try_into();
    let key = key
        .ok()
        .and_then(|key| XOnlyPublicKey::from_byte_array(key).ok());
    let (Some(key), Some(hash)) = (key, hash_for(sighash_type)) else {
        return false;
    };
    schnorr::verify(&schnorr::Signature::from_byte_array(signature), &hash, &key).is_ok()
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use secp256k1::SecretKey;

    use super::*;

    const EVERYTHING: u8 = 1;
    const HASH: [u8; 32] = [9; 32];
    /// Where the second number starts in a signature of 64 bytes.
    const SECOND_NUMBER: usize = 32;

    /// A signature whose two numbers have these bytes, with its hash type behind it.
    fn written(first: &[u8], second: &[u8], sighash_type: u8) -> Vec<u8> {
        let number = |bytes: &[u8]| {
            let length = u8::try_from(bytes.len()).unwrap();
            [&[DER_NUMBER, length][..], bytes].concat()
        };
        let numbers = [number(first), number(second)].concat();
        let length = u8::try_from(numbers.len()).unwrap();
        [&[DER_LIST, length][..], &numbers, &[sighash_type]].concat()
    }

    /// The other form of `signature`, whose second number is counted from the end: as right for the network, and refused by the library as it is.
    fn with_the_larger_number(signature: &ecdsa::Signature) -> Vec<u8> {
        let mut bytes = signature.serialize_compact();
        let second: [u8; 32] = bytes[SECOND_NUMBER..].try_into().unwrap();
        let negated = SecretKey::from_secret_bytes(second).unwrap().negate();
        bytes[SECOND_NUMBER..].copy_from_slice(&negated.to_secret_bytes());
        let other_form = ecdsa::Signature::from_compact(&bytes).unwrap();
        let mut written = other_form.serialize_der().to_vec();
        written.push(EVERYTHING);
        written
    }

    #[test]
    fn passing_both_forms_of_a_signature_are_right() {
        let secret = SecretKey::from_secret_bytes([7; 32]).unwrap();
        let key = PublicKey::from_secret_key(&secret).serialize();
        let signature = ecdsa::sign(Message::from_digest(HASH), &secret);
        let ordinary = [&signature.serialize_der()[..], &[EVERYTHING]].concat();
        let larger = with_the_larger_number(&signature);
        assert_ne!(ordinary, larger);
        for form in [&ordinary, &larger] {
            assert!(verify_ecdsa(&key, form, |_type| Some(HASH)));
            assert!(!verify_ecdsa(&key, form, |_type| Some([8; 32])));
        }
    }

    /// Two numbers of 33 bytes make the longest signature that there is: BIP66 has nothing of 74 bytes.
    #[test]
    fn breaking_a_signature_longer_than_any_is_none() {
        let is_one = |first, second| {
            let numbers = [vec![1; first], vec![1; second]];
            is_ecdsa_signature(&written(&numbers[0], &numbers[1], EVERYTHING))
        };
        assert!(is_one(33, 33) && is_one(1, 1));
        assert!(!is_one(33, 34));
    }

    #[test]
    fn breaking_a_signature_written_otherwise_than_bip66_asks_is_none() {
        let right = written(&[1], &[2], EVERYTHING);
        assert!(is_ecdsa_signature(&right));
        assert!(is_ecdsa_signature(&written(&[0, 0x80], &[2], EVERYTHING)));

        let (mut one_byte_more, mut false_length) = (right.clone(), right);
        one_byte_more.insert(one_byte_more.len() - 1, 0);
        false_length[1] += 1;
        for wrong in [
            written(&[1], &[2], 0),
            written(&[1], &[2], 4),
            written(&[], &[2], EVERYTHING),
            written(&[0x80], &[2], EVERYTHING),
            written(&[0, 1], &[2], EVERYTHING),
            one_byte_more,
            false_length,
            Vec::new(),
        ] {
            assert!(!is_ecdsa_signature(&wrong), "{wrong:?}");
        }
    }
}
