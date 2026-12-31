// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The transaction of a PSBT of version 0: written without a witness, whatever its first bytes look like.

use alloc::vec::Vec;

use bitcoin2050_primitives::constants::{MIN_INPUT_SIZE_BYTES, MIN_OUTPUT_SIZE_BYTES};
use bitcoin2050_primitives::{
    ByteReader, DecodeError, Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput,
    TransactionOutput, Txid, Witness,
};

const TXID_BYTES: usize = 32;

/// Version, inputs, outputs, lock time, every byte used. A transaction without any input reads as the mark of a witness elsewhere; here it is one
/// that waits for its inputs.
///
/// # Errors
///
/// The first [`DecodeError`] met.
pub(super) fn decode_unsigned(bytes: &[u8]) -> Result<Transaction, DecodeError> {
    let mut reader = ByteReader::new(bytes);
    let version = reader.read_i32_le()?;
    let input_count = reader.read_size_or_count()?;
    let mut inputs = Vec::with_capacity(room_for(input_count, &reader, MIN_INPUT_SIZE_BYTES));
    for _ in 0..input_count {
        inputs.push(read_input(&mut reader)?);
    }
    let output_count = reader.read_size_or_count()?;
    let mut outputs = Vec::with_capacity(room_for(output_count, &reader, MIN_OUTPUT_SIZE_BYTES));
    for _ in 0..output_count {
        let value = SerializedAmount(reader.read_i64_le()?);
        let script_pubkey = reader.read_length_prefixed_bytes()?.to_vec();
        outputs.push(TransactionOutput {
            value,
            script_pubkey: script_pubkey.into(),
        });
    }
    let lock_time = reader.read_u32_le()?;
    reader.expect_end()?;
    Ok(Transaction {
        version,
        inputs,
        outputs,
        lock_time,
    })
}

/// How many of the `count` that a stranger announces the bytes that are left can hold: no room is made for the others.
pub(super) fn room_for(count: usize, reader: &ByteReader<'_>, smallest_size_bytes: usize) -> usize {
    count.min(reader.unread_byte_count() / smallest_size_bytes)
}

fn read_input(reader: &mut ByteReader<'_>) -> Result<TransactionInput, DecodeError> {
    let txid_bytes = reader.read_array::<TXID_BYTES>()?;
    let output_index = reader.read_u32_le()?;
    let script_sig = reader.read_length_prefixed_bytes()?.to_vec();
    let sequence = reader.read_u32_le()?;
    Ok(TransactionInput {
        previous_output: OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes(txid_bytes)),
            output_index,
        },
        script_sig,
        sequence,
        witness: Witness::default(),
    })
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::DecodeErrorKind;

    use super::*;

    /// Version 2, no input.
    const START: [u8; 5] = [2, 0, 0, 0, 0];
    /// The byte that says that four bytes of a count follow.
    const COUNT_OF_FOUR_BYTES: u8 = 0xfe;

    #[test]
    fn breaking_more_outputs_than_there_are_bytes_are_refused() {
        let announced = 0x0100_0000_u32.to_le_bytes();
        let bytes = [&START[..], &[COUNT_OF_FOUR_BYTES], &announced].concat();
        let refused = decode_unsigned(&bytes).unwrap_err();
        let nothing_left = DecodeErrorKind::UnexpectedEnd {
            needed_bytes: size_of::<i64>(),
            available_bytes: 0,
        };
        assert_eq!(refused.kind, nothing_left);
    }

    /// Whoever reads a byte that this one leaves out would sign another transaction.
    #[test]
    fn breaking_a_byte_after_the_transaction_is_refused() {
        // No output, then the lock time.
        let whole = [&START[..], &[0; 5]].concat();
        assert!(decode_unsigned(&whole).is_ok());
        let refused = decode_unsigned(&[&whole[..], &[0]].concat()).unwrap_err();
        assert_eq!(
            refused.kind,
            DecodeErrorKind::TrailingBytes { unread_bytes: 1 }
        );
    }

    /// Room is made for what is announced as long as the bytes can hold it, and for no more.
    #[test]
    fn derived_the_room_that_is_made_follows_the_bytes_that_are_there() {
        let bytes = [0; 10 * MIN_OUTPUT_SIZE_BYTES];
        let reader = ByteReader::new(&bytes);
        let room = |announced| room_for(announced, &reader, MIN_OUTPUT_SIZE_BYTES);
        assert_eq!([3, 10, 11, usize::MAX].map(room), [3, 10, 10, 10]);
    }
}
