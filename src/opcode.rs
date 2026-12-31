// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The operations that the scripts of expressions are made of.

pub(crate) const OP_0: u8 = 0x00;
pub(crate) const OP_PUSHDATA1: u8 = 0x4c;
pub(crate) const OP_PUSHDATA4: u8 = 0x4e;
pub(crate) const OP_1: u8 = 0x51;
pub(crate) const OP_16: u8 = 0x60;
pub(crate) const OP_IF: u8 = 0x63;
pub(crate) const OP_NOTIF: u8 = 0x64;
pub(crate) const OP_ELSE: u8 = 0x67;
pub(crate) const OP_ENDIF: u8 = 0x68;
pub(crate) const OP_VERIFY: u8 = 0x69;
pub(crate) const OP_TOALTSTACK: u8 = 0x6b;
pub(crate) const OP_FROMALTSTACK: u8 = 0x6c;
pub(crate) const OP_IFDUP: u8 = 0x73;
pub(crate) const OP_DUP: u8 = 0x76;
pub(crate) const OP_SWAP: u8 = 0x7c;
pub(crate) const OP_SIZE: u8 = 0x82;
pub(crate) const OP_EQUAL: u8 = 0x87;
pub(crate) const OP_EQUALVERIFY: u8 = 0x88;
pub(crate) const OP_0NOTEQUAL: u8 = 0x92;
pub(crate) const OP_ADD: u8 = 0x93;
pub(crate) const OP_BOOLAND: u8 = 0x9a;
pub(crate) const OP_BOOLOR: u8 = 0x9b;
pub(crate) const OP_NUMEQUAL: u8 = 0x9c;
pub(crate) const OP_NUMEQUALVERIFY: u8 = 0x9d;
pub(crate) const OP_RIPEMD160: u8 = 0xa6;
pub(crate) const OP_SHA256: u8 = 0xa8;
pub(crate) const OP_HASH160: u8 = 0xa9;
pub(crate) const OP_HASH256: u8 = 0xaa;
pub(crate) const OP_CHECKSIG: u8 = 0xac;
pub(crate) const OP_CHECKSIGVERIFY: u8 = 0xad;
pub(crate) const OP_CHECKMULTISIG: u8 = 0xae;
pub(crate) const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;
pub(crate) const OP_CHECKLOCKTIMEVERIFY: u8 = 0xb1;
pub(crate) const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;
pub(crate) const OP_CHECKSIGADD: u8 = 0xba;
