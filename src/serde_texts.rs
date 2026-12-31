// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Each of these is its text for `serde`: what is stored is what a person can read, and is checked again when it is read back.
//!
//! An expression does not say in which kind of script it is. The module of its context does: [`bare`], [`legacy`], [`witness_v0`] or
//! [`tapscript`], for `#[serde(with = "...")]`.
//!
//! ```
//! use bitcoin2050_miniscript::{Miniscript, serde_texts};
//! use serde::{Deserialize, Serialize};
//!
//! #[derive(Serialize, Deserialize)]
//! struct Vault {
//!     #[serde(with = "serde_texts::witness_v0")]
//!     script: Miniscript<String>,
//! }
//!
//! let vault: Vault = serde_json::from_str(r#"{"script":"and_v(v:pk(alice),older(144))"}"#)?;
//! assert_eq!(vault.script.keys(), ["alice"]);
//! assert_eq!(serde_json::to_string(&vault)?, r#"{"script":"and_v(v:pk(alice),older(144))"}"#);
//! # Ok::<(), serde_json::Error>(())
//! ```

use alloc::string::String;
use core::fmt::Display;
use core::str::FromStr;

use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The text that is there, whatever keeps it.
fn text_of<'input, Input: Deserializer<'input>>(input: Input) -> Result<String, Input::Error> {
    String::deserialize(input)
}

/// `$type` as its text, and back by `$read`.
macro_rules! as_text {
    ([$($key:ident)?] $type:ty, $read:expr) => {
        impl$(<$key: Display>)? Serialize for $type {
            fn serialize<Output: Serializer>(&self, output: Output) -> Result<Output::Ok, Output::Error> {
                output.collect_str(self)
            }
        }

        impl<'input $(, $key: FromStr + Ord + Clone)?> Deserialize<'input> for $type {
            fn deserialize<Input: Deserializer<'input>>(input: Input) -> Result<Self, Input::Error> {
                let text = text_of(input)?;
                $read(text.as_str()).map_err(Input::Error::custom)
            }
        }
    };
}

/// A key by its own text.
#[cfg(any(feature = "descriptors", feature = "policy"))]
fn read_key<Key: FromStr>(text: &str) -> Option<Key> {
    text.parse().ok()
}

#[cfg(feature = "policy")]
mod policies {
    use super::{
        Deserialize, Deserializer, Display, Error, FromStr, Serialize, Serializer, read_key,
        text_of,
    };
    use crate::policy::{AbstractPolicy, Policy};

    as_text!([Key] Policy<Key>, |text| Policy::parse(text, read_key::<Key>));
    as_text!([Key] AbstractPolicy<Key>, |text| AbstractPolicy::parse(text, read_key::<Key>));
}

#[cfg(feature = "descriptors")]
mod descriptors {
    use super::{
        Deserialize, Deserializer, Display, Error, FromStr, Serialize, Serializer, read_key,
        text_of,
    };
    use crate::descriptor::{OutputDescriptor, WalletDescriptor, WalletKey, WalletPolicyTemplate};

    as_text!([Key] OutputDescriptor<Key>, |text| OutputDescriptor::parse(text, read_key::<Key>));
    // Its public text: a private key is never stored by mistake.
    as_text!([] WalletDescriptor, WalletDescriptor::from_str);
    as_text!([] WalletKey, WalletKey::from_str);
    as_text!([] WalletPolicyTemplate, WalletPolicyTemplate::parse);
}

/// The two functions that `#[serde(with = "...")]` looks for.
macro_rules! expressions_in {
    ($name:ident, $context:ident, $told:literal) => {
        #[doc = $told]
        pub mod $name {
            use super::*;
            use crate::{Miniscript, ScriptContext};

            /// Writes the text of `expression`.
            ///
            /// # Errors
            ///
            /// Those of `output`.
            pub fn serialize<Key: Display, Output: Serializer>(
                expression: &Miniscript<Key>,
                output: Output,
            ) -> Result<Output::Ok, Output::Error> {
                output.collect_str(expression)
            }

            /// Reads an expression that [`Miniscript::parse`] accepts.
            ///
            /// # Errors
            ///
            /// Those of `input`, or what is wrong with the expression.
            pub fn deserialize<'input, Key: FromStr + Ord, Input: Deserializer<'input>>(
                input: Input,
            ) -> Result<Miniscript<Key>, Input::Error> {
                let text = text_of(input)?;
                let read =
                    Miniscript::parse(&text, ScriptContext::$context, |key| key.parse().ok());
                read.map_err(Input::Error::custom)
            }
        }
    };
}

expressions_in!(
    bare,
    Bare,
    "Expressions that are output scripts themselves."
);
expressions_in!(
    legacy,
    Legacy,
    "Expressions behind the hash of a P2SH output."
);
expressions_in!(witness_v0, WitnessV0, "Expressions in a witness script.");
expressions_in!(
    tapscript,
    Tapscript,
    "Expressions in a leaf of a taproot output."
);
