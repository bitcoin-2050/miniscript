// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A text that is given by many small pieces, passed on by few large ones.

use core::fmt;

/// The bytes that are kept before they are passed on: a usual policy or expression is shorter.
const GATHERED_BYTES: usize = 256;

/// Keeps what is written until there is enough of it. A `String` that is given a letter at a time asks for memory again each time that it doubles, which
/// takes longer than to find the letters.
///
/// Whoever writes calls [`Gathered::finish`]: what is left is passed on there, with its error.
pub(crate) struct Gathered<'output, Output> {
    output: &'output mut Output,
    kept: [u8; GATHERED_BYTES],
    kept_bytes: usize,
}

impl<'output, Output: fmt::Write> Gathered<'output, Output> {
    pub(crate) fn new(output: &'output mut Output) -> Gathered<'output, Output> {
        Gathered {
            output,
            kept: [0; GATHERED_BYTES],
            kept_bytes: 0,
        }
    }

    pub(crate) fn finish(mut self) -> fmt::Result {
        self.pass_on()
    }

    fn pass_on(&mut self) -> fmt::Result {
        let kept = self.kept.get(..self.kept_bytes).unwrap_or_default();
        // Only whole pieces are kept: this is always a text.
        let text = core::str::from_utf8(kept).map_err(|_| fmt::Error)?;
        self.kept_bytes = 0;
        self.output.write_str(text)
    }
}

impl<Output: fmt::Write> fmt::Write for Gathered<'_, Output> {
    fn write_str(&mut self, piece: &str) -> fmt::Result {
        if piece.len() > GATHERED_BYTES - self.kept_bytes {
            self.pass_on()?;
        }
        let end = self.kept_bytes + piece.len();
        let Some(room) = self.kept.get_mut(self.kept_bytes..end) else {
            // Longer than all that is ever kept, and nothing is.
            return self.output.write_str(piece);
        };
        room.copy_from_slice(piece.as_bytes());
        self.kept_bytes = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::string::String;
    use std::vec::Vec;

    use core::fmt::Write as _;

    use super::*;

    /// Refuses every piece after the first `accepted` ones, and counts them.
    struct Counting {
        text: String,
        pieces: usize,
        accepted: usize,
    }

    impl fmt::Write for Counting {
        fn write_str(&mut self, piece: &str) -> fmt::Result {
            self.pieces += 1;
            if self.pieces > self.accepted {
                return Err(fmt::Error);
            }
            self.text.push_str(piece);
            Ok(())
        }
    }

    fn counting(accepted: usize) -> Counting {
        Counting {
            text: String::new(),
            pieces: 0,
            accepted,
        }
    }

    #[test]
    fn passing_a_short_text_is_passed_on_at_once() {
        let mut output = counting(usize::MAX);
        let mut gathered = Gathered::new(&mut output);
        for piece in ["and(", "pk(", "é", ")", ",", "older(144)", ")"] {
            gathered.write_str(piece).unwrap();
        }
        gathered.finish().unwrap();

        assert_eq!(output.text, "and(pk(é),older(144))");
        assert_eq!(output.pieces, 1);
    }

    #[test]
    fn breaking_a_refusal_of_what_is_written_to_reaches_the_writer() {
        let mut full = counting(0);
        let mut gathered = Gathered::new(&mut full);
        assert_eq!(gathered.write_str("pk(A)"), Ok(()));
        assert_eq!(gathered.finish(), Err(fmt::Error));

        let mut full_after_one = counting(1);
        let mut longer = Gathered::new(&mut full_after_one);
        let long = "x".repeat(GATHERED_BYTES);
        assert_eq!(longer.write_str(&long), Ok(()));
        assert_eq!(longer.write_str("y"), Ok(()));
        assert_eq!(longer.write_str(&long), Err(fmt::Error));
    }

    #[test]
    fn neutral_the_text_is_the_same_whatever_the_length_of_its_pieces() {
        for length in [
            1,
            2,
            GATHERED_BYTES / 2,
            GATHERED_BYTES - 1,
            GATHERED_BYTES,
            GATHERED_BYTES + 1,
            3 * GATHERED_BYTES,
        ] {
            let pieces: Vec<String> = ('a'..='z')
                .map(|letter| String::from(letter).repeat(length))
                .collect();
            let mut output = String::new();
            let mut gathered = Gathered::new(&mut output);
            for piece in &pieces {
                gathered.write_str("-").unwrap();
                gathered.write_str(piece).unwrap();
            }
            gathered.finish().unwrap();

            let expected: String = pieces.iter().flat_map(|piece| ["-", piece]).collect();
            assert_eq!(output, expected);
        }
    }
}
