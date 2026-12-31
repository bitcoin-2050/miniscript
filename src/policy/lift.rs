// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a policy, or an expression, asks for once its weights, or its script, are left aside.

use alloc::vec;
use alloc::vec::Vec;

use super::conditions::{Condition, Conditions};
use super::{AbstractPolicy, Policy};
use crate::check::is_affordable;
use crate::postorder::Part;
use crate::tree::Node;
use crate::{Flaw, Fragment, Insane, Kind, Miniscript};

impl<Key: Clone> Policy<Key> {
    /// What the policy asks for, without its weights and with nothing useless.
    ///
    /// # Errors
    ///
    /// [`Flaw::MixedLocks`] when a way to spend it waits for a number of blocks and for a time at once: it would be shown as a way, and is none.
    pub fn lift(&self) -> Result<AbstractPolicy<Key>, Insane> {
        self.check_locks()?;
        // Written again, it has neither weights nor a `thresh` that is an `and` or an `or`.
        let conditions = self.conditions.clone();
        Ok(AbstractPolicy { conditions }.normalized())
    }
}

impl<Key: Clone> Miniscript<Key> {
    /// What the expression asks for, whatever its script does to ask for it.
    ///
    /// # Errors
    ///
    /// Why it would be shown otherwise than it is: its parts do not fit together, a way to spend it waits for a number of blocks and for a time at
    /// once, or asks for more than a script may.
    pub fn lift(&self) -> Result<AbstractPolicy<Key>, Insane> {
        self.check_lift()?;
        let mut lifted = Conditions::new();
        let are_second = self.second_parts_of_and_or();
        for (node, ends_a_pair) in self.nodes.iter().zip(are_second) {
            self.lift_node(&mut lifted, node);
            if ends_a_pair {
                lifted.combine(Condition::AllOf, 2, 2);
            }
        }
        Ok(AbstractPolicy { conditions: lifted }.normalized())
    }

    fn check_lift(&self) -> Result<(), Insane> {
        let first_without = |is_right: &dyn Fn(&Node) -> bool, flaw: Flaw| {
            let wrong = self.nodes.iter().position(|node| !is_right(node));
            wrong.map_or(Ok(()), |place| Err(Insane { place, flaw }))
        };
        first_without(&|node| node.is_valid(self.context), Flaw::Invalid)?;
        first_without(&|node| node.kind.has(kind!("k")), Flaw::MixedLocks)?;
        if !is_affordable(self.costs(), self.context, self.script_bytes()) {
            let place = self.nodes.len().saturating_sub(1);
            let flaw = Flaw::TooCostly;
            return Err(Insane { place, flaw });
        }
        Ok(())
    }

    /// For each part, whether it is the `Y` of an `andor(X,Y,Z)`: `X` and `Y` are then one condition, beside `Z`.
    fn second_parts_of_and_or(&self) -> Vec<bool> {
        let mut are_second = vec![false; self.nodes.len()];
        for (place, node) in self.nodes.iter().enumerate() {
            if node.fragment != Fragment::AndOr {
                continue;
            }
            let [_, second, _] = self.children(place);
            if let Some(is_second) = are_second.get_mut(second) {
                *is_second = true;
            }
        }
        are_second
    }

    fn lift_node(&self, lifted: &mut Conditions<Key>, node: &Node) {
        let number = node.number;
        let condition = match node.fragment {
            Fragment::False => return lifted.add_alone(Condition::Unsatisfiable, 0, 0),
            Fragment::True => return lifted.add_alone(Condition::Trivial, 0, 0),
            Fragment::Older => return lifted.add_alone(Condition::Older, number, 0),
            Fragment::After => return lifted.add_alone(Condition::After, number, 0),
            Fragment::Sha256 => Condition::Sha256,
            Fragment::Hash256 => Condition::Hash256,
            Fragment::Ripemd160 => Condition::Ripemd160,
            Fragment::Hash160 => Condition::Hash160,
            Fragment::Key | Fragment::KeyHash => {
                self.keys_of(node).iter().cloned().for_each(|key| lifted.add_key(key));
                return;
            }
            Fragment::Multi | Fragment::MultiA => {
                self.keys_of(node).iter().cloned().for_each(|key| lifted.add_key(key));
                return combine(lifted, number as usize, node.key_count());
            }
            Fragment::Thresh => return combine(lifted, number as usize, node.child_count()),
            Fragment::AndV | Fragment::AndB => return combine(lifted, 2, 2),
            Fragment::OrB
            | Fragment::OrC
            | Fragment::OrD
            | Fragment::OrI
            // The pair of the first two is joined already.
            | Fragment::AndOr => return combine(lifted, 1, 2),
            Fragment::Alt
            | Fragment::Swap
            | Fragment::Check
            | Fragment::DupIf
            | Fragment::Verify
            | Fragment::NonZero
            | Fragment::ZeroNotEqual => return,
        };
        lifted.add_hash(condition, self.hash_of(node));
    }
}

fn combine<Key>(lifted: &mut Conditions<Key>, needed: usize, count: usize) {
    lifted.combine(Condition::of_threshold(needed, count), needed, count);
}
