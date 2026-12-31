// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! So many out of several, whatever they are.

use alloc::vec;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;

use crate::BuildError;

/// `needed` out of several items: one at least, no more than there are, and `MOST` of them at most.
///
/// ```
/// use bitcoin2050_miniscript::Threshold;
///
/// let two_of_three = Threshold::<_, 20>::new(2, vec!["alice", "bob", "carol"])?;
/// assert_eq!(two_of_three.to_string(), "2,alice,bob,carol");
/// assert!(Threshold::<_, 20>::new(4, vec!["alice", "bob", "carol"]).is_err());
/// # Ok::<(), bitcoin2050_miniscript::BuildError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Threshold<Item, const MOST: usize = { usize::MAX }> {
    needed: usize,
    items: Vec<Item>,
}

impl<Item, const MOST: usize> Threshold<Item, MOST> {
    /// `needed` of `items`.
    ///
    /// # Errors
    ///
    /// [`BuildError::BadThreshold`], or [`BuildError::TooManyKeys`] when there are more than `MOST`.
    pub fn new(needed: usize, items: Vec<Item>) -> Result<Self, BuildError> {
        if items.len() > MOST {
            return Err(BuildError::TooManyKeys);
        }
        if needed == 0 || needed > items.len() {
            return Err(BuildError::BadThreshold);
        }
        Ok(Threshold { needed, items })
    }

    /// All of `items`.
    ///
    /// # Errors
    ///
    /// There are none, or too many.
    pub fn all_of(items: Vec<Item>) -> Result<Self, BuildError> {
        Threshold::new(items.len(), items)
    }

    /// One of `items`.
    ///
    /// # Errors
    ///
    /// There are none, or too many.
    pub fn one_of(items: Vec<Item>) -> Result<Self, BuildError> {
        Threshold::new(1, items)
    }

    /// How many are needed.
    #[must_use]
    pub const fn needed(&self) -> usize {
        self.needed
    }

    /// What there is to choose from.
    #[must_use]
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// The same, to change them. Their count stays what it is.
    pub fn items_mut(&mut self) -> &mut [Item] {
        &mut self.items
    }

    /// The items alone.
    #[must_use]
    pub fn into_items(self) -> Vec<Item> {
        self.items
    }

    /// Whether all of them are needed.
    #[must_use]
    pub fn needs_all(&self) -> bool {
        self.needed == self.items.len()
    }

    /// Whether one of them is enough.
    #[must_use]
    pub const fn needs_one(&self) -> bool {
        self.needed == 1
    }

    /// The same with other items.
    pub fn map<Other>(self, mut convert: impl FnMut(Item) -> Other) -> Threshold<Other, MOST> {
        match self.try_map(|item| Ok::<Other, Infallible>(convert(item))) {
            Ok(converted) => converted,
        }
    }

    /// The same with other items, or the first error of `convert`.
    ///
    /// # Errors
    ///
    /// The first one that `convert` gives.
    pub fn try_map<Other, Failure>(
        self,
        convert: impl FnMut(Item) -> Result<Other, Failure>,
    ) -> Result<Threshold<Other, MOST>, Failure> {
        Ok(Threshold {
            needed: self.needed,
            items: self
                .items
                .into_iter()
                .map(convert)
                .collect::<Result<_, _>>()?,
        })
    }

    /// The same where there may be up to `OTHER` items.
    ///
    /// # Errors
    ///
    /// There are more already.
    pub fn with_most<const OTHER: usize>(self) -> Result<Threshold<Item, OTHER>, BuildError> {
        Threshold::new(self.needed, self.items)
    }
}

impl<Item, const MOST: usize> IntoIterator for Threshold<Item, MOST> {
    type Item = Item;
    type IntoIter = vec::IntoIter<Item>;

    fn into_iter(self) -> vec::IntoIter<Item> {
        self.items.into_iter()
    }
}

/// How many, then each item after a comma: what is between the parentheses of `multi` and of `thresh`.
impl<Item: fmt::Display, const MOST: usize> fmt::Display for Threshold<Item, MOST> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.needed)?;
        self.items
            .iter()
            .try_for_each(|item| write!(formatter, ",{item}"))
    }
}
