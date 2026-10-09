//! Min-heap of `(deadline, key)` timers with lazy invalidation.
//!
//! Owners keep the authoritative deadline next to their pending state and push
//! a new timer whenever it changes. Completed or rescheduled entries are left
//! in the heap and discarded when they reach the top, so push and pop stay
//! `O(log n)` regardless of how many timers are pending or how their timeouts
//! differ.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Instant;

/// Timer heap ordered by earliest deadline.
#[derive(Debug)]
pub(crate) struct DeadlineHeap<K: Ord + Copy> {
    heap: BinaryHeap<Reverse<(Instant, K)>>,
}

impl<K: Ord + Copy> DeadlineHeap<K> {
    /// Build an empty heap with room for `capacity` timers.
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            heap: BinaryHeap::with_capacity(capacity),
        }
    }

    /// Schedule `key` to fire at `deadline`.
    pub(crate) fn push(&mut self, key: K, deadline: Instant) {
        self.heap.push(Reverse((deadline, key)));
    }

    /// Pop the earliest live timer that is due at `now`.
    ///
    /// `is_live(key, deadline)` reports whether the owner still expects that
    /// exact timer. Stale timers found at the top are discarded. When this
    /// returns `None`, the heap is either empty or its top is live and not due.
    pub(crate) fn pop_due<F>(&mut self, now: Instant, mut is_live: F) -> Option<(K, Instant)>
    where
        F: FnMut(K, Instant) -> bool,
    {
        while let Some(&Reverse((deadline, key))) = self.heap.peek() {
            if !is_live(key, deadline) {
                self.heap.pop();
                continue;
            }
            if deadline > now {
                return None;
            }
            self.heap.pop();
            return Some((key, deadline));
        }
        None
    }

    /// Whether no timers, live or stale, remain.
    pub(crate) fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    /// Number of timers held, including stale ones not yet discarded.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.heap.len()
    }

    /// Drop every timer, leaving owners with deadlines the heap no longer tracks.
    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.heap.clear();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use super::*;

    #[test]
    fn pops_earliest_due_across_mixed_timeouts() {
        let start = Instant::now();
        let mut heap = DeadlineHeap::with_capacity(4);
        heap.push(1u64, start + Duration::from_millis(1500));
        heap.push(2u64, start + Duration::from_millis(250));
        heap.push(3u64, start + Duration::from_millis(251));

        let live = |_, _| true;
        assert_eq!(heap.pop_due(start + Duration::from_millis(249), live), None);
        let now = start + Duration::from_millis(300);
        assert_eq!(heap.pop_due(now, live).map(|(key, _)| key), Some(2));
        assert_eq!(heap.pop_due(now, live).map(|(key, _)| key), Some(3));
        assert_eq!(heap.pop_due(now, live), None);
        assert_eq!(heap.len(), 1);
    }

    #[test]
    fn discards_stale_timers_without_returning_them() {
        let start = Instant::now();
        let mut owners = HashMap::new();
        let mut heap = DeadlineHeap::with_capacity(4);
        let first = start + Duration::from_millis(10);
        let moved = start + Duration::from_millis(40);
        heap.push(7u64, first);
        heap.push(8u64, start + Duration::from_millis(20));
        heap.push(7u64, moved);
        owners.insert(7u64, moved);

        let is_live = |key, deadline| owners.get(&key) == Some(&deadline);
        let now = start + Duration::from_millis(50);
        assert_eq!(heap.pop_due(now, is_live), Some((7, moved)));
        assert_eq!(heap.pop_due(now, is_live), None);
        assert!(heap.is_empty());
    }
}
