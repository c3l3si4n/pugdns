use std::collections::HashMap;
use std::time::Duration;

use crate::dnsmsg::normalize_dns_name;

/// Key for coalescing equivalent iterative DNS query intents.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QueryIntentKey {
    qname: String,
    qtype: u16,
    cut_zone: String,
    edns_enabled: bool,
}

impl QueryIntentKey {
    /// Build a query-intent key.
    ///
    /// # Arguments
    ///
    /// * `qname` - DNS query name.
    /// * `qtype` - DNS query type code.
    /// * `cut_zone` - Delegation cut being queried.
    /// * `edns_enabled` - Whether the wire query uses EDNS0.
    ///
    /// # Returns
    ///
    /// Normalized key suitable for singleflight lookup.
    pub fn new(qname: &str, qtype: u16, cut_zone: &str, edns_enabled: bool) -> Self {
        Self {
            qname: normalize_dns_name(qname),
            qtype,
            cut_zone: normalize_dns_name(cut_zone),
            edns_enabled,
        }
    }
}

/// Result of joining or creating a query intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentAdmission {
    /// Caller owns the network send.
    Created,
    /// Caller was attached to an existing in-flight send.
    Joined,
}

/// Singleflight metrics for fused query intents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IntentSingleflightMetrics {
    /// New network intents created.
    pub intents_created: u64,
    /// Waiters attached to existing intents.
    pub waiters_attached: u64,
    /// Network sends avoided by coalescing.
    pub sends_avoided: u64,
    /// Attempts that found an already in-flight intent.
    pub duplicate_attempts: u64,
}

/// Query-intent singleflight table.
#[derive(Debug)]
pub struct QueryIntentSingleflight<W> {
    intents: HashMap<QueryIntentKey, Vec<W>, ahash::RandomState>,
    metrics: IntentSingleflightMetrics,
}

impl<W> Default for QueryIntentSingleflight<W> {
    fn default() -> Self {
        Self {
            intents: HashMap::with_hasher(ahash::RandomState::new()),
            metrics: IntentSingleflightMetrics::default(),
        }
    }
}

impl<W> QueryIntentSingleflight<W> {
    /// Join an existing intent or create a new network send.
    ///
    /// # Arguments
    ///
    /// * `key` - Coalescing key.
    /// * `waiter` - Caller state to wake when the intent completes.
    ///
    /// # Returns
    ///
    /// Whether the caller created the send or joined an existing one.
    pub fn join_or_create(&mut self, key: QueryIntentKey, waiter: W) -> IntentAdmission {
        if let Some(waiters) = self.intents.get_mut(&key) {
            waiters.push(waiter);
            self.metrics.waiters_attached = self.metrics.waiters_attached.saturating_add(1);
            self.metrics.sends_avoided = self.metrics.sends_avoided.saturating_add(1);
            self.metrics.duplicate_attempts = self.metrics.duplicate_attempts.saturating_add(1);
            return IntentAdmission::Joined;
        }
        self.intents.insert(key, vec![waiter]);
        self.metrics.intents_created = self.metrics.intents_created.saturating_add(1);
        IntentAdmission::Created
    }

    /// Complete an intent and return all attached waiters.
    ///
    /// # Arguments
    ///
    /// * `key` - Completed intent key.
    ///
    /// # Returns
    ///
    /// Waiters attached to this intent, or `None` for stale completions.
    pub fn complete(&mut self, key: &QueryIntentKey) -> Option<Vec<W>> {
        self.intents.remove(key)
    }

    /// Return current singleflight metrics.
    ///
    /// # Returns
    ///
    /// Snapshot of coalescing counters.
    pub const fn metrics(&self) -> IntentSingleflightMetrics {
        self.metrics
    }

    /// Return the number of in-flight intents.
    ///
    /// # Returns
    ///
    /// Current in-flight query-intent count.
    pub fn len(&self) -> usize {
        self.intents.len()
    }

    /// Return whether there are no in-flight intents.
    ///
    /// # Returns
    ///
    /// `true` when no intents are in flight.
    pub fn is_empty(&self) -> bool {
        self.intents.is_empty()
    }
}

/// Timer wheel for short fused-loop DNS deadlines.
#[derive(Debug)]
pub struct TimerWheel<T> {
    tick: Duration,
    slots: Vec<Vec<TimerEntry<T>>>,
    carry: Duration,
    current_tick: u64,
    pending: usize,
    high_water: usize,
}

impl<T> TimerWheel<T> {
    /// Create a timer wheel.
    ///
    /// # Arguments
    ///
    /// * `slot_count` - Number of wheel slots.
    /// * `tick` - Duration represented by one wheel tick.
    ///
    /// # Returns
    ///
    /// Empty timer wheel.
    pub fn new(slot_count: usize, tick: Duration) -> Self {
        let slot_count = slot_count.max(1);
        let mut slots = Vec::with_capacity(slot_count);
        slots.resize_with(slot_count, Vec::new);
        Self {
            tick: tick.max(Duration::from_nanos(1)),
            slots,
            carry: Duration::ZERO,
            current_tick: 0,
            pending: 0,
            high_water: 0,
        }
    }

    /// Insert a value that should expire after a delay.
    ///
    /// # Arguments
    ///
    /// * `delay` - Delay from the current wheel position.
    /// * `value` - Value returned when the timer expires.
    pub fn insert_after(&mut self, delay: Duration, value: T) {
        let ticks = div_ceil_duration(delay.max(self.tick), self.tick);
        let deadline_tick = self.current_tick.saturating_add(ticks);
        let slot = deadline_tick as usize % self.slots.len();
        self.slots[slot].push(TimerEntry {
            deadline_tick,
            value,
        });
        self.pending = self.pending.saturating_add(1);
        self.high_water = self.high_water.max(self.pending);
    }

    /// Advance the wheel and return expired values.
    ///
    /// # Arguments
    ///
    /// * `elapsed` - Time elapsed since the previous advance.
    ///
    /// # Returns
    ///
    /// Values whose deadlines are due.
    pub fn advance(&mut self, elapsed: Duration) -> Vec<T> {
        self.carry += elapsed;
        let mut expired = Vec::new();
        while self.carry >= self.tick {
            self.carry -= self.tick;
            self.current_tick = self.current_tick.saturating_add(1);
            let slot = self.current_tick as usize % self.slots.len();
            let entries = std::mem::take(&mut self.slots[slot]);
            for entry in entries {
                if entry.deadline_tick <= self.current_tick {
                    expired.push(entry.value);
                    self.pending = self.pending.saturating_sub(1);
                } else {
                    self.slots[slot].push(entry);
                }
            }
        }
        expired
    }

    /// Return the maximum number of pending timers observed.
    ///
    /// # Returns
    ///
    /// Timer-wheel high-water mark.
    pub const fn high_water(&self) -> usize {
        self.high_water
    }

    /// Return the number of pending timers.
    ///
    /// # Returns
    ///
    /// Current pending timer count.
    pub const fn len(&self) -> usize {
        self.pending
    }

    /// Return whether the wheel has no timers.
    ///
    /// # Returns
    ///
    /// `true` when no timers are pending.
    pub const fn is_empty(&self) -> bool {
        self.pending == 0
    }
}

#[derive(Debug)]
struct TimerEntry<T> {
    deadline_tick: u64,
    value: T,
}

fn div_ceil_duration(value: Duration, divisor: Duration) -> u64 {
    let value = value.as_nanos();
    let divisor = divisor.as_nanos().max(1);
    value.div_ceil(divisor) as u64
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn singleflight_collapses_duplicate_query_intents() {
        let mut singleflight = QueryIntentSingleflight::<u32>::default();
        let key = QueryIntentKey::new("NS.Example.", 1, "example.", true);

        assert!(matches!(
            singleflight.join_or_create(key.clone(), 10),
            IntentAdmission::Created
        ));
        for waiter in 11..110 {
            assert!(matches!(
                singleflight.join_or_create(key.clone(), waiter),
                IntentAdmission::Joined
            ));
        }

        let waiters = singleflight
            .complete(&key)
            .expect("intent should be completed");
        let metrics = singleflight.metrics();

        assert_eq!(waiters.len(), 100);
        assert_eq!(metrics.intents_created, 1);
        assert_eq!(metrics.waiters_attached, 99);
        assert_eq!(metrics.sends_avoided, 99);
        assert_eq!(metrics.duplicate_attempts, 99);
    }

    #[test]
    fn timer_wheel_expires_entries_on_tick_boundaries() {
        let mut wheel = TimerWheel::new(8, Duration::from_millis(10));

        wheel.insert_after(Duration::from_millis(25), "late");
        wheel.insert_after(Duration::from_millis(10), "early");

        assert_eq!(wheel.advance(Duration::from_millis(9)), Vec::<&str>::new());
        assert_eq!(wheel.advance(Duration::from_millis(1)), vec!["early"]);
        assert_eq!(wheel.advance(Duration::from_millis(10)), Vec::<&str>::new());
        assert_eq!(wheel.advance(Duration::from_millis(10)), vec!["late"]);
        assert_eq!(wheel.high_water(), 2);
    }
}
