//! Per-zone circuit breaker for iterative authority queries.
//!
//! Per-(zone, IP) cooldowns only react after a few consecutive timeouts and are
//! cleared again by the next answer, so a zone whose authorities stop answering
//! keeps pulling whole herds of in-flight queries into the full authority
//! timeout. The breaker tracks answered versus unanswered batches for one zone
//! cut during a run. Once the zone is clearly dead it lets only a small probe
//! budget reach the wire and fails the rest of the zone's names fast; the
//! failures still surface as timeouts, so callers can retry them later.

use std::time::{Duration, Instant};

/// Answered-plus-unanswered observations kept before both counts are halved.
///
/// Halving keeps the success ratio weighted towards recent traffic, so a zone
/// that answered well early in a run can still open once it stops answering.
const OBSERVATION_DECAY_WINDOW: u32 = 4096;

/// Breaker thresholds shared by every zone in one resolver.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ZoneBreakerConfig {
    /// Unanswered batches needed before the breaker may open. Zero disables it.
    pub(crate) min_timeouts: u32,
    /// Highest answered ratio at which the breaker still opens.
    pub(crate) max_success_ratio: f64,
    /// Probe batches allowed in flight while the breaker is open.
    pub(crate) probes: u32,
    /// Stop escalating a zone after this long without an answer...
    pub(crate) escalation_window: Duration,
    /// ...once at least this many batches went unanswered since the last answer.
    /// Zero disables the quiet-zone escalation rule.
    pub(crate) escalation_min_timeouts: u32,
    /// Probe slots held longer than this are presumed lost and released.
    pub(crate) probe_stall: Duration,
}

impl ZoneBreakerConfig {
    /// Return whether zone breakers are active.
    pub(crate) fn enabled(&self) -> bool {
        self.min_timeouts > 0
    }

    /// Return whether per-zone outcomes must be tracked at all.
    pub(crate) fn tracking(&self) -> bool {
        self.enabled() || self.escalation_min_timeouts > 0
    }
}

/// Outcome of one completed authority batch, as seen by the breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZoneBatchOutcome {
    /// An on-time, matched answer other than SERVFAIL/REFUSED.
    Answered,
    /// A timeout, SERVFAIL, or REFUSED.
    Unanswered,
    /// The batch ended without an authority verdict, such as a transport error.
    Abandoned,
}

/// Admission decision for a new authority batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZoneAdmission {
    /// The breaker is closed.
    Allow,
    /// The breaker is open and a probe slot is free.
    Probe,
    /// The breaker is open and every probe slot is taken.
    Reject,
}

/// State change caused by one batch outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZoneTransition {
    /// No mode change.
    None,
    /// The breaker opened.
    Opened,
    /// Probes succeeded and the breaker closed.
    Closed,
}

/// Breaker state for one zone cut.
///
/// An open breaker is always probing, i.e. it behaves as half-open: up to
/// `probes` batches may be in flight, and it closes once at least half of a
/// probe window of `probes` batches is answered.
#[derive(Debug, Clone, Default)]
pub(crate) struct ZoneBreaker {
    open: bool,
    answered: u32,
    unanswered: u32,
    unanswered_since_answer: u32,
    last_answer: Option<Instant>,
    probes_in_flight: u32,
    probe_answered: u32,
    probe_unanswered: u32,
    last_probe_sent: Option<Instant>,
    /// Persisted `dead_until` of a breaker loaded from the health sidecar.
    loaded_dead_until_unix: u64,
    /// Whether this run saw fresh evidence that the zone is dead.
    dead_evidence: bool,
}

impl ZoneBreaker {
    /// Build an open breaker restored from the health sidecar.
    ///
    /// # Arguments
    ///
    /// * `dead_until_unix` - Persisted expiry of the dead-zone record.
    ///
    /// # Returns
    ///
    /// Breaker that starts probing with a full probe budget.
    pub(crate) fn loaded_open(dead_until_unix: u64) -> Self {
        Self {
            open: true,
            loaded_dead_until_unix: dead_until_unix,
            ..Self::default()
        }
    }

    /// Return whether the breaker is open.
    pub(crate) fn is_open(&self) -> bool {
        self.open
    }

    /// Decide whether a new batch for this zone may be sent.
    ///
    /// Does not reserve a probe slot; `try_acquire_probe` does that at submit.
    pub(crate) fn admission(&mut self, config: &ZoneBreakerConfig, now: Instant) -> ZoneAdmission {
        if !self.open {
            return ZoneAdmission::Allow;
        }
        if self.probe_slot_free(config, now) {
            ZoneAdmission::Probe
        } else {
            ZoneAdmission::Reject
        }
    }

    /// Reserve a probe slot for a batch about to be sent.
    ///
    /// # Returns
    ///
    /// `Some(true)` for a probe, `Some(false)` when the breaker is closed, and
    /// `None` when the breaker is open and the probe budget is exhausted.
    pub(crate) fn try_acquire_probe(
        &mut self,
        config: &ZoneBreakerConfig,
        now: Instant,
    ) -> Option<bool> {
        if !self.open {
            return Some(false);
        }
        if !self.probe_slot_free(config, now) {
            return None;
        }
        self.probes_in_flight = self.probes_in_flight.saturating_add(1);
        self.last_probe_sent = Some(now);
        Some(true)
    }

    /// Apply one completed batch.
    ///
    /// # Arguments
    ///
    /// * `config` - Breaker thresholds.
    /// * `outcome` - Batch verdict.
    /// * `probe` - Whether the batch held a probe slot.
    /// * `now` - Completion time.
    ///
    /// # Returns
    ///
    /// Mode change caused by this outcome.
    pub(crate) fn record(
        &mut self,
        config: &ZoneBreakerConfig,
        outcome: ZoneBatchOutcome,
        probe: bool,
        now: Instant,
    ) -> ZoneTransition {
        if probe {
            self.probes_in_flight = self.probes_in_flight.saturating_sub(1);
        }
        match outcome {
            ZoneBatchOutcome::Answered => {
                self.answered = self.answered.saturating_add(1);
                self.unanswered_since_answer = 0;
                self.last_answer = Some(now);
            }
            ZoneBatchOutcome::Unanswered => {
                self.unanswered = self.unanswered.saturating_add(1);
                self.unanswered_since_answer = self.unanswered_since_answer.saturating_add(1);
            }
            ZoneBatchOutcome::Abandoned => return ZoneTransition::None,
        }
        if self.answered.saturating_add(self.unanswered) > OBSERVATION_DECAY_WINDOW {
            self.answered /= 2;
            self.unanswered /= 2;
        }
        if !self.open {
            if self.should_open(config) {
                self.open = true;
                self.dead_evidence = true;
                self.probe_answered = 0;
                self.probe_unanswered = 0;
                return ZoneTransition::Opened;
            }
            return ZoneTransition::None;
        }
        if outcome == ZoneBatchOutcome::Unanswered {
            self.dead_evidence = true;
        }
        if !probe {
            // Batches sent before the breaker opened say nothing about recovery.
            return ZoneTransition::None;
        }
        let window = config.probes.max(1);
        if outcome == ZoneBatchOutcome::Answered {
            self.probe_answered = self.probe_answered.saturating_add(1);
        } else {
            self.probe_unanswered = self.probe_unanswered.saturating_add(1);
        }
        if self.probe_answered.saturating_mul(2) >= window {
            self.close();
            return ZoneTransition::Closed;
        }
        if self.probe_unanswered.saturating_mul(2) > window {
            self.probe_answered = 0;
            self.probe_unanswered = 0;
        }
        ZoneTransition::None
    }

    /// Return whether a timed-out batch may escalate to the zone's next servers.
    pub(crate) fn allows_escalation(&self, config: &ZoneBreakerConfig, now: Instant) -> bool {
        if self.open {
            return false;
        }
        if config.escalation_min_timeouts == 0
            || self.unanswered_since_answer < config.escalation_min_timeouts
        {
            return true;
        }
        self.last_answer
            .is_some_and(|answered| now.saturating_duration_since(answered) < config.escalation_window)
    }

    /// Return the `dead_until` to persist for this zone, if it should be persisted.
    ///
    /// # Arguments
    ///
    /// * `now_unix` - Current Unix time in seconds.
    /// * `ttl` - Lifetime of a freshly confirmed dead-zone record.
    ///
    /// # Returns
    ///
    /// `now_unix + ttl` when the zone was seen dead in this run, the loaded expiry
    /// when the zone was restored but never exercised, or `None` when closed or
    /// expired.
    pub(crate) fn persist_until(&self, now_unix: u64, ttl: Duration) -> Option<u64> {
        if !self.open {
            return None;
        }
        let until = if self.dead_evidence || self.loaded_dead_until_unix == 0 {
            now_unix.saturating_add(ttl.as_secs())
        } else {
            self.loaded_dead_until_unix
        };
        (until > now_unix).then_some(until)
    }

    fn should_open(&self, config: &ZoneBreakerConfig) -> bool {
        if !config.enabled() || self.unanswered < config.min_timeouts {
            return false;
        }
        let total = f64::from(self.answered) + f64::from(self.unanswered);
        f64::from(self.answered) / total <= config.max_success_ratio
    }

    fn probe_slot_free(&mut self, config: &ZoneBreakerConfig, now: Instant) -> bool {
        if self.probes_in_flight < config.probes.max(1) {
            return true;
        }
        let stalled = self
            .last_probe_sent
            .is_none_or(|sent| now.saturating_duration_since(sent) >= config.probe_stall);
        if stalled {
            self.probes_in_flight = 0;
        }
        stalled
    }

    fn close(&mut self) {
        *self = Self {
            last_answer: self.last_answer,
            probes_in_flight: self.probes_in_flight,
            last_probe_sent: self.last_probe_sent,
            ..Self::default()
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ZoneBreakerConfig {
        ZoneBreakerConfig {
            min_timeouts: 64,
            max_success_ratio: 0.02,
            probes: 16,
            escalation_window: Duration::from_secs(5),
            escalation_min_timeouts: 32,
            probe_stall: Duration::from_secs(6),
        }
    }

    #[test]
    fn opens_only_after_minimum_unanswered_batches() {
        let config = config();
        let now = Instant::now();
        let mut breaker = ZoneBreaker::default();
        for _ in 0..63 {
            let transition = breaker.record(&config, ZoneBatchOutcome::Unanswered, false, now);
            assert_eq!(transition, ZoneTransition::None);
        }
        assert!(!breaker.is_open());
        assert_eq!(
            breaker.record(&config, ZoneBatchOutcome::Unanswered, false, now),
            ZoneTransition::Opened
        );
        assert!(breaker.is_open());
    }

    #[test]
    fn mostly_answering_zone_never_opens() {
        let config = config();
        let now = Instant::now();
        let mut breaker = ZoneBreaker::default();
        for index in 0..10_000 {
            let outcome = if index % 5 < 3 {
                ZoneBatchOutcome::Answered
            } else {
                ZoneBatchOutcome::Unanswered
            };
            breaker.record(&config, outcome, false, now);
            assert!(!breaker.is_open());
        }
    }

    #[test]
    fn open_breaker_caps_probes_and_releases_stalled_slots() {
        let config = config();
        let now = Instant::now();
        let mut breaker = ZoneBreaker::loaded_open(0);
        for _ in 0..16 {
            assert_eq!(breaker.try_acquire_probe(&config, now), Some(true));
        }
        assert_eq!(breaker.admission(&config, now), ZoneAdmission::Reject);
        assert_eq!(breaker.try_acquire_probe(&config, now), None);
        breaker.record(&config, ZoneBatchOutcome::Unanswered, true, now);
        assert_eq!(breaker.admission(&config, now), ZoneAdmission::Probe);
        assert_eq!(breaker.try_acquire_probe(&config, now), Some(true));

        let later = now + config.probe_stall;
        assert_eq!(breaker.admission(&config, later), ZoneAdmission::Probe);
    }

    #[test]
    fn half_open_closes_when_half_the_probe_window_answers() {
        let config = config();
        let now = Instant::now();
        let mut breaker = ZoneBreaker::loaded_open(0);
        for _ in 0..8 {
            breaker.try_acquire_probe(&config, now);
        }
        for _ in 0..7 {
            assert_eq!(
                breaker.record(&config, ZoneBatchOutcome::Answered, true, now),
                ZoneTransition::None
            );
        }
        assert!(breaker.is_open());
        assert_eq!(
            breaker.record(&config, ZoneBatchOutcome::Answered, true, now),
            ZoneTransition::Closed
        );
        assert!(!breaker.is_open());
        assert_eq!(breaker.admission(&config, now), ZoneAdmission::Allow);
    }

    #[test]
    fn failed_probe_window_restarts_and_non_probe_answers_do_not_close() {
        let config = config();
        let now = Instant::now();
        let mut breaker = ZoneBreaker::loaded_open(0);
        for _ in 0..64 {
            breaker.record(&config, ZoneBatchOutcome::Answered, false, now);
        }
        assert!(breaker.is_open());
        for _ in 0..7 {
            breaker.record(&config, ZoneBatchOutcome::Answered, true, now);
        }
        for _ in 0..9 {
            breaker.record(&config, ZoneBatchOutcome::Unanswered, true, now);
        }
        // Nine unanswered probes out of sixteen fail the window and reset it.
        breaker.record(&config, ZoneBatchOutcome::Answered, true, now);
        assert!(breaker.is_open());
    }

    #[test]
    fn quiet_zone_stops_escalating() {
        let config = config();
        let now = Instant::now();
        let mut breaker = ZoneBreaker::default();
        breaker.record(&config, ZoneBatchOutcome::Answered, false, now);
        for _ in 0..40 {
            breaker.record(&config, ZoneBatchOutcome::Unanswered, false, now);
        }
        assert!(!breaker.is_open());
        assert!(breaker.allows_escalation(&config, now + Duration::from_secs(1)));
        assert!(!breaker.allows_escalation(&config, now + config.escalation_window));

        breaker.record(&config, ZoneBatchOutcome::Answered, false, now);
        assert!(breaker.allows_escalation(&config, now + config.escalation_window));
    }

    #[test]
    fn persists_fresh_ttl_only_with_new_evidence() {
        let config = config();
        let now = Instant::now();
        let ttl = Duration::from_secs(600);
        let mut loaded = ZoneBreaker::loaded_open(1_300);
        assert_eq!(loaded.persist_until(1_000, ttl), Some(1_300));
        assert_eq!(loaded.persist_until(1_300, ttl), None);
        loaded.try_acquire_probe(&config, now);
        loaded.record(&config, ZoneBatchOutcome::Unanswered, true, now);
        assert_eq!(loaded.persist_until(1_000, ttl), Some(1_600));
        assert_eq!(ZoneBreaker::default().persist_until(1_000, ttl), None);
    }
}
