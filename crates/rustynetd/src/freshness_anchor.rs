#![forbid(unsafe_code)]

//! Monotonic anchor for the age of an accepted signed artifact.
//!
//! Every signed artifact is aged against the node's WALL clock:
//! `age = now - updated_at`, stale when `age > max_age`. The wall clock is the
//! one input an attacker or the environment can move (an NTP step, a
//! compromised time source, a VM pause, an operator). A wall clock moved
//! BACKWARDS makes an old artifact look young again, for as long as the clock
//! is held there: a node whose refresh is being blocked keeps accepting the
//! last artifact it has, past its maximum age. That is the freeze attack the
//! max-age rule exists to stop, and the wall-clock comparison alone cannot
//! see it.
//!
//! The anchor closes it within one daemon lifetime. When a generation of an
//! artifact is first accepted, its wall-clock age at that moment is recorded
//! together with a reading of the monotonic clock, which nothing outside the
//! kernel can step. From then on the generation is judged by the LARGER of
//! two ages: the wall-clock age (exactly today's rule) and the anchored age
//! (age at anchoring plus monotonic time elapsed since, measured from one
//! fixed instant so that frequent observations lose nothing). The judged age
//! of a generation therefore never decreases: a backward wall-clock step
//! cannot rejuvenate it, and a forward step that the wall clock later takes
//! back is remembered (the anchor is moved only UP, to a larger wall-clock
//! age).
//!
//! This is strictly stricter than the wall-clock rule: it can turn `fresh`
//! into `stale`, never the reverse, so it cannot accept anything the existing
//! checks reject. The real pass path is intact: an artifact that is refreshed
//! on time is a new generation, gets a new anchor, and passes.
//!
//! Limits, stated so nobody reads more into it:
//! * The anchor lives in memory. A daemon restart starts from the wall clock
//!   again (the on-disk watermark still blocks rollback to an older
//!   generation; it does not bound age).
//! * `std::time::Instant` is `CLOCK_MONOTONIC` on Linux, which does not count
//!   time spent suspended. Suspended time is covered by the wall-clock age
//!   (the larger age wins), not by the anchor.
//! * If the wall clock was AHEAD when a generation was first accepted, the
//!   anchored age over-states by that error and the generation may be judged
//!   stale early. That fails closed and heals with the next refreshed
//!   generation.

use std::time::Instant;

/// What is remembered about the generation of an artifact that was accepted.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FreshnessAnchor {
    updated_at_unix: u64,
    nonce: u64,
    /// The generation's judged age at `anchored_at`.
    age_at_anchor_secs: u64,
    anchored_at: Instant,
}

/// The verdict of [`observe_anchored_freshness`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnchoredFreshness {
    /// Both clocks agree the generation is within its maximum age.
    Fresh { judged_age_secs: u64 },
    /// The generation is older than its maximum age by at least one clock.
    /// `wall_age_secs` is what the wall clock alone claims; when it is within
    /// the maximum, the wall clock was moved back.
    Stale {
        judged_age_secs: u64,
        wall_age_secs: u64,
    },
}

/// Judge the age of generation `(updated_at_unix, nonce)` of an artifact and
/// update its anchor in `slot`. Call it only AFTER the artifact passed
/// signature, future-dating, wall-clock age and watermark checks.
///
/// Pure in its clock inputs (`wall_now_unix`, `mono_now`) so the rule is
/// unit-tested without sleeping or touching the system clock.
pub(crate) fn observe_anchored_freshness(
    slot: &mut Option<FreshnessAnchor>,
    updated_at_unix: u64,
    nonce: u64,
    wall_now_unix: u64,
    mono_now: Instant,
    max_age_secs: u64,
) -> AnchoredFreshness {
    let wall_age_secs = wall_now_unix.saturating_sub(updated_at_unix);
    let anchored_age_secs = match slot.as_ref() {
        Some(anchor) if anchor.updated_at_unix == updated_at_unix && anchor.nonce == nonce => Some(
            anchor.age_at_anchor_secs.saturating_add(
                mono_now
                    .saturating_duration_since(anchor.anchored_at)
                    .as_secs(),
            ),
        ),
        // No anchor yet, or a different generation: nothing to compare with.
        _ => None,
    };
    let judged_age_secs = match anchored_age_secs {
        // Same generation and the anchor is at least as old as the wall clock
        // claims: the anchor decides and is KEPT AS IT IS. It must not be moved
        // to `mono_now` here. Elapsed time is counted in whole seconds, so an
        // anchor that is re-set on every observation loses the fraction each
        // time; observations less than a second apart (the reconcile interval
        // may be 100 ms) would then add nothing at all, the anchored age would
        // never grow, and a wall clock held back would keep the generation
        // alive for ever. Measuring from one fixed instant bounds the loss to
        // under one second in total.
        Some(anchored) if anchored >= wall_age_secs => anchored,
        // A new generation, or the wall clock says the generation is OLDER
        // than the anchor does (a forward step, or suspended time the
        // monotonic clock did not count): anchor at the wall-clock age now.
        // For the same generation this is the ratchet: the larger age is
        // remembered and survives the wall clock being taken back.
        _ => {
            *slot = Some(FreshnessAnchor {
                updated_at_unix,
                nonce,
                age_at_anchor_secs: wall_age_secs,
                anchored_at: mono_now,
            });
            wall_age_secs
        }
    };
    if judged_age_secs > max_age_secs {
        AnchoredFreshness::Stale {
            judged_age_secs,
            wall_age_secs,
        }
    } else {
        AnchoredFreshness::Fresh { judged_age_secs }
    }
}

#[cfg(test)]
mod tests {
    use super::{AnchoredFreshness, observe_anchored_freshness};
    use std::time::{Duration, Instant};

    const MAX_AGE: u64 = 300;
    const ISSUED: u64 = 1_000_000;

    /// The freeze attack. The generation is accepted 10 s old; refresh is
    /// blocked; 390 s of real time later the wall clock is set back so the
    /// generation looks 50 s old. The wall-clock rule alone accepts it for as
    /// long as the clock is held. MUTANT: judge by `wall_age_secs` only and
    /// this test fails.
    #[test]
    fn a_backward_wall_clock_step_cannot_rejuvenate_an_accepted_generation() {
        let t0 = Instant::now();
        let mut slot = None;
        assert_eq!(
            observe_anchored_freshness(&mut slot, ISSUED, 7, ISSUED + 10, t0, MAX_AGE),
            AnchoredFreshness::Fresh {
                judged_age_secs: 10
            }
        );
        // 200 s later, clock honest: still fresh, age follows real time.
        assert_eq!(
            observe_anchored_freshness(
                &mut slot,
                ISSUED,
                7,
                ISSUED + 210,
                t0 + Duration::from_secs(200),
                MAX_AGE
            ),
            AnchoredFreshness::Fresh {
                judged_age_secs: 210
            }
        );
        // 390 s after acceptance the wall clock claims an age of 50 s.
        assert_eq!(
            observe_anchored_freshness(
                &mut slot,
                ISSUED,
                7,
                ISSUED + 50,
                t0 + Duration::from_secs(390),
                MAX_AGE
            ),
            AnchoredFreshness::Stale {
                judged_age_secs: 400,
                wall_age_secs: 50
            }
        );
        // Holding the clock there does not help, and neither does moving it
        // before the issue time (wall age saturates to 0).
        assert!(matches!(
            observe_anchored_freshness(
                &mut slot,
                ISSUED,
                7,
                ISSUED - 3_600,
                t0 + Duration::from_secs(400),
                MAX_AGE
            ),
            AnchoredFreshness::Stale {
                wall_age_secs: 0,
                ..
            }
        ));
    }

    /// The anchor must keep counting when it is observed more often than once
    /// a second (the daemon's reconcile interval may be as low as 100 ms, and
    /// extra refreshes can land at any time). Found in review: an anchor that
    /// was re-set on every observation dropped the sub-second remainder each
    /// time, so at this cadence its age never grew. MUTANT: re-anchor at
    /// `mono_now` on every call and this test fails.
    #[test]
    fn sub_second_observations_do_not_stall_the_anchor() {
        let t0 = Instant::now();
        let mut slot = None;
        // Accepted 10 s old; from then on the wall clock is pinned at +10 s
        // while the daemon observes the generation every 250 ms.
        let observe = |slot: &mut Option<super::FreshnessAnchor>, step: u64| {
            observe_anchored_freshness(
                slot,
                ISSUED,
                7,
                ISSUED + 10,
                t0 + Duration::from_millis(250 * step),
                MAX_AGE,
            )
        };
        let mut last_age = 0u64;
        for step in 0..=1_400u64 {
            let verdict = observe(&mut slot, step);
            let age = match verdict {
                AnchoredFreshness::Fresh { judged_age_secs }
                | AnchoredFreshness::Stale {
                    judged_age_secs, ..
                } => judged_age_secs,
            };
            assert!(
                age >= last_age,
                "the judged age never decreases (step {step})"
            );
            last_age = age;
            // 250 ms steps: real elapsed = step / 4 seconds, age = 10 + that.
            let expected = 10 + step / 4;
            assert_eq!(age, expected, "step {step}");
            assert_eq!(
                matches!(verdict, AnchoredFreshness::Stale { .. }),
                expected > MAX_AGE,
                "step {step}"
            );
        }
        assert_eq!(last_age, 360, "350 s of real time were counted, not lost");
    }

    /// The real pass path: a generation refreshed on time is a new generation
    /// with a new anchor, whatever the previous one's age was.
    #[test]
    fn a_refreshed_generation_gets_a_new_anchor_and_passes() {
        let t0 = Instant::now();
        let mut slot = None;
        observe_anchored_freshness(&mut slot, ISSUED, 1, ISSUED + 5, t0, MAX_AGE);
        // The old generation would now be stale by the anchor.
        let later = t0 + Duration::from_secs(600);
        assert!(matches!(
            observe_anchored_freshness(&mut slot, ISSUED, 1, ISSUED + 20, later, MAX_AGE),
            AnchoredFreshness::Stale { .. }
        ));
        // A newer timestamp, and separately the same timestamp with a new
        // nonce, are new generations.
        assert_eq!(
            observe_anchored_freshness(&mut slot, ISSUED + 590, 2, ISSUED + 605, later, MAX_AGE),
            AnchoredFreshness::Fresh {
                judged_age_secs: 15
            }
        );
        assert_eq!(
            observe_anchored_freshness(&mut slot, ISSUED + 590, 3, ISSUED + 606, later, MAX_AGE),
            AnchoredFreshness::Fresh {
                judged_age_secs: 16
            }
        );
    }

    /// Never weaker than the wall-clock rule: when the wall clock says stale
    /// (a forward step, or suspended time the monotonic clock did not count),
    /// the verdict is stale even though little monotonic time passed. And the
    /// step is remembered when the wall clock is taken back.
    #[test]
    fn the_wall_clock_age_still_decides_when_it_is_the_larger_and_is_remembered() {
        let t0 = Instant::now();
        let mut slot = None;
        observe_anchored_freshness(&mut slot, ISSUED, 1, ISSUED + 5, t0, MAX_AGE);
        let soon = t0 + Duration::from_secs(2);
        assert_eq!(
            observe_anchored_freshness(&mut slot, ISSUED, 1, ISSUED + 301, soon, MAX_AGE),
            AnchoredFreshness::Stale {
                judged_age_secs: 301,
                wall_age_secs: 301
            }
        );
        // The wall clock returns to an "innocent" value one second later.
        assert_eq!(
            observe_anchored_freshness(
                &mut slot,
                ISSUED,
                1,
                ISSUED + 8,
                soon + Duration::from_secs(1),
                MAX_AGE
            ),
            AnchoredFreshness::Stale {
                judged_age_secs: 302,
                wall_age_secs: 8
            }
        );
    }

    /// Boundaries and hostile numbers: exactly max age is fresh (the existing
    /// rule is `age > max`), one more is stale, and extreme inputs saturate
    /// instead of wrapping into "fresh".
    #[test]
    fn boundaries_and_extreme_inputs_fail_closed() {
        let t0 = Instant::now();
        let mut slot = None;
        assert_eq!(
            observe_anchored_freshness(&mut slot, ISSUED, 1, ISSUED + MAX_AGE, t0, MAX_AGE),
            AnchoredFreshness::Fresh {
                judged_age_secs: MAX_AGE
            }
        );
        assert!(matches!(
            observe_anchored_freshness(
                &mut slot,
                ISSUED,
                1,
                ISSUED + MAX_AGE,
                t0 + Duration::from_secs(1),
                MAX_AGE
            ),
            AnchoredFreshness::Stale { .. }
        ));
        // A monotonic reading EARLIER than the anchor (never expected) adds
        // nothing and cannot subtract.
        let mut slot = None;
        let later = t0 + Duration::from_secs(100);
        observe_anchored_freshness(&mut slot, ISSUED, 1, ISSUED + 100, later, MAX_AGE);
        assert_eq!(
            observe_anchored_freshness(&mut slot, ISSUED, 1, ISSUED + 100, t0, MAX_AGE),
            AnchoredFreshness::Fresh {
                judged_age_secs: 100
            }
        );
        // u64::MAX everywhere saturates to "very old".
        let mut slot = None;
        observe_anchored_freshness(&mut slot, 0, 1, u64::MAX, t0, MAX_AGE);
        assert!(matches!(
            observe_anchored_freshness(
                &mut slot,
                0,
                1,
                0,
                t0 + Duration::from_secs(10),
                u64::MAX - 1
            ),
            AnchoredFreshness::Stale {
                judged_age_secs: u64::MAX,
                wall_age_secs: 0
            }
        ));
    }
}
