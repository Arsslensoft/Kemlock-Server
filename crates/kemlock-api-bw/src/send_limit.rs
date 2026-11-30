//! The limit on password attempts at one Send: the design's "Password-protected Send access, 10 a
//! minute, counted per Send". The `send_access` grant is public, so without it the password of a
//! Send could be guessed as fast as the server answers; the limit is on the Send, whoever asks.
//!
//! A fixed window per Send, kept in memory (a restart forgets it, which only lets a guesser have a
//! few more tries). The map is bounded: when it is full, windows that have run out are dropped,
//! and if none has, the oldest half.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use uuid::Uuid;

/// Attempts a Send takes in one window.
pub(crate) const ATTEMPTS_PER_WINDOW: u32 = 10;
/// The window, in seconds.
pub(crate) const WINDOW_SECS: i64 = 60;
/// The most Sends followed at once.
const MAX_SENDS: usize = 10_000;

#[derive(Debug, Default)]
pub(crate) struct SendAccessLimit {
    windows: Mutex<HashMap<Uuid, Window>>,
}

#[derive(Clone, Copy, Debug)]
struct Window {
    started: i64,
    count: u32,
}

impl SendAccessLimit {
    /// Counts one attempt at `send` at `now` (Unix seconds). `Err(seconds)` is how long until the
    /// window turns over and attempts are taken again.
    pub(crate) fn attempt(&self, send: Uuid, now: i64) -> Result<(), u64> {
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        if windows.len() >= MAX_SENDS && !windows.contains_key(&send) {
            windows.retain(|_, w| now - w.started < WINDOW_SECS);
            if windows.len() >= MAX_SENDS {
                // Never evict active exhausted windows: an attacker flooding bogus Sends must not
                // reset the brute-force lock on a target Send. Evict only non-exhausted windows,
                // oldest first; if every tracked window is exhausted, fail closed.
                let mut non_exhausted: Vec<(i64, Uuid)> = windows
                    .iter()
                    .filter(|(_, w)| w.count < ATTEMPTS_PER_WINDOW)
                    .map(|(id, w)| (w.started, *id))
                    .collect();
                if non_exhausted.is_empty() {
                    return Err(1);
                }
                non_exhausted.sort_unstable();
                let drop_count = (non_exhausted.len() / 2).max(1);
                for (_, id) in non_exhausted.into_iter().take(drop_count) {
                    windows.remove(&id);
                }
            }
        }
        let window = windows.entry(send).or_insert(Window {
            started: now,
            count: 0,
        });
        if now - window.started >= WINDOW_SECS {
            *window = Window {
                started: now,
                count: 0,
            };
        }
        if window.count >= ATTEMPTS_PER_WINDOW {
            let wait = (window.started + WINDOW_SECS - now).max(1);
            return Err(u64::try_from(wait).unwrap_or(1));
        }
        window.count += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_send_takes_ten_attempts_a_minute_and_each_send_has_its_own() {
        let limit = SendAccessLimit::default();
        let (one, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        for _ in 0..ATTEMPTS_PER_WINDOW {
            assert_eq!(limit.attempt(one, 1_000), Ok(()));
        }
        assert_eq!(limit.attempt(one, 1_010), Err(50));
        assert_eq!(limit.attempt(other, 1_010), Ok(()));
        // The window turns over after a minute.
        assert_eq!(limit.attempt(one, 1_060), Ok(()));
    }

    #[test]
    fn the_map_stays_bounded() {
        let limit = SendAccessLimit::default();
        for n in 0..u128::try_from(MAX_SENDS * 2).expect("a count") {
            assert_eq!(limit.attempt(Uuid::from_u128(n), 5_000), Ok(()));
        }
        let held = limit.windows.lock().expect("the map").len();
        assert!(held <= MAX_SENDS, "{held}");
    }

    #[test]
    fn exhausted_windows_are_not_evicted_by_flood_of_other_sends() {
        let limit = SendAccessLimit::default();
        let target = Uuid::from_u128(0xdead_beef);
        for _ in 0..ATTEMPTS_PER_WINDOW {
            assert_eq!(limit.attempt(target, 5_000), Ok(()));
        }
        assert!(limit.attempt(target, 5_001).is_err());

        // Flood more than MAX_SENDS other Sends at a newer timestamp.
        for n in 1..=u128::try_from(MAX_SENDS + 500).expect("a count") {
            assert_eq!(limit.attempt(Uuid::from_u128(n), 5_005), Ok(()));
        }
        // Target Send's exhausted window must still be enforced!
        assert!(
            limit.attempt(target, 5_010).is_err(),
            "exhausted Send window must survive eviction of other entries"
        );
    }
}
