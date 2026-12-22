//! Counting the attempts that guess a secret: a second-step code, a security key's answer.
//!
//! An attempt is reserved *before* the answer is looked at, in one atomic step in the store, and
//! only a right answer gives it back (by clearing the account's count). Reading the count first and
//! counting the failure afterwards let every request that arrived before the first failure was
//! counted through, so a burst of parallel guesses got past the limit. The count is the store's, so
//! it holds across restarts and between replicas.

use crate::finish_gate::GateGuard;
use crate::problem::{Problem, rate_limited};
use crate::ratelimit::ip_key_64;
use crate::state::{Api, Crypto, Limits, Store};
use kemlock_app::AppError;
use kemlock_app::ports::TokenSigner;
use kemlock_app::second_step_guard::{Reservation, SecondStepGuard};
use kemlock_domain::UserId;
use std::sync::PoisonError;

/// Reserves one second-step attempt for `user` under the limit the console sets (5 in 15 minutes
/// by default, then doubling waits, whichever challenge or address the attempt comes from). A 429
/// when the account waits; nothing is counted then.
pub async fn reserve_second_step<S, P, K>(
    api: &Api<S, P, K>,
    user: UserId,
    now: i64,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let limit = &api.limits.second_step;
    match SecondStepGuard::reserve_second_step(
        &api.store,
        user,
        now,
        limit.limit(),
        limit.window_secs(),
    )
    .await
    .map_err(AppError::from)?
    {
        Reservation::Granted => Ok(()),
        Reservation::Wait(wait) => Err(rate_limited(wait)),
    }
}

/// Gives the account's count back after a right answer. Any other end leaves the reservation
/// counted as the failure it was, whatever the error: only a right answer earns it back.
pub(crate) async fn settle_second_step<S, P, K, T>(
    api: &Api<S, P, K>,
    user: UserId,
    finished: &Result<T, AppError>,
) where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if finished.is_ok() {
        forget_second_step(api, user).await;
    }
}

/// Clears the account's count; a failure is logged, not returned, as the answer it follows was
/// right.
pub async fn forget_second_step<S, P, K>(api: &Api<S, P, K>, user: UserId)
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if let Err(error) = SecondStepGuard::clear_second_step(&api.store, user).await {
        tracing::warn!(%error, "couldn't clear an account's second-step attempts");
    }
}

/// Reserves one step-up proof attempt for `user` (a code or a security key's answer that proves the
/// owner before a sensitive change, or the admin console's step-up), under the same limit as the
/// sign-in second step but on a count of its own. A 429 when the account waits; nothing is counted
/// then.
pub async fn reserve_step_up<S, P, K>(
    api: &Api<S, P, K>,
    user: UserId,
    now: i64,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let limit = &api.limits.step_up;
    match SecondStepGuard::reserve_step_up(
        &api.store,
        user,
        now,
        limit.limit(),
        limit.window_secs(),
    )
    .await
    .map_err(AppError::from)?
    {
        Reservation::Granted => Ok(()),
        Reservation::Wait(wait) => Err(rate_limited(wait)),
    }
}

/// Clears the account's step-up count after a right proof; a failure is logged, not returned.
pub async fn forget_step_up<S, P, K>(api: &Api<S, P, K>, user: UserId)
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if let Err(error) = SecondStepGuard::clear_step_up(&api.store, user).await {
        tracing::warn!(%error, "couldn't clear an account's step-up attempts");
    }
}

/// The longest a request is held back because its account has seen many wrong passwords, in
/// seconds. The slowdown never refuses anything.
const MAX_SLOWDOWN_SECS: u64 = 3;

/// A password attempt in progress: the counts it is under, and its turn at the account's gate.
#[derive(Debug)]
pub(crate) struct PasswordAttempt {
    /// The account as seen from one source: `scope:account|address`. The hard limit.
    source: String,
    /// The account from every source: `scope:account`. Slows it, and caps it far higher.
    account: String,
    /// Whether the soft cap counted this attempt. It doesn't while the account is over the cap:
    /// the attempt is held back instead, and so has nothing to give back.
    counted: bool,
    /// The attempt's turn at the account's gate, until it ends (`None` once it has).
    turn: std::sync::Mutex<Option<GateGuard>>,
}

impl PasswordAttempt {
    /// Ends the attempt's turn: the next finish for the account may start a second from now.
    fn release(&self) {
        let turn = self
            .turn
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(turn);
    }
}

/// Starts a password attempt on `credential` (the account's sign-in name as `credential_id`
/// makes it) from `ip`, under `scope` (`acct` for the account's password).
///
/// The hard per-source limit (10 wrong in 15 minutes by default, then doubling waits) is kept per
/// account and source, and the attempt is reserved before the password is looked at, so parallel
/// guesses can't all pass it. What every source adds up to slows the account once it has seen many
/// wrong passwords (or 100 in an hour), holding every request for it back a few seconds. To cap
/// distributed guessing across many addresses, a per-account daily ceiling (100 wrong passwords in
/// 24 hours by default, [`Limits::account_daily`]) is also reserved atomically before the password
/// is looked at; once exhausted, further attempts for the account are answered 429 with
/// `Retry-After` until the 24-hour window ends. A successful password check clears the daily
/// counter, the per-source counter, and the account slowdown.
///
/// However many addresses the guesses come from, one account has at most one password check in
/// flight and a second between two of them ([`PasswordGate`](crate::finish_gate::PasswordGate)): the others wait their turn, in
/// order, and a right password is only later. Past [`MAX_WAITING`](crate::finish_gate::MAX_WAITING) waiting, a request is
/// answered 429 with a `Retry-After` of a few seconds, without running, so the number of password
/// checks for one account stays bounded however many requests arrive, and the owner is never
/// queued behind an unbounded line. It asks again and takes its turn once the line has shortened.
///
/// Whoever calls this must end the attempt with [`end_password_attempt`], or give it back with
/// [`abandon_password_attempt`] when the password is never looked at.
pub(crate) async fn begin_password_attempt<S, P, K>(
    api: &Api<S, P, K>,
    scope: &str,
    credential: &str,
    ip: std::net::IpAddr,
) -> Result<PasswordAttempt, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    reserve_password_attempt(&api.limits, api.now(), scope, credential, ip).await
}

async fn reserve_password_attempt(
    limits: &Limits,
    now: i64,
    scope: &str,
    credential: &str,
    ip: std::net::IpAddr,
) -> Result<PasswordAttempt, Problem> {
    let account = format!("{scope}:{credential}");
    let source = format!("{account}|{}", ip_key_64(ip));
    limits
        .account_daily
        .flat_blocked(&account, now)
        .map_err(rate_limited)?;
    limits.account.reserve(&source, now).map_err(rate_limited)?;
    if let Err(wait) = limits.account_daily.flat(&account, now) {
        limits.account.refund(&source, now);
        return Err(rate_limited(wait));
    }
    let mut hold = 0;
    let counted = match limits.account_cap.reserve(&account, now) {
        Ok(()) => true,
        Err(wait) => {
            hold = wait.min(MAX_SLOWDOWN_SECS);
            false
        }
    };
    if let Err(wait) = limits.account_slow.blocked(&account, now) {
        hold = hold.max(wait.min(MAX_SLOWDOWN_SECS));
    }
    if hold > 0 {
        tokio::time::sleep(std::time::Duration::from_secs(hold)).await;
    }
    // Then the account's turn: one at a time, a second apart.
    let Some(turn) = limits.finish_gate.enter(&account).await else {
        // The line is full: the request is refused, not run beside the others, so the number of
        // password checks for one account stays bounded. It guessed nothing, so what it reserved
        // goes back.
        limits.account.refund(&source, now);
        limits.account_daily.refund(&account, now);
        if counted {
            limits.account_cap.refund(&account, now);
        }
        return Err(rate_limited(MAX_SLOWDOWN_SECS));
    };
    Ok(PasswordAttempt {
        source,
        account,
        counted,
        turn: std::sync::Mutex::new(Some(turn)),
    })
}

/// Gives back everything [`begin_password_attempt`] counted, for a request that ended before the
/// password was looked at (a body that doesn't parse, a login state already used): it guessed
/// nothing, so it must not take the account's tries.
pub(crate) fn abandon_password_attempt<S, P, K>(api: &Api<S, P, K>, attempt: &PasswordAttempt)
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    refund_password_attempt(&api.limits, api.now(), attempt);
}

fn refund_password_attempt(limits: &Limits, now: i64, attempt: &PasswordAttempt) {
    limits.account.refund(&attempt.source, now);
    limits.account_daily.refund(&attempt.account, now);
    if attempt.counted {
        limits.account_cap.refund(&attempt.account, now);
    }
    attempt.release();
}

/// Ends a password attempt: a right password clears the source's count, the account's slowdown,
/// and the account's daily failed-password counter, and gives back its cap reservation; a wrong
/// one stays counted against its source, the daily ceiling, and the cap, and adds to the account's
/// slowdown. Either way the attempt's turn at the account's gate ends.
pub(crate) fn end_password_attempt<S, P, K, T>(
    api: &Api<S, P, K>,
    attempt: &PasswordAttempt,
    finished: &Result<T, AppError>,
) where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    finish_password_attempt(&api.limits, api.now(), attempt, finished);
}

fn finish_password_attempt<T>(
    limits: &Limits,
    now: i64,
    attempt: &PasswordAttempt,
    finished: &Result<T, AppError>,
) {
    match finished {
        Ok(_) => {
            limits.account.clear(&attempt.source);
            limits.account_slow.clear(&attempt.account);
            limits.account_daily.clear(&attempt.account);
            give_back_cap(limits, attempt, now);
        }
        Err(AppError::Unauthorized) => limits.account_slow.fail(&attempt.account, now),
        // Not a wrong password: it doesn't add up toward the account's cap or daily ceiling.
        Err(_) => {
            limits.account_daily.refund(&attempt.account, now);
            give_back_cap(limits, attempt, now);
        }
    }
    attempt.release();
}

fn give_back_cap(limits: &Limits, attempt: &PasswordAttempt, now: i64) {
    if attempt.counted {
        limits.account_cap.refund(&attempt.account, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{ACCOUNT_DAILY_LIMIT, ACCOUNT_DAILY_WINDOW_SECS};
    use axum::http::{StatusCode, header};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;

    fn ip(octet: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet))
    }

    fn retry_after(problem: &Problem) -> Option<&str> {
        problem
            .headers
            .iter()
            .find(|(name, _)| *name == header::RETRY_AFTER)
            .and_then(|(_, value)| value.to_str().ok())
    }

    #[tokio::test]
    async fn daily_ceiling_blocks_distributed_ips_at_default_100_and_isolates_accounts() {
        let limits = Limits::default();
        assert_eq!(limits.account_daily.limit(), ACCOUNT_DAILY_LIMIT);
        assert_eq!(
            limits.account_daily.window_secs(),
            ACCOUNT_DAILY_WINDOW_SECS
        );
        // Disable per-attempt slowdowns so 100 distributed guesses run without sleeping.
        limits.account_slow.set_limit(1_000);
        limits.account_cap.set_limit(1_000);
        limits.finish_gate.set_interval(Duration::ZERO);

        let now = 10_000;
        for n in 1..=100u8 {
            let attempt = reserve_password_attempt(&limits, now, "acct", "sam", ip(n))
                .await
                .expect("attempt within daily ceiling");
            finish_password_attempt(
                &limits,
                now,
                &attempt,
                &Err::<(), _>(AppError::Unauthorized),
            );
        }

        // The 101st attempt from a fresh IP is refused with 429 and Retry-After.
        let blocked = reserve_password_attempt(&limits, now, "acct", "sam", ip(101))
            .await
            .expect_err("daily ceiling exhausted");
        assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(blocked.slug, "rate-limited");
        assert_eq!(retry_after(&blocked), Some("86400"));

        // A different account is completely unaffected.
        let other = reserve_password_attempt(&limits, now, "acct", "alex", ip(101))
            .await
            .expect("other account unaffected");
        finish_password_attempt(&limits, now, &other, &Ok(()));

        // After the 24-hour window rolls over, the account may try again.
        let later = now + ACCOUNT_DAILY_WINDOW_SECS;
        let after_window = reserve_password_attempt(&limits, later, "acct", "sam", ip(102))
            .await
            .expect("window rolled over");
        finish_password_attempt(&limits, later, &after_window, &Ok(()));
    }

    #[tokio::test]
    async fn successful_password_check_clears_daily_ceiling() {
        let limits = Limits::default();
        limits.account_daily.set_limit(3);
        limits.finish_gate.set_interval(Duration::ZERO);

        let now = 10_000;
        for n in 1..=2u8 {
            let attempt = reserve_password_attempt(&limits, now, "acct", "sam", ip(n))
                .await
                .expect("within ceiling");
            finish_password_attempt(
                &limits,
                now,
                &attempt,
                &Err::<(), _>(AppError::Unauthorized),
            );
        }
        // A successful sign-in clears the daily counter.
        let ok = reserve_password_attempt(&limits, now, "acct", "sam", ip(3))
            .await
            .expect("right password");
        finish_password_attempt(&limits, now, &ok, &Ok(()));

        // The account now has the full daily allowance again.
        for n in 4..=6u8 {
            let attempt = reserve_password_attempt(&limits, now, "acct", "sam", ip(n))
                .await
                .expect("fresh allowance after success");
            finish_password_attempt(
                &limits,
                now,
                &attempt,
                &Err::<(), _>(AppError::Unauthorized),
            );
        }
        let blocked = reserve_password_attempt(&limits, now, "acct", "sam", ip(7))
            .await
            .expect_err("ceiling reached again");
        assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn abandoned_and_non_unauthorized_attempts_do_not_consume_daily_ceiling() {
        let limits = Limits::default();
        limits.account_daily.set_limit(2);
        limits.finish_gate.set_interval(Duration::ZERO);

        let now = 10_000;
        for n in 1..=5u8 {
            let attempt = reserve_password_attempt(&limits, now, "acct", "sam", ip(n))
                .await
                .expect("abandoned attempt");
            refund_password_attempt(&limits, now, &attempt);
        }
        for n in 10..=14u8 {
            let attempt = reserve_password_attempt(&limits, now, "acct", "sam", ip(n))
                .await
                .expect("non-password error");
            finish_password_attempt(
                &limits,
                now,
                &attempt,
                &Err::<(), _>(AppError::EmailNotConfirmed),
            );
        }

        for n in 20..=21u8 {
            let attempt = reserve_password_attempt(&limits, now, "acct", "sam", ip(n))
                .await
                .expect("real wrong password");
            finish_password_attempt(
                &limits,
                now,
                &attempt,
                &Err::<(), _>(AppError::Unauthorized),
            );
        }
        let blocked = reserve_password_attempt(&limits, now, "acct", "sam", ip(22))
            .await
            .expect_err("ceiling exhausted");
        assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn parallel_burst_from_distinct_ips_cannot_exceed_daily_ceiling() {
        let limits = Arc::new(Limits::default());
        limits.account_daily.set_limit(5);
        limits.account_slow.set_limit(100);
        limits.account_cap.set_limit(100);
        limits.finish_gate.set_interval(Duration::ZERO);

        let now = 10_000;
        let mut tasks = Vec::new();
        for n in 1..=20u8 {
            let limits = Arc::clone(&limits);
            tasks.push(tokio::spawn(async move {
                match reserve_password_attempt(&limits, now, "acct", "sam", ip(n)).await {
                    Ok(attempt) => {
                        finish_password_attempt(
                            &limits,
                            now,
                            &attempt,
                            &Err::<(), _>(AppError::Unauthorized),
                        );
                        true
                    }
                    Err(problem) => {
                        assert_eq!(problem.status, StatusCode::TOO_MANY_REQUESTS);
                        false
                    }
                }
            }));
        }
        let mut admitted = 0usize;
        for task in tasks {
            if task.await.expect("task ran") {
                admitted += 1;
            }
        }
        assert_eq!(admitted, 5);
    }
}
