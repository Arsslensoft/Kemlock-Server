//! Emailed codes, a two-step method.

use super::TwoStep;
use super::data::{
    EmailData, PURPOSE_EMAIL, PURPOSE_EMAIL_SETUP, numeric_code, open, open_row, same, sealed,
    sealed_row,
};
use crate::error::AppError;
use crate::notices::{Notice, TwoStepCodeNotice};
use crate::passkeys::{ChallengeKind, ChallengeRepo};
use crate::platform::Platform;
use crate::ports::{SecretSeal, TwoFactor, TwoFactorMethod, TwoFactorRepo, TwoFactorWrite};
use kemlock_domain::{Email, User, UserId};
use time::{Duration, OffsetDateTime};

/// A setup code that was entered right, until the method is turned on.
#[derive(Debug)]
pub struct EmailChecked {
    data: EmailData,
    now: OffsetDateTime,
}

impl<F, S, E, C> TwoStep<F, S, E, C>
where
    F: TwoFactorRepo,
    S: SecretSeal,
    E: Platform,
    C: ChallengeRepo,
{
    fn email_allowed(&self) -> Result<(), AppError> {
        if self.email_on() {
            Ok(())
        } else {
            Err(AppError::Invalid(
                "email codes are not enabled on this server",
            ))
        }
    }

    fn email_lifetime(&self) -> Duration {
        Duration::seconds(i64::from(self.settings.email_expiration_secs))
    }

    /// The account's email setup: its row and what the row holds.
    async fn email_row(&self, user: UserId) -> Result<Option<(TwoFactor, EmailData)>, AppError> {
        let Some(row) = self
            .two_factor
            .list(user)
            .await?
            .into_iter()
            .find(|t| t.method == TwoFactorMethod::Email)
        else {
            return Ok(None);
        };
        let data = open_email(&self.seal, user, &row)?;
        Ok(Some((row, data)))
    }

    /// The address the account's codes go to, when the method is on.
    pub async fn email_address(&self, user: UserId) -> Result<Option<String>, AppError> {
        Ok(self
            .email_row(user)
            .await?
            .filter(|(row, _)| row.enabled)
            .map(|(_, data)| data.email))
    }

    /// Sends a first code to `address`, to check it is one the person reads. An account that already has the method loses it here: it is on again once the code is
    /// entered ([`TwoStep::email_confirm`]).
    pub async fn email_begin(&self, user: UserId, address: &str) -> Result<(), AppError> {
        self.email_allowed()?;
        let address = address.trim();
        let to = Email::parse(address)
            .map_err(|_| AppError::Invalid("the email address isn't valid"))?;
        self.two_factor.remove(user, TwoFactorMethod::Email).await?;
        let now = self.env.now();
        // Asking for a new code does not give back the wrong entries the last one used: they carry
        // over while that code is still good, so a code can't be guessed at by asking again.
        let carried = self
            .challenges
            .take_challenge(user, ChallengeKind::EmailSetup, now)
            .await?
            .and_then(|s| open::<EmailData, _>(&self.seal, PURPOSE_EMAIL_SETUP, &s))
            .filter(|earlier| {
                now.unix_timestamp() - earlier.token_sent <= self.email_lifetime().whole_seconds()
            })
            .map_or(0, |earlier| earlier.attempts);
        let code = numeric_code(&self.env, self.settings.email_token_size);
        let mut data = EmailData::new(address.to_owned(), Some(code.clone()), now.unix_timestamp());
        data.attempts = carried;
        self.challenges
            .put_challenge(
                user,
                ChallengeKind::EmailSetup,
                &sealed(&self.seal, PURPOSE_EMAIL_SETUP, &data),
                now + self.email_lifetime(),
            )
            .await?;
        self.notices
            .send(Notice::TwoStepCode(TwoStepCodeNotice { to, code }))
            .await;
        Ok(())
    }

    /// Turns the method on with the code sent to `address`. A wrong code or address is
    /// `Unauthorized` and counts as an attempt; past the limit the code is gone.
    pub async fn email_confirm(
        &self,
        user: UserId,
        address: &str,
        code: &str,
    ) -> Result<(), AppError> {
        let checked = self.email_check(user, address, code).await?;
        self.email_store(user, checked).await
    }

    /// The check of [`TwoStep::email_confirm`] alone. A caller that wants a proof spent between
    /// the check and the change calls this, then the proof (and [`TwoStep::email_retry`] when it
    /// fails, so the right code isn't lost), then [`TwoStep::email_store`].
    pub async fn email_check(
        &self,
        user: UserId,
        address: &str,
        code: &str,
    ) -> Result<EmailChecked, AppError> {
        self.email_allowed()?;
        let now = self.env.now();
        let state = self
            .challenges
            .take_challenge(user, ChallengeKind::EmailSetup, now)
            .await?
            .ok_or(AppError::Invalid(
                "no email code was asked for, or it expired",
            ))?;
        let mut data = open::<EmailData, _>(&self.seal, PURPOSE_EMAIL_SETUP, &state)
            .ok_or(AppError::Invalid("the email code state isn't valid"))?;
        let right_address = same(&data.email, address.trim());
        let right_code = data
            .last_token
            .as_deref()
            .is_some_and(|issued| same(issued, code.trim()));
        if !(right_address && right_code) {
            data.attempts = data.attempts.saturating_add(1);
            if data.attempts < u64::from(self.settings.email_attempts_limit) {
                let sent = OffsetDateTime::from_unix_timestamp(data.token_sent).unwrap_or(now);
                self.challenges
                    .put_challenge(
                        user,
                        ChallengeKind::EmailSetup,
                        &sealed(&self.seal, PURPOSE_EMAIL_SETUP, &data),
                        sent + self.email_lifetime(),
                    )
                    .await?;
            }
            return Err(AppError::Unauthorized);
        }
        Ok(EmailChecked { data, now })
    }

    /// Puts back the setup code a [`TwoStep::email_check`] took, when what came after it (the
    /// proof) was refused: the entry was right, so it isn't counted against the code.
    pub async fn email_retry(&self, user: UserId, checked: &EmailChecked) -> Result<(), AppError> {
        let sent =
            OffsetDateTime::from_unix_timestamp(checked.data.token_sent).unwrap_or(checked.now);
        self.challenges
            .put_challenge(
                user,
                ChallengeKind::EmailSetup,
                &sealed(&self.seal, PURPOSE_EMAIL_SETUP, &checked.data),
                sent + self.email_lifetime(),
            )
            .await?;
        Ok(())
    }

    /// Turns the method on with what [`TwoStep::email_check`] accepted.
    pub async fn email_store(&self, user: UserId, checked: EmailChecked) -> Result<(), AppError> {
        let EmailChecked { mut data, now } = checked;
        data.reset_token();
        self.two_factor
            .put(&TwoFactor {
                user,
                method: TwoFactorMethod::Email,
                sealed_secret: sealed_row(&self.seal, PURPOSE_EMAIL, user, &data),
                enabled: true,
                created_at: now,
            })
            .await?;
        Ok(())
    }

    /// Takes the method off.
    pub async fn email_disable(&self, user: UserId) -> Result<(), AppError> {
        self.two_factor.remove(user, TwoFactorMethod::Email).await?;
        Ok(())
    }

    /// Sends a new code to the address the account set up, for a sign-in that chose the method.
    /// `NotFound` when the account hasn't the method on.
    pub async fn email_send_login_code(&self, user: &User) -> Result<(), AppError> {
        self.email_allowed()?;
        let code = numeric_code(&self.env, self.settings.email_token_size);
        let issued = code.clone();
        let at = self.env.now().unix_timestamp();
        let (seal, id) = (&self.seal, user.id);
        // Read and written under the account's lock: a method removed meanwhile stays removed.
        let to = self
            .two_factor
            .update_method(id, TwoFactorMethod::Email, move |row| {
                let Some(row) = row.filter(|row| row.enabled) else {
                    return Ok::<_, AppError>((TwoFactorWrite::Keep, None));
                };
                let mut data = open_email(seal, id, &row)?;
                data.set_token(issued, at);
                let to = Email::parse(&data.email).map_err(|_| {
                    AppError::Invalid("the address set up for email codes isn't valid")
                })?;
                let row = TwoFactor {
                    sealed_secret: sealed_row(seal, PURPOSE_EMAIL, id, &data),
                    ..row
                };
                Ok((TwoFactorWrite::Put(row), Some(to)))
            })
            .await?
            .ok_or(AppError::NotFound)?;
        self.notices
            .send(Notice::TwoStepCode(TwoStepCodeNotice { to, code }))
            .await;
        Ok(())
    }

    /// Checks a code at sign-in. A code is good once: it is gone after it
    /// is entered, right or too late. A wrong entry counts, and the code is gone after
    /// the attempts limit of them.
    pub async fn email_verify(&self, user: UserId, code: &str) -> Result<(), AppError> {
        let limit = u64::from(self.settings.email_attempts_limit);
        let entered = code.trim();
        let seal = &self.seal;
        // Checked and spent in one step under the account's lock, so of two sign-ins entering the
        // same code one finds it gone.
        let checked = self
            .two_factor
            .update_method(user, TwoFactorMethod::Email, move |row| {
                let Some(row) = row.filter(|row| row.enabled) else {
                    return Ok::<_, AppError>((TwoFactorWrite::Keep, None));
                };
                let mut data = open_email(seal, user, &row)?;
                let Some(issued) = data.last_token.clone() else {
                    return Ok((TwoFactorWrite::Keep, None));
                };
                let right = same(&issued, entered);
                if !right {
                    data.attempts = data.attempts.saturating_add(1);
                    if data.attempts >= limit {
                        data.reset_token();
                    }
                } else {
                    data.reset_token();
                }
                let sent = data.token_sent;
                let row = TwoFactor {
                    sealed_secret: sealed_row(seal, PURPOSE_EMAIL, user, &data),
                    ..row
                };
                Ok((TwoFactorWrite::Put(row), Some((right, sent))))
            })
            .await?;
        let Some((true, sent)) = checked else {
            return Err(AppError::Unauthorized);
        };
        let deadline = sent.saturating_add(i64::from(self.settings.email_expiration_secs));
        if deadline < self.env.now().unix_timestamp() {
            return Err(AppError::Unauthorized);
        }
        Ok(())
    }
}

/// Moves the address of mailed codes along with the account's own, once the new one is confirmed.
/// Someone who changes address because the old mailbox is gone could not sign in otherwise. An
/// address that was set to another mailbox than the account's stays.
pub async fn email_follows<F: TwoFactorRepo, S: SecretSeal>(
    two_factor: &F,
    seal: &S,
    user: UserId,
    from: &Email,
    to: &Email,
) -> Result<(), AppError> {
    two_factor
        .update_method(user, TwoFactorMethod::Email, move |row| {
            let Some(row) = row else {
                return Ok::<_, AppError>((TwoFactorWrite::Keep, ()));
            };
            let mut data = open_email(seal, user, &row)?;
            if Email::parse(&data.email).ok().as_ref() != Some(from) {
                return Ok((TwoFactorWrite::Keep, ()));
            }
            // A code on its way to the old mailbox is no longer good.
            data.reset_token();
            to.as_str().clone_into(&mut data.email);
            let row = TwoFactor {
                sealed_secret: sealed_row(seal, PURPOSE_EMAIL, user, &data),
                ..row
            };
            Ok((TwoFactorWrite::Put(row), ()))
        })
        .await
}

/// What an account's email row holds.
fn open_email<S: SecretSeal>(
    seal: &S,
    user: UserId,
    row: &TwoFactor,
) -> Result<EmailData, AppError> {
    open_row::<EmailData, _>(seal, PURPOSE_EMAIL, user, &row.sealed_secret)
        .ok_or_else(|| AppError::Store("a stored email setup doesn't open".to_owned()))
}
