//! Emailed codes as a second step, over fakes: the code and the mailer the use cases call out to
//! are scripted. Rows stored as sealed JSON sign in as the rows the use cases make. Legacy YubiKey OTP and Duo rows are never
//! usable and are only cleared.

mod fakes;
mod passkey_fakes;

use fakes::*;
use kemlock_app::notices::{BoxFuture, Notice, Notices, Outbox};
use kemlock_app::ports::{
    Clock, SecretSeal, StoreError, TwoFactor, TwoFactorMethod, TwoFactorRepo, TwoFactorWrite,
};
use kemlock_app::two_step::{
    PROTECTED_REQUEST_DELAY_SECS, PURPOSE_DUO, PURPOSE_EMAIL, PURPOSE_YUBIKEY, ProtectedError,
    StepFilter, TwoStep, TwoStepInput, TwoStepSettings, TwoStepSignIn, email_follows,
    obscure_email,
};
use kemlock_app::{AppError, SecondStep, SignedIn};
use kemlock_domain::{Email, User, UserId};
use passkey_fakes::FakePasskeys;
use std::sync::{Arc, Mutex};
use time::Duration;

type Steps = TwoStep<FakeStore, FakeSeal, FakeEnv, FakePasskeys>;
type StepIn = TwoStepSignIn<
    FakeStore,
    FakeStore,
    FakeSeal,
    FakeEnv,
    FakePasskeys,
    FakeStore,
    FakeStore,
    FakeTokenSigner,
    FakeStore,
>;

const EMAIL: &str = "ada@example.org";
/// The keyed hash of the address a reports code is bound to, as the route makes it.
const MAC: [u8; 32] = [7; 32];
const JKT: &str = "device-key-thumbprint";

/// What the mail sender was asked to send.
#[derive(Clone, Default)]
struct Mailbox(Arc<Mutex<Vec<Notice>>>);

impl Outbox for Mailbox {
    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.0.lock().expect("the mailbox lock").push(notice);
        })
    }
}

impl Mailbox {
    /// The address and code of every code mailed, oldest first.
    fn codes(&self) -> Vec<(String, String)> {
        self.0
            .lock()
            .expect("the mailbox lock")
            .iter()
            .filter_map(|n| match n {
                Notice::TwoStepCode(code) => Some((code.to.as_str().to_owned(), code.code.clone())),
                _ => None,
            })
            .collect()
    }

    fn last_code(&self) -> String {
        self.codes().pop().expect("a code was mailed").1
    }

    /// The address and code of every protected-action code mailed, oldest first.
    fn protected_codes(&self) -> Vec<(String, String)> {
        self.0
            .lock()
            .expect("the mailbox lock")
            .iter()
            .filter_map(|n| match n {
                Notice::ProtectedAction(code) => {
                    Some((code.to.as_str().to_owned(), code.code.clone()))
                }
                _ => None,
            })
            .collect()
    }

    fn last_protected_code(&self) -> String {
        self.protected_codes()
            .pop()
            .expect("a protected-action code was mailed")
            .1
    }

    /// The address and code of every code mailed to prove an email for the security reports,
    /// oldest first.
    fn reports_codes(&self) -> Vec<(String, String)> {
        self.0
            .lock()
            .expect("the mailbox lock")
            .iter()
            .filter_map(|n| match n {
                Notice::ReportsEmailProof(code) => {
                    Some((code.to.as_str().to_owned(), code.code.clone()))
                }
                _ => None,
            })
            .collect()
    }

    fn last_reports_code(&self) -> String {
        self.reports_codes()
            .pop()
            .expect("a reports email code was mailed")
            .1
    }
}

struct Fx {
    world: World,
    mailbox: Mailbox,
    passkeys: FakePasskeys,
    settings: TwoStepSettings,
    /// The server has no mailer: its notices are only logged.
    no_mailer: bool,
}

impl Fx {
    fn new() -> Self {
        Fx {
            world: World::new().with_signups(),
            mailbox: Mailbox::default(),
            passkeys: FakePasskeys::default(),
            settings: TwoStepSettings {
                email_enabled: true,
                ..TwoStepSettings::default()
            },
            no_mailer: false,
        }
    }

    async fn user(&self) -> User {
        let id = make_user(&self.world, EMAIL).await;
        self.world.store.user(id).expect("the account exists")
    }

    fn steps(&self) -> Steps {
        TwoStep {
            two_factor: self.world.store.clone(),
            seal: self.world.seal.clone(),
            env: self.world.env.clone(),
            challenges: self.passkeys.clone(),
            notices: if self.no_mailer {
                Notices::logging()
            } else {
                Notices::with_outbox(Arc::new(self.mailbox.clone()))
            },
            settings: self.settings.clone(),
        }
    }

    /// Asks for the code that proves the account's email, bound to [`MAC`].
    async fn reports_request(&self, user: &User) -> Result<(), ProtectedError> {
        self.steps().reports_email_request(user, &MAC).await
    }

    /// Enters a code of [`Fx::reports_request`] as the address is now: still [`MAC`].
    async fn reports_validate(&self, user: UserId, code: &str) -> Result<(), ProtectedError> {
        self.steps().reports_email_validate(user, code, &MAC).await
    }

    fn step(&self) -> StepIn {
        TwoStepSignIn {
            users: self.world.store.clone(),
            two_step: self.steps(),
            sessions: self.world.sessions(),
        }
    }

    /// A row as it is stored: JSON, sealed.
    async fn stored(&self, user: UserId, method: TwoFactorMethod, purpose: &str, json: &str) {
        self.world
            .store
            .put(&TwoFactor {
                user,
                method,
                sealed_secret: self.world.seal.seal(purpose, json.as_bytes()),
                enabled: true,
                created_at: self.world.env.now(),
            })
            .await
            .expect("the row is stored");
    }

    async fn password_step(&self) -> SecondStep {
        match sign_in_with(&self.world, EMAIL, &PASSWORD, device("Pixel"), JKT)
            .await
            .expect("the password is right")
        {
            SignedIn::SecondStep(step) => step,
            other => panic!("a second step was expected, got {other:?}"),
        }
    }

    fn input(&self, step: &SecondStep, method: TwoFactorMethod, code: &str) -> TwoStepInput {
        TwoStepInput {
            challenge: step.challenge.clone(),
            method,
            code: code.to_owned(),
            jkt: JKT.to_owned(),
        }
    }

    /// Turns the email method on for `user` through the setup calls.
    async fn enable_email(&self, user: UserId) {
        self.steps()
            .email_begin(user, EMAIL)
            .await
            .expect("a code is sent");
        self.steps()
            .email_confirm(user, EMAIL, &self.mailbox.last_code())
            .await
            .expect("the method is on");
    }
}

// ---------------------------------------------------------------------------------------------
// Email.

#[tokio::test]
async fn an_address_is_confirmed_with_a_first_code_before_the_method_is_on() {
    let fx = Fx::new();
    let user = fx.user().await.id;

    fx.steps()
        .email_begin(user, "mfa@example.org")
        .await
        .expect("a code is sent");
    let codes = fx.mailbox.codes();
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0].0, "mfa@example.org");
    assert_eq!(codes[0].1.len(), 6);
    assert!(codes[0].1.bytes().all(|b| b.is_ascii_digit()));
    // Not on yet: nothing is stored until the code comes back.
    assert!(fx.world.store.two_factor_of(user).is_empty());
    assert_eq!(fx.steps().email_address(user).await, Ok(None));

    assert_eq!(
        fx.steps()
            .email_confirm(user, "mfa@example.org", "not-the-code")
            .await,
        Err(AppError::Unauthorized)
    );
    assert_eq!(
        fx.steps()
            .email_confirm(user, "other@example.org", &fx.mailbox.last_code())
            .await,
        Err(AppError::Unauthorized),
        "the address the code was sent to is the one confirmed"
    );
    fx.steps()
        .email_confirm(user, "mfa@example.org", &fx.mailbox.last_code())
        .await
        .expect("the method is on");
    assert_eq!(
        fx.steps().email_address(user).await,
        Ok(Some("mfa@example.org".to_owned()))
    );
    let rows = fx.world.store.two_factor_of(user);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].method, TwoFactorMethod::Email);
    assert!(rows[0].enabled);
    // The code is spent: asking to confirm again finds none.
    assert_eq!(
        fx.steps()
            .email_confirm(user, "mfa@example.org", &fx.mailbox.last_code())
            .await,
        Err(AppError::Invalid(
            "no email code was asked for, or it expired"
        ))
    );
}

#[tokio::test]
async fn beginning_again_takes_the_method_off_until_the_new_address_is_confirmed() {
    let fx = Fx::new();
    let user = fx.user().await.id;
    fx.enable_email(user).await;
    assert_eq!(fx.world.store.two_factor_of(user).len(), 1);
    fx.steps()
        .email_begin(user, "new@example.org")
        .await
        .expect("a code is sent");
    assert!(fx.world.store.two_factor_of(user).is_empty());
    fx.steps()
        .email_confirm(user, "new@example.org", &fx.mailbox.last_code())
        .await
        .expect("on again");
    assert_eq!(
        fx.steps().email_address(user).await,
        Ok(Some("new@example.org".to_owned()))
    );
    fx.steps().email_disable(user).await.expect("off");
    assert!(fx.world.store.two_factor_of(user).is_empty());
}

#[tokio::test]
async fn a_server_without_a_mailer_offers_no_email_codes() {
    let mut fx = Fx::new();
    fx.settings.email_enabled = false;
    let user = fx.user().await.id;
    assert_eq!(
        fx.steps().email_begin(user, EMAIL).await,
        Err(AppError::Invalid(
            "email codes are not enabled on this server"
        ))
    );
    assert!(fx.mailbox.codes().is_empty());
}

#[tokio::test]
async fn an_address_that_is_not_one_gets_no_code() {
    let fx = Fx::new();
    let user = fx.user().await.id;
    assert_eq!(
        fx.steps().email_begin(user, "no at sign").await,
        Err(AppError::Invalid("the email address isn't valid"))
    );
    assert!(fx.mailbox.codes().is_empty());
}

#[tokio::test]
async fn an_emailed_code_answers_the_second_step_once() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.enable_email(user.id).await;

    let step = fx.password_step().await;
    assert_eq!(step.methods, vec![TwoFactorMethod::Email]);
    assert!(fx.world.store.devices_of(user.id).is_empty());
    fx.step()
        .send_email_code(&step.challenge, JKT)
        .await
        .expect("a code is sent");
    let code = fx.mailbox.last_code();
    let sent = fx.mailbox.codes();
    assert_eq!(sent.last().map(|c| c.0.as_str()), Some(EMAIL));

    // Another device key can't ask for the code or answer it.
    assert_eq!(
        fx.step()
            .send_email_code(&step.challenge, "another-key")
            .await,
        Err(AppError::Unauthorized)
    );
    let mut stolen = fx.input(&step, TwoFactorMethod::Email, &code);
    stolen.jkt = "another-key".to_owned();
    assert_eq!(
        fx.step().verify(stolen).await.map(|_| ()),
        Err(AppError::Unauthorized)
    );

    let tokens = fx
        .step()
        .verify(fx.input(&step, TwoFactorMethod::Email, &code))
        .await
        .expect("signed in");
    assert_eq!(tokens.user, user.id);
    assert_eq!(fx.world.store.devices_of(user.id).len(), 1);
    // A code is good once.
    assert_eq!(
        fx.step()
            .verify(fx.input(&step, TwoFactorMethod::Email, &code))
            .await
            .map(|_| ()),
        Err(AppError::CodeWrong)
    );
}

/// A store where the method is turned off right after a plain read of it, and just before any
/// locked edit: what a removal or a recovery racing a send or a check looks like.
#[derive(Clone)]
struct TurnedOff(FakeStore);

impl TwoFactorRepo for TurnedOff {
    async fn list(&self, user: UserId) -> Result<Vec<TwoFactor>, StoreError> {
        let read = self.0.list(user).await?;
        self.0.remove(user, TwoFactorMethod::Email).await?;
        Ok(read)
    }

    async fn put(&self, two_factor: &TwoFactor) -> Result<(), StoreError> {
        self.0.put(two_factor).await
    }

    async fn update_method<R, E, F>(
        &self,
        user: UserId,
        method: TwoFactorMethod,
        edit: F,
    ) -> Result<R, E>
    where
        F: FnOnce(Option<TwoFactor>) -> Result<(TwoFactorWrite, R), E> + Send,
        R: Send,
        E: From<StoreError> + Send,
    {
        self.0.remove(user, method).await.map_err(E::from)?;
        self.0.update_method(user, method, edit).await
    }

    async fn accept_totp_step(&self, user: UserId, step: u64) -> Result<bool, StoreError> {
        self.0.accept_totp_step(user, step).await
    }

    async fn remove(&self, user: UserId, method: TwoFactorMethod) -> Result<(), StoreError> {
        self.0.remove(user, method).await
    }
}

#[tokio::test]
async fn a_method_turned_off_meanwhile_is_not_written_back() {
    let fx = Fx::new();
    let user = fx.user().await;
    let racing = || TwoStep {
        two_factor: TurnedOff(fx.world.store.clone()),
        seal: fx.world.seal.clone(),
        env: fx.world.env.clone(),
        challenges: fx.passkeys.clone(),
        notices: Notices::with_outbox(Arc::new(fx.mailbox.clone())),
        settings: fx.settings.clone(),
    };

    fx.enable_email(user.id).await;
    assert_eq!(
        racing().email_send_login_code(&user).await,
        Err(AppError::NotFound)
    );
    assert!(fx.world.store.two_factor_of(user.id).is_empty());

    fx.enable_email(user.id).await;
    fx.steps().email_send_login_code(&user).await.expect("sent");
    let code = fx.mailbox.last_code();
    assert_eq!(
        racing().email_verify(user.id, &code).await,
        Err(AppError::Unauthorized)
    );
    assert!(fx.world.store.two_factor_of(user.id).is_empty());
}

#[tokio::test]
async fn a_code_survives_two_wrong_entries_and_is_gone_after_the_third() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.enable_email(user.id).await;
    fx.steps().email_send_login_code(&user).await.expect("sent");
    let code = fx.mailbox.last_code();

    for _ in 0..3 {
        assert_eq!(
            fx.steps().email_verify(user.id, "wrong!").await,
            Err(AppError::Unauthorized)
        );
    }
    assert_eq!(
        fx.steps().email_verify(user.id, &code).await,
        Err(AppError::Unauthorized),
        "the code was reset by the third wrong entry"
    );

    // A fresh code works, and two wrong entries before it do not spend it.
    fx.steps().email_send_login_code(&user).await.expect("sent");
    let code = fx.mailbox.last_code();
    for _ in 0..2 {
        assert_eq!(
            fx.steps().email_verify(user.id, "wrong!").await,
            Err(AppError::Unauthorized)
        );
    }
    assert_eq!(fx.steps().email_verify(user.id, &code).await, Ok(()));
}

#[tokio::test]
async fn a_code_asked_for_again_late_still_has_its_whole_time() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.enable_email(user.id).await;
    let step = fx.password_step().await;
    let late = fx.password_step().await;

    // Asked for at the last moment that leaves it its ten minutes, and entered at their end.
    fx.world.env.clock.advance(Duration::seconds(600));
    fx.step()
        .send_email_code(&step.challenge, JKT)
        .await
        .expect("a code is sent");
    let code = fx.mailbox.last_code();
    fx.world.env.clock.advance(Duration::seconds(599));
    fx.step()
        .verify(fx.input(&step, TwoFactorMethod::Email, &code))
        .await
        .expect("signed in");

    // Later than that no code is mailed, since it would die before its time.
    let mailed = fx.mailbox.codes().len();
    assert_eq!(
        fx.step().send_email_code(&late.challenge, JKT).await,
        Err(AppError::ChallengeExpired)
    );
    assert_eq!(fx.mailbox.codes().len(), mailed);
}

#[tokio::test]
async fn a_code_expires() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.enable_email(user.id).await;
    fx.steps().email_send_login_code(&user).await.expect("sent");
    let code = fx.mailbox.last_code();
    fx.world.env.clock.advance(Duration::seconds(601));
    assert_eq!(
        fx.steps().email_verify(user.id, &code).await,
        Err(AppError::Unauthorized)
    );
    // And it was used up by being entered late.
    assert_eq!(
        fx.steps().email_verify(user.id, &code).await,
        Err(AppError::Unauthorized)
    );
}

#[tokio::test]
async fn a_stored_email_setup_signs_in_and_keeps_its_address() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.stored(
        user.id,
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"old.address@example.org","last_token":null,"token_sent":1700000000,"attempts":0}"#,
    )
    .await;

    let step = fx.password_step().await;
    assert_eq!(step.methods, vec![TwoFactorMethod::Email]);
    assert_eq!(
        fx.steps()
            .login_options(&user, TwoFactorMethod::Email)
            .await,
        Ok(serde_json::json!({"Email": "ol*********@example.org"}))
    );
    fx.step()
        .send_email_code(&step.challenge, JKT)
        .await
        .expect("sent");
    let (to, code) = fx.mailbox.codes().pop().expect("a code");
    assert_eq!(to, "old.address@example.org");
    fx.step()
        .verify(fx.input(&step, TwoFactorMethod::Email, &code))
        .await
        .expect("signed in with the stored setup");
}

#[tokio::test]
async fn the_codes_follow_the_account_to_its_new_address_and_stay_at_another_one() {
    let parse = |address: &str| Email::parse(address).expect("an address");
    let new = parse("sam.new@example.org");
    for (codes_go_to, after) in [
        // As the account's address is written elsewhere: capitals don't matter.
        (EMAIL.to_uppercase(), "sam.new@example.org"),
        ("codes@example.org".to_owned(), "codes@example.org"),
    ] {
        let fx = Fx::new();
        let user = fx.user().await.id;
        let row = serde_json::json!({
            "email": codes_go_to, "last_token": "123456", "token_sent": 1_700_000_000, "attempts": 0
        });
        fx.stored(
            user,
            TwoFactorMethod::Email,
            PURPOSE_EMAIL,
            &row.to_string(),
        )
        .await;
        let steps = fx.steps();

        email_follows(&steps.two_factor, &steps.seal, user, &parse(EMAIL), &new)
            .await
            .expect("moved or left");

        assert_eq!(
            steps.email_address(user).await.expect("read").as_deref(),
            Some(after)
        );
    }
}

#[test]
fn addresses_are_hidden_but_two_characters() {
    assert_eq!(
        obscure_email("ada.lovelace@example.org"),
        format!("ad{}@example.org", "*".repeat(10))
    );
}

// ---------------------------------------------------------------------------------------------
// Legacy YubiKey and Duo rows: not supported any more, so never usable, never listed, and only
// ever cleared.

impl Fx {
    /// A row as an account that kept one from before would have it: sealed under its own purpose.
    fn legacy_row(&self, user: UserId, method: TwoFactorMethod, purpose: &str) -> TwoFactor {
        TwoFactor {
            user,
            method,
            sealed_secret: self.world.seal.seal(purpose, b"{}"),
            enabled: true,
            created_at: self.world.env.now(),
        }
    }
}

#[tokio::test]
async fn legacy_yubikey_and_duo_rows_are_never_usable_or_listed() {
    let fx = Fx::new();
    let user = fx.user().await.id;
    let yubikey = fx.legacy_row(user, TwoFactorMethod::YubiKey, PURPOSE_YUBIKEY);
    let duo = fx.legacy_row(user, TwoFactorMethod::Duo, PURPOSE_DUO);
    let email = fx.legacy_row(user, TwoFactorMethod::Email, PURPOSE_EMAIL);
    let totp = fx.legacy_row(user, TwoFactorMethod::Totp, "totp");
    assert!(yubikey.enabled && duo.enabled, "the rows are on");

    let steps = fx.steps();
    assert!(!steps.usable(&yubikey), "a YubiKey OTP row is not usable");
    assert!(!steps.usable(&duo), "a Duo row is not usable");
    assert!(
        steps.usable(&email),
        "email is offered, so its row is usable"
    );
    assert!(steps.usable(&totp));

    let rows = [yubikey, duo, email, totp];
    let seal = &fx.world.seal;
    assert_eq!(
        StepFilter::new(fx.settings.clone()).methods(seal, &rows),
        vec![TwoFactorMethod::Email, TwoFactorMethod::Totp]
    );
    assert_eq!(
        StepFilter::everything().methods(seal, &rows),
        vec![TwoFactorMethod::Email, TwoFactorMethod::Totp]
    );
    // Without a mailer the email row drops out too; the legacy rows stay out whatever is set up.
    assert_eq!(
        StepFilter::new(TwoStepSettings::default()).methods(seal, &rows),
        vec![TwoFactorMethod::Totp]
    );
}

#[tokio::test]
async fn an_account_with_only_legacy_yubikey_and_duo_rows_owes_a_second_step_with_no_methods() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.stored(
        user.id,
        TwoFactorMethod::YubiKey,
        PURPOSE_YUBIKEY,
        r#"{"keys":["cccccccccccc"],"nfc":false}"#,
    )
    .await;
    fx.stored(user.id, TwoFactorMethod::Duo, PURPOSE_DUO, "")
        .await;
    // Listed by neither kind of filter, yet the account still owes a second step: the recovery code
    // is the way in.
    let step = fx.password_step().await;
    assert!(step.methods.is_empty());
    assert!(!step.challenge.is_empty());
    let step = match sign_in_listing_with(
        &fx.world,
        StepFilter::new(fx.settings.clone()),
        EMAIL,
        &PASSWORD,
        device("Pixel"),
        JKT,
    )
    .await
    .expect("the password is right")
    {
        SignedIn::SecondStep(step) => step,
        other => panic!("a second step was expected, got {other:?}"),
    };
    assert!(step.methods.is_empty());
    assert!(!step.challenge.is_empty());
}

#[tokio::test]
async fn yubikey_remove_and_duo_remove_clear_the_legacy_rows_and_leave_the_rest() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.stored(
        user.id,
        TwoFactorMethod::YubiKey,
        PURPOSE_YUBIKEY,
        r#"{"keys":["cccccccccccc"],"nfc":false}"#,
    )
    .await;
    fx.stored(user.id, TwoFactorMethod::Duo, PURPOSE_DUO, "")
        .await;
    fx.enable_email(user.id).await;
    assert_eq!(fx.world.store.two_factor_of(user.id).len(), 3);

    fx.steps().yubikey_remove(user.id).await.expect("removed");
    let methods: Vec<_> = fx
        .world
        .store
        .two_factor_of(user.id)
        .iter()
        .map(|r| r.method)
        .collect();
    assert_eq!(methods.len(), 2);
    assert!(!methods.contains(&TwoFactorMethod::YubiKey));
    assert!(methods.contains(&TwoFactorMethod::Duo));
    assert!(methods.contains(&TwoFactorMethod::Email));

    fx.steps().duo_remove(user.id).await.expect("removed");
    let rows = fx.world.store.two_factor_of(user.id);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].method, TwoFactorMethod::Email);

    // Nothing left to clear is no error.
    fx.steps().yubikey_remove(user.id).await.expect("none left");
    fx.steps().duo_remove(user.id).await.expect("none left");
    assert_eq!(fx.world.store.two_factor_of(user.id).len(), 1);
}

// ---------------------------------------------------------------------------------------------
// Several methods, and the methods that have their own endpoints.

#[tokio::test]
async fn an_account_lists_every_method_it_has_and_the_password_endpoint_refuses_them() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.stored(
        user.id,
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"a@b.example","last_token":null,"token_sent":0,"attempts":0}"#,
    )
    .await;
    fx.stored(user.id, TwoFactorMethod::Totp, "totp", "secret")
        .await;
    let step = fx.password_step().await;
    let mut methods = step.methods.clone();
    methods.sort_by_key(|m| m.as_str());
    assert_eq!(methods, vec![TwoFactorMethod::Email, TwoFactorMethod::Totp]);
    let refused = fx
        .world
        .sign_in()
        .second_step(kemlock_app::SecondStepInput {
            challenge: step.challenge.clone(),
            method: TwoFactorMethod::Email,
            code: "123456".to_owned(),
            jkt: JKT.to_owned(),
        })
        .await;
    assert_eq!(
        refused.map(|_| ()),
        Err(AppError::Invalid(
            "this method is answered at its own endpoint"
        ))
    );
    // An authenticator app isn't one of these methods.
    assert_eq!(
        fx.step()
            .verify(fx.input(&step, TwoFactorMethod::Totp, "123456"))
            .await
            .map(|_| ()),
        Err(AppError::Invalid(
            "this method is answered at its own endpoint"
        ))
    );
}

#[tokio::test]
async fn the_second_step_lists_only_methods_this_server_can_answer() {
    // A server that can't mail: of an account with email, a legacy YubiKey, a legacy Duo and an
    // authenticator app on, only the authenticator app is listed.
    let fx = Fx::new();
    let user = fx.user().await;
    fx.stored(
        user.id,
        TwoFactorMethod::YubiKey,
        PURPOSE_YUBIKEY,
        r#"{"keys":["cccccccccccc"],"nfc":false}"#,
    )
    .await;
    fx.stored(
        user.id,
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"a@b.example","last_token":null,"token_sent":0,"attempts":0}"#,
    )
    .await;
    fx.stored(user.id, TwoFactorMethod::Duo, PURPOSE_DUO, "")
        .await;
    fx.stored(user.id, TwoFactorMethod::Totp, "totp", "secret")
        .await;
    let bare = StepFilter::new(TwoStepSettings::default());
    let listed = match sign_in_listing_with(
        &fx.world,
        bare.clone(),
        EMAIL,
        &PASSWORD,
        device("Pixel"),
        JKT,
    )
    .await
    .expect("the password is right")
    {
        SignedIn::SecondStep(step) => step.methods,
        other => panic!("a second step was expected, got {other:?}"),
    };
    assert_eq!(listed, vec![TwoFactorMethod::Totp]);

    // With the mailer set up, email is listed too; the legacy YubiKey and Duo rows never are.
    let mut listed = match sign_in_listing_with(
        &fx.world,
        StepFilter::new(fx.settings.clone()),
        EMAIL,
        &PASSWORD,
        device("Pixel"),
        JKT,
    )
    .await
    .expect("the password is right")
    {
        SignedIn::SecondStep(step) => step.methods,
        other => panic!("a second step was expected, got {other:?}"),
    };
    listed.sort_by_key(|m| m.as_str());
    assert_eq!(listed, vec![TwoFactorMethod::Email, TwoFactorMethod::Totp]);
}

#[tokio::test]
async fn an_account_with_only_methods_this_server_cannot_answer_still_owes_a_second_step() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.stored(
        user.id,
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"a@b.example","last_token":null,"token_sent":0,"attempts":0}"#,
    )
    .await;
    // Never tokens, never skipped: an empty list, so the recovery code can still be entered.
    let answer = sign_in_listing_with(
        &fx.world,
        StepFilter::new(TwoStepSettings::default()),
        EMAIL,
        &PASSWORD,
        device("Pixel"),
        JKT,
    )
    .await
    .expect("the password is right");
    match answer {
        SignedIn::SecondStep(step) => {
            assert!(step.methods.is_empty());
            assert!(!step.challenge.is_empty());
        }
        other => panic!("a second step was expected, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Protected actions.

#[tokio::test]
async fn a_protected_action_code_is_mailed_to_the_account_and_good_once() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.steps().protected_request(&user).await.expect("sent");
    let codes = fx.mailbox.protected_codes();
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0].0, EMAIL);
    let code = codes[0].1.clone();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));

    assert_eq!(
        fx.steps().protected_validate(user.id, &code, true).await,
        Ok(())
    );
    assert_eq!(
        fx.steps().protected_validate(user.id, &code, true).await,
        Err(ProtectedError::NotFound),
        "the code was used up"
    );
}

#[tokio::test]
async fn a_code_kept_for_the_next_call_answers_again() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.steps().protected_request(&user).await.expect("sent");
    let code = fx.mailbox.last_protected_code();
    for _ in 0..2 {
        assert_eq!(
            fx.steps().protected_validate(user.id, &code, false).await,
            Ok(())
        );
    }
    assert_eq!(
        fx.steps().protected_validate(user.id, &code, true).await,
        Ok(())
    );
    assert_eq!(
        fx.steps().protected_validate(user.id, &code, true).await,
        Err(ProtectedError::NotFound)
    );
}

#[tokio::test]
async fn a_protected_code_survives_two_wrong_entries_and_is_refused_after_the_third() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.steps().protected_request(&user).await.expect("sent");
    let code = fx.mailbox.last_protected_code();
    for _ in 0..3 {
        assert_eq!(
            fx.steps()
                .protected_validate(user.id, "wrong!", false)
                .await,
            Err(ProtectedError::Invalid)
        );
    }
    // The count is kept, so even the right code is refused now.
    assert_eq!(
        fx.steps().protected_validate(user.id, &code, true).await,
        Err(ProtectedError::Expired)
    );

    // A new code (after the wait) works, and two wrong entries before it do not spend it.
    fx.world
        .env
        .clock
        .advance(Duration::seconds(PROTECTED_REQUEST_DELAY_SECS));
    fx.steps().protected_request(&user).await.expect("sent");
    let code = fx.mailbox.last_protected_code();
    for _ in 0..2 {
        assert_eq!(
            fx.steps()
                .protected_validate(user.id, "wrong!", false)
                .await,
            Err(ProtectedError::Invalid)
        );
    }
    assert_eq!(
        fx.steps().protected_validate(user.id, &code, true).await,
        Ok(())
    );
}

#[tokio::test]
async fn a_protected_code_expires_and_is_gone_for_good() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.steps().protected_request(&user).await.expect("sent");
    let code = fx.mailbox.last_protected_code();
    fx.world.env.clock.advance(Duration::seconds(601));
    assert_eq!(
        fx.steps().protected_validate(user.id, &code, true).await,
        Err(ProtectedError::Expired)
    );
    assert_eq!(
        fx.steps().protected_validate(user.id, &code, true).await,
        Err(ProtectedError::NotFound)
    );
}

#[tokio::test]
async fn another_code_is_not_sent_within_thirty_seconds() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.steps().protected_request(&user).await.expect("sent");
    let first = fx.mailbox.last_protected_code();

    fx.world.env.clock.advance(Duration::seconds(12));
    assert_eq!(
        fx.steps().protected_request(&user).await,
        Err(ProtectedError::Wait(18))
    );
    assert_eq!(fx.mailbox.protected_codes().len(), 1, "nothing was sent");
    // The first code still works: the refused request left it alone.
    assert_eq!(
        fx.steps().protected_validate(user.id, &first, false).await,
        Ok(())
    );

    // After thirty seconds a new code replaces it.
    fx.world.env.clock.advance(Duration::seconds(18));
    fx.steps().protected_request(&user).await.expect("sent");
    assert_eq!(fx.mailbox.protected_codes().len(), 2);
    let second = fx.mailbox.last_protected_code();
    assert_ne!(first, second);
    assert_eq!(
        fx.steps().protected_validate(user.id, &first, false).await,
        Err(ProtectedError::Invalid)
    );
    assert_eq!(
        fx.steps().protected_validate(user.id, &second, true).await,
        Ok(())
    );
}

#[tokio::test]
async fn a_code_that_was_never_asked_for_is_not_found_and_a_server_without_mail_sends_none() {
    let mut fx = Fx::new();
    let user = fx.user().await;
    assert_eq!(
        fx.steps().protected_validate(user.id, "123456", true).await,
        Err(ProtectedError::NotFound)
    );
    fx.settings.email_enabled = false;
    assert_eq!(
        fx.steps().protected_request(&user).await,
        Err(ProtectedError::Disabled)
    );
    assert!(fx.mailbox.protected_codes().is_empty());
}

#[tokio::test]
async fn asking_for_another_setup_code_keeps_the_wrong_entries_so_far() {
    let fx = Fx::new();
    let user = fx.user().await.id;
    let address = "mfa@example.org";

    fx.steps().email_begin(user, address).await.expect("sent");
    for _ in 0..2 {
        assert_eq!(
            fx.steps().email_confirm(user, address, "000000x").await,
            Err(AppError::Unauthorized)
        );
    }
    // Asking again must not give the three tries back: one more wrong entry ends the code.
    fx.steps().email_begin(user, address).await.expect("sent");
    assert_eq!(
        fx.steps().email_confirm(user, address, "000000x").await,
        Err(AppError::Unauthorized)
    );
    assert!(
        fx.steps()
            .email_confirm(user, address, &fx.mailbox.last_code())
            .await
            .is_err(),
        "the code was used up by the wrong entries, even the right one is refused"
    );
    assert_eq!(fx.steps().email_address(user).await, Ok(None));
}

// ---------------------------------------------------------------------------------------------
// The code that proves an email for the security reports.

#[tokio::test]
async fn a_reports_email_code_is_mailed_in_its_own_notice_and_good_once() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.reports_request(&user).await.expect("sent");
    let codes = fx.mailbox.reports_codes();
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0].0, EMAIL);
    assert!(
        fx.mailbox.protected_codes().is_empty(),
        "not a protected action's mail"
    );
    let code = codes[0].1.clone();
    assert_eq!(code.len(), 6);

    assert_eq!(
        fx.reports_validate(user.id, "000000").await,
        Err(ProtectedError::Invalid)
    );
    assert_eq!(fx.reports_validate(user.id, &code).await, Ok(()));
    assert_eq!(
        fx.reports_validate(user.id, &code).await,
        Err(ProtectedError::NotFound),
        "the code was used up"
    );
}

#[tokio::test]
async fn a_reports_email_code_is_good_only_for_the_address_it_was_mailed_to() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.reports_request(&user).await.expect("sent");
    let code = fx.mailbox.last_reports_code();
    // The account's address changed after the mail: its hash is another now.
    assert_eq!(
        fx.steps()
            .reports_email_validate(user.id, &code, &[8; 32])
            .await,
        Err(ProtectedError::Invalid),
        "a code for the old address proves nothing about the new one"
    );
    assert_eq!(
        fx.reports_validate(user.id, &code).await,
        Err(ProtectedError::NotFound),
        "and it is used up: a new one must be asked for"
    );
    fx.reports_request(&user).await.expect("sent again");
    let fresh = fx.mailbox.last_reports_code();
    assert_eq!(fx.reports_validate(user.id, &fresh).await, Ok(()));
}

#[tokio::test]
async fn a_protected_action_code_and_a_reports_code_never_answer_each_other() {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.steps().protected_request(&user).await.expect("sent");
    fx.reports_request(&user).await.expect("sent");
    let protected = fx.mailbox.last_protected_code();
    let reports = fx.mailbox.last_reports_code();

    // Each is its own slot: neither is asked for by the other, and a wrong entry of one is no
    // count against the other.
    assert_eq!(
        fx.reports_validate(user.id, &protected).await,
        Err(ProtectedError::Invalid)
    );
    assert_eq!(
        fx.steps().protected_validate(user.id, &reports, true).await,
        Err(ProtectedError::Invalid)
    );
    assert_eq!(
        fx.steps()
            .protected_validate(user.id, &protected, true)
            .await,
        Ok(())
    );
    assert_eq!(fx.reports_validate(user.id, &reports).await, Ok(()));
}

#[tokio::test]
async fn a_reports_email_code_runs_out_is_refused_after_three_wrong_entries_and_waits_thirty_seconds()
 {
    let fx = Fx::new();
    let user = fx.user().await;
    fx.reports_request(&user).await.expect("sent");
    let code = fx.mailbox.last_reports_code();
    fx.world.env.clock.advance(Duration::seconds(12));
    assert_eq!(
        fx.reports_request(&user).await,
        Err(ProtectedError::Wait(18))
    );
    assert_eq!(fx.mailbox.reports_codes().len(), 1, "nothing was sent");

    for _ in 0..3 {
        assert_eq!(
            fx.reports_validate(user.id, "wrong!").await,
            Err(ProtectedError::Invalid)
        );
    }
    assert_eq!(
        fx.reports_validate(user.id, &code).await,
        Err(ProtectedError::Expired),
        "even the right code is refused after the limit"
    );

    fx.world
        .env
        .clock
        .advance(Duration::seconds(PROTECTED_REQUEST_DELAY_SECS));
    fx.reports_request(&user).await.expect("sent");
    let fresh = fx.mailbox.last_reports_code();
    fx.world.env.clock.advance(Duration::seconds(601));
    assert_eq!(
        fx.reports_validate(user.id, &fresh).await,
        Err(ProtectedError::Expired),
        "a code lives ten minutes"
    );
}

#[tokio::test]
async fn no_reports_email_code_is_sent_when_the_server_cannot_mail() {
    let mut fx = Fx::new();
    fx.no_mailer = true;
    let user = fx.user().await;
    assert_eq!(
        fx.reports_request(&user).await,
        Err(ProtectedError::Disabled)
    );
    assert!(fx.mailbox.reports_codes().is_empty());
}

#[tokio::test]
async fn a_reports_email_code_needs_a_mailer_and_not_the_emailed_code_method() {
    let mut fx = Fx::new();
    fx.settings.email_enabled = false;
    let user = fx.user().await;
    fx.steps()
        .reports_email_request(&user, &MAC)
        .await
        .expect("sent: the mailer works, the emailed-code method is not what it needs");
    assert_eq!(fx.mailbox.reports_codes().len(), 1);
    assert_eq!(
        fx.steps().protected_request(&user).await,
        Err(ProtectedError::Disabled),
        "a protected action's code still follows the emailed-code method"
    );
}
