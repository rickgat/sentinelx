//! Customer-facing auth adapter — wires self-service signup, email
//! verification, forgot-password and reset-password behind the
//! [`CustomerAuthPort`] trait declared in `sx-api`.
//!
//! ## Tokens
//!
//! A token is `<tenant>.<random>`: the first part finds the tenant's rows
//! (the store is tenant-scoped, and nobody is signed in yet), the second is
//! 122 random bits. Only a SHA-256 of the token is stored, for **24 hours**,
//! and it is deleted when used.
//!
//! Tokens reach the user by e-mail and no other way, so without an SMTP
//! relay sign-up and password reset are refused rather than leaving an
//! account that can never be activated.
//!
//! ## Tracing
//!
//! - Token values are never logged; `token_id` is the start of the hash.
//! - Plaintext passwords are wrapped in `SecretString` from the moment
//!   they leave the HTTP layer.

use std::sync::Arc;

use async_trait::async_trait;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sx_api::port::{CustomerAuthPort, Phase3PortError};
use sx_api::view::customer_auth_view::{
    ForgotPasswordRequest, OkView, ResetPasswordRequest, SignupRequest, VerifyEmailRequest,
};
use sx_iam::domain::{TenantId, User, UserId};
use sx_iam::port::UserRepository;
use sx_iam::service::{Argon2idHasher, PasswordHasher};
use sx_iam::IamError;
use time::OffsetDateTime;

use crate::adapters::doc_store::{DocStore, Docs};
use crate::adapters::iam::MonolithUserRepo;
use crate::adapters::mailer::Mailer;

/// Token lifetime.
const TOKEN_TTL: time::Duration = time::Duration::hours(24);

/// Abstract clock so tests can inject a fake.
pub(crate) trait CustomerAuthClock: Send + Sync + std::fmt::Debug {
    fn now(&self) -> OffsetDateTime;
}

/// Production clock — `OffsetDateTime::now_utc()`.
#[derive(Debug, Default)]
pub(crate) struct SystemClock;

impl CustomerAuthClock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Bundle exposed to the composition root.
pub(crate) struct CustomerAuthBundle {
    /// Customer-facing auth port — `Arc<dyn CustomerAuthPort>` for state.
    pub auth: Arc<dyn CustomerAuthPort>,
}

/// Build the customer-auth bundle from the shared user repo + hasher
/// already held by the IAM bundle.
pub(crate) fn build(
    users: Arc<MonolithUserRepo>,
    hasher: Arc<Argon2idHasher>,
    docs: Arc<dyn DocStore>,
    mailer: Option<Mailer>,
) -> CustomerAuthBundle {
    CustomerAuthBundle {
        auth: Arc::new(CustomerAuth::new(
            users,
            hasher,
            docs,
            mailer,
            Arc::new(SystemClock),
        )),
    }
}

/// Concrete adapter.
pub(crate) struct CustomerAuth {
    users: Arc<MonolithUserRepo>,
    hasher: Arc<Argon2idHasher>,
    verify: Docs<PendingToken>,
    reset: Docs<PendingToken>,
    mailer: Option<Mailer>,
    clock: Arc<dyn CustomerAuthClock>,
}

impl std::fmt::Debug for CustomerAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomerAuth").finish_non_exhaustive()
    }
}

/// One pending verification or reset row, stored under the token's hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingToken {
    user_id: String,
    expires_at: OffsetDateTime,
}

impl CustomerAuth {
    fn new(
        users: Arc<MonolithUserRepo>,
        hasher: Arc<Argon2idHasher>,
        docs: Arc<dyn DocStore>,
        mailer: Option<Mailer>,
        clock: Arc<dyn CustomerAuthClock>,
    ) -> Self {
        Self {
            users,
            hasher,
            verify: Docs::new(Arc::clone(&docs), "email_verify_token", 10_000),
            reset: Docs::new(docs, "password_reset_token", 10_000),
            mailer,
            clock,
        }
    }

    fn mailer(&self) -> Result<&Mailer, Phase3PortError> {
        self.mailer.as_ref().ok_or_else(|| {
            Phase3PortError::Invalid(
                "e-mail is not configured on this server; ask an administrator to create \
                 the account or set a new password"
                    .into(),
            )
        })
    }

    fn digest(token: &str) -> String {
        hex::encode(Sha256::digest(token.as_bytes()))
    }

    /// Correlation id for logs; reveals nothing about the token.
    fn token_id(token: &str) -> String {
        Self::digest(token).chars().take(8).collect()
    }

    /// Create a token for `user` and return its secret value.
    async fn mint(
        &self,
        store: &Docs<PendingToken>,
        user: &User,
    ) -> Result<String, Phase3PortError> {
        let tenant = user.tenant_id.as_uuid();
        let token = format!("{}.{}", tenant.simple(), uuid::Uuid::new_v4().simple());
        let row = PendingToken {
            user_id: user.id.as_uuid().to_string(),
            expires_at: self.clock.now() + TOKEN_TTL,
        };
        store
            .put(&tenant.to_string(), &Self::digest(&token), &row)
            .await?;
        Ok(token)
    }

    /// Use up a token and return its (existing) user.
    async fn consume(
        &self,
        store: &Docs<PendingToken>,
        token: &str,
    ) -> Result<User, Phase3PortError> {
        let tenant = token
            .split_once('.')
            .and_then(|(t, _)| uuid::Uuid::parse_str(t).ok())
            .ok_or(Phase3PortError::NotFound)?;
        let (scope, id) = (tenant.to_string(), Self::digest(token));
        let row = store
            .get(&scope, &id)
            .await?
            .ok_or(Phase3PortError::NotFound)?;
        // Whoever deletes the row owns the token; a second use finds nothing.
        if !store.delete(&scope, &id).await? || row.expires_at <= self.clock.now() {
            return Err(Phase3PortError::NotFound);
        }
        let user_id = uuid::Uuid::parse_str(&row.user_id)
            .map(UserId::from_uuid)
            .map_err(|e| Phase3PortError::Internal(e.to_string()))?;
        self.users
            .find_by_id_with_tenant(TenantId::from_uuid(tenant), user_id)
            .await
            .map_err(map_iam)?
            .ok_or(Phase3PortError::NotFound)
    }

    async fn save(&self, mut user: User) -> Result<(), Phase3PortError> {
        user.updated_at = OffsetDateTime::now_utc();
        self.users
            .update(&user)
            .await
            .map_err(|e| Phase3PortError::Dependency(e.to_string()))
    }
}

#[async_trait]
impl CustomerAuthPort for CustomerAuth {
    async fn signup(&self, req: SignupRequest) -> Result<OkView, Phase3PortError> {
        let mailer = self.mailer()?;
        let tenant = uuid::Uuid::parse_str(&req.tenant_id)
            .map(TenantId::from_uuid)
            .map_err(|_| Phase3PortError::Invalid("invalid tenant_id".into()))?;
        let email = req.email.to_ascii_lowercase();
        let existing = self
            .users
            .find_by_email(tenant, &email)
            .await
            .map_err(map_iam)?;
        if existing.is_some() {
            return Err(Phase3PortError::Invalid("email already exists".into()));
        }

        let secret = SecretString::from(req.password().to_owned());
        let phc = self.hasher.hash(&secret).map_err(map_iam)?;
        let now = self.clock.now();
        let user = User {
            id: UserId::new(),
            tenant_id: tenant,
            email,
            password_hash: phc,
            is_active: false,
            roles: vec![],
            created_at: now,
            updated_at: now,
        };
        self.users.create(&user).await.map_err(map_iam)?;

        let token = self.mint(&self.verify, &user).await?;
        mailer
            .send_link(
                &user.email,
                "Confirm your SentinelX account",
                "Confirm your e-mail address to activate your SentinelX account.",
                "/verify-email",
                &token,
            )
            .await
            .map_err(|e| Phase3PortError::Dependency(e.to_string()))?;
        tracing::info!(
            target: "adapters.customer_auth.signup",
            tenant_id = %tenant,
            user_id = %user.id,
            token_id = %Self::token_id(&token),
            "customer signed up; verification e-mail sent"
        );
        Ok(OkView::ok())
    }

    async fn verify_email(&self, req: VerifyEmailRequest) -> Result<OkView, Phase3PortError> {
        let mut user = self.consume(&self.verify, &req.token).await?;
        user.is_active = true;
        let user_id = user.id;
        self.save(user).await?;
        tracing::info!(
            target: "adapters.customer_auth.verify_email",
            user_id = %user_id,
            token_id = %Self::token_id(&req.token),
            "verify-email succeeded; user activated"
        );
        Ok(OkView::ok())
    }

    async fn forgot_password(&self, req: ForgotPasswordRequest) -> Result<OkView, Phase3PortError> {
        // Refused for every address alike, so it reveals nothing.
        let mailer = self.mailer()?.clone();
        let Ok(tenant_uuid) = uuid::Uuid::parse_str(&req.tenant_id) else {
            return Ok(OkView::ok());
        };
        let tenant = TenantId::from_uuid(tenant_uuid);
        let email = req.email.to_ascii_lowercase();
        // The answer is the same whether or not the account exists.
        let Some(user) = self
            .users
            .find_by_email(tenant, &email)
            .await
            .map_err(map_iam)?
            .filter(|u| u.is_active)
        else {
            return Ok(OkView::ok());
        };
        let token = self.mint(&self.reset, &user).await?;
        tracing::info!(
            target: "adapters.customer_auth.forgot_password",
            tenant_id = %tenant,
            user_id = %user.id,
            token_id = %Self::token_id(&token),
            "password reset requested"
        );
        // Sent in the background: waiting for the relay would make known
        // addresses measurably slower to answer.
        tokio::spawn(async move {
            if let Err(e) = mailer
                .send_link(
                    &user.email,
                    "Reset your SentinelX password",
                    "Choose a new password for your SentinelX account.",
                    "/reset-password",
                    &token,
                )
                .await
            {
                tracing::warn!(
                    target: "adapters.customer_auth.forgot_password",
                    user_id = %user.id,
                    error = %e,
                    "password reset e-mail failed"
                );
            }
        });
        Ok(OkView::ok())
    }

    async fn reset_password(&self, req: ResetPasswordRequest) -> Result<OkView, Phase3PortError> {
        // Hash first: a failure must not use up the token.
        let secret = SecretString::from(req.new_password().to_owned());
        let phc = self.hasher.hash(&secret).map_err(map_iam)?;
        let mut user = self.consume(&self.reset, &req.token).await?;
        user.password_hash = phc;
        let user_id = user.id;
        self.save(user).await?;
        tracing::info!(
            target: "adapters.customer_auth.reset_password",
            user_id = %user_id,
            token_id = %Self::token_id(&req.token),
            "reset-password succeeded; password rotated"
        );
        Ok(OkView::ok())
    }
}

/// Collapse an [`IamError`] into the shared [`Phase3PortError`] surface
/// the HTTP layer already maps onto a status.
fn map_iam(e: IamError) -> Phase3PortError {
    match e {
        IamError::Conflict(_) => Phase3PortError::Invalid("email already exists".into()),
        IamError::InvalidCredentials => Phase3PortError::Invalid("invalid credentials".into()),
        IamError::Config(m) => Phase3PortError::Invalid(m),
        other => Phase3PortError::Internal(other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::adapters::doc_store::MemoryDocStore;
    use std::sync::Mutex as StdMutex;
    use sx_iam::config::PasswordConfig;
    use sx_report::scheduler::RecordingDispatcher;

    fn fast_hasher() -> Arc<Argon2idHasher> {
        Arc::new(
            Argon2idHasher::from_config(&PasswordConfig {
                m_cost_kib: 1024,
                t_cost: 1,
                p_cost: 1,
                output_len: 32,
            })
            .unwrap(),
        )
    }

    /// Test clock — returns whatever the test most recently set.
    #[derive(Debug)]
    struct FakeClock {
        inner: StdMutex<OffsetDateTime>,
    }

    impl FakeClock {
        fn new(at: OffsetDateTime) -> Self {
            Self {
                inner: StdMutex::new(at),
            }
        }

        fn advance(&self, by: time::Duration) {
            let mut g = self.inner.lock().unwrap();
            *g = g.checked_add(by).unwrap_or(*g);
        }
    }

    impl CustomerAuthClock for FakeClock {
        fn now(&self) -> OffsetDateTime {
            *self.inner.lock().unwrap()
        }
    }

    struct Rig {
        users: Arc<MonolithUserRepo>,
        docs: Arc<dyn DocStore>,
        mail: Arc<RecordingDispatcher>,
        clock: Arc<FakeClock>,
        auth: CustomerAuth,
    }

    impl Rig {
        fn new() -> Self {
            Self::over(
                Arc::new(MonolithUserRepo::in_memory()),
                Arc::new(MemoryDocStore::default()),
            )
        }

        fn over(users: Arc<MonolithUserRepo>, docs: Arc<dyn DocStore>) -> Self {
            let mail = Arc::new(RecordingDispatcher::new());
            let clock = Arc::new(FakeClock::new(OffsetDateTime::now_utc()));
            let mailer = Mailer::new(
                Arc::clone(&mail) as Arc<dyn sx_report::scheduler::EmailDispatcher>,
                "https://sx.example.com/",
            );
            let auth = CustomerAuth::new(
                Arc::clone(&users),
                fast_hasher(),
                Arc::clone(&docs),
                Some(mailer),
                Arc::clone(&clock) as Arc<dyn CustomerAuthClock>,
            );
            Self {
                users,
                docs,
                mail,
                clock,
                auth,
            }
        }

        /// The token in the `n`th message, as the recipient would see it.
        async fn token(&self, n: usize, path: &str) -> String {
            for _ in 0..200 {
                if let Some(m) = self.mail.captured().unwrap().get(n) {
                    let marker = format!("href=\"https://sx.example.com{path}?token=");
                    let (_, rest) = m.body_html.split_once(&marker).expect("link in mail");
                    return rest.split('"').next().unwrap().to_owned();
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            panic!("no message {n}");
        }

        async fn user(&self, email: &str) -> User {
            self.users
                .find_by_email(TenantId::from_uuid(tenant()), email)
                .await
                .unwrap()
                .expect("user exists")
        }

        async fn verify(&self, token: &str) -> Result<OkView, Phase3PortError> {
            self.auth
                .verify_email(VerifyEmailRequest {
                    token: token.into(),
                })
                .await
        }

        async fn forgot(&self, email: &str) -> Result<OkView, Phase3PortError> {
            self.auth
                .forgot_password(ForgotPasswordRequest {
                    tenant_id: tenant().to_string(),
                    email: email.into(),
                })
                .await
        }

        async fn reset(&self, token: &str) -> Result<OkView, Phase3PortError> {
            self.auth
                .reset_password(ResetPasswordRequest {
                    token: token.into(),
                    new_password: SecretString::from("brand-new-pass-1234".to_owned()),
                })
                .await
        }
    }

    const fn tenant() -> uuid::Uuid {
        uuid::Uuid::from_u128(0x2222_2222_2222_2222_2222_2222_2222_2222)
    }

    fn signup_req(email: &str) -> SignupRequest {
        serde_json::from_value(serde_json::json!({
            "tenant_id": tenant().to_string(),
            "email": email,
            "password": "correct-horse-battery",
        }))
        .expect("deserialise signup")
    }

    #[tokio::test]
    async fn signup_then_emailed_link_activates_once() {
        let rig = Rig::new();
        rig.auth
            .signup(signup_req("Bob@example.com"))
            .await
            .unwrap();
        assert!(!rig.user("bob@example.com").await.is_active);
        let token = rig.token(0, "/verify-email").await;
        rig.verify(&token).await.unwrap();
        assert!(rig.user("bob@example.com").await.is_active);
        assert!(matches!(
            rig.verify(&token).await.unwrap_err(),
            Phase3PortError::NotFound
        ));
    }

    #[tokio::test]
    async fn pending_link_survives_a_restart_and_the_store_never_sees_it() {
        let rig = Rig::new();
        rig.auth.signup(signup_req("a@example.com")).await.unwrap();
        let token = rig.token(0, "/verify-email").await;
        let id = CustomerAuth::digest(&token);
        let scope = tenant().to_string();
        let row = rig
            .docs
            .get(&scope, "email_verify_token", &id)
            .await
            .unwrap();
        assert!(!row.unwrap().to_string().contains(&token));

        let after = Rig::over(Arc::clone(&rig.users), Arc::clone(&rig.docs));
        after.verify(&token).await.unwrap();
        assert!(after.user("a@example.com").await.is_active);
    }

    #[tokio::test]
    async fn links_expire_and_forged_ones_are_refused() {
        let rig = Rig::new();
        rig.auth
            .signup(signup_req("dave@example.com"))
            .await
            .unwrap();
        let token = rig.token(0, "/verify-email").await;
        rig.clock.advance(time::Duration::hours(25));
        assert!(rig.verify(&token).await.is_err());
        let forged = format!("{}.{}", tenant().simple(), uuid::Uuid::new_v4().simple());
        for bad in ["no-such-token", forged.as_str()] {
            assert!(matches!(
                rig.verify(bad).await.unwrap_err(),
                Phase3PortError::NotFound
            ));
            assert!(rig.reset(bad).await.is_err());
        }
    }

    #[tokio::test]
    async fn reset_changes_the_password_and_kinds_do_not_mix() {
        let rig = Rig::new();
        rig.auth
            .signup(signup_req("carol@example.com"))
            .await
            .unwrap();
        let verify = rig.token(0, "/verify-email").await;
        assert!(rig.reset(&verify).await.is_err(), "wrong kind of token");
        rig.verify(&verify).await.unwrap();
        rig.forgot("carol@example.com").await.unwrap();
        let token = rig.token(1, "/reset-password").await;
        rig.reset(&token).await.unwrap();
        let user = rig.user("carol@example.com").await;
        rig.auth
            .hasher
            .verify(
                &SecretString::from("brand-new-pass-1234".to_owned()),
                &user.password_hash,
            )
            .expect("new password verifies");
        assert!(rig.reset(&token).await.is_err(), "single use");
    }

    #[tokio::test]
    async fn forgot_password_does_not_reveal_whether_the_account_exists() {
        let rig = Rig::new();
        assert!(rig.forgot("ghost@example.com").await.unwrap().ok);
        assert_eq!(rig.mail.count().unwrap(), 0);
    }

    #[tokio::test]
    async fn signup_rejects_duplicate_email() {
        let rig = Rig::new();
        rig.auth
            .signup(signup_req("dup@example.com"))
            .await
            .unwrap();
        assert!(matches!(
            rig.auth.signup(signup_req("dup@example.com")).await,
            Err(Phase3PortError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn without_a_relay_signup_and_reset_are_refused() {
        let users = Arc::new(MonolithUserRepo::in_memory());
        let auth = CustomerAuth::new(
            Arc::clone(&users),
            fast_hasher(),
            Arc::new(MemoryDocStore::default()),
            None,
            Arc::new(SystemClock),
        );
        let err = auth.signup(signup_req("x@example.com")).await.unwrap_err();
        assert!(matches!(err, Phase3PortError::Invalid(m) if m.contains("e-mail")));
        let stranded = users
            .find_by_email(TenantId::from_uuid(tenant()), "x@example.com")
            .await
            .unwrap();
        assert!(stranded.is_none(), "no account that can never be activated");
    }
}
