//! Outbound e-mail for the monolith.

use std::sync::Arc;

use secrecy::ExposeSecret as _;
use sx_config::schema::{SmtpConfig, SmtpSecurity};
use sx_report::scheduler::{self as smtp, EmailDispatcher, LettreSmtpDispatcher};

/// A configured relay plus the address links point at.
#[derive(Clone)]
pub(crate) struct Mailer {
    pub dispatcher: Arc<dyn EmailDispatcher>,
    dashboard_url: String,
}

#[cfg(test)]
impl Mailer {
    pub(crate) fn for_tests(dispatcher: Arc<dyn EmailDispatcher>) -> Self {
        Self {
            dispatcher,
            dashboard_url: "http://localhost:3000".to_owned(),
        }
    }
}

impl std::fmt::Debug for Mailer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mailer").finish_non_exhaustive()
    }
}

/// `None` while e-mail is disabled.
pub(crate) fn build(cfg: &SmtpConfig) -> anyhow::Result<Option<Mailer>> {
    if !cfg.enabled {
        return Ok(None);
    }
    let dispatcher = LettreSmtpDispatcher::new(smtp::SmtpConfig {
        host: cfg.host.clone(),
        port: cfg.port,
        security: match cfg.security {
            SmtpSecurity::Starttls => smtp::SmtpSecurity::Starttls,
            SmtpSecurity::Tls => smtp::SmtpSecurity::Tls,
            SmtpSecurity::None => smtp::SmtpSecurity::None,
        },
        username: cfg.username.clone(),
        password: cfg.password.expose_secret().to_owned(),
        from: cfg.from.clone(),
    })
    .map_err(|e| anyhow::anyhow!("smtp: {e}"))?;
    Ok(Some(Mailer::new(Arc::new(dispatcher), &cfg.dashboard_url)))
}

impl Mailer {
    pub(crate) fn new(dispatcher: Arc<dyn EmailDispatcher>, dashboard_url: &str) -> Self {
        Self {
            dispatcher,
            dashboard_url: dashboard_url.trim_end_matches('/').to_owned(),
        }
    }

    /// Send a one-link message. `path` and `token` come from this code, not
    /// from the caller, so the body needs no escaping.
    pub(crate) async fn send_link(
        &self,
        to: &str,
        subject: &str,
        text: &str,
        path: &str,
        token: &str,
    ) -> Result<(), sx_report::error::ReportError> {
        let link = format!("{}{path}?token={token}", self.dashboard_url);
        let body = format!(
            "<!DOCTYPE html><html><body><p>{text}</p><p><a href=\"{link}\">{link}</a></p>\
             <p>The link works once and expires in 24 hours. If you did not ask for \
             this message you can ignore it.</p></body></html>"
        );
        self.dispatcher
            .send(vec![to.to_owned()], subject.to_owned(), body, Vec::new())
            .await
    }
}
