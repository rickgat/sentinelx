//! Outbound e-mail settings.

use secrecy::SecretString;
use serde::Deserialize;
use validator::Validate;

/// How the SMTP connection is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpSecurity {
    /// Plain connection upgraded with STARTTLS (usually port 587).
    #[default]
    Starttls,
    /// TLS from the first byte (usually port 465).
    Tls,
    /// No encryption. Accepted only for a relay on this machine.
    None,
}

/// Outbound e-mail: scheduled reports, sign-up verification and password
/// reset. Disabled by default; those features then refuse with a clear
/// message instead of pretending a message was sent.
#[derive(Debug, Clone, Default, Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    /// Whether e-mail is sent at all.
    #[serde(default)]
    pub enabled: bool,
    /// Relay host name.
    #[serde(default)]
    pub host: String,
    /// Relay port.
    #[serde(default)]
    pub port: u16,
    /// Connection protection.
    #[serde(default)]
    pub security: SmtpSecurity,
    /// User name; empty for a relay without authentication.
    #[serde(default)]
    pub username: String,
    /// Password.
    #[serde(default)]
    pub password: SecretString,
    /// Sender, e.g. `SentinelX <no-reply@example.com>`.
    #[serde(default)]
    pub from: String,
    /// Dashboard address used in links, e.g. `https://sentinelx.example.com`.
    #[serde(default)]
    pub dashboard_url: String,
}

impl SmtpConfig {
    pub(crate) fn check_invariants(&self) -> Result<(), crate::ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        for (key, empty) in [
            ("smtp.host", self.host.trim().is_empty()),
            ("smtp.port", self.port == 0),
            ("smtp.from", self.from.trim().is_empty()),
            ("smtp.dashboard_url", self.dashboard_url.trim().is_empty()),
        ] {
            if empty {
                return Err(crate::ConfigError::missing(key));
            }
        }
        if !self.username.is_empty() && crate::secret::is_empty(&self.password) {
            return Err(crate::ConfigError::missing("smtp.password"));
        }
        let local = matches!(self.host.trim(), "localhost" | "127.0.0.1" | "::1");
        if self.security == SmtpSecurity::None && !local {
            return Err(crate::ConfigError::invalid(
                "smtp.security",
                "`none` is accepted only for a relay on this machine",
            ));
        }
        let web = url::Url::parse(&self.dashboard_url)
            .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host());
        if !web {
            return Err(crate::ConfigError::invalid(
                "smtp.dashboard_url",
                "must be an http(s) address",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{SmtpConfig, SmtpSecurity};

    fn enabled() -> SmtpConfig {
        SmtpConfig {
            enabled: true,
            host: "smtp.example.com".into(),
            port: 587,
            from: "no-reply@example.com".into(),
            dashboard_url: "https://sx.example.com".into(),
            ..SmtpConfig::default()
        }
    }

    #[test]
    fn disabled_needs_nothing_and_enabled_needs_the_basics() {
        SmtpConfig::default().check_invariants().unwrap();
        enabled().check_invariants().unwrap();
        for broken in [
            SmtpConfig {
                host: String::new(),
                ..enabled()
            },
            SmtpConfig {
                port: 0,
                ..enabled()
            },
            SmtpConfig {
                from: String::new(),
                ..enabled()
            },
            SmtpConfig {
                username: "u".into(),
                ..enabled()
            },
            SmtpConfig {
                dashboard_url: "sx.example.com".into(),
                ..enabled()
            },
        ] {
            assert!(broken.check_invariants().is_err(), "{broken:?}");
        }
    }

    #[test]
    fn cleartext_is_limited_to_the_local_machine() {
        let mut c = SmtpConfig {
            security: SmtpSecurity::None,
            ..enabled()
        };
        assert!(c.check_invariants().is_err());
        c.host = "127.0.0.1".into();
        c.check_invariants().unwrap();
    }
}
