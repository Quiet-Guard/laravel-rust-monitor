//! The settings, read under the names every Quiet Guard client shares.

use std::fmt;
use std::time::Duration;

use laravel::config::{Config, Env};
use tracing::Level;

use crate::text::Places;

const HOSTED: &str = "https://quietguard.dev";

/// The package's settings, a section of the application's configuration.
///
/// They come from the environment. An unreadable value counts as its default: monitoring is never
/// the reason an application does not start. Change one from the code in `with_config`:
///
/// ```
/// use laravel::Application;
///
/// Application::configure().with_config(|config, _env| {
///     if let Some(monitor) = config.get_mut::<quiet_guard_laravel::Settings>() {
///         monitor.release = Some(env!("CARGO_PKG_VERSION").to_owned());
///     }
/// });
/// ```
#[derive(Clone)]
pub struct Settings {
    /// `MONITOR_KEY`, the project's API key. Without one, nothing is sent.
    pub key: String,
    /// `MONITOR_URL`, the server's address: `https://quietguard.dev` by default.
    pub url: String,
    /// `MONITOR_ENABLED`, `true` by default.
    pub enabled: bool,
    /// `MONITOR_ENVIRONMENTS`, the values of `APP_ENV` that report, separated by commas:
    /// `production,staging` by default, or when it names none.
    pub environments: Vec<String>,
    /// `MONITOR_RELEASE`, shown with each report.
    pub release: Option<String>,
    /// `MONITOR_TIMEOUT`, how long one call may take: 3 seconds by default, 30 at most.
    pub timeout: Duration,
    /// `MONITOR_DEDUPE_SECONDS`, how long a repeated error is counted instead of sent: 60 by
    /// default, 0 to send every one.
    pub dedupe: Duration,
    /// `MONITOR_LOGS_ENABLED`, `false` by default.
    pub logs: bool,
    /// `MONITOR_LOG_LEVEL`, the lowest level of the log lines sent: `warning` by default.
    pub log_level: Level,
    /// The text of the application's `Cargo.lock`, which `monitor:dependencies` reads. Not read
    /// from the environment: set `Some(include_str!("../Cargo.lock"))` in `with_config`.
    pub lockfile: Option<&'static str>,
}

impl Settings {
    pub(crate) fn from_env(env: &Env) -> Self {
        // Always read as a string, which cannot be invalid: a typed read stops the boot.
        let read = |name: &str| env.get::<String>(name).map(|value| value.trim().to_owned());
        let flag = |name: &str, default: bool| match read(name).unwrap_or_default().to_lowercase().as_str() {
            "true" | "(true)" | "1" | "on" | "yes" => true,
            "false" | "(false)" | "0" | "off" | "no" => false,
            _ => default,
        };
        let seconds = |name: &str| read(name).and_then(|value| value.parse().ok());
        let names = |list: &str| -> Vec<String> {
            let names = list.split(',').map(str::trim).filter(|name| !name.is_empty());
            names.map(str::to_owned).collect()
        };

        Self {
            key: read("MONITOR_KEY").unwrap_or_default(),
            url: address(&read("MONITOR_URL").unwrap_or_default()),
            enabled: flag("MONITOR_ENABLED", true),
            environments: read("MONITOR_ENVIRONMENTS")
                .map(|list| names(&list))
                .filter(|listed| !listed.is_empty())
                .unwrap_or_else(|| names("production,staging")),
            release: read("MONITOR_RELEASE"),
            timeout: Duration::from_secs(
                seconds("MONITOR_TIMEOUT")
                    .filter(|seconds| *seconds > 0)
                    .unwrap_or(3)
                    .min(30),
            ),
            dedupe: Duration::from_secs(seconds("MONITOR_DEDUPE_SECONDS").unwrap_or(60).min(86_400)),
            logs: flag("MONITOR_LOGS_ENABLED", false),
            log_level: level(&read("MONITOR_LOG_LEVEL").unwrap_or_default()),
            lockfile: None,
        }
    }

    /// Whether anything is sent from this environment.
    pub(crate) fn active(&self, config: &Config) -> bool {
        self.enabled && !self.key.is_empty() && self.lists(config.app.env.as_str())
    }

    pub(crate) fn lists(&self, environment: &str) -> bool {
        self.environments.iter().any(|listed| listed == environment)
    }
}

/// Never the key: a configuration ends up in a log or on an error page.
impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("key", &if self.key.is_empty() { "" } else { "[hidden]" })
            .field("url", &crate::redact::redact(&self.url))
            .field("enabled", &self.enabled)
            .field("environments", &self.environments)
            .field("release", &self.release)
            .field("timeout", &self.timeout)
            .field("dedupe", &self.dedupe)
            .field("logs", &self.logs)
            .field("log_level", &self.log_level)
            .field("lockfile", &self.lockfile.map(str::len))
            .finish()
    }
}

/// What every report says of the application, and what is taken out of it.
#[derive(Clone)]
pub(crate) struct Origin {
    pub(crate) environment: String,
    pub(crate) release: Option<String>,
    pub(crate) places: Places,
}

impl Origin {
    pub(crate) fn new(settings: &Settings, config: &Config) -> Self {
        let places = Places::new(&config.app.base_path, std::env::home_dir());

        Self {
            environment: places.clean(config.app.env.as_str(), 100),
            release: settings.release.as_ref().map(|release| places.clean(release, 255)),
            places,
        }
    }
}

/// The address without its final slash, nor the `/api` or `/api/v1` the client adds itself.
fn address(url: &str) -> String {
    let url = url.trim_end_matches('/');
    let base = match url.rsplit_once('/') {
        Some((before, version))
            if version.len() > 1
                && version.starts_with(['v', 'V'])
                && version.chars().skip(1).all(|char| char.is_ascii_digit())
                && before.to_lowercase().ends_with("/api") =>
        {
            before
        }
        _ => url,
    };
    let base = match base.rsplit_once('/') {
        Some((before, last)) if last.eq_ignore_ascii_case("api") => before,
        _ => base,
    };

    if base.is_empty() { HOSTED } else { base }.to_owned()
}

/// A PSR-3 level, as the other clients read it, as the closest one of `tracing`.
fn level(name: &str) -> Level {
    match name.to_lowercase().as_str() {
        "trace" => Level::TRACE,
        "debug" => Level::DEBUG,
        "info" => Level::INFO,
        "error" | "critical" | "alert" | "emergency" => Level::ERROR,
        _ => Level::WARN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(vars: &[(&str, &str)]) -> Settings {
        Settings::from_env(&vars.iter().map(|(name, value)| (*name, *value)).collect())
    }

    #[test]
    fn an_unreadable_value_is_its_default() {
        let read = settings(&[
            ("MONITOR_ENABLED", "perhaps"),
            ("MONITOR_TIMEOUT", "-3"),
            ("MONITOR_DEDUPE_SECONDS", "a minute"),
            ("MONITOR_LOGS_ENABLED", "2"),
            ("MONITOR_LOG_LEVEL", "loud"),
            ("MONITOR_ENVIRONMENTS", " , "),
        ]);

        assert!(read.enabled);
        assert_eq!(read.timeout, Duration::from_secs(3));
        assert_eq!(read.dedupe, Duration::from_secs(60));
        assert!(!read.logs);
        assert_eq!(read.log_level, Level::WARN);
        assert_eq!(read.url, HOSTED);
        assert_eq!(read.environments, ["production", "staging"]);
    }

    #[test]
    fn a_readable_value_is_read() {
        let read = settings(&[
            ("MONITOR_ENABLED", "off"),
            ("MONITOR_TIMEOUT", "500"),
            ("MONITOR_DEDUPE_SECONDS", "0"),
            ("MONITOR_LOGS_ENABLED", "TRUE"),
            ("MONITOR_LOG_LEVEL", "Critical"),
            ("MONITOR_ENVIRONMENTS", " preview , ,production"),
            ("MONITOR_RELEASE", "v1"),
        ]);

        assert!(!read.enabled && read.logs);
        assert_eq!(read.timeout, Duration::from_secs(30));
        assert_eq!(read.dedupe, Duration::ZERO);
        assert_eq!(read.log_level, Level::ERROR);
        assert_eq!(read.environments, ["preview", "production"]);
        assert_eq!(read.release.as_deref(), Some("v1"));
    }

    #[test]
    fn an_address_may_already_name_the_api() {
        for url in [
            "https://a.test",
            "https://a.test/",
            "https://a.test/api",
            "https://a.test/api/v1/",
        ] {
            assert_eq!(address(url), "https://a.test");
        }
        assert_eq!(address("https://a.test/v2"), "https://a.test/v2");
        assert_eq!(address("https://a.test/monitor/API/v1"), "https://a.test/monitor");
    }

    #[test]
    fn debug_never_shows_the_key() {
        let shown = format!(
            "{:?}",
            settings(&[("MONITOR_KEY", "lm_secret"), ("MONITOR_URL", "https://u:pw@a.test")])
        );

        assert!(!shown.contains("lm_secret") && !shown.contains("pw@"), "{shown}");
    }
}
