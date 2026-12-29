#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod client;
mod command;
mod redact;
mod report;
mod sender;
mod settings;
mod spans;
#[cfg(test)]
mod tests;
mod text;

use std::fmt;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::context::Context;
use laravel::foundation::ServiceProvider;

use crate::client::Client;
use crate::sender::Sender;
use crate::settings::Origin;

pub use crate::settings::Settings;

/// Reports the application's errors, and its log lines when asked to, to Quiet Guard.
///
/// ```
/// use laravel::Application;
/// use quiet_guard_laravel::MonitorServiceProvider;
///
/// Application::configure().with_providers(|providers| {
///     providers.add(MonitorServiceProvider);
/// });
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct MonitorServiceProvider;

impl ServiceProvider for MonitorServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(Settings::from_env(env));
    }

    fn register(&self, app: &mut Registrar) {
        app.discover(env!("CARGO_CRATE_NAME"));

        let Some(settings) = app
            .config()
            .get::<Settings>()
            .filter(|settings| settings.active(app.config()))
        else {
            return;
        };
        let origin = Origin::new(settings, app.config());
        let Some((sender, flush)) = Sender::start(settings.clone(), origin) else {
            return;
        };

        app.logging().layer(spans::layer(sender.clone()));
        app.errors().report_all(move |error| {
            // The application drops its reporters last, after a command as after a server: that is
            // where the reports still waiting are sent.
            let _held = &flush;
            report::capture(&sender, error);
        });
    }
}

/// Tells Quiet Guard that a scheduled task has just run.
///
/// Call it last, so that a task that failed before does not count as done. Ignore the result
/// unless the task should fail with the monitoring:
///
/// ```
/// async fn send_invoices() -> laravel::Result<()> {
///     // ...
///     let _ = quiet_guard_laravel::heartbeat("send-invoices").await;
///     Ok(())
/// }
/// ```
///
/// Where monitoring is off, nothing is sent and the result is `Ok`.
///
/// # Errors
///
/// Returns an error when the server does not answer within `MONITOR_TIMEOUT` or refuses the
/// heartbeat, and when it is called outside the application.
pub async fn heartbeat(slug: &str) -> Result<(), HeartbeatError> {
    if Context::current().is_none() {
        return Err(HeartbeatError("called outside the application".to_owned()));
    }
    let config = laravel::config();
    let Some(settings) = config.get::<Settings>().filter(|settings| settings.active(&config)) else {
        return Ok(());
    };
    let answer = Client::new(settings)
        .map_err(|failure| HeartbeatError(failure.to_string()))?
        .post(&["heartbeats", slug], "{}".to_owned())
        .await
        .map_err(|failure| HeartbeatError(failure.to_string()))?;

    match answer.status {
        200..=299 => Ok(()),
        status => Err(HeartbeatError(format!("the server answered HTTP {status}"))),
    }
}

/// Why a [`heartbeat`] did not reach Quiet Guard. Never reported as an exception.
#[derive(Clone, Debug)]
pub struct HeartbeatError(String);

impl fmt::Display for HeartbeatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Quiet Guard heartbeat not recorded: {}", self.0)
    }
}

impl std::error::Error for HeartbeatError {}
