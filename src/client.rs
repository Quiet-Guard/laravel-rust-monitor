//! One call to the server.

use std::fmt;

use laravel::http::client::reqwest::{self, header, redirect};
use serde_json::Value;

use crate::settings::Settings;

/// How much of an answer is read.
const ANSWER: usize = 16 * 1024;

pub(crate) struct Client {
    http: reqwest::Client,
    settings: Settings,
}

pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) retry_after: Option<u64>,
    pub(crate) body: Value,
}

/// Why there is no answer.
pub(crate) struct Failure {
    reason: String,
    /// The server may have taken the call.
    pub(crate) timed_out: bool,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl Client {
    pub(crate) fn new(settings: &Settings) -> Result<Self, Failure> {
        let http = reqwest::Client::builder()
            // A redirect would hand the key to another address.
            .redirect(redirect::Policy::none())
            // Kept open, a connection would close unseen while the sending thread sleeps.
            .pool_max_idle_per_host(0)
            .timeout(settings.timeout)
            // Shorter, so that a connection that never opened is told from an answer that never came.
            .connect_timeout(settings.timeout / 10 * 9)
            .user_agent(concat!("quiet-guard-laravel-rust/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(failure)?;

        Ok(Self {
            http,
            settings: settings.clone(),
        })
    }

    /// Posts to a path of the API, given by its segments. The error says what went wrong, without
    /// the address, which may hold a password.
    pub(crate) async fn post(&self, path: &[&str], body: String) -> Result<Answer, Failure> {
        let unusable = |reason: String| Failure {
            reason: format!("MONITOR_URL is not an address{reason}"),
            timed_out: false,
        };
        let mut url = reqwest::Url::parse(&self.settings.url).map_err(|error| unusable(format!(": {error}")))?;
        url.path_segments_mut()
            .map_err(|()| unusable(String::new()))?
            .pop_if_empty()
            .extend(["api", "v1"])
            .extend(path);

        let mut response = self
            .http
            .post(url)
            .bearer_auth(&self.settings.key)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .timeout(self.settings.timeout)
            .send()
            .await
            .map_err(failure)?;

        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()?.trim().parse().ok());
        let mut read = Vec::new();
        while read.len() < ANSWER
            && let Ok(Some(chunk)) = response.chunk().await
        {
            read.extend_from_slice(&chunk);
        }

        Ok(Answer {
            status,
            retry_after,
            body: serde_json::from_slice(&read).unwrap_or(Value::Null),
        })
    }
}

/// An error of the HTTP client with its causes: alone, it only says "error sending request".
fn failure(error: reqwest::Error) -> Failure {
    let timed_out = error.is_timeout() && !error.is_connect();
    let error = error.without_url();
    let mut text = error.to_string();
    let mut cause = std::error::Error::source(&error);
    while let Some(error) = cause {
        text = format!("{text}: {error}");
        cause = error.source();
    }

    Failure {
        reason: crate::redact::redact(&text),
        timed_out,
    }
}
