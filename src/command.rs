//! `monitor:test`.

use laravel::config::Section;
use laravel::config::app::App;
use laravel::console::{Console, command};

use crate::client::Client;
use crate::report::{Report, payload};
use crate::settings::{Origin, Settings};

/// Send a test exception to Quiet Guard and show whether it arrived.
#[command("monitor:test")]
pub(crate) async fn monitor_test(console: &mut Console, settings: Section<Settings>, app: Section<App>) -> u8 {
    if !settings.enabled {
        console.warn("Quiet Guard is disabled (MONITOR_ENABLED=false). Nothing sent.");
        return 1;
    }
    if settings.key.is_empty() {
        console.error("MONITOR_KEY is empty: copy the project key from the dashboard into your .env.");
        return 1;
    }
    if !settings.lists(app.env.as_str()) {
        console.warn(format!(
            "This environment ({}) is not in MONITOR_ENVIRONMENTS ({}): real exceptions here are not reported. Sending the test anyway.",
            app.env,
            settings.environments.join(", "),
        ));
    }

    let origin = Origin::new(&settings, &laravel::config());
    let sent = match Client::new(&settings) {
        Ok(client) => {
            client
                .post(&["ingest"], payload(&Report::test(), &origin).to_string())
                .await
        }
        Err(error) => Err(error),
    };
    let answer = match sent {
        Ok(answer) => answer,
        Err(error) => {
            console.error(format!(
                "Could not reach {}: {error}",
                crate::redact::redact(&settings.url)
            ));
            return 1;
        }
    };

    if !(200..300).contains(&answer.status) {
        let said = origin
            .places
            .clean(answer.body["message"].as_str().unwrap_or("no message"), 500);
        console.error(format!(
            "The test exception was not accepted: HTTP {}: {said}",
            answer.status
        ));
        return 1;
    }
    match answer.body["stored"].as_bool() {
        Some(true) => {
            console.success("Test exception sent. It appears in the project's Issues tab within a few seconds.");
            0
        }
        Some(false) => {
            console.error(
                "The server received the test exception but did not keep it: this month's exception quota is used up.",
            );
            1
        }
        None => {
            console.error("The answer does not come from a Quiet Guard server: check MONITOR_URL.");
            1
        }
    }
}
