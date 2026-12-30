//! `monitor:test` and `monitor:dependencies`.

use laravel::config::Section;
use laravel::config::app::App;
use laravel::console::{Console, command};
use serde_json::{Value, json};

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
    let body = payload(&Report::test(), &origin);
    let Some(answer) = send(console, &settings, &origin, "ingest", &body, "The test exception was").await else {
        return 1;
    };
    match answer["stored"].as_bool() {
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

/// Send the crates of this binary to Quiet Guard to look for known vulnerabilities.
///
/// Like the command of the PHP package, it sends from any environment: running it is the decision.
#[command("monitor:dependencies")]
pub(crate) async fn monitor_dependencies(console: &mut Console, settings: Section<Settings>) -> u8 {
    if !settings.enabled {
        // Not a failure: a deployment script runs it everywhere.
        console.warn("Quiet Guard is disabled (MONITOR_ENABLED=false). Nothing sent.");
        return 0;
    }
    if settings.key.is_empty() {
        console.error("MONITOR_KEY is empty: copy the project key from the dashboard into your .env.");
        return 1;
    }
    let Some(lockfile) = settings.lockfile else {
        console.error(
            "The binary does not hold its Cargo.lock. In with_config, set `monitor.lockfile = Some(include_str!(\"../Cargo.lock\"))`.",
        );
        return 1;
    };
    let packages = crates(lockfile);
    if packages.is_empty() {
        console.error("The lockfile of the settings names no crate of crates.io: is it the Cargo.lock? Nothing sent.");
        return 1;
    }

    let origin = Origin::new(&settings, &laravel::config());
    let body = json!({"ecosystem": "crates.io", "packages": packages});
    if send(console, &settings, &origin, "dependencies", &body, "The crates were")
        .await
        .is_none()
    {
        return 1;
    }
    console.success(format!("Reported {} crates to Quiet Guard.", packages.len()));

    0
}

/// Posts `body` and returns the answer, or says why it was not accepted.
async fn send(
    console: &mut Console,
    settings: &Settings,
    origin: &Origin,
    path: &str,
    body: &Value,
    what: &str,
) -> Option<Value> {
    let sent = match Client::new(settings) {
        Ok(client) => client.post(&[path], body.to_string()).await,
        Err(error) => Err(error),
    };
    match sent {
        Ok(answer) if (200..300).contains(&answer.status) => Some(answer.body),
        Ok(answer) => {
            let said = answer.body["message"].as_str().unwrap_or("no message");
            let said = origin.places.clean(said, 500);
            console.error(format!("{what} not accepted: HTTP {}: {said}", answer.status));
            None
        }
        Err(error) => {
            let url = crate::redact::redact(&settings.url);
            console.error(format!("Could not reach {url}: {error}"));
            None
        }
    }
}

/// The crates of a `Cargo.lock` that come from crates.io.
///
/// The application's own crates have no source, and those of a repository or of a private registry
/// have another one: none of them is named. Cargo writes the file, one value to a line.
fn crates(lockfile: &str) -> Vec<Value> {
    let packages = lockfile.split("[[package]]").skip(1);

    packages
        .filter_map(|package| {
            let value = |name: &str| {
                let mut lines = package.lines().take_while(|line| !line.starts_with('['));
                lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(" = \"")?.strip_suffix('"'))
            };
            let published = matches!(
                value("source")?,
                "registry+https://github.com/rust-lang/crates.io-index" | "sparse+https://index.crates.io/"
            );

            published.then_some(json!({"name": value("name")?, "version": value("version")?}))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_crates_of_crates_io_are_named() {
        let lockfile = r#"
version = 4

[[package]]
name = "acme-shop"
version = "0.1.0"
dependencies = [
 "acme-billing",
 "time 0.1.43",
]

[[package]]
name = "acme-billing"
version = "1.0.0"
source = "git+https://github.com/acme/billing#0a1b2c"

[[package]]
name = "acme-secret"
version = "2.0.0"
source = "registry+https://crates.acme.example/index"

[[package]]
name = "time"
version = "0.1.43"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ca8a50ef2360fbd1eeb0ecd46795a87a19024eb4b53c5dc916ca1fd95fe62438"
dependencies = [
 "libc",
]

[[package]]
name = "time"
version = "0.3.41"
source = "sparse+https://index.crates.io/"

[[package]]
name = "acme-tools"
version = "0.1.0"

[[patch.unused]]
name = "unused"
version = "9.9.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let expected = [
            json!({"name": "time", "version": "0.1.43"}),
            json!({"name": "time", "version": "0.3.41"}),
        ];

        assert_eq!(crates(lockfile), expected);
        assert_eq!(crates(&lockfile.replace('\n', "\r\n")), expected);
        assert!(crates("[package]\nname = \"acme-shop\"\n").is_empty());
    }
}
