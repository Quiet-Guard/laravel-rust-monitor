//! The package in an application, against a server of its own.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use laravel::Application;
use laravel::testing::prelude::*;
use serde_json::Value;
use tracing_subscriber::layer::SubscriberExt as _;

use crate::sender::Sender;
use crate::settings::{Origin, Settings};
use crate::text::Places;
use crate::{MonitorServiceProvider, heartbeat, spans};

const KEY: &str = "lm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[derive(Clone, Debug)]
struct Call {
    path: String,
    headers: String,
    body: Value,
}

/// Answers every call with what `answer` says of the calls so far, and keeps them.
#[derive(Clone)]
struct Server {
    url: String,
    calls: Arc<Mutex<Vec<Call>>>,
}

impl Server {
    fn start(answer: impl Fn(usize) -> String + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            calls: Arc::default(),
        };
        let calls = Arc::clone(&server.calls);
        let answer = Arc::new(answer);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (calls, answer) = (Arc::clone(&calls), Arc::clone(&answer));
                std::thread::spawn(move || {
                    let mut stream = stream.unwrap();
                    let Some(call) = read(&stream) else { return };
                    let count = {
                        let mut calls = calls.lock().unwrap();
                        calls.push(call);
                        calls.len()
                    };
                    let _ = stream.write_all(answer(count).as_bytes());
                });
            }
        });

        server
    }

    fn accepting() -> Self {
        Self::start(|_| {
            respond(
                "202 Accepted",
                "",
                r#"{"message":"accepted","stored":true,"issue_id":1}"#,
            )
        })
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn wait_for(&self, count: usize) -> Vec<Call> {
        let started = Instant::now();
        while self.calls().len() < count && started.elapsed() < Duration::from_secs(8) {
            std::thread::sleep(Duration::from_millis(5));
        }

        self.calls()
    }
}

fn read(stream: &TcpStream) -> Option<Call> {
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    reader.read_line(&mut first).ok()?;
    let mut headers = String::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        if line.trim().is_empty() {
            break;
        }
        headers.push_str(&line.to_lowercase());
    }
    let length = headers.lines().find_map(|line| line.strip_prefix("content-length: "))?;
    let mut body = vec![0; length.trim().parse().ok()?];
    reader.read_exact(&mut body).ok()?;

    Some(Call {
        path: first.split(' ').nth(1)?.to_owned(),
        headers,
        body: serde_json::from_slice(&body).ok()?,
    })
}

fn respond(status: &str, headers: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
}

#[derive(Debug)]
struct Declined(String);

impl std::fmt::Display for Declined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Declined {}

async fn declined() -> laravel::Result<()> {
    Err(Declined("card of jeanne@example.fr declined".to_owned()))?
}

async fn repeated() -> laravel::Result<()> {
    Err(Declined("again".to_owned()))?
}

async fn panicking() -> laravel::Result<()> {
    panic!("no till: sk_live_abcdefghijklmnop")
}

async fn long() -> laravel::Result<()> {
    Err(Declined("é ".repeat(100_000)))?
}

async fn pinging() -> laravel::Result<()> {
    heartbeat("invoices").await?;
    Ok(())
}

async fn missing() -> laravel::Result<()> {
    Err(laravel::abort(404))
}

fn app(url: &str, env: &[(&str, &str)]) -> Application {
    configured(url, env).create()
}

fn configured(url: &str, env: &[(&str, &str)]) -> laravel::foundation::ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_ENV", "production"),
            // In debug, the framework captures the stack traces itself.
            ("APP_DEBUG", "false"),
            ("MONITOR_KEY", KEY),
            ("MONITOR_URL", url),
            ("MONITOR_RELEASE", "v1.2.3"),
        ])
        .with_envs(env.iter().copied())
        .with_providers(|providers| {
            providers.add(MonitorServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.get("/orders/{order}", declined);
                route.get("/repeated", repeated);
                route.get("/panic", panicking);
                route.get("/long", long);
                route.get("/ping", pinging);
                route.get("/missing", missing);
            });
        })
}

/// A sender on its own, for what the framework only sets up in a running process.
fn sender(url: &str, env: &[(&str, &str)]) -> (Arc<Sender>, crate::sender::Flush) {
    // An application installs the TLS provider, without which the HTTP client panics.
    static PROVIDER: LazyLock<()> = LazyLock::new(|| {
        let directory = env!("CARGO_MANIFEST_DIR");
        drop(Application::configure().for_testing(directory).create());
    });
    LazyLock::force(&PROVIDER);

    let vars = [("MONITOR_KEY", KEY), ("MONITOR_URL", url)];
    let settings = Settings::from_env(&vars.into_iter().chain(env.iter().copied()).collect());
    let mut config = laravel::config::Config::default();
    config.app.base_path = env!("CARGO_MANIFEST_DIR").into();
    let origin = Origin::new(&settings, &config);

    Sender::start(settings, origin).unwrap()
}

fn failure(text: &str) -> laravel::Error {
    laravel::Error::from(Declined(text.to_owned()))
}

#[laravel::test]
async fn an_error_is_sent_once_with_its_place_and_nothing_personal() {
    let server = Server::accepting();
    let app = app(&server.url, &[]);

    app.get("/orders/42?token=abc").await.assert_status(500);
    app.get("/missing").await.assert_status(404);
    drop(app);

    let calls = server.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    let call = &calls[0];
    assert_eq!(call.path, "/api/v1/ingest");
    assert!(call.headers.contains(&format!("authorization: bearer {KEY}")));
    let exception = &call.body["exception"];
    assert_eq!(exception["class"], "quiet_guard_laravel::tests::Declined");
    assert_eq!(exception["message"], "card of [redacted:email] declined");
    assert_eq!(exception["file"], "/src/tests.rs");
    assert!(exception["line"].as_u64().unwrap() > 0);
    let trace = exception["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 1, "the package does not turn the capture on");
    assert_eq!(trace[0]["file"], "/src/tests.rs");
    assert_eq!(trace[0]["line"], exception["line"]);
    assert_eq!(call.body["context"]["environment"], "production");
    assert_eq!(call.body["context"]["release"], "v1.2.3");
    assert!(call.body["context"]["occurred_at"].as_str().unwrap().contains('T'));
    assert_eq!(call.body["skipped"], 0);

    let sent = call.body.to_string();
    let home = std::env::home_dir().unwrap();
    for private in [
        "/orders/42",
        "token",
        "127.0.0.1",
        "jeanne",
        home.to_str().unwrap(),
        KEY,
    ] {
        assert!(!sent.contains(private), "{private} in {sent}");
    }
}

#[laravel::test]
async fn the_frames_are_sent_when_the_application_captures_them() {
    let server = Server::accepting();
    let app = configured(&server.url, &[])
        .with_errors(|errors, _| {
            errors.capture_backtraces(true);
        })
        .create();
    app.get("/orders/42").await.assert_status(500);
    drop(app);

    let exception = &server.calls()[0].body["exception"];
    let trace = exception["trace"].as_array().unwrap();
    assert!(trace.len() > 1 && trace.len() <= 60, "{}", trace.len());
    assert_eq!(trace[0]["file"], "/src/tests.rs");
    assert_eq!(trace[0]["line"], exception["line"]);
}

#[laravel::test]
async fn a_panic_is_placed_where_it_happened() {
    let server = Server::accepting();
    let app = app(&server.url, &[]);
    app.get("/panic").await.assert_status(500);
    drop(app);

    let exception = &server.calls()[0].body["exception"];
    assert!(exception["class"].as_str().unwrap().ends_with("::Panic"), "{exception}");
    assert_eq!(exception["message"], "no till: [redacted:stripe]");
    assert_eq!(exception["file"], "/src/tests.rs");
    assert_eq!(exception["trace"][0]["line"], exception["line"]);
}

#[laravel::test]
async fn a_long_message_is_cut_to_what_the_server_takes() {
    let server = Server::accepting();
    let app = app(&server.url, &[("MONITOR_RELEASE", &"r".repeat(400))]);
    app.get("/long").await;
    drop(app);

    let body = &server.calls()[0].body;
    let message = body["exception"]["message"].as_str().unwrap();
    assert_eq!(message.chars().count(), 8192);
    assert_eq!(body["context"]["release"].as_str().unwrap().chars().count(), 255);
}

#[laravel::test]
async fn nothing_leaves_without_a_key_nor_from_another_environment() {
    let server = Server::accepting();
    for off in [
        ("MONITOR_KEY", ""),
        ("MONITOR_ENABLED", "false"),
        ("APP_ENV", "local"),
        ("MONITOR_ENVIRONMENTS", "staging"),
    ] {
        let app = app(&server.url, &[off]);
        app.get("/repeated").await.assert_status(500);
        // Not sent, and not an error for the task either.
        app.get("/ping").await.assert_ok();
        drop(app);
    }

    assert!(server.calls().is_empty(), "{:?}", server.calls());
}

#[laravel::test]
async fn an_unreadable_setting_does_not_stop_the_application() {
    let server = Server::accepting();
    let app = app(
        &server.url,
        &[
            ("MONITOR_TIMEOUT", "soon"),
            ("MONITOR_ENABLED", "maybe"),
            ("MONITOR_DEDUPE_SECONDS", "-"),
        ],
    );
    app.get("/repeated").await.assert_status(500);
    drop(app);

    assert_eq!(server.calls().len(), 1);
}

#[laravel::test]
async fn a_repeat_is_counted_and_the_next_report_says_how_many() {
    let server = Server::accepting();
    let app = app(&server.url, &[("MONITOR_DEDUPE_SECONDS", "1")]);
    for _ in 0..4 {
        app.get("/repeated").await;
    }
    app.get("/orders/1").await;
    server.wait_for(2);
    std::thread::sleep(Duration::from_millis(1100));
    app.get("/repeated").await;
    drop(app);

    let calls = server.calls();
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert_eq!(calls[0].body["skipped"], 0);
    assert_eq!(calls[2].body["exception"]["message"], "again");
    assert_eq!(calls[2].body["skipped"], 3);
}

#[laravel::test]
async fn a_heartbeat_says_whether_it_was_recorded() {
    let server = Server::start(|count| match count {
        1 => respond("202 Accepted", "", r#"{"message":"pong"}"#),
        _ => respond("401 Unauthorized", "", r#"{"message":"Invalid API key."}"#),
    });
    let app = app(&server.url, &[]);
    app.get("/ping").await.assert_ok();
    // Refused, it fails this route, which returns it. That is not reported: it would loop.
    app.get("/ping").await.assert_status(500);
    drop(app);

    let calls = server.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert_eq!(calls[0].path, "/api/v1/heartbeats/invoices");
    assert!(calls[0].headers.contains(&format!("bearer {KEY}")));
}

#[laravel::test]
async fn a_heartbeat_outside_the_application_is_an_error_and_not_a_panic() {
    assert!(heartbeat("invoices").await.unwrap_err().to_string().contains("outside"));
}

#[laravel::test]
async fn the_test_command_shows_what_the_server_answers() {
    for (answer, said, code) in [
        (
            respond("202 Accepted", "", r#"{"stored":true}"#),
            "Test exception sent",
            0,
        ),
        (
            respond("202 Accepted", "", r#"{"stored":false}"#),
            "quota is used up",
            1,
        ),
        (
            respond("401 Unauthorized", "", r#"{"message":"Invalid API key."}"#),
            "HTTP 401: Invalid API key.",
            1,
        ),
        (
            respond("402 Payment Required", "", r#"{"message":"Suspended."}"#),
            "HTTP 402: Suspended.",
            1,
        ),
        (
            respond("403 Forbidden", "", r#"{"message":"This key only reads."}"#),
            "HTTP 403: This key only reads.",
            1,
        ),
        (
            respond("302 Found", "location: http://127.0.0.1:1/\r\n", ""),
            "HTTP 302",
            1,
        ),
        (
            respond("200 OK", "", "<html>"),
            "does not come from a Quiet Guard server",
            1,
        ),
        (String::new(), "Could not reach", 1),
    ] {
        let server = Server::start(move |_| answer.clone());
        let output = app(&server.url, &[]).command("monitor:test").await;
        output
            .assert_exit_code(code)
            .assert_error_output_contains(said)
            .assert_error_output_missing(KEY);
        let calls = server.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].body["exception"]["class"],
            "quiet_guard_laravel::TestException"
        );
    }
}

#[laravel::test]
async fn the_test_command_sends_from_an_unlisted_environment_and_says_so() {
    let server = Server::accepting();
    app(&server.url, &[("APP_ENV", "local")])
        .command("monitor:test")
        .await
        .assert_successful()
        .assert_error_output_contains("not in MONITOR_ENVIRONMENTS");
    assert_eq!(server.calls().len(), 1);

    for off in [("MONITOR_KEY", ""), ("MONITOR_ENABLED", "false")] {
        app(&server.url, &[off])
            .command("monitor:test")
            .await
            .assert_exit_code(1);
    }
    assert_eq!(server.calls().len(), 1);
}

/// An application that holds the `Cargo.lock` of this very package.
fn locked(url: &str, env: &[(&str, &str)]) -> Application {
    configured(url, env)
        .with_config(|config, _| {
            config.get_mut::<Settings>().unwrap().lockfile = Some(include_str!("../Cargo.lock"));
        })
        .create()
}

#[laravel::test]
async fn the_crates_of_the_lockfile_are_sent_from_any_environment() {
    let server = Server::accepting();
    locked(&server.url, &[("APP_ENV", "local")])
        .command("monitor:dependencies")
        .await
        .assert_successful();

    let calls = server.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].path, "/api/v1/dependencies");
    assert!(calls[0].headers.contains(&format!("authorization: bearer {KEY}")));
    assert_eq!(calls[0].body["ecosystem"], "crates.io");
    let packages = calls[0].body["packages"].as_array().unwrap();
    assert!(packages.len() > 100, "{}", packages.len());
    assert!(packages.contains(&serde_json::json!({"name": "laravel-rust", "version": "0.7.0"})));
    // The application itself is nobody else's business.
    assert!(packages.iter().all(|package| package["name"] != "quiet-guard-laravel"));
}

#[laravel::test]
async fn the_dependencies_command_says_what_went_wrong() {
    let refusing = Server::start(|_| respond("402 Payment Required", "", r#"{"message":"Suspended."}"#));
    let run = |env: &'static [(&str, &str)]| locked(&refusing.url, env).command("monitor:dependencies");

    run(&[])
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("HTTP 402: Suspended.")
        .assert_error_output_missing(KEY);
    assert_eq!(refusing.calls().len(), 1);

    run(&[("MONITOR_KEY", "")]).await.assert_exit_code(1);
    run(&[("MONITOR_ENABLED", "false")])
        .await
        .assert_successful()
        .assert_error_output_contains("Nothing sent");
    app(&refusing.url, &[])
        .command("monitor:dependencies")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains("include_str!");
    assert_eq!(refusing.calls().len(), 1);
}

#[test]
fn an_error_without_a_place_is_told_apart_by_its_message_which_is_not_shown() {
    let named = |message| crate::report::stand_in(None, message, &Places::default());

    assert_eq!(named("row 41 of `users` is gone"), named("row 57 of `carts` is gone"));
    assert_ne!(named("row 41 is gone"), named("the disk is full"));
    // The very same from one build to the next, or every deployment would open its issues again.
    assert_eq!(named("Jeanne Martin is positive"), "/src/(no location) 70e84ce2");
}

#[test]
fn only_a_panic_is_read_for_its_place() {
    let read = |class, text| crate::report::panicked_at(class, text, &Places::default());

    assert_eq!(
        read(crate::report::PANIC, "panic at src/ann@example.fr/a.rs:3:9: no till"),
        Some(("/src/[redacted:email]/a.rs".to_owned(), 3, "no till"))
    );
    assert_eq!(read("shop::Declined", "panic at Jeanne Martin:3:9: positive"), None);
}

/// The framework's subscriber exists only in a running process: this is its shape.
fn in_a_process<R>(sender: &Arc<Sender>, run: impl FnOnce() -> R) -> R {
    let layers: Vec<Box<dyn tracing_subscriber::Layer<tracing_subscriber::Registry> + Send + Sync>> =
        vec![Box::new(spans::layer(Arc::clone(sender)))];

    tracing::subscriber::with_default(tracing_subscriber::registry().with(layers), run)
}

#[test]
fn a_report_names_the_route_the_job_or_the_command_at_work() {
    let server = Server::accepting();
    let (sender, flush) = sender(&server.url, &[("MONITOR_DEDUPE_SECONDS", "0")]);
    in_a_process(&sender, || {
        let route = tracing::field::Empty;
        let request = tracing::info_span!(
            target: "laravel::request", "request", id = "r1", method = "GET", path = "/orders/42", route = route
        );
        request.record("route", "/orders/{order}");
        request.in_scope(|| {
            tracing::info_span!("charge").in_scope(|| crate::report::capture(&sender, &failure("a")));
        });
        tracing::info_span!(target: "laravel::console", "command", command = %"queue:work").in_scope(|| {
            tracing::info_span!(target: "laravel::queue", "job", id = "j1", job = %"orders.charge")
                .in_scope(|| crate::report::capture(&sender, &failure("b")));
            crate::report::capture(&sender, &failure("c"));
        });
        tracing::info_span!(target: "laravel::schedule", "scheduled_task", task = "prune")
            .in_scope(|| crate::report::capture(&sender, &failure("d")));
        crate::report::capture(&sender, &failure("e"));
    });
    drop(flush);

    let calls = server.calls();
    let contexts: Vec<Value> = calls
        .iter()
        .map(|call| {
            let mut context = call.body["context"].clone();
            for common in ["environment", "release", "occurred_at"] {
                context.as_object_mut().unwrap().remove(common);
            }
            context
        })
        .collect();
    assert_eq!(
        contexts,
        [
            json!({ "source": "http", "method": "GET", "route": "/orders/{order}" }),
            json!({ "job": "orders.charge" }),
            json!({ "command": "queue:work" }),
            json!({ "task": "prune" }),
            json!({}),
        ]
    );
}

#[test]
fn an_error_without_a_place_is_told_apart_by_the_work_it_comes_from() {
    let server = Server::accepting();
    let (sender, _flush) = sender(&server.url, &[]);
    let of = |route: &'static str| {
        in_a_process(&sender, || {
            tracing::info_span!(target: "laravel::request", "request", method = "GET", route)
                .in_scope(|| crate::report::stand_in(spans::current().as_ref(), "a", &Places::default()))
        })
    };

    // The server reads a path from its last `/app/`, `/src/` or `/vendor/`.
    assert_eq!(of("/api/app/{id}"), "/src/(no location) GET |api|app|{id}");
    assert_eq!(of("/of/ann@example.fr"), "/src/(no location) GET |of|[redacted:email]");
}

#[test]
fn a_scheduled_program_does_not_show_its_command_line() {
    let server = Server::accepting();
    let (sender, flush) = sender(&server.url, &[]);
    let line = "report --verbose --token opaque1 --password=opaque2 --to ann";
    let file = in_a_process(&sender, || {
        tracing::info_span!(target: "laravel::schedule", "scheduled_task", task = line).in_scope(|| {
            crate::report::capture(&sender, &failure("a"));
            crate::report::stand_in(spans::current().as_ref(), "a", &Places::default())
        })
    });
    drop(flush);

    assert_eq!(file, "/src/(no location) task report 7307b4ad");
    let task = server.calls()[0].body["context"]["task"].clone();
    assert_eq!(file, format!("/src/(no location) task {}", task.as_str().unwrap()));
}

#[test]
fn log_lines_leave_in_batches_from_the_level_up_without_what_is_sensitive() {
    let server = Server::accepting();
    let (sender, flush) = sender(&server.url, &[("MONITOR_LOGS_ENABLED", "true")]);
    in_a_process(&sender, || {
        tracing::warn!(target: "shop::cart", user = "jeanne@example.fr", api_key = "k9", cart = ?Some(3), "slow for {}", "bob@example.fr");
        tracing::info!(target: "shop", "below the level");
        tracing::error!(target: "laravel::errors", "already an exception");
        tracing::warn!(target: "laravel::request", "GET /orders/42 500 3ms");
        tracing::error!(target: "quiet_guard_laravel::sender", "ours");
        tracing::error!(target: "hyper_util::client", "the carrier's");
        tracing::error!(target: "h2::codec", "the carrier's");
        for number in 0..149 {
            tracing::error!(target: "reqwests_of_mine", number, "line");
        }
    });
    drop(flush);

    let calls = server.calls();
    let batches: Vec<usize> = calls
        .iter()
        .map(|call| call.body["logs"].as_array().unwrap().len())
        .collect();
    assert_eq!(batches, [100, 50]);
    assert!(calls.iter().all(|call| call.path == "/api/v1/logs"));
    let line = &calls[0].body["logs"][0];
    assert_eq!(line["level"], "warning");
    assert_eq!(line["message"], "slow for [redacted:email]");
    assert_eq!(line["channel"], "shop::cart");
    assert_eq!(line["environment"], "production");
    assert_eq!(
        line["context"],
        json!({ "user": "[redacted:email]", "api_key": "[scrubbed]", "cart": "Some(3)" })
    );
    assert_eq!(calls[0].body["logs"][1]["channel"], "reqwests_of_mine");
}

#[test]
fn log_lines_stay_home_by_default() {
    let server = Server::accepting();
    let (sender, flush) = sender(&server.url, &[]);
    in_a_process(&sender, || tracing::error!(target: "shop", "kept"));
    drop(flush);

    assert!(server.calls().is_empty());
}

#[test]
fn a_full_queue_drops_without_waiting_and_says_how_many() {
    // The first call holds the thread while the queue fills up.
    let server = Server::start(|count| {
        std::thread::sleep(Duration::from_millis(if count == 1 { 600 } else { 0 }));
        respond("202 Accepted", "", "{}")
    });
    let (sender, flush) = sender(
        &server.url,
        &[("MONITOR_LOGS_ENABLED", "true"), ("MONITOR_DEDUPE_SECONDS", "0")],
    );
    crate::report::capture(&sender, &failure("first"));
    server.wait_for(1);
    let started = Instant::now();
    in_a_process(&sender, || {
        for _ in 0..1050 {
            tracing::error!(target: "shop", "line");
        }
    });
    // The lines left room for an error.
    crate::report::capture(&sender, &failure("last"));
    let took = started.elapsed();
    drop(flush);

    assert!(took < Duration::from_millis(500), "{took:?}");
    let calls = server.calls();
    let lines: Vec<Value> = calls
        .iter()
        .filter(|call| call.path.ends_with("/logs"))
        .flat_map(|call| call.body["logs"].as_array().unwrap().clone())
        .collect();
    let lost = lines
        .iter()
        .find(|line| line["channel"] == "quiet_guard_laravel")
        .unwrap();
    assert_eq!(lines.iter().filter(|line| line["message"] == "line").count(), 1000);
    assert!(
        lost["message"].as_str().unwrap().starts_with("50 log lines may"),
        "{lost}"
    );
    assert!(calls.iter().any(|call| call.body["exception"]["message"] == "last"));
}

/// A server that answers this to its first calls, then accepts, and a sender for it.
fn failing(times: usize, status: &'static str, headers: &'static str) -> (Server, Arc<Sender>, crate::sender::Flush) {
    let server = Server::start(move |count| {
        if count <= times {
            respond(status, headers, "{}")
        } else {
            respond("202 Accepted", "", "{}")
        }
    });
    let (sender, flush) = sender(&server.url, &[("MONITOR_LOGS_ENABLED", "true")]);

    (server, sender, flush)
}

/// An error of its own class: a type and a line make one issue, whatever the message.
fn capture(sender: &Sender, number: u32) {
    let key = ("Failure".to_owned(), "/src/a.rs".to_owned(), number);
    let skipped = sender.admits(&key).unwrap();
    let mut report = crate::report::Report::test();
    (report.key, report.skipped) = (key, skipped);
    sender.queue_exception(report);
}

/// The lines of the exceptions a server was sent, in their order.
fn sent(server: &Server) -> Vec<u64> {
    let calls = server.calls();
    let exceptions = calls.iter().filter(|call| call.path == "/api/v1/ingest");

    exceptions
        .map(|call| call.body["exception"]["line"].as_u64().unwrap())
        .collect()
}

/// Until the answer is taken into account, which comes after the call.
fn wait_for_a_pause(sender: &Sender) -> Duration {
    let started = Instant::now();
    while sender.pause().is_zero() && started.elapsed() < Duration::from_secs(8) {
        std::thread::sleep(Duration::from_millis(5));
    }

    sender.pause()
}

#[test]
fn a_failure_keeps_the_exceptions_for_later_and_does_not_stop_the_logs() {
    for (status, headers, pause) in [
        ("401 Unauthorized", "", 300),
        ("402 Payment Required", "", 300),
        ("403 Forbidden", "", 300),
        ("502 Bad Gateway", "", 30),
        ("429 Too Many Requests", "", 60),
        ("429 Too Many Requests", "retry-after: 86400\r\n", 300),
    ] {
        let (server, sender, flush) = failing(1, status, headers);
        capture(&sender, 0);
        let paused = wait_for_a_pause(&sender).as_secs_f64();
        assert!(
            paused > f64::from(pause) - 5.0 && paused <= f64::from(pause),
            "{status}: {paused}"
        );

        for number in 1..=5 {
            capture(&sender, number);
        }
        in_a_process(&sender, || {
            for _ in 0..100 {
                tracing::error!(target: "shop", "line");
            }
        });
        let calls = server.wait_for(2);
        assert_eq!(calls[1].path, "/api/v1/logs", "{status}");
        assert_eq!(sent(&server), [0], "{status}: nothing during the pause");

        sender.resume();
        server.wait_for(8);
        drop(flush);
        assert_eq!(sent(&server), [0, 0, 1, 2, 3, 4, 5], "{status}");
    }
}

#[test]
fn sending_resumes_by_itself_after_the_time_the_server_asks_for() {
    let (server, sender, flush) = failing(1, "429 Too Many Requests", "retry-after: 1\r\n");
    capture(&sender, 7);
    server.wait_for(1);
    let refused = Instant::now();
    server.wait_for(2);
    let waited = refused.elapsed();
    assert_eq!(sent(&server), [7, 7]);
    assert!((900..3000).contains(&waited.as_millis()), "{waited:?}");
    drop(flush);
}

#[test]
fn a_report_the_server_cannot_read_is_dropped_and_stops_nothing() {
    let (server, sender, flush) = failing(1, "422 Unprocessable Entity", "");
    capture(&sender, 1);
    capture(&sender, 2);
    drop(flush);

    assert_eq!(sent(&server), [1, 2]);
    assert!(sender.pause().is_zero());
}

#[test]
fn a_report_is_sent_three_times_at_most_and_then_counted() {
    let (server, sender, flush) = failing(3, "500 Oops", "");
    capture(&sender, 1);
    for calls in 1..=3 {
        server.wait_for(calls);
        wait_for_a_pause(&sender);
        sender.resume();
    }
    capture(&sender, 1);
    drop(flush);

    assert_eq!(sent(&server), [1, 1, 1, 1]);
    assert_eq!(server.calls()[3].body["skipped"], 1);
}

#[test]
fn a_report_that_got_no_answer_in_time_is_not_sent_again() {
    let server = Server::start(|count| {
        std::thread::sleep(Duration::from_millis(if count == 1 { 1500 } else { 0 }));
        respond("202 Accepted", "", "{}")
    });
    let (sender, flush) = sender(&server.url, &[("MONITOR_TIMEOUT", "1")]);
    capture(&sender, 1);
    wait_for_a_pause(&sender);
    capture(&sender, 2);
    sender.resume();
    drop(flush);

    assert_eq!(sent(&server), [1, 2]);
}

#[test]
fn a_full_queue_of_exceptions_drops_the_last_ones_and_counts_them() {
    let (server, sender, flush) = failing(1, "429 Too Many Requests", "");
    capture(&sender, 0);
    wait_for_a_pause(&sender);
    for number in 1..=100 {
        capture(&sender, number);
    }
    capture(&sender, 100);
    sender.resume();
    server.wait_for(101);
    capture(&sender, 100);
    drop(flush);

    let calls = server.calls();
    assert_eq!(calls.len(), 102);
    assert_eq!(calls[100].body["exception"]["line"], 99, "the oldest are kept");
    // Dropped twice, the second one because the first was not in its window any more.
    assert_eq!(calls[101].body["exception"]["line"], 100);
    assert_eq!(calls[101].body["skipped"], 2);
}

#[test]
fn log_lines_wait_through_a_pause_and_the_refused_ones_are_counted() {
    let lines = |call: &Call| call.body["logs"].as_array().unwrap().clone();
    let log = |sender: &Arc<Sender>| {
        in_a_process(sender, || {
            for _ in 0..100 {
                tracing::error!(target: "shop", "line");
            }
        });
    };

    let (server, sender, flush) = failing(1, "429 Too Many Requests", "retry-after: 1\r\n");
    log(&sender);
    server.wait_for(1);
    std::thread::sleep(Duration::from_millis(100));
    log(&sender);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(server.calls().len(), 1, "nothing during the pause");
    server.wait_for(3);
    drop(flush);
    assert_eq!(
        server.calls().iter().map(|call| lines(call).len()).collect::<Vec<_>>(),
        [100, 100, 100]
    );

    let (server, sender, flush) = failing(1, "422 Unprocessable Entity", "");
    log(&sender);
    server.wait_for(1);
    std::thread::sleep(Duration::from_millis(100));
    log(&sender);
    server.wait_for(2);
    std::thread::sleep(Duration::from_millis(100));
    log(&sender);
    drop(flush);
    let calls = server.calls();
    assert_eq!(
        calls.iter().map(|call| lines(call).len()).collect::<Vec<_>>(),
        [100, 101, 100],
        "said once"
    );
    let said = lines(&calls[1]).last().unwrap()["message"].as_str().unwrap().to_owned();
    assert!(said.starts_with("100 log lines may be missing"), "{said}");
}

#[test]
fn a_batch_of_log_lines_stays_under_a_mebibyte() {
    let server = Server::accepting();
    let (sender, flush) = sender(&server.url, &[("MONITOR_LOGS_ENABLED", "true")]);
    let long = "\u{1}é".repeat(4000);
    in_a_process(&sender, || {
        for _ in 0..100 {
            tracing::error!(target: "shop", "{long}");
        }
    });
    drop(flush);

    let calls = server.calls();
    let sizes: Vec<usize> = calls
        .iter()
        .map(|call| {
            let size = call
                .headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "));
            size.unwrap().trim().parse().unwrap()
        })
        .collect();
    assert!(
        sizes.len() > 1 && sizes.iter().all(|size| *size <= (1 << 20) + 20),
        "{sizes:?}"
    );
    let lines = calls.iter().map(|call| call.body["logs"].as_array().unwrap().len());
    assert_eq!(lines.sum::<usize>(), 100);
}

#[test]
fn a_line_without_a_message_does_not_have_its_batch_refused() {
    let server = Server::accepting();
    let (sender, flush) = sender(&server.url, &[("MONITOR_LOGS_ENABLED", "true")]);
    in_a_process(&sender, || {
        tracing::warn!(target: "shop", error = %failure("no till"));
        tracing::warn!(target: "shop", " \t\u{200b}\n");
        tracing::warn!(target: "shop", "said");
    });
    drop(flush);

    let calls = server.calls();
    let lines = calls[0].body["logs"].as_array().unwrap();
    assert_eq!(lines[0]["message"], "(no message)");
    assert_eq!(lines[0]["context"], json!({ "error": "no till" }));
    assert_eq!(lines[1]["message"], "(no message)");
    assert_eq!(lines[2]["message"], "said");
}

#[test]
fn a_connection_the_server_closed_meanwhile_loses_no_report() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            // Kept open a while after its answer, then closed without a word.
            stream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            while read(&stream).is_some() {
                counted.fetch_add(1, Ordering::SeqCst);
                stream.write_all(respond("202 Accepted", "", "{}").as_bytes()).unwrap();
            }
        }
    });
    let (sender, flush) = sender(&url, &[]);
    for number in 0..5 {
        capture(&sender, number);
        std::thread::sleep(Duration::from_millis(300));
    }
    drop(flush);

    assert_eq!(calls.load(Ordering::SeqCst), 5);
    assert!(sender.pause().is_zero());
}

#[test]
fn a_report_whose_connection_never_opened_is_sent_again() {
    // The handshake that opens an `https` connection gets no answer.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let opened: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
    let held = Arc::clone(&opened);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            held.lock().unwrap().push(stream.unwrap());
        }
    });
    let (sender, _flush) = sender(&url, &[("MONITOR_TIMEOUT", "1")]);
    capture(&sender, 1);
    wait_for_a_pause(&sender);
    sender.resume();
    std::thread::sleep(Duration::from_millis(300));

    assert_eq!(opened.lock().unwrap().len(), 2);
}

#[test]
fn lines_left_after_a_batch_wait_for_others() {
    let server = Server::start(|_| {
        std::thread::sleep(Duration::from_millis(200));
        respond("202 Accepted", "", "{}")
    });
    let (sender, flush) = sender(&server.url, &[("MONITOR_LOGS_ENABLED", "true")]);
    let log = || in_a_process(&sender, || tracing::error!(target: "shop", "line"));
    log();
    // Sent alone, once it waited long enough; the next line comes during the call.
    server.wait_for(1);
    log();
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(server.calls().len(), 1);
    log();
    drop(flush);

    let lines = server.calls()[1].body["logs"].as_array().unwrap().len();
    assert_eq!(lines, 2);
}

#[test]
fn an_error_of_the_application_does_not_live_through_a_pause() {
    #[derive(Debug)]
    struct Held(#[allow(dead_code)] Arc<()>);

    impl std::fmt::Display for Held {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("held")
        }
    }

    impl std::error::Error for Held {}

    let (server, sender, flush) = failing(1, "401 Unauthorized", "");
    capture(&sender, 0);
    wait_for_a_pause(&sender);
    let held = Arc::new(());
    crate::report::capture(&sender, &laravel::Error::from(Held(Arc::clone(&held))));
    let started = Instant::now();
    while Arc::strong_count(&held) > 1 && started.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(Arc::strong_count(&held), 1);

    sender.resume();
    drop(flush);
    assert_eq!(server.calls()[2].body["exception"]["message"], "held");
}

#[test]
fn the_same_error_everywhere_at_once_is_sent_once() {
    let server = Server::accepting();
    let (sender, flush) = sender(&server.url, &[]);
    let error = failure("same");
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                for _ in 0..200 {
                    crate::report::capture(&sender, &error);
                }
            });
        }
    });
    drop(flush);

    assert_eq!(server.calls().len(), 1);
}

#[test]
fn a_redirect_is_not_followed() {
    let elsewhere = Server::accepting();
    let location = format!("location: {}/api/v1/ingest\r\n", elsewhere.url);
    let server = Server::start(move |_| respond("307 Temporary Redirect", &location, ""));
    let (sender, flush) = sender(&server.url, &[]);
    crate::report::capture(&sender, &failure("a"));
    drop(flush);

    assert_eq!((server.calls().len(), elsewhere.calls().len()), (1, 0));
}

#[test]
fn a_silent_server_never_holds_the_work_and_holds_the_end_a_little() {
    let server = Server::start(|_| {
        std::thread::sleep(Duration::from_secs(20));
        String::new()
    });
    let (sender, flush) = sender(
        &server.url,
        &[
            ("MONITOR_DEDUPE_SECONDS", "0"),
            ("MONITOR_LOGS_ENABLED", "true"),
            ("MONITOR_TIMEOUT", "30"),
        ],
    );
    let error = failure("a");
    let started = Instant::now();
    in_a_process(&sender, || {
        for _ in 0..300 {
            crate::report::capture(&sender, &error);
            tracing::error!(target: "shop", "line");
        }
    });
    let captured = started.elapsed();
    drop(flush);
    let ended = started.elapsed() - captured;

    assert!(captured < Duration::from_secs(1), "{captured:?}");
    assert!(ended < Duration::from_millis(2900), "{ended:?}");
}

#[test]
fn a_poisoned_lock_does_not_stop_the_reports() {
    let server = Server::accepting();
    let (sender, flush) = sender(&server.url, &[]);
    sender.poison();
    crate::report::capture(&sender, &failure("after a poisoning"));
    drop(flush);

    assert_eq!(server.calls().len(), 1);
}

#[test]
fn the_memory_of_repeats_is_bounded() {
    let server = Server::start(|_| String::new());
    let (sender, _flush) = sender(&server.url, &[]);
    for line in 0..1500 {
        assert_eq!(sender.admits(&("A".to_owned(), "/src/a.rs".to_owned(), line)), Some(0));
    }
    assert!(sender.remembered() <= 1000);
    // The last ones are the ones remembered.
    assert_eq!(sender.admits(&("A".to_owned(), "/src/a.rs".to_owned(), 1499)), None);
}

#[test]
fn a_value_that_panics_while_it_is_written_does_not_reach_the_work() {
    struct Broken;

    impl std::fmt::Debug for Broken {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("no text")
        }
    }

    impl std::fmt::Display for Broken {
        fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            panic!("no text")
        }
    }

    impl std::error::Error for Broken {}

    let server = Server::accepting();
    let (sender, flush) = sender(&server.url, &[("MONITOR_LOGS_ENABLED", "true")]);
    crate::report::capture(&sender, &laravel::Error::from(Broken));
    in_a_process(&sender, || tracing::error!(target: "shop", value = ?Broken, "line"));
    crate::report::capture(&sender, &failure("next"));
    drop(flush);

    let calls = server.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].body["exception"]["message"], "next");
}

#[test]
fn an_error_that_panics_when_it_is_dropped_does_not_stop_the_sending() {
    #[derive(Debug)]
    struct Loud;

    impl std::fmt::Display for Loud {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("loud")
        }
    }

    impl std::error::Error for Loud {}

    impl Drop for Loud {
        fn drop(&mut self) {
            // The last reference is the sending thread's.
            if std::thread::current().name() == Some(crate::sender::THREAD) {
                panic!("dropped")
            }
        }
    }

    let server = Server::accepting();
    let (sender, flush) = sender(&server.url, &[]);
    crate::report::capture(&sender, &laravel::Error::from(Loud));
    server.wait_for(1);
    crate::report::capture(&sender, &failure("next"));
    drop(flush);

    let messages: Vec<_> = server
        .calls()
        .iter()
        .map(|call| call.body["exception"]["message"].clone())
        .collect();
    assert_eq!(messages, ["loud", "next"]);
}

#[test]
fn what_the_sending_thread_logs_is_not_sent() {
    let server = Server::accepting();
    let (sender, flush) = sender(&server.url, &[("MONITOR_LOGS_ENABLED", "true")]);
    let logging = Arc::clone(&sender);
    std::thread::Builder::new()
        .name(crate::sender::THREAD.to_owned())
        .spawn(move || in_a_process(&logging, || tracing::error!(target: "some_crate", "line")))
        .unwrap()
        .join()
        .unwrap();
    drop(flush);

    assert!(server.calls().is_empty(), "sending would log, and logging would send");
}
