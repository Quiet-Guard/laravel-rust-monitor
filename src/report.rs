//! What is sent of an error and of a log line, and nothing else of them.

use laravel::time::Timestamp;
use serde_json::{Map, Value, json};

use crate::sender::{Key, Sender};
use crate::settings::Origin;
use crate::spans::{self, Work};
use crate::text::{Places, bounded, cut};

const CLASS: usize = 255;
const MESSAGE: usize = 8192;
/// The server keeps 500 frames; an async stack is mostly the runtime's past the first ones.
const FRAMES: usize = 60;
/// The type of a panic, which the framework does not export.
pub(crate) const PANIC: &str = "laravel::errors::panic::Panic";

pub(crate) struct Report {
    pub(crate) key: Key,
    pub(crate) skipped: u64,
    message: String,
    work: Option<Work>,
    occurred_at: Timestamp,
    /// For its frames, when the application captures them: their symbols are read on the sending
    /// thread.
    error: Option<laravel::Error>,
}

impl Report {
    /// What `monitor:test` sends.
    pub(crate) fn test() -> Self {
        Self {
            key: (
                "quiet_guard_laravel::TestException".to_owned(),
                "/src/(monitor:test)".to_owned(),
                0,
            ),
            skipped: 0,
            message: "Quiet Guard test exception, sent by monitor:test. If you can read this in the dashboard, \
                      reporting works."
                .to_owned(),
            work: spans::current(),
            occurred_at: Timestamp::now(),
            error: None,
        }
    }
}

/// Queues a reported error. Never blocks, never panics: it runs inside the work that failed.
pub(crate) fn capture(sender: &Sender, error: &laravel::Error) {
    // The package's own errors are the operator's to read, and reporting them would loop.
    if error.is::<crate::HeartbeatError>() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let places = &sender.origin.places;
        let class = cut(error.type_name(), CLASS);
        let work = spans::current();
        let mut message = None;
        let (file, line) = match error.location() {
            Some(at) => (places.file(at.file(), false), at.line()),
            None => {
                let text = bounded(format_args!("{error:#}"));
                let panicked = panicked_at(error.type_name(), &text, places);
                let place = match &panicked {
                    Some((file, line, _)) => (file.clone(), *line),
                    None => (stand_in(work.as_ref(), &places.clean(&text, MESSAGE), places), 0),
                };
                message = Some(panicked.map_or(text.clone(), |(.., message)| message.to_owned()));
                place
            }
        };

        let key = (class, file, line);
        let Some(skipped) = sender.admits(&key) else {
            return;
        };
        let message = message.unwrap_or_else(|| bounded(format_args!("{error:#}")));
        sender.queue_exception(Report {
            key,
            skipped,
            message: places.clean(&message, MESSAGE),
            work,
            occurred_at: Timestamp::now(),
            error: Some(error.clone()),
        });
    }));
}

/// A panic has no `location()`, but its message opens on it: `panic at src/a.rs:3:9: message`.
/// Its first frame says the same, after reading the symbols of the whole program.
pub(crate) fn panicked_at<'t>(class: &str, text: &'t str, places: &Places) -> Option<(String, u32, &'t str)> {
    if class != PANIC {
        return None;
    }
    let (place, message) = text.strip_prefix("panic at ")?.split_once(": ")?;
    let mut parts = place.rsplitn(3, ':');
    let _column: u32 = parts.next()?.parse().ok()?;
    let line = parts.next()?.parse().ok()?;

    let file = places.file(parts.next()?, false);

    Some((places.clean(&file, 1024), line, message))
}

/// Stands for the file of an error that has none, so that two unrelated ones of a type stay two
/// issues: the work it comes from, or else a hash of its message without what varies in it. Never
/// the message itself: the server seals a message, and shows a file in its alerts. It opens on
/// `/src/`, where the server starts reading a path, and holds no other slash.
pub(crate) fn stand_in(work: Option<&Work>, message: &str, places: &Places) -> String {
    let what = work.map_or_else(
        || {
            let mut quoted = false;
            let steady = message.chars().filter_map(|char| match char {
                '"' | '`' => {
                    quoted = !quoted;
                    Some('?')
                }
                _ if quoted => None,
                '0'..='9' => Some('0'),
                _ => Some(char),
            });
            hash(steady.take(200))
        },
        |work| places.clean(&work.name(), CLASS).replace(['/', '\\'], "|"),
    );

    format!("/src/(no location) {what}")
}

/// FNV-1a: the same in every process and every build, which `DefaultHasher` does not promise.
pub(crate) fn hash(text: impl Iterator<Item = char>) -> String {
    let hash = text.fold(0x811c_9dc5_u32, |hash, char| {
        (hash ^ u32::from(char)).wrapping_mul(0x0100_0193)
    });

    format!("{hash:08x}")
}

/// The body of an exception, its stack trace read here.
pub(crate) fn payload(report: &Report, origin: &Origin) -> Value {
    let (class, file, line) = &report.key;
    let frames = report.error.as_ref().map(laravel::Error::frames).unwrap_or_default();
    let trace: Vec<Value> = frames
        .iter()
        .take(FRAMES)
        .map(|frame| {
            json!({
                "file": frame.file.as_ref().map(|file| origin.places.file(file, !frame.in_app)),
                "line": frame.line,
                "function": frame.function.as_ref().map(|function| cut(function, 255)),
            })
        })
        .collect();

    let mut context = Map::new();
    context.insert("environment".to_owned(), json!(origin.environment));
    context.insert("release".to_owned(), json!(origin.release));
    context.insert("occurred_at".to_owned(), json!(report.occurred_at.to_string()));
    if let Some(work) = &report.work {
        work.describe(&origin.places, &mut context);
    }

    json!({
        "exception": {
            "class": class,
            "message": report.message,
            "file": file,
            "line": line,
            "trace": trace,
        },
        "context": context,
        "skipped": report.skipped,
    })
}

/// A log line of `/api/v1/logs`.
pub(crate) fn line(level: &str, channel: &str, message: &str, context: Map<String, Value>, origin: &Origin) -> String {
    let mut message = origin.places.clean(message, MESSAGE);
    // The server refuses the whole batch for one of these, and it trims what cannot be seen.
    if message.chars().all(|char| {
        char.is_whitespace()
            || char.is_control()
            || matches!(char, '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    }) {
        "(no message)".clone_into(&mut message);
    }

    json!({
        "level": level,
        "message": message,
        "context": context,
        "channel": cut(channel, 100),
        "environment": origin.environment,
        "release": origin.release,
        "logged_at": Timestamp::now().to_string(),
    })
    .to_string()
}
