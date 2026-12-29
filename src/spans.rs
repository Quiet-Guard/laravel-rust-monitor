//! What the framework's spans say: the request, command, job, task or tick at work, and the log
//! lines.
//!
//! A reporter is given the error alone. The spans are documented (`docs/logging.md` of the
//! framework) and still open when it runs, so they name the route or the command.

use std::fmt;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::{LookupSpan, Registry};
use tracing_subscriber::{Layer, filter};

use crate::redact::{SCRUBBED, is_sensitive, scrub_pairs};
use crate::report;
use crate::sender::{Sender, THREAD};
use crate::text::{Places, bounded};

/// The spans read, by target and name, and the field that names the work.
const WORK: [(&str, &str, &str); 5] = [
    ("laravel::request", "request", "route"),
    ("laravel::console", "command", "command"),
    ("laravel::queue", "job", "job"),
    ("laravel::schedule", "scheduled_task", "task"),
    ("laravel::tick", "tick", "tick"),
];

/// Never sent as log lines: the framework's record of an error already sent as an exception, its line
/// for each request, which holds the address, this package, and the HTTP client that carries the
/// reports.
const SILENT: [&str; 13] = [
    "laravel::errors",
    "laravel::request",
    "quiet_guard_laravel",
    "hyper",
    "hyper_util",
    "hyper_rustls",
    "reqwest",
    "h2",
    "rustls",
    "rustls_platform_verifier",
    "tokio_rustls",
    "mio",
    "want",
];

const FIELDS: usize = 30;
const VALUE: usize = 500;

/// What is at work when an error is reported.
#[derive(Clone)]
pub(crate) struct Work {
    /// The field that names it: `route`, `command`, `job`, `task` or `tick`.
    kind: &'static str,
    name: Option<String>,
    method: Option<String>,
}

impl Work {
    fn of(metadata: &Metadata<'_>) -> Option<Self> {
        WORK.iter()
            .find(|(target, name, _)| metadata.target() == *target && metadata.name() == *name)
            .map(|(.., kind)| Self {
                kind,
                name: None,
                method: None,
            })
    }

    /// Stands for the file of an error that has none.
    pub(crate) fn name(&self) -> String {
        let method = self.method.as_deref().unwrap_or(self.kind);

        format!("{method} {}", self.name.as_deref().unwrap_or_default())
    }

    /// The method and the route's pattern, never the address: it may hold anything.
    pub(crate) fn describe(&self, places: &Places, context: &mut Map<String, Value>) {
        if let Some(method) = &self.method {
            context.insert("source".to_owned(), json!("http"));
            context.insert("method".to_owned(), json!(places.clean(method, 20)));
        }
        if let Some(name) = &self.name {
            context.insert(self.kind.to_owned(), json!(places.clean(name, 255)));
        }
    }
}

/// A scheduled program is named after its command line, whose arguments may hold a secret in any
/// form: only its first word is told, and a hash.
fn task(name: &str) -> String {
    let mut words = name.split(|char: char| char.is_whitespace() || char == '=');

    match (words.next(), words.next()) {
        (Some(first), Some(_)) => format!("{} {}", bounded(first), report::hash(name.chars())),
        _ => bounded(name),
    }
}

impl Visit for Work {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == self.kind {
            self.name = Some(if self.kind == "task" {
                task(value)
            } else {
                bounded(value)
            });
        } else if field.name() == "method" && self.kind == "route" {
            self.method = Some(bounded(value));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == self.kind || field.name() == "method" {
            self.record_str(field, &bounded(format_args!("{value:?}")));
        }
    }
}

/// The innermost work of the current span. `None` where the framework's subscriber is not in
/// place, as in tests.
pub(crate) fn current() -> Option<Work> {
    tracing::dispatcher::get_default(|dispatch| {
        let registry = dispatch.downcast_ref::<Registry>()?;
        let current = registry.current_span();

        registry
            .span(current.id()?)?
            .scope()
            .find_map(|span| span.extensions().get::<Work>().cloned())
    })
}

struct Spans(Arc<Sender>);

/// The layer, which asks for the framework's work spans, and for log lines when they are on.
pub(crate) fn layer(sender: Arc<Sender>) -> impl Layer<Registry> + Send + Sync + 'static {
    let lines = sender.settings.logs.then_some(sender.settings.log_level);
    let deepest = lines.map_or(Level::INFO, |level| level.max(Level::INFO));

    Spans(sender).with_filter(
        filter::filter_fn(move |metadata| {
            if metadata.is_span() {
                Work::of(metadata).is_some()
            } else {
                lines.is_some_and(|level| *metadata.level() <= level) && !is_silent(metadata.target())
            }
        })
        .with_max_level_hint(deepest),
    )
}

fn is_silent(target: &str) -> bool {
    let of = |name: &&str| {
        target
            .strip_prefix(*name)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
    };

    SILENT.iter().any(of)
}

impl<S: Subscriber + for<'span> LookupSpan<'span>> Layer<S> for Spans {
    fn on_new_span(&self, attributes: &Attributes<'_>, id: &Id, context: Context<'_, S>) {
        if let (Some(mut work), Some(span)) = (Work::of(attributes.metadata()), context.span(id)) {
            attributes.record(&mut work);
            span.extensions_mut().replace(work);
        }
    }

    /// The route is only known once the request is matched.
    fn on_record(&self, id: &Id, values: &Record<'_>, context: Context<'_, S>) {
        if let Some(span) = context.span(id)
            && let Some(work) = span.extensions_mut().get_mut::<Work>()
        {
            values.record(work);
        }
    }

    fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
        if std::thread::current().name() == Some(THREAD) {
            return;
        }
        // A `Debug` of the application may panic.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.0
                .queue_line(|| Line::read(event, &self.0.origin.places).into_value(event, &self.0));
        }));
    }
}

/// The fields of a log line, masked as they are read.
struct Line<'p> {
    places: &'p Places,
    message: String,
    /// The module a record of the `log` crate comes from, all of them having one target here.
    logged_by: Option<String>,
    context: Map<String, Value>,
}

impl<'p> Line<'p> {
    fn read(event: &Event<'_>, places: &'p Places) -> Self {
        let mut line = Self {
            places,
            message: String::new(),
            logged_by: None,
            context: Map::new(),
        };
        event.record(&mut line);

        line
    }

    fn into_value(self, event: &Event<'_>, sender: &Sender) -> String {
        let level = match *event.metadata().level() {
            Level::ERROR => "error",
            Level::WARN => "warning",
            Level::INFO => "info",
            _ => "debug",
        };
        let channel = self.logged_by.as_deref().unwrap_or(event.metadata().target());

        report::line(level, channel, &self.message, self.context, &sender.origin)
    }
}

impl Visit for Line<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => self.message = bounded(value),
            "log.target" => self.logged_by = Some(bounded(value)),
            name if name.starts_with("log.") || self.context.len() >= FIELDS => {}
            name if is_sensitive(name) => {
                self.context.insert(name.to_owned(), json!(SCRUBBED));
            }
            name => {
                // Read by its names too: a struct or a map is written with them.
                let value = self.places.clean(&scrub_pairs(&bounded(value)), VALUE);
                self.context.insert(name.to_owned(), json!(value));
            }
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        // Not even formatted when its name is enough.
        if is_sensitive(field.name()) {
            self.record_str(field, "");
        } else {
            self.record_str(field, &bounded(format_args!("{value:?}")));
        }
    }
}
