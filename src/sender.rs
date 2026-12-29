//! The queues, and the thread that empties them.
//!
//! The capture side never waits for the server: it takes a lock that is never held during a call,
//! and what comes once a queue is full is dropped and counted. The thread has its own runtime, so
//! it goes on when the application's is busy, and an application that ends waits for it, [`FLUSH`]
//! at most.

use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::client::{Answer, Client, Failure};
use crate::report::{self, Report};
use crate::settings::{Origin, Settings};

/// How long a closing application waits for its last reports, all of them together.
const FLUSH: Duration = Duration::from_millis(2500);
/// How many reports and log lines wait at most.
const EXCEPTIONS: usize = 100;
const LOG_LINES: usize = 1000;
/// The most one call holds, in lines and in bytes.
const BATCH: usize = 100;
const BODY: usize = 1 << 20;
/// How long a log line waits for others.
const BATCH_WAIT: Duration = Duration::from_secs(5);
/// How long nothing is sent after a 401, 402 or 403, and after no answer, a 5xx or a redirect.
const REFUSED: Duration = Duration::from_secs(300);
const FAILED: Duration = Duration::from_secs(30);
/// How many failures a report goes through before it is dropped.
const TRIES: u32 = 3;
/// How many different errors are remembered.
const REMEMBERED: usize = 1000;
/// The most the server accepts as `skipped`.
const MAX_SKIPPED: u64 = 1_000_000;

/// The name of the thread, whose own log lines are never captured.
pub(crate) const THREAD: &str = "quiet-guard";

/// One error, for the repeats: its class, file and line.
pub(crate) type Key = (String, String, u32);

#[derive(Default)]
struct Seen {
    sent_at: Option<Instant>,
    skipped: u64,
}

pub(crate) struct Sender {
    pub(crate) origin: Origin,
    pub(crate) settings: Settings,
    state: Mutex<State>,
    changed: Condvar,
}

struct State {
    seen: HashMap<Key, Seen>,
    exceptions: VecDeque<Waiting>,
    /// Each line as its JSON.
    lines: VecDeque<String>,
    /// When the lines leave, their number short of a batch.
    lines_due: Instant,
    lost_lines: u64,
    /// Exceptions and logs stop apart: a plan without logs answers 403 to them alone.
    exceptions_pace: Pace,
    lines_pace: Pace,
    closing: bool,
}

/// An exception in the queue.
struct Waiting {
    key: Key,
    skipped: u64,
    /// Taken by the thread at once, even during a pause: it holds an error of the application.
    report: Option<Report>,
    /// Its JSON, from then on.
    body: String,
}

/// When one endpoint is called next.
struct Pace {
    until: Instant,
    tries: u32,
    noticed: Option<(String, Instant)>,
}

/// What one call carries.
enum Batch {
    Exception(String),
    /// The first `count` lines, and how many before them were `lost`.
    Lines {
        lines: String,
        count: usize,
        lost: u64,
    },
}

/// What becomes of a batch, which leaves its queue unless it is `Kept`.
enum Fate {
    Sent,
    Kept,
    /// Not taken, and not worth sending again.
    Refused,
    /// Sent enough times.
    Lost,
    /// No answer in time. The server may have it, so it is not sent twice.
    Unknown,
}

/// Waits for the last reports when the application drops it, `FLUSH` at most.
pub(crate) struct Flush {
    sender: Arc<Sender>,
    ended: Mutex<Receiver<()>>,
}

impl Drop for Flush {
    fn drop(&mut self) {
        self.sender.state().closing = true;
        self.sender.changed.notify_one();
        let ended = self.ended.get_mut().unwrap_or_else(PoisonError::into_inner);
        let _ = ended.recv_timeout(FLUSH);
    }
}

impl Sender {
    /// Starts the thread. `None` when the system refuses one: the application runs without.
    pub(crate) fn start(settings: Settings, origin: Origin) -> Option<(Arc<Self>, Flush)> {
        let (running, ended) = mpsc::channel::<()>();
        let pace = || Pace {
            until: Instant::now(),
            tries: 0,
            noticed: None,
        };
        let sender = Arc::new(Self {
            origin,
            settings,
            state: Mutex::new(State {
                seen: HashMap::new(),
                exceptions: VecDeque::new(),
                lines: VecDeque::new(),
                lines_due: Instant::now(),
                lost_lines: 0,
                exceptions_pace: pace(),
                lines_pace: pace(),
                closing: false,
            }),
            changed: Condvar::new(),
        });
        let worker = Arc::clone(&sender);
        std::thread::Builder::new()
            .name(THREAD.to_owned())
            .spawn(move || {
                // Dropped when the thread ends, whatever ends it.
                let _running = running;
                crate::redact::warm_up();
                if let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    runtime.block_on(worker.run());
                    // A name still being resolved would hold the thread back.
                    runtime.shutdown_background();
                }
            })
            .ok()?;
        let flush = Flush {
            sender: Arc::clone(&sender),
            ended: Mutex::new(ended),
        };

        Some((sender, flush))
    }

    /// Held for a moment, and never while the application's code runs: a `Debug` or a `Drop` may
    /// log, which comes back here.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether this error is queued, and then how many of it were held back since the last one. A
    /// repeat within the window is only counted.
    pub(crate) fn admits(&self, key: &Key) -> Option<u64> {
        let window = self.settings.dedupe;
        let mut state = self.state();
        let seen = &mut state.seen;
        if seen.len() >= REMEMBERED && !seen.contains_key(key) {
            forget(seen, window);
        }
        let known = seen.entry(key.clone()).or_default();
        if known.sent_at.is_some_and(|at| at.elapsed() < window) {
            known.skipped = (known.skipped + 1).min(MAX_SKIPPED);
            return None;
        }
        known.sent_at = Some(Instant::now());

        Some(std::mem::take(&mut known.skipped))
    }

    pub(crate) fn queue_exception(&self, report: Report) {
        let mut state = self.state();
        if state.exceptions.len() < EXCEPTIONS {
            state.exceptions.push_back(Waiting {
                key: report.key.clone(),
                skipped: report.skipped,
                report: Some(report),
                body: String::new(),
            });
            self.changed.notify_one();
        } else {
            state.count_back(&report.key, report.skipped);
        }
    }

    /// Queues a log line, built only when there is room for it.
    pub(crate) fn queue_line(&self, line: impl FnOnce() -> String) {
        let room = self.state().lines.len() < LOG_LINES;
        let line = room.then(line);

        let mut state = self.state();
        match line {
            Some(line) if state.lines.len() < LOG_LINES => {
                if state.lines.is_empty() {
                    state.lines_due = Instant::now() + BATCH_WAIT;
                }
                state.lines.push_back(line);
                // The thread has nothing to learn from the lines in between.
                if state.lines.len() == 1 || state.lines.len() == BATCH {
                    self.changed.notify_one();
                }
            }
            _ => state.lost_lines += 1,
        }
    }

    async fn run(&self) {
        let mut client = None;
        while let Some(batch) = self.next() {
            let answer = self.send(&mut client, &batch).await;
            self.settle(&batch, &answer);
        }
    }

    /// The next batch, waited for. `None` when the application is closing and nothing can leave.
    fn next(&self) -> Option<Batch> {
        let mut state = self.state();
        loop {
            let unread = state.exceptions.iter().position(|waiting| waiting.report.is_some());
            if let Some(waiting) = unread.and_then(|at| state.exceptions.get_mut(at)) {
                let report = waiting.report.take();
                drop(state);
                let mut body = None;
                // The last hold on the application's error may be this one, and its `Drop` may panic.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    body = report
                        .as_ref()
                        .map(|report| report::payload(report, &self.origin).to_string());
                    drop(report);
                }));
                state = self.state();
                // In its place still: this thread alone takes from the queue.
                if let Some(waiting) = unread.and_then(|at| state.exceptions.get_mut(at)) {
                    waiting.body = body.unwrap_or_default();
                }
                continue;
            }

            let now = Instant::now();
            let exceptions_at = (!state.exceptions.is_empty()).then_some(state.exceptions_pace.until);
            let lines_at = (!state.lines.is_empty()).then(|| {
                let full = state.closing || state.lines.len() >= BATCH;
                let ready = if full { now } else { state.lines_due };
                ready.max(state.lines_pace.until)
            });

            if exceptions_at.is_some_and(|at| at <= now)
                && let Some(waiting) = state.exceptions.front()
            {
                return Some(Batch::Exception(waiting.body.clone()));
            }
            if lines_at.is_some_and(|at| at <= now) {
                return Some(state.first_lines());
            }
            if state.closing {
                return None;
            }
            state = match exceptions_at.into_iter().chain(lines_at).min() {
                Some(at) => {
                    let waited = self.changed.wait_timeout(state, at - now);
                    waited.unwrap_or_else(PoisonError::into_inner).0
                }
                None => self.changed.wait(state).unwrap_or_else(PoisonError::into_inner),
            };
        }
    }

    async fn send(&self, client: &mut Option<Client>, batch: &Batch) -> Result<Answer, Failure> {
        let client = match client {
            Some(client) => client,
            None => client.insert(Client::new(&self.settings)?),
        };

        match batch {
            Batch::Exception(body) => client.post(&["ingest"], body.clone()).await,
            Batch::Lines { lines, lost, .. } => {
                let mut lines = lines.clone();
                if *lost > 0 {
                    lines.push(',');
                    lines.push_str(&report::line(
                        "warning",
                        env!("CARGO_CRATE_NAME"),
                        &format!("{lost} log lines may be missing: too many at once, or the server did not take them."),
                        serde_json::Map::new(),
                        &self.origin,
                    ));
                }
                client.post(&["logs"], format!(r#"{{"logs":[{lines}]}}"#)).await
            }
        }
    }

    /// Takes the answer into account, and tells the operator when it is not a good one.
    fn settle(&self, batch: &Batch, answer: &Result<Answer, Failure>) {
        let mut state = self.state();
        let (fate, notice) = match batch {
            Batch::Exception(_) => state.exceptions_pace.read(answer, "exceptions"),
            Batch::Lines { .. } => state.lines_pace.read(answer, "log lines"),
        };
        match (batch, &fate) {
            (_, Fate::Kept) => {}
            (Batch::Exception(_), _) => {
                let sent = state.exceptions.pop_front();
                if let (Fate::Lost, Some(waiting)) = (&fate, sent) {
                    state.count_back(&waiting.key, waiting.skipped);
                }
            }
            (Batch::Lines { count, lost, .. }, _) => {
                state.lines.drain(..*count);
                state.lines_due = Instant::now() + BATCH_WAIT;
                if matches!(fate, Fate::Sent) {
                    state.lost_lines -= lost;
                } else {
                    state.lost_lines += *count as u64;
                }
            }
        }
        drop(state);

        if let Some(notice) = notice {
            tracing::warn!("{notice}");
        }
    }
}

impl State {
    /// The first lines, as many as one call takes.
    fn first_lines(&self) -> Batch {
        let mut size = 0;
        let fits = |line: &&String| {
            size += line.len() + 1;
            size <= BODY
        };
        let count = self.lines.iter().take(BATCH).take_while(fits).count().max(1);
        let lines: Vec<&str> = self.lines.iter().take(count).map(String::as_str).collect();

        Batch::Lines {
            lines: lines.join(","),
            count,
            lost: self.lost_lines,
        }
    }

    /// Counts an error that did not leave after all, so the next one carries it.
    fn count_back(&mut self, key: &Key, skipped: u64) {
        if let Some(known) = self.seen.get_mut(key) {
            known.skipped = (known.skipped + skipped + 1).min(MAX_SKIPPED);
            known.sent_at = None;
        }
    }
}

/// Makes room: the errors out of their window, or the oldest one.
fn forget(seen: &mut HashMap<Key, Seen>, window: Duration) {
    seen.retain(|_, known| known.sent_at.is_some_and(|at| at.elapsed() < window));
    if seen.len() >= REMEMBERED
        && let Some(oldest) = seen
            .iter()
            .min_by_key(|(_, known)| known.sent_at)
            .map(|(key, _)| key.clone())
    {
        seen.remove(&oldest);
    }
}

impl Pace {
    /// What an answer means for the batch, and what the operator is told: a same thing once in
    /// five minutes.
    fn read(&mut self, answer: &Result<Answer, Failure>, what: &str) -> (Fate, Option<String>) {
        let (fate, pause) = match answer {
            Ok(answer) if (200..300).contains(&answer.status) => {
                self.tries = 0;
                return (Fate::Sent, None);
            }
            Ok(answer) if (401..=403).contains(&answer.status) => (Fate::Kept, Some(REFUSED)),
            Ok(answer) if answer.status == 429 => {
                let seconds = answer.retry_after.unwrap_or(60).clamp(1, 300);
                (Fate::Kept, Some(Duration::from_secs(seconds)))
            }
            Ok(answer) if (400..500).contains(&answer.status) => (Fate::Refused, None),
            answer => {
                self.tries += 1;
                let fate = match answer {
                    Err(failure) if failure.timed_out => Fate::Unknown,
                    _ if self.tries >= TRIES => Fate::Lost,
                    _ => Fate::Kept,
                };
                (fate, Some(FAILED))
            }
        };
        let reason = match answer {
            Ok(answer) => format!("HTTP {}", answer.status),
            Err(failure) => failure.to_string(),
        };
        if !matches!(fate, Fate::Kept) {
            self.tries = 0;
        }

        let then = pause.map_or_else(String::new, |pause| {
            self.until = Instant::now() + pause;
            format!(" The next ones wait for {} seconds.", pause.as_secs())
        });
        let notice =
            format!("Quiet Guard did not take the {what}: {reason}.{then} `monitor:test` shows the server's answer.");
        let again = self
            .noticed
            .as_ref()
            .is_some_and(|(said, at)| *said == notice && at.elapsed() < REFUSED);
        if again {
            return (fate, None);
        }
        self.noticed = Some((notice.clone(), Instant::now()));

        (fate, Some(notice))
    }
}

#[cfg(test)]
impl Sender {
    pub(crate) fn poison(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = self.state.lock();
            panic!("on purpose");
        }));
        assert!(self.state.is_poisoned());
    }

    pub(crate) fn remembered(&self) -> usize {
        self.state().seen.len()
    }

    /// How long the exceptions are paused for.
    pub(crate) fn pause(&self) -> Duration {
        self.state()
            .exceptions_pace
            .until
            .saturating_duration_since(Instant::now())
    }

    /// Ends the pauses, as time does.
    pub(crate) fn resume(&self) {
        let mut state = self.state();
        state.exceptions_pace.until = Instant::now();
        state.lines_pace.until = Instant::now();
        self.changed.notify_one();
    }
}
