# Quiet Guard for Laravel Rust

Reports the exceptions, the log lines, the heartbeats and the vulnerable crates of a
[Laravel Rust](https://github.com/laravel/rust-framework) application to Quiet Guard.

It follows Laravel Rust 0.7, a beta: a new minor version of the framework may need a new version of
this package.

## Installation

```shell
cargo add quiet-guard-laravel
```

Register the provider in `src/app.rs`:

```rust
use laravel::Application;
use quiet_guard_laravel::MonitorServiceProvider;

Application::configure().with_providers(|providers| {
    providers.add(MonitorServiceProvider);
});
```

Put the project's key in the `.env`, then check the connection:

```dotenv
MONITOR_KEY=lm_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

```shell
cargo run -- monitor:test
```

The command prints what the server answered, and fails when the exception was not kept.

## Settings

| Variable | Default | |
| --- | --- | --- |
| `MONITOR_KEY` | | The project's API key. Without one, nothing is sent. |
| `MONITOR_URL` | `https://quietguard.dev` | Only for another server. |
| `MONITOR_ENABLED` | `true` | |
| `MONITOR_ENVIRONMENTS` | `production,staging` | The values of `APP_ENV` that report. |
| `MONITOR_RELEASE` | | Shown with each report. |
| `MONITOR_TIMEOUT` | `3` | Seconds one call may take, 30 at most. |
| `MONITOR_DEDUPE_SECONDS` | `60` | How long a repeated error is counted instead of sent. `0` sends every one. |
| `MONITOR_LOGS_ENABLED` | `false` | |
| `MONITOR_LOG_LEVEL` | `warning` | The lowest level of the log lines sent. |

A value that cannot be read counts as its default: a mistake here does not stop your application.

## What is sent

**Exceptions.** Every error the framework reports: the server failures (`5xx`) of a request, the
panics, the failed commands and scheduled tasks, what you pass to `laravel::report`, and the final
failure of a queued job (the framework only logs the attempts it retries). With each: the type of
the error, its message and causes, the file and line of the `?` that raised it, the environment, the
release, the time, and the HTTP method and route pattern (`/orders/{order}`) or the name of the
command, job or task. An error that has no file is filed under the route, command, job or task, or
under a hash of its message.

A scheduled task whose name has several words is told by the first one and a hash (`curl 9f2c41ab`),
since a program is named after its command line. Give it a name of one word to keep it readable:
`schedule.shell("...").name("backup")`.

Never the address, the query, the headers, the body, the user nor the IP address of a request.

**Log lines**, when `MONITOR_LOGS_ENABLED=true`: the level, the target, the message and the fields.
The framework's own record of an error is left out, since the exception is sent already, and so is
its line for each request, which holds the address.

**Before anything is queued**, emails, phone numbers, IBANs, card and French social security numbers,
tokens, private keys and the passwords of addresses are replaced by `[redacted:email]` and the like,
and the value of a log field named after a secret (`password`, `token`, `api_key`, `cookie`...) by
`[scrubbed]`, as is the value given to such a name inside a field, or in the parameters of an address
anywhere, one written inside another address included. So are the parts of the path of an
`http` or `https` address that hold a token of 40 characters or more, such as the one of a reset link.
Paths lose the directories of your machine.

This is done by shape and by name. A name or a street address in a message is not recognised, nor is
every secret of a command line: `--password x` is masked, `--header='Authorization: Bearer x'` and
`-d '{"password":"x"}'` are not, and the error of a program that did not start holds them. A text
too long to be sent loses the word that the cut falls in, so that half a token never leaves; a long
text with neither a blank nor a quote, such as base64, loses everything. The start of a card number or
an IBAN written in groups can stay when the cut falls in it and most of what precedes it was masked.

**Stack traces** are not sent by default. To have them, 60 frames at most, call
`errors.capture_backtraces(true)` in your `with_errors`, and set `debug = "line-tables-only"` under
`[profile.release]`, without which a release build knows neither files nor lines. The framework then
walks the stack of each server failure, and the first report loads the program's debug symbols:
measured on a small application, 50 MB of memory that stay in use, 30 to 140 ms during which another
failing request may wait, and with 64 requests failing at once, 6 ms for each instead of 1.

## Heartbeats

```rust
async fn send_invoices() -> laravel::Result<()> {
    // ...
    let _ = quiet_guard_laravel::heartbeat("send-invoices").await;
    Ok(())
}
```

The first ping creates the heartbeat; give it an expected period in the dashboard to be alerted.

## Vulnerable crates

A binary does not name its crates, so put your `Cargo.lock` in it when it is compiled, in `src/app.rs`:

```rust,ignore
use laravel::Application;

Application::configure().with_config(|config, _env| {
    if let Some(monitor) = config.get_mut::<quiet_guard_laravel::Settings>() {
        monitor.lockfile = Some(include_str!("../Cargo.lock"));
    }
});
```

The path starts from the file it is written in: in a workspace, the lockfile is one or more directories
further up. Then run this at each deployment, with the binary that you deploy:

```shell
./target/release/example-app monitor:dependencies
```

It sends the name and version of each crate of [crates.io](https://crates.io) in the lockfile. Quiet Guard
compares them every day with the advisories of [OSV.dev](https://osv.dev), a service run by Google that
gathers RustSec's and GitHub's, and alerts you when one matches. The command runs in any environment, and
fails when the list was not accepted.

Never sent: your own crates, and those of a git repository or of a private registry. One exception: when Cargo
replaces crates.io with a mirror (`replace-with`), the lockfile says that every crate comes from crates.io, so a
private crate held by that mirror is sent too.

A lockfile names more than your binary holds: the crates of your tests, and those of other systems. And
an advisory says that a crate has a flaw, not that your code calls it.

## What it costs your application

- Reports wait in memory, 100 exceptions and 1,000 log lines at most, and a thread of their own sends
  them. A request never waits for Quiet Guard. When a queue is full, what comes next is dropped and
  counted.
- When the application ends, a server on its signal as well as a one-off command, it waits for the
  last reports, 2.5 seconds at most in all. `std::process::exit` and a `kill -9` do not wait.
- Each call opens its own connection: repeats are counted, so calls are rare.
- After an HTTP 401, 402 or 403, nothing is sent for 5 minutes; after a 429, for as long as the
  server asks, 5 minutes at most; after a 5xx or no answer, for 30 seconds. Reports wait in the queue
  meanwhile, and leave afterwards. A running server or worker says so in its log, once in 5 minutes
  for a same reason.
- A report is dropped after three failures, when the server refuses it for what it holds (a 422), or
  when no answer came in time: the server may have it, so it is not sent twice.
- Repeats of an error are counted, and its next report carries the count. What still waits when the
  process ends during a pause is lost, and so are the counts.

## License

MIT
