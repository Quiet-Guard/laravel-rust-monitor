# Changelog

All notable changes to `quiet-guard-laravel`.

## v0.2.0 (unreleased)

The Quiet Guard server must be up to date first: an older one takes the crates for Composer packages.

### Added

- The `monitor:dependencies` command, which sends the crates of your `Cargo.lock` to look for known
  vulnerabilities, and the `lockfile` setting, which puts that file in the binary.

## v0.1.2

The first version on [crates.io](https://crates.io/crates/quiet-guard-laravel).

### Fixed

- A cookie header is masked to its end in a log field when the name of a cookie holds brackets.
- The value of an option that holds a quote is masked whole when nothing quotes the command line.

## v0.1.1

### Fixed

- The secret parameters of an address encoded inside another one are masked.
- The long tokens in the path of an `https` address, such as a reset link, are masked.
- A private key, or a number written in groups, after a sensitive name in a log field is masked whole, as in
  `jwt_secret: -----BEGIN PRIVATE KEY-----`. Only its first word was.
- The value of an option is masked whole in a command line that is itself quoted, and what follows the command stays.

## v0.1.0

First version, for Laravel Rust 0.7.

### Added

- Exceptions: every error the framework reports, with its file and line, the route pattern or the
  name of the command, job or task, and its stack trace when the application turns
  `capture_backtraces` on. Repeats are counted, not sent.
- Log lines, off by default, from `MONITOR_LOG_LEVEL` up.
- `quiet_guard_laravel::heartbeat("slug")`.
- The `monitor:test` command.
- Personal data and credentials are masked before a report is queued.
- Reports wait in memory while the server refuses them or does not answer, and leave afterwards.
