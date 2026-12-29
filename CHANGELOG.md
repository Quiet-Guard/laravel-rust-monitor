# Changelog

All notable changes to `quiet-guard-laravel`.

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
