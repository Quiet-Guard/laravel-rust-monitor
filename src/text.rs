//! Texts and paths made ready to leave: bounded, masked, and without a directory of this machine.

use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

use crate::redact::{redact, scrub_options, scrub_query};

/// How much of a formatted value is read. An error can hold a whole response body.
const READ: usize = 64 * 1024;

/// How far past the limit a text is read: the masks are shorter than what they hide.
const SLACK: usize = 4096;

const TRUNCATED: &str = "… [truncated]";

/// Formats a value and keeps its beginning only.
pub(crate) fn bounded(value: impl fmt::Display) -> String {
    struct Bounded {
        kept: String,
        full: bool,
    }

    impl fmt::Write for Bounded {
        // Always `Ok`: a `Display` of the application may not expect a refusal.
        fn write_str(&mut self, text: &str) -> fmt::Result {
            let room = READ.saturating_sub(self.kept.len());
            if !self.full && text.len() <= room {
                self.kept.push_str(text);
            } else if !self.full {
                let end = (0..=room).rev().find(|end| text.is_char_boundary(*end));
                self.kept.push_str(text.get(..end.unwrap_or(0)).unwrap_or_default());
                self.full = true;
            }
            Ok(())
        }
    }

    let mut out = Bounded {
        kept: String::new(),
        full: false,
    };
    let _ = write!(out, "{value}");
    if out.full {
        drop_last_word(&mut out.kept);
        // Apart from the last word, whose shape the mark would hide.
        out.kept.push(' ');
        out.kept.push_str(TRUNCATED);
    }
    out.kept
}

/// Takes away the word that a cut falls in, back to the last blank: half a secret has no longer the
/// shape that masks it. Compact JSON has no blank for long: it is cut at a quote, which no secret
/// masked by its shape holds.
/// shortcut: half of a number written in groups stays, when what comes before it is mostly masks.
fn drop_last_word(text: &mut String) {
    let mut end = text.rfind(char::is_whitespace).unwrap_or(0);
    if text.len() - end > SLACK {
        end = text.rfind('"').unwrap_or(0).max(end);
    }
    text.truncate(end);
}

/// The beginning of a text, at most `limit` characters, the marker of the cut included.
pub(crate) fn cut(text: &str, limit: usize) -> String {
    if text.chars().nth(limit).is_none() {
        return text.to_owned();
    }
    let kept = text.chars().take(limit.saturating_sub(TRUNCATED.chars().count()));

    kept.chain(TRUNCATED.chars()).take(limit).collect()
}

/// Where the application lives, to be taken out of what leaves.
#[derive(Clone, Debug, Default)]
pub(crate) struct Places {
    base: String,
    home: String,
}

impl Places {
    pub(crate) fn new(base: &Path, home: Option<PathBuf>) -> Self {
        let written = |path: PathBuf| {
            path.to_string_lossy()
                .replace('\\', "/")
                .trim_end_matches('/')
                .to_owned()
        };

        Self {
            base: std::path::absolute(base).map(written).unwrap_or_default(),
            home: home.map(written).unwrap_or_default(),
        }
    }

    /// A text ready to leave: shortened, masked, then cut to the limit.
    pub(crate) fn clean(&self, text: &str, limit: usize) -> String {
        let mut clean = text.to_owned();
        let over = text.char_indices().nth(limit + SLACK).map(|(end, _)| end);
        if let Some(end) = over {
            clean.truncate(end);
            drop_last_word(&mut clean);
        }
        for (directory, written) in [(&self.base, "."), (&self.home, "~")] {
            // A root directory would take every slash away.
            if directory.len() > 1 {
                clean = clean.replace(directory.as_str(), written);
            }
        }
        clean = scrub_options(&scrub_query(&redact(&clean)));
        if over.is_some() {
            clean.push_str(TRUNCATED);
        }

        cut(&clean, limit)
    }

    /// A source file as the project knows it, always behind a `/`: without one the server keeps the
    /// name alone, and two `mod.rs` are one file. A dependency goes under `/vendor/`, which the
    /// dashboard folds.
    pub(crate) fn file(&self, file: &str, dependency: bool) -> String {
        let file = file.replace('\\', "/");
        let after = |marker: &str| file.split_once(marker).map(|(_, path)| path);
        let crate_of = |path: &str| {
            path.split_once('/')
                .map_or_else(|| path.to_owned(), |(_, path)| path.to_owned())
        };

        let path = if let Some(path) = after("/registry/src/") {
            format!("vendor/{}", crate_of(path))
        } else if let Some(path) = after("/git/checkouts/") {
            format!("vendor/{path}")
        } else if let Some(path) =
            after("/library/").filter(|_| file.starts_with("/rustc/") || file.contains("/rustlib/"))
        {
            format!("vendor/rust/library/{path}")
        } else if let Some(path) = self.in_base(&file) {
            path.to_owned()
        } else if file.starts_with('/') || file.contains(":/") {
            // Another directory of this machine: a crate given by its path, most often.
            file.rsplit_once("/src/")
                .map(|(_, path)| format!("src/{path}"))
                .or_else(|| file.rsplit_once('/').map(|(_, name)| name.to_owned()))
                .unwrap_or_default()
        } else {
            let relative = file.trim_start_matches("../").trim_start_matches("./");
            if dependency || names_a_version(relative) {
                format!("vendor/{relative}")
            } else {
                relative.to_owned()
            }
        };

        cut(&format!("/{path}"), 1024)
    }

    fn in_base<'f>(&self, file: &'f str) -> Option<&'f str> {
        (!self.base.is_empty())
            .then(|| file.strip_prefix(&self.base)?.strip_prefix('/'))
            .flatten()
    }
}

/// Whether a path opens on a crate and its version, `serde-1.0.2/src/de.rs`.
fn names_a_version(path: &str) -> bool {
    path.split('/')
        .next()
        .and_then(|first| first.rsplit_once('-'))
        .is_some_and(|(_, version)| version.starts_with(|char: char| char.is_ascii_digit()) && version.contains('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places() -> Places {
        Places::new(Path::new("/home/ann/shop"), Some(PathBuf::from("/home/ann")))
    }

    #[test]
    fn a_file_is_named_from_the_project_and_never_from_the_machine() {
        for (file, expected) in [
            ("src/routes/web.rs", "/src/routes/web.rs"),
            ("./src/a.rs", "/src/a.rs"),
            ("/home/ann/shop/src/routes/web.rs", "/src/routes/web.rs"),
            ("/home/ann/other/src/lib.rs", "/src/lib.rs"),
            ("/home/ann/script.rs", "/script.rs"),
            (r"C:\Users\ann\other\src\lib.rs", "/src/lib.rs"),
            ("../../billing/src/lib.rs", "/billing/src/lib.rs"),
            (
                "/home/ann/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde-1.0.2/src/de.rs",
                "/vendor/serde-1.0.2/src/de.rs",
            ),
            (
                r"C:\Users\ann\.cargo\registry\src\index.crates.io-19\serde-1.0.2\src\de.rs",
                "/vendor/serde-1.0.2/src/de.rs",
            ),
            (
                "/home/ann/.cargo/git/checkouts/pay-1a2b/3c4d/src/lib.rs",
                "/vendor/pay-1a2b/3c4d/src/lib.rs",
            ),
            ("serde-1.0.2/src/de.rs", "/vendor/serde-1.0.2/src/de.rs"),
            (
                "/rustc/abcdef/library/core/src/option.rs",
                "/vendor/rust/library/core/src/option.rs",
            ),
            ("", "/"),
        ] {
            assert_eq!(places().file(file, false), expected, "{file}");
        }
        assert_eq!(
            places().file("library/std/src/rt.rs", true),
            "/vendor/library/std/src/rt.rs"
        );
        assert_eq!(places().file(&"é/".repeat(2000), false).chars().count(), 1024);
    }

    #[test]
    fn a_text_is_cut_on_characters_and_after_its_masks() {
        assert_eq!(places().clean("éé", 2), "éé");

        let cut = places().clean(&"é ".repeat(10_000), 8192);
        assert_eq!(cut.chars().count(), 8192);
        assert!(cut.ends_with("… [truncated]"));
        assert_eq!(places().clean(&"é".repeat(20_000), 8192), "… [truncated]");

        // The limit falls inside the address: half of it would be no shape any more.
        let split = places().clean(&format!("{} jeanne.martin@example.fr end", "x".repeat(80)), 90);
        assert!(!split.contains("jeanne"), "{split}");
        assert!(split.chars().count() <= 90 && split.ends_with("[truncated]"));

        let glued = places().clean(&format!("{} sk_live_{}", "x".repeat(80), "a".repeat(9000)), 90);
        assert!(!glued.contains("sk_live"), "{glued}");
    }

    #[test]
    fn a_text_loses_the_directories_of_the_machine() {
        assert_eq!(
            places().clean(
                "open /home/ann/shop/storage/a.txt and /home/ann/.env: no such file",
                200
            ),
            "open ./storage/a.txt and ~/.env: no such file"
        );
        assert_eq!(Places::new(Path::new("/"), None).clean("/var/log/a", 200), "/var/log/a");
    }

    #[test]
    fn a_text_loses_the_secrets_of_its_addresses() {
        assert_eq!(
            places().clean("error sending request for url (https://a.test/v1?api_key=opaque)", 200),
            "error sending request for url (https://a.test/v1?api_key=[scrubbed]"
        );
    }

    #[test]
    fn a_huge_value_is_read_at_its_beginning_only() {
        assert_eq!(bounded("é".repeat(READ / 2)).len(), READ);
        assert_eq!(bounded("é ".repeat(READ)).len(), READ / 3 * 3 + TRUNCATED.len());
        assert_eq!(
            bounded(format_args!("a {}€{}", "b".repeat(READ - 3), "c")),
            "a … [truncated]"
        );
    }

    #[test]
    fn a_long_text_without_a_blank_keeps_its_beginning() {
        let json = format!(r#"{{"password":"opaque","list":[{}]}}"#, r#""abc","#.repeat(4000));
        for limit in [500, 8192] {
            let shown = places().clean(&json, limit);
            assert!(shown.ends_with(TRUNCATED) && shown.chars().count() == limit, "{shown}");
        }
        // The cut falls in the password, then on the quote that closes it.
        for length in READ - 5..READ + 5 {
            let secret = format!(
                r#"{{"id":"1","password":"{}","n":1{}"#,
                "z".repeat(length - 24),
                "0".repeat(9000)
            );
            let shown = places().clean(&crate::redact::scrub_pairs(&bounded(&secret)), 500);
            assert!(!shown.contains("zz"), "{shown}");
        }
    }

    #[test]
    fn the_mark_of_a_cut_does_not_hide_the_shape_before_it() {
        let secret = format!(
            "password=\"{}\" redis://default:opaque@cache:6379",
            "x ".repeat(READ / 2 - 40)
        );
        let shown = places().clean(
            &crate::redact::scrub_pairs(&bounded(format!("{secret} {}", "y".repeat(99)))),
            500,
        );
        assert!(shown.contains("cache") && !shown.contains("opaque"), "{shown}");
    }

    #[test]
    fn a_secret_is_never_cut_in_two_before_it_is_masked() {
        let token = format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.{}", "s".repeat(2336));
        assert_eq!(places().clean(&token, 500), "[redacted:jwt]");
        // A mask brings what the cut falls in within the limit.
        let long = format!("{token}{}", "s".repeat(500 + SLACK - 14 - token.len()));
        assert_eq!(
            places().clean(&format!("{long} jeanne.martin@example.fr"), 500),
            "[redacted:jwt]… [truncated]"
        );

        let quoted = format!("password=\"{}\"", "sss ".repeat(600));
        let key = format!(
            "-----BEGIN PRIVATE KEY-----\n{}-----END PRIVATE KEY-----",
            "ssss\n".repeat(600)
        );
        // Wherever the cuts fall in it: past the limit, and past what is formatted at all.
        for end in [500 + SLACK, READ] {
            for into in [1, 5, 30, 60, 700, 2000] {
                let before = "x ".repeat((end - into) / 2);
                for secret in [&token, &quoted, &key] {
                    let shown = places().clean(&crate::redact::scrub_pairs(&bounded(format!("{before}{secret}"))), 500);
                    assert!(!shown.contains("sss"), "{shown}");
                    // Most of what comes before it is masked, which brings it within the limit.
                    let shrunk = format!("password=\"{before}\" {secret}");
                    let shown = places().clean(&crate::redact::scrub_pairs(&bounded(shrunk)), 500);
                    assert!(!shown.contains("sss"), "{shown}");
                }
            }
        }
    }
}
