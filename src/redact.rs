//! Masks personal data and credentials before anything is queued.
//!
//! By the shape of the value everywhere, as `ValueRedactor` does in the PHP clients, and by the
//! name of the field for log fields, as `Scrubber` does. The `regex` crate has no lookaround, so
//! a pattern here takes the byte on either side of the shape and only the group `m` is replaced.

use std::sync::LazyLock;

use base64::Engine as _;
use regex::bytes::{Captures, Regex};

/// What replaces a value hidden because of the name of its field.
pub(crate) const SCRUBBED: &str = "[scrubbed]";

/// How many times a percent-encoded text is decoded: an address passed as a parameter of another
/// one is encoded twice.
const MAX_DECODINGS: usize = 3;

/// What a `&` decoded from `%26` reads as: it belongs to the value, a written one separates two.
const ENCODED_AMPERSAND: u8 = 0;

/// The names whose values never leave, matched as substrings (`scrub` in the Laravel SDK).
const SENSITIVE_NAMES: [&str; 18] = [
    "password",
    "passphrase",
    "token",
    "signature",
    "secret",
    "authorization",
    "cookie",
    "php_auth_pw",
    "api_key",
    "access_token",
    "referer",
    "referrer",
    "x_forwarded_for",
    "x_real_ip",
    "cf_connecting_ip",
    "true_client_ip",
    "x_client_ip",
    "forwarded",
];

struct Shape {
    label: &'static str,
    /// The group `m` is masked; a group `keep` before it stays readable.
    pattern: Regex,
    confirm: fn(&[u8]) -> bool,
}

/// One replacement in a text: from, to, and what is written there.
type Edit = (usize, usize, Vec<u8>);

fn pattern(source: &str) -> Regex {
    // `(?-u)`: the shapes are ASCII and a decoded text may not be UTF-8.
    Regex::new(&format!("(?-u){source}")).expect("a constant pattern, compiled by the tests")
}

fn shape(label: &'static str, source: &str) -> Shape {
    confirmed(label, source, |_| true)
}

fn confirmed(label: &'static str, source: &str, confirm: fn(&[u8]) -> bool) -> Shape {
    Shape {
        label,
        pattern: pattern(source),
        confirm,
    }
}

/// The stamped tokens. They come before the password of an address, so that a token written as a
/// password keeps its own label, and before the personal shapes, whose digits bite into a token.
static TOKENS: LazyLock<Vec<Shape>> = LazyLock::new(|| {
    vec![
        confirmed(
            "jwt",
            r"(?:\A|[^A-Za-z0-9_\-])(?P<m>eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*)",
            opens_on_a_json_header,
        ),
        shape(
            "stripe",
            r"(?:\A|[^A-Za-z0-9_])(?P<m>(?:(?:sk|rk)_(?:live|test)|whsec)_[A-Za-z0-9]{8,})",
        ),
        shape(
            "aws",
            r"(?:\A|[^A-Za-z0-9/+])(?P<m>(?:AKIA|ASIA)[A-Z0-9]{16})(?:[^A-Za-z0-9]|\z)",
        ),
        shape("aws_secret", AWS_SECRET),
        shape(
            "github",
            r"(?:\A|[^A-Za-z0-9_])(?P<m>gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
        ),
        shape(
            "gitlab",
            r"(?:\A|[^A-Za-z0-9_])(?P<m>gl(?:pat|rt|dt|oas|ptt|ffct|imt|agent|cbt|soat)-[A-Za-z0-9_\-]{20,})",
        ),
        shape(
            "slack",
            r"(?P<keep>https:(?:\\?/){2}hooks\.slack\.com\\?/services\\?/)(?P<m>[A-Za-z0-9]+\\?/[A-Za-z0-9]+\\?/[A-Za-z0-9]+)",
        ),
        shape(
            "slack",
            r"(?:\A|[^A-Za-z0-9_])(?P<m>(?:xox[abeprs]|xapp)-[A-Za-z0-9\-]{10,})",
        ),
        shape(
            "app_key",
            r"(?:\A|[^A-Za-z0-9+/])(?P<m>base64:(?:[A-Za-z0-9+]|\\?/){43}=)(?:[^A-Za-z0-9+/=]|\z)",
        ),
        shape(
            "project_key",
            r"(?:\A|[^A-Za-z0-9_])(?P<m>lm_[A-Za-z0-9]{40})(?:[^A-Za-z0-9]|\z)",
        ),
        shape(
            "aws_presigned",
            r"(?:\A|[^A-Za-z0-9])(?P<keep>(?i:X-Amz-Signature)=)(?P<m>[0-9a-fA-F]{64})(?:[^0-9a-fA-F]|\z)",
        ),
    ]
});

/// Forty base64 characters look like any hash: masked only close after a key id or its own name.
const AWS_SECRET: &str = concat!(
    r"(?i)(?P<keep>\[redacted:aws\](?:[^\n]{0,79}?[^\nA-Za-z0-9/+])??|",
    r"aws_secret(?:_access)?_key[^\n]{0,79}?[^\nA-Za-z0-9/+])",
    r"(?P<m>[A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|\z)",
);

static AWS_SECRET_AGAIN: LazyLock<Shape> = LazyLock::new(|| shape("aws_secret", AWS_SECRET));

/// The personal shapes read before the card numbers.
static PERSONAL: LazyLock<Vec<Shape>> = LazyLock::new(|| {
    vec![
        shape("email", r"(?P<m>[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})"),
        confirmed(
            "iban",
            r"(?:\A|[^A-Za-z0-9])(?P<m>[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)(?:[^A-Za-z0-9]|\z)",
            passes_mod_97,
        ),
        confirmed(
            "nir",
            r"(?:\A|[^0-9])(?P<m>[12][0-9]{2}(?:0[1-9]|1[0-2]|[2-9][0-9])(?:[0-9]{2}|2[ABab])[0-9]{8})(?:[^0-9]|\z)",
            passes_nir_key,
        ),
    ]
});

/// The French numbering plan only: a bare run of ten digits is an order reference.
static PHONE: LazyLock<Shape> = LazyLock::new(|| {
    shape(
        "phone",
        r"(?:\A|[^0-9+])(?P<m>(?:\+33[ .\-]?|0)[1-9](?:[ .\-]?[0-9]{2}){4})(?:[^0-9]|\z)",
    )
});

static KEY_BLOCK: LazyLock<Regex> = LazyLock::new(|| pattern(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"));
static KEY_BLOCK_END: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"\A-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"));
static DIGIT_GROUPS: LazyLock<Regex> = LazyLock::new(|| pattern(r"[0-9]+(?:[ \-][0-9]+)*"));

/// `scheme://`, then the user, then the password up to the last `@` that a host and a delimiter
/// follow. The password may hold a `/`, unless what opens it is a port (`host:8080/users/a@b.fr`).
static SCHEME: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?i)(?:\A|[^a-z0-9+.\-])(?P<m>[a-z][a-z0-9+.\-]{0,31}:(?:\\?/){2})"));
static USERS: LazyLock<[Regex; 2]> = LazyLock::new(|| {
    [
        pattern(r"(?i)\A\[redacted:[a-z_]+\]:"),
        pattern(r#"\A[^\s/:"'\\]{0,256}:"#),
    ]
});
static PORT: LazyLock<Regex> = LazyLock::new(|| pattern(r"\A[0-9]+/"));
static PASSWORD: LazyLock<Regex> = LazyLock::new(|| pattern(&password(r#"[^\s"'?\\]"#)));
static PASSWORD_AFTER_A_PORT: LazyLock<Regex> = LazyLock::new(|| pattern(&password(r#"[^\s"'?/\\]"#)));
static LEADING_MASK: LazyLock<Regex> = LazyLock::new(|| pattern(r"\A\[redacted:[^\]\[\n]*\]"));
static NAMED_PAIR: LazyLock<Regex> = LazyLock::new(|| pattern(r"&[^\s&=@/]*="));

fn password(class: &str) -> String {
    format!(
        r#"\A(?P<m>{class}{{1,256}})@(?P<host>[A-Za-z0-9._\-\[\]]{{1,253}}(?::[0-9]{{1,5}})?)(?:[\s/?\#&"'),;>`\x00]|%[0-9A-Fa-f]{{2}}|\.(?:\s|\z)|\\/|\z)"#
    )
}

/// A name about to be given a value inside a text: a query string, JSON, or a struct printed with `Debug`.
static NAME: LazyLock<regex::Regex> =
    LazyLock::new(|| named_pattern(r#"(?P<name>[A-Za-z0-9_\-]+)\\*["'\]]?\s*(?::=|=>|={1,3}|:)\s*"#));

/// The value that follows it, when it is a string, a word or a number.
static VALUE: LazyLock<regex::Regex> = LazyLock::new(|| {
    named_pattern(
        r#"\A(?:(?i:bearer|basic|token)\s+)?(?:b?\\*"(?:[^"\\]|\\(?s:.)?)*(?:"|\z)|'(?:[^'\\]|\\(?s:.)?)*'?|(?:\[redacted:[a-z_]+\]|[^\s&,;)}\]"'])+)"#,
    )
});

/// The value that follows it, when brackets hold it: a list, or `Some(Secret("x"))`.
static OPENING: LazyLock<regex::Regex> = LazyLock::new(|| named_pattern(r"\A(?:[\w:<>]*[(\[]|[\w:<>]* ?\{)"));

/// A parameter of an address.
static PARAMETER: LazyLock<regex::Regex> =
    LazyLock::new(|| named_pattern(r"[?&;#](?P<name>[A-Za-z0-9_.\-\[\]%]{1,64})(?P<sign>=)"));

/// The same with its separator or its `=` encoded, as in an address inside another one.
static ENCODED_PARAMETER: LazyLock<regex::Regex> = LazyLock::new(|| {
    named_pattern(
        r"(?:[?&;#]|%(?:25)*(?:3[Ff]|26|23|3[Bb]))(?P<name>[A-Za-z0-9_.\-\[\]%]{1,64}?)(?P<sign>=|%(?:25)*3[Dd])",
    )
});
static ENCODED_SEPARATOR: LazyLock<regex::Regex> = LazyLock::new(|| named_pattern(r"%(?:25)*(?:3[Ff]|26|23|3[Bb])"));
static VALUE_STOP: LazyLock<regex::Regex> =
    LazyLock::new(|| named_pattern(r#"(?P<plain>[&\s"'<>\#])|%(?:25)*(?:26|23)"#));

/// The path of a web address, its parts, and what a token is made of.
static WEB_PATH: LazyLock<regex::Regex> =
    LazyLock::new(|| named_pattern(r#"(?P<host>(?i:https?)://[^\s/?\#"'<>\\]+)(?P<path>/[^\s?\#"'<>\\]*)"#));
static SEGMENT: LazyLock<regex::Regex> = LazyLock::new(|| named_pattern(r"[^/,;]+"));
static INNER_MASK: LazyLock<regex::Regex> = LazyLock::new(|| named_pattern(r"\[redacted:(?:phone|card|nir)\]"));
static TOKEN_RUN: LazyLock<regex::Regex> = LazyLock::new(|| named_pattern(r"[A-Za-z0-9_\-]{40,}"));
static PLAIN_RUN: LazyLock<regex::Regex> = LazyLock::new(|| named_pattern(r"[A-Za-z0-9]{40}"));

static ASSIGNMENT: LazyLock<regex::Regex> = LazyLock::new(|| named_pattern(r"\A(?::=|=>|={1,3}|:)\s"));

/// How a shell writes an apostrophe in single quotes, in a line that may be quoted itself.
static APOSTROPHE: LazyLock<Regex> = LazyLock::new(|| pattern(r#"\A'(?:\\+''|\\*"'\\*"')"#));

/// An option of a command line, `--name=value`, `--name value` or `"--name","value"`.
static OPTION: LazyLock<regex::Regex> = LazyLock::new(|| {
    named_pattern(r#"\B--?(?P<name>[A-Za-z0-9][A-Za-z0-9_.\-]*)(?P<after>=|\\*['"]?\s+|\\*['"],\s*)"#)
});

fn named_pattern(source: &str) -> regex::Regex {
    regex::Regex::new(source).expect("a constant pattern, compiled by the tests")
}

/// Compiles every pattern, so that the first error of a process does not pay for it.
pub(crate) fn warm_up() {
    let _ = redact("%40 -----BEGIN PRIVATE KEY----- a://b:c@d 1");
    let _ = scrub_options(&scrub_paths(&scrub_query(&scrub_pairs(
        "https://a/b?token%3D1%26 --token 1",
    ))));
}

/// Masks every recognised value of a text.
pub(crate) fn redact(text: &str) -> String {
    // The masks are ASCII and replace whole shapes, so nothing is lost here.
    String::from_utf8_lossy(&layer(text.as_bytes().to_vec(), None, 0, None).0).into_owned()
}

/// Whether a field of this name is hidden whatever its value.
pub(crate) fn is_sensitive(name: &str) -> bool {
    let name = name.to_lowercase().replace('-', "_");
    let compact = name.replace('_', "");

    SENSITIVE_NAMES
        .iter()
        .any(|needle| name.contains(needle) || compact.contains(&needle.replace('_', "")))
}

/// Masks what follows each name found, as far as `length` says, 0 to leave it. A value left alone is
/// read in its turn, since an address holds its parameters, and each value once: a hostile text
/// costs its length.
fn scrub(text: &str, names: &regex::Regex, length: impl Fn(&regex::Captures<'_>, &str) -> usize) -> String {
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for found in names.captures_iter(text) {
        let end = found.get(0).map_or(0, |all| all.end());
        // Inside a value already masked.
        if end < copied {
            continue;
        }
        let (before, after) = text.split_at_checked(end).unwrap_or((text, ""));
        let length = length(&found, after);
        if length > 0 {
            out.push_str(before.get(copied..).unwrap_or_default());
            out.push_str(SCRUBBED);
            copied = end + length;
        }
    }
    out.push_str(text.get(copied..).unwrap_or_default());

    out
}

/// Masks the values a text gives to sensitive names.
pub(crate) fn scrub_pairs(text: &str) -> String {
    scrub(text, &NAME, |found, after| {
        let name = &found["name"];
        if is_sensitive(name) {
            value_length(name, after)
        } else {
            0
        }
    })
}

/// Masks the secret parameters of the addresses in a message: an HTTP client writes the whole
/// address in its errors.
pub(crate) fn scrub_query(text: &str) -> String {
    scrub_parameters(&scrub_parameters(text, &PARAMETER), &ENCODED_PARAMETER)
}

fn scrub_parameters(text: &str, names: &regex::Regex) -> String {
    scrub(text, names, |found, after| {
        let name = &found["name"];
        // What the name took of the address before it does not count in a name compared whole.
        let start = ENCODED_SEPARATOR.find_iter(name).last().map_or(0, |found| found.end());
        let whole = name.get(start..).unwrap_or_default().to_lowercase();
        if !is_sensitive(name) && !["sig", "hash", "_hash"].contains(&whole.as_str()) {
            return 0;
        }
        // An `&` encoded as many times as the `=` or less ends the value. One encoded more is part
        // of it.
        let sign = found["sign"].len();
        VALUE_STOP
            .captures_iter(after)
            .find_map(|stop| {
                let whole = stop.get(0)?;
                (stop.name("plain").is_some() || (sign > 1 && whole.len() <= sign)).then(|| whole.start())
            })
            .unwrap_or(after.len())
    })
}

/// Masks the parts of a web address's path that hold a token, as in the link that resets a password.
pub(crate) fn scrub_paths(text: &str) -> String {
    let part = |part: &regex::Captures<'_>| {
        if holds_a_token(&part[0]) {
            SCRUBBED.to_owned()
        } else {
            part[0].to_owned()
        }
    };
    let address =
        |found: &regex::Captures<'_>| format!("{}{}", &found["host"], SEGMENT.replace_all(&found["path"], part));

    WEB_PATH.replace_all(text, address).into_owned()
}

/// Forty letters or digits in a row, or forty characters of URL-safe Base64, which a title in small
/// letters is not. The digits of a token may have been masked as a phone number.
fn holds_a_token(part: &str) -> bool {
    let part = INNER_MASK.replace_all(part, "00000000000000000000");

    TOKEN_RUN.find_iter(&part).any(|run| {
        let has = |kind: fn(&u8) -> bool| run.as_str().as_bytes().iter().any(kind);
        PLAIN_RUN.is_match(run.as_str())
            || (has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase) && has(u8::is_ascii_digit))
    })
}

/// Masks the secret options of a command line: it names the scheduled task that runs it, and the
/// error of a program that did not start holds it.
pub(crate) fn scrub_options(text: &str) -> String {
    // A quote that nothing opened before the option closes no line.
    let first = ['\'', '"'].map(|quote| text.find(quote).unwrap_or(text.len()));
    scrub(text, &OPTION, |found, after| {
        let start = found.get(0).map_or(0, |all| all.start());
        let quote = text.as_bytes().get(..start).and_then(<[u8]>::last).copied();
        let assigned = &found["after"] == "=";
        // `--no-password --token x`: the first has no value. That of `--token => x` is left to
        // `scrub_pairs`.
        let next_option =
            !assigned && (after.trim_start_matches(['\\', '\'', '"']).starts_with("--") || ASSIGNMENT.is_match(after));
        if !is_sensitive(&found["name"]) || next_option {
            return 0;
        }
        match quote {
            Some(quote @ (b'"' | b'\'')) if assigned => quoted_length(after.as_bytes(), quote),
            _ => word_length(after.as_bytes(), first.map(|first| first < start)),
        }
    })
}

/// The length of the value of an option quoted whole, `"--password=two words"`.
fn quoted_length(text: &[u8], quote: u8) -> usize {
    let mut at = 0;
    while let Some(byte) = text.get(at) {
        if *byte != quote || (at > 0 && text.get(at - 1) == Some(&b'\\')) {
            at += 1;
            continue;
        }
        let rest = text.get(at..).unwrap_or_default();
        match APOSTROPHE.find(rest) {
            Some(apostrophe) if quote == b'\'' => at += apostrophe.len(),
            _ => return at,
        }
    }

    text.len()
}

/// The length of the word of a command line that starts a text. The line may be quoted itself, after
/// a single or a double quote, or be a list written as JSON.
fn word_length(text: &[u8], [single, double]: [bool; 2]) -> usize {
    // The quotes that do not close the line, such as the word's own: `'`, `"` and `\"`.
    let mut opened = [!single, !double, !double];
    // Whether the word has a single quote of its own.
    let mut own = false;
    let is_quoted = matches!(text.iter().find(|byte| **byte != b'\\'), Some(b'"' | b'\''));
    let mut at = 0;
    loop {
        let rest = text.get(at..).unwrap_or_default();
        let slashes = rest.iter().take_while(|byte| **byte == b'\\').count();
        let quote = at + slashes;
        match text.get(quote) {
            None => return text.len(),
            Some(mark @ (b'"' | b'\'')) if slashes == 0 || *mark == b'"' => {
                let kind = if *mark == b'\'' { 0 } else { (1 + slashes).min(2) };
                let known = opened.get_mut(kind).is_some_and(|known| std::mem::replace(known, true));
                // It closes the quoted line.
                if at > 0 && !known && ends_an_argument(text, quote + 1) {
                    return at;
                }
                own |= kind == 0;
                at = (closing_quote(text, quote, slashes) + 1).min(text.len());
                if is_quoted && ends_an_argument(text, at) {
                    return at;
                }
            }
            // The `\'` of `'it'\''s me'`, escaped once more in a quoted line.
            Some(b'\'') if own => at = quote + 1,
            Some(char) if slashes > 0 => at = quote + if slashes % 2 == 1 { width(*char) } else { 0 },
            Some(char) if char.is_ascii_whitespace() => return at,
            Some(char) => at += width(*char),
        }
    }
}

/// Where the quote opened at `open`, after so many slashes, is closed, or the end of the text. One
/// after more slashes is inside.
fn closing_quote(text: &[u8], open: usize, slashes: usize) -> usize {
    let mark = text.get(open);
    let mut run = 0_usize;
    for (at, byte) in text.iter().enumerate().skip(open + 1) {
        if Some(byte) == mark
            && (*byte == b'\'' || (slashes == 0 && run.is_multiple_of(2)) || (slashes > 0 && run <= slashes))
        {
            return at;
        }
        run = if *byte == b'\\' { run + 1 } else { 0 };
    }

    text.len()
}

/// The length of the character that opens on this byte: a mask ends between two characters.
fn width(byte: u8) -> usize {
    match byte {
        0xF0.. => 4,
        0xE0.. => 3,
        0xC0.. => 2,
        _ => 1,
    }
}

/// Whether what follows a quote shows that an argument ends there.
fn ends_an_argument(text: &[u8], at: usize) -> bool {
    match text.get(at) {
        None => true,
        Some(b':') => text.get(at + 1).is_none_or(u8::is_ascii_whitespace),
        Some(byte) => byte.is_ascii_whitespace() || b",;)]}`".contains(byte),
    }
}

/// How far the value of a name goes. What is read here is masked, so it is read once.
fn value_length(name: &str, text: &str) -> usize {
    // The bracket of a mask holds no list.
    let is_list = |opening: &regex::Match<'_>| {
        let bracket = text.get(opening.end().saturating_sub(1)..);
        !bracket.is_some_and(|bracket| bracket.starts_with("[redacted:"))
    };
    if let Some(opening) = OPENING.find(text).filter(is_list) {
        let end = bracketed_length(text, opening.end());
        let rest = text.get(end..).unwrap_or_default();
        // A cookie may have brackets in its name: `filters[a]=1; session=x`.
        let is_whole = rest.is_empty() || rest.starts_with(|char: char| char.is_whitespace() || ",)}]".contains(char));
        if is_whole || !is_header_line(name, text) {
            return end + rest.find(ends_a_word).unwrap_or(rest.len());
        }
    }
    if is_header_line(name, text) {
        return text.find('\n').unwrap_or(text.len());
    }

    VALUE.find(text).map_or(0, |value| value.end())
}

/// Whether a header is written with its value, made of several words up to the end of the line:
/// `Bearer x`, `a=b; c=d`.
fn is_header_line(name: &str, text: &str) -> bool {
    let name = name.to_lowercase().replace('_', "-");
    let starts = |with: &str| {
        text.get(..with.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(with))
    };

    !text.starts_with(['"', '\'', '\\'])
        && match name.as_str() {
            "cookie" | "set-cookie" => true,
            // Also what a counter is called.
            "forwarded" => ["for=", "by=", "host=", "proto="].into_iter().any(starts),
            _ => name.ends_with("authorization") || name.starts_with("x-forwarded-"),
        }
}

/// What `VALUE` does not take in a word.
fn ends_a_word(char: char) -> bool {
    char.is_whitespace() || "&,;)}]\"'".contains(char)
}

/// The length of a value whose bracket opens just before `from`, to the one that closes it, or to
/// the end of a text that was cut. A bracket in a string does not count.
fn bracketed_length(text: &str, from: usize) -> usize {
    let bytes = text.as_bytes();
    let open = from
        .checked_sub(1)
        .and_then(|at| bytes.get(at))
        .copied()
        .unwrap_or(b'(');
    let close = match open {
        b'(' => b')',
        b'[' => b']',
        _ => b'}',
    };
    let (mut depth, mut quoted, mut escaped) = (1_usize, false, false);
    for (at, byte) in bytes.iter().enumerate().skip(from) {
        match *byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            byte if quoted || (byte != open && byte != close) => {}
            byte if byte == open => depth += 1,
            _ if depth > 1 => depth -= 1,
            _ => return at + 1,
        }
    }

    text.len()
}

/// Where each byte of a decoded text came from; `None` for a byte that a mask wrote.
type Origins = Option<Vec<Option<usize>>>;

/// One level of decoding: the credentials as written, then the text decoded, then the personal
/// shapes. That order is the PHP one, and its reasons are there: decoding first would read the
/// end of an escaped password as an email, and the personal shapes first would cut a token.
fn layer(mut text: Vec<u8>, mut origins: Origins, depth: usize, parent: Option<&[u8]>) -> (Vec<u8>, Origins) {
    let mut run = |text: &mut Vec<u8>, edits: Vec<Edit>| {
        if !edits.is_empty() {
            if let Some(origins) = &mut origins {
                *origins = splice(origins, &edits, |written| vec![None; written.len()]);
            }
            *text = splice(text, &edits, <[u8]>::to_vec);
        }
    };

    let edits = key_blocks(&text);
    run(&mut text, edits);
    for shape in TOKENS.iter() {
        let edits = matches(&text, shape);
        run(&mut text, edits);
    }
    let edits = passwords(&text, depth, parent);
    run(&mut text, edits);
    if depth < MAX_DECODINGS && hides_a_separator(&text) {
        let edits = decoded(&text, depth);
        run(&mut text, edits);
    }
    for shape in PERSONAL.iter() {
        let edits = matches(&text, shape);
        run(&mut text, edits);
    }
    let edits = cards(&text);
    run(&mut text, edits);
    let edits = matches(&text, &PHONE);
    run(&mut text, edits);
    // The masks written since have brought a secret closer to its key id.
    let edits = matches(&text, &AWS_SECRET_AGAIN);
    run(&mut text, edits);

    (text, origins)
}

fn splice<T: Clone>(source: &[T], edits: &[Edit], write: impl Fn(&[u8]) -> Vec<T>) -> Vec<T> {
    let mut out = Vec::with_capacity(source.len());
    let mut cursor = 0;
    for (start, end, written) in edits {
        out.extend_from_slice(source.get(cursor..*start).unwrap_or_default());
        out.extend(write(written));
        cursor = *end;
    }
    out.extend_from_slice(source.get(cursor..).unwrap_or_default());
    out
}

fn mask(label: &str) -> Vec<u8> {
    format!("[redacted:{label}]").into_bytes()
}

/// The next match whose group `m` starts at or after `from`. The search opens one byte earlier,
/// for the byte that the pattern reads before the shape.
fn next<'t>(pattern: &Regex, text: &'t [u8], from: usize) -> Option<(Captures<'t>, usize, usize)> {
    let mut at = from.saturating_sub(1);
    while at <= text.len() {
        let found = pattern.captures_at(text, at)?;
        let (start, end) = found.name("m").map(|m| (m.start(), m.end()))?;
        if start >= from {
            return Some((found, start, end));
        }
        at += 1;
    }
    None
}

fn matches(text: &[u8], shape: &Shape) -> Vec<Edit> {
    let mut edits = Vec::new();
    let mut at = 0;
    while let Some((_, start, end)) = next(&shape.pattern, text, at) {
        if text.get(start..end).is_some_and(shape.confirm) {
            edits.push((start, end, mask(shape.label)));
        }
        at = end;
    }
    edits
}

/// From the BEGIN line to the END line, or to the end of a text that was cut before it.
fn key_blocks(text: &[u8]) -> Vec<Edit> {
    let mut edits = Vec::new();
    let mut at = 0;
    while let Some(begin) = KEY_BLOCK.find_at(text, at) {
        let body = begin.end();
        let rest = text.get(body..).unwrap_or_default();
        let close = rest
            .windows(9)
            .position(|window| window == b"-----END ")
            .unwrap_or(rest.len());
        let marker = KEY_BLOCK_END
            .find(rest.get(close..).unwrap_or_default())
            .map_or(0, |marker| marker.end());
        at = body + close + marker;
        edits.push((begin.start(), at, mask("private_key")));
    }
    edits
}

/// The password of a `user:password@host` in an address of any scheme.
fn passwords(text: &[u8], depth: usize, parent: Option<&[u8]>) -> Vec<Edit> {
    let mut edits = Vec::new();
    let mut at = 0;
    while let Some((_, scheme, after_scheme)) = next(&SCHEME, text, at) {
        let Some((start, mut end, host)) = password_at(text, after_scheme) else {
            // No other address opens inside a scheme.
            at = after_scheme;
            continue;
        };

        // An address that stopped on a `&` while an `@` still follows before the next blank: the
        // password may run to it, and in doubt it does.
        if text.get(host) == Some(&b'&') {
            let rest = text.get(host..).unwrap_or_default();
            let blank = rest.iter().position(|byte| b" \t\n\r\"'?\\".contains(byte));
            let rest = rest.get(..blank.unwrap_or(rest.len())).unwrap_or_default();
            if let Some(last) = rest.iter().rposition(|byte| *byte == b'@') {
                end = host + last;
            }
        }
        let password = text.get(start..end).unwrap_or_default();

        // A password that opens on a mask and runs past it has crossed into the next address.
        if let Some(lead) = LEADING_MASK.find(password) {
            at = start + lead.end();
            if lead.end() == password.len() {
                at = end + 1;
            }
            continue;
        }

        // Decoded, a `&name=` may be the parameter that follows the address, not its password.
        if depth > 0
            && !password.starts_with(b"[redacted:")
            && let Some(parent) = parent
            && let Some(pair) = NAMED_PAIR.find(password)
        {
            let head = text.get(scheme..start + pair.start()).unwrap_or_default();
            if !contains(parent, head) {
                let inner = passwords(head, depth, Some(parent));
                if !inner.is_empty() {
                    edits.extend(
                        inner
                            .into_iter()
                            .map(|(from, to, mask)| (scheme + from, scheme + to, mask)),
                    );
                    at = start + pair.start();
                    continue;
                }
            }
        }

        if !password.starts_with(b"[redacted:") {
            edits.push((start, end, mask("password")));
        }
        at = end + 1;
    }
    edits
}

/// The password that follows a scheme: where it starts, where it ends, and where the host does.
fn password_at(text: &[u8], after_scheme: usize) -> Option<(usize, usize, usize)> {
    let rest = text.get(after_scheme..)?;
    USERS.iter().find_map(|user| {
        let user = user.find(rest)?.end();
        let rest = rest.get(user..)?;
        let password = if PORT.is_match(rest) {
            &PASSWORD_AFTER_A_PORT
        } else {
            &PASSWORD
        };
        let found = password.captures(rest)?;
        let start = after_scheme + user;
        Some((start, start + found.name("m")?.end(), start + found.name("host")?.end()))
    })
}

fn contains(text: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || text.windows(needle.len()).any(|window| window == needle)
}

/// Card numbers: a run of digit groups that passes Luhn, whole or in the layout of a card.
fn cards(text: &[u8]) -> Vec<Edit> {
    let mut edits = Vec::new();
    for run in DIGIT_GROUPS.find_iter(text) {
        let mut groups = Vec::new();
        let mut at = run.start();
        for group in run.as_bytes().split(|byte| !byte.is_ascii_digit()) {
            groups.push((at, group));
            at += group.len() + 1;
        }
        let digits: Vec<u8> = groups.iter().flat_map(|(_, group)| group.iter().copied()).collect();
        if passes_luhn(&digits) {
            edits.push((run.start(), run.end(), mask("card")));
            continue;
        }
        if digits.len() < 13 {
            continue;
        }

        let mut from = 0;
        while let Some((start, first)) = groups.get(from) {
            let mut best = None;
            if first.len() == 4 || (13..=19).contains(&first.len()) {
                let mut digits = Vec::new();
                let mut sizes = Vec::new();
                for (to, (at, group)) in groups.iter().enumerate().skip(from) {
                    digits.extend_from_slice(group);
                    sizes.push(group.len());
                    if digits.len() > 19 {
                        break;
                    }
                    if laid_out_as_a_card(&sizes) && passes_luhn(&digits) {
                        best = Some((to, at + group.len()));
                    }
                }
            }
            if let Some((to, end)) = best {
                edits.push((*start, end, mask("card")));
                from = to;
            }
            from += 1;
        }
    }
    edits
}

fn laid_out_as_a_card(sizes: &[usize]) -> bool {
    match sizes {
        [whole] => (13..=19).contains(whole),
        [4, 6, 5] | [4, 6, 4] => true,
        [fours @ .., last] => (1..=4).contains(last) && fours.iter().all(|size| *size == 4),
        [] => false,
    }
}

fn hex(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).and_then(|digit| u8::try_from(digit).ok())
}

/// The byte written as `%XX` at this place.
fn escaped(text: &[u8], at: usize) -> Option<u8> {
    match text.get(at..at + 3) {
        Some([b'%', high, low]) => Some(hex(*high)? * 16 + hex(*low)?),
        _ => None,
    }
}

/// Whether an escape hides something else than a letter or a digit, which nothing encodes.
fn hides_a_separator(text: &[u8]) -> bool {
    (0..text.len()).any(|at| escaped(text, at).is_some_and(|byte| !byte.is_ascii_alphanumeric()))
}

/// The shapes that only the decoded text shows, masked in the text as it was written: every byte
/// that belongs to none of them keeps its spelling.
fn decoded(text: &[u8], depth: usize) -> Vec<Edit> {
    let mut plain = Vec::with_capacity(text.len());
    let mut written = Vec::with_capacity(text.len() + 1);
    let mut at = 0;
    while let Some(byte) = text.get(at) {
        written.push(at);
        if let Some(byte) = escaped(text, at) {
            plain.push(if byte == b'&' { ENCODED_AMPERSAND } else { byte });
            at += 3;
        } else {
            plain.push(*byte);
            at += 1;
        }
    }
    written.push(text.len());

    let length = plain.len();
    let origins = Some((0..length).map(Some).collect());
    let (masked, origins) = layer(plain, origins, depth + 1, Some(text));
    let place = |index: usize| written.get(index).copied().unwrap_or(text.len());

    let mut edits = Vec::new();
    let mut expected = 0;
    let mut inserted = Vec::new();
    let ends = std::iter::once((&0, Some(length)));
    for (byte, origin) in masked.iter().zip(origins.unwrap_or_default()).chain(ends) {
        let Some(origin) = origin else {
            inserted.push(*byte);
            continue;
        };
        if origin != expected || !inserted.is_empty() {
            edits.push((place(expected), place(origin), std::mem::take(&mut inserted)));
        }
        expected = origin + 1;
    }
    edits
}

fn opens_on_a_json_header(token: &[u8]) -> bool {
    let header = token.split(|byte| *byte == b'.').next().unwrap_or_default();

    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .ok()
        .and_then(|json| serde_json::from_slice::<serde_json::Value>(&json).ok())
        .is_some_and(|json| json.is_object())
}

fn passes_luhn(digits: &[u8]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(index, digit)| {
            let digit = u32::from(digit.wrapping_sub(b'0'));
            match (index % 2, digit) {
                (1, 5..) => digit * 2 - 9,
                (1, _) => digit * 2,
                _ => digit,
            }
        })
        .sum();

    (13..=19).contains(&digits.len()) && sum.is_multiple_of(10)
}

/// The remainder by 97 of a number written in decimal.
fn mod_97(digits: impl Iterator<Item = u32>) -> u32 {
    digits.fold(0, |rest, value| (rest * if value > 9 { 100 } else { 10 } + value) % 97)
}

fn passes_mod_97(iban: &[u8]) -> bool {
    let iban: Vec<u8> = iban.iter().copied().filter(|byte| *byte != b' ').collect();
    let (country, national) = iban.split_at(4.min(iban.len()));
    let values = national
        .iter()
        .chain(country)
        .filter_map(|byte| char::from(*byte).to_digit(36));

    (15..=34).contains(&iban.len()) && mod_97(values) == 1
}

/// The key of a French social security number, Corsica read as the official rule has it.
fn passes_nir_key(nir: &[u8]) -> bool {
    let digits = String::from_utf8_lossy(nir)
        .to_uppercase()
        .replace("2A", "19")
        .replace("2B", "18");
    let digits: Vec<u32> = digits.chars().filter_map(|digit| digit.to_digit(10)).collect();
    let (body, key) = digits.split_at(13.min(digits.len()));

    match key {
        [tens, units] => 97 - mod_97(body.iter().copied()) == tens * 10 + units,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cases of the PHP client's own test (tests/Unit/ValueRedactorTest.php in the repository).
    #[test]
    fn a_shape_is_masked_wherever_it_sits() {
        let project_key = format!("key lm_{} refused", "a1B2".repeat(10));
        // Built here: the push protection of GitHub refuses even an invented key written whole.
        let stripe = format!("Stripe refused sk_live_{}", "a1B2".repeat(6));
        let slack = format!(
            "posting to https://hooks.slack.com/services/T00000000/B00000000/{} failed",
            "X".repeat(24)
        );
        let presigned = format!("https://b.s3/k?partNumber=3&X-Amz-Signature={}&x=1", "a1".repeat(32));
        let encoded_pair = format!("?c=AKIAABCDEFGHIJKLMNOP%3A{}", "a".repeat(40));
        let cases = [
            (
                "Utilisateur jean.dupont@exemple.fr introuvable",
                "Utilisateur [redacted:email] introuvable",
            ),
            (
                "Virement vers FR7630006000011234567890189",
                "Virement vers [redacted:iban]",
            ),
            ("GB82WEST12345698765432", "[redacted:iban]"),
            ("Carte 5555 5555 5555 4444", "Carte [redacted:card]"),
            (
                "card 4111 1111 1111 1111 12/27 cvc 123",
                "card [redacted:card] 12/27 cvc 123",
            ),
            ("amex 3782 822463 10005 ok", "amex [redacted:card] ok"),
            ("06 12 34 56 78 4111 1111 1111 1111", "[redacted:phone] [redacted:card]"),
            ("Appeler le +33 6 12 34 56 78", "Appeler le [redacted:phone]"),
            ("Assuré 180127511600128", "Assuré [redacted:nir]"),
            (&stripe, "Stripe refused [redacted:stripe]"),
            ("whsec_abcdefghijklmnopqrstuvwxyz0123", "[redacted:stripe]"),
            (
                "AKIAIOSFODNN7EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "[redacted:aws] [redacted:aws_secret]",
            ),
            (
                "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "AWS_SECRET_ACCESS_KEY=[redacted:aws_secret]",
            ),
            ("ghp_0612345678abcdefghijklmnopqrstuvwxyz1234", "[redacted:github]"),
            ("glrt-abcdefghijklmnopqrstuv", "[redacted:gitlab]"),
            ("xoxb-1234567890-abcdefghij", "[redacted:slack]"),
            (
                &slack,
                "posting to https://hooks.slack.com/services/[redacted:slack] failed",
            ),
            (
                "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-def_ghi",
                "Bearer [redacted:jwt]",
            ),
            (
                "APP_KEY=base64:MFz4Gm8dKkqfU4m3xW2m8Xq3Z1nD9yQvC7hJ2tR5sL0=",
                "APP_KEY=[redacted:app_key]",
            ),
            (&project_key, "key [redacted:project_key] refused"),
            (
                &presigned,
                "https://b.s3/k?partNumber=3&X-Amz-Signature=[redacted:aws_presigned]&x=1",
            ),
            (
                "before\n-----BEGIN RSA PRIVATE KEY-----\nMIIE\nabc\n-----END RSA PRIVATE KEY-----\nafter",
                "before\n[redacted:private_key]\nafter",
            ),
            ("-----BEGIN PRIVATE KEY-----\nMIIE truncated", "[redacted:private_key]"),
            // The password of an address, up to its last `@`.
            (
                "Connection to redis://u:hunter2@cache.internal:6379 failed",
                "Connection to redis://u:[redacted:password]@cache.internal:6379 failed",
            ),
            (
                "mysql://root:p@ssw0rd@db.internal/app",
                "mysql://root:[redacted:password]@db.internal/app",
            ),
            (
                "redis://:aB3/xYz9+Qw==@cache:6379",
                "redis://:[redacted:password]@cache:6379",
            ),
            (
                r"redis:\/\/default:S3cretPw@redis:6379\/0",
                r"redis:\/\/default:[redacted:password]@redis:6379\/0",
            ),
            (
                "REDIS=redis://default:sk_live_51HxAbCdEfGhIjKlMn@a:6379,redis://default:pw2secret@b:6379",
                "REDIS=redis://default:[redacted:stripe]@a:6379,redis://default:[redacted:password]@b:6379",
            ),
            (
                "to redis://default:Xy@9&k=Q7rT2@cache.internal:6379~x",
                "to redis://default:[redacted:password]@cache.internal:6379~x",
            ),
            // Percent-encoded, up to three times, the rest kept as written.
            (
                "https://shop.test/s?b=1&email=a%40x.fr&a=caf%C3%A9&c=%7E",
                "https://shop.test/s?b=1&email=[redacted:email]&a=caf%C3%A9&c=%7E",
            ),
            ("?email=jeanne%252540example.fr", "?email=[redacted:email]"),
            (&encoded_pair, "?c=[redacted:aws]%3A[redacted:aws_secret]"),
            (
                "?n=redis%3A%2F%2Fu%3Apw%40h&e=a%40b.fr",
                "?n=redis%3A%2F%2Fu%3A[redacted:password]%40h&e=[redacted:email]",
            ),
        ];

        for (input, expected) in cases {
            assert_eq!(redact(input), expected);
            assert_eq!(redact(expected), expected, "a second pass changes nothing");
        }
    }

    #[test]
    fn what_only_looks_like_a_shape_is_left_alone() {
        let glued = format!("film_{}", "a1B2".repeat(10));
        let hash = format!("sha256={}", "ab".repeat(32));

        for input in [
            "",
            "Commande 1234567890123456 introuvable",
            "/var/www/app/Services/Billing.php:4242",
            "Timestamp 1755792000",
            "Référence XX1234567890123456789",
            "Assuré 180127511600199",
            "refs 12 34 56 78 90 12 34 56 78 91",
            "commit 3f2a9c1e7b4d5a6f8c0e1d2b3a4c5d6e7f8a9b0c",
            "id 550e8400-e29b-41d4-a716-446655440000",
            "Stripe is great, github_pat is short, eyJ. no, xoxb-1 and glpat-x",
            "AKIA1234567890ABCDEFG",
            "base64:MFz4Gm8dKkqfU4m3xW2m8Xq3Z1nD9yQvC7hJ2tR5sL0x",
            "pk_live_4eC39HqLyjWDarjtT1zdp7dc",
            "eyJ_____.eyJzdWIiOiIxIn0.sig",
            "user:pass@host",
            "https://deploy:@hooks.test/notify",
            "https://x.test/users/@alex",
            "hash wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY alone",
            "https://shop.test/search?q=caf%C3%A9%20cr%C3%A8me&page=2&sort=-created_at",
            "100% sûr, 50%off, %ZZ et %4",
            "?email=jeanne%25252540example.fr",
            &glued,
            &hash,
        ] {
            assert_eq!(redact(input), input);
        }
    }

    #[test]
    fn a_hostile_text_is_read_in_bounded_time() {
        for text in ["redis://u:aa@!", "1 ", "%41/", "a@", "eyJ", "-----BEGIN PRIVATE KEY"] {
            let started = std::time::Instant::now();
            redact(&text.repeat(12_000 / text.len()));
            // A debug build, on a busy machine.
            assert!(started.elapsed().as_secs() < 3, "{text}: {:?}", started.elapsed());
        }
    }

    #[test]
    fn a_sensitive_name_hides_its_value() {
        for name in [
            "password",
            "user_password",
            "Api-Key",
            "apiKey",
            "X-Forwarded-For",
            "stripe_secret",
            "authToken",
        ] {
            assert!(is_sensitive(name), "{name}");
        }
        for name in ["user", "path", "keyboard", "status"] {
            assert!(!is_sensitive(name), "{name}");
        }
        assert_eq!(
            scrub_pairs(r#"Login { user: "ann", password: "a \"b\" c", token: Some("t"), page: 2 }"#),
            r#"Login { user: "ann", password: [scrubbed], token: [scrubbed], page: 2 }"#
        );
        assert_eq!(scrub_pairs("a=1&api_key=k9&b=2"), "a=1&api_key=[scrubbed]&b=2");
        assert_eq!(
            scrub_pairs(r#"{"authorization": "Bearer x y"}"#),
            r#"{"authorization": [scrubbed]}"#
        );
    }

    #[test]
    fn a_secret_parameter_is_masked_wherever_its_address_is_written() {
        for (text, expected) in [
            (
                "https://api.test/v1?api_key=abc123",
                "https://api.test/v1?api_key=[scrubbed]",
            ),
            (
                "get https://api.test/v1?page=2&access_token=abc123&b=1: refused",
                "get https://api.test/v1?page=2&access_token=[scrubbed]&b=1: refused",
            ),
        ] {
            assert_eq!(scrub_pairs(text), expected);
            assert_eq!(scrub_query(text), expected);
        }
        for text in [
            "https://app.test/cb#access_token=abc123",
            "https://cdn.test/a.png?SIG=abc123",
            "https://a.test/login?redirect=https://api.test/cb?token=abc123",
            "https://a.test/?a=1;api_key=abc123",
            "https://a.test/?a=1&amp;api_key=abc123",
            "https://app.test/verify/7?hash=abc123",
            "https://app.test/verify/7?_hash=abc123",
        ] {
            let masked = scrub_query(text);
            assert!(
                masked.ends_with("=[scrubbed]") && !masked.contains("abc123"),
                "{masked}"
            );
        }
        assert_eq!(scrub_query("/a?hashes=2&signal=1"), "/a?hashes=2&signal=1");
        assert_eq!(scrub_pairs("error: password=hunter2"), "error: password=[scrubbed]");
        // A message is a sentence: only the parameters of its addresses are read by name.
        assert_eq!(
            scrub_query("invalid token: unexpected end"),
            "invalid token: unexpected end"
        );
    }

    #[test]
    fn a_secret_is_masked_to_the_end_of_its_value() {
        for (text, expected) in [
            // A header has several words, and goes to the end of its line.
            (
                "Authorization: Bearer opaque\nHost: a.test",
                "Authorization: [scrubbed]\nHost: a.test",
            ),
            ("Set-Cookie: sid=opaque; theme=opaque", "Set-Cookie: [scrubbed]"),
            ("X-Forwarded-For: 192.0.2.7, 192.0.2.8", "X-Forwarded-For: [scrubbed]"),
            ("Forwarded: for=192.0.2.7; by=a, for=192.0.2.8", "Forwarded: [scrubbed]"),
            // Not headers, whatever they contain.
            ("cookie_consent: true, page: 2", "cookie_consent: [scrubbed], page: 2"),
            ("forwarded: 3, queued: 4", "forwarded: [scrubbed], queued: 4"),
            (
                "X-Auth-Token: Bearer opaque, page: 2",
                "X-Auth-Token: [scrubbed], page: 2",
            ),
            ("token=basic opaque&page=2", "token=[scrubbed]&page=2"),
            // The other ways to give a value.
            (
                "['password' => 'a b', 'page' => 2]",
                "['password' => [scrubbed], 'page' => 2]",
            ),
            ("password := opaque", "password := [scrubbed]"),
            ("password == opaque", "password == [scrubbed]"),
            (
                r#"password: Secret<String>("a b"), page: 2"#,
                "password: [scrubbed], page: 2",
            ),
            (
                r#"{"cookie": "a=1; b=2", "page": 2}"#,
                r#"{"cookie": [scrubbed], "page": 2}"#,
            ),
            // Brackets, whatever they hold, a bracket in a string included.
            (
                r#"Login { password: Some(Secret("a) \" b")), page: 2 }"#,
                "Login { password: [scrubbed], page: 2 }",
            ),
            ("password: [104, 117, 110], page: 2", "password: [scrubbed], page: 2"),
            (
                r#"token: Token { value: "a b", kind: K { n: 1 } }, page: 2"#,
                "token: [scrubbed], page: 2",
            ),
            (r#"token: Bytes(b"a b"), page: 2"#, "token: [scrubbed], page: 2"),
            (r#"token: b"a b", page: 2"#, "token: [scrubbed], page: 2"),
            ("token: \"a\\\nb\", page: 2", "token: [scrubbed], page: 2"),
            ("token: \"a b\\", "token: [scrubbed]"),
            ("password=(a)b&page=2", "password=[scrubbed]&page=2"),
            // Cut before it closes.
            (r#"secrets: {"a": "b", "c": "d"#, "secrets: [scrubbed]"),
        ] {
            assert_eq!(scrub_pairs(text), expected);
        }
    }

    #[test]
    fn a_secret_option_is_masked_in_a_command_line() {
        for (text, expected) in [
            ("prog --password=opaque -v", "prog --password=[scrubbed] -v"),
            ("prog -v --api-key  'a b' x", "prog -v --api-key  [scrubbed] x"),
            (r#"prog --token=a"b c"d x"#, "prog --token=[scrubbed] x"),
            (r#"prog "--token=a \" b" x"#, r#"prog "--token=[scrubbed]" x"#),
            // As the framework writes the arguments of a program that did not start.
            (
                "`prog '--no-token' '--token' 'opaque' 'x'`: not found",
                "`prog '--no-token' '--token' [scrubbed] 'x'`: not found",
            ),
            ("prog --no-token --token opaque", "prog --no-token --token [scrubbed]"),
            // A sentence, and a name that is only the end of a word.
            ("the auto-token expired", "the auto-token expired"),
        ] {
            assert_eq!(scrub_options(text), expected);
        }
    }

    #[test]
    fn a_long_chain_of_names_is_read_once() {
        let started = std::time::Instant::now();
        let _ = scrub_pairs(&"a=".repeat(32 * 1024));
        let _ = scrub_query(&"&a=".repeat(20 * 1024));
        for hostile in [
            "token=(",
            "token=(\"",
            "token={)",
            "token=()",
            "cookie=",
            "cookie=a\n",
            "token: ",
        ] {
            let hostile = hostile.repeat(64 * 1024 / hostile.len());
            let _ = scrub_pairs(&hostile);
            let _ = scrub_query(&hostile);
        }
        for hostile in [
            "--token ",
            "--token='",
            " '--token=",
            "--token=\"\\",
            "?token=",
            ";token=a?",
            "%3Ftoken%3D",
            "%3Ftoken%3D%2526",
            "?token%3D%26",
            "%3Fa%3D",
            "%26token%3Da",
            "--token \\\"",
            "https://a/",
        ] {
            let hostile = hostile.repeat(64 * 1024 / hostile.len());
            let _ = scrub_options(&hostile);
            let _ = scrub_query(&hostile);
            let _ = scrub_paths(&hostile);
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }
}
