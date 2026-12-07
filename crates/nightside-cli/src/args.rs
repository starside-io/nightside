// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A small hand-written argument parser.
//!
//! Each command declares its options as [`Opt`] values. Options are long
//! only (`--name VALUE` or `--name=VALUE`), plus `-h` for help. `--` ends
//! the options; everything after it is positional. Values stay
//! [`OsString`], so paths need not be UTF-8. The parsed options keep their
//! command line order, which `descriptor` uses for options that apply to
//! the carrier or profile named just before them.

use std::ffi::{OsStr, OsString};

use nightside_core::{CarrierKind, ProfileId, RESERVED_SUITE_NAMES, SuiteId};

use crate::error::CliError;

/// One option a command accepts.
#[derive(Clone, Copy, Debug)]
pub struct Opt {
    /// The long name, without the leading `--`.
    pub name: &'static str,
    /// Whether the option takes a value.
    pub value: bool,
    /// Whether the option may be given more than once.
    pub repeat: bool,
}

impl Opt {
    /// An option with a value, given at most once.
    pub const fn value(name: &'static str) -> Self {
        Self {
            name,
            value: true,
            repeat: false,
        }
    }

    /// An option with a value that may be repeated.
    pub const fn many(name: &'static str) -> Self {
        Self {
            name,
            value: true,
            repeat: true,
        }
    }

    /// A flag without a value, given at most once.
    pub const fn flag(name: &'static str) -> Self {
        Self {
            name,
            value: false,
            repeat: false,
        }
    }

    /// A flag without a value that may be repeated.
    pub const fn flags(name: &'static str) -> Self {
        Self {
            name,
            value: false,
            repeat: true,
        }
    }
}

/// A parsed command line.
#[derive(Debug, Default)]
pub struct Parsed {
    /// `--help` or `-h` was given.
    pub help: bool,
    /// Positional arguments, in order.
    pub positionals: Vec<OsString>,
    /// Options in command line order: name and value (`None` for flags).
    pub opts: Vec<(&'static str, Option<OsString>)>,
}

impl Parsed {
    /// The value of a single-valued option.
    pub fn value(&self, name: &str) -> Option<&OsStr> {
        self.opts
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| v.as_deref())
    }

    /// Every value of a repeatable option, in order.
    pub fn values(&self, name: &str) -> Vec<&OsStr> {
        self.opts
            .iter()
            .filter(|(n, _)| *n == name)
            .filter_map(|(_, v)| v.as_deref())
            .collect()
    }

    /// Whether a flag was given.
    pub fn flag(&self, name: &str) -> bool {
        self.opts.iter().any(|(n, _)| *n == name)
    }

    /// The value of a required option.
    pub fn required(&self, name: &str, cmd: &str) -> Result<&OsStr, CliError> {
        self.value(name)
            .ok_or_else(|| usage(cmd, format!("missing required option --{name}")))
    }
}

/// A usage error for `cmd`, pointing at its help.
pub fn usage(cmd: &str, message: impl AsRef<str>) -> CliError {
    CliError::usage(format!(
        "{} (see 'nightside {cmd} --help')",
        message.as_ref()
    ))
}

/// Parses `args` against `opts`.
pub fn parse(cmd: &str, args: &[OsString], opts: &[Opt]) -> Result<Parsed, CliError> {
    let mut parsed = Parsed::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some(text) = arg.to_str() else {
            // Not UTF-8: cannot be an option, so it is a positional.
            parsed.positionals.push(arg.clone());
            continue;
        };
        if text == "--" {
            parsed.positionals.extend(iter.by_ref().cloned());
            break;
        }
        if text == "-h" || text == "--help" {
            parsed.help = true;
            continue;
        }
        if let Some(body) = text.strip_prefix("--") {
            let (name, inline) = match body.split_once('=') {
                Some((name, value)) => (name, Some(OsString::from(value))),
                None => (body, None),
            };
            let Some(opt) = opts.iter().find(|o| o.name == name) else {
                return Err(usage(cmd, format!("unknown option --{name}")));
            };
            if !opt.repeat && parsed.flag(opt.name) {
                return Err(usage(cmd, format!("--{name} given more than once")));
            }
            let value = if opt.value {
                match inline {
                    Some(v) => Some(v),
                    None => Some(
                        iter.next()
                            .cloned()
                            .ok_or_else(|| usage(cmd, format!("--{name} needs a value")))?,
                    ),
                }
            } else {
                if inline.is_some() {
                    return Err(usage(cmd, format!("--{name} takes no value")));
                }
                None
            };
            parsed.opts.push((opt.name, value));
            continue;
        }
        if text.len() > 1 && text.starts_with('-') {
            return Err(usage(cmd, format!("unknown option {text}")));
        }
        parsed.positionals.push(arg.clone());
    }
    Ok(parsed)
}

/// Converts an option value to UTF-8 text.
pub fn text<'a>(cmd: &str, name: &str, value: &'a OsStr) -> Result<&'a str, CliError> {
    value
        .to_str()
        .ok_or_else(|| usage(cmd, format!("--{name} is not valid UTF-8")))
}

/// Parses an unsigned decimal integer option value.
pub fn number(cmd: &str, name: &str, value: &OsStr) -> Result<u64, CliError> {
    let text = text(cmd, name, value)?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(usage(
            cmd,
            format!("--{name} must be a whole number, got '{text}'"),
        ));
    }
    text.parse::<u64>()
        .map_err(|_| usage(cmd, format!("--{name} is too large: '{text}'")))
}

/// Parses lowercase or uppercase hex.
pub fn hex(cmd: &str, name: &str, value: &OsStr) -> Result<Vec<u8>, CliError> {
    let text = text(cmd, name, value)?;
    let bad = || usage(cmd, format!("--{name} must be hex, got '{text}'"));
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let s = core::str::from_utf8(pair).map_err(|_| bad())?;
            u8::from_str_radix(s, 16).map_err(|_| bad())
        })
        .collect()
}

/// Looks up a registry entry by the name `inspect` prints.
fn by_name<T: Copy>(
    cmd: &str,
    opt: &str,
    value: &OsStr,
    all: &[T],
    name: fn(T) -> &'static str,
) -> Result<T, CliError> {
    let text = text(cmd, opt, value)?;
    all.iter()
        .copied()
        .find(|v| name(*v) == text)
        .ok_or_else(|| {
            let names: Vec<_> = all.iter().map(|v| name(*v)).collect();
            usage(
                cmd,
                format!("--{opt} must be one of {}, got '{text}'", names.join(", ")),
            )
        })
}

/// A suite by name. The reserved suite names have no code and are refused.
pub fn suite(cmd: &str, opt: &str, value: &OsStr) -> Result<SuiteId, CliError> {
    if let Some(reserved) = value.to_str().filter(|t| RESERVED_SUITE_NAMES.contains(t)) {
        return Err(usage(
            cmd,
            format!("suite {reserved} is reserved and not supported"),
        ));
    }
    by_name(cmd, opt, value, SuiteId::ALL, SuiteId::name)
}

/// A profile by name.
pub fn profile(cmd: &str, opt: &str, value: &OsStr) -> Result<ProfileId, CliError> {
    by_name(cmd, opt, value, ProfileId::ALL, ProfileId::name)
}

/// A carrier kind by name.
pub fn carrier_kind(cmd: &str, opt: &str, value: &OsStr) -> Result<CarrierKind, CliError> {
    by_name(cmd, opt, value, CarrierKind::ALL, CarrierKind::name)
}

/// Exactly one positional argument.
pub fn one_positional<'a>(
    cmd: &str,
    parsed: &'a Parsed,
    what: &str,
) -> Result<&'a OsStr, CliError> {
    match parsed.positionals.as_slice() {
        [one] => Ok(one),
        [] => Err(usage(cmd, format!("missing {what}"))),
        _ => Err(usage(cmd, "too many arguments")),
    }
}

/// No positional arguments.
pub fn no_positionals(cmd: &str, parsed: &Parsed) -> Result<(), CliError> {
    if parsed.positionals.is_empty() {
        Ok(())
    } else {
        Err(usage(cmd, "too many arguments"))
    }
}

/// Fails with a usage error if more than one of `values` is `-`, which
/// would read standard input twice.
pub fn stdin_once(cmd: &str, values: &[&OsStr]) -> Result<(), CliError> {
    if values.iter().filter(|v| **v == OsStr::new("-")).count() > 1 {
        return Err(usage(cmd, "standard input ('-') can be read only once"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPTS: &[Opt] = &[Opt::value("out"), Opt::many("file"), Opt::flag("full")];

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_values_flags_and_positionals() -> Result<(), CliError> {
        let p = parse(
            "t",
            &os(&[
                "a", "--out", "x", "--file=y", "--file", "z", "--full", "--", "--b",
            ]),
            OPTS,
        )?;
        assert_eq!(p.positionals, os(&["a", "--b"]));
        assert_eq!(p.value("out"), Some(OsStr::new("x")));
        assert_eq!(p.values("file"), vec![OsStr::new("y"), OsStr::new("z")]);
        assert!(p.flag("full"));
        assert!(!p.help);
        Ok(())
    }

    #[test]
    fn dash_is_positional() -> Result<(), CliError> {
        let p = parse("t", &os(&["-"]), OPTS)?;
        assert_eq!(p.positionals, os(&["-"]));
        Ok(())
    }

    #[test]
    fn rejects_bad_input() {
        for args in [
            &["--nope"][..],
            &["-x"],
            &["--out"],
            &["--out", "a", "--out", "b"],
            &["--full=yes"],
            &["--full", "--full"],
        ] {
            let err = parse("t", &os(args), OPTS).err();
            assert!(matches!(err, Some(CliError::Usage(_))), "{args:?}");
        }
    }

    #[test]
    fn numbers_and_hex() {
        assert_eq!(number("t", "n", OsStr::new("42")), Ok(42));
        assert!(number("t", "n", OsStr::new("-1")).is_err());
        assert!(number("t", "n", OsStr::new("+1")).is_err());
        assert!(number("t", "n", OsStr::new("1KiB")).is_err());
        assert!(number("t", "n", OsStr::new("99999999999999999999")).is_err());
        assert_eq!(hex("t", "h", OsStr::new("00ffAB")), Ok(vec![0, 0xff, 0xab]));
        assert!(hex("t", "h", OsStr::new("0")).is_err());
        assert!(hex("t", "h", OsStr::new("zz")).is_err());
        assert!(hex("t", "h", OsStr::new("+f")).is_err());
    }
}
