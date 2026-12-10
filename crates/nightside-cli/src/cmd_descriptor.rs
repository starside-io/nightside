// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `nightside descriptor`: builds a descriptor from the key file's public
//! halves and the options, signs it, verifies the result and writes it.

use std::ffi::{OsStr, OsString};

use nightside_core::{
    Carrier, CarrierKind, Descriptor, IdMap, Limits, ProfileId, ProfileRules, Profiles, Recipient,
    Sha256, SuiteId, UnsignedDescriptor, WIRE_VERSION,
};

use crate::args::{self, Opt, usage};
use crate::entropy::entropy;
use crate::error::CliError;
use crate::files::{Mode, key_path, write_output};
use crate::keyfile::{KeyFile, LAUNCH_SUITES};
use crate::{Io, write_out};

const CMD: &str = "descriptor";

pub(crate) const HELP: &str = "\
Usage: nightside descriptor --out FILE [--key KEYFILE] --carrier KIND=ADDR...
         --limit-compact BYTES --limit-message BYTES --accept TYPE...
         --profile NAME... [options]
       nightside descriptor --print-dns DESCRIPTOR

Build a descriptor from the public keys in the key file, sign it with the
owner keys, verify the result and write the signed descriptor to FILE ('-'
for standard output). FILE is never overwritten.

Required:
  --out FILE             Where to write the descriptor
  --carrier KIND=ADDR    Add a carrier of KIND (http, onion, dns, relay) with
                         its first address. Repeat for more carriers. A dns
                         carrier (ADDR is its zone) needs an http or onion
                         carrier too, where the owner reads its messages
  --limit-compact BYTES  Largest compact envelope the drop takes, in bytes
  --limit-message BYTES  Largest message the drop takes, in bytes
  --accept TYPE          A message type the owner takes, such as tip/v1.
                         Repeat for more
  --profile NAME         A profile the drop offers (tip, secret, contact,
                         file, report, hook, agent). Repeat for more

Options:
  --key KEYFILE          Key file (default: the key file 'init' writes)
  --suite NAME           A suite to offer, in order of preference
                         (mlkem1024-p384, xwing). Repeat for more. Default:
                         mlkem1024-p384, then xwing
  --carrier-addr ADDR    Add an address to the carrier given just before
  --carrier-max BYTES    Largest message the carrier given just before takes
  --profile-ttl SECONDS  ttl for the profile given just before
  --profile-archive      Set archive for the profile given just before,
                         which must be tip: no other profile may archive
  --form SHA256          Hash of the form bundle the drop serves, 64 hex digits

The DNS record of a name address:
  --print-dns DESCRIPTOR Verify the signed descriptor DESCRIPTOR ('-' for
                         standard input) and print, on standard output, the
                         TXT record that makes it reachable at a name
                         address LOCAL@DOMAIN (spec/discovery.md D3, D7):
                         its name LOCAL._nightside.DOMAIN., to fill in, a
                         TTL of 3600, and the text v=ns1, k (the owner
                         fingerprint), d (the first https address of the
                         first http carrier) and o (the first onion
                         address), each when the descriptor has one. Paste
                         it into your DNS provider; no website is needed.
                         Text over 255 bytes is split into several quoted
                         strings, which clients join
";

const OPTS: &[Opt] = &[
    Opt::value("out"),
    Opt::value("key"),
    Opt::many("suite"),
    Opt::many("carrier"),
    Opt::many("carrier-addr"),
    Opt::many("carrier-max"),
    Opt::value("limit-compact"),
    Opt::value("limit-message"),
    Opt::many("accept"),
    Opt::many("profile"),
    Opt::many("profile-ttl"),
    Opt::flags("profile-archive"),
    Opt::value("form"),
    Opt::value("print-dns"),
];

pub(crate) fn run(args: &[OsString], io: &mut Io<'_>) -> Result<(), CliError> {
    let parsed = args::parse(CMD, args, OPTS)?;
    if parsed.help {
        return write_out(io, HELP.as_bytes());
    }
    args::no_positionals(CMD, &parsed)?;
    if let Some(path) = parsed.value("print-dns") {
        if parsed.opts.len() > 1 {
            return Err(usage(CMD, "--print-dns takes no other option"));
        }
        let bytes = crate::files::read_input(path, io)?;
        let descriptor = Descriptor::decode(&bytes)
            .map_err(|e| CliError::failure(format!("not a valid descriptor: {e}")))?;
        descriptor
            .verify()
            .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?;
        let line = dns_record(&descriptor)?;
        return write_out(io, line.as_bytes());
    }
    let out = parsed.required("out", CMD)?;
    let options = Options::from_args(&parsed)?;
    let keys = KeyFile::load(&key_path(parsed.value("key"))?)?;

    let unsigned = options.build(&keys)?;
    let signed = unsigned
        .sign(keys.owner(), entropy()?)
        .map_err(|e| CliError::failure(format!("cannot sign the descriptor: {e}")))?;
    let bytes = check(&signed, &keys)?;
    write_output(out, &bytes, Mode::Public, io)
}

/// The TXT record line of D3 and D7 for a verified descriptor, with the
/// record name left for the owner to fill in. The text is checked by the
/// same parser a sender's client uses before it is printed.
fn dns_record(descriptor: &Descriptor) -> Result<String, CliError> {
    use nightside_carriers::http::check_addr;
    let fingerprint = descriptor
        .fingerprint()
        .map_err(|e| CliError::failure(format!("descriptor rejected: {e}")))?;
    let first = |kind: CarrierKind, onion: bool| {
        descriptor
            .carriers
            .iter()
            .filter(|c| c.kind == kind)
            .flat_map(|c| c.addrs.iter())
            .find(|a| {
                check_addr(kind, a).is_ok()
                    && crate::net::host(a).is_some_and(crate::net::is_onion) == onion
            })
    };
    let d = first(CarrierKind::Http, false);
    let o = first(CarrierKind::Onion, true);
    if d.is_none() && o.is_none() {
        return Err(CliError::failure(
            "the descriptor has no https address of an http carrier and no onion address, so a record has nothing to point to",
        ));
    }
    let mut text = format!("v=ns1; k={}", fingerprint.to_base32());
    if let Some(d) = d {
        text.push_str(&format!("; d={d}"));
    }
    if let Some(o) = o {
        text.push_str(&format!("; o={o}"));
    }
    if text.contains(['"', '\\']) {
        return Err(CliError::failure(
            "a carrier address holds a quote or a backslash, which a TXT record line cannot carry as is",
        ));
    }
    nightside_discovery::Record::parse(text.as_bytes()).map_err(|e| {
        CliError::failure(format!(
            "the record for this descriptor would not be valid ({e}); check its carrier addresses"
        ))
    })?;
    // TXT character-strings hold at most 255 bytes (RFC 1035, 3.3); a
    // client joins them with nothing between (D3).
    let strings: Vec<String> = text
        .as_bytes()
        .chunks(255)
        .map(|c| format!("\"{}\"", String::from_utf8_lossy(c)))
        .collect();
    Ok(format!(
        "LOCAL._nightside.DOMAIN.  3600  IN  TXT  {}\n",
        strings.join(" ")
    ))
}

/// Encodes the signed descriptor, decodes it again, verifies the
/// signatures and checks the fingerprint against the key file.
fn check(signed: &Descriptor, keys: &KeyFile) -> Result<Vec<u8>, CliError> {
    let fail = |e: nightside_core::Error| {
        CliError::failure(format!("the signed descriptor does not check out: {e}"))
    };
    let bytes = signed.encode().map_err(fail)?;
    let decoded = Descriptor::decode(&bytes).map_err(fail)?;
    decoded.verify().map_err(fail)?;
    if decoded.fingerprint().map_err(fail)? != keys.fingerprint()? || decoded != *signed {
        return Err(CliError::failure(
            "the signed descriptor does not match the key file",
        ));
    }
    Ok(bytes)
}

/// The descriptor fields given on the command line.
#[derive(Debug)]
struct Options {
    suites: Vec<SuiteId>,
    carriers: Vec<Carrier>,
    limits: Limits,
    accepts: Vec<String>,
    profiles: Profiles,
    form: Option<Sha256>,
}

impl Options {
    fn from_args(parsed: &args::Parsed) -> Result<Self, CliError> {
        let mut suites = Vec::new();
        for value in parsed.values("suite") {
            let suite = args::suite(CMD, "suite", value)?;
            if suites.contains(&suite) {
                return Err(usage(CMD, format!("--suite {} given twice", suite.name())));
            }
            suites.push(suite);
        }
        if suites.is_empty() {
            suites = LAUNCH_SUITES.to_vec();
        }

        let mut carriers: Vec<Carrier> = Vec::new();
        let mut profiles: Vec<(ProfileId, ProfileRules)> = Vec::new();
        for (name, value) in &parsed.opts {
            let value = value.as_deref().unwrap_or(OsStr::new(""));
            match *name {
                "carrier" => carriers.push(parse_carrier(value)?),
                "carrier-addr" => {
                    let addr = args::text(CMD, name, value)?;
                    if addr.is_empty() {
                        return Err(usage(CMD, "--carrier-addr must not be empty"));
                    }
                    last(&mut carriers, name, "--carrier")?
                        .addrs
                        .push(addr.to_owned());
                }
                "carrier-max" => {
                    let max = args::number(CMD, name, value)?;
                    let carrier = last(&mut carriers, name, "--carrier")?;
                    if carrier.max.replace(max).is_some() {
                        return Err(usage(CMD, "--carrier-max given twice for one carrier"));
                    }
                }
                "profile" => {
                    let id = args::profile(CMD, name, value)?;
                    if profiles.iter().any(|(p, _)| *p == id) {
                        return Err(usage(CMD, format!("--profile {} given twice", id.name())));
                    }
                    profiles.push((id, ProfileRules::default()));
                }
                "profile-ttl" => {
                    let ttl = args::number(CMD, name, value)?;
                    let (_, rules) = last(&mut profiles, name, "--profile")?;
                    if rules.ttl.replace(ttl).is_some() {
                        return Err(usage(CMD, "--profile-ttl given twice for one profile"));
                    }
                }
                "profile-archive" => {
                    let (id, rules) = last(&mut profiles, name, "--profile")?;
                    if *id != ProfileId::Tip {
                        return Err(usage(
                            CMD,
                            format!(
                                "--profile-archive is allowed only on --profile tip, not {}",
                                id.name()
                            ),
                        ));
                    }
                    if rules.archive {
                        return Err(usage(CMD, "--profile-archive given twice for one profile"));
                    }
                    rules.archive = true;
                }
                _ => {}
            }
        }
        if carriers.is_empty() {
            return Err(usage(CMD, "missing required option --carrier"));
        }
        // spec/carriers/dns.md N2 and decision 3: each address of a dns
        // carrier is a zone, checked before anything is signed.
        for zone in carriers
            .iter()
            .filter(|c| c.kind == CarrierKind::Dns)
            .flat_map(|c| c.addrs.iter())
        {
            if nightside_carriers::dns::check_zone(zone).is_err() {
                return Err(usage(
                    CMD,
                    format!(
                        "'{zone}' is not a dns zone: lowercase letters, digits and inner hyphens in dot-separated labels, at most 100 characters, no trailing dot (spec/carriers/dns.md N2); nothing signed"
                    ),
                ));
            }
        }
        // spec/carriers/dns.md N2, decision 4: the owner reads messages
        // sent by DNS over an http or onion address of the same drop.
        let kinds = |k: &[CarrierKind]| carriers.iter().any(|c| k.contains(&c.kind));
        if kinds(&[CarrierKind::Dns]) && !kinds(&[CarrierKind::Http, CarrierKind::Onion]) {
            return Err(usage(
                CMD,
                "a dns carrier needs an http or onion carrier too: the owner reads the messages sent by DNS over HTTP (spec/carriers/dns.md N2); nothing signed",
            ));
        }
        if profiles.is_empty() {
            return Err(usage(CMD, "missing required option --profile"));
        }

        let limits = Limits {
            compact: args::number(CMD, "limit-compact", parsed.required("limit-compact", CMD)?)?,
            message: args::number(CMD, "limit-message", parsed.required("limit-message", CMD)?)?,
        };

        let mut accepts: Vec<String> = Vec::new();
        for value in parsed.values("accept") {
            let t = args::text(CMD, "accept", value)?;
            if t.is_empty() {
                return Err(usage(CMD, "--accept must not be empty"));
            }
            if accepts.iter().any(|a| a == t) {
                return Err(usage(CMD, format!("--accept {t} given twice")));
            }
            accepts.push(t.to_owned());
        }
        if accepts.is_empty() {
            return Err(usage(CMD, "missing required option --accept"));
        }

        let form = match parsed.value("form") {
            Some(value) => {
                let raw = args::hex(CMD, "form", value)?;
                let hash = <[u8; 32]>::try_from(raw.as_slice())
                    .map_err(|_| usage(CMD, "--form must be 64 hex digits (32 bytes)"))?;
                Some(Sha256(hash))
            }
            None => None,
        };

        Ok(Self {
            suites,
            carriers,
            limits,
            accepts,
            profiles: profiles.into_iter().collect(),
            form,
        })
    }

    /// The unsigned descriptor: these fields plus the key file's owner key
    /// and device keys. Each device publishes its keys for the offered
    /// suites only, and every offered suite needs a key in some device.
    fn build(self, keys: &KeyFile) -> Result<UnsignedDescriptor, CliError> {
        let mut recipients = Vec::new();
        for device in keys.devices() {
            let device_keys: IdMap<SuiteId, Vec<u8>> = self
                .suites
                .iter()
                .filter_map(|s| device.key(*s).map(|k| (*s, k.public_key.clone())))
                .collect();
            if !device_keys.is_empty() {
                recipients.push(Recipient {
                    kid: device.kid.clone(),
                    keys: device_keys,
                });
            }
        }
        for suite in &self.suites {
            if !recipients.iter().any(|r| r.keys.contains_key(*suite)) {
                return Err(CliError::failure(format!(
                    "the key file has no device key for suite {}",
                    suite.name()
                )));
            }
        }
        Ok(UnsignedDescriptor {
            v: WIRE_VERSION,
            owner: keys.owner_public(),
            suites: self.suites,
            recipients,
            carriers: self.carriers,
            limits: self.limits,
            accepts: self.accepts,
            profiles: self.profiles,
            form: self.form,
        })
    }
}

fn parse_carrier(value: &OsStr) -> Result<Carrier, CliError> {
    let text = args::text(CMD, "carrier", value)?;
    let Some((kind, addr)) = text.split_once('=') else {
        return Err(usage(
            CMD,
            format!("--carrier must be KIND=ADDR, got '{text}'"),
        ));
    };
    let kind = args::carrier_kind(CMD, "carrier", OsStr::new(kind))?;
    if addr.is_empty() {
        return Err(usage(CMD, "--carrier needs an address after '='"));
    }
    Ok(Carrier {
        kind,
        addrs: vec![addr.to_owned()],
        max: None,
    })
}

/// The entry an option applies to: the last one added.
fn last<'a, T>(list: &'a mut [T], opt: &str, parent: &str) -> Result<&'a mut T, CliError> {
    list.last_mut()
        .ok_or_else(|| usage(CMD, format!("--{opt} must follow a {parent}")))
}
