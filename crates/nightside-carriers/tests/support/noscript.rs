// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The no-script path vectors of test-vectors/v1/http/noscript/
//! (spec/carriers/http.md, H17 to H20), defined once, as a submodule of
//! support/http.rs.
//!
//! Most requests are not stored as files: each `POST {addr}/messages`
//! vector is sent again as a pasted armor block, a binary file and an
//! armored file, with a body built by [`Form::body`] from its envelope,
//! a rule the README states, so no envelope is copied. The requests that
//! test the form itself, which no rule builds, are stored whole under
//! `noscript/requests/`.

use std::fmt::Write as _;
use std::string::String;
use std::vec::Vec;

use nightside_carriers::http::page::{paste_page, result_page};
use nightside_carriers::http::{CSP, ErrorCode, HTML_MEDIA_TYPE};
use nightside_core::{Descriptor, ProfileId};

use super::{json_opt, json_str, message_defs, read_v1};

/// The boundary of every form body here, the one of the H18 example.
pub const BOUNDARY: &str = "nightsideexample7d3f";

/// The `Content-Type` of every form body here.
pub const FORM_CONTENT_TYPE: &str = "multipart/form-data; boundary=nightsideexample7d3f";

/// The address path of every descriptor here.
pub const PATH: &str = "/v1";

const DROP: &str = "http/descriptors/drop.cbor";
const DROP_MAX: &str = "http/descriptors/drop-max.cbor";
const XWING: &str = "sealed/xwing-one-recipient.cbor";

/// The canonical armor of spec/armor.md, A2, of any bytes (the armor
/// crate refuses bytes that are not an envelope; these vectors also armor
/// broken envelopes), with `LF` or `CR LF` line endings.
pub fn armor_text(bytes: &[u8], crlf: bool) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.len();
        let v = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= n {
                b64.push(ALPHABET[((v >> (18 - 6 * i)) & 63) as usize]);
            } else {
                b64.push(b'=');
            }
        }
    }
    let eol: &[u8] = if crlf { b"\r\n" } else { b"\n" };
    let mut out = b"-----BEGIN NIGHTSIDE MESSAGE-----".to_vec();
    out.extend_from_slice(eol);
    for line in b64.chunks(64) {
        out.extend_from_slice(line);
        out.extend_from_slice(eol);
    }
    out.extend_from_slice(b"-----END NIGHTSIDE MESSAGE-----");
    out.extend_from_slice(eol);
    out
}

/// How a request body is built from an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// To `{addr}/paste`: one part `name="armor"` holding the canonical
    /// armor block with `CR LF` line endings, as a browser sends a
    /// textarea.
    Armor,
    /// To `{addr}/file`: one part `name="file"`, `filename="message.nightside"`,
    /// `Content-Type: application/octet-stream`, holding the envelope.
    FileBinary,
    /// To `{addr}/file`: one part `name="file"`, `filename="message.txt"`,
    /// `Content-Type: text/plain`, holding the canonical block with `LF`
    /// line endings, as the CLI writes it.
    FileArmor,
}

impl Form {
    pub const ALL: [Self; 3] = [Self::Armor, Self::FileBinary, Self::FileArmor];

    /// The name in index.json, and the prefix of the vector names.
    pub fn name(self) -> &'static str {
        match self {
            Self::Armor => "paste",
            Self::FileBinary => "file-binary",
            Self::FileArmor => "file-armor",
        }
    }

    /// The endpoint after the address path.
    pub fn endpoint(self) -> &'static str {
        match self {
            Self::Armor => "/paste",
            _ => "/file",
        }
    }

    /// The whole request body for `envelope`.
    pub fn body(self, envelope: &[u8]) -> Vec<u8> {
        let (head, content): (&str, Vec<u8>) = match self {
            Self::Armor => (
                "Content-Disposition: form-data; name=\"armor\"",
                armor_text(envelope, true),
            ),
            Self::FileBinary => (
                "Content-Disposition: form-data; name=\"file\"; filename=\"message.nightside\"\r\nContent-Type: application/octet-stream",
                envelope.to_vec(),
            ),
            Self::FileArmor => (
                "Content-Disposition: form-data; name=\"file\"; filename=\"message.txt\"\r\nContent-Type: text/plain",
                armor_text(envelope, false),
            ),
        };
        one_part(head, &content)
    }
}

/// `--BOUNDARY`, the part's header lines, a blank line, the content, and
/// the close delimiter, every line ending in `CR LF`.
pub fn one_part(head: &str, content: &[u8]) -> Vec<u8> {
    let mut out = format!("--{BOUNDARY}\r\n{head}\r\n\r\n").into_bytes();
    out.extend_from_slice(content);
    out.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    out
}

/// What a request's body is.
#[derive(Clone, Debug)]
pub enum Body {
    /// No body.
    None,
    /// `Form::body` of the envelope at this path under test-vectors/v1/.
    Form(Form, &'static str),
    /// Exactly the bytes of `noscript/requests/NAME.bin`, built by
    /// [`request_body`].
    File,
}

/// What the drop answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// An HTML page: the no-script page, or the page of the code.
    Page,
    /// The CBOR `error` body of the code (http/examples/error-CODE.cbor).
    Cbor,
    /// No body: 204, or the answer to `HEAD`.
    Empty,
}

/// One request to a drop's no-script paths and the answer it gets.
pub struct RequestDef {
    pub name: String,
    pub descriptor: &'static str,
    /// Whether the drop offers the no-script paths.
    pub no_script: bool,
    pub method: &'static str,
    pub target: String,
    /// The one Content-Type value, or none.
    pub content_type: Option<&'static str>,
    pub body: Body,
    pub via: Option<&'static str>,
    pub room: bool,
    pub status: u16,
    pub code: Option<ErrorCode>,
    pub answer: Answer,
    /// The `Allow` value a 405 carries.
    pub allow: Option<&'static str>,
    pub text: String,
}

impl RequestDef {
    /// The expected body file, relative to test-vectors/v1/, if any.
    pub fn expected_file(&self) -> Option<String> {
        match (self.answer, self.code) {
            (Answer::Empty, _) => None,
            (Answer::Cbor, Some(code)) => Some(format!("http/examples/error-{}.cbor", code.name())),
            (Answer::Cbor, None) => panic!("{}: CBOR answer without a code", self.name),
            (Answer::Page, _) if self.method == "GET" => Some(page_file("paste")),
            (Answer::Page, code) => Some(page_file(&page_name(code))),
        }
    }

    /// The request body bytes.
    pub fn body_bytes(&self) -> Vec<u8> {
        match &self.body {
            Body::None => Vec::new(),
            Body::Form(form, envelope) => form.body(&read_v1(envelope)),
            Body::File => request_body(&self.name),
        }
    }

    /// The body's path relative to test-vectors/v1/, for index.json.
    pub fn body_path(&self) -> Option<String> {
        match &self.body {
            Body::None => None,
            Body::Form(_, envelope) => Some((*envelope).into()),
            Body::File => Some(format!("http/noscript/requests/{}.bin", self.name)),
        }
    }
}

/// The page name of an answer: `sent` or `error-CODE`.
pub fn page_name(code: Option<ErrorCode>) -> String {
    code.map_or_else(|| "sent".into(), |c| format!("error-{}", c.name()))
}

/// A page file's path relative to test-vectors/v1/.
pub fn page_file(name: &str) -> String {
    format!("http/noscript/pages/{name}.html")
}

/// The codes an answer page exists for: every code a `POST {addr}/paste`
/// or `POST {addr}/file` can get (H18, H19).
pub const PAGE_CODES: [ErrorCode; 10] = [
    ErrorCode::Malformed,
    ErrorCode::TooLarge,
    ErrorCode::MediaType,
    ErrorCode::Suite,
    ErrorCode::Profile,
    ErrorCode::Recipient,
    ErrorCode::Layout,
    ErrorCode::Sealed,
    ErrorCode::Busy,
    ErrorCode::Full,
];

/// Every page file: the no-script page of `drop` at `/v1`, the success
/// page and one page per code. Name, status, code, bytes.
pub fn pages() -> Vec<(String, u16, Option<ErrorCode>, Vec<u8>)> {
    let descriptor = Descriptor::decode(&read_v1(DROP)).unwrap();
    let fingerprint = descriptor.fingerprint().unwrap().to_base32();
    let profiles: Vec<&str> = descriptor.profiles.keys().map(ProfileId::name).collect();
    let types: Vec<&str> = descriptor.accepts.iter().map(String::as_str).collect();
    let mut out = vec![(
        "paste".into(),
        200,
        None,
        paste_page(&fingerprint, PATH, &profiles, &types).into_bytes(),
    )];
    out.push((
        "sent".into(),
        200,
        None,
        result_page(None, PATH).into_bytes(),
    ));
    for code in PAGE_CODES {
        out.push((
            page_name(Some(code)),
            code.status(),
            Some(code),
            result_page(Some(code), PATH).into_bytes(),
        ));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// The header fields of every page (H20, decision 43), in order, without
/// `Date`. A 429 or 503 adds `Retry-After`; a drop with `Onion-Location`
/// set adds it on requests through a clearnet address (O7).
pub fn page_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        ("Cache-Control", "no-store"),
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Expose-Headers", "Date, Retry-After"),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Type", HTML_MEDIA_TYPE),
        ("Content-Security-Policy", CSP),
        ("Referrer-Policy", "no-referrer"),
        ("X-Frame-Options", "DENY"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
    ]
}

/// `n` bytes of a fixed pattern that starts with `first`.
fn filler(n: usize, first: u8) -> Vec<u8> {
    let mut out: Vec<u8> = (0..n).map(|i| b'a' + (i % 26) as u8).collect();
    if let Some(b) = out.first_mut() {
        *b = first;
    }
    out
}

/// The body of each `Body::File` request.
pub fn request_body(name: &str) -> Vec<u8> {
    let xwing = read_v1(XWING);
    let paste = Form::Armor.body(&xwing);
    let block = armor_text(&xwing, true);
    let paste_part =
        |content: &[u8]| one_part("Content-Disposition: form-data; name=\"armor\"", content);
    let two = |second: &str| {
        let mut b =
            format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"armor\"\r\n\r\n")
                .into_bytes();
        b.extend_from_slice(&block);
        b.extend_from_slice(format!("\r\n--{BOUNDARY}\r\n{second}\r\n\r\n").as_bytes());
        b.extend_from_slice(b"Send");
        b.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
        b
    };
    match name {
        "paste-h18-example"
        | "media-type-text-plain"
        | "media-type-no-boundary"
        | "media-type-none"
        | "media-type-mixed"
        | "query" => paste,
        "file-h18-example" => Form::FileBinary.body(&xwing),
        "media-type-urlencoded" => b"armor=-----BEGIN+NIGHTSIDE+MESSAGE-----".to_vec(),
        "form-two-parts" => two("Content-Disposition: form-data; name=\"armor\""),
        "form-named-button" => two("Content-Disposition: form-data; name=\"send\""),
        "form-wrong-name-paste" => {
            one_part("Content-Disposition: form-data; name=\"file\"", &block)
        }
        "form-wrong-name-file" => {
            one_part("Content-Disposition: form-data; name=\"armor\"", &xwing)
        }
        "form-content-transfer-encoding" => one_part(
            "Content-Disposition: form-data; name=\"armor\"\r\nContent-Transfer-Encoding: binary",
            &block,
        ),
        "form-no-close-delimiter" => {
            let mut b = paste;
            b.truncate(b.len() - 4);
            b.extend_from_slice(b"\r\n");
            b
        }
        "form-lf-line-endings" => {
            let mut b = format!("--{BOUNDARY}\nContent-Disposition: form-data; name=\"armor\"\n\n")
                .into_bytes();
            b.extend_from_slice(&armor_text(&xwing, false));
            b.extend_from_slice(format!("\n--{BOUNDARY}--\n").as_bytes());
            b
        }
        "form-header-folding" => {
            one_part("Content-Disposition: form-data;\r\n name=\"armor\"", &block)
        }
        "form-preamble-epilogue" => {
            let mut b = b"A preamble, ignored.\r\n".to_vec();
            b.extend_from_slice(&paste);
            b.extend_from_slice(b"An epilogue, ignored.\r\n");
            b
        }
        "file-empty" => one_part(
            "Content-Disposition: form-data; name=\"file\"; filename=\"\"\r\nContent-Type: application/octet-stream",
            b"",
        ),
        "paste-empty" => paste_part(b""),
        "paste-not-armor" => paste_part(b"Hello, this is not a sealed message."),
        "paste-text-around-block" => {
            let mut content = b"Here is my message:\r\n\r\n".to_vec();
            content.extend_from_slice(&block);
            content.extend_from_slice(b"\r\nThanks.");
            paste_part(&content)
        }
        "file-not-envelope" => one_part(
            "Content-Disposition: form-data; name=\"file\"; filename=\"photo.jpg\"\r\nContent-Type: image/jpeg",
            &[0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10],
        ),
        "file-hostile-filename" => one_part(
            "Content-Disposition: form-data; name=\"file\"; filename=\"<script>alert(1)</script>%22; name=%22armor \u{e9}.nightside\"\r\nContent-Type: application/octet-stream",
            &xwing,
        ),
        "body-over-cap" => filler(6_533, b'x'),
        "body-at-cap" => filler(6_532, b'x'),
        "paste-envelope-over-cap" => paste_part(&armor_text(&filler(1_025, 0x83), true)),
        "paste-envelope-at-cap" => paste_part(&armor_text(&filler(1_024, 0x83), true)),
        "file-binary-over-cap" => Form::FileBinary.body(&filler(1_025, 0x83)),
        "file-binary-at-cap" => Form::FileBinary.body(&filler(1_024, 0x83)),
        _ => panic!("no body for {name}"),
    }
}

/// Every no-script request vector, sorted by name.
pub fn request_defs() -> Vec<RequestDef> {
    let mut defs = Vec::new();
    // Each POST {addr}/messages vector, by each of the three forms. Left
    // out: the media-type vectors, which test the CBOR Content-Type a form
    // never sends (the form's own are below), and the drop-offers-secret
    // vectors, whose drop refuses to start.
    for m in message_defs() {
        if m.name.starts_with("media-type-") || m.descriptor.ends_with("drop-offers-secret.cbor") {
            continue;
        }
        for form in Form::ALL {
            defs.push(RequestDef {
                name: format!("{}-{}", form.name(), m.name),
                descriptor: m.descriptor,
                no_script: true,
                method: "POST",
                target: format!("{PATH}{}", form.endpoint()),
                content_type: Some(FORM_CONTENT_TYPE),
                body: Body::Form(form, m.body),
                via: m.via,
                room: m.room,
                status: m.code.map_or(200, ErrorCode::status),
                code: m.code,
                answer: Answer::Page,
                allow: None,
                text: format!(
                    "The body of the messages vector {} as {}: the same status and code (H18 step 6).",
                    m.name,
                    match form {
                        Form::Armor => "a pasted armor block",
                        Form::FileBinary => "a binary file",
                        Form::FileArmor => "an armored file",
                    }
                ),
            });
        }
    }
    let post = |name: &str,
                target: &str,
                ct: Option<&'static str>,
                descriptor,
                code: Option<ErrorCode>,
                text: &str| RequestDef {
        name: name.into(),
        descriptor,
        no_script: true,
        method: "POST",
        target: target.into(),
        content_type: ct,
        body: Body::File,
        via: None,
        room: true,
        status: code.map_or(200, ErrorCode::status),
        code,
        answer: Answer::Page,
        allow: None,
        text: text.into(),
    };
    let paste = "/v1/paste";
    let file = "/v1/file";
    let ct = Some(FORM_CONTENT_TYPE);
    use ErrorCode::{Malformed, MediaType, TooLarge};
    defs.extend([
        post("paste-h18-example", paste, ct, DROP, None, "The request of the H18 example: the A6 block with CR LF line endings, 2,000 bytes."),
        post("file-h18-example", file, ct, DROP, None, "The same envelope uploaded binary with filename=\"message.nightside\" and Content-Type: application/octet-stream, 1,501 bytes (H18 example)."),
        post("media-type-text-plain", paste, Some("text/plain"), DROP, Some(MediaType), "Step 2: a form body sent as text/plain."),
        post("media-type-urlencoded", paste, Some("application/x-www-form-urlencoded"), DROP, Some(MediaType), "Step 2: the default form encoding (decision 36)."),
        post("media-type-no-boundary", paste, Some("multipart/form-data"), DROP, Some(MediaType), "Step 2: multipart/form-data without a boundary parameter."),
        post("media-type-none", paste, None, DROP, Some(MediaType), "Step 2: no Content-Type."),
        post("media-type-mixed", paste, Some("multipart/mixed; boundary=nightsideexample7d3f"), DROP, Some(MediaType), "Step 2: another multipart type."),
        post("form-two-parts", paste, ct, DROP, Some(Malformed), "Step 4: two parts named armor."),
        post("form-named-button", paste, ct, DROP, Some(Malformed), "Step 4: the block and a named submit button, two parts (H17)."),
        post("form-wrong-name-paste", paste, ct, DROP, Some(Malformed), "Step 4: /paste with a part named file."),
        post("form-wrong-name-file", file, ct, DROP, Some(Malformed), "Step 4: /file with a part named armor."),
        post("form-content-transfer-encoding", paste, ct, DROP, Some(Malformed), "Step 4: a part with Content-Transfer-Encoding (RFC 7578, 4.7)."),
        post("form-no-close-delimiter", paste, ct, DROP, Some(Malformed), "Step 4: the body ends in a delimiter line, not the close delimiter."),
        post("form-lf-line-endings", paste, ct, DROP, Some(Malformed), "Step 4: multipart framing with LF line endings."),
        post("form-header-folding", paste, ct, DROP, Some(Malformed), "Step 4: a folded part header line."),
        post("form-preamble-epilogue", paste, ct, DROP, None, "A preamble and an epilogue around the one part are ignored (RFC 2046, 5.1.1)."),
        post("file-empty", file, ct, DROP, Some(Malformed), "Step 5: a file input with no file chosen: filename=\"\" and no content (an empty file is not a valid block)."),
        post("paste-empty", paste, ct, DROP, Some(Malformed), "Step 5: an empty textarea."),
        post("paste-not-armor", paste, ct, DROP, Some(Malformed), "Step 5: text without a block."),
        post("paste-text-around-block", paste, ct, DROP, None, "Step 5: text before and after the block is ignored (spec/armor.md, A3)."),
        post("file-not-envelope", file, ct, DROP, Some(Malformed), "Step 5: a file whose first byte is no CBOR array head is read as armor, and is not a block (A5)."),
        post("file-hostile-filename", file, ct, DROP, None, "A filename with markup, an escaped quote and non-ASCII text is ignored; the success page is the same as for any commit."),
        post("body-over-cap", paste, ct, DROP_MAX, Some(TooLarge), "Step 3: drop-max, cap A(1,024) + 4,096 = 6,532; a body of 6,533 bytes."),
        post("body-at-cap", paste, ct, DROP_MAX, Some(Malformed), "Step 3 passes at exactly 6,532 bytes; the body is not a form (step 4)."),
        post("paste-envelope-over-cap", paste, ct, DROP_MAX, Some(TooLarge), "Step 5: an armor block of 1,025 bytes against drop-max's cap of 1,024."),
        post("paste-envelope-at-cap", paste, ct, DROP_MAX, Some(Malformed), "Step 5 passes with 1,024 bytes; they are not an envelope (H6 step 4)."),
        post("file-binary-over-cap", file, ct, DROP_MAX, Some(TooLarge), "Step 5: a binary file of 1,025 bytes against drop-max's cap of 1,024."),
        post("file-binary-at-cap", file, ct, DROP_MAX, Some(Malformed), "Step 5 passes with 1,024 bytes; they are not an envelope (H6 step 4)."),
        post("query", "/v1/paste?x=1", ct, DROP, Some(Malformed), "A query on /paste (H1)."),
    ]);
    let other = |name: &str,
                 method: &'static str,
                 target: &str,
                 no_script: bool,
                 status: u16,
                 code: Option<ErrorCode>,
                 answer: Answer,
                 allow: Option<&'static str>,
                 text: &str| RequestDef {
        name: name.into(),
        descriptor: DROP,
        no_script,
        method,
        target: target.into(),
        content_type: None,
        body: Body::None,
        via: None,
        room: true,
        status,
        code,
        answer,
        allow,
        text: text.into(),
    };
    use ErrorCode::{Method, NotFound};
    defs.extend([
        other(
            "get-page",
            "GET",
            paste,
            true,
            200,
            None,
            Answer::Page,
            None,
            "The no-script page (H20).",
        ),
        other(
            "head-page",
            "HEAD",
            paste,
            true,
            200,
            None,
            Answer::Empty,
            None,
            "HEAD: the page's header fields, no body.",
        ),
        other(
            "get-page-query",
            "GET",
            "/v1/paste?x=1",
            true,
            400,
            Some(Malformed),
            Answer::Cbor,
            None,
            "A query on GET /paste (H1), answered in CBOR (H4).",
        ),
        other(
            "put-paste",
            "PUT",
            paste,
            true,
            405,
            Some(Method),
            Answer::Cbor,
            Some("GET, HEAD, POST"),
            "Another method on /paste (H19).",
        ),
        other(
            "get-file",
            "GET",
            file,
            true,
            405,
            Some(Method),
            Answer::Cbor,
            Some("POST"),
            "GET on /file (H19).",
        ),
        other(
            "options-paste",
            "OPTIONS",
            paste,
            true,
            204,
            None,
            Answer::Empty,
            None,
            "A preflight (H15).",
        ),
        other(
            "form-script-off",
            "GET",
            "/v1/nightside-form.js",
            true,
            404,
            Some(NotFound),
            Answer::Cbor,
            None,
            "The form bundle is off (H21).",
        ),
        other(
            "form-reply-wasm-off",
            "GET",
            "/v1/nightside-form-reply.wasm",
            true,
            404,
            Some(NotFound),
            Answer::Cbor,
            None,
            "The form bundle is off, so the module it loads on demand is not served (H21, decision 78).",
        ),
        other(
            "form-discovery-wasm-off",
            "GET",
            "/v1/nightside-form-discovery.wasm",
            true,
            404,
            Some(NotFound),
            Answer::Cbor,
            None,
            "The form bundle is off, so the module it loads on demand is not served (H21, decision 78).",
        ),
        other(
            "off-get-paste",
            "GET",
            paste,
            false,
            404,
            Some(NotFound),
            Answer::Cbor,
            None,
            "A drop that does not offer the no-script paths (decision 35).",
        ),
        other(
            "off-options-paste",
            "OPTIONS",
            paste,
            false,
            404,
            Some(NotFound),
            Answer::Cbor,
            None,
            "Off: not a known path, so no preflight.",
        ),
    ]);
    let mut off_post = |name: &str, target: &str, text: &str| {
        let mut d = post(name, target, ct, DROP, Some(NotFound), text);
        d.no_script = false;
        d.body = Body::Form(
            if target == paste {
                Form::Armor
            } else {
                Form::FileBinary
            },
            XWING,
        );
        d.answer = Answer::Cbor;
        defs.push(d);
    };
    off_post(
        "off-post-paste",
        paste,
        "Off: POST /paste is 404 not-found in CBOR.",
    );
    off_post(
        "off-post-file",
        file,
        "Off: POST /file is 404 not-found in CBOR.",
    );
    defs.sort_by(|a, b| a.name.cmp(&b.name));
    defs
}

/// The three index.json lists of the no-script vectors, each line ending
/// in a newline, the last list without a trailing comma.
pub fn index_lists() -> String {
    let mut out = String::from("  \"noscript_headers\": [\n");
    let headers = page_headers();
    for (i, (name, value)) in headers.iter().enumerate() {
        writeln!(
            out,
            "    {{\"name\": {}, \"value\": {}}}{}",
            json_str(name),
            json_str(value),
            if i + 1 < headers.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n  \"noscript_pages\": [\n");
    let pages = pages();
    for (i, (name, status, code, _)) in pages.iter().enumerate() {
        let what = match (name.as_str(), code) {
            ("paste", _) => "The no-script page of http/descriptors/drop.cbor at the address path /v1 (H20).".to_string(),
            (_, None) => "The success page of POST /v1/paste and POST /v1/file (H19): the same bytes for every commit, a repeat included.".to_string(),
            (_, Some(c)) => format!("The page of {} (H19), for the address path /v1.", c.name()),
        };
        writeln!(
            out,
            "    {{\"name\": {}, \"file\": {}, \"status\": {status}, \"code\": {}, \"description\": {}}}{}",
            json_str(name),
            json_str(&page_file(name)),
            json_opt(code.map(ErrorCode::name)),
            json_str(&what),
            if i + 1 < pages.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ],\n  \"noscript_requests\": [\n");
    let defs = request_defs();
    for (i, d) in defs.iter().enumerate() {
        let form = match &d.body {
            Body::Form(form, _) => Some(form.name()),
            _ => None,
        };
        writeln!(
            out,
            "    {{\"name\": {}, \"descriptor\": {}, \"no_script\": {}, \"method\": {}, \"target\": {}, \"content_type\": {}, \"form\": {}, \"body\": {}, \"via\": {}, \"room\": {}, \"status\": {}, \"code\": {}, \"answer\": {}, \"expected\": {}, \"allow\": {}, \"description\": {}}}{}",
            json_str(&d.name),
            json_str(d.descriptor),
            d.no_script,
            json_str(d.method),
            json_str(&d.target),
            json_opt(d.content_type),
            json_opt(form),
            json_opt(d.body_path().as_deref()),
            json_opt(d.via),
            d.room,
            d.status,
            json_opt(d.code.map(ErrorCode::name)),
            json_str(match d.answer {
                Answer::Page => "page",
                Answer::Cbor => "cbor",
                Answer::Empty => "empty",
            }),
            json_opt(d.expected_file().as_deref()),
            json_opt(d.allow),
            json_str(&d.text),
            if i + 1 < defs.len() { "," } else { "" }
        )
        .unwrap();
    }
    out.push_str("  ]\n");
    out
}

/// Every file under http/noscript/, path relative to http/.
pub fn files() -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    for (name, _, _, bytes) in pages() {
        files.push((format!("noscript/pages/{name}.html"), bytes));
    }
    for d in request_defs() {
        if matches!(d.body, Body::File) {
            files.push((
                format!("noscript/requests/{}.bin", d.name),
                request_body(&d.name),
            ));
        }
    }
    files
}
