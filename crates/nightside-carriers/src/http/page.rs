// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The HTML pages of the no-script paths (spec/carriers/http.md, H19 and
//! H20): the no-script page at `GET {addr}/paste` and one page per answer
//! to `POST {addr}/paste` and `POST {addr}/file`.
//!
//! Every page is a fixed text with no script, no style and nothing
//! loaded. Its bytes depend only on the drop's descriptor, the path of the
//! address the request came through, and the status and code: never on
//! the request. Every value put into a page is escaped by [`escape`]:
//! the owner fingerprint, the address path, and on the no-script page the
//! descriptor's profile names and message types.

use alloc::string::String;

use super::error::ErrorCode;

/// `Content-Type` of every page.
pub const HTML_MEDIA_TYPE: &str = "text/html; charset=utf-8";

/// `Content-Security-Policy` of every page (H20, decision 43).
pub const CSP: &str =
    "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// Appends `s` to `out` with `&`, `<`, `>`, `"` and `'` replaced by
/// character references, so it is inert in text and in a quoted
/// attribute value alike.
pub(crate) fn escape(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
}

fn head(out: &mut String, title: &str) {
    out.push_str("<!doctype html>\n<html lang=\"en\">\n<meta charset=\"utf-8\">\n<title>");
    out.push_str(title);
    out.push_str("</title>\n<h1>");
    out.push_str(title);
    out.push_str("</h1>\n");
}

fn list(out: &mut String, items: &[&str]) {
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str("<code>");
        escape(out, item);
        out.push_str("</code>");
    }
}

/// The no-script page (H20) for the address path `path` (`{p}`), with
/// the owner fingerprint in its text form and the profiles and message
/// types the descriptor offers.
pub fn paste_page(fingerprint: &str, path: &str, profiles: &[&str], types: &[&str]) -> String {
    let mut out = String::with_capacity(2_048);
    head(&mut out, "Send a sealed message");
    out.push_str(
        "<p>This page needs no JavaScript. Seal your message on your own computer with the \
         nightside command line tool, then paste the block or upload the file here. This drop \
         only ever receives the sealed message, which it cannot read.</p>\n<p>Owner fingerprint: <code>",
    );
    escape(&mut out, fingerprint);
    out.push_str(
        "</code>. Check it against one you got from a source you trust, not from this \
         page.</p>\n<ol>\n<li>Get the nightside CLI and check it against its release.</li>\n\
         <li><a href=\"/.well-known/nightside\" download=\"nightside-descriptor.cbor\">Download \
         the signed descriptor</a>.</li>\n<li>Seal: <code>nightside seal --to \
         nightside-descriptor.cbor --fingerprint ",
    );
    escape(&mut out, fingerprint);
    out.push_str(
        " --message note.txt --armor --out message.txt</code></li>\n<li>Paste the contents of \
         message.txt below, or upload it.</li>\n</ol>\n<p>Profiles this drop takes, for \
         <code>--profile</code>: ",
    );
    list(&mut out, profiles);
    out.push_str(". Message types, for <code>--type</code>: ");
    list(&mut out, types);
    out.push_str(
        ". Give both when the descriptor offers more than one.</p>\n<p>If you run Tor, you can \
         send with <code>nightside send --tor-proxy</code> to the onion address the descriptor \
         lists instead.</p>\n<form method=\"post\" action=\"",
    );
    escape(&mut out, path);
    out.push_str(
        "/paste\" enctype=\"multipart/form-data\">\n<textarea name=\"armor\" rows=\"20\" \
         cols=\"70\" autocomplete=\"off\" spellcheck=\"false\"></textarea>\n<button>Send the \
         pasted block</button>\n</form>\n<form method=\"post\" action=\"",
    );
    escape(&mut out, path);
    out.push_str(
        "/file\" enctype=\"multipart/form-data\">\n<input type=\"file\" name=\"file\">\n\
         <button>Send the file</button>\n</form>\n",
    );
    out
}

/// What the page of an answer tells the sender (H19 table).
fn advice(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::Malformed => {
            "The block or file could not be read. Paste everything from the BEGIN line to the \
             END line, or upload the file the CLI wrote."
        }
        ErrorCode::TooLarge => "The message is larger than this drop takes.",
        ErrorCode::MediaType => {
            "The form that sent this is not set up for this drop. Use the drop's own page."
        }
        ErrorCode::Suite
        | ErrorCode::Profile
        | ErrorCode::Recipient
        | ErrorCode::Layout
        | ErrorCode::Sealed => {
            "The message was not sealed for this drop's current descriptor. Download the \
             descriptor again and seal again."
        }
        ErrorCode::Busy => "The drop is busy. Try again later.",
        ErrorCode::Full => "The drop has no room now. Try again later.",
        ErrorCode::Auth
        | ErrorCode::NotFound
        | ErrorCode::Method
        | ErrorCode::Conflict
        | ErrorCode::Incomplete => "The request was refused.",
    }
}

/// The page of an answer to `POST {addr}/paste` or `POST {addr}/file`
/// (H19): the success page for `None`, else the page naming `code`. Its
/// only link is to `{path}/paste`.
pub fn result_page(code: Option<ErrorCode>, path: &str) -> String {
    let mut out = String::with_capacity(512);
    match code {
        None => {
            head(&mut out, "Sent");
            out.push_str(
                "<p>The sealed message was stored. The drop cannot read it. There is no \
                 receipt. You can close this page.</p>\n",
            );
        }
        Some(code) => {
            head(&mut out, "Not sent");
            out.push_str("<p>Error: <code>");
            out.push_str(code.name());
            out.push_str("</code>. ");
            out.push_str(advice(code));
            out.push_str("</p>\n");
        }
    }
    out.push_str("<p><a href=\"");
    escape(&mut out, path);
    out.push_str("/paste\">Back to the page for sealed messages</a></p>\n");
    out
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    /// Every `<` of a page opens one of the tags the pages use, so no
    /// inserted value added a tag, and no tag loads anything.
    fn only_known_tags(page: &str) {
        const TAGS: [&str; 20] = [
            "!doctype html>",
            "html lang=\"en\">",
            "meta charset=\"utf-8\">",
            "title>",
            "/title>",
            "h1>",
            "/h1>",
            "p>",
            "/p>",
            "code>",
            "/code>",
            "ol>",
            "/ol>",
            "li>",
            "/li>",
            "a href=",
            "/a>",
            "form ",
            "/form>",
            "button>",
        ];
        const MORE: [&str; 4] = [
            "/button>",
            "textarea ",
            "/textarea>",
            "input type=\"file\" name=\"file\">",
        ];
        for (i, _) in page.match_indices('<') {
            let rest = &page[i + 1..];
            assert!(
                TAGS.iter().chain(&MORE).any(|t| rest.starts_with(t)),
                "unexpected tag at {i}: {}",
                &rest[..rest.len().min(40)]
            );
        }
        // Outside quoted attribute values, no tag has an event handler or
        // a style attribute.
        for (i, _) in page.match_indices('<') {
            let end = page[i..].find('>').unwrap() + i;
            let mut outside = String::new();
            let mut quoted = false;
            for c in page[i..end].chars() {
                if c == '"' {
                    quoted = !quoted;
                } else if !quoted {
                    outside.push(c);
                }
            }
            assert!(!quoted, "unbalanced quotes in a tag");
            let outside = outside.to_ascii_lowercase();
            assert!(
                !outside.contains(" on") && !outside.contains("style"),
                "{outside}"
            );
        }
        for banned in [
            "<script",
            "<style",
            "<img",
            "<link",
            "<iframe",
            "http-equiv",
        ] {
            assert!(!page.to_ascii_lowercase().contains(banned), "{banned}");
        }
    }

    #[test]
    fn hostile_values_are_escaped() {
        let path = "/v1\"><script>alert(1)</script><a href='x' onclick=\"y\">&amp;";
        let types = ["tip/v1", "<img src=x onerror=alert(1)>"];
        let page = paste_page("<b>fp</b>", path, &["tip", "\"q\""], &types);
        only_known_tags(&page);
        assert!(page.contains(
            "action=\"/v1&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&lt;a href=&#39;x&#39; \
             onclick=&quot;y&quot;&gt;&amp;amp;/paste\""
        ));
        assert!(page.contains("<code>&lt;img src=x onerror=alert(1)&gt;</code>"));
        assert!(page.contains("<code>&lt;b&gt;fp&lt;/b&gt;</code>"));
        for code in ErrorCode::ALL.iter().copied().map(Some).chain([None]) {
            let page = result_page(code, path);
            only_known_tags(&page);
            assert!(!page.contains("<script"));
        }
    }

    #[test]
    fn pages_have_what_h20_requires() {
        let fp = "rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq";
        let page = paste_page(fp, "/v1", &["tip"], &["tip/v1"]);
        only_known_tags(&page);
        for needed in [
            "<form method=\"post\" action=\"/v1/paste\" enctype=\"multipart/form-data\">",
            "<textarea name=\"armor\" rows=\"20\" cols=\"70\" autocomplete=\"off\" spellcheck=\"false\"></textarea>",
            "<form method=\"post\" action=\"/v1/file\" enctype=\"multipart/form-data\">",
            "<input type=\"file\" name=\"file\">",
            "<a href=\"/.well-known/nightside\" download=\"nightside-descriptor.cbor\">",
            "--fingerprint rr6gbckj44s6mx7eo5bwzfzaeykj4q43q2xi5fsqnzlib3wadfhq --message note.txt --armor",
        ] {
            assert!(page.contains(needed), "{needed}");
        }
        assert_eq!(page.matches(fp).count(), 2);
        // Two submit buttons, neither named; one named control per form.
        assert_eq!(page.matches("<button>").count(), 2);
        assert_eq!(page.matches(" name=").count(), 2);
        // An empty path gives /paste and /file.
        let page = paste_page(fp, "", &["tip"], &["tip/v1"]);
        assert!(page.contains("action=\"/paste\"") && page.contains("action=\"/file\""));
        // No dashes but the hyphen, no non-ASCII text.
        let all: Vec<String> = ErrorCode::ALL
            .iter()
            .map(|c| result_page(Some(*c), "/v1"))
            .chain([result_page(None, "/v1"), page])
            .collect();
        for page in &all {
            assert!(page.is_ascii());
        }
    }
}
