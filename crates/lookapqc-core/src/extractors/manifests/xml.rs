//! Minimal bounded XML tokenizer and tree builder shared by Maven (`pom.xml`) and .NET
//! (`*.csproj`, `Directory.*.props`) manifest extractors.
//!
//! Security and resilience invariants:
//! - `<!DOCTYPE ...>` and `<!ENTITY ...>` declarations are skipped and NEVER expanded (XXE and
//!   billion-laughs safe by construction).
//! - Only the 5 XML predefined entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`) and safe
//!   numeric character references are decoded; unknown entity references stay literal.
//! - Nesting depth (`MAX_XML_DEPTH = 64`) and token count (`MAX_XML_TOKENS = 50_000`) are
//!   hard-bounded; exceeding either emits a `ScanDiagnostic` and stops gracefully.
//! - Never panics on malformed, truncated, or non-UTF-8 input.

use crate::model::{DiagnosticKind, ScanDiagnostic};

pub const MAX_XML_DEPTH: usize = 64;
pub const MAX_XML_TOKENS: usize = 50_000;
const MAX_XML_DIAGNOSTICS: usize = 64;
/// Longest valid XML predefined/numeric entity name (`#1114111` / `#x10FFFF` = 8 bytes).
const MAX_ENTITY_SCAN_BYTES: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlToken {
    Start {
        name: String,
        attrs: Vec<(String, String)>,
        self_closing: bool,
        line: u32,
    },
    End {
        name: String,
        line: u32,
    },
    Text {
        value: String,
        line: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlElement {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub text: String,
    pub children: Vec<XmlElement>,
    pub line: u32,
}

impl XmlElement {
    /// Local element name with any `prefix:` namespace qualifier stripped.
    pub fn local_name(&self) -> &str {
        self.name
            .rsplit_once(':')
            .map_or(self.name.as_str(), |(_, local)| local)
    }

    /// Returns the first attribute matching `name` (exact match).
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Returns the first attribute matching `name` case-insensitively (useful for MSBuild XML).
    pub fn attr_ignore_ascii_case(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// First direct child matching `local` (namespace-prefix-agnostic).
    pub fn child(&self, local: &str) -> Option<&XmlElement> {
        self.children.iter().find(|c| c.local_name() == local)
    }

    /// All direct children matching `local` (namespace-prefix-agnostic).
    pub fn children_named<'a>(&'a self, local: &'a str) -> impl Iterator<Item = &'a XmlElement> {
        self.children
            .iter()
            .filter(move |c| c.local_name() == local)
    }

    /// Direct child text trimmed, if the child exists and is non-empty.
    pub fn child_text(&self, local: &str) -> Option<&str> {
        let t = self.child(local)?.text.trim();
        if t.is_empty() { None } else { Some(t) }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct XmlParseResult {
    pub roots: Vec<XmlElement>,
    pub diagnostics: Vec<ScanDiagnostic>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct XmlTokenizeResult {
    pub tokens: Vec<XmlToken>,
    pub diagnostics: Vec<ScanDiagnostic>,
}

pub fn tokenize_xml(rel_path: &str, bytes: &[u8]) -> XmlTokenizeResult {
    tokenize_xml_with_limits(rel_path, bytes, MAX_XML_DEPTH, MAX_XML_TOKENS)
}

pub fn parse_xml(rel_path: &str, bytes: &[u8]) -> XmlParseResult {
    parse_xml_with_limits(rel_path, bytes, MAX_XML_DEPTH, MAX_XML_TOKENS)
}

pub fn tokenize_xml_with_limits(
    rel_path: &str,
    bytes: &[u8],
    max_depth: usize,
    max_tokens: usize,
) -> XmlTokenizeResult {
    let mut out = XmlTokenizeResult::default();
    let Ok(raw_text) = std::str::from_utf8(bytes) else {
        out.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "xml".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "XML manifest is not valid UTF-8".to_string(),
        });
        return out;
    };

    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(raw_text);
    let mut cursor = XmlCursor::new(rel_path, text, max_depth, max_tokens);
    cursor.run(&mut out);
    out
}

pub fn parse_xml_with_limits(
    rel_path: &str,
    bytes: &[u8],
    max_depth: usize,
    max_tokens: usize,
) -> XmlParseResult {
    let tok_res = tokenize_xml_with_limits(rel_path, bytes, max_depth, max_tokens);
    let mut out = XmlParseResult {
        roots: Vec::new(),
        diagnostics: tok_res.diagnostics,
    };

    let mut stack: Vec<XmlElement> = Vec::new();
    for token in tok_res.tokens {
        match token {
            XmlToken::Start {
                name,
                attrs,
                self_closing,
                line,
            } => {
                let elem = XmlElement {
                    name,
                    attrs,
                    text: String::new(),
                    children: Vec::new(),
                    line,
                };
                if self_closing {
                    attach_element(elem, &mut stack, &mut out.roots);
                } else {
                    stack.push(elem);
                }
            }
            XmlToken::Text { value, .. } => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&value);
                }
            }
            XmlToken::End { name, line } => {
                if stack.last().is_some_and(|e| e.name == name) {
                    if let Some(done) = stack.pop() {
                        attach_element(done, &mut stack, &mut out.roots);
                    }
                } else if let Some(pos) = stack.iter().rposition(|e| e.name == name) {
                    out.diagnostics.push(ScanDiagnostic {
                        path: rel_path.to_string(),
                        extractor: "xml".to_string(),
                        kind: DiagnosticKind::ParseError,
                        message: format!(
                            "mismatched XML closing tag `</{name}>` at line {line}; unwinding unclosed descendants"
                        ),
                    });
                    while stack.len() > pos {
                        if let Some(done) = stack.pop() {
                            attach_element(done, &mut stack, &mut out.roots);
                        }
                    }
                } else {
                    out.diagnostics.push(ScanDiagnostic {
                        path: rel_path.to_string(),
                        extractor: "xml".to_string(),
                        kind: DiagnosticKind::ParseError,
                        message: format!("unexpected XML closing tag `</{name}>` at line {line}"),
                    });
                }
            }
        }
    }

    if !stack.is_empty() {
        let already_limited = out
            .diagnostics
            .iter()
            .any(|d| d.message.contains("depth") || d.message.contains("token"));
        if !already_limited {
            out.diagnostics.push(ScanDiagnostic {
                path: rel_path.to_string(),
                extractor: "xml".to_string(),
                kind: DiagnosticKind::ParseError,
                message: format!("truncated XML: {} unclosed element(s) at EOF", stack.len()),
            });
        }
        while let Some(done) = stack.pop() {
            attach_element(done, &mut stack, &mut out.roots);
        }
    }

    out
}

fn attach_element(elem: XmlElement, stack: &mut [XmlElement], roots: &mut Vec<XmlElement>) {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(elem);
    } else {
        roots.push(elem);
    }
}

struct XmlCursor<'a> {
    rel_path: &'a str,
    src: &'a str,
    pos: usize,
    line: u32,
    open_tags: Vec<String>,
    max_depth: usize,
    max_tokens: usize,
}

impl<'a> XmlCursor<'a> {
    fn new(rel_path: &'a str, src: &'a str, max_depth: usize, max_tokens: usize) -> Self {
        Self {
            rel_path,
            src,
            pos: 0,
            line: 1,
            open_tags: Vec::new(),
            max_depth,
            max_tokens,
        }
    }

    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn advance_bytes(&mut self, count: usize) {
        let end = self.pos.saturating_add(count).min(self.src.len());
        if let Some(slice) = self.src.get(self.pos..end) {
            let newlines = slice.bytes().filter(|&b| b == b'\n').count() as u32;
            self.line = self.line.saturating_add(newlines);
        }
        self.pos = end;
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.rest().chars().next()?;
        if ch == '\n' {
            self.line = self.line.saturating_add(1);
        }
        self.pos = self.pos.saturating_add(ch.len_utf8());
        Some(ch)
    }

    fn skip_whitespace(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_ascii_whitespace() {
                self.bump_char();
            } else {
                break;
            }
        }
    }

    fn push_diag(&self, out: &mut XmlTokenizeResult, message: impl Into<String>) -> bool {
        if out.diagnostics.len() >= MAX_XML_DIAGNOSTICS {
            return false;
        }
        out.diagnostics.push(ScanDiagnostic {
            path: self.rel_path.to_string(),
            extractor: "xml".to_string(),
            kind: DiagnosticKind::ParseError,
            message: message.into(),
        });
        out.diagnostics.len() < MAX_XML_DIAGNOSTICS
    }

    fn push_token(&self, out: &mut XmlTokenizeResult, token: XmlToken) -> bool {
        if out.tokens.len() >= self.max_tokens {
            self.push_diag(
                out,
                format!("XML token count exceeds limit ({})", self.max_tokens),
            );
            return false;
        }
        out.tokens.push(token);
        true
    }

    fn run(&mut self, out: &mut XmlTokenizeResult) {
        while !self.is_eof() {
            let prev_pos = self.pos;
            let rest = self.rest();
            if rest.starts_with('<') {
                if rest.starts_with("<!--") {
                    if !self.skip_comment(out) {
                        break;
                    }
                } else if rest.starts_with("<![CDATA[") {
                    if !self.parse_cdata(out) {
                        break;
                    }
                } else if rest.starts_with("<?") {
                    if !self.skip_pi(out) {
                        break;
                    }
                } else if rest.starts_with("<!DOCTYPE") {
                    if !self.skip_doctype(out) {
                        break;
                    }
                } else if rest.starts_with("<!") {
                    if !self.skip_bang_decl(out) {
                        break;
                    }
                } else if rest.starts_with("</") {
                    if !self.parse_end_tag(out) {
                        break;
                    }
                } else if !self.parse_start_tag(out) {
                    break;
                }
            } else if !self.parse_text(out) {
                break;
            }

            // Progress invariant: guarantee strict forward advancement on every loop iteration.
            if self.pos == prev_pos && self.bump_char().is_none() {
                break;
            }
        }
    }

    fn skip_comment(&mut self, out: &mut XmlTokenizeResult) -> bool {
        let start_line = self.line;
        self.advance_bytes(4); // `<!--`
        if let Some(end_idx) = self.rest().find("-->") {
            self.advance_bytes(end_idx + 3);
            true
        } else {
            self.push_diag(
                out,
                format!("unterminated XML comment starting at line {start_line}"),
            );
            self.pos = self.src.len();
            false
        }
    }

    fn parse_cdata(&mut self, out: &mut XmlTokenizeResult) -> bool {
        let start_line = self.line;
        self.advance_bytes(9); // `<![CDATA[`
        if let Some(end_idx) = self.rest().find("]]>") {
            let value = self.rest().get(..end_idx).unwrap_or("").to_string();
            self.advance_bytes(end_idx + 3);
            if !value.is_empty() {
                return self.push_token(
                    out,
                    XmlToken::Text {
                        value,
                        line: start_line,
                    },
                );
            }
            true
        } else {
            self.push_diag(
                out,
                format!("unterminated XML CDATA section starting at line {start_line}"),
            );
            self.pos = self.src.len();
            false
        }
    }

    fn skip_pi(&mut self, out: &mut XmlTokenizeResult) -> bool {
        let start_line = self.line;
        self.advance_bytes(2); // `<?`
        if let Some(end_idx) = self.rest().find("?>") {
            self.advance_bytes(end_idx + 2);
            true
        } else {
            self.push_diag(
                out,
                format!("unterminated XML processing instruction at line {start_line}"),
            );
            self.pos = self.src.len();
            false
        }
    }

    /// Skips `<!DOCTYPE ...>` including any internal `[ ... ]` subset without storing or
    /// expanding any `<!ENTITY>` declarations.
    fn skip_doctype(&mut self, out: &mut XmlTokenizeResult) -> bool {
        let start_line = self.line;
        self.advance_bytes(9); // `<!DOCTYPE`
        let mut bracket_depth: usize = 0;
        let mut quote: Option<char> = None;

        while !self.is_eof() {
            if quote.is_none() && self.rest().starts_with("<!--") {
                if !self.skip_comment(out) {
                    return false;
                }
                continue;
            }
            if quote.is_none() && self.rest().starts_with("<?") {
                if !self.skip_pi(out) {
                    return false;
                }
                continue;
            }
            let Some(ch) = self.bump_char() else {
                break;
            };
            match quote {
                Some(q) if ch == q => quote = None,
                Some(_) => {}
                None if ch == '"' || ch == '\'' => quote = Some(ch),
                None if ch == '[' => bracket_depth = bracket_depth.saturating_add(1),
                None if ch == ']' => bracket_depth = bracket_depth.saturating_sub(1),
                None if ch == '>' && bracket_depth == 0 => return true,
                None => {}
            }
        }

        self.push_diag(
            out,
            format!("unterminated XML DOCTYPE declaration starting at line {start_line}"),
        );
        false
    }

    /// Skips standalone `<!ENTITY ...>`, `<!ELEMENT ...>`, `<!ATTLIST ...>`, etc.
    fn skip_bang_decl(&mut self, out: &mut XmlTokenizeResult) -> bool {
        let start_line = self.line;
        self.advance_bytes(2); // `<!`
        let mut quote: Option<char> = None;

        while let Some(ch) = self.bump_char() {
            match quote {
                Some(q) if ch == q => quote = None,
                Some(_) => {}
                None if ch == '"' || ch == '\'' => quote = Some(ch),
                None if ch == '>' => return true,
                None => {}
            }
        }

        self.push_diag(
            out,
            format!("unterminated XML declaration starting at line {start_line}"),
        );
        false
    }

    fn read_name(&mut self) -> Option<String> {
        let start = self.pos;
        let mut chars = self.rest().chars();
        let first = chars.next()?;
        if !is_xml_name_start(first) {
            return None;
        }
        let mut len = first.len_utf8();
        for ch in chars {
            if is_xml_name_char(ch) {
                len += ch.len_utf8();
            } else {
                break;
            }
        }
        self.advance_bytes(len);
        self.src.get(start..self.pos).map(str::to_string)
    }

    fn parse_end_tag(&mut self, out: &mut XmlTokenizeResult) -> bool {
        let start_line = self.line;
        self.advance_bytes(2); // `</`
        self.skip_whitespace();
        let Some(name) = self.read_name() else {
            self.push_diag(
                out,
                format!("malformed XML closing tag at line {start_line}"),
            );
            self.recover_to_tag_end();
            return true;
        };
        self.skip_whitespace();
        if self.rest().starts_with('>') {
            self.advance_bytes(1);
        } else {
            self.push_diag(
                out,
                format!("unterminated XML closing tag `</{name}>` at line {start_line}"),
            );
            self.recover_to_tag_end();
        }
        if let Some(pos) = self.open_tags.iter().rposition(|t| t == &name) {
            self.open_tags.truncate(pos);
        }
        self.push_token(
            out,
            XmlToken::End {
                name,
                line: start_line,
            },
        )
    }

    fn parse_start_tag(&mut self, out: &mut XmlTokenizeResult) -> bool {
        let start_line = self.line;
        self.advance_bytes(1); // `<`
        let Some(name) = self.read_name() else {
            return self.push_diag(out, format!("malformed XML start tag at line {start_line}"));
        };
        let short_name = truncate_label(&name, 64);

        let mut attrs: Vec<(String, String)> = Vec::new();
        let mut self_closing = false;

        loop {
            self.skip_whitespace();
            let rest = self.rest();
            if rest.is_empty() {
                self.push_diag(
                    out,
                    format!("unterminated XML start tag `<{short_name}>` at line {start_line}"),
                );
                return false;
            }
            if rest.starts_with("/>") {
                self.advance_bytes(2);
                self_closing = true;
                break;
            }
            if rest.starts_with('>') {
                self.advance_bytes(1);
                break;
            }
            if rest.starts_with('/') {
                // Malformed `<a / >` or stray slash inside start tag.
                if !self.push_diag(
                    out,
                    format!(
                        "malformed self-closing slash in `<{short_name}>` at line {start_line}"
                    ),
                ) {
                    return false;
                }
                self.advance_bytes(1);
                self.skip_whitespace();
                if self.rest().starts_with('>') {
                    self.advance_bytes(1);
                    self_closing = true;
                    break;
                }
                continue;
            }

            let Some(attr_name) = self.read_name() else {
                if !self.push_diag(
                    out,
                    format!(
                        "malformed attribute in `<{short_name}>` at line {}",
                        self.line
                    ),
                ) {
                    return false;
                }
                if self.rest().starts_with('<') {
                    // Abandon malformed start tag before the next tag starts.
                    break;
                }
                self.bump_char();
                continue;
            };
            let short_attr = truncate_label(&attr_name, 64);

            self.skip_whitespace();
            if !self.rest().starts_with('=') {
                if !self.push_diag(
                    out,
                    format!(
                        "missing `=` after attribute `{short_attr}` in `<{short_name}>` at line {}",
                        self.line
                    ),
                ) {
                    return false;
                }
                continue;
            }
            self.advance_bytes(1); // `=`
            self.skip_whitespace();

            let quote_char = self.rest().chars().next();
            if matches!(quote_char, Some('"' | '\'')) {
                let q = quote_char.unwrap_or('"');
                self.advance_bytes(1);
                let val_start = self.pos;
                let mut closed = false;
                while let Some(ch) = self.bump_char() {
                    if ch == q {
                        closed = true;
                        break;
                    }
                }
                if !closed {
                    self.push_diag(
                        out,
                        format!(
                            "unterminated attribute value for `{short_attr}` in `<{short_name}>` at line {start_line}"
                        ),
                    );
                    return false;
                }
                let val_end = self.pos.saturating_sub(1);
                let raw_val = self.src.get(val_start..val_end).unwrap_or("");
                attrs.push((attr_name, decode_predefined_entities(raw_val)));
            } else {
                if !self.push_diag(
                    out,
                    format!(
                        "unquoted attribute value for `{short_attr}` in `<{short_name}>` at line {}",
                        self.line
                    ),
                ) {
                    return false;
                }
                let val_start = self.pos;
                while let Some(ch) = self.rest().chars().next() {
                    if ch.is_ascii_whitespace() || ch == '>' || ch == '/' || ch == '<' {
                        break;
                    }
                    self.bump_char();
                }
                let raw_val = self.src.get(val_start..self.pos).unwrap_or("");
                attrs.push((attr_name, decode_predefined_entities(raw_val)));
            }
        }

        // Enforce depth limit on BOTH container and self-closing tags so a self-closing
        // element inside `max_depth` ancestors cannot land at depth `max_depth + 1`.
        if self.open_tags.len() >= self.max_depth {
            self.push_diag(
                out,
                format!("XML nesting depth exceeds limit ({})", self.max_depth),
            );
            return false;
        }
        if !self_closing {
            self.open_tags.push(name.clone());
        }

        self.push_token(
            out,
            XmlToken::Start {
                name,
                attrs,
                self_closing,
                line: start_line,
            },
        )
    }

    fn parse_text(&mut self, out: &mut XmlTokenizeResult) -> bool {
        let start_line = self.line;
        let rest = self.rest();
        let len = rest.find('<').unwrap_or(rest.len());
        let raw = rest.get(..len).unwrap_or("");
        self.advance_bytes(len);

        if raw.is_empty() || raw.bytes().all(|b| b.is_ascii_whitespace()) {
            return true;
        }

        let value = decode_predefined_entities(raw);
        self.push_token(
            out,
            XmlToken::Text {
                value,
                line: start_line,
            },
        )
    }

    fn recover_to_tag_end(&mut self) {
        if let Some(gt) = self.rest().find('>') {
            self.advance_bytes(gt + 1);
        } else {
            self.pos = self.src.len();
        }
    }
}

fn is_xml_name_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_' || ch == ':' || (!ch.is_ascii() && ch.is_alphabetic())
}

fn is_xml_name_char(ch: char) -> bool {
    is_xml_name_start(ch) || ch.is_ascii_digit() || ch == '-' || ch == '.'
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

/// Decodes ONLY the 5 XML predefined entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`) and
/// safe numeric character references (`&#NNN;`, `&#xHHH;`). Unknown or DTD-defined entity
/// references (such as `&xxe;`) are preserved verbatim and NEVER expanded.
///
/// Bounded lookahead (`MAX_ENTITY_SCAN_BYTES`) guarantees strict O(N) time even on adversarial
/// inputs filled with unterminated `&` characters.
fn decode_predefined_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(rest.get(..amp_idx).unwrap_or(""));
        let after_amp = rest.get(amp_idx + 1..).unwrap_or("");
        if let Some(semi_idx) = after_amp
            .as_bytes()
            .iter()
            .take(MAX_ENTITY_SCAN_BYTES)
            .position(|&b| b == b';')
            && let Some(entity) = after_amp.get(..semi_idx)
            && let Some(decoded) = decode_single_entity(entity)
        {
            out.push(decoded);
            rest = after_amp.get(semi_idx + 1..).unwrap_or("");
            continue;
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    out
}

fn decode_single_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let num = entity.strip_prefix('#')?;
            let code = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                if hex.is_empty() || hex.len() > 6 {
                    return None;
                }
                u32::from_str_radix(hex, 16).ok()?
            } else {
                if num.is_empty() || num.len() > 7 {
                    return None;
                }
                num.parse::<u32>().ok()?
            };
            // Reject NUL (invalid in XML 1.0) and invalid Unicode scalar values.
            if code == 0 {
                return None;
            }
            char::from_u32(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_elements_attributes_text_comments_and_cdata() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!-- leading comment -->
<project xmlns="http://maven.apache.org/POM/4.0.0" id="demo">
  <properties>
    <java.version>21</java.version>
    <note><![CDATA[<raw>&not_entity;</raw>]]></note>
  </properties>
  <dependencies>
    <!-- inline comment -->
    <dependency scope='compile'>
      <groupId>io.jsonwebtoken</groupId>
      <artifactId>jjwt-api</artifactId>
      <version>0.12.6</version>
    </dependency>
    <PackageReference Include="BouncyCastle.Cryptography" Version="2.5.0" />
  </dependencies>
  <escaped>a &amp; b &lt; c &gt; &quot;d&quot; &apos;e&apos; &#65; &#x42;</escaped>
</project>
"#;
        let res = parse_xml("pom.xml", xml);
        assert!(res.diagnostics.is_empty(), "{:?}", res.diagnostics);
        assert_eq!(res.roots.len(), 1);
        let root = &res.roots[0];
        assert_eq!(root.local_name(), "project");
        assert_eq!(root.attr("id"), Some("demo"));
        assert_eq!(root.line, 3);

        let props = root.child("properties").unwrap();
        assert_eq!(props.child_text("java.version"), Some("21"));
        assert_eq!(props.child_text("note"), Some("<raw>&not_entity;</raw>"));

        let deps = root.child("dependencies").unwrap();
        let dep = deps.child("dependency").unwrap();
        assert_eq!(dep.attr("scope"), Some("compile"));
        assert_eq!(dep.child_text("groupId"), Some("io.jsonwebtoken"));
        assert_eq!(dep.child_text("artifactId"), Some("jjwt-api"));
        assert_eq!(dep.child_text("version"), Some("0.12.6"));

        let pkg_ref = deps.child("PackageReference").unwrap();
        assert_eq!(pkg_ref.attr("Include"), Some("BouncyCastle.Cryptography"));
        assert_eq!(pkg_ref.attr("Version"), Some("2.5.0"));

        assert_eq!(
            root.child_text("escaped"),
            Some("a & b < c > \"d\" 'e' A B")
        );
    }

    #[test]
    fn ignores_doctype_and_never_expands_entities() {
        let xxe = br#"<?xml version="1.0"?>
<!DOCTYPE project [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;">
  <!-- comment with > inside doctype -->
  <!ELEMENT project ANY>
]>
<project>
  <name attr="&xxe;">&xxe; &lol2; &amp; ok</name>
</project>
"#;
        let res = parse_xml("pom.xml", xxe);
        assert!(res.diagnostics.is_empty(), "{:?}", res.diagnostics);
        assert_eq!(res.roots.len(), 1);
        let name = res.roots[0].child("name").unwrap();
        assert_eq!(name.attr("attr"), Some("&xxe;"));
        assert_eq!(name.text.trim(), "&xxe; &lol2; & ok");
    }

    #[test]
    fn depth_limit_emits_diagnostic_without_panicking() {
        let mut deep = String::new();
        for _ in 0..70 {
            deep.push_str("<a>");
        }
        deep.push_str("leaf");
        for _ in 0..70 {
            deep.push_str("</a>");
        }
        let res = parse_xml("deep.xml", deep.as_bytes());
        assert!(
            res.diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError && d.message.contains("depth")),
            "{:?}",
            res.diagnostics
        );

        // Stray non-matching closing tags must not reset the depth counter.
        let spoofed = "<a></nope>".repeat(70);
        let spoof_res = parse_xml("spoof.xml", spoofed.as_bytes());
        assert!(
            spoof_res
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError && d.message.contains("depth")),
            "{:?}",
            spoof_res.diagnostics
        );
    }

    #[test]
    fn token_limit_emits_diagnostic_without_panicking() {
        let mut many = String::from("<root>");
        for i in 0..30 {
            many.push_str(&format!("<item id=\"{i}\">v{i}</item>"));
        }
        many.push_str("</root>");
        let res = parse_xml_with_limits("many.xml", many.as_bytes(), MAX_XML_DEPTH, 20);
        assert!(
            res.diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError && d.message.contains("token")),
            "{:?}",
            res.diagnostics
        );
    }

    #[test]
    fn non_utf8_and_truncated_input_emit_diagnostics_without_panicking() {
        let bad_utf8 = parse_xml("bad.xml", &[0xff, 0xfe, 0x00, 0x80]);
        assert_eq!(bad_utf8.diagnostics.len(), 1);
        assert_eq!(
            bad_utf8.diagnostics[0].kind,
            DiagnosticKind::UnsupportedEncoding
        );

        let truncated = parse_xml("trunc.xml", b"<project><properties><java.version>21");
        assert!(
            truncated
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );
        // Partial tree is preserved cleanly.
        assert_eq!(truncated.roots.len(), 1);
        assert_eq!(
            truncated.roots[0]
                .child("properties")
                .and_then(|p| p.child_text("java.version")),
            Some("21")
        );
    }

    #[test]
    fn fuzz_style_malformed_inputs_never_panic() {
        let cases: &[&[u8]] = &[
            b"",
            b"   \n\t  ",
            b"<",
            b"<>",
            b"</>",
            b"</orphan>",
            b"<a",
            b"<a attr=",
            b"<a attr=\"unterminated",
            b"<a attr='unterminated",
            b"<a =\"missing_name\">",
            b"<a b=unquoted>ok</a>",
            b"<!-- unterminated comment",
            b"<![CDATA[unterminated cdata",
            b"<?xml version=\"1.0\"",
            b"<!DOCTYPE foo [ <!ENTITY a \"b\">",
            b"<!DOCTYPE foo [ <nested> [ ]",
            b"<!ENTITY standalone \"x\"><a>ok</a>",
            b"<!BOGUS><a>ok</a>",
            b"<a><b></a></b>",
            b"<a/><b/>",
            b"plain text without any tags",
            b"<a attr=\"1\" attr=\"2\">text &unknown; &#99999999999; &#xZZZ; &#0;</a>",
            b"\xef\xbb\xbf<root><child>bom</child></root>",
            "<\u{00e9}l\u{00e9}ment attr=\"\u{2603}\">\u{1f600}</\u{00e9}l\u{00e9}ment>".as_bytes(),
            b"<a / >",
            b"<a b=\"1\"/ >",
            b"<<<<>>>>",
            b"&amp;&lt;&gt;&;&&#;&#x;",
            b"<a><![CDATA[]]></a>",
        ];

        assert!(cases.len() >= 20);
        for (idx, input) in cases.iter().enumerate() {
            let tok = tokenize_xml("fuzz.xml", input);
            let parsed = parse_xml("fuzz.xml", input);
            let _ = (
                idx,
                tok.tokens.len(),
                parsed.roots.len(),
                parsed.diagnostics.len(),
            );
        }

        // Verify BOM + UTF-8 case actually parsed cleanly.
        let bom_res = parse_xml("bom.xml", b"\xef\xbb\xbf<root><child>bom</child></root>");
        assert!(bom_res.diagnostics.is_empty());
        assert_eq!(bom_res.roots[0].child_text("child"), Some("bom"));

        // Verify mismatched tag reports a ParseError.
        let mismatch = parse_xml("mismatch.xml", b"<a><b></a></b>");
        assert!(
            mismatch
                .diagnostics
                .iter()
                .any(|d| d.kind == DiagnosticKind::ParseError)
        );
    }

    #[test]
    fn enforces_self_closing_depth_pi_in_doctype_bounded_diags_and_linear_entities() {
        // 1. Self-closing tag inside MAX_XML_DEPTH ancestors is rejected at depth MAX_XML_DEPTH + 1.
        let mut at_limit = String::new();
        for _ in 0..MAX_XML_DEPTH {
            at_limit.push_str("<a>");
        }
        at_limit.push_str("<leaf/>");
        for _ in 0..MAX_XML_DEPTH {
            at_limit.push_str("</a>");
        }
        let depth_res = parse_xml("self_close_deep.xml", at_limit.as_bytes());
        assert!(
            depth_res
                .diagnostics
                .iter()
                .any(|d| d.message.contains("depth")),
            "{:?}",
            depth_res.diagnostics
        );

        // 2. Processing instruction containing `[` inside DOCTYPE does not break DOCTYPE skip.
        let pi_doctype = b"<!DOCTYPE root [ <?target [not-a-subset] ?> ]><root><v>ok</v></root>";
        let pi_res = parse_xml("pi_doctype.xml", pi_doctype);
        assert!(pi_res.diagnostics.is_empty(), "{:?}", pi_res.diagnostics);
        assert_eq!(pi_res.roots.len(), 1);
        assert_eq!(pi_res.roots[0].child_text("v"), Some("ok"));

        // 3. Pathological malformed tag with huge name caps diagnostics cleanly.
        let huge = format!("<{} {}>", "x".repeat(4096), "= ".repeat(500));
        let huge_res = parse_xml("huge_bad.xml", huge.as_bytes());
        assert!(huge_res.diagnostics.len() <= MAX_XML_DIAGNOSTICS);
        assert!(huge_res.diagnostics.iter().all(|d| d.message.len() < 256));

        // 4. Thousands of unterminated `&` decode linearly without hanging.
        let amps = format!("<root>{}</root>", "&".repeat(20_000));
        let amp_res = parse_xml("amps.xml", amps.as_bytes());
        assert!(amp_res.diagnostics.is_empty());
        assert_eq!(amp_res.roots[0].text.len(), 20_000);
    }
}
