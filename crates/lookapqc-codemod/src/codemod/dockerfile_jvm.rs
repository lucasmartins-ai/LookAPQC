//! Runtime-gated Dockerfile codemod for JVM `-Djdk.tls.namedGroups=` pins (`LPQC003`).
//!
//! The pin must sit in the final build stage, in an `ENV`, `ENTRYPOINT` or `CMD` instruction
//! with exactly one literal `-Djdk.tls.namedGroups=` option. The hybrid group is inserted inside
//! the existing value, so shell quoting, exec-form JSON quoting and line continuations are kept.

use lookapqc_core::Finding;
use lookapqc_core::walker::{FileKind, classify_path};

use crate::codemod::patch::TextEdit;

/// Returns `true` for paths the walker classifies as Dockerfiles.
pub fn is_dockerfile(rel_path: &str) -> bool {
    matches!(classify_path(rel_path), Some(FileKind::Dockerfile))
}

const HYBRID_GROUP: &str = "X25519MLKEM768";
const PIN_OPTION: &str = "-Djdk.tls.namedGroups=";
const MANUAL_HINT: &str = "edit the Dockerfile by hand";

/// One physical line: the byte offset of its start and its text without the line terminator.
struct PhysLine<'a> {
    start: usize,
    text: &'a str,
}

/// One logical instruction: first/last physical line indexes (0-based) and its keyword.
struct Instruction {
    first: usize,
    last: usize,
    keyword: String,
}

/// Plans a surgical `TextEdit` for an `LPQC003` JVM named-group pin in a Dockerfile. Never
/// returns a no-op: every case that cannot be rewritten safely is an `Err` with the reason.
pub fn plan_edit(src: &str, finding: &Finding) -> Result<TextEdit, String> {
    if finding.rule != "LPQC003" {
        return Err(format!(
            "Dockerfile JVM codemod only handles LPQC003, got `{}`",
            finding.rule
        ));
    }

    let lines = physical_lines(src);
    if has_custom_escape_directive(&lines) {
        return Err(
            "Dockerfile `# escape=` directive changes the escape character; refusing codemod"
                .to_string(),
        );
    }

    let instructions = logical_instructions(&lines);
    let start_line = finding.primary.start_line;
    let pos = instructions
        .iter()
        .position(|ins| ins.first + 1 == start_line as usize)
        .ok_or_else(|| {
            format!("line {start_line} is not the start of a Dockerfile instruction; {MANUAL_HINT}")
        })?;
    let ins = &instructions[pos];
    if !matches!(ins.keyword.as_str(), "ENV" | "ENTRYPOINT" | "CMD") {
        return Err(format!(
            "`{}` is not an ENV, ENTRYPOINT or CMD instruction; {MANUAL_HINT}",
            ins.keyword
        ));
    }

    let stage_before = instructions[..pos].iter().any(|i| i.keyword == "FROM");
    let stage_after = instructions[pos + 1..].iter().any(|i| i.keyword == "FROM");
    if !stage_before || stage_after {
        return Err(format!(
            "the `{PIN_OPTION}` pin sits in a non-final build stage; {MANUAL_HINT}"
        ));
    }
    if lines[ins.first + 1..=ins.last]
        .iter()
        .any(|l| l.text.trim_start().starts_with('#'))
    {
        return Err(format!(
            "comment lines inside a continued instruction are not rewritten; {MANUAL_HINT}"
        ));
    }

    let start = lines[ins.first].start;
    let end = lines[ins.last].start + lines[ins.last].text.len();
    let hits: Vec<usize> = src[start..end]
        .match_indices(PIN_OPTION)
        .map(|(i, _)| start + i)
        .collect();
    let [hit] = hits.as_slice() else {
        return Err(format!(
            "expected exactly one `{PIN_OPTION}` option in the instruction, found {}; {MANUAL_HINT}",
            hits.len()
        ));
    };

    // In the JSON exec form a backslash is a JSON escape inside the argument, never the shell
    // `\"` that closes a quoted value.
    let exec_form = is_exec_form(&lines[ins.first..=ins.last]);
    let mut value_start = hit + PIN_OPTION.len();
    let after_option = &src[value_start..end];
    if exec_form && after_option.starts_with('\\') {
        return Err(format!(
            "the named-group value contains an escape sequence; {MANUAL_HINT}"
        ));
    }
    if after_option.starts_with("\\\"") {
        value_start += 2;
    } else if after_option.starts_with(['"', '\'']) {
        value_start += 1;
    }
    let rest = &src[value_start..end];
    let value_len = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | ']'))
        .unwrap_or(rest.len());
    let value = &rest[..value_len];
    // A backslash that is neither the closing `\"` nor a line continuation (which may carry
    // trailing blanks) is an escape (`\u002c`, `\ x`) that hides the real value from this check.
    if let Some(escaped) = rest[value_len..].strip_prefix('\\') {
        let tail = escaped.trim_start_matches([' ', '\t']);
        let continuation = tail.is_empty() || tail.starts_with('\n') || tail.starts_with("\r\n");
        let closing_quote = !exec_form && escaped.starts_with('"');
        if !(continuation || closing_quote) {
            return Err(format!(
                "the named-group value contains an escape sequence; {MANUAL_HINT}"
            ));
        }
    }
    if value.contains('$') {
        return Err(format!(
            "the named-group value references a build variable; {MANUAL_HINT}"
        ));
    }
    if value.is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ','))
    {
        return Err(format!(
            "the named-group value is not a literal group list; {MANUAL_HINT}"
        ));
    }
    let upper = value.to_ascii_uppercase();
    if upper.contains("MLKEM") || upper.contains("ML-KEM") {
        return Err("the named-group value already contains a hybrid ML-KEM group".to_string());
    }

    Ok(TextEdit {
        start_byte: value_start,
        end_byte: value_start,
        replacement: format!("{HYBRID_GROUP},"),
        finding_id: finding.id.clone(),
        description: format!(
            "Prepend {HYBRID_GROUP} to the Dockerfile {} {PIN_OPTION} pin",
            ins.keyword
        ),
    })
}

fn physical_lines(src: &str) -> Vec<PhysLine<'_>> {
    let mut out = Vec::new();
    let mut start = 0;
    for chunk in src.split_inclusive('\n') {
        let text = chunk.strip_suffix('\n').unwrap_or(chunk);
        let text = text.strip_suffix('\r').unwrap_or(text);
        out.push(PhysLine { start, text });
        start += chunk.len();
    }
    out
}

/// Groups physical lines into instructions the way the runtime extractor does: blank and
/// comment lines are skipped between instructions, and a trailing `\` continues a line.
/// BuildKit heredoc bodies opened by `RUN`/`COPY`/`ADD` (`<<EOF` … `EOF`) are file or script
/// content, never instructions, so they are skipped.
fn logical_instructions(lines: &[PhysLine<'_>]) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let first = i;
        while lines[i].text.trim_end().ends_with('\\') && i + 1 < lines.len() {
            i += 1;
        }
        let keyword = trimmed
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        let opens_heredocs =
            matches!(keyword.as_str(), "RUN" | "COPY" | "ADD") && !is_exec_form(&lines[first..=i]);
        out.push(Instruction {
            first,
            last: i,
            keyword,
        });
        if opens_heredocs {
            let text: Vec<&str> = lines[first..=i].iter().map(|l| l.text).collect();
            for (word, strip_tabs) in heredoc_terminators(&text.join("\n")) {
                i += 1;
                while i < lines.len() {
                    let body = if strip_tabs {
                        lines[i].text.trim_start_matches('\t')
                    } else {
                        lines[i].text
                    };
                    if body == word {
                        break;
                    }
                    i += 1;
                }
            }
        }
        i += 1;
    }
    out
}

/// Heredoc terminators an instruction opens, in order, each with whether leading tabs are
/// stripped from its body (`<<-`). Whitespace after `<<` is tolerated so that ambiguous shell
/// text is treated as a heredoc, which only makes the codemod refuse more.
fn heredoc_terminators(text: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(idx) = rest.find("<<") {
        let after = &rest[idx + 2..];
        if let Some(here_string) = after.strip_prefix('<') {
            rest = here_string.trim_start_matches('<');
            continue;
        }
        let (strip_tabs, tail) = match after.strip_prefix('-') {
            Some(tail) => (true, tail),
            None => (false, after),
        };
        let tail = tail.trim_start().trim_start_matches(['"', '\'', '\\']);
        let word: String = tail
            .chars()
            .take_while(|c| {
                !c.is_whitespace()
                    && !matches!(c, '"' | '\'' | ';' | '|' | '&' | '<' | '>' | '(' | ')')
            })
            .collect();
        if word
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        {
            out.push((word, strip_tabs));
        }
        rest = after;
    }
    out
}

/// Whether an instruction uses the JSON exec form (`CMD ["java", …]`), decided the way Docker
/// does: once line continuations are removed, the arguments after the keyword and any `--flag`
/// options parse as a JSON string array. Shell text such as `RUN [ -f x ] && …` does not.
fn is_exec_form(lines: &[PhysLine<'_>]) -> bool {
    let joined = lines
        .iter()
        .enumerate()
        .map(|(n, line)| {
            let text = line.text.trim_end();
            if n + 1 < lines.len() {
                text.strip_suffix('\\').unwrap_or(text)
            } else {
                text
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let skip_token = |text: &str| {
        text.trim_start()
            .split_once(char::is_whitespace)
            .map_or("", |(_, tail)| tail)
            .trim_start()
            .to_string()
    };
    let mut args = skip_token(&joined);
    while args.starts_with("--") {
        args = skip_token(&args);
    }
    serde_json::from_str::<Vec<String>>(args.trim_end()).is_ok()
}

/// Detects a leading `# escape=<char>` parser directive that is not the default backslash.
fn has_custom_escape_directive(lines: &[PhysLine<'_>]) -> bool {
    for line in lines {
        let trimmed = line.text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(comment) = trimmed.strip_prefix('#') else {
            break;
        };
        if let Some((key, value)) = comment.split_once('=')
            && key.trim().eq_ignore_ascii_case("escape")
            && value.trim() != "\\"
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use lookapqc_core::{
        LookapqcConfig, ReadinessStatus, Report, Severity, SourceSpan, ThreatClass, scan_repo,
    };

    use super::*;
    use crate::codemod::patch::apply_edits_in_memory;
    use crate::codemod::{CodemodOptions, CodemodReport, run_codemod};

    fn write_dockerfile(body: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("Dockerfile"), body).unwrap();
        dir
    }

    fn scan_and_apply(dir: &Path) -> (Report, CodemodReport) {
        let cfg = LookapqcConfig::default();
        let report = scan_repo(dir, &cfg, None).unwrap();
        let res = run_codemod(
            dir,
            &report,
            &cfg,
            &CodemodOptions {
                apply: true,
                only: vec![],
                verify_tools: false,
            },
        )
        .unwrap();
        (report, res)
    }

    fn dockerfile_lpqc003(report: &Report) -> Vec<&Finding> {
        report
            .findings
            .iter()
            .filter(|f| f.rule == "LPQC003" && f.primary.path == "Dockerfile")
            .collect()
    }

    /// Builds a safe `LPQC003` finding anchored like the runtime extractor anchors pins.
    fn finding_on_line(src: &str, line: u32) -> Finding {
        let text = src.lines().nth(line as usize - 1).unwrap().trim();
        Finding {
            id: "f-docker".into(),
            rule: "LPQC003".into(),
            severity: Severity::High,
            threat_class: ThreatClass::HndlConfidentiality,
            readiness: ReadinessStatus::BlockedByPin,
            primary: SourceSpan::new("Dockerfile", line, line, 1, text.len() as u32),
            related: vec![],
            current_alg: String::new(),
            target_alg: "X25519MLKEM768".into(),
            size_budget: None,
            safe_to_codemod: true,
            mosca_urgent: false,
            action: String::new(),
        }
    }

    fn assert_refused(src: &str, line: u32, needle: &str) {
        let err = plan_edit(src, &finding_on_line(src, line)).unwrap_err();
        assert!(
            err.contains(needle),
            "expected refusal containing `{needle}`, got `{err}`"
        );
    }

    #[test]
    fn env_edit_keeps_shell_quoting_and_resolves_the_finding() {
        let docker = r#"FROM eclipse-temurin:27-jre
ENV JAVA_TOOL_OPTIONS="-Xmx512m -Djdk.tls.namedGroups=secp256r1,x25519"
ENTRYPOINT ["java", "-jar", "/app.jar"]
"#;
        let dir = write_dockerfile(docker);
        let (report, res) = scan_and_apply(dir.path());

        let targets = dockerfile_lpqc003(&report);
        assert_eq!(targets.len(), 1, "{:#?}", report.findings);
        assert!(targets[0].safe_to_codemod);
        assert!(
            res.skipped_unsafe.iter().all(|s| s.rule != "LPQC003"),
            "{:#?}",
            res.skipped_unsafe
        );
        assert!(res.applied && res.verification_passed);

        let patched = fs::read_to_string(dir.path().join("Dockerfile")).unwrap();
        assert_eq!(
            patched,
            docker.replace(
                "-Djdk.tls.namedGroups=secp256r1",
                "-Djdk.tls.namedGroups=X25519MLKEM768,secp256r1"
            )
        );
        let rescan = scan_repo(dir.path(), &LookapqcConfig::default(), None).unwrap();
        assert!(dockerfile_lpqc003(&rescan).is_empty());
    }

    #[test]
    fn exec_form_entrypoint_edit_keeps_json_quoting_across_continuations() {
        let docker = r#"FROM eclipse-temurin:21-jdk AS build
RUN echo build
FROM eclipse-temurin:27-jre
ENTRYPOINT ["java", \
    "-Djdk.tls.namedGroups=secp256r1", \
    "-jar", "/app.jar"]
"#;
        let dir = write_dockerfile(docker);
        let (report, res) = scan_and_apply(dir.path());

        assert_eq!(
            dockerfile_lpqc003(&report).len(),
            1,
            "{:#?}",
            report.findings
        );
        assert!(res.applied && res.verification_passed);
        let patched = fs::read_to_string(dir.path().join("Dockerfile")).unwrap();
        assert!(patched.contains("    \"-Djdk.tls.namedGroups=X25519MLKEM768,secp256r1\", \\\n"));
        let rescan = scan_repo(dir.path(), &LookapqcConfig::default(), None).unwrap();
        assert!(dockerfile_lpqc003(&rescan).is_empty());
    }

    #[test]
    fn shell_form_cmd_edit_goes_inside_a_quoted_value() {
        let docker =
            "FROM eclipse-temurin:27-jre\nCMD java -Djdk.tls.namedGroups=\"x25519\" -jar app.jar\n";
        let edit = plan_edit(docker, &finding_on_line(docker, 2)).unwrap();
        let patched = apply_edits_in_memory("Dockerfile", docker, &[edit]).unwrap();
        assert!(patched.contains("-Djdk.tls.namedGroups=\"X25519MLKEM768,x25519\" -jar"));
    }

    #[test]
    fn refuses_a_pin_inherited_from_a_non_final_stage_without_touching_disk() {
        let docker = r#"FROM eclipse-temurin:27-jre AS base
ENV JAVA_TOOL_OPTIONS="-Djdk.tls.namedGroups=secp256r1"
FROM base
ENTRYPOINT ["java", "-jar", "/app.jar"]
"#;
        let dir = write_dockerfile(docker);
        let (report, res) = scan_and_apply(dir.path());

        let targets = dockerfile_lpqc003(&report);
        assert_eq!(targets.len(), 1, "{:#?}", report.findings);
        assert_eq!(targets[0].primary.start_line, 2);
        assert!(targets[0].safe_to_codemod);
        assert!(res.patches.is_empty() && !res.applied);
        assert!(
            res.skipped_unsafe
                .iter()
                .any(|s| s.finding_id == targets[0].id && s.reason.contains("non-final")),
            "{:#?}",
            res.skipped_unsafe
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("Dockerfile")).unwrap(),
            docker
        );
    }

    #[test]
    fn refuses_build_variables_without_touching_disk() {
        let docker = r#"FROM eclipse-temurin:27-jre
ARG TLS_GROUPS=secp256r1
ENV JAVA_TOOL_OPTIONS="-Djdk.tls.namedGroups=${TLS_GROUPS}"
"#;
        let dir = write_dockerfile(docker);
        let (report, res) = scan_and_apply(dir.path());

        let targets = dockerfile_lpqc003(&report);
        assert_eq!(targets.len(), 1, "{:#?}", report.findings);
        assert!(res.patches.is_empty() && !res.applied);
        assert!(
            res.skipped_unsafe
                .iter()
                .any(|s| s.finding_id == targets[0].id && s.reason.contains("build variable")),
            "{:#?}",
            res.skipped_unsafe
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("Dockerfile")).unwrap(),
            docker
        );
    }

    #[test]
    fn refuses_unsafe_shapes() {
        let first_stage = "FROM eclipse-temurin:27-jre\nENV JAVA_OPTS=\"-Djdk.tls.namedGroups=secp256r1\"\nFROM alpine:3.22\n";
        assert_refused(first_stage, 2, "non-final");

        let escape = "# escape=`\nFROM eclipse-temurin:27-jre\nENV JAVA_OPTS=\"-Djdk.tls.namedGroups=secp256r1\"\n";
        assert_refused(escape, 3, "escape");

        let hybrid = "FROM eclipse-temurin:27-jre\nENV JAVA_OPTS=\"-Djdk.tls.namedGroups=X25519MLKEM768,secp256r1\"\n";
        assert_refused(hybrid, 2, "already contains");

        let twice = "FROM eclipse-temurin:27-jre\nENV JAVA_OPTS=\"-Djdk.tls.namedGroups=x25519 -Djdk.tls.namedGroups=secp256r1\"\n";
        assert_refused(twice, 2, "exactly one");

        let run =
            "FROM eclipse-temurin:27-jre\nRUN java -Djdk.tls.namedGroups=secp256r1 -version\n";
        assert_refused(run, 2, "ENV, ENTRYPOINT or CMD");

        let mid = "FROM eclipse-temurin:27-jre\nENV JAVA_OPTS=\"-Xmx1g \\\n  -Djdk.tls.namedGroups=secp256r1\"\n";
        assert_refused(mid, 3, "start of a Dockerfile instruction");

        let heredoc = "FROM eclipse-temurin:27-jre\nCOPY <<EOF /etc/app.env\nENV JAVA_OPTS=\"-Djdk.tls.namedGroups=x25519\"\nEOF\n";
        assert_refused(heredoc, 3, "start of a Dockerfile instruction");
        let dash_heredoc = "FROM eclipse-temurin:27-jre\nRUN <<-'END' cat > /tmp/x\n\tCMD [\"java\", \"-Djdk.tls.namedGroups=x25519\"]\n\tEND\n";
        assert_refused(dash_heredoc, 3, "start of a Dockerfile instruction");

        let escaped = "FROM eclipse-temurin:27-jre\nENTRYPOINT [\"java\", \"-Djdk.tls.namedGroups=x25519\\u002cX25519MLKEM768\", \"-jar\", \"app.jar\"]\n";
        assert_refused(escaped, 2, "escape sequence");
        let exec_quote = "FROM eclipse-temurin:27-jre\nENTRYPOINT [\"java\", \"-Djdk.tls.namedGroups=x25519\\\"\", \"-jar\"]\n";
        assert_refused(exec_quote, 2, "escape sequence");

        let dashed_word = "FROM eclipse-temurin:27-jre\nCOPY <<EOF-DATA /x\nEOF\nENV JAVA_OPTS=\"-Djdk.tls.namedGroups=x25519\"\nEOF-DATA\n";
        assert_refused(dashed_word, 4, "start of a Dockerfile instruction");
    }

    #[test]
    fn exec_form_heredoc_markers_and_padded_continuations_are_not_refused() {
        let exec_marker = "FROM eclipse-temurin:27-jre\nRUN [\"echo\", \"<<EOF\"]\nENV JAVA_OPTS=\"-Djdk.tls.namedGroups=x25519\"\n";
        assert!(plan_edit(exec_marker, &finding_on_line(exec_marker, 3)).is_ok());

        let padded = "FROM eclipse-temurin:27-jre\nENV JAVA_OPTS=-Djdk.tls.namedGroups=x25519\\  \n    OTHER=1\n";
        assert!(plan_edit(padded, &finding_on_line(padded, 2)).is_ok());
    }

    #[test]
    fn instructions_after_a_heredoc_body_are_still_rewritten() {
        let src = "FROM eclipse-temurin:27-jre\nCOPY <<EOF /etc/motd\nhello\nEOF\nENV JAVA_OPTS=\"-Djdk.tls.namedGroups=x25519\"\n";
        let edit = plan_edit(src, &finding_on_line(src, 5)).unwrap();
        assert_eq!(edit.replacement, "X25519MLKEM768,");
    }
}
