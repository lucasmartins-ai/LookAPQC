use sqlparser::ast::{
    AlterColumnOperation, AlterTableOperation, CharacterLength, DataType, Statement,
};
use sqlparser::dialect::{GenericDialect, MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;

use crate::model::{
    ArtifactHint, DiagnosticKind, FactStore, ScanDiagnostic, SchemaFact, SchemaSource, SourceSpan,
};
use crate::walker::FileKind;

pub fn extract(rel_path: &str, bytes: &[u8], kind: FileKind, store: &mut FactStore) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "schema".to_string(),
            kind: DiagnosticKind::UnsupportedEncoding,
            message: "schema file is not valid UTF-8".to_string(),
        });
        return;
    };

    match kind {
        FileKind::SqlSchema => extract_sql(rel_path, text, store),
        FileKind::PrismaSchema => extract_prisma(rel_path, text, store),
        _ => {}
    }
}

/// Classifies a database/ORM column name as storing cryptographic artifacts while
/// rejecting common non-cryptographic metadata columns.
pub fn classify_crypto_column(column_name: &str) -> Option<ArtifactHint> {
    let snake = to_snake_lower(column_name);
    if snake.is_empty() {
        return None;
    }

    // 1. Negative exclusions checked first.
    if matches!(
        snake.as_str(),
        "csrf_token"
            | "reset_token"
            | "verification_token"
            | "invite_token"
            | "mfa_token"
            | "otp_token"
    ) {
        return None;
    }
    if snake.contains("_expires") || snake.starts_with("expires_") {
        return None;
    }
    for suffix in [
        "_id", "_hash", "_at", "_date", "_time", "_count", "_type", "_status", "_version",
        "_enabled",
    ] {
        if snake.ends_with(suffix) {
            return None;
        }
    }

    let tokens: Vec<&str> = snake.split('_').filter(|t| !t.is_empty()).collect();

    // 2. Positive patterns.
    if matches!(
        snake.as_str(),
        "public_key" | "pubkey" | "jwks" | "rsa_public_key" | "signing_public_key"
    ) || has_adjacent_tokens(&tokens, "public", "key")
        || tokens.contains(&"pubkey")
        || tokens.contains(&"jwks")
    {
        return Some(ArtifactHint::PublicKey);
    }

    if matches!(snake.as_str(), "cert" | "certificate" | "x509" | "pem")
        || tokens.contains(&"cert")
        || tokens.contains(&"certificate")
        || tokens.contains(&"x509")
        || tokens.contains(&"pem")
    {
        return Some(ArtifactHint::Certificate);
    }

    if matches!(snake.as_str(), "signature" | "sig" | "jws")
        || tokens.contains(&"signature")
        || tokens.contains(&"sig")
        || tokens.contains(&"jws")
    {
        return Some(ArtifactHint::Signature);
    }

    if matches!(
        snake.as_str(),
        "jwt"
            | "token"
            | "access_token"
            | "refresh_token"
            | "id_token"
            | "auth_token"
            | "bearer_token"
            | "session_jwt"
    ) || tokens.contains(&"jwt")
        || tokens.contains(&"token")
    {
        return Some(ArtifactHint::Token);
    }

    None
}

fn has_adjacent_tokens(tokens: &[&str], first: &str, second: &str) -> bool {
    tokens.windows(2).any(|w| w[0] == first && w[1] == second)
}

fn to_snake_lower(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    let chars: Vec<char> = input.chars().collect();
    for (idx, &c) in chars.iter().enumerate() {
        if c == '-' || c == ' ' {
            if !out.ends_with('_') {
                out.push('_');
            }
            continue;
        }
        if c.is_ascii_uppercase() {
            let prev_is_lower_or_digit =
                idx > 0 && (chars[idx - 1].is_ascii_lowercase() || chars[idx - 1].is_ascii_digit());
            if prev_is_lower_or_digit && !out.ends_with('_') {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

fn extract_sql(rel_path: &str, text: &str, store: &mut FactStore) {
    let parsed_stmts = parse_sql_with_dialects(text);

    if let Some(stmts) = parsed_stmts {
        for stmt in stmts {
            match stmt {
                Statement::CreateTable(ct) => {
                    let table_name = ct.name.to_string();
                    for col in ct.columns {
                        let col_name = col.name.value.clone();
                        if let Some(hint) = classify_crypto_column(&col_name)
                            && let Some((declared_type, max_length)) =
                                inspect_sql_datatype(&col.data_type)
                        {
                            let line = find_column_line(text, &col_name);
                            store.schemas.push(SchemaFact {
                                source: SchemaSource::SqlDdl,
                                table_name: strip_sql_quotes(&table_name),
                                column_name: col_name,
                                artifact_hint: hint,
                                declared_type,
                                max_length,
                                span: SourceSpan::new(rel_path, line, line, 1, 1),
                            });
                        }
                    }
                }
                Statement::AlterTable(alter) => {
                    let table_name = strip_sql_quotes(&alter.name.to_string());
                    for op in alter.operations {
                        match op {
                            AlterTableOperation::AddColumn { column_def, .. } => {
                                let col_name = column_def.name.value.clone();
                                if let Some(hint) = classify_crypto_column(&col_name)
                                    && let Some((declared_type, max_length)) =
                                        inspect_sql_datatype(&column_def.data_type)
                                {
                                    let line = find_column_line(text, &col_name);
                                    store.schemas.push(SchemaFact {
                                        source: SchemaSource::SqlDdl,
                                        table_name: table_name.clone(),
                                        column_name: col_name,
                                        artifact_hint: hint,
                                        declared_type,
                                        max_length,
                                        span: SourceSpan::new(rel_path, line, line, 1, 1),
                                    });
                                }
                            }
                            AlterTableOperation::AlterColumn {
                                column_name,
                                op: AlterColumnOperation::SetDataType { data_type, .. },
                            } => {
                                let col_name = column_name.value;
                                if let Some(hint) = classify_crypto_column(&col_name)
                                    && let Some((declared_type, max_length)) =
                                        inspect_sql_datatype(&data_type)
                                {
                                    let line = find_column_line(text, &col_name);
                                    store.schemas.push(SchemaFact {
                                        source: SchemaSource::SqlDdl,
                                        table_name: table_name.clone(),
                                        column_name: col_name,
                                        artifact_hint: hint,
                                        declared_type,
                                        max_length,
                                        span: SourceSpan::new(rel_path, line, line, 1, 1),
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        return;
    }

    // Resilient fallback for templated SQL migrations (e.g., Flyway `${schema}`).
    let fallback_found = extract_sql_fallback(rel_path, text, store);
    let upper = text.to_ascii_uppercase();
    if !fallback_found && (upper.contains("CREATE TABLE") || upper.contains("ALTER TABLE")) {
        store.diagnostics.push(ScanDiagnostic {
            path: rel_path.to_string(),
            extractor: "schema".to_string(),
            kind: DiagnosticKind::ParseError,
            message: "failed to parse SQL DDL statement".to_string(),
        });
    }
}

fn parse_sql_with_dialects(text: &str) -> Option<Vec<Statement>> {
    let pg = PostgreSqlDialect {};
    if let Ok(stmts) = Parser::parse_sql(&pg, text) {
        return Some(stmts);
    }
    let mysql = MySqlDialect {};
    if let Ok(stmts) = Parser::parse_sql(&mysql, text) {
        return Some(stmts);
    }
    let generic = GenericDialect {};
    Parser::parse_sql(&generic, text).ok()
}

fn inspect_sql_datatype(dt: &DataType) -> Option<(String, Option<usize>)> {
    match dt {
        DataType::Varchar(len)
        | DataType::CharVarying(len)
        | DataType::CharacterVarying(len)
        | DataType::Nvarchar(len)
        | DataType::Char(len)
        | DataType::Character(len) => {
            let max_len = len.as_ref().and_then(extract_char_length);
            Some((dt.to_string(), max_len))
        }
        DataType::Text | DataType::String(_) => Some((dt.to_string(), None)),
        _ => None,
    }
}

fn extract_char_length(len: &CharacterLength) -> Option<usize> {
    match len {
        CharacterLength::IntegerLength { length, .. } => Some(*length as usize),
        CharacterLength::Max => None,
    }
}

fn extract_sql_fallback(rel_path: &str, text: &str, store: &mut FactStore) -> bool {
    let mut current_table: Option<String> = None;
    let mut parsed_any_ddl = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.split("--").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let upper = line.to_ascii_uppercase();

        if upper.starts_with("CREATE TABLE") {
            let rest = line[12..].trim();
            let rest = rest
                .strip_prefix("IF NOT EXISTS")
                .or_else(|| rest.strip_prefix("if not exists"))
                .unwrap_or(rest)
                .trim();
            let table = rest
                .split(['(', ' '])
                .next()
                .unwrap_or("unknown")
                .trim_matches('"')
                .trim_matches('`');
            current_table = Some(table.to_string());
            parsed_any_ddl = true;
            continue;
        }

        if upper.starts_with("ALTER TABLE") {
            let rest = line[11..].trim();
            let table = rest
                .split_whitespace()
                .next()
                .unwrap_or("unknown")
                .trim_matches('"')
                .trim_matches('`');
            current_table = Some(table.to_string());
            parsed_any_ddl = true;
            // Handle single-line `ALTER TABLE foo ADD COLUMN token VARCHAR(255);`
            if let Some(pos) = upper.find("ADD COLUMN ") {
                let col_part = line[pos + 11..].trim();
                try_push_fallback_column(rel_path, line_no, table, col_part, store);
            }
            continue;
        }

        if line.starts_with(");") || line == ")" {
            current_table = None;
            continue;
        }

        if let Some(ref table) = current_table {
            try_push_fallback_column(rel_path, line_no, table, line, store);
        }
    }

    parsed_any_ddl
}

fn try_push_fallback_column(
    rel_path: &str,
    line_no: u32,
    table_name: &str,
    fragment: &str,
    store: &mut FactStore,
) {
    let cleaned = fragment.trim_end_matches(',').trim_end_matches(';').trim();
    let mut parts = cleaned.split_whitespace();
    let Some(raw_col) = parts.next() else {
        return;
    };
    let col_name = strip_sql_quotes(raw_col);
    let Some(hint) = classify_crypto_column(&col_name) else {
        return;
    };
    let rest: String = parts.collect::<Vec<_>>().join(" ");
    let upper = rest.to_ascii_uppercase();

    if let Some((declared, max_len)) = parse_fallback_varchar_or_text(&rest, &upper) {
        store.schemas.push(SchemaFact {
            source: SchemaSource::SqlDdl,
            table_name: table_name.to_string(),
            column_name: col_name,
            artifact_hint: hint,
            declared_type: declared,
            max_length: max_len,
            span: SourceSpan::new(rel_path, line_no, line_no, 1, 1),
        });
    }
}

fn parse_fallback_varchar_or_text(rest: &str, upper: &str) -> Option<(String, Option<usize>)> {
    for kw in ["CHARACTER VARYING", "VARCHAR", "NVARCHAR", "CHAR"] {
        if let Some(pos) = upper.find(kw) {
            let after = &rest[pos + kw.len()..].trim_start();
            if let Some(inner) = after.strip_prefix('(')
                && let Some(end) = inner.find(')')
            {
                let num_str = inner[..end].trim();
                if let Ok(n) = num_str.parse::<usize>() {
                    return Some((format!("{kw}({n})"), Some(n)));
                }
            }
            return Some((kw.to_string(), None));
        }
    }
    if upper.contains("TEXT") {
        return Some(("TEXT".to_string(), None));
    }
    None
}

fn strip_sql_quotes(ident: &str) -> String {
    ident
        .trim_matches('"')
        .trim_matches('`')
        .trim_matches('[')
        .trim_matches(']')
        .to_string()
}

fn find_column_line(text: &str, col_name: &str) -> u32 {
    for (idx, line) in text.lines().enumerate() {
        if line.contains(col_name) {
            return (idx + 1) as u32;
        }
    }
    1
}

fn extract_prisma(rel_path: &str, text: &str, store: &mut FactStore) {
    let mut current_model: Option<String> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix("model ") {
            let model_name = rest
                .split(['{', ' '])
                .next()
                .unwrap_or("Unknown")
                .trim()
                .to_string();
            current_model = Some(model_name);
            continue;
        }

        if line == "}" {
            current_model = None;
            continue;
        }

        let Some(ref model_name) = current_model else {
            continue;
        };

        if line.starts_with("@@") {
            continue;
        }

        let mut parts = line.split_whitespace();
        let (Some(field_name), Some(field_type)) = (parts.next(), parts.next()) else {
            continue;
        };
        let base_type = field_type.trim_end_matches('?').trim_end_matches("[]");
        if base_type != "String" {
            continue;
        }

        let Some(hint) = classify_crypto_column(field_name) else {
            continue;
        };

        let (declared_type, max_length) = parse_prisma_string_attr(line);
        store.schemas.push(SchemaFact {
            source: SchemaSource::Prisma,
            table_name: model_name.clone(),
            column_name: field_name.to_string(),
            artifact_hint: hint,
            declared_type,
            max_length,
            span: SourceSpan::new(rel_path, line_no, line_no, 1, raw_line.len() as u32),
        });
    }
}

fn parse_prisma_string_attr(line: &str) -> (String, Option<usize>) {
    for attr in ["@db.VarChar(", "@db.Char(", "@db.NVarChar("] {
        if let Some(pos) = line.find(attr) {
            let after = &line[pos + attr.len()..];
            if let Some(end) = after.find(')')
                && let Ok(n) = after[..end].trim().parse::<usize>()
            {
                let label = format!("{attr}{n})");
                return (label, Some(n));
            }
        }
    }
    if line.contains("@db.Text") {
        return ("@db.Text".to_string(), None);
    }
    ("String".to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_positive_and_excludes_negative_columns() {
        assert_eq!(
            classify_crypto_column("access_token"),
            Some(ArtifactHint::Token)
        );
        assert_eq!(
            classify_crypto_column("accessToken"),
            Some(ArtifactHint::Token)
        );
        assert_eq!(
            classify_crypto_column("jws_signature"),
            Some(ArtifactHint::Signature)
        );
        assert_eq!(
            classify_crypto_column("publicKey"),
            Some(ArtifactHint::PublicKey)
        );
        assert_eq!(
            classify_crypto_column("client_cert"),
            Some(ArtifactHint::Certificate)
        );

        // Negative exclusions must yield None
        for col in [
            "user_id",
            "password_hash",
            "created_at",
            "updated_date",
            "token_count",
            "token_type",
            "token_status",
            "key_version",
            "cert_enabled",
            "token_expires_at",
            "csrf_token",
            "reset_token",
            "verification_token",
            "invite_token",
            "mfa_token",
            "otp_token",
            "signal",
            "assigned_to",
        ] {
            assert_eq!(
                classify_crypto_column(col),
                None,
                "false positive for {col}"
            );
        }
    }

    #[test]
    fn parses_sql_create_and_alter_table() {
        let sql = r#"
CREATE TABLE sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL,
    access_token VARCHAR(512) NOT NULL,
    refresh_token TEXT,
    token_expires_at TIMESTAMP NOT NULL
);

ALTER TABLE api_keys ADD COLUMN public_key VARCHAR(1024);
"#;
        let mut store = FactStore::default();
        extract(
            "migrations/001.sql",
            sql.as_bytes(),
            FileKind::SqlSchema,
            &mut store,
        );

        assert_eq!(store.schemas.len(), 3);
        assert_eq!(store.schemas[0].column_name, "access_token");
        assert_eq!(store.schemas[0].max_length, Some(512));
        assert_eq!(store.schemas[1].column_name, "refresh_token");
        assert_eq!(store.schemas[1].max_length, None);
        assert_eq!(store.schemas[2].column_name, "public_key");
        assert_eq!(store.schemas[2].max_length, Some(1024));
    }

    #[test]
    fn parses_templated_sql_via_fallback_without_error() {
        let sql = r#"
CREATE TABLE ${schema_name}.oauth_tokens (
    id INT PRIMARY KEY,
    id_token VARCHAR(255) NOT NULL
);
"#;
        let mut store = FactStore::default();
        extract(
            "migrations/flyway.sql",
            sql.as_bytes(),
            FileKind::SqlSchema,
            &mut store,
        );
        assert!(store.diagnostics.is_empty());
        assert_eq!(store.schemas.len(), 1);
        assert_eq!(store.schemas[0].column_name, "id_token");
        assert_eq!(store.schemas[0].max_length, Some(255));
    }

    #[test]
    fn parses_prisma_schema_with_negative_filtering() {
        let prisma = r#"
model Session {
  id           String   @id
  userId       String
  accessToken  String   @db.VarChar(512)
  csrfToken    String   @db.VarChar(64)
  passwordHash String   @db.VarChar(128)
  certificate  String?  @db.VarChar(2048)
}
"#;
        let mut store = FactStore::default();
        extract(
            "prisma/schema.prisma",
            prisma.as_bytes(),
            FileKind::PrismaSchema,
            &mut store,
        );
        assert_eq!(store.schemas.len(), 2);
        assert_eq!(store.schemas[0].column_name, "accessToken");
        assert_eq!(store.schemas[0].max_length, Some(512));
        assert_eq!(store.schemas[1].column_name, "certificate");
        assert_eq!(store.schemas[1].max_length, Some(2048));
    }
}
