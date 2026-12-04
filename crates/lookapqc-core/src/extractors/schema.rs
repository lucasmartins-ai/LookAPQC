use sqlparser::ast::{
    AlterColumnOperation, AlterTableOperation, BinaryLength, CharacterLength, DataType, Statement,
};
use sqlparser::dialect::{GenericDialect, MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;

use crate::model::{
    ArtifactConfidence, ArtifactHint, ColumnStorage, DiagnosticKind, FactStore, ScanDiagnostic,
    SchemaFact, SchemaSource, SourceSpan,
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

/// Qualifiers that, placed right before `token`, mark an opaque random or third-party
/// value rather than a signed JWT (`csrf_token`, `fcm_token`, `page_token`, ...).
const OPAQUE_TOKEN_QUALIFIERS: &[&str] = &[
    "csrf",
    "reset",
    "verification",
    "verify",
    "invite",
    "invitation",
    "mfa",
    "otp",
    "fcm",
    "device",
    "push",
    "apns",
    "stripe",
    "cursor",
    "page",
    "continuation",
    "state",
    "idempotency",
    "unsubscribe",
    "confirmation",
    "remember",
];

/// Suffixes naming metadata about an artifact rather than the artifact itself.
const METADATA_SUFFIXES: &[&str] = &[
    "_id",
    "_hash",
    "_at",
    "_date",
    "_time",
    "_count",
    "_type",
    "_status",
    "_version",
    "_enabled",
    "_fingerprint",
    "_thumbprint",
    "_serial",
    "_url",
    "_uri",
    "_path",
    "_name",
    "_issuer",
    "_subject",
    "_kid",
    "_alg",
    "_algorithm",
];

/// Table-name tokens that corroborate an ambiguous token/signature column.
const AUTH_TABLE_TOKENS: &[&str] = &[
    "auth",
    "authentication",
    "session",
    "sessions",
    "oauth",
    "oauth2",
    "jwt",
    "jwts",
    "credential",
    "credentials",
    "identity",
    "identities",
    "sso",
    "oidc",
    "openid",
];

/// Table-name tokens that corroborate an ambiguous certificate/public-key column.
const PKI_TABLE_TOKENS: &[&str] = &[
    "certificate",
    "certificates",
    "cert",
    "certs",
    "pki",
    "tls",
    "ssl",
    "x509",
    "ca",
    "jwks",
];

/// Classifies a database/ORM column as storing a cryptographic artifact, with the
/// confidence of that call, while rejecting common non-cryptographic metadata columns.
///
/// Specific names (`jwt`, `id_token`, `public_key`, `certificate`, ...) are `High`.
/// Generic names (`token`, `sig`, `signature`, `cert`) are `Ambiguous` unless the table
/// name corroborates them (`sessions.token`, `certificates.cert`).
pub fn classify_crypto_column(
    column_name: &str,
    table_name: &str,
) -> Option<(ArtifactHint, ArtifactConfidence)> {
    let (hint, confidence) = classify_column_name(column_name)?;
    if confidence == ArtifactConfidence::High {
        return Some((hint, confidence));
    }
    let corroborating = match hint {
        ArtifactHint::Token | ArtifactHint::Signature => AUTH_TABLE_TOKENS,
        ArtifactHint::PublicKey | ArtifactHint::Certificate => PKI_TABLE_TOKENS,
    };
    let table_tokens = identifier_tokens(table_name);
    if table_tokens
        .iter()
        .any(|t| corroborating.contains(&t.as_str()))
    {
        return Some((hint, ArtifactConfidence::High));
    }
    Some((hint, ArtifactConfidence::Ambiguous))
}

fn classify_column_name(column_name: &str) -> Option<(ArtifactHint, ArtifactConfidence)> {
    use ArtifactConfidence::{Ambiguous, High};

    let snake = to_snake_lower(column_name);
    if snake.is_empty() {
        return None;
    }

    // 1. Negative exclusions checked first.
    if snake.contains("_expires") || snake.starts_with("expires_") {
        return None;
    }
    if METADATA_SUFFIXES
        .iter()
        .any(|suffix| snake.ends_with(suffix))
    {
        return None;
    }

    let tokens: Vec<&str> = snake.split('_').filter(|t| !t.is_empty()).collect();
    let opaque_qualified = tokens
        .windows(2)
        .any(|w| w[1] == "token" && OPAQUE_TOKEN_QUALIFIERS.contains(&w[0]));
    if opaque_qualified {
        return None;
    }

    // 2. Positive patterns.
    if matches!(
        snake.as_str(),
        "public_key" | "pubkey" | "jwks" | "rsa_public_key" | "signing_public_key"
    ) || has_adjacent_tokens(&tokens, "public", "key")
        || tokens.contains(&"pubkey")
        || tokens.contains(&"jwks")
    {
        return Some((ArtifactHint::PublicKey, High));
    }

    if tokens.contains(&"certificate") || tokens.contains(&"x509") || tokens.contains(&"pem") {
        return Some((ArtifactHint::Certificate, High));
    }
    if tokens.contains(&"cert") {
        return Some((ArtifactHint::Certificate, Ambiguous));
    }

    if tokens.contains(&"jws") {
        return Some((ArtifactHint::Signature, High));
    }
    if tokens.contains(&"signature") || tokens.contains(&"sig") {
        return Some((ArtifactHint::Signature, Ambiguous));
    }

    if tokens.contains(&"jwt")
        || matches!(
            snake.as_str(),
            "access_token" | "refresh_token" | "id_token" | "session_jwt"
        )
        || snake.ends_with("_id_token")
    {
        return Some((ArtifactHint::Token, High));
    }
    if tokens.contains(&"token") {
        return Some((ArtifactHint::Token, Ambiguous));
    }

    None
}

/// Lower-case word tokens of an identifier, ignoring schema qualifiers and quotes
/// (`"public"."OAuthTokens"` -> `["oauth", "tokens"]`).
fn identifier_tokens(identifier: &str) -> Vec<String> {
    let last = identifier.rsplit('.').next().unwrap_or(identifier);
    let cleaned: String = last
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    to_snake_lower(&cleaned)
        .split('_')
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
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
                    let table_name = strip_sql_quotes(&ct.name.to_string());
                    for col in ct.columns {
                        push_sql_column(
                            rel_path,
                            text,
                            &table_name,
                            col.name.value,
                            &col.data_type,
                            store,
                        );
                    }
                }
                Statement::AlterTable(alter) => {
                    let table_name = strip_sql_quotes(&alter.name.to_string());
                    for op in alter.operations {
                        match op {
                            AlterTableOperation::AddColumn { column_def, .. } => {
                                push_sql_column(
                                    rel_path,
                                    text,
                                    &table_name,
                                    column_def.name.value,
                                    &column_def.data_type,
                                    store,
                                );
                            }
                            AlterTableOperation::AlterColumn {
                                column_name,
                                op: AlterColumnOperation::SetDataType { data_type, .. },
                            } => {
                                push_sql_column(
                                    rel_path,
                                    text,
                                    &table_name,
                                    column_name.value,
                                    &data_type,
                                    store,
                                );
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

fn push_sql_column(
    rel_path: &str,
    text: &str,
    table_name: &str,
    col_name: String,
    data_type: &DataType,
    store: &mut FactStore,
) {
    let Some((hint, confidence)) = classify_crypto_column(&col_name, table_name) else {
        return;
    };
    let Some((declared_type, max_length, storage)) = inspect_sql_datatype(data_type) else {
        return;
    };
    let line = find_column_line(text, &col_name);
    store.schemas.push(SchemaFact {
        source: SchemaSource::SqlDdl,
        table_name: table_name.to_string(),
        column_name: col_name,
        artifact_hint: hint,
        confidence,
        storage,
        declared_type,
        max_length,
        span: SourceSpan::new(rel_path, line, line, 1, 1),
    });
}

fn inspect_sql_datatype(dt: &DataType) -> Option<(String, Option<usize>, ColumnStorage)> {
    match dt {
        DataType::Varchar(len)
        | DataType::CharVarying(len)
        | DataType::CharacterVarying(len)
        | DataType::Nvarchar(len)
        | DataType::Char(len)
        | DataType::Character(len) => {
            let max_len = len.as_ref().and_then(extract_char_length);
            Some((dt.to_string(), max_len, ColumnStorage::Text))
        }
        DataType::Text | DataType::String(_) => Some((dt.to_string(), None, ColumnStorage::Text)),
        DataType::Binary(len) => Some((
            dt.to_string(),
            len.map(|n| n as usize),
            ColumnStorage::Binary,
        )),
        DataType::Varbinary(len) => {
            let max_len = match len {
                Some(BinaryLength::IntegerLength { length }) => Some(*length as usize),
                Some(BinaryLength::Max) | None => None,
            };
            Some((dt.to_string(), max_len, ColumnStorage::Binary))
        }
        DataType::TinyBlob => Some((dt.to_string(), Some(255), ColumnStorage::Binary)),
        DataType::Blob(_) | DataType::MediumBlob | DataType::LongBlob | DataType::Bytea => {
            Some((dt.to_string(), None, ColumnStorage::Binary))
        }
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
    let Some((hint, confidence)) = classify_crypto_column(&col_name, table_name) else {
        return;
    };
    let rest: String = parts.collect::<Vec<_>>().join(" ");
    let upper = rest.to_ascii_uppercase();

    if let Some((declared, max_len, storage)) = parse_fallback_column_type(&rest, &upper) {
        store.schemas.push(SchemaFact {
            source: SchemaSource::SqlDdl,
            table_name: table_name.to_string(),
            column_name: col_name,
            artifact_hint: hint,
            confidence,
            storage,
            declared_type: declared,
            max_length: max_len,
            span: SourceSpan::new(rel_path, line_no, line_no, 1, 1),
        });
    }
}

fn parse_fallback_column_type(
    rest: &str,
    upper: &str,
) -> Option<(String, Option<usize>, ColumnStorage)> {
    // The type keyword that appears first wins (so `VARCHAR(255) CHARACTER SET binary`
    // stays text); on a tie the longer keyword wins (`VARBINARY` over `BINARY`).
    let earliest = [
        ("VARBINARY", ColumnStorage::Binary),
        ("BINARY", ColumnStorage::Binary),
        ("CHARACTER VARYING", ColumnStorage::Text),
        ("NVARCHAR", ColumnStorage::Text),
        ("VARCHAR", ColumnStorage::Text),
        ("CHAR", ColumnStorage::Text),
    ]
    .into_iter()
    .filter_map(|(kw, storage)| upper.find(kw).map(|pos| (pos, kw, storage)))
    .min_by_key(|&(pos, kw, _)| (pos, std::cmp::Reverse(kw.len())));
    if let Some((pos, kw, storage)) = earliest {
        let after = rest[pos + kw.len()..].trim_start();
        if let Some(inner) = after.strip_prefix('(')
            && let Some(end) = inner.find(')')
            && let Ok(n) = inner[..end].trim().parse::<usize>()
        {
            return Some((format!("{kw}({n})"), Some(n), storage));
        }
        return Some((kw.to_string(), None, storage));
    }
    if upper.contains("TINYBLOB") {
        return Some(("TINYBLOB".to_string(), Some(255), ColumnStorage::Binary));
    }
    for kw in ["BYTEA", "BLOB"] {
        if upper.contains(kw) {
            return Some((kw.to_string(), None, ColumnStorage::Binary));
        }
    }
    if upper.contains("TEXT") {
        return Some(("TEXT".to_string(), None, ColumnStorage::Text));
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
        let storage = match base_type {
            "String" => ColumnStorage::Text,
            "Bytes" => ColumnStorage::Binary,
            _ => continue,
        };

        let Some((hint, confidence)) = classify_crypto_column(field_name, model_name) else {
            continue;
        };

        let (declared_type, max_length) = match storage {
            ColumnStorage::Text => parse_prisma_string_attr(line),
            ColumnStorage::Binary => parse_prisma_bytes_attr(line),
        };
        store.schemas.push(SchemaFact {
            source: SchemaSource::Prisma,
            table_name: model_name.clone(),
            column_name: field_name.to_string(),
            artifact_hint: hint,
            confidence,
            storage,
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

fn parse_prisma_bytes_attr(line: &str) -> (String, Option<usize>) {
    for attr in ["@db.VarBinary(", "@db.Binary("] {
        if let Some(pos) = line.find(attr) {
            let after = &line[pos + attr.len()..];
            if let Some(end) = after.find(')')
                && let Ok(n) = after[..end].trim().parse::<usize>()
            {
                return (format!("{attr}{n})"), Some(n));
            }
        }
    }
    if line.contains("@db.TinyBlob") {
        return ("@db.TinyBlob".to_string(), Some(255));
    }
    ("Bytes".to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_positive_and_excludes_negative_columns() {
        use ArtifactConfidence::{Ambiguous, High};
        let cases = [
            ("access_token", "accounts", ArtifactHint::Token, High),
            ("accessToken", "Account", ArtifactHint::Token, High),
            ("id_token", "accounts", ArtifactHint::Token, High),
            ("google_id_token", "users", ArtifactHint::Token, High),
            ("session_jwt", "users", ArtifactHint::Token, High),
            ("jws_signature", "events", ArtifactHint::Signature, High),
            ("publicKey", "devices", ArtifactHint::PublicKey, High),
            ("x509_chain", "devices", ArtifactHint::Certificate, High),
            // Generic names stay ambiguous without a corroborating table name...
            ("token", "devices", ArtifactHint::Token, Ambiguous),
            ("auth_token", "users", ArtifactHint::Token, Ambiguous),
            ("signature", "documents", ArtifactHint::Signature, Ambiguous),
            (
                "client_cert",
                "devices",
                ArtifactHint::Certificate,
                Ambiguous,
            ),
            // ...and become high-confidence when the table corroborates them.
            ("token", "user_sessions", ArtifactHint::Token, High),
            ("token", "public.\"OAuthTokens\"", ArtifactHint::Token, High),
            ("sig", "jwt_audit", ArtifactHint::Signature, High),
            ("cert", "tls_certificates", ArtifactHint::Certificate, High),
        ];
        for (col, table, hint, confidence) in cases {
            assert_eq!(
                classify_crypto_column(col, table),
                Some((hint, confidence)),
                "{table}.{col}"
            );
        }

        // Negative exclusions must yield None, whatever the table.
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
            "password_reset_token",
            "verification_token",
            "invite_token",
            "mfa_token",
            "otp_token",
            "fcm_token",
            "device_token",
            "push_token",
            "stripe_token",
            "next_page_token",
            "remember_token",
            "cert_fingerprint",
            "cert_serial",
            "certificate_url",
            "jwt_kid",
            "signature_algorithm",
            "signal",
            "assigned_to",
        ] {
            assert_eq!(
                classify_crypto_column(col, "auth_sessions"),
                None,
                "false positive for {col}"
            );
        }
    }

    #[test]
    fn parses_binary_sql_and_prisma_columns() {
        let sql = r#"
CREATE TABLE devices (
    id BIGINT PRIMARY KEY,
    public_key VARBINARY(1024),
    signature BINARY(64),
    certificate BYTEA,
    access_token VARCHAR(255) CHARACTER SET binary
);
"#;
        let mut store = FactStore::default();
        extract(
            "db/devices.sql",
            sql.as_bytes(),
            FileKind::SqlSchema,
            &mut store,
        );
        let cols: Vec<_> = store
            .schemas
            .iter()
            .map(|f| (f.column_name.as_str(), f.storage, f.max_length))
            .collect();
        assert_eq!(
            cols,
            vec![
                ("public_key", ColumnStorage::Binary, Some(1024)),
                ("signature", ColumnStorage::Binary, Some(64)),
                ("certificate", ColumnStorage::Binary, None),
                ("access_token", ColumnStorage::Text, Some(255)),
            ]
        );

        let prisma = r#"
model Device {
  id        Int    @id
  publicKey Bytes  @db.VarBinary(1024)
  token     String @db.VarChar(255)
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
        assert_eq!(store.schemas[0].storage, ColumnStorage::Binary);
        assert_eq!(store.schemas[0].max_length, Some(1024));
        assert_eq!(store.schemas[1].confidence, ArtifactConfidence::Ambiguous);
    }

    #[test]
    fn fallback_parser_keeps_binary_and_text_apart() {
        let sql = r#"
CREATE TABLE ${schema}.certs (
    cert VARBINARY(4096),
    token VARCHAR(255) CHARACTER SET binary
);
"#;
        let mut store = FactStore::default();
        extract(
            "db/flyway.sql",
            sql.as_bytes(),
            FileKind::SqlSchema,
            &mut store,
        );
        assert_eq!(store.schemas.len(), 2);
        assert_eq!(store.schemas[0].storage, ColumnStorage::Binary);
        assert_eq!(store.schemas[0].max_length, Some(4096));
        assert_eq!(store.schemas[0].confidence, ArtifactConfidence::High);
        assert_eq!(store.schemas[1].storage, ColumnStorage::Text);
        assert_eq!(store.schemas[1].confidence, ArtifactConfidence::Ambiguous);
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
