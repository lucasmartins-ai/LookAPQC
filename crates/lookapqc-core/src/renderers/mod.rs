pub mod agent_json;
pub mod cyclonedx;
pub mod sarif;
pub mod terminal;

use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::CoreError;
use crate::model::Report;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Terminal,
    AgentJson,
    Cyclonedx,
    Sarif,
}

pub fn render(report: &Report, format: OutputFormat, no_color: bool) -> Result<String, CoreError> {
    match format {
        OutputFormat::Terminal => Ok(terminal::render(report, no_color)),
        OutputFormat::AgentJson => agent_json::render(report),
        OutputFormat::Cyclonedx => cyclonedx::render(report),
        OutputFormat::Sarif => sarif::render(report),
    }
}

/// Formats a `SystemTime` as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) using pure `std`.
pub fn format_utc_rfc3339(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar, UTC epoch = 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn report_with_db(overridden: bool) -> Report {
        let db = crate::compat::CompatDb::load_embedded().unwrap();
        let mut report = crate::engines::correlate(
            &crate::model::FactStore::default(),
            &crate::config::LookapqcConfig::default(),
            &db,
            None,
        )
        .unwrap();
        assert_eq!(report.compat_db_version, db.db_version());
        assert!(!report.compat_db_overridden);
        report.compat_db_overridden = overridden;
        report
    }

    fn json(report: &Report, format: OutputFormat) -> serde_json::Value {
        serde_json::from_str(&render(report, format, true).unwrap()).unwrap()
    }

    #[test]
    fn renderers_accept_wave1_languages() {
        use crate::model::{CryptoFact, CryptoPurpose, FactStore, Language, SourceSpan};
        let mut store = FactStore::default();
        for (i, language) in [
            Language::Java,
            Language::Kotlin,
            Language::Scala,
            Language::CSharp,
        ]
        .into_iter()
        .enumerate()
        {
            store.cryptos.push(CryptoFact {
                language,
                library: "jca".into(),
                api_symbol: "Signature.getInstance".into(),
                algorithm: "SHA256withRSA".into(),
                purpose: CryptoPurpose::SignatureLongLived,
                is_explicit_pin: true,
                is_obsolete_draft: false,
                span: SourceSpan::new("src/Signer.x", i as u32 + 1, i as u32 + 1, 1, 30),
                enclosing_symbol: Some(format!("acme.Signer#sign{i}")),
            });
        }
        store.sort_canonical();
        let report = crate::engines::correlate(
            &store,
            &crate::config::LookapqcConfig::default(),
            &crate::compat::CompatDb::load_embedded().unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|f| f.rule == "LPQC008")
                .count(),
            4
        );
        for format in [
            OutputFormat::Terminal,
            OutputFormat::AgentJson,
            OutputFormat::Cyclonedx,
            OutputFormat::Sarif,
        ] {
            let out = render(&report, format, true).unwrap();
            assert!(out.contains("src/Signer.x"), "{format:?}");
        }
    }

    #[test]
    fn compat_db_metadata_is_present_in_every_machine_format() {
        for overridden in [false, true] {
            let report = report_with_db(overridden);
            let version = report.compat_db_version.clone();

            let aj = json(&report, OutputFormat::AgentJson);
            assert_eq!(aj["schema_version"], "1.1");
            assert_eq!(aj["compat_db_version"], version.as_str());
            assert_eq!(aj["compat_db_overridden"], overridden);

            let cdx = json(&report, OutputFormat::Cyclonedx);
            let props = cdx["metadata"]["properties"].as_array().unwrap();
            let prop = |name: &str| {
                props
                    .iter()
                    .find(|p| p["name"] == name)
                    .map(|p| p["value"].clone())
            };
            assert_eq!(
                prop("lookapqc:compat_db_version"),
                Some(version.as_str().into())
            );
            assert_eq!(
                prop("lookapqc:compat_db_overridden"),
                Some(overridden.to_string().into())
            );

            let sarif = json(&report, OutputFormat::Sarif);
            let run_props = &sarif["runs"][0]["properties"];
            assert_eq!(run_props["compatDbVersion"], version.as_str());
            assert_eq!(run_props["compatDbOverridden"], overridden);
        }
    }

    #[test]
    fn formats_utc_rfc3339_accurately() {
        assert_eq!(format_utc_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        // 2026-12-04T08:00:00Z = 1796428800 seconds since epoch? Let's verify exact known timestamp:
        // Days from 1970-01-01 to 2026-12-04: 20791 * 86400 + 8*3600 = 1796371200? Let's check reverse:
        // 2026-01-01 is 20454 days -> 20454 + 31(Jan)+28(Feb)+31(Mar)+30(Apr)+31(May)+30(Jun)+31(Jul)+31(Aug)+30(Sep)+31(Oct)+30(Nov)+3 = 20791
        let t = UNIX_EPOCH + Duration::from_secs(20_791 * 86_400 + 8 * 3_600);
        assert_eq!(format_utc_rfc3339(t), "2026-12-04T08:00:00Z");
    }
}
