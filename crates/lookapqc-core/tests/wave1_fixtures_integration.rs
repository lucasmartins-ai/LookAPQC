//! Expected rule sets for the three wave-1 fixtures (spec §6.1).
//!
//! Every fixture also carries one `LPQC009` ClientHello size advisory: each TLS configuration
//! that can offer `X25519MLKEM768` projects a ClientHello above one 1500 B MTU segment.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use lookapqc_core::{
    Finding, LookapqcConfig, ReadinessStatus, Report, SizeBudgetStatus, scan_repo,
};

fn fixture_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn scan_fixture(name: &str) -> Report {
    let report = scan_repo(&fixture_dir(name), &LookapqcConfig::default(), None)
        .unwrap_or_else(|err| panic!("{name}: {err}"));
    assert!(
        report.diagnostics.is_empty(),
        "{name}: unexpected diagnostics {:#?}",
        report.diagnostics
    );
    report
}

fn rule_set(report: &Report) -> BTreeSet<&str> {
    report.findings.iter().map(|f| f.rule.as_str()).collect()
}

fn findings<'r>(report: &'r Report, rule: &str) -> Vec<&'r Finding> {
    report.findings.iter().filter(|f| f.rule == rule).collect()
}

fn only<'r>(report: &'r Report, rule: &str) -> &'r Finding {
    let matches = findings(report, rule);
    assert_eq!(matches.len(), 1, "expected one {rule}: {matches:#?}");
    matches[0]
}

fn overflow_limit(finding: &Finding) -> usize {
    let budget = finding
        .size_budget
        .as_ref()
        .unwrap_or_else(|| panic!("{} has no size budget", finding.rule));
    assert_eq!(
        budget.status,
        SizeBudgetStatus::SizeOverflow,
        "{finding:#?}"
    );
    budget.limit_bytes
}

fn has_related(finding: &Finding, path: &str) -> bool {
    finding.related.iter().any(|s| s.path == path)
}

#[test]
fn java_spring_jwt_jpa_blocks_the_kex_pin_on_jdk_21_and_flags_every_jwt_surface() {
    let report = scan_fixture("java-spring-jwt-jpa");
    assert_eq!(
        rule_set(&report),
        BTreeSet::from([
            "LPQC004", "LPQC007", "LPQC008", "LPQC009", "LPQC011", "LPQC012", "LPQC013",
        ]),
        "{:#?}",
        report.findings
    );

    // The setNamedGroups pin sits on a JDK 21 final image (below the JDK 27 boundary).
    let tls = "src/main/java/com/acme/tls/TlsConfig.java";
    let pin = findings(&report, "LPQC004")
        .into_iter()
        .find(|f| f.primary.path == tls && f.current_alg == "secp256r1,x25519")
        .expect("LPQC004 on the setNamedGroups pin");
    assert_eq!(pin.readiness, ReadinessStatus::BlockedByRuntime);
    assert!(has_related(pin, "Dockerfile"));

    let jwt = only(&report, "LPQC007");
    assert_eq!(
        jwt.primary.path,
        "src/main/java/com/acme/auth/AuthController.java"
    );
    assert_eq!(jwt.current_alg, "RS256");
    assert!(has_related(jwt, "pom.xml"));

    let header = only(&report, "LPQC011");
    assert_eq!(overflow_limit(header), 4096);
    assert!(has_related(
        header,
        "src/main/resources/application.properties"
    ));

    let column = only(&report, "LPQC012");
    assert_eq!(
        column.primary.path,
        "src/main/java/com/acme/auth/SessionRecord.java"
    );
    assert!(column.current_alg.contains("publicKey"));
    assert_eq!(overflow_limit(column), 255);

    let cookie = only(&report, "LPQC013");
    assert!(cookie.current_alg.contains("access_token"));
    assert_eq!(overflow_limit(cookie), 4096);

    let signer = only(&report, "LPQC008");
    assert_eq!(
        signer.primary.path,
        "src/main/java/com/acme/auth/SigningKeys.java"
    );
    assert_eq!(signer.current_alg, "RSA");

    assert!(only(&report, "LPQC009").is_advisory());
    assert!(
        report.findings.iter().all(|f| !f.safe_to_codemod),
        "nothing in a legacy-JDK service may be codemod-safe: {:#?}",
        report.findings
    );
}

#[test]
fn jvm_kotlin_scala_pinned_marks_both_pins_safe_on_a_jdk_27_final_image() {
    let report = scan_fixture("jvm-kotlin-scala-pinned");
    assert_eq!(
        rule_set(&report),
        BTreeSet::from(["LPQC001", "LPQC003", "LPQC008", "LPQC009"]),
        "{:#?}",
        report.findings
    );

    // The final-stage eclipse-temurin:27 image beats the Gradle toolchain 21 build target, so
    // both Kotlin pins resolve with image evidence and are safe to codemod.
    let kotlin = "src/main/kotlin/com/acme/edge/TlsClient.kt";
    let pins = findings(&report, "LPQC003");
    let mut pinned: Vec<&str> = pins.iter().map(|f| f.current_alg.as_str()).collect();
    pinned.sort_unstable();
    assert_eq!(pinned, ["TLSv1.2", "secp256r1,x25519"], "{pins:#?}");
    for pin in pins {
        assert_eq!(pin.primary.path, kotlin);
        assert_eq!(pin.readiness, ReadinessStatus::BlockedByPin);
        assert!(pin.safe_to_codemod, "{pin:#?}");
        assert!(has_related(pin, "Dockerfile"));
    }

    let scala = "src/main/scala/com/acme/signing/TokenSigner.scala";
    let draft = only(&report, "LPQC001");
    assert_eq!(draft.primary.path, scala);
    assert_eq!(draft.readiness, ReadinessStatus::ObsoleteDraft);
    assert_eq!(draft.current_alg, "Kyber768");

    let signer = only(&report, "LPQC008");
    assert_eq!(signer.primary.path, scala);
    assert_eq!(signer.current_alg, "RSA");

    assert!(only(&report, "LPQC009").is_advisory());
}

#[test]
fn dotnet_kestrel_efcore_pins_tls12_safely_and_records_the_mldsa_asset() {
    let report = scan_fixture("dotnet-kestrel-efcore");
    assert_eq!(
        rule_set(&report),
        BTreeSet::from([
            "LPQC003", "LPQC007", "LPQC009", "LPQC011", "LPQC012", "LPQC013",
        ]),
        "{:#?}",
        report.findings
    );

    // aspnet:10.0-resolute ships OpenSSL 3.5, so the TLS 1.2 cap is the only blocker.
    let pin = only(&report, "LPQC003");
    assert_eq!(pin.primary.path, "Tls/TlsSetup.cs");
    assert_eq!(pin.current_alg, "TLSv1.2");
    assert_eq!(pin.readiness, ReadinessStatus::BlockedByPin);
    assert!(pin.safe_to_codemod);
    assert!(has_related(pin, "Dockerfile"));

    let jwt = only(&report, "LPQC007");
    assert_eq!(jwt.primary.path, "Auth/TokenService.cs");
    assert_eq!(jwt.current_alg, "RS256");

    let header = only(&report, "LPQC011");
    assert_eq!(overflow_limit(header), 4096);
    assert!(has_related(header, "appsettings.json"));

    let column = only(&report, "LPQC012");
    assert_eq!(column.primary.path, "Data/ApiClient.cs");
    assert!(column.current_alg.contains("PublicKey"));
    assert_eq!(overflow_limit(column), 512);

    let cookie = only(&report, "LPQC013");
    assert!(cookie.current_alg.contains("access_token"));
    assert_eq!(overflow_limit(cookie), 4096);

    assert!(only(&report, "LPQC009").is_advisory());

    let quantum_safe: Vec<_> = report
        .assets
        .iter()
        .filter(|a| a.readiness == ReadinessStatus::QuantumSafe)
        .collect();
    assert_eq!(quantum_safe.len(), 1, "{:#?}", report.assets);
    assert_eq!(quantum_safe[0].span.path, "Crypto/PqcSigner.cs");
    // `MLDsaAlgorithm.MLDsa65` must keep its parameter set.
    assert_eq!(quantum_safe[0].name, "ML-DSA-65");
    assert_eq!(quantum_safe[0].parameter_set.as_deref(), Some("ML-DSA-65"));
}
