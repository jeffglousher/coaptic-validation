//! Multi-impl plugtest + pcap grade (`cargo test -p coaptic-plugtest`).

use coaptic_plugtest::catalog;
use coaptic_plugtest::grade::Catalog;
use coaptic_plugtest::runner::{self, Pair};

#[test]
fn catalog_matches_vendored_yaml() {
    catalog::assert_ids_match_yaml();
}

#[test]
fn golden_catalog_parses_and_covers_tds() {
    let cat = Catalog::load().expect("expectations/catalog.json");
    for id in catalog::CORE
        .iter()
        .chain(catalog::BLOCK)
        .chain(catalog::OBS)
        .chain(catalog::LINK)
        .chain(catalog::DTLS)
    {
        assert!(cat.tds.contains_key(*id), "golden file missing {id}");
    }
}

fn token_exchange(request: &[u8], echo: &[u8], body: bool) -> coaptic_plugtest::pcap::Capture {
    let cap = coaptic_plugtest::pcap::Capture::new();
    let client = "127.0.0.1:1".parse().unwrap();
    let server = "127.0.0.1:2".parse().unwrap();
    let mut get = vec![0x40 | request.len() as u8, 1, 0, 7];
    get.extend_from_slice(request);
    get.extend_from_slice(b"\xb4test");
    let mut reply = vec![0x60 | echo.len() as u8, 69, 0, 7];
    reply.extend_from_slice(echo);
    reply.push(0xc0); // Content-Format 0
    if body {
        reply.extend_from_slice(b"\xffok");
    }
    cap.push(client, server, &get, false);
    cap.push(server, client, &reply, false);
    cap
}

#[test]
fn token_fixture_grades_the_actual_request_and_its_echo() {
    let catalog = Catalog::load().unwrap();
    for n in 0..=8 {
        let token = vec![0x55; n];
        let capture = token_exchange(&token, &token, true);
        for (td, expected) in [("TD_COAP_CORE_10", n > 0), ("TD_COAP_CORE_12", n == 0)] {
            assert_eq!(catalog.grade(td, &capture).is_ok(), expected, "{td} {n}");
            let other = vec![0x66; n.max(1)];
            assert!(
                catalog
                    .grade(td, &token_exchange(&token, &other, true))
                    .is_err()
            );
            assert!(
                catalog
                    .grade(td, &token_exchange(&token, &token, false))
                    .is_err()
            );
        }
    }
}

#[test]
fn token_fixture_rejects_conflicting_taps_in_either_order() {
    let catalog = Catalog::load().unwrap();
    for body in [true, false] {
        let cap = token_exchange(b"a", b"a", body);
        cap.extend_from(&token_exchange(b"a", b"a", !body));
        assert!(catalog.grade("TD_COAP_CORE_10", &cap).is_err());
    }
    for (a, b) in [(&b""[..], &b"a"[..]), (b"a", b""), (b"a", b"b")] {
        let cap = token_exchange(a, a, true);
        cap.extend_from(&token_exchange(b, b, true));
        for td in ["TD_COAP_CORE_10", "TD_COAP_CORE_12"] {
            assert!(catalog.grade(td, &cap).is_err());
        }
    }
}

#[test]
fn token_fixture_does_not_credit_a_different_stimulus_to_any_direction() {
    for pair in runner::default_pairs() {
        for (id, token) in [
            ("TD_COAP_CORE_10", &b""[..]),
            ("TD_COAP_CORE_11", b""),
            ("TD_COAP_CORE_12", b"12345678"),
        ] {
            let r = runner::TdResult {
                id: id.into(),
                pair,
                error: Some("grade failure".into()),
                block_starts: Vec::new(),
                capture: coaptic_plugtest::pcap::Capture::from_packets(
                    token_exchange(token, token, true).snapshot()[..1].to_vec(),
                ),
            };
            assert_eq!(verdict(&r), Verdict::WrongTokenLength);
            assert_eq!(census_row(&r, &verdict(&r))["status"], "WRONG_TOKEN_LENGTH");
        }
    }
}

#[test]
fn token_fixture_rejects_protected_or_ambiguous_evidence() {
    for protected in [false, true] {
        let cap = token_exchange(b"", b"", true);
        let mut packets = cap.snapshot();
        if protected {
            packets[1].decrypted = true;
        } else {
            let mut reverse = token_exchange(b"a", b"a", true).snapshot().remove(0);
            std::mem::swap(&mut reverse.src, &mut reverse.dst);
            packets.push(reverse);
        }
        let r = runner::TdResult {
            id: "TD_COAP_CORE_12".into(),
            pair: runner::default_pairs()[0],
            error: Some("grade failure".into()),
            block_starts: Vec::new(),
            capture: coaptic_plugtest::pcap::Capture::from_packets(packets),
        };
        assert_eq!(verdict(&r), Verdict::Fail);
        assert!(Catalog::load().unwrap().grade(&r.id, &r.capture).is_err());
    }
}

#[test]
fn token_fixture_separate_response_must_follow_the_empty_ack() {
    use coaptic_plugtest::pcap::{Capture, Packet};
    let client = "127.0.0.1:1".parse().unwrap();
    let server = "127.0.0.1:2".parse().unwrap();
    let send = |t_ns, src, dst, bytes: &[u8]| Packet {
        t_ns,
        src,
        dst,
        bytes: bytes.to_vec(),
        decrypted: false,
    };
    let reply = b"\x41\x45\x00\x08a\xc0\xffseparate-payload";
    let packets = vec![
        send(1, client, server, b"\x41\x01\x00\x07a\xb8separate"),
        send(3, server, client, b"\x60\x00\x00\x07"),
        send(4, server, client, reply),
        send(5, client, server, b"\x60\x00\x00\x08"),
    ];
    let catalog = Catalog::load().unwrap();
    let td = "TD_COAP_CORE_11";
    catalog
        .grade(td, &Capture::from_packets(packets.clone()))
        .unwrap();
    for index in [1, 4] {
        let mut early = packets.clone();
        early.insert(index, send(2, server, client, reply));
        assert!(catalog.grade(td, &Capture::from_packets(early)).is_err());
    }
}

#[test]
fn core_goldens_do_not_blanket_allow_extra() {
    let cat = Catalog::load().expect("expectations/catalog.json");
    for id in catalog::CORE {
        let td = cat.tds.get(*id).expect(id);
        assert!(
            !td.allow_extra,
            "{id}: CORE must not set allow_extra without a per-TD reason"
        );
    }
}

#[test]
fn out_of_scope_6lowpan_scenarios_are_explicitly_skipped() {
    for id in catalog::lowpan_ids() {
        let reason = catalog::skip_reason(id).expect("6LoWPAN must skip");
        assert!(reason.contains("6LoWPAN"), "{id}: {reason}");
        assert!(
            reason.contains("outside the accepted 0.0.10"),
            "{id}: {reason}"
        );
    }
}

#[test]
fn unqualified_scenarios_cannot_report_pass() {
    for id in catalog::CORE
        .iter()
        .chain(catalog::BLOCK)
        .chain(catalog::OBS)
        .chain(catalog::LINK)
        .chain(catalog::DTLS)
    {
        if let Some(reason) = catalog::skip_reason(id) {
            for result in runner::run_suite(&[*id], &runner::default_pairs()) {
                assert_eq!(
                    result.error.as_deref(),
                    Some(format!("SKIP: {reason}").as_str()),
                    "{id}"
                );
                assert!(result.capture.snapshot().is_empty());
            }
        }
    }
    assert_eq!(
        catalog::skip_reason("TD_COAP_DTLS_01").is_none(),
        cfg!(feature = "dtls")
    );
    assert!(catalog::skip_reason("TD_COAP_DTLS_04").is_some());
}

// Only fixed status codes and the identities checked by assert_suite may leave
// the test process. Error strings and packet contents stay out of this file.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Verdict {
    Pass,
    Fail,
    Skip,
    UnexpectedSkip,
    WrongTokenLength,
    EmptyCapture,
}

fn verdict(r: &runner::TdResult) -> Verdict {
    use coaptic_plugtest::grade::{TokenFixtureError, check_token_fixture};
    if matches!(
        r.id.as_str(),
        "TD_COAP_CORE_10" | "TD_COAP_CORE_11" | "TD_COAP_CORE_12"
    ) {
        let packets = r.capture.snapshot();
        if !packets.is_empty() {
            match check_token_fixture(&r.id, &packets) {
                Err(TokenFixtureError::WrongTokenLength) => return Verdict::WrongTokenLength,
                Err(TokenFixtureError::ConflictingCapture) => return Verdict::Fail,
                Ok(()) => {}
            }
        }
    }
    match r.error.as_deref() {
        Some(e) if e.starts_with("SKIP:") => {
            let mixed_observe = r.id == "TD_COAP_OBS_02" && r.pair.server == "coap-rs";
            let transport_gap =
                catalog::DTLS.contains(&r.id.as_str()) && catalog::skip_reason(&r.id).is_some();
            if mixed_observe || transport_gap {
                Verdict::Skip
            } else {
                Verdict::UnexpectedSkip
            }
        }
        Some(_) => Verdict::Fail,
        None if r.capture.snapshot().is_empty() => Verdict::EmptyCapture,
        None => Verdict::Pass,
    }
}

fn census_row(r: &runner::TdResult, status: &Verdict) -> serde_json::Value {
    serde_json::json!({
        "id": r.id, "client": r.pair.client, "server": r.pair.server, "status": status,
    })
}

fn census_report(
    name: &str,
    rows: &[serde_json::Value],
    source: Option<[&str; 4]>,
) -> serde_json::Value {
    let Some([suite, library, run, attempt]) = source else {
        return serde_json::json!({
            "schema": "plugtest-census/19", "group": name, "rows": rows,
        });
    };
    for revision in [suite, library] {
        assert!(
            revision.len() == 40
                && revision
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid census source pin"
        );
    }
    for field in [run, attempt] {
        assert!(
            (1..=20).contains(&field.len())
                && !field.starts_with('0')
                && field.bytes().all(|b| b.is_ascii_digit()),
            "invalid census run or attempt"
        );
    }
    serde_json::json!({
        "schema": "plugtest-census/20", "group": name, "rows": rows,
        "acquisition": {"suite": suite, "library": library, "run": run, "attempt": attempt},
    })
}

#[test]
fn census_limits_the_hosted_identity_to_source_and_attempt() {
    let suite = "a".repeat(40);
    let library = "b".repeat(40);
    let rows = [serde_json::json!({"status": "FAIL"})];
    let report = census_report("OBS", &rows, Some([&suite, &library, "123", "2"]));
    assert_eq!(
        report,
        serde_json::json!({
            "schema": "plugtest-census/20", "group": "OBS", "rows": rows,
            "acquisition": {"suite": suite, "library": library, "run": "123", "attempt": "2"},
        })
    );
    assert_eq!(
        census_report("OBS", &rows, None)["schema"],
        "plugtest-census/19"
    );
}

#[test]
#[should_panic(expected = "invalid census run or attempt")]
fn census_rejects_noncanonical_attempts() {
    let revision = "a".repeat(40);
    census_report("OBS", &[], Some([&revision, &revision, "1", "02"]));
}

fn identified_report(name: &str, rows: &[serde_json::Value]) -> serde_json::Value {
    // Read only the four public identifiers. A hosted run must never fall
    // back to a local receipt when an identity is absent or malformed.
    if std::env::var_os("GITHUB_ACTIONS").is_some() {
        let fields = [
            "COAPTIC_PREPARED_CAPTURE_SUITE",
            "COAPTIC_PREPARED_CAPTURE_CORE",
            "GITHUB_RUN_ID",
            "GITHUB_RUN_ATTEMPT",
        ]
        .map(|key| std::env::var(key).expect("missing hosted census identity"));
        census_report(name, rows, Some(fields.each_ref().map(String::as_str)))
    } else {
        census_report(name, rows, None)
    }
}

fn save_census(name: &str, rows: &[serde_json::Value]) {
    let Some(dir) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") else {
        return;
    };
    // The focused CORE_01 check overlaps the full CORE group.
    if name == "CORE_01" {
        return;
    }
    assert!(matches!(name, "CORE" | "BLOCK" | "LINK" | "OBS" | "DTLS"));
    let report = identified_report(name, rows);
    let dir = std::path::PathBuf::from(dir).join("census");
    std::fs::create_dir_all(&dir).unwrap();
    let file = std::fs::File::create_new(dir.join(format!("{name}.json")))
        .expect("use a fresh plugtest capture directory for each run");
    serde_json::to_writer(file, &report).unwrap();
}

#[test]
fn census_preserves_failures_without_exporting_diagnostics_or_packets() {
    let mut r = runner::TdResult {
        id: "TD_COAP_CORE_01".into(),
        pair: Pair {
            client: "coaptic",
            server: "coap-rs",
        },
        error: None,
        block_starts: Vec::new(),
        capture: coaptic_plugtest::pcap::Capture::new(),
    };
    assert_eq!(verdict(&r), Verdict::EmptyCapture);
    let src = "127.0.0.1:50001".parse().unwrap();
    let dst = "127.0.0.1:50002".parse().unwrap();
    r.capture.push(src, dst, b"fixture bytes", false);
    assert_eq!(verdict(&r), Verdict::Pass);
    r.error = Some("fixture diagnostic".into());
    assert_eq!(
        census_row(&r, &verdict(&r)),
        serde_json::json!({
            "id": "TD_COAP_CORE_01", "client": "coaptic", "server": "coap-rs", "status": "FAIL"
        })
    );
    r.error = Some("SKIP: fixture diagnostic".into());
    assert_eq!(verdict(&r), Verdict::UnexpectedSkip);
    r.id = "TD_COAP_OBS_02".into();
    assert_eq!(verdict(&r), Verdict::Skip);
    for id in ["TD_COAP_OBS_01", "TD_COAP_OBS_13", "TD_COAP_OBS_14"] {
        r.id = id.into();
        assert_eq!(verdict(&r), Verdict::UnexpectedSkip);
    }
}

fn assert_suite(name: &str, ids: &[&str], pairs: &[Pair]) {
    let results = runner::run_suite(ids, pairs);
    assert!(!ids.is_empty(), "{name} must select at least one scenario");
    let required = [
        Pair {
            client: "coaptic",
            server: "coaptic",
        },
        Pair {
            client: "coap-rs",
            server: "coaptic",
        },
        Pair {
            client: "coaptic",
            server: "coap-rs",
        },
    ];
    assert_eq!(results.len(), ids.len() * required.len(), "{name} census");
    for id in ids {
        for pair in required {
            assert_eq!(
                results
                    .iter()
                    .filter(|r| r.id == *id && r.pair == pair)
                    .count(),
                1,
                "{id} {} missing or repeated",
                pair.label()
            );
        }
    }
    let mut failed = Vec::new();
    let mut rows = Vec::with_capacity(results.len());
    for r in &results {
        if matches!(
            r.id.as_str(),
            "TD_COAP_OBS_04" | "TD_COAP_OBS_05" | "TD_COAP_OBS_07" | "TD_COAP_OBS_08"
        ) && r.pair.server == "coaptic"
        {
            save_observe_capture(r, &format!("{}-scheduled", r.pair.client));
        }
        if r.pair.client == "coap-rs"
            && matches!(r.id.as_str(), "TD_COAP_OBS_06" | "TD_COAP_OBS_11")
        {
            save_observe_trial(r, "");
        }
        if matches!(
            r.id.as_str(),
            "TD_COAP_OBS_01"
                | "TD_COAP_OBS_04"
                | "TD_COAP_OBS_05"
                | "TD_COAP_OBS_06"
                | "TD_COAP_OBS_07"
                | "TD_COAP_OBS_08"
                | "TD_COAP_OBS_09"
                | "TD_COAP_OBS_10"
                | "TD_COAP_OBS_11"
                | "TD_COAP_OBS_12"
        ) && r.pair.server == "coap-rs"
        {
            save_observe_trial(r, "-server");
        }
        if matches!(r.id.as_str(), "TD_COAP_OBS_13" | "TD_COAP_OBS_14")
            && r.pair.server == "coap-rs"
        {
            save_stock_blocks(r, false);
        }
        let status = verdict(r);
        let error = r.error.as_deref().unwrap_or("empty capture");
        match status {
            Verdict::Skip => eprintln!("SKIP  {name} {} {}  ({error})", r.id, r.pair.label()),
            Verdict::Pass => eprintln!("PASS  {name} {} {}", r.id, r.pair.label()),
            Verdict::UnexpectedSkip
            | Verdict::Fail
            | Verdict::EmptyCapture
            | Verdict::WrongTokenLength => {
                eprintln!("FAIL  {name} {} {}  {error}", r.id, r.pair.label());
                failed.push(format!("{} {}: {error}", r.id, r.pair.label()));
            }
        }
        rows.push(census_row(r, &status));
    }
    // A failed group must still account for every completed position.
    save_census(name, &rows);
    assert!(failed.is_empty(), "{name} failures:\n{}", failed.join("\n"));
}

/// Base GETs must grade green on mixed + same-impl coaptic (success criterion 1).
#[test]
fn td_core_01_pcap_green() {
    assert_suite("CORE_01", &["TD_COAP_CORE_01"], &runner::default_pairs());
}

/// Full direct matrix, separate from the hosted three-direction census.
#[test]
#[ignore = "standalone historical profile, run with --ignored --exact"]
fn td_coap_direct() {
    direct_matrix(false);
}

/// Force the first retrieval to be non-final at any legal UDP block size.
#[test]
#[ignore = "standalone 3,000-byte reply profile, run with --ignored --exact"]
fn td_coap_retrievals() {
    direct_matrix(true);
}

fn direct_matrix(extended: bool) {
    assert!(
        std::env::var_os("COAPTIC_LINK_PROFILE").is_none(),
        "the direct matrix requires the historical LINK profile"
    );
    let mut ids: Vec<_> = catalog::CORE
        .iter()
        .chain(catalog::BLOCK)
        .chain(catalog::LINK)
        .copied()
        .collect();
    assert_eq!(ids.len(), 39);
    if extended {
        ids = vec!["TD_COAP_BLOCK_02", "TD_COAP_BLOCK_05"];
    }
    assert_eq!(
        ids.iter().collect::<std::collections::HashSet<_>>().len(),
        ids.len()
    );
    let order = match std::env::var("COAPTIC_DIRECT_ORDER").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("forward") => "forward",
        Ok("reverse") => {
            ids.reverse();
            "reverse"
        }
        _ => panic!("unknown direct matrix order"),
    };
    let output = std::env::var_os("COAPTIC_DIRECT_CAPTURE_DIR").map(std::path::PathBuf::from);
    if let Some(dir) = &output {
        std::fs::create_dir(dir).expect("use a new private capture directory");
    }
    let mut rows = Vec::new();
    let mut failures = Vec::new();
    let mut pairs = runner::default_pairs();
    pairs.push(Pair {
        client: "coap-rs",
        server: "coap-rs",
    });
    assert_eq!(pairs.len(), 4);
    for client in ["coaptic", "coap-rs"] {
        for server in ["coaptic", "coap-rs"] {
            assert!(pairs.contains(&Pair { client, server }));
        }
    }
    if order == "reverse" {
        pairs.reverse();
    }
    for id in ids {
        for &pair in &pairs {
            let (result, uploads) = if extended {
                runner::run_extended_reply(id, pair)
            } else {
                runner::run_with_uploads(id, pair)
            };
            assert_eq!(result.pair, pair);
            assert_eq!(result.id, id);
            let status = verdict(&result);
            if let Some(dir) = &output {
                let file = std::fs::File::create_new(
                    dir.join(format!("{id}-{}-{}.pcap", pair.client, pair.server)),
                )
                .unwrap();
                result.capture.write_pcap(file).unwrap();
            }
            if status != Verdict::Pass {
                failures.push(format!(
                    "{id} {} {status:?} {:?}",
                    pair.label(),
                    result.error
                ));
            }
            let mut row = census_row(&result, &status);
            row["dropped_request"] = serde_json::json!(result.capture.dropped_request());
            row["handler_calls"] = serde_json::json!(uploads);
            rows.push(row);
        }
    }
    assert_eq!(rows.len(), if extended { 8 } else { 156 });
    if let Some(dir) = &output {
        let file = std::fs::File::create_new(dir.join("results.json")).unwrap();
        let report = serde_json::json!({
            "schema": "direct-matrix/3", "order": order, "rows": rows,
            "profile": if extended { "intermediate-retrieval" } else { "direct" },
            "block_response_bytes": if extended { 3000 } else { 2000 },
        });
        serde_json::to_writer(file, &report).unwrap();
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// Supplemental controls deliberately use a client that can select both
// lengths. Keep these separate from every scheduled role, including repeats.
fn token_control_frames(td: &str, cap: &coaptic_plugtest::pcap::Capture) -> Option<[Vec<u8>; 2]> {
    let token: &[u8] = match td {
        "TD_COAP_CORE_12" => &[],
        "TD_COAP_CORE_10" => &[0xc0, 0xc1, 0xc2, 0xc3],
        _ => return None,
    };
    let packets = cap.snapshot();
    let [q, a] = packets.as_slice() else {
        return None;
    };
    if q.decrypted
        || a.decrypted
        || q.src == q.dst
        || q.src != a.dst
        || q.dst != a.src
        || !q.src.ip().is_loopback()
        || !q.dst.ip().is_loopback()
        || q.src.port() == 0
        || q.dst.port() == 0
        || q.t_ns > a.t_ns
    {
        return None;
    }
    // Only allow the fixed public GET and response. No socket addresses,
    // unknown options, random tokens, or diagnostics enter the receipt.
    let mid = q.bytes.get(2..4)?;
    let tkl = u8::try_from(token.len()).ok()?;
    let get = [&[0x40 | tkl, 1][..], mid, token, b"\xb4test"].concat();
    let content = [
        &[0x60 | tkl, 69][..],
        mid,
        token,
        b"\xc0\xff",
        coaptic_plugtest::site::TEST_BODY,
    ]
    .concat();
    if q.bytes != get || a.bytes != content {
        return None;
    }
    Some([q.bytes.clone(), a.bytes.clone()])
}

#[test]
fn token_fixture_export_refuses_extra_or_foreign_data() {
    for (td, token) in [
        ("TD_COAP_CORE_10", &[0xc0, 0xc1, 0xc2, 0xc3][..]),
        ("TD_COAP_CORE_12", &[][..]),
    ] {
        let cap = token_exchange(token, token, true);
        assert!(token_control_frames(td, &cap).is_none());
        let mut packets = cap.snapshot();
        let n = packets[1].bytes.len();
        packets[1].bytes.truncate(n - 2);
        packets[1]
            .bytes
            .extend_from_slice(coaptic_plugtest::site::TEST_BODY);
        let check =
            |data| token_control_frames(td, &coaptic_plugtest::pcap::Capture::from_packets(data));
        assert!(check(packets.clone()).is_some());
        for i in 0..2 {
            for j in 0..packets[i].bytes.len() {
                let mut changed = packets.clone();
                changed[i].bytes[j] ^= 1;
                assert!(check(changed).is_none());
            }
        }
        let mut changed = packets.clone();
        changed[0].decrypted = true;
        assert!(check(changed).is_none());
        let mut changed = packets.clone();
        changed[1].src = changed[1].dst;
        assert!(check(changed).is_none());
        let mut changed = packets.clone();
        changed[0].t_ns = 2;
        changed[1].t_ns = 1;
        assert!(check(changed).is_none());
        packets.push(packets[1].clone());
        assert!(check(packets).is_none());
    }
}

#[test]
fn token_server_controls_use_stock_client_for_both_lengths() {
    let mut rows = Vec::new();
    let mut failed = Vec::new();
    for id in ["TD_COAP_CORE_10", "TD_COAP_CORE_12"] {
        for server in ["coaptic", "coap-rs"] {
            let result = runner::run_td(
                id,
                Pair {
                    client: "coap-rs",
                    server,
                },
            );
            let frames = token_control_frames(id, &result.capture);
            let mut status = verdict(&result);
            if status == Verdict::Pass && frames.is_none() {
                status = Verdict::Fail;
            }
            let mut row = census_row(&result, &status);
            if status != Verdict::Pass {
                failed.push((id, server, status));
            }
            row["frames"] = serde_json::json!(frames);
            rows.push(row);
        }
    }
    if let Some(dir) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
        let report = identified_report("TOKEN_CONTROLS", &rows);
        std::fs::create_dir_all(&dir).unwrap();
        let file =
            std::fs::File::create_new(std::path::PathBuf::from(dir).join("token-controls.json"))
                .unwrap();
        serde_json::to_writer(file, &report).unwrap();
    }
    assert!(failed.is_empty(), "supplemental token controls: {failed:?}");
}

#[test]
fn td_coap_core() {
    assert_suite("CORE", catalog::CORE, &runner::default_pairs());
}

#[test]
fn conditional_literal_workflows_refuse_incomplete_or_unowned_evidence() {
    use coaptic::message::{Code, Message, Opt, OptionNumber, decode, encode};
    use coaptic_plugtest::pcap::Capture;
    let catalog = Catalog::load().unwrap();
    let mut pairs = runner::default_pairs();
    pairs.push(Pair {
        client: "coap-rs",
        server: "coap-rs",
    });
    let mut failures = vec![];
    for &id in catalog::CONDITIONAL {
        for &pair in &pairs {
            let result = runner::run_td(id, pair);
            if let Some(folder) = std::env::var_os("COAPTIC_CONDITIONAL_CAPTURE_DIR") {
                let file = format!("{id}-{}-{}.pcap", pair.client, pair.server);
                let target = std::path::PathBuf::from(folder).join(file);
                result
                    .capture
                    .write_pcap(std::fs::File::create_new(target).unwrap())
                    .unwrap();
            }
            if let Some(error) = result.error {
                failures.push(format!("{id} {}: {error}", pair.label()));
                continue;
            }
            let packets = result.capture.snapshot();
            let expected = match id {
                "TD_COAP_CORE_20" => 4,
                "TD_COAP_CORE_21" => 8,
                "TD_COAP_CORE_22" => 12,
                _ => 6,
            };
            let copies = if pair.client == "coaptic" { 2 } else { 1 };
            assert_eq!(packets.len(), expected * copies, "{id} {}", pair.label());
            let refuse =
                |packets| assert!(catalog.grade(id, &Capture::from_packets(packets)).is_err());
            let mut changed = packets.clone();
            changed[0].decrypted = true;
            refuse(changed);
            let mut changed = packets.clone();
            changed[0].t_ns = changed[1].t_ns + 1;
            refuse(changed);
            let mut frozen = packets.clone();
            for p in &mut frozen {
                p.t_ns = packets[0].t_ns;
            }
            refuse(frozen);
            if copies == 2 {
                let mut copy = [&packets[..expected], &packets[..expected]].concat();
                copy[expected].t_ns += 1000;
                refuse(copy);
                refuse(packets[..expected].to_vec());
                refuse([&packets[..expected], &packets[..expected]].concat());
                let mut changed = packets.clone();
                changed[expected].t_ns = packets[0].t_ns - 1;
                refuse(changed);
            }
            if id == "TD_COAP_CORE_22" {
                // Restore the YAML's repeated MID on both the stale PUT
                // and its ACK. A new source port is a distinct endpoint.
                for same in [false, true] {
                    let mut changed = packets.clone();
                    let mut client = packets[6].src;
                    if !same {
                        let free = (1..=u16::MAX)
                            .find(|&port| {
                                packets
                                    .iter()
                                    .all(|p| p.src.port() != port && p.dst.port() != port)
                            })
                            .unwrap();
                        client.set_port(free);
                    }
                    for log in changed.chunks_exact_mut(expected) {
                        log[8].src = client;
                        log[9].dst = client;
                        for p in &mut log[8..10] {
                            p.bytes[2..4].copy_from_slice(&packets[6].bytes[2..4]);
                        }
                    }
                    let grade = catalog.grade(id, &Capture::from_packets(changed));
                    if same {
                        assert!(grade.unwrap_err().contains("reused request MID"));
                    } else {
                        grade.unwrap();
                    }
                }
            }
            let first = packets
                .iter()
                .find(|p| decode(&p.bytes).unwrap().code() == Code::CONTENT)
                .unwrap()
                .bytes
                .clone();
            let last = packets
                .iter()
                .filter(|p| decode(&p.bytes).unwrap().code() == Code::CONTENT)
                .max_by_key(|p| p.t_ns)
                .unwrap()
                .bytes
                .clone();
            for fault in [
                "missing-first",
                "missing-last",
                "endpoint",
                "malformed",
                "query",
                "accept",
                "payload",
                "format",
                "etag",
                "condition",
            ] {
                if fault == "etag" && matches!(id, "TD_COAP_CORE_20" | "TD_COAP_CORE_23") {
                    continue;
                }
                if fault == "condition" && matches!(id, "TD_COAP_CORE_20" | "TD_COAP_CORE_21") {
                    continue;
                }
                let mut changed = Vec::new();
                for packet in &packets {
                    if (fault == "missing-first" && packet.bytes == first)
                        || (fault == "missing-last" && packet.bytes == last)
                    {
                        continue;
                    }
                    let parsed = decode(&packet.bytes).unwrap();
                    let mut bytes = packet.bytes.clone();
                    let mut src = packet.src;
                    if packet.bytes == first {
                        match fault {
                            "endpoint" => src.set_port(1),
                            "malformed" => bytes.truncate(1),
                            "payload" => *bytes.last_mut().unwrap() ^= 1,
                            _ => {}
                        }
                    }
                    let remove = match fault {
                        "format" => Some(12),
                        "etag" => Some(4),
                        "condition" if id == "TD_COAP_CORE_22" => Some(1),
                        "condition" => Some(5),
                        _ => None,
                    };
                    let add = match fault {
                        "query" if parsed.code().is_request() => {
                            Some(Opt::new(OptionNumber::new(15), b"v=2"))
                        }
                        "accept" if parsed.code() == Code::GET => {
                            Some(Opt::new(OptionNumber::new(17), &[41]))
                        }
                        _ => None,
                    };
                    if remove.is_some() || add.is_some() {
                        let mut options: Vec<_> = parsed
                            .options()
                            .filter(|option| Some(option.number().get()) != remove)
                            .chain(add)
                            .collect();
                        options.sort_by_key(|o| o.number().get());
                        let message = Message::new(parsed.ty(), parsed.code(), parsed.message_id())
                            .with_token(parsed.token())
                            .with_options(&options)
                            .with_payload(parsed.payload());
                        let mut wire = [0; 512];
                        let length = encode(&message, &mut wire).unwrap();
                        bytes = wire[..length].to_vec();
                    }
                    changed.push(coaptic_plugtest::pcap::Packet {
                        src,
                        bytes,
                        ..packet.clone()
                    });
                }
                assert!(
                    catalog.grade(id, &Capture::from_packets(changed)).is_err(),
                    "{id} {} accepted {fault}",
                    pair.label()
                );
            }
            eprintln!("conditional checked {id} {} {}", pair.client, pair.server);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn direct_core_capture_rejects_wrong_endpoint_malformed_and_missing_format() {
    use coaptic::message::{Code, Message, decode, encode};
    use coaptic_plugtest::pcap::Capture;
    let result = runner::run_td(
        "TD_COAP_CORE_01",
        Pair {
            client: "coaptic",
            server: "coaptic",
        },
    );
    assert!(result.error.is_none(), "{:?}", result.error);
    for fault in ["endpoint", "malformed", "format"] {
        let changed = Capture::new();
        for packet in result.capture.snapshot() {
            let parsed = decode(&packet.bytes).unwrap();
            let mut bytes = packet.bytes.clone();
            let mut src = packet.src;
            if parsed.code() == Code::CONTENT {
                match fault {
                    "endpoint" => src.set_port(1),
                    "malformed" => bytes.truncate(1),
                    _ => {
                        let options: Vec<_> = parsed
                            .options()
                            .filter(|o| o.number().get() != 12)
                            .collect();
                        let message = Message::new(parsed.ty(), parsed.code(), parsed.message_id())
                            .with_token(parsed.token())
                            .with_options(&options)
                            .with_payload(parsed.payload());
                        let mut wire = [0; 512];
                        let length = encode(&message, &mut wire).unwrap();
                        bytes = wire[..length].to_vec();
                    }
                }
            }
            changed.push(src, packet.dst, &bytes, packet.decrypted);
        }
        assert!(
            Catalog::load()
                .unwrap()
                .grade("TD_COAP_CORE_01", &changed)
                .is_err(),
            "accepted {fault}"
        );
    }
}

#[test]
fn td_coap_block() {
    assert_suite("BLOCK", catalog::BLOCK, &runner::default_pairs());
}

#[test]
fn td_coap_link() {
    let Some(folder) = std::env::var_os("COAPTIC_LINK_CAPTURE_DIR") else {
        assert_suite("LINK", catalog::LINK, &runner::default_pairs());
        return;
    };
    let mut pairs = runner::default_pairs();
    pairs.push(Pair {
        client: "coap-rs",
        server: "coap-rs",
    });
    let mut failures = vec![];
    for &id in catalog::LINK
        .iter()
        .chain(runner::SIZE_CONTROLS.iter().map(|(id, _)| id))
    {
        if std::env::var("COAPTIC_LINK_PROFILE").as_deref() == Ok("plain")
            && catalog::LINK.contains(&id)
        {
            continue;
        }
        for &pair in &pairs {
            let result = runner::run_td(id, pair);
            let file = format!("{id}-{}-{}.pcap", pair.client, pair.server);
            let target = std::path::PathBuf::from(&folder).join(file);
            result
                .capture
                .write_pcap(std::fs::File::create_new(target).unwrap())
                .unwrap();
            let outcome = if let Some(error) = result.error {
                failures.push(format!("{id} {}: {error}", pair.label()));
                "failed"
            } else {
                "checked"
            };
            eprintln!("discovery {outcome} {id} {} {}", pair.client, pair.server);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn td_coap_obs() {
    assert_suite("OBS", catalog::OBS, &runner::default_pairs());
}

#[test]
fn non_observe_notifications_reach_each_client_backend() {
    for client in ["coaptic", "coap-rs"] {
        let result = runner::run_td(
            "TD_COAP_OBS_02",
            runner::Pair {
                client,
                server: "coaptic",
            },
        );
        if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
            let directory = std::path::PathBuf::from(directory);
            std::fs::create_dir_all(&directory).unwrap();
            result
                .capture
                .write_pcap(
                    std::fs::File::create(directory.join(format!("obs-02-{client}.pcap"))).unwrap(),
                )
                .unwrap();
        }
        assert!(result.error.is_none(), "{client}: {:?}", result.error);
        assert!(!result.capture.snapshot().is_empty());
        reject_incomplete_observe_loop(&result.capture);
    }
}

fn reject_incomplete_observe_loop(capture: &coaptic_plugtest::pcap::Capture) {
    use coaptic::message::{Code, Message, Opt, Type, decode, encode, encode_uint};
    use coaptic_plugtest::pcap::Capture;
    let packets = capture.snapshot();
    let last = packets
        .iter()
        .filter_map(|p| decode(&p.bytes).ok())
        .filter_map(|p| p.observe().and_then(Result::ok))
        .max()
        .unwrap();
    let catalog = Catalog::load().unwrap();
    for fault in ["missing", "token", "sequence", "payload", "format"] {
        let changed = Capture::new();
        for packet in &packets {
            let parsed = decode(&packet.bytes).unwrap();
            let mut bytes = packet.bytes.clone();
            if parsed.code() == Code::CONTENT && parsed.observe() == Some(Ok(last)) {
                match fault {
                    "missing" => continue,
                    "token" => bytes[4] ^= 1,
                    "payload" => *bytes.last_mut().unwrap() ^= 1,
                    "sequence" | "format" => {
                        let sequence = encode_uint(if fault == "sequence" { 0 } else { last });
                        let format = encode_uint(if fault == "format" { 42 } else { 0 });
                        let options = [Opt::observe(&sequence), Opt::content_format(&format)];
                        let message =
                            Message::new(Type::NonConfirmable, Code::CONTENT, parsed.message_id())
                                .with_token(parsed.token())
                                .with_options(&options)
                                .with_payload(parsed.payload());
                        let mut buffer = [0; 128];
                        let length = encode(&message, &mut buffer).unwrap();
                        bytes = buffer[..length].to_vec();
                    }
                    _ => unreachable!(),
                }
            }
            changed.push(packet.src, packet.dst, &bytes, packet.decrypted);
        }
        assert!(
            catalog.grade("TD_COAP_OBS_02", &changed).is_err(),
            "accepted {fault} final notification"
        );
    }
}

#[test]
#[cfg(feature = "dtls")]
fn td_coap_dtls() {
    assert_suite("DTLS", catalog::DTLS, &runner::default_pairs());
}

#[test]
fn inventory() {
    catalog::assert_ids_match_yaml();
    let mut ran = 0usize;
    let mut skipped = 0usize;
    for (suite, ids) in [
        ("CORE", catalog::CORE),
        ("BLOCK", catalog::BLOCK),
        ("OBS", catalog::OBS),
        ("LINK", catalog::LINK),
        ("DTLS", catalog::DTLS),
    ] {
        for id in ids {
            match catalog::skip_reason(id) {
                Some(reason) => {
                    skipped += 1;
                    eprintln!("SKIP  {suite} {id}  ({reason})");
                }
                None => {
                    ran += 1;
                    eprintln!("RUN   {suite} {id}");
                }
            }
        }
    }
    let lowpan = catalog::lowpan_ids();
    skipped += lowpan.len();
    eprintln!(
        "SKIP  6LOWPAN {} TDs (future/backlog: 6LoWPAN (contributor opportunity))",
        lowpan.len()
    );
    eprintln!("interop inventory: {ran} run, {skipped} skip");
    assert_eq!(
        ran + skipped,
        88,
        "every vendored scenario is accounted for"
    );
    for id in catalog::CORE
        .iter()
        .chain(catalog::BLOCK)
        .chain(catalog::OBS)
        .chain(catalog::LINK)
    {
        assert_eq!(
            catalog::skip_reason(id),
            None,
            "required direct-UDP scenario {id} cannot become a SKIP"
        );
    }
    assert_eq!(
        catalog::CORE.len() + catalog::BLOCK.len() + catalog::OBS.len() + catalog::LINK.len(),
        52
    );
    assert_eq!(ran, if cfg!(feature = "dtls") { 54 } else { 52 });
}

// Change both the initiating MID and its matching ACK/RST so the only
// variable is reuse by the same or the opposite sender.
fn assert_sender_scoped_mids(
    id: &str,
    capture: &coaptic_plugtest::pcap::Capture,
    notification: usize,
) {
    use coaptic_plugtest::pcap::Capture;
    let catalog = Catalog::load().unwrap();
    let mut packets = capture.snapshot();
    packets.sort_by_key(|p| p.t_ns);
    let mut seen = std::collections::HashSet::new();
    packets.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
    let other = if notification == 2 { 4 } else { 2 };
    let mut changes = vec![(notification, other, false)];
    if id == "TD_COAP_OBS_06" {
        // Exercise both directions across recovery, including the RST.
        let opposite = [2_usize, 4, 6, 10, 12]
            .into_iter()
            .find(|&i| {
                [0_usize, 8]
                    .iter()
                    .all(|&j| packets[i].bytes[2..4] != packets[j].bytes[2..4])
            })
            .unwrap();
        changes.extend([
            (8, 0, false),
            (10, 6, false),
            (12, 4, false),
            (8, opposite, true),
            (0, opposite, true),
        ]);
    } else {
        changes.push((0, notification, true));
    }
    for (target, source, valid) in changes {
        let changed = Capture::new();
        for (index, packet) in packets.iter().enumerate() {
            let mut bytes = packet.bytes.clone();
            if index == target || index == target + 1 {
                bytes[2..4].copy_from_slice(&packets[source].bytes[2..4]);
            }
            changed.push(packet.src, packet.dst, &bytes, packet.decrypted);
        }
        let grade = catalog.grade(id, &changed);
        assert_eq!(
            grade.is_ok(),
            valid,
            "{id} MID {source} to {target}: {grade:?}"
        );
    }
}

#[test]
fn confirmable_observe_notifications_reach_each_client_backend() {
    use coaptic::message::{Code, Message, Opt, Type, decode, encode, encode_uint};
    use coaptic_plugtest::pcap::Capture;
    let catalog = Catalog::load().unwrap();
    for client in ["coaptic", "coap-rs"] {
        let result = runner::run_td(
            "TD_COAP_OBS_01",
            Pair {
                client,
                server: "coaptic",
            },
        );
        assert!(result.error.is_none(), "{client}: {:?}", result.error);
        assert_sender_scoped_mids("TD_COAP_OBS_01", &result.capture, 2);
        let packets = result.capture.snapshot();
        let last = packets
            .iter()
            .filter_map(|p| decode(&p.bytes).ok())
            .filter_map(|p| p.observe().and_then(Result::ok))
            .max()
            .unwrap();
        let last_mid = packets
            .iter()
            .find_map(|p| {
                let p = decode(&p.bytes).ok()?;
                (p.ty() == Type::Confirmable
                    && p.code() == Code::CONTENT
                    && p.observe() == Some(Ok(last)))
                .then_some(p.message_id())
            })
            .unwrap();
        for fault in [
            "missing-notification",
            "non-notification",
            "token",
            "sequence",
            "payload",
            "format",
            "missing-ack",
            "ack-mid",
            "ack-endpoint",
            "registration-path",
            "registration-endpoint",
            "initial-body",
        ] {
            let changed = Capture::new();
            for packet in &packets {
                let p = decode(&packet.bytes).unwrap();
                let mut bytes = packet.bytes.clone();
                let mut src = packet.src;
                if p.code() == Code::CONTENT && p.observe() == Some(Ok(last)) {
                    match fault {
                        "missing-notification" => continue,
                        "non-notification" => bytes[0] |= 0x10,
                        "token" => bytes[4] ^= 1,
                        "payload" => *bytes.last_mut().unwrap() ^= 1,
                        "sequence" | "format" => {
                            let seq = encode_uint(if fault == "sequence" { 0 } else { last });
                            let format = encode_uint(if fault == "format" { 42 } else { 0 });
                            let opts = [Opt::observe(&seq), Opt::content_format(&format)];
                            let message =
                                Message::new(Type::Confirmable, Code::CONTENT, p.message_id())
                                    .with_token(p.token())
                                    .with_options(&opts)
                                    .with_payload(p.payload());
                            let mut buf = [0; 128];
                            let n = encode(&message, &mut buf).unwrap();
                            bytes = buf[..n].to_vec();
                        }
                        _ => {}
                    }
                }
                if p.is_empty_ack() && p.message_id() == last_mid {
                    match fault {
                        "missing-ack" => continue,
                        "ack-mid" => bytes[3] ^= 1,
                        "ack-endpoint" => src = packet.dst,
                        _ => {}
                    }
                }
                if p.code() == Code::GET {
                    if fault == "registration-path" {
                        let opts = [Opt::observe_register(), Opt::uri_path("wrong")];
                        let message = Message::new(Type::Confirmable, Code::GET, p.message_id())
                            .with_token(p.token())
                            .with_options(&opts);
                        let mut buf = [0; 128];
                        let n = encode(&message, &mut buf).unwrap();
                        bytes = buf[..n].to_vec();
                    } else if fault == "registration-endpoint" {
                        src = packet.dst;
                    }
                }
                if fault == "initial-body"
                    && p.ty() == Type::Acknowledgement
                    && p.code() == Code::CONTENT
                {
                    *bytes.last_mut().unwrap() ^= 1;
                }
                changed.push(src, packet.dst, &bytes, packet.decrypted);
            }
            assert!(
                catalog.grade("TD_COAP_OBS_01", &changed).is_err(),
                "{client}: accepted {fault}"
            );
        }
        if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
            let directory = std::path::PathBuf::from(directory);
            std::fs::create_dir_all(&directory).unwrap();
            result
                .capture
                .write_pcap(
                    std::fs::File::create(directory.join(format!("obs-01-{client}.pcap"))).unwrap(),
                )
                .unwrap();
        }
    }
    let reverse = runner::run_td(
        "TD_COAP_OBS_01",
        Pair {
            client: "coaptic",
            server: "coap-rs",
        },
    );
    save_observe_trial(&reverse, "-server-control");
    let grade = catalog.grade("TD_COAP_OBS_01", &reverse.capture);
    match reverse.error.as_deref() {
        None => grade.unwrap(),
        Some(runner::OBSERVE_SERVER_REGISTRATION) => {
            assert!(grade.is_err(), "stock registration fault cannot be a pass");
            coaptic_plugtest::grade::stock_registration_fault(&reverse.capture).unwrap();
            for field in [0, 1, 3, 4] {
                let changed = Capture::new();
                for (index, packet) in reverse.capture.snapshot().into_iter().enumerate() {
                    let mut bytes = packet.bytes;
                    if index == 1 {
                        bytes[field] ^= if field == 0 { 0x10 } else { 1 };
                    }
                    changed.push(packet.src, packet.dst, &bytes, packet.decrypted);
                }
                assert!(coaptic_plugtest::grade::stock_registration_fault(&changed).is_err());
            }
        }
        actual => panic!("unexpected stock server result {actual:?}"),
    }
}

fn save_observe_trial(result: &runner::TdResult, suffix: &str) {
    save_observe_capture(result, &format!("coap-rs{suffix}"));
}

fn save_observe_capture(result: &runner::TdResult, label: &str) {
    if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        let number = result.id.strip_prefix("TD_COAP_OBS_").unwrap();
        let file = directory.join(format!("obs-{number}-{label}.pcap"));
        result
            .capture
            .write_pcap(std::fs::File::create_new(file).unwrap())
            .unwrap();
    }
}

// A measured failure is still a FAIL in td_coap_obs. This independent
// repeat checks the evidence contract for either outcome. A skipped trial,
// timeout, incomplete run or arbitrary error is never a successful control.
fn check_stock_observe_trial(id: &str) {
    use coaptic::message::{Code, Type, decode};
    let catalog = Catalog::load().unwrap();
    let result = runner::run_td(
        id,
        Pair {
            client: "coap-rs",
            server: "coaptic",
        },
    );
    save_observe_trial(&result, "-control");
    let packets = result.capture.snapshot();
    let grade = catalog.grade(id, &result.capture);
    match (id, result.error.as_deref()) {
        (_, None) => grade.unwrap(),
        ("TD_COAP_OBS_06", Some(runner::OBSERVE_RESTART_ACK)) => {
            assert!(grade.is_err(), "ACK cannot replace RST");
            assert_eq!(packets.len(), 8);
            let con = decode(&packets[6].bytes).unwrap();
            let ack = decode(&packets[7].bytes).unwrap();
            assert_eq!(con.ty(), Type::Confirmable);
            assert_eq!(con.code(), Code::CONTENT);
            assert!(ack.is_empty_ack());
            assert_eq!(packets[7].bytes.len(), 4);
            assert_eq!(ack.message_id(), con.message_id());
            assert_eq!(packets[7].src, packets[0].src);
            assert_eq!(packets[7].dst, packets[0].dst);
        }
        ("TD_COAP_OBS_11", Some(runner::OBSERVE_DUPLICATE_DELIVERY)) => {
            // The application delivery failure is attributable only when
            // both controlled losses and complete wire recovery succeeded.
            grade.unwrap();
            assert_eq!(packets.len(), 17);
            assert_eq!(packets[9].bytes, packets[11].bytes);
            assert_eq!(packets[10].bytes, packets[12].bytes);
        }
        (_, error) => panic!("{id} unexpected stock client outcome {error:?}"),
    }
}

#[test]
fn stock_server_loss_requires_both_drops_retry_windows_and_competing_put() {
    use coaptic_plugtest::grade::stock_loss_fault as witness;
    use coaptic_plugtest::pcap::Capture;
    let catalog = Catalog::load().unwrap();
    let result = runner::run_td(
        "TD_COAP_OBS_11",
        Pair {
            client: "coaptic",
            server: "coap-rs",
        },
    );
    save_observe_trial(&result, "-server-control");
    let grade = catalog.grade_stock_loss(&result.capture);
    match result.error.as_deref() {
        None => grade.unwrap(),
        Some(runner::OBSERVE_SERVER_LOSS) => {
            assert!(grade.is_err());
            witness(&result.capture).unwrap();
            let packets = result.capture.snapshot();
            let reject = |p| {
                let cap = Capture::from_packets(p);
                assert!(witness(&cap).is_err());
                assert!(catalog.grade_stock_loss(&cap).is_err());
            };
            for index in 0..packets.len() {
                let mut short = packets.clone();
                short.remove(index);
                reject(short);
                let mut changed = packets.clone();
                *changed[index].bytes.last_mut().unwrap() ^= 1;
                reject(changed);
                let mut moved = packets.clone();
                moved[index].src = moved[index].dst;
                reject(moved);
            }
            for index in [15, 19, 22] {
                let mut early = packets.clone();
                early[index].t_ns = early[index - 1].t_ns;
                reject(early);
            }
            for index in [0, 2, 4, 8, 12, 15, 19, 22] {
                let mut query = packets.clone();
                let bytes = &mut query[index].bytes;
                let at = if index == 2 {
                    bytes.len()
                } else {
                    bytes.len() - 6
                };
                let delta = if index == 2 { 4 } else { 3 };
                bytes.splice(at..at, [delta << 4 | 1, b'a']);
                reject(query);
            }
            let mut ordered = packets;
            // Make the fifth ACK arrive before the sixth CON.
            if ordered[23].dst == ordered[0].src {
                ordered.swap(24, 25);
            } else {
                ordered.swap(23, 25);
            }
            let mut time = 0;
            for p in &mut ordered {
                p.t_ns = time.max(p.t_ns);
                time = p.t_ns;
            }
            reject(ordered);
        }
        other => panic!("incomplete OBS_11 stock server trial: {other:?}"),
    }
}

#[test]
fn stock_server_restart_requires_reset_quiet_puts_and_recovery() {
    use coaptic_plugtest::grade::stock_restart_registration_fault as witness;
    use coaptic_plugtest::pcap::Capture;
    let catalog = Catalog::load().unwrap();
    let r = runner::run_td(
        "TD_COAP_OBS_06",
        Pair {
            client: "coaptic",
            server: "coap-rs",
        },
    );
    save_observe_trial(&r, "-server-control");
    let grade = catalog.grade_stock_restart(&r.capture);
    match r.error.as_deref() {
        None => grade.unwrap(),
        Some(runner::OBSERVE_SERVER_RESET_REGISTRATION) => {
            assert!(grade.is_err(), "failed registration cannot pass OBS_06");
            witness(&r.capture).unwrap();
            let packets = r.capture.snapshot();
            let reject = |p| {
                let changed = Capture::from_packets(p);
                assert!(witness(&changed).is_err());
                assert!(catalog.grade_stock_restart(&changed).is_err());
            };
            for remove in 0..packets.len() {
                let mut p = packets.clone();
                p.remove(remove);
                reject(p);
            }
            for reply in [17, 19, 21] {
                let mut p = packets.clone();
                p[reply + 1].t_ns = p[reply].t_ns + 999_999_999;
                reject(p);
            }
            for index in [3, 15, 16, 23, 31] {
                let mut p = packets.clone();
                *p[index].bytes.last_mut().unwrap() ^= 1;
                reject(p);
            }
            let mut ack = packets.clone();
            ack[15].bytes[0] = 0x60;
            reject(ack);
            let mut extra = packets.clone();
            extra.insert(18, packets[14].clone());
            reject(extra);
            let mut stale = packets.clone();
            for p in &mut stale[22..] {
                if (p.src == packets[2].src || p.dst == packets[2].src) && p.bytes.len() >= 12 {
                    p.bytes[4..12].copy_from_slice(&packets[2].bytes[4..12]);
                }
            }
            reject(stale);
        }
        other => panic!("unexpected stock restart result {other:?}"),
    }
}

#[test]
fn observe_client_restart_resets_on_same_endpoint_and_recovers() {
    use coaptic::message::{Code, Type, decode};
    use coaptic_plugtest::pcap::Capture;
    let catalog = Catalog::load().unwrap();
    let result = runner::run_td(
        "TD_COAP_OBS_06",
        Pair {
            client: "coaptic",
            server: "coaptic",
        },
    );
    assert!(result.error.is_none(), "{:?}", result.error);
    assert_sender_scoped_mids("TD_COAP_OBS_06", &result.capture, 6);
    let packets = result.capture.snapshot();
    let reset_mid = packets
        .iter()
        .find_map(|packet| {
            let p = decode(&packet.bytes).ok()?;
            (p.ty() == Type::Reset).then_some(p.message_id())
        })
        .unwrap();
    for fault in [
        "missing-rst",
        "rst-mid",
        "rst-endpoint",
        "ack-instead-rst",
        "missing-rejected-con",
        "non-instead-con",
        "rejected-body",
        "rejected-token",
        "rejected-endpoint",
        "registration-body",
        "missing-recovery",
        "extra-traffic",
    ] {
        let changed = Capture::new();
        let mut registrations = std::collections::HashSet::new();
        let mut recovery_token = None;
        for packet in &packets {
            let p = decode(&packet.bytes).unwrap();
            if p.code() == Code::GET {
                registrations.insert(p.token());
                if registrations.len() == 2 {
                    recovery_token = Some(p.token());
                }
            }
            let mut bytes = packet.bytes.clone();
            let mut src = packet.src;
            if p.ty() == Type::Reset {
                match fault {
                    "missing-rst" => continue,
                    "rst-mid" => bytes[3] ^= 1,
                    "rst-endpoint" => src = packet.dst,
                    "ack-instead-rst" => bytes[0] = (bytes[0] & !0x30) | 0x20,
                    _ => {}
                }
            }
            if p.ty() == Type::Confirmable
                && p.code() == Code::CONTENT
                && p.message_id() == reset_mid
            {
                match fault {
                    "missing-rejected-con" => continue,
                    "non-instead-con" => bytes[0] |= 0x10,
                    "rejected-body" => *bytes.last_mut().unwrap() ^= 1,
                    "rejected-token" => bytes[4] ^= 1,
                    "rejected-endpoint" => src = packet.dst,
                    _ => {}
                }
            }
            if fault == "registration-body"
                && p.ty() == Type::Acknowledgement
                && p.code() == Code::CONTENT
            {
                *bytes.last_mut().unwrap() ^= 1;
            }
            if fault == "missing-recovery" && recovery_token == Some(p.token()) {
                continue;
            }
            changed.push(src, packet.dst, &bytes, packet.decrypted);
        }
        if fault == "extra-traffic" {
            let packet = &packets[0];
            let mut bytes = packet.bytes.clone();
            bytes[3] ^= 0x80;
            changed.push(packet.src, packet.dst, &bytes, packet.decrypted);
        }
        assert!(
            catalog.grade("TD_COAP_OBS_06", &changed).is_err(),
            "accepted {fault}"
        );
    }
    if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        result
            .capture
            .write_pcap(std::fs::File::create(directory.join("obs-06-coaptic.pcap")).unwrap())
            .unwrap();
    }
    check_stock_observe_trial("TD_COAP_OBS_06");
}

#[test]
fn same_owner_get_preserves_observation_and_explicit_cancel_stops_it() {
    use coaptic::message::{Code, Message, MessageId, Opt, Type, decode, encode};
    use coaptic_plugtest::pcap::Capture;
    let catalog = Catalog::load().unwrap();
    for (id, client) in [
        ("TD_COAP_OBS_10", "coaptic"),
        ("TD_COAP_OBS_10", "coap-rs"),
        ("TD_COAP_OBS_12", "coaptic"),
        ("TD_COAP_OBS_12", "coap-rs"),
    ] {
        let result = runner::run_td(
            id,
            Pair {
                client,
                server: "coaptic",
            },
        );
        assert!(result.error.is_none(), "{id} {client}: {:?}", result.error);
        let packets = result.capture.snapshot();
        let mut unique = packets.clone();
        let mut seen = std::collections::HashSet::new();
        unique.sort_by_key(|p| p.t_ns);
        unique.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
        if id == "TD_COAP_OBS_12" {
            let owner_only = coaptic_plugtest::pcap::Capture::from_packets(unique.clone());
            catalog.grade(id, &owner_only).unwrap();
            assert!(catalog.grade_stock_cancel(&owner_only).is_err());
        }
        for fault in [
            "request-path",
            "request-endpoint",
            "request-mid",
            "request-token",
            "request-observe",
            "missing-request",
            "reply-mid",
            "reply-token",
            "reply-endpoint",
            "reply-body",
            "reply-observe",
            "missing-continuation",
            "continuation-body",
            "continuation-token",
            "continuation-sequence",
            "extra-traffic",
        ] {
            let changed = Capture::new();
            for packet in &packets {
                let index = unique
                    .iter()
                    .position(|p| {
                        p.src == packet.src && p.dst == packet.dst && p.bytes == packet.bytes
                    })
                    .unwrap();
                let parsed = decode(&packet.bytes).unwrap();
                let mut bytes = packet.bytes.clone();
                let mut src = packet.src;
                if index == 6 {
                    match fault {
                        "missing-request" => continue,
                        "request-endpoint" => src = packet.dst,
                        "request-token" => {
                            let registration = decode(&unique[0].bytes).unwrap();
                            if id == "TD_COAP_OBS_10" {
                                bytes[4..4 + registration.token().len()]
                                    .copy_from_slice(registration.token().as_bytes());
                            } else {
                                bytes[4] ^= 1;
                            }
                        }
                        "request-mid" | "request-path" | "request-observe" => {
                            let mut opts = Vec::new();
                            if fault == "request-observe" {
                                opts.push(Opt::observe_register());
                            } else if id == "TD_COAP_OBS_12" {
                                opts.push(Opt::observe_deregister());
                            }
                            opts.push(Opt::uri_path(if fault == "request-path" {
                                "test"
                            } else {
                                "obs"
                            }));
                            let mid = if fault == "request-mid" {
                                decode(&unique[0].bytes).unwrap().message_id()
                            } else {
                                parsed.message_id()
                            };
                            let message = Message::new(Type::Confirmable, Code::GET, mid)
                                .with_token(parsed.token())
                                .with_options(&opts);
                            let mut buf = [0; 128];
                            let n = encode(&message, &mut buf).unwrap();
                            bytes = buf[..n].to_vec();
                        }
                        _ => {}
                    }
                }
                if index == 7 {
                    match fault {
                        "reply-mid" => bytes[3] ^= 1,
                        "reply-token" => bytes[4] ^= 1,
                        "reply-endpoint" => src = packet.dst,
                        "reply-body" => *bytes.last_mut().unwrap() ^= 1,
                        "reply-observe" => {
                            let format = coaptic::message::encode_uint(0);
                            let opts = [Opt::observe_register(), Opt::content_format(&format)];
                            let msg = Message::new(
                                Type::Acknowledgement,
                                Code::CONTENT,
                                parsed.message_id(),
                            )
                            .with_token(parsed.token())
                            .with_options(&opts)
                            .with_payload(parsed.payload());
                            let mut buf = [0; 128];
                            let n = encode(&msg, &mut buf).unwrap();
                            bytes = buf[..n].to_vec();
                        }
                        _ => {}
                    }
                }
                if index >= 8 && fault == "missing-continuation" {
                    continue;
                }
                if index >= 8 && parsed.code() == Code::CONTENT && fault == "continuation-body" {
                    *bytes.last_mut().unwrap() ^= 1;
                }
                if index >= 8 && parsed.code() == Code::CONTENT {
                    if fault == "continuation-token" {
                        bytes[4] ^= 1;
                    }
                    if fault == "continuation-sequence" {
                        let seq = coaptic::message::encode_uint(1);
                        let format = coaptic::message::encode_uint(0);
                        let opts = [Opt::observe(&seq), Opt::content_format(&format)];
                        let msg = Message::new(parsed.ty(), parsed.code(), parsed.message_id())
                            .with_token(parsed.token())
                            .with_options(&opts)
                            .with_payload(parsed.payload());
                        let mut buf = [0; 128];
                        let n = encode(&msg, &mut buf).unwrap();
                        bytes = buf[..n].to_vec();
                    }
                }
                changed.push(src, packet.dst, &bytes, packet.decrypted);
            }
            if fault == "extra-traffic" {
                let packet = &unique[0];
                let msg = Message::new(Type::Reset, Code::EMPTY, MessageId::new(0x1234));
                let mut buf = [0; 4];
                let n = encode(&msg, &mut buf).unwrap();
                changed.push(packet.src, packet.dst, &buf[..n], false);
            }
            assert!(
                catalog.grade(id, &changed).is_err(),
                "{id} {client}: accepted {fault}"
            );
        }
        if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
            let directory = std::path::PathBuf::from(directory);
            std::fs::create_dir_all(&directory).unwrap();
            result
                .capture
                .write_pcap(
                    std::fs::File::create(directory.join(format!("{id}-{client}.pcap"))).unwrap(),
                )
                .unwrap();
        }
    }
    let pair = Pair {
        client: "coaptic",
        server: "coap-rs",
    };
    let reverse = runner::run_td("TD_COAP_OBS_10", pair);
    save_observe_trial(&reverse, "-server-control");
    let grade = catalog.grade("TD_COAP_OBS_10", &reverse.capture);
    match reverse.error.as_deref() {
        None => grade.unwrap(),
        Some(runner::OBSERVE_SERVER_OWNER_REGISTRATION) => {
            assert!(grade.is_err(), "stock registration fault cannot be a pass");
            check_stock_owner_fault(&reverse.capture);
        }
        actual => panic!("unexpected stock owner result {actual:?}"),
    }
    let cancel = runner::run_td("TD_COAP_OBS_12", pair);
    save_observe_trial(&cancel, "-server-control");
    let grade = catalog.grade_stock_cancel(&cancel.capture);
    match cancel.error.as_deref() {
        None => grade.unwrap(),
        Some(runner::OBSERVE_SERVER_CANCEL_REGISTRATION) => {
            use coaptic_plugtest::grade::stock_cancel_registration_fault as witness;
            use coaptic_plugtest::pcap::Capture;
            assert!(grade.is_err(), "failed registration cannot pass OBS_12");
            witness(&cancel.capture).unwrap();
            let packets = cancel.capture.snapshot();
            for remove in 0..packets.len() {
                let mut p = packets.clone();
                p.remove(remove);
                assert!(witness(&Capture::from_packets(p)).is_err());
            }
            for fault in [
                "cancel-token",
                "cancel-body",
                "cancel-query",
                "stale-token",
                "reply",
                "publisher",
                "extra",
                "quiet",
                "late-ack",
                "repair-mid",
                "notification",
            ] {
                let mut p = packets.clone();
                match fault {
                    "cancel-token" => {
                        p[12].bytes[4] ^= 1;
                        p[13].bytes[4] ^= 1;
                    }
                    "cancel-body" => p[12].bytes.extend_from_slice(&[0xff, b'x']),
                    "cancel-query" => p[12].bytes.extend_from_slice(&[0x41, b'x']),
                    "reply" => *p[13].bytes.last_mut().unwrap() ^= 1,
                    "publisher" => *p[16].bytes.last_mut().unwrap() ^= 1,
                    "extra" => p.insert(16, p[7].clone()),
                    "quiet" => p[16].t_ns = p[15].t_ns,
                    "late-ack" => p[29].bytes[3] ^= 1,
                    "repair-mid" => {
                        let mid = [p[12].bytes[2], p[12].bytes[3]];
                        for i in [20, 21] {
                            p[i].bytes[2..4].copy_from_slice(&mid)
                        }
                    }
                    "notification" => p[17] = p[5].clone(),
                    "stale-token" => {
                        let token = p[2].bytes[4..12].to_vec();
                        for packet in &mut p[20..] {
                            if (packet.src == packets[2].src || packet.dst == packets[2].src)
                                && packet.bytes.len() >= 12
                            {
                                packet.bytes[4..12].copy_from_slice(&token);
                            }
                        }
                    }
                    _ => unreachable!(),
                }
                assert!(witness(&Capture::from_packets(p)).is_err(), "{fault}");
            }
        }
        actual => panic!("unexpected stock cancellation result {actual:?}"),
    }
}

fn check_stock_owner_fault(capture: &coaptic_plugtest::pcap::Capture) {
    use coaptic_plugtest::grade::stock_owner_registration_fault;
    use coaptic_plugtest::pcap::Capture;

    stock_owner_registration_fault(capture).unwrap();
    let packets = capture.snapshot();
    for stop in [2, 6, 8, 10, 11] {
        let short = Capture::new();
        for packet in &packets[..stop] {
            short.push(packet.src, packet.dst, &packet.bytes, packet.decrypted);
        }
        assert!(stock_owner_registration_fault(&short).is_err());
    }
    for fault in [
        "owner-token",
        "get-mid",
        "get-path",
        "reply-body",
        "later-token",
        "last-ack",
    ] {
        let changed = Capture::new();
        for (i, packet) in packets.iter().enumerate() {
            let mut bytes = packet.bytes.clone();
            match (fault, i) {
                ("owner-token", 6 | 7) => bytes[4..12].copy_from_slice(&packets[0].bytes[4..12]),
                ("get-mid", 6) | ("last-ack", 11) => bytes[3] ^= 1,
                ("get-path", 6) | ("reply-body", 7) => *bytes.last_mut().unwrap() ^= 1,
                ("later-token", 8) => bytes[4] ^= 1,
                _ => {}
            }
            changed.push(packet.src, packet.dst, &bytes, packet.decrypted);
        }
        assert!(stock_owner_registration_fault(&changed).is_err(), "{fault}");
    }
}

#[test]
fn observed_resource_updates_are_delivered_and_read_back() {
    use coaptic::message::{Code, Message, Opt, Type, decode, encode, encode_uint};
    use coaptic_plugtest::pcap::Capture;
    let catalog = Catalog::load().unwrap();
    for client in ["coaptic", "coap-rs"] {
        let result = runner::run_td(
            "TD_COAP_OBS_09",
            Pair {
                client,
                server: "coaptic",
            },
        );
        assert!(result.error.is_none(), "{:?}", result.error);
        let packets = result.capture.snapshot();
        let mut unique = packets.clone();
        let mut seen = std::collections::HashSet::new();
        unique.sort_by_key(|p| p.t_ns);
        unique.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
        // Both captures of the same GET must change together. An extra
        // query selects a different resource even if its path is unchanged.
        for index in [0, 8, 12] {
            for extra in [[0x41, b'x'], [0xff, b'x']] {
                let changed = Capture::new();
                let target = &unique[index];
                for packet in &packets {
                    let mut bytes = packet.bytes.clone();
                    if packet.src == target.src && packet.dst == target.dst && bytes == target.bytes
                    {
                        bytes.extend_from_slice(&extra);
                        let msg = decode(&bytes).unwrap();
                        assert!(msg.payload() == b"x" || msg.uri_query().next().is_some());
                    }
                    changed.push(packet.src, packet.dst, &bytes, packet.decrypted);
                }
                assert!(catalog.grade("TD_COAP_OBS_09", &changed).is_err());
            }
        }
        for fault in [
            "notification-body",
            "notification-token",
            "notification-format",
            "notification-sequence",
            "non-notification",
            "missing-notification",
            "ack-mid",
            "ack-endpoint",
            "request-path",
            "request-token",
            "request-observe",
            "reply-body",
            "reply-format",
            "reply-token",
            "reply-endpoint",
            "missing-readback",
        ] {
            let changed = Capture::new();
            for packet in &packets {
                let index = unique
                    .iter()
                    .position(|p| {
                        p.src == packet.src && p.dst == packet.dst && p.bytes == packet.bytes
                    })
                    .unwrap();
                let p = decode(&packet.bytes).unwrap();
                let mut bytes = packet.bytes.clone();
                let mut src = packet.src;
                if index == 6 {
                    match fault {
                        "notification-body" => *bytes.last_mut().unwrap() ^= 1,
                        "notification-token" => bytes[4] ^= 1,
                        "non-notification" => bytes[0] |= 0x10,
                        "missing-notification" => continue,
                        "notification-format" | "notification-sequence" => {
                            let seq = encode_uint(if fault == "notification-sequence" {
                                1
                            } else {
                                p.observe().unwrap().unwrap()
                            });
                            let format = encode_uint(if fault == "notification-format" {
                                42
                            } else {
                                0
                            });
                            let opts = [Opt::observe(&seq), Opt::content_format(&format)];
                            let msg =
                                Message::new(Type::Confirmable, Code::CONTENT, p.message_id())
                                    .with_token(p.token())
                                    .with_options(&opts)
                                    .with_payload(p.payload());
                            let mut buf = [0; 128];
                            let n = encode(&msg, &mut buf).unwrap();
                            bytes = buf[..n].to_vec();
                        }
                        _ => {}
                    }
                }
                if index == 7 {
                    if fault == "ack-mid" {
                        bytes[3] ^= 1;
                    }
                    if fault == "ack-endpoint" {
                        src = packet.dst;
                    }
                }
                if index == 8 {
                    if fault == "request-token" {
                        let token = decode(&unique[0].bytes).unwrap().token();
                        bytes[4..4 + token.len()].copy_from_slice(token.as_bytes());
                    }
                    if matches!(fault, "request-path" | "request-observe") {
                        let mut opts = Vec::new();
                        if fault == "request-observe" {
                            opts.push(Opt::observe_register());
                        }
                        opts.push(Opt::uri_path(if fault == "request-path" {
                            "test"
                        } else {
                            "obs"
                        }));
                        let msg = Message::new(Type::Confirmable, Code::GET, p.message_id())
                            .with_token(p.token())
                            .with_options(&opts);
                        let mut buf = [0; 128];
                        let n = encode(&msg, &mut buf).unwrap();
                        bytes = buf[..n].to_vec();
                    }
                }
                if index == 9 {
                    match fault {
                        "reply-body" => *bytes.last_mut().unwrap() ^= 1,
                        "reply-token" => bytes[4] ^= 1,
                        "reply-endpoint" => src = packet.dst,
                        "missing-readback" => continue,
                        "reply-format" => {
                            let format = encode_uint(42);
                            let opts = [Opt::content_format(&format)];
                            let msg =
                                Message::new(Type::Acknowledgement, Code::CONTENT, p.message_id())
                                    .with_token(p.token())
                                    .with_options(&opts)
                                    .with_payload(p.payload());
                            let mut buf = [0; 128];
                            let n = encode(&msg, &mut buf).unwrap();
                            bytes = buf[..n].to_vec();
                        }
                        _ => {}
                    }
                }
                changed.push(src, packet.dst, &bytes, packet.decrypted);
            }
            assert!(
                catalog.grade("TD_COAP_OBS_09", &changed).is_err(),
                "accepted {fault}"
            );
        }
        if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
            let directory = std::path::PathBuf::from(directory);
            std::fs::create_dir_all(&directory).unwrap();
            result
                .capture
                .write_pcap(
                    std::fs::File::create(directory.join(format!("obs-09-{client}.pcap"))).unwrap(),
                )
                .unwrap();
        }
    }
    let id = "TD_COAP_OBS_09";
    let reverse = runner::run_td(
        id,
        Pair {
            client: "coaptic",
            server: "coap-rs",
        },
    );
    save_observe_trial(&reverse, "-server-control");
    let grade = catalog.grade(id, &reverse.capture);
    match reverse.error.as_deref() {
        None => grade.unwrap(),
        Some(runner::OBSERVE_SERVER_UPDATE_REGISTRATION) => {
            assert!(grade.is_err());
            use coaptic_plugtest::grade::stock_update_registration_fault as witness;
            witness(&reverse.capture).unwrap();
            let packets = reverse.capture.snapshot();
            for stop in 0..packets.len() {
                let short = Capture::new();
                for packet in &packets[..stop] {
                    short.push(packet.src, packet.dst, &packet.bytes, false);
                }
                assert!(witness(&short).is_err());
            }
            // Mutate every request, representation and ACK in turn.
            for index in 0..packets.len() {
                let changed = Capture::new();
                for (i, packet) in packets.iter().enumerate() {
                    let mut bytes = packet.bytes.clone();
                    if i == index {
                        *bytes.last_mut().unwrap() ^= 1;
                    }
                    changed.push(packet.src, packet.dst, &bytes, false);
                }
                assert!(
                    witness(&changed).is_err(),
                    "accepted changed packet {index}"
                );
            }
        }
        other => panic!("unexpected OBS_09 reverse result {other:?}"),
    }
}

#[test]
fn observed_resource_terminal_errors_and_recovery() {
    use coaptic::message::{Message, Opt, decode, encode, encode_uint};
    use coaptic_plugtest::pcap::Capture;
    let catalog = Catalog::load().unwrap();
    for (id, client) in [
        ("TD_COAP_OBS_07", "coaptic"),
        ("TD_COAP_OBS_07", "coap-rs"),
        ("TD_COAP_OBS_08", "coaptic"),
        ("TD_COAP_OBS_08", "coap-rs"),
    ] {
        let result = runner::run_td(
            id,
            Pair {
                client,
                server: "coaptic",
            },
        );
        assert!(result.error.is_none(), "{id} {client}: {:?}", result.error);
        let packets = result.capture.snapshot();
        let mut unique = packets.clone();
        unique.sort_by_key(|p| p.t_ns);
        let mut seen = std::collections::HashSet::new();
        unique.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
        assert_eq!(unique.len(), 16);
        catalog
            .grade(id, &Capture::from_packets(unique.clone()))
            .unwrap();
        check_published_terminal(&catalog, id, &unique);
        if client == "coaptic" {
            assert_eq!(packets.len(), 32);
            let mut late = packets.clone();
            late[9].t_ns = late[10].t_ns - 2_999_999_999;
            assert!(late[9].t_ns > packets[9].t_ns);
            let error = catalog.grade(id, &Capture::from_packets(late)).unwrap_err();
            assert!(error.contains("incomplete client quiet time"), "{error}");
        }
        let mut copied = packets.clone();
        copied.push(copied[0].clone());
        assert!(catalog.grade(id, &Capture::from_packets(copied)).is_err());
        for (target, fault) in [
            (6, "code"),
            (6, "token"),
            (6, "endpoint"),
            (6, "missing"),
            (6, "observe"),
            (6, "body"),
            (7, "mid"),
            (7, "endpoint"),
            (8, "path"),
            (8, "endpoint"),
            (9, "code"),
            (9, "token"),
            (9, "endpoint"),
            (9, "missing"),
            (9, "format"),
            (9, "body"),
            (10, "endpoint"),
            (15, "missing"),
        ] {
            let mut changed = Vec::new();
            for packet in &packets {
                let index = unique
                    .iter()
                    .position(|p| {
                        p.src == packet.src && p.dst == packet.dst && p.bytes == packet.bytes
                    })
                    .unwrap();
                let mut bytes = packet.bytes.clone();
                let mut src = packet.src;
                if index == target {
                    match fault {
                        "missing" => continue,
                        "observe" => bytes.push(0x60),
                        "body" | "format" => {
                            let original = decode(&bytes).unwrap();
                            let format = encode_uint(50);
                            let opts = if fault == "format" {
                                vec![Opt::content_format(&format)]
                            } else {
                                vec![]
                            };
                            let msg =
                                Message::new(original.ty(), original.code(), original.message_id())
                                    .with_token(original.token())
                                    .with_options(&opts)
                                    .with_payload(if fault == "body" {
                                        b"wrong"
                                    } else {
                                        original.payload()
                                    });
                            let mut buf = [0; 128];
                            let n = encode(&msg, &mut buf).unwrap();
                            bytes = buf[..n].to_vec();
                        }
                        "code" => bytes[1] ^= 1,
                        "token" => bytes[4] ^= 1,
                        "mid" => bytes[3] ^= 1,
                        "endpoint" => src = packet.dst,
                        "path" => *bytes.last_mut().unwrap() ^= 1,
                        _ => unreachable!(),
                    }
                }
                changed.push(coaptic_plugtest::pcap::Packet {
                    src,
                    bytes,
                    ..packet.clone()
                });
            }
            assert!(
                catalog.grade(id, &Capture::from_packets(changed)).is_err(),
                "{id} {client} accepted {target} {fault}"
            );
        }
        if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
            let directory = std::path::PathBuf::from(directory);
            std::fs::create_dir_all(&directory).unwrap();
            result
                .capture
                .write_pcap(
                    std::fs::File::create_new(directory.join(format!("{id}-{client}.pcap")))
                        .unwrap(),
                )
                .unwrap();
        }
    }
}

// Synthetic publisher envelopes around a listener positive control exercise the
// success path independently of the pinned server. Never save them as evidence.
fn check_published_terminal(catalog: &Catalog, id: &str, owner: &[coaptic_plugtest::pcap::Packet]) {
    use coaptic_plugtest::pcap::{Capture, Packet};
    let server = owner[0].dst;
    let publisher = "127.0.0.1:1".parse().unwrap();
    let mut all = Vec::new();
    for (step, begin, end) in [
        (1, 0, 2),
        (2, 2, 4),
        (3, 4, 6),
        (4, 6, 10),
        (5, 10, 10),
        (6, 10, 10),
        (7, 10, 12),
        (8, 12, 14),
        (9, 14, 16),
    ] {
        let remove = step == 4 && id == "TD_COAP_OBS_07";
        let mut request = vec![
            0x41,
            if remove { 4 } else { 3 },
            0,
            step,
            step,
            0xb3,
            b'o',
            b'b',
            b's',
        ];
        if !remove {
            request.extend_from_slice(if step == 4 {
                &[0x11, 42][..]
            } else {
                &[0x10][..]
            });
            request.push(0xff);
            request.extend_from_slice(if step % 2 == 0 { b"obs-1" } else { b"obs-0" });
        }
        let ack = vec![0x61, if remove { 0x42 } else { 0x44 }, 0, step, step];
        all.push(Packet {
            src: publisher,
            dst: server,
            t_ns: 0,
            bytes: request,
            decrypted: false,
        });
        all.push(Packet {
            src: server,
            dst: publisher,
            t_ns: 0,
            bytes: ack,
            decrypted: false,
        });
        all.extend_from_slice(&owner[begin..end]);
    }
    let mut time = 0;
    for (i, p) in all.iter_mut().enumerate() {
        time += if [20, 22, 24].contains(&i) {
            1_000_000_000
        } else {
            1_000_000
        };
        p.t_ns = time;
    }
    let check = |trial| catalog.grade_stock_terminal(id, &Capture::from_packets(trial));
    check(all.clone()).unwrap();
    // The plain GET may use default freshness or one explicit Max-Age.
    // Exercise each shape in both publisher-backed and local traces.
    for (size, duplicate, valid) in [
        (None, false, true),
        (Some(0), false, true),
        (Some(1), false, true),
        (Some(4), false, true),
        (Some(5), false, false),
        (Some(1), true, false),
    ] {
        let mut reply = owner[9].bytes.clone();
        reply.truncate(4 + usize::from(reply[0] & 15));
        let changed = id == "TD_COAP_OBS_08";
        if changed {
            reply.extend_from_slice(&[0xc1, 42]);
        }
        if let Some(n) = size {
            // Delta from Content-Format (12) or from the message header.
            let len: u8 = n;
            if changed {
                reply.push(0x20 | len);
            } else {
                reply.extend_from_slice(&[0xd0 | len, 1]);
            }
            reply.extend_from_slice(&[5; 5][..usize::from(len)]);
            if duplicate {
                reply.extend_from_slice(&[0x01, 5]);
            }
        }
        if changed {
            reply.extend_from_slice(b"\xffobs-1");
        }
        let mut published = all.clone();
        published[17].bytes = reply.clone();
        let mut local = owner.to_vec();
        local[9].bytes = reply;
        assert_eq!(check(published).is_ok(), valid);
        assert_eq!(
            catalog.grade(id, &Capture::from_packets(local)).is_ok(),
            valid
        );
    }
    for i in 0..all.len() {
        let mut missing = all.clone();
        missing.remove(i);
        assert!(check(missing).is_err());
        let mut invalid = all.clone();
        invalid[i].src = invalid[i].dst;
        assert!(check(invalid).is_err());
    }
    for i in [19, 21, 23] {
        let mut early = all.clone();
        early[i].t_ns += 1;
        assert!(check(early).is_err());
    }
    for i in [12, 13, 18, 20, 22] {
        let mut wrong = all.clone();
        wrong[i].bytes[1] ^= 1;
        assert!(check(wrong).is_err());
    }
}

// Positive control only. Combine a passing listener trace with synthetic
// PUTs and controlled timestamps. Never write this as scheduled evidence.
fn check_stock_loss_deadlines(catalog: &Catalog, packets: &[coaptic_plugtest::pcap::Packet]) {
    use coaptic_plugtest::pcap::{Capture, Packet};
    let server = packets[0].dst;
    let publisher = "127.0.0.1:1".parse().unwrap();
    let mut trace = Vec::new();
    for (n, start, end) in [
        (1, 0, 2),
        (2, 2, 4),
        (3, 4, 6),
        (4, 6, 9),
        (5, 9, 13),
        (6, 13, 14),
        (7, 14, 17),
    ] {
        let mut put = vec![0x41, 3, 0, n, n, 0xb3, b'o', b'b', b's', 0x10, 0xff];
        put.extend_from_slice(if n % 2 == 1 { b"obs-0" } else { b"obs-1" });
        trace.push(Packet {
            src: publisher,
            dst: server,
            bytes: put,
            t_ns: 0,
            decrypted: false,
        });
        trace.push(Packet {
            src: server,
            dst: publisher,
            bytes: vec![0x61, 0x44, 0, n, n],
            t_ns: 0,
            decrypted: false,
        });
        trace.extend_from_slice(&packets[start..end]);
    }
    let mut time = 0;
    for (i, packet) in trace.iter_mut().enumerate() {
        time += match i {
            15 => 5_000_000_000,
            21 => 4_900_000_000,
            _ => 100_000_000,
        };
        packet.t_ns = time;
    }
    let positive = Capture::from_packets(trace.clone());
    catalog.grade_stock_loss(&positive).unwrap();
    assert!(coaptic_plugtest::grade::stock_loss_fault(&positive).is_err());
    for index in [15, 21] {
        let mut late = trace.clone();
        late[index].t_ns += 1;
        assert!(
            catalog
                .grade_stock_loss(&Capture::from_packets(late))
                .is_err()
        );
    }
    for index in 0..trace.len() {
        let mut short = trace.clone();
        short.remove(index);
        assert!(
            catalog
                .grade_stock_loss(&Capture::from_packets(short))
                .is_err()
        );
    }
}

#[test]
fn observe_con_and_ack_loss_preserve_nstart_and_recover() {
    use coaptic_plugtest::pcap::Capture;
    let id = "TD_COAP_OBS_11";
    let result = runner::run_td(
        id,
        Pair {
            client: "coaptic",
            server: "coaptic",
        },
    );
    assert!(result.error.is_none(), "{:?}", result.error);
    let packets = result.capture.snapshot();
    let catalog = Catalog::load().unwrap();
    check_stock_loss_deadlines(&catalog, &packets);
    for (target, fault) in [
        (7, "missing"),
        (7, "mid"),
        (7, "body"),
        (7, "token"),
        (7, "endpoint"),
        (8, "mid"),
        (8, "endpoint"),
        (10, "missing"),
        (10, "mid"),
        (11, "missing"),
        (11, "body"),
        (11, "endpoint"),
        (12, "mid"),
        (13, "body"),
        (15, "missing"),
        (6, "overlap"),
    ] {
        let changed = Capture::new();
        for (index, packet) in packets.iter().enumerate() {
            let mut bytes = packet.bytes.clone();
            let mut src = packet.src;
            if index == target {
                match fault {
                    "missing" => continue,
                    "mid" => bytes[3] ^= 1,
                    "token" => bytes[4] ^= 1,
                    "body" => *bytes.last_mut().unwrap() ^= 1,
                    "endpoint" => src = packet.dst,
                    "overlap" => {
                        changed.push(packets[9].src, packets[9].dst, &packets[9].bytes, false)
                    }
                    _ => unreachable!(),
                }
            }
            changed.push(src, packet.dst, &bytes, packet.decrypted);
        }
        assert!(
            catalog.grade(id, &changed).is_err(),
            "accepted {target} {fault}"
        );
    }
    if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        result
            .capture
            .write_pcap(std::fs::File::create(directory.join("obs-11-coaptic.pcap")).unwrap())
            .unwrap();
    }
    check_stock_observe_trial(id);
    let mut unsupported = runner::peer_by_name("coap-rs").unwrap();
    assert!(
        unsupported
            .arm_observe_loss("127.0.0.1:5683".parse().unwrap(), &[1], false)
            .is_err()
    );
    assert_eq!(unsupported.observe_losses(), 0);
}

// An otherwise valid follow-up and matching ACK must still fail if both
// borrow the live observation token (RFC 7959 §3.4).
fn reject_registration_token_reuse(
    id: &str,
    catalog: &Catalog,
    unique: &[coaptic_plugtest::pcap::Packet],
    registration: usize,
    request: usize,
) {
    use coaptic::message::decode;
    use coaptic_plugtest::pcap::Capture;
    let token = decode(&unique[registration].bytes).unwrap().token();
    let changed = Capture::new();
    for (index, packet) in unique.iter().enumerate() {
        let mut bytes = packet.bytes.clone();
        if index == request || index == request + 1 {
            let old = decode(&bytes).unwrap().token().len();
            bytes[0] = (bytes[0] & 0xf0) | u8::try_from(token.len()).unwrap();
            bytes.splice(4..4 + old, token.as_bytes().iter().copied());
        }
        changed.push(packet.src, packet.dst, &bytes, packet.decrypted);
    }
    assert!(
        catalog.grade(id, &changed).is_err(),
        "{id} accepted token reuse at {request}"
    );
}

// These two fixtures observe one resource at a time on a client/server pair.
// Compare only within that pair, using the most recent registration. A missing
// registration supplies no evidence of either token separation or reuse.
fn save_stock_blocks(r: &runner::TdResult, explicit: bool) {
    use coaptic::message::{Code, decode};
    let packets = r.capture.snapshot();
    let profile = if explicit { "explicit" } else { "scheduled" };
    let stem = format!("{}-{profile}", r.id);
    // Failed traces are opt-in local evidence. Hosted receipts expose only
    // bounded counts, status and the same identities as the group census.
    if std::env::var_os("GITHUB_ACTIONS").is_none()
        && let Some(dir) = std::env::var_os("COAPTIC_OBSERVE_PRIVATE_DIR")
    {
        std::fs::create_dir_all(&dir).unwrap();
        let file = std::path::PathBuf::from(dir).join(format!("{stem}.pcap"));
        r.capture
            .write_pcap(std::fs::File::create_new(file).unwrap())
            .unwrap();
    }
    let Some(dir) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") else {
        return;
    };
    let mut offset = 0;
    let mut rows = Vec::new();
    for start in &r.block_starts {
        let slice = &packets[offset..offset + start.packets];
        offset += start.packets;
        let mut counts = observe_block_counts(slice, !start.passed);
        // Single server tap includes repeats. Do not label them unique.
        counts.as_object_mut().unwrap().remove("unique_datagrams");
        let messages = slice.iter().filter_map(|p| decode(&p.bytes).ok());
        rows.push(serde_json::json!({
            "start": start, "counts": counts,
            "continue_more": messages.clone().filter(|m| m.code()==Code::CONTINUE && m.block1().and_then(Result::ok).is_some_and(|b| b.more())).count(),
            "puts": messages.clone().filter(|m| m.code() == Code::PUT).count(),
            "content": messages.filter(|m| m.code() == Code::CONTENT).count(),
        }));
    }
    assert_eq!(offset, packets.len());
    let mut report = identified_report("STOCK_BLOCK_OBSERVE", &rows);
    report["case"] = census_row(r, &verdict(r));
    report["profile"] = profile.into();
    let dir = std::path::PathBuf::from(dir).join("stock-block-observe");
    std::fs::create_dir_all(&dir).unwrap();
    let file = std::fs::File::create_new(dir.join(format!("{stem}.json"))).unwrap();
    serde_json::to_writer(file, &report).unwrap();
}

/// A diagnostic acquisition test. The recorded grade can be FAIL even
/// when every scheduled version reached the application intact.
#[test]
fn stock_block_explicit_control_acquisition() {
    let results = runner::explicit_stock_block_controls();
    for r in &results {
        save_stock_blocks(r, true);
        eprintln!("{} explicit 1024 {:?} {:?}", r.id, verdict(r), r.error);
    }
    for (n, r) in results.iter().enumerate() {
        assert_eq!(r.block_starts.len(), n + 1);
        for s in &r.block_starts {
            assert!(s.publisher_verified && s.taps_verified, "{s:?}");
            assert_eq!((s.published, s.matching_bodies), (3, 3), "{s:?}");
        }
    }
}

fn observe_block_counts(
    packets: &[coaptic_plugtest::pcap::Packet],
    run_error: bool,
) -> serde_json::Value {
    use coaptic::message::{Code, decode};
    let mut registered = std::collections::HashMap::new();
    let (mut registrations, mut matching, mut distinct, mut unknown, mut undecodable) =
        (0, 0, 0, 0, 0);
    for packet in packets {
        let Ok(message) = decode(&packet.bytes) else {
            undecodable += 1;
            continue;
        };
        if message.code() != Code::GET {
            continue;
        }
        let pair = (packet.src, packet.dst);
        if message
            .block2()
            .and_then(Result::ok)
            .is_some_and(|b| b.num() > 0)
        {
            match registered.get(&pair) {
                Some(token) if *token == message.token() => matching += 1,
                Some(_) => distinct += 1,
                None => unknown += 1,
            }
        } else if message.observe() == Some(Ok(0)) {
            registrations += 1;
            registered.insert(pair, message.token());
        } else if message.observe() == Some(Ok(1))
            && registered.get(&pair) == Some(&message.token())
        {
            registered.remove(&pair);
        }
    }
    serde_json::json!({
        "run_error": run_error,
        "unique_datagrams": packets.len(),
        "undecodable": undecodable,
        "registration_gets": registrations,
        "block2_gets_matching_registration": matching,
        "block2_gets_distinct_from_registration": distinct,
        "block2_gets_without_registration": unknown,
    })
}

// Match only the two literal fixture encodings. This check does not call the
// endpoint decoder used by observe_block_counts, or export any packet fields.
fn fixture_get_token<'a>(bytes: &'a [u8], options: &[u8]) -> Option<&'a [u8]> {
    let [header @ 0x40..=0x48, 1, _, _, rest @ ..] = bytes else {
        return None;
    };
    let (token, suffix) = rest.split_at_checked(usize::from(*header & 0x0f))?;
    (suffix == options).then_some(token)
}

fn observe_request_positions(
    id: &str,
    packets: &[coaptic_plugtest::pcap::Packet],
) -> [&'static str; 3] {
    let (count, indices, register, follow): (_, _, &[u8], &[u8]) = match id {
        "TD_COAP_OBS_13" => (
            12,
            [(0usize, 2usize), (0, 6), (0, 10)],
            b"\x60\x59obs-large",
            b"\xb9obs-large\xc1\x16",
        ),
        "TD_COAP_OBS_14" => (
            18,
            [(0usize, 4usize), (8, 10), (8, 16)],
            b"\x60\x5bobs-pumping",
            b"\xbbobs-pumping\xc1\x16",
        ),
        _ => return ["unresolved"; 3],
    };
    if packets.len() != count {
        return ["unresolved"; 3];
    }
    indices.map(|(start, next)| {
        let a = &packets[start];
        let b = &packets[next];
        if a.decrypted || b.decrypted || a.src == a.dst || (a.src, a.dst) != (b.src, b.dst) {
            return "unresolved";
        }
        match (
            fixture_get_token(&a.bytes, register),
            fixture_get_token(&b.bytes, follow),
        ) {
            (Some(token), Some(other)) if !token.is_empty() => {
                if token == other {
                    "same"
                } else {
                    "different"
                }
            }
            _ => "unresolved",
        }
    })
}

#[test]
fn observe_positions_use_the_scheduled_registration_and_exact_request() {
    use coaptic_plugtest::pcap::Packet;
    let client = "127.0.0.1:30000".parse().unwrap();
    let server = "127.0.0.1:5683".parse().unwrap();
    let packet = Packet {
        src: client,
        dst: server,
        bytes: vec![],
        t_ns: 0,
        decrypted: false,
    };
    let mut packets = vec![packet; 18];
    packets[0].bytes = b"\x41\x01\x00\x01A\x60\x5bobs-pumping".to_vec();
    packets[8].bytes = b"\x41\x01\x00\x02B\x60\x5bobs-pumping".to_vec();
    for i in [4, 10, 16] {
        packets[i].bytes = b"\x41\x01\x00\x03A\xbbobs-pumping\xc1\x16".to_vec();
        packets[i].bytes[3] = i as u8;
    }
    packets[16].bytes[4] = b'B';
    let id = "TD_COAP_OBS_14";
    assert_eq!(
        observe_request_positions(id, &packets),
        ["same", "different", "same"]
    );
    packets[4].src = server;
    packets[10].bytes.push(0xff);
    packets[16].bytes[0] = 0x49;
    assert_eq!(observe_request_positions(id, &packets), ["unresolved"; 3]);
    let id = "TD_COAP_OBS_13";
    packets.truncate(12);
    packets[0].bytes = b"\x41\x01\x00\x01A\x60\x59obs-large".to_vec();
    for i in [2, 6, 10] {
        packets[i].bytes = b"\x41\x01\x00\x03B\xb9obs-large\xc1\x16".to_vec();
        packets[i].bytes[3] = i as u8;
    }
    assert_eq!(observe_request_positions(id, &packets), ["different"; 3]);
    packets[0].bytes.truncate(5);
    assert_eq!(observe_request_positions(id, &packets), ["unresolved"; 3]);
    assert_eq!(
        observe_request_positions(id, &packets[..10]),
        ["unresolved"; 3]
    );
}

fn observe_block_trace(
    result: &runner::TdResult,
) -> (
    Vec<coaptic_plugtest::pcap::Packet>,
    Vec<coaptic_plugtest::pcap::Packet>,
) {
    let packets = result.capture.snapshot();
    let mut unique = packets.clone();
    unique.sort_by_key(|p| p.t_ns);
    let mut seen = std::collections::HashSet::new();
    unique.retain(|p| seen.insert((p.src, p.dst, p.bytes.clone())));
    // Persist counts before asserting the grade. Never serialize failed packets,
    // endpoint addresses, tokens, payloads or the runner's error text here.
    if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(format!("{}-{}-counts.json", result.id, result.pair.client));
        let mut counts = observe_block_counts(&unique, result.error.is_some());
        assert!(matches!(result.pair.client, "coaptic" | "coap-rs"));
        assert!(matches!(
            result.id.as_str(),
            "TD_COAP_OBS_13" | "TD_COAP_OBS_14"
        ));
        counts["request_positions"] = serde_json::json!({
            "id": result.id,
            "client": result.pair.client,
            "relations": observe_request_positions(&result.id, &unique),
        });
        serde_json::to_writer(std::fs::File::create_new(path).unwrap(), &counts).unwrap();
    }
    (packets, unique)
}

#[test]
fn observe_block_diagnostics_separate_reuse_unknown_and_new_registration() {
    use coaptic_plugtest::pcap::Capture;
    let client = "127.0.0.1:30000".parse().unwrap();
    let server = "127.0.0.1:5683".parse().unwrap();
    let other = "127.0.0.1:30001".parse().unwrap();
    let capture = Capture::new();
    let register = [0x41, 1, 0, 1, 0xab, 0x60];
    let follow = [0x41, 1, 0, 2, 0xab, 0xd1, 10, 0x16];
    capture.push(client, server, &register, false);
    capture.push(client, server, &follow, false);
    capture.push(other, server, &follow, false);
    let mut updated = register;
    updated[3] = 4;
    updated[4] = 0xcd;
    capture.push(client, server, &updated, false);
    let mut tail = follow;
    tail[3] = 3;
    capture.push(client, server, &tail, false);
    capture.push(server, client, &[0], false);
    assert_eq!(
        observe_block_counts(&capture.snapshot(), true),
        serde_json::json!({
            "run_error": true,
            "unique_datagrams": 6,
            "undecodable": 1,
            "registration_gets": 2,
            "block2_gets_matching_registration": 1,
            "block2_gets_distinct_from_registration": 1,
            "block2_gets_without_registration": 1,
        })
    );
}

#[test]
fn observe_large_complete_block2_snapshots() {
    let id = "TD_COAP_OBS_13";
    for client in ["coap-rs", "coaptic"] {
        check_observe_large_complete_block2_snapshots(id, client);
    }
    assert!(
        runner::run_td(
            id,
            Pair {
                client: "coaptic",
                server: "coap-rs"
            }
        )
        .error
        .as_deref()
        .unwrap()
        .starts_with("SKIP:")
    );
}

fn check_observe_large_complete_block2_snapshots(id: &str, client: &'static str) {
    use coaptic::message::{Message, Opt, OptionNumber, decode, encode, encode_uint};
    use coaptic_plugtest::pcap::Capture;
    let result = runner::run_td(
        id,
        Pair {
            client,
            server: "coaptic",
        },
    );
    let (packets, unique) = observe_block_trace(&result);
    assert!(result.error.is_none(), "{id} {client}: {:?}", result.error);
    let catalog = Catalog::load().unwrap();
    for (registration, request) in [(0, 2), (0, 6), (0, 10)] {
        reject_registration_token_reuse(id, &catalog, &unique, registration, request);
    }
    for (target, fault) in [
        (0, "path"),
        (4, "body"),
        (4, "token"),
        (4, "endpoint"),
        (4, "sequence"),
        (4, "format"),
        (4, "block"),
        (4, "missing"),
        (5, "mid"),
        (5, "endpoint"),
        (6, "path"),
        (6, "observe"),
        (6, "block"),
        (7, "etag"),
        (7, "short-body"),
        (7, "more"),
        (7, "missing"),
        (7, "endpoint"),
        (7, "token"),
        (7, "mid"),
    ] {
        let changed = Capture::new();
        for packet in &packets {
            let index = unique
                .iter()
                .position(|p| p.src == packet.src && p.dst == packet.dst && p.bytes == packet.bytes)
                .unwrap();
            let mut bytes = packet.bytes.clone();
            let mut src = packet.src;
            if index == target {
                match fault {
                    "missing" => continue,
                    "body" => *bytes.last_mut().unwrap() ^= 1,
                    "short-body" => {
                        bytes.pop();
                    }
                    "token" => bytes[4] ^= 1,
                    "mid" => bytes[3] ^= 1,
                    "endpoint" => src = packet.dst,
                    _ => {
                        let original = decode(&bytes).unwrap();
                        let seq = encode_uint(if fault == "sequence" { 0 } else { 1 });
                        let format = encode_uint(if fault == "format" { 42 } else { 0 });
                        let age = encode_uint(5);
                        let block = [if fault == "block" || fault == "more" {
                            0x1e
                        } else if index == 4 {
                            0x0e
                        } else {
                            0x16
                        }];
                        let mut opts = Vec::new();
                        if index == 0 || index == 6 {
                            if index == 0 || fault == "observe" {
                                opts.push(Opt::observe_register());
                            }
                            opts.push(Opt::uri_path(if fault == "path" {
                                "wrong"
                            } else {
                                "obs-large"
                            }));
                            if index == 6 {
                                opts.push(Opt::opaque(OptionNumber::BLOCK2, &block));
                            }
                        } else {
                            opts.push(Opt::etag(if fault == "etag" { b"L0" } else { b"L1" }));
                            if index == 4 {
                                opts.push(Opt::observe(&seq));
                            }
                            opts.push(Opt::content_format(&format));
                            opts.push(Opt::max_age(&age));
                            opts.push(Opt::opaque(OptionNumber::BLOCK2, &block));
                        }
                        let msg =
                            Message::new(original.ty(), original.code(), original.message_id())
                                .with_token(original.token())
                                .with_options(&opts)
                                .with_payload(original.payload());
                        let mut buf = [0; 2048];
                        let n = encode(&msg, &mut buf).unwrap();
                        bytes = buf[..n].to_vec();
                    }
                }
            }
            changed.push(src, packet.dst, &bytes, packet.decrypted);
        }
        assert!(
            catalog.grade(id, &changed).is_err(),
            "accepted {target} {fault}"
        );
    }
    if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        result
            .capture
            .write_pcap(
                std::fs::File::create(directory.join(format!("obs-13-{client}.pcap"))).unwrap(),
            )
            .unwrap();
    }
}

#[test]
fn observe_pumping_covers_both_initial_sizes_and_complete_notifications() {
    let id = "TD_COAP_OBS_14";
    for client in ["coap-rs", "coaptic"] {
        check_observe_pumping_covers_both_initial_sizes_and_complete_notifications(id, client);
    }
    assert!(
        runner::run_td(
            id,
            Pair {
                client: "coaptic",
                server: "coap-rs"
            }
        )
        .error
        .as_deref()
        .unwrap()
        .starts_with("SKIP:")
    );
}

fn check_observe_pumping_covers_both_initial_sizes_and_complete_notifications(
    id: &str,
    client: &'static str,
) {
    let result = runner::run_td(
        id,
        Pair {
            client,
            server: "coaptic",
        },
    );
    use coaptic::message::{Message, Opt, OptionNumber, decode, encode, encode_uint};
    use coaptic_plugtest::pcap::Capture;
    let (packets, unique) = observe_block_trace(&result);
    assert!(result.error.is_none(), "{id} {client}: {:?}", result.error);
    let catalog = Catalog::load().unwrap();
    for (registration, request) in [(0, 4), (8, 10), (8, 16)] {
        reject_registration_token_reuse(id, &catalog, &unique, registration, request);
    }
    assert_eq!(unique.len(), 18);
    for (target, fault) in [
        (0, "path"),
        (1, "body"),
        (1, "malformed-block"),
        (6, "malformed-block"),
        (2, "body"),
        (2, "token"),
        (2, "endpoint"),
        (2, "sequence"),
        (2, "format"),
        (2, "block"),
        (3, "mid"),
        (3, "endpoint"),
        (4, "path"),
        (4, "observe"),
        (4, "block"),
        (5, "etag"),
        (5, "short-body"),
        (5, "more"),
        (5, "missing"),
        (5, "endpoint"),
        (5, "token"),
        (5, "mid"),
        (6, "body"),
        (8, "missing"),
        (9, "body"),
        (11, "body"),
        (12, "body"),
        (14, "body"),
        (17, "body"),
        (17, "missing"),
    ] {
        let changed = Capture::new();
        for packet in &packets {
            let index = unique
                .iter()
                .position(|p| p.src == packet.src && p.dst == packet.dst && p.bytes == packet.bytes)
                .unwrap();
            let mut bytes = packet.bytes.clone();
            let mut src = packet.src;
            if index == target {
                match fault {
                    "missing" => continue,
                    "body" => *bytes.last_mut().unwrap() ^= 1,
                    "short-body" => {
                        bytes.pop();
                    }
                    "token" => bytes[4] ^= 1,
                    "mid" => bytes[3] ^= 1,
                    "endpoint" => src = packet.dst,
                    "malformed-block" => {
                        let original = decode(&bytes).unwrap();
                        let seq = encode_uint(original.observe().unwrap().unwrap());
                        let format = encode_uint(0);
                        let age = encode_uint(5);
                        let malformed = [0u8; 4];
                        let opts = [
                            Opt::etag(if index == 1 { b"P0" } else { b"P2" }),
                            Opt::observe(&seq),
                            Opt::content_format(&format),
                            Opt::max_age(&age),
                            Opt::opaque(OptionNumber::BLOCK2, &malformed),
                        ];
                        let msg =
                            Message::new(original.ty(), original.code(), original.message_id())
                                .with_token(original.token())
                                .with_options(&opts)
                                .with_payload(original.payload());
                        let mut buf = [0; 2048];
                        let n = encode(&msg, &mut buf).unwrap();
                        bytes = buf[..n].to_vec();
                    }
                    _ => {
                        let original = decode(&bytes).unwrap();
                        let seq = encode_uint(if fault == "sequence" { 0 } else { 1 });
                        let format = encode_uint(if fault == "format" { 42 } else { 0 });
                        let age = encode_uint(5);
                        let block = [if fault == "block" || fault == "more" {
                            0x1e
                        } else if index == 2 {
                            0x0e
                        } else {
                            0x16
                        }];
                        let mut opts = Vec::new();
                        if index == 0 || index == 4 {
                            if index == 0 || fault == "observe" {
                                opts.push(Opt::observe_register());
                            }
                            opts.push(Opt::uri_path(if fault == "path" {
                                "wrong"
                            } else {
                                "obs-pumping"
                            }));
                            if index == 4 {
                                opts.push(Opt::opaque(OptionNumber::BLOCK2, &block));
                            }
                        } else {
                            opts.push(Opt::etag(if fault == "etag" { b"P0" } else { b"P1" }));
                            if index == 2 {
                                opts.push(Opt::observe(&seq));
                            }
                            opts.push(Opt::content_format(&format));
                            opts.push(Opt::max_age(&age));
                            opts.push(Opt::opaque(OptionNumber::BLOCK2, &block));
                        }
                        let msg =
                            Message::new(original.ty(), original.code(), original.message_id())
                                .with_token(original.token())
                                .with_options(&opts)
                                .with_payload(original.payload());
                        let mut buf = [0; 2048];
                        let n = encode(&msg, &mut buf).unwrap();
                        bytes = buf[..n].to_vec();
                    }
                }
            }
            changed.push(src, packet.dst, &bytes, packet.decrypted);
        }
        assert!(
            catalog.grade(id, &changed).is_err(),
            "accepted {target} {fault}"
        );
    }
    if let Some(directory) = std::env::var_os("COAPTIC_OBSERVE_CAPTURE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        result
            .capture
            .write_pcap(
                std::fs::File::create(directory.join(format!("obs-14-{client}.pcap"))).unwrap(),
            )
            .unwrap();
    }
}

#[test]
fn upload_checks_reject_missing_or_substituted_exchanges() {
    use coaptic_plugtest::pcap::Capture;
    let catalog = Catalog::load().unwrap();
    let cap = Capture::new();
    let client = "127.0.0.1:1".parse().unwrap();
    let server = "127.0.0.1:2".parse().unwrap();
    let body: Vec<_> = (0..2000).map(|i| (i % 251) as u8).collect();
    // Two 1 KiB Block1 requests, then retrieve the missing response slice.
    for (header, part, upload) in [
        (
            b"\x41\x02\0\x01T\xbalarge-post\x10\xd1\x02\x0e".as_slice(),
            &body[..1024],
            true,
        ),
        (b"\x61\x5f\0\x01T\xd1\x0e\x0e", &[][..], false),
        (
            b"\x41\x02\0\x02T\xbalarge-post\x10\xd1\x02\x16",
            &body[1024..],
            true,
        ),
        (b"\x61\x44\0\x02T\xd1\x0a\x0e\x41\x16", &body[..1024], false),
        (b"\x41\x02\0\x03T\xbalarge-post\x10\xb1\x16", &[][..], true),
        (b"\x61\x44\0\x03T\xd1\x0a\x16", &body[1024..], false),
    ] {
        let mut data = header.to_vec();
        if !part.is_empty() {
            data.push(0xff);
            data.extend_from_slice(part);
        }
        let (src, dst) = if upload {
            (client, server)
        } else {
            (server, client)
        };
        cap.push(src, dst, &data, false);
    }
    let grade = |c: &Capture| catalog.grade("TD_COAP_BLOCK_05", c);
    grade(&cap).unwrap();
    for fault in 0..16 {
        let mut packets = cap.snapshot();
        match fault {
            0 => *packets[1].bytes.last_mut().unwrap() = 6,
            1 => packets[4].bytes.extend_from_slice(b"\xffx"),
            2 => *packets[0].bytes.last_mut().unwrap() ^= 1,
            3 => *packets[5].bytes.last_mut().unwrap() ^= 1,
            4 => packets.swap(4, 5),
            5 => {
                packets.remove(1);
            }
            6 => packets[4].src.set_port(3),
            7 => packets[3].bytes[4] ^= 1,
            8 => packets.truncate(4),
            9 => packets[4].bytes.extend_from_slice(&[0x01, 0x16]),
            10 => packets.extend_from_within(4..6),
            11 => *packets[4].bytes.last_mut().unwrap() = 0,
            12 => packets[3].bytes[9] = 0x15,
            13 => {
                let i = packets[4].bytes.len() - 3;
                packets[4].bytes.splice(i..i + 1, [0x11, 0x2a]);
            }
            14 => {
                // Size1 2000 on the upload and absent on retrieval.
                for index in [0, 2] {
                    let p = &mut packets[index].bytes;
                    let at = p.iter().position(|b| *b == 0xff).unwrap();
                    p.splice(at..at, [0xd2, 20, 0x07, 0xd0]);
                }
            }
            _ => packets[5].decrypted = true,
        }
        assert!(
            grade(&Capture::from_packets(packets)).is_err(),
            "fault {fault}"
        );
    }
}

#[test]
fn download_checks_bind_each_slice_to_the_request() {
    use coaptic_plugtest::pcap::Capture;
    let catalog = Catalog::load().unwrap();
    let client = "127.0.0.1:1".parse().unwrap();
    let server = "127.0.0.1:2".parse().unwrap();
    let body: Vec<_> = (0..2000).map(|i| (i % 251) as u8).collect();
    // Late negotiation. After 1024 bytes, reducing to 512 resumes at NUM 2.
    let cap = Capture::new();
    for (i, (num, szx, range)) in [(0, 6, 0..1024), (2, 5, 1024..1536), (3, 5, 1536..2000)]
        .into_iter()
        .enumerate()
    {
        let mut get = b"\x41\x01\0\0T\xb5large".to_vec();
        get[3] = i as u8;
        if i != 0 {
            get.extend([0xc1, num << 4 | szx]);
        }
        cap.push(client, server, &get, false);
        let mut ack = b"\x61\x45\0\0T\xc0\xb1".to_vec();
        ack[3] = i as u8;
        ack.extend([num << 4 | u8::from(i != 2) << 3 | szx, 0xff]);
        ack.extend_from_slice(&body[range]);
        cap.push(server, client, &ack, false);
    }
    let grade = |c: &Capture| catalog.grade("TD_COAP_BLOCK_02", c);
    grade(&cap).unwrap();
    assert!(catalog.grade("TD_COAP_BLOCK_01", &cap).is_err());
    let mut extended = Catalog::load().unwrap();
    extended
        .tds
        .get_mut("TD_COAP_BLOCK_02")
        .unwrap()
        .block
        .as_mut()
        .unwrap()
        .extended_reply = true;
    assert!(extended.grade("TD_COAP_BLOCK_02", &cap).is_err());
    for fault in 0..22 {
        let mut p = cap.snapshot();
        match fault {
            0 => *p[1].bytes.last_mut().unwrap() ^= 1,
            1 => p[3].bytes[4] ^= 1,
            2 => p[3].bytes[3] ^= 1,
            3 => p[3].src.set_port(3),
            4 => p.swap(0, 2),
            5 => p.truncate(4),
            6 => p.extend_from_within(4..6),
            7 => p[0].bytes.extend([0xc1, 6]),
            8 => p[2].bytes[12] = 0x15,
            9 => p[2].bytes[12] |= 8,
            10 => p[2].bytes.extend([1, 0x25]),
            11 => p[4].bytes.extend([0xff, 1]),
            12 => p[5].decrypted = true,
            13 => p[5].bytes[7] |= 8,
            14 => p[3].bytes[7] = 0x1d,
            15 => p[3].bytes[1] = 68,
            16 => p[2].bytes[1] = 2,
            17 => p[2].bytes[6] ^= 1,
            18 => p[1].bytes[5] = 0xb0,
            19 => {
                p[2].bytes.splice(5..6, [0x31, b'x', 0x85]);
            }
            20 => {
                p[2].bytes.splice(5..6, [0x60, 0x55]);
            }
            _ => {
                p[4].bytes[3] = 0;
                p[5].bytes[3] = 0;
            }
        }
        assert!(grade(&Capture::from_packets(p)).is_err(), "fault {fault}");
    }
}
