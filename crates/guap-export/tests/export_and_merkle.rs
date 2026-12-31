#![forbid(unsafe_code)]

use chrono::{TimeZone, Utc};
use guap_export::{
    CustodyLeaf, CustodyManifest, CustodyVerifyMode, EdgeCaseFlag, ExportFormat, ExportOptions, MountVerification,
    build_custody_manifest, compute_manifest_envelope_sha256, compute_merkle_root_sha256, compute_merkle_root_sha512,
    compute_metadata_merkle_root_sha256, custody_sidecar_path, encode_hex_lower, escape_markdown_cell,
    escape_markdown_title, export_table, hash_file_streaming, neutralize_spreadsheet_cell, sha256_hex, sha512_hex,
    try_build_custody_manifest, verify_custody_manifest, verify_custody_manifest_strict,
    verify_custody_manifest_with_mode, write_custody_manifest_json, write_table_export,
};
use guap_table::{CellValue, ColumnDef, ColumnType, Row, TableData, TableSchema, TargetProfile};
use sha2::{Digest, Sha256, Sha512};

fn sample_table() -> TableData {
    let schema = TableSchema::new(
        "test_tool",
        "Export <Test> & \"Verify\"",
        vec![
            ColumnDef::new("id", "ID", ColumnType::Uint),
            ColumnDef::new("payload", "Payload", ColumnType::Text),
            ColumnDef::new("bytes", "Bytes", ColumnType::BytesSize),
            ColumnDef::new("ts", "Timestamp", ColumnType::Timestamp),
        ],
    );
    let ts = Utc.with_ymd_and_hms(2026, 11, 23, 3, 50, 0).unwrap();
    let rows = vec![
        Row::new(
            1,
            vec![
                CellValue::Uint(1),
                CellValue::Text("=CMD()".into()),
                CellValue::Bytes(1024),
                CellValue::Timestamp(ts),
            ],
        ),
        Row::new(
            2,
            vec![
                CellValue::Uint(2),
                CellValue::Text("  =1+1".into()),
                CellValue::Bytes(2048),
                CellValue::Timestamp(ts),
            ],
        ),
        Row::new(
            3,
            vec![
                CellValue::Uint(3),
                CellValue::Text("+cmd|a|b\t\n<script>alert(1)</script>".into()),
                CellValue::Bytes(4096),
                CellValue::Timestamp(ts),
            ],
        ),
        Row::new(
            4,
            vec![
                CellValue::Uint(4),
                CellValue::Text("-2+3, \"quoted\", @SUM(A1)".into()),
                CellValue::Bytes(8192),
                CellValue::Timestamp(ts),
            ],
        ),
        Row::new(
            5,
            vec![
                CellValue::Uint(5),
                CellValue::Text("\t=HYPERLINK(\"http://evil\")".into()),
                CellValue::Bytes(512),
                CellValue::Timestamp(ts),
            ],
        ),
    ];
    TableData {
        schema,
        total_rows: rows.len(),
        rows,
    }
}

#[test]
fn csv_rfc4180_and_formula_neutralization() {
    assert_eq!(neutralize_spreadsheet_cell("=1+1"), "'=1+1");
    assert_eq!(neutralize_spreadsheet_cell("\u{FEFF}=1+1"), "'\u{FEFF}=1+1");
    assert_eq!(neutralize_spreadsheet_cell(" \u{FEFF}+cmd"), "' \u{FEFF}+cmd");
    assert_eq!(neutralize_spreadsheet_cell("+cmd"), "'+cmd");
    assert_eq!(neutralize_spreadsheet_cell("-2+3"), "'-2+3");
    assert_eq!(neutralize_spreadsheet_cell("@SUM(1)"), "'@SUM(1)");
    assert_eq!(neutralize_spreadsheet_cell("\t=1+1"), "'\t=1+1");
    assert_eq!(neutralize_spreadsheet_cell("  =CMD()"), "'  =CMD()");
    assert_eq!(neutralize_spreadsheet_cell("safe value"), "safe value");

    let table = sample_table();
    let bytes = export_table(&table, ExportFormat::Csv, &ExportOptions::default()).unwrap();
    let csv_text = String::from_utf8(bytes).unwrap();
    assert!(csv_text.contains("\r\n"));

    let mut rdr = csv::Reader::from_reader(csv_text.as_bytes());
    let records: Vec<csv::StringRecord> = rdr.records().map(|r| r.unwrap()).collect();
    assert_eq!(records.len(), 5);
    assert_eq!(&records[0][1], "'=CMD()");
    assert_eq!(&records[1][1], "'  =1+1");
    assert_eq!(&records[2][1], "'+cmd|a|b\t\n<script>alert(1)</script>");
    assert_eq!(&records[3][1], "'-2+3, \"quoted\", @SUM(A1)");
    assert_eq!(&records[4][1], "'\t=HYPERLINK(\"http://evil\")");
}

#[test]
fn tsv_sanitizes_embedded_tabs_and_newlines() {
    let table = sample_table();
    let bytes = export_table(&table, ExportFormat::Tsv, &ExportOptions::default()).unwrap();
    let tsv = String::from_utf8(bytes).unwrap();
    let lines: Vec<&str> = tsv.lines().collect();
    assert_eq!(lines.len(), 6);
    assert!(lines[1].contains("'=CMD()"));
    assert!(lines[3].contains("'+cmd|a|b  <script>alert(1)</script>"));
    assert!(lines[5].contains("' =HYPERLINK"));
}

#[test]
fn json_and_jsonl_roundtrip() {
    let table = sample_table();
    let opts = ExportOptions::default();

    let json_bytes = export_table(&table, ExportFormat::Json, &opts).unwrap();
    let parsed: Vec<serde_json::Value> = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(parsed.len(), 5);
    assert_eq!(parsed[0]["id"], 1);
    assert_eq!(parsed[0]["payload"], "=CMD()");
    assert_eq!(parsed[0]["bytes"], 1024);

    let jsonl_bytes = export_table(&table, ExportFormat::Jsonl, &opts).unwrap();
    let jsonl_str = String::from_utf8(jsonl_bytes).unwrap();
    let lines: Vec<&str> = jsonl_str.lines().collect();
    assert_eq!(lines.len(), 5);
    for (idx, line) in lines.iter().enumerate() {
        let obj: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(obj["id"], (idx + 1) as u64);
    }
}

#[test]
fn html_horizontal_and_vertical_csp_and_xss_escaping() {
    let table = sample_table();
    let opts = ExportOptions::default();

    for fmt in [ExportFormat::Html, ExportFormat::HtmlVertical] {
        let html = String::from_utf8(export_table(&table, fmt, &opts).unwrap()).unwrap();
        assert!(html.contains("Content-Security-Policy"));
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Export &lt;Test&gt; &amp; &quot;Verify&quot;"));
    }
}

#[test]
fn markdown_escapes_pipes_newlines_and_titles() {
    let table = sample_table();
    let md =
        String::from_utf8(export_table(&table, ExportFormat::Markdown, &ExportOptions::default()).unwrap()).unwrap();
    assert!(md.starts_with("# Export &lt;Test&gt; &amp; \"Verify\"\n\n"));
    assert!(md.contains("| ---: | :--- | ---: | :--- |"));
    assert!(md.contains("+cmd\\|a\\|b\t<br>&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!md.contains("<script>"));
    assert!(md.contains("\\|"));
    assert!(md.contains("<br>"));

    assert_eq!(
        escape_markdown_cell("a & b <tag> [link](url) `code` | c\\d\r\nline2\rline3\n"),
        "a &amp; b &lt;tag&gt; \\[link\\](url) \\`code\\` \\| c\\\\d<br>line2<br>line3<br>"
    );

    // Title override with newline + HTML + heading injection stays safely on one escaped line
    let opts = ExportOptions {
        title_override: Some("Audit\r\n## Injected\n<script>alert(1)</script> [link]`code`".to_string()),
        ..ExportOptions::default()
    };
    let injected_md = String::from_utf8(export_table(&table, ExportFormat::Markdown, &opts).unwrap()).unwrap();
    let first_line = injected_md.lines().next().unwrap();
    assert_eq!(
        first_line,
        "# Audit \\#\\# Injected &lt;script&gt;alert(1)&lt;/script&gt; \\[link\\]\\`code\\`"
    );
    assert!(!injected_md.contains("\n## Injected"));
    assert_eq!(escape_markdown_title("  \r\n\x07  "), "");
}

fn rfc6962_leaf_sha256(data: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update([0x00u8]);
    h.update(data);
    h.finalize().to_vec()
}

fn rfc6962_leaf_sha512(data: &[u8]) -> Vec<u8> {
    let mut h = Sha512::new();
    h.update([0x00u8]);
    h.update(data);
    h.finalize().to_vec()
}

fn rfc6962_node_sha256(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(left);
    h.update(right);
    h.finalize().to_vec()
}

#[test]
fn merkle_sha256_and_sha512_vectors_and_write_export() {
    // 0 leaves -> digest of empty bytes
    assert_eq!(compute_merkle_root_sha256(&[]), encode_hex_lower(&Sha256::digest(b"")));
    assert_eq!(compute_merkle_root_sha512(&[]), encode_hex_lower(&Sha512::digest(b"")));

    // 1 leaf -> RFC 6962 domain-separated leaf hash: H(0x00 || leaf)
    let l1 = vec!["leaf-a".to_string()];
    assert_eq!(
        compute_merkle_root_sha256(&l1),
        encode_hex_lower(&rfc6962_leaf_sha256(b"leaf-a"))
    );
    assert_eq!(
        compute_merkle_root_sha512(&l1),
        encode_hex_lower(&rfc6962_leaf_sha512(b"leaf-a"))
    );
    // Domain separation ensures leaf hash differs from raw unprefixed hash
    assert_ne!(compute_merkle_root_sha256(&l1), sha256_hex(b"leaf-a"));
    assert_ne!(compute_merkle_root_sha512(&l1), sha512_hex(b"leaf-a"));

    // 2 leaves -> H(0x01 || H(0x00 || a) || H(0x00 || b))
    let h0 = rfc6962_leaf_sha256(b"a");
    let h1 = rfc6962_leaf_sha256(b"b");
    let n01 = rfc6962_node_sha256(&h0, &h1);
    assert_eq!(
        compute_merkle_root_sha256(&["a".into(), "b".into()]),
        encode_hex_lower(&n01)
    );

    // 3 leaves -> odd trailing leaf promoted without duplication: H(0x01 || H(0x01 || h0 || h1) || h2)
    let h2 = rfc6962_leaf_sha256(b"c");
    let root_3 = rfc6962_node_sha256(&n01, &h2);
    assert_eq!(
        compute_merkle_root_sha256(&["a".into(), "b".into(), "c".into()]),
        encode_hex_lower(&root_3)
    );

    // write_table_export round-trip
    let tmp = tempfile::tempdir().unwrap();
    let out_path = tmp.path().join("nested").join("report.csv");
    let manifest_path = tmp.path().join("custody.json");
    let table = sample_table();
    let manifest = write_table_export(&table, &out_path, ExportFormat::Csv, &ExportOptions::default()).unwrap();

    let written_bytes = std::fs::read(&out_path).unwrap();
    let sidecar_path = custody_sidecar_path(&out_path);
    assert!(
        sidecar_path.is_file(),
        "write_table_export must emit .custody.json sidecar"
    );
    assert_eq!(manifest.artifact_count, 1);
    assert_eq!(manifest.custody_version, Some(2));
    assert_eq!(manifest.leaves[0].path, "report.csv");
    assert!(!manifest.leaves[0].path.contains('/') && !manifest.leaves[0].path.contains('\\'));
    assert_eq!(manifest.total_bytes, written_bytes.len() as u64);
    assert_eq!(manifest.leaves[0].sha256, sha256_hex(&written_bytes));
    assert_eq!(manifest.leaves[0].sha512, sha512_hex(&written_bytes));
    assert_eq!(
        manifest.merkle_root_sha256,
        compute_merkle_root_sha256(&[manifest.leaves[0].sha256.clone()])
    );
    assert_eq!(
        manifest.merkle_root_sha512,
        compute_merkle_root_sha512(&[manifest.leaves[0].sha512.clone()])
    );
    assert_eq!(
        manifest.metadata_merkle_root_sha256,
        Some(compute_metadata_merkle_root_sha256(&manifest.leaves))
    );
    verify_custody_manifest(&manifest).unwrap();
    verify_custody_manifest_strict(&manifest).unwrap();

    // Sidecar on disk deserializes to the exact same verified manifest
    let sidecar_manifest: CustodyManifest = serde_json::from_slice(&std::fs::read(&sidecar_path).unwrap()).unwrap();
    assert_eq!(sidecar_manifest, manifest);
    verify_custody_manifest_strict(&sidecar_manifest).unwrap();

    write_custody_manifest_json(&manifest, &manifest_path).unwrap();
    let manifest_json: serde_json::Value = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    assert_eq!(manifest_json["merkle_root_sha256"], manifest.merkle_root_sha256);
    assert_eq!(manifest_json["merkle_root_sha512"], manifest.merkle_root_sha512);
    assert_eq!(
        manifest_json["metadata_merkle_root_sha256"],
        manifest.metadata_merkle_root_sha256.as_deref().unwrap()
    );
}

#[test]
fn merkle_odd_promotion_and_second_preimage_resistance() {
    // [A, B, C] must NEVER collide with [A, B, C, C] (prevents CVE-2012-2459 style duplication attacks)
    let abc = vec!["A".to_string(), "B".to_string(), "C".to_string()];
    let abcc = vec!["A".to_string(), "B".to_string(), "C".to_string(), "C".to_string()];
    assert_ne!(compute_merkle_root_sha256(&abc), compute_merkle_root_sha256(&abcc));
    assert_ne!(compute_merkle_root_sha512(&abc), compute_merkle_root_sha512(&abcc));

    // Also verify 5 vs 6 leaves where odd node promotes across multiple layers
    let five: Vec<String> = ["A", "B", "C", "D", "E"].iter().map(|s| s.to_string()).collect();
    let six: Vec<String> = ["A", "B", "C", "D", "E", "E"].iter().map(|s| s.to_string()).collect();
    assert_ne!(compute_merkle_root_sha256(&five), compute_merkle_root_sha256(&six));
    assert_ne!(compute_merkle_root_sha512(&five), compute_merkle_root_sha512(&six));

    // Second-preimage resistance: internal nodes hash 0x01 || left || right whereas leaves hash 0x00 || leaf,
    // so a 2-leaf tree [a, b] cannot collide with a 1-leaf tree whose payload mimics concatenated child digests.
    let h_a = rfc6962_leaf_sha256(b"a");
    let h_b = rfc6962_leaf_sha256(b"b");
    let root_ab = compute_merkle_root_sha256(&["a".into(), "b".into()]);
    let mut unprefixed_concat = Sha256::new();
    unprefixed_concat.update(&h_a);
    unprefixed_concat.update(&h_b);
    assert_ne!(root_ab, encode_hex_lower(&unprefixed_concat.finalize()));

    // Even if an attacker feeds a leaf starting with 0x01, leaf hashing prepends 0x00 first.
    let forged_leaf = format!("\x01{}{}", encode_hex_lower(&h_a), encode_hex_lower(&h_b));
    assert_ne!(root_ab, compute_merkle_root_sha256(&[forged_leaf]));
}

#[test]
fn verify_custody_manifest_accepts_valid_and_detects_metadata_tampering() {
    let leaves = vec![
        CustodyLeaf {
            index: 0,
            path: "reports/a.csv".to_string(),
            size_bytes: 128,
            sha256: sha256_hex(b"alpha"),
            sha512: sha512_hex(b"alpha"),
        },
        CustodyLeaf {
            index: 1,
            path: "reports/b.csv".to_string(),
            size_bytes: 256,
            sha256: sha256_hex(b"beta"),
            sha512: sha512_hex(b"beta"),
        },
        CustodyLeaf {
            index: 2,
            path: "reports/c.csv".to_string(),
            size_bytes: 512,
            sha256: sha256_hex(b"gamma"),
            sha512: sha512_hex(b"gamma"),
        },
    ];
    let manifest = build_custody_manifest("guap-test", "0.1.0", leaves);
    assert_eq!(manifest.custody_version, Some(2));
    assert!(manifest.metadata_merkle_root_sha256.is_some());
    verify_custody_manifest(&manifest).unwrap();
    verify_custody_manifest_strict(&manifest).unwrap();

    // Stripping metadata_merkle_root_sha256 on a v2 manifest MUST fail even in compat mode
    let mut stripped_v2_json = serde_json::to_value(&manifest).unwrap();
    stripped_v2_json
        .as_object_mut()
        .unwrap()
        .remove("metadata_merkle_root_sha256");
    let stripped_v2: CustodyManifest = serde_json::from_value(stripped_v2_json).unwrap();
    assert!(stripped_v2.metadata_merkle_root_sha256.is_none());
    let strip_err = verify_custody_manifest(&stripped_v2).unwrap_err();
    assert!(strip_err.to_string().contains("stripped"));
    assert!(verify_custody_manifest_strict(&stripped_v2).is_err());

    // Genuine legacy v1 manifests (neither custody_version, metadata_merkle_root_sha256,
    // nor manifest_envelope_sha256) still verify in default CompatV1 mode,
    // but are rejected in StrictV2 mode.
    let mut legacy_json = serde_json::to_value(&manifest).unwrap();
    let legacy_obj = legacy_json.as_object_mut().unwrap();
    legacy_obj.remove("metadata_merkle_root_sha256");
    legacy_obj.remove("custody_version");
    legacy_obj.remove("manifest_envelope_sha256");
    let legacy: CustodyManifest = serde_json::from_value(legacy_json).unwrap();
    assert!(legacy.metadata_merkle_root_sha256.is_none());
    assert!(legacy.custody_version.is_none());
    assert!(legacy.manifest_envelope_sha256.is_none());
    verify_custody_manifest(&legacy).unwrap();
    verify_custody_manifest_with_mode(&legacy, CustodyVerifyMode::CompatV1).unwrap();
    assert!(verify_custody_manifest_strict(&legacy).is_err());

    // Checked total_bytes overflow guard in try_build_custody_manifest & build_custody_manifest
    let overflow_leaves = vec![
        CustodyLeaf {
            index: 0,
            path: "a.bin".to_string(),
            size_bytes: u64::MAX,
            sha256: sha256_hex(b"a"),
            sha512: sha512_hex(b"a"),
        },
        CustodyLeaf {
            index: 1,
            path: "b.bin".to_string(),
            size_bytes: 1,
            sha256: sha256_hex(b"b"),
            sha512: sha512_hex(b"b"),
        },
    ];
    assert!(try_build_custody_manifest("guap-test", "0.1.0", overflow_leaves.clone()).is_err());
    let saturated = build_custody_manifest("guap-test", "0.1.0", overflow_leaves);
    assert_eq!(saturated.total_bytes, u64::MAX);
    assert!(verify_custody_manifest(&saturated).is_err());

    // 1. Tampered artifact_count
    let mut m = manifest.clone();
    m.artifact_count += 1;
    assert!(verify_custody_manifest(&m).is_err());

    // 2. Tampered total_bytes
    let mut m = manifest.clone();
    m.total_bytes += 1;
    assert!(verify_custody_manifest(&m).is_err());

    // 3. Non-sequential leaf index
    let mut m = manifest.clone();
    m.leaves[1].index = 99;
    assert!(verify_custody_manifest(&m).is_err());

    // 4. Tampered leaf path (merkle_root_sha256/512 unchanged, caught by metadata_merkle_root_sha256)
    let mut m = manifest.clone();
    m.leaves[0].path = "reports/spoofed.csv".to_string();
    let err = verify_custody_manifest(&m).unwrap_err();
    assert!(err.to_string().contains("metadata_merkle_root_sha256"));

    // 5. Tampered leaf size_bytes with matching total_bytes shift (caught by metadata_merkle_root_sha256)
    let mut m = manifest.clone();
    m.leaves[0].size_bytes += 10;
    m.leaves[1].size_bytes -= 10;
    let err = verify_custody_manifest(&m).unwrap_err();
    assert!(err.to_string().contains("metadata_merkle_root_sha256"));

    // 6. Tampered merkle_root_sha256
    let mut m = manifest.clone();
    m.merkle_root_sha256 = sha256_hex(b"forged");
    assert!(verify_custody_manifest(&m).is_err());

    // 7. Tampered merkle_root_sha512
    let mut m = manifest.clone();
    m.merkle_root_sha512 = sha512_hex(b"forged");
    assert!(verify_custody_manifest(&m).is_err());

    // 8. Tampered metadata_merkle_root_sha256
    let mut m = manifest.clone();
    m.metadata_merkle_root_sha256 = Some(sha256_hex(b"forged-meta"));
    assert!(verify_custody_manifest(&m).is_err());

    // 9. Delimiter collision resistance: pipes inside paths cannot collide with adjacent fields
    let leaf_pipe_a = CustodyLeaf {
        index: 0,
        path: "dir|10".to_string(),
        size_bytes: 20,
        sha256: "aa".to_string(),
        sha512: "bb".to_string(),
    };
    let leaf_pipe_b = CustodyLeaf {
        index: 0,
        path: "dir".to_string(),
        size_bytes: 1020,
        sha256: "aa".to_string(),
        sha512: "bb".to_string(),
    };
    assert_ne!(
        compute_metadata_merkle_root_sha256(&[leaf_pipe_a]),
        compute_metadata_merkle_root_sha256(&[leaf_pipe_b])
    );

    // 10. Envelope seal detects tampering of target_profile, mount_verification, edge_case_flags,
    // parent_manifest_sha256, and stripping manifest_envelope_sha256
    let mut sealed = manifest.clone();
    sealed.target_profile = TargetProfile::UsbForensics;
    sealed.mount_verification = Some(MountVerification {
        block_device: "/dev/sdb1".to_string(),
        fs_type: "ntfs".to_string(),
        mount_flags: vec!["ro".to_string(), "noatime".to_string()],
        is_read_only_verified: true,
    });
    sealed.edge_case_flags = vec![EdgeCaseFlag::SystemHiveMissing];
    sealed.chain_from_parent(&manifest);
    assert_eq!(
        sealed.manifest_envelope_sha256.as_deref(),
        Some(compute_manifest_envelope_sha256(&sealed).as_str())
    );
    verify_custody_manifest(&sealed).unwrap();
    verify_custody_manifest_strict(&sealed).unwrap();

    // Tamper target_profile
    let mut m = sealed.clone();
    m.target_profile = TargetProfile::LiveHost;
    let err = verify_custody_manifest(&m).unwrap_err();
    assert!(err.to_string().contains("manifest_envelope_sha256 mismatch"));

    // Tamper mount_verification.is_read_only_verified
    let mut m = sealed.clone();
    m.mount_verification.as_mut().unwrap().is_read_only_verified = false;
    let err = verify_custody_manifest(&m).unwrap_err();
    assert!(err.to_string().contains("manifest_envelope_sha256 mismatch"));

    // Tamper edge_case_flags
    let mut m = sealed.clone();
    m.edge_case_flags.push(EdgeCaseFlag::VolumeEncrypted);
    let err = verify_custody_manifest(&m).unwrap_err();
    assert!(err.to_string().contains("manifest_envelope_sha256 mismatch"));

    // Tamper parent_manifest_sha256
    let mut m = sealed.clone();
    m.parent_manifest_sha256 = Some(sha256_hex(b"forged-parent"));
    let err = verify_custody_manifest(&m).unwrap_err();
    assert!(err.to_string().contains("manifest_envelope_sha256 mismatch"));

    // Strip manifest_envelope_sha256 on v2 manifest -> fails in both CompatV1 and StrictV2
    let mut m = sealed.clone();
    m.manifest_envelope_sha256 = None;
    let strip_env_err = verify_custody_manifest(&m).unwrap_err();
    assert!(strip_env_err.to_string().contains("manifest_envelope_sha256 stripped"));
    assert!(verify_custody_manifest_strict(&m).is_err());

    // StrictV2 rejects downgraded custody_version even when envelope fields are recomputed
    let mut downgraded = sealed.clone();
    downgraded.custody_version = Some(1);
    downgraded.seal_envelope();
    assert!(verify_custody_manifest_strict(&downgraded).is_err());

    // write_custody_manifest_json auto-seals v2 manifests whose metadata fields were mutated before writing
    let tmp = tempfile::tempdir().unwrap();
    let written_path = tmp.path().join("auto_sealed.custody.json");
    let mut post_mutated = manifest;
    post_mutated.target_profile = TargetProfile::UsbForensics;
    post_mutated.edge_case_flags = vec![EdgeCaseFlag::HibernationActive];
    post_mutated.mount_verification = Some(MountVerification {
        block_device: "/dev/nvme0n1p1".to_string(),
        fs_type: "ext4".to_string(),
        mount_flags: vec!["ro".to_string()],
        is_read_only_verified: true,
    });
    write_custody_manifest_json(&post_mutated, &written_path).unwrap();
    let reloaded: CustodyManifest = serde_json::from_slice(&std::fs::read(&written_path).unwrap()).unwrap();
    verify_custody_manifest_strict(&reloaded).unwrap();
}

#[test]
fn hash_file_streaming_matches_in_memory_digests_across_multiple_chunks() {
    let tmp = tempfile::tempdir().unwrap();

    // Empty file
    let empty_path = tmp.path().join("empty.bin");
    std::fs::write(&empty_path, b"").unwrap();
    let (empty_len, empty_256, empty_512) = hash_file_streaming(&empty_path).unwrap();
    assert_eq!(empty_len, 0);
    assert_eq!(empty_256, sha256_hex(b""));
    assert_eq!(empty_512, sha512_hex(b""));

    // Multi-chunk file (> 2 * 64 KiB)
    let payload: Vec<u8> = (0..150_000usize)
        .map(|i| u8::try_from((i * 31 + 7) % 251).expect("mod 251 fits u8"))
        .collect();
    let big_path = tmp.path().join("multi_chunk.gguf");
    std::fs::write(&big_path, &payload).unwrap();
    let (big_len, big_256, big_512) = hash_file_streaming(&big_path).unwrap();
    assert_eq!(big_len, payload.len() as u64);
    assert_eq!(big_256, sha256_hex(&payload));
    assert_eq!(big_512, sha512_hex(&payload));

    // Missing file returns an error
    assert!(hash_file_streaming(&tmp.path().join("missing.bin")).is_err());
}
