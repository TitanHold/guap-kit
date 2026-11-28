use chrono::{TimeZone, Utc};
use guap_export::{
    ExportFormat, ExportOptions, compute_merkle_root_sha256, compute_merkle_root_sha512, encode_hex_lower,
    export_table, hash_file_streaming, neutralize_spreadsheet_cell, sha256_hex, sha512_hex,
    write_custody_manifest_json, write_table_export,
};
use guap_table::{CellValue, ColumnDef, ColumnType, Row, TableData, TableSchema};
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
fn markdown_escapes_pipes_and_newlines() {
    let table = sample_table();
    let md =
        String::from_utf8(export_table(&table, ExportFormat::Markdown, &ExportOptions::default()).unwrap()).unwrap();
    assert!(md.contains("| ---: | :--- | ---: | :--- |"));
    assert!(md.contains("'+cmd|a|b") || md.contains("+cmd\\|a\\|b\t<br><script>"));
    assert!(md.contains("\\|"));
    assert!(md.contains("<br>"));
}

#[test]
fn merkle_sha256_and_sha512_vectors_and_write_export() {
    // 0 leaves -> digest of empty bytes
    assert_eq!(compute_merkle_root_sha256(&[]), encode_hex_lower(&Sha256::digest(b"")));
    assert_eq!(compute_merkle_root_sha512(&[]), encode_hex_lower(&Sha512::digest(b"")));

    // 1 leaf -> digest of leaf string
    let l1 = vec!["leaf-a".to_string()];
    assert_eq!(compute_merkle_root_sha256(&l1), sha256_hex(b"leaf-a"));
    assert_eq!(compute_merkle_root_sha512(&l1), sha512_hex(b"leaf-a"));

    // 2 leaves
    let h0 = Sha256::digest(b"a").to_vec();
    let h1 = Sha256::digest(b"b").to_vec();
    let mut pair = Sha256::new();
    pair.update(&h0);
    pair.update(&h1);
    assert_eq!(
        compute_merkle_root_sha256(&["a".into(), "b".into()]),
        encode_hex_lower(&pair.finalize())
    );

    // 3 leaves (odd-leaf duplication)
    let h2 = Sha256::digest(b"c").to_vec();
    let mut p01 = Sha256::new();
    p01.update(&h0);
    p01.update(&h1);
    let n01 = p01.finalize().to_vec();
    let mut p22 = Sha256::new();
    p22.update(&h2);
    p22.update(&h2);
    let n22 = p22.finalize().to_vec();
    let mut root = Sha256::new();
    root.update(&n01);
    root.update(&n22);
    assert_eq!(
        compute_merkle_root_sha256(&["a".into(), "b".into(), "c".into()]),
        encode_hex_lower(&root.finalize())
    );

    // write_table_export round-trip
    let tmp = tempfile::tempdir().unwrap();
    let out_path = tmp.path().join("nested").join("report.csv");
    let manifest_path = tmp.path().join("custody.json");
    let table = sample_table();
    let manifest = write_table_export(&table, &out_path, ExportFormat::Csv, &ExportOptions::default()).unwrap();

    let written_bytes = std::fs::read(&out_path).unwrap();
    assert_eq!(manifest.artifact_count, 1);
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

    write_custody_manifest_json(&manifest, &manifest_path).unwrap();
    let manifest_json: serde_json::Value = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    assert_eq!(manifest_json["merkle_root_sha256"], manifest.merkle_root_sha256);
    assert_eq!(manifest_json["merkle_root_sha512"], manifest.merkle_root_sha512);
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
    let payload: Vec<u8> = (0..150_000usize).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let big_path = tmp.path().join("multi_chunk.gguf");
    std::fs::write(&big_path, &payload).unwrap();
    let (big_len, big_256, big_512) = hash_file_streaming(&big_path).unwrap();
    assert_eq!(big_len, payload.len() as u64);
    assert_eq!(big_256, sha256_hex(&payload));
    assert_eq!(big_512, sha512_hex(&payload));

    // Missing file returns an error
    assert!(hash_file_streaming(&tmp.path().join("missing.bin")).is_err());
}
