#![forbid(unsafe_code)]

use std::cmp::Ordering;

use chrono::{TimeZone, Utc};
use guap_table::{
    CellValue, ColumnDef, ColumnType, CompareOp, DiffKind, FilterExpr, GuapQuery, InMemoryTableProvider, Row,
    SortDirection, TableData, TableError, TableProvider, TableQuery, TableSchema, TableTextCompare,
};

fn build_synthetic_schema() -> TableSchema {
    TableSchema::new(
        "synthetic_hosts",
        "Synthetic 10k Host Telemetry",
        vec![
            ColumnDef::new("id", "ID", ColumnType::Uint),
            ColumnDef::new("host", "Host", ColumnType::Text),
            ColumnDef::new("delta", "Delta", ColumnType::Int),
            ColumnDef::new("score", "Score", ColumnType::Float),
            ColumnDef::new("active", "Active", ColumnType::Bool),
            ColumnDef::new("seen_at", "Seen At", ColumnType::Timestamp),
            ColumnDef::new("bytes", "Bytes", ColumnType::BytesSize),
            ColumnDef::new("ip", "IP", ColumnType::IpAddr),
            ColumnDef::new("mac", "MAC", ColumnType::MacAddr),
            ColumnDef::new("digest", "Digest", ColumnType::Hex),
            ColumnDef::new("latency", "Latency", ColumnType::Duration),
        ],
    )
    .with_default_sort(0, SortDirection::Asc)
}

fn build_synthetic_rows(count: usize) -> Vec<Row> {
    let base = Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap();
    (0..count)
        .map(|i| {
            let score = match i % 200 {
                0 => CellValue::Float(f64::NAN),
                1 => CellValue::Float(-0.0),
                2 => CellValue::Float(0.0),
                3 => CellValue::Float(f64::INFINITY),
                4 => CellValue::Null,
                _ => CellValue::Float((i as f64) * 0.25),
            };
            let host = if i % 10 == 0 {
                CellValue::Text(format!("edge-{i:05}"))
            } else {
                CellValue::Text(format!("host-{i:05}"))
            };
            let delta = CellValue::Int((i as i64) - 5000);
            let active = CellValue::Bool(i % 3 != 0);
            let seen_at = CellValue::Timestamp(base + chrono::Duration::seconds(i as i64));
            let bytes = if i % 50 == 0 {
                CellValue::Null
            } else {
                CellValue::Bytes((i as u64) * 1024)
            };
            let ip = CellValue::Text(format!("10.{}.{}.{}", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff));
            let mac = CellValue::Text(format!("00:11:22:33:{:02x}:{:02x}", (i >> 8) & 0xff, i & 0xff));
            let digest = CellValue::Hex(vec![
                u8::try_from(i & 0xff).expect("masked byte fits u8"),
                u8::try_from((i >> 8) & 0xff).expect("masked byte fits u8"),
                0xaa,
                0xbb,
            ]);
            let latency = CellValue::Uint(((i % 500) + 1) as u64);

            Row::new(
                i as u64,
                vec![
                    CellValue::Uint(i as u64),
                    host,
                    delta,
                    score,
                    active,
                    seen_at,
                    bytes,
                    ip,
                    mac,
                    digest,
                    latency,
                ],
            )
            .with_detail_json(serde_json::json!({ "row_index": i }))
            .with_raw_bytes(vec![u8::try_from(i & 0xff).expect("masked byte fits u8"), 0x42])
        })
        .collect()
}

#[test]
fn cell_value_ord_consistency_and_nan() {
    let vals = vec![
        CellValue::Null,
        CellValue::Bool(false),
        CellValue::Bool(true),
        CellValue::Int(-10),
        CellValue::Int(42),
        CellValue::Uint(0),
        CellValue::Uint(99),
        CellValue::Bytes(512),
        CellValue::Float(f64::NEG_INFINITY),
        CellValue::Float(-0.0),
        CellValue::Float(0.0),
        CellValue::Float(3.5),
        CellValue::Float(f64::INFINITY),
        CellValue::Float(f64::NAN),
        CellValue::Timestamp(Utc.with_ymd_and_hms(2026, 11, 23, 0, 0, 0).unwrap()),
        CellValue::Text("alpha".into()),
        CellValue::Text("zeta".into()),
        CellValue::Hex(vec![0x00, 0xff]),
    ];

    assert_eq!(CellValue::Float(-0.0), CellValue::Float(0.0));
    assert_eq!(CellValue::Float(f64::NAN), CellValue::Float(f64::NAN));
    assert_eq!(
        CellValue::Float(f64::NAN).cmp(&CellValue::Float(1.0)),
        Ordering::Greater
    );

    for a in &vals {
        assert_eq!(a.cmp(a), Ordering::Equal);
        for b in &vals {
            assert_eq!(a.cmp(b), b.cmp(a).reverse());
            for c in &vals {
                if a.cmp(b) == Ordering::Less && b.cmp(c) == Ordering::Less {
                    assert_eq!(a.cmp(c), Ordering::Less);
                }
            }
        }
    }

    let mut reversed = vals.clone();
    reversed.reverse();
    reversed.sort();
    assert_eq!(reversed.len(), vals.len());
}

#[test]
fn query_10k_filter_regex_and_boolean() {
    let schema = build_synthetic_schema();
    let provider = InMemoryTableProvider::new(
        "synthetic_hosts",
        "10k synthetic host rows",
        schema,
        build_synthetic_rows(10_000),
    );

    // Cross-numeric comparison (Bytes vs Int) combined with Regex and Not
    let query = TableQuery {
        filter: Some(FilterExpr::And(vec![
            FilterExpr::Regex {
                column: Some("host".into()),
                pattern: r"^edge-0[0-4]".into(),
            },
            FilterExpr::Compare {
                column: "bytes".into(),
                op: CompareOp::Gte,
                value: CellValue::Int(10_240),
            },
            FilterExpr::Not(Box::new(FilterExpr::Compare {
                column: "active".into(),
                op: CompareOp::Eq,
                value: CellValue::Bool(false),
            })),
        ])),
        ..Default::default()
    };

    let result = provider.query(&query).unwrap();
    assert_eq!(result.total_rows, result.rows.len());
    assert!(result.total_rows > 0);
    for row in &result.rows {
        let host = row.cells[1].to_string();
        assert!(host.starts_with("edge-0"));
        assert_ne!(row.cells[4], CellValue::Bool(false));
        assert!(matches!(row.cells[6], CellValue::Bytes(b) if b >= 10_240));
    }

    // Global search (column: None) searches across filterable columns
    let global = provider
        .query(&TableQuery {
            filter: Some(FilterExpr::Contains {
                column: None,
                pattern: "EDGE-09990".into(),
                case_sensitive: false,
            }),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(global.total_rows, 1);
    assert_eq!(global.rows[0].id, 9990);

    // Invalid regex produces TableError::InvalidRegex
    let err = provider.query(&TableQuery {
        filter: Some(FilterExpr::Regex {
            column: None,
            pattern: "[unclosed".into(),
        }),
        ..Default::default()
    });
    assert!(matches!(err, Err(TableError::InvalidRegex(_))));
}

#[test]
fn query_10k_multi_sort_projection_and_pagination() {
    let schema = build_synthetic_schema();
    let provider = InMemoryTableProvider::new(
        "synthetic_hosts",
        "10k synthetic host rows",
        schema,
        build_synthetic_rows(10_000),
    );

    // Filter on unprojected column `active`, sort by (active ASC, delta DESC, host ASC), project 2 cols
    let query = TableQuery {
        filter: Some(FilterExpr::Compare {
            column: "active".into(),
            op: CompareOp::Eq,
            value: CellValue::Bool(true),
        }),
        sort: vec![
            (4, SortDirection::Asc),
            (2, SortDirection::Desc),
            (1, SortDirection::Asc),
        ],
        columns: Some(vec!["id".into(), "delta".into()]),
        offset: 50,
        limit: Some(100),
    };

    let result = provider.query(&query).unwrap();
    // 10_000 rows where i % 3 != 0 => 6_666 rows
    assert_eq!(result.total_rows, 6_666);
    assert_eq!(result.rows.len(), 100);
    assert_eq!(result.schema.columns.len(), 2);
    assert_eq!(result.schema.columns[0].id, "id");
    assert_eq!(result.schema.columns[1].id, "delta");
    assert_eq!(result.rows[0].cells.len(), 2);

    // Verify descending delta order within the active=true slice
    for pair in result.rows.windows(2) {
        assert!(pair[0].cells[1] >= pair[1].cells[1]);
    }
}

#[test]
fn guap_query_10k_expressions() {
    let schema = build_synthetic_schema();
    let provider = InMemoryTableProvider::new(
        "synthetic_hosts",
        "10k synthetic host rows",
        schema,
        build_synthetic_rows(10_000),
    );

    let q = GuapQuery {
        columns: Some(vec!["id".into(), "host".into(), "delta".into(), "active".into()]),
        filter_expr: Some(r#"(delta >= 4990 AND host ~ "^edge-[0-9]+") OR (id == 7 AND NOT active == false)"#.into()),
        sort: GuapQuery::parse_sort("delta:desc,host:asc").unwrap(),
        offset: 0,
        limit: Some(25),
    };

    let result = q.execute_provider(&provider).unwrap();
    assert!(result.total_rows >= 2);
    assert!(result.rows.iter().any(|r| r.id == 7));
    assert!(result.rows.iter().any(|r| r.id == 9990));

    // Timestamp vs Text comparison
    let ts_q = GuapQuery {
        filter_expr: Some(r#"seen_at >= "2026-11-01T02:46:35Z""#.into()),
        ..Default::default()
    };
    let ts_res = ts_q.execute_provider(&provider).unwrap();
    // 2h46m35s = 9995 seconds -> rows 9995..=9999 (5 rows)
    assert_eq!(ts_res.total_rows, 5);

    // Parse error diagnostics
    assert!(matches!(
        GuapQuery::parse_filter("(id == 1"),
        Err(TableError::QueryParse(_))
    ));
    assert!(matches!(
        GuapQuery::parse_filter("id == \"unterminated"),
        Err(TableError::QueryParse(_))
    ));
    assert!(matches!(
        GuapQuery::parse_sort("id:sideways"),
        Err(TableError::QueryParse(_))
    ));
}

#[test]
fn table_text_compare_10k_diff() {
    let schema = build_synthetic_schema();
    let left_rows = build_synthetic_rows(10_000);
    let mut right_rows = left_rows.clone();

    // Remove 10 rows (ids 0..10)
    right_rows.drain(0..10);
    // Modify 5 rows (originally ids 100..105, now at indices 90..95)
    for row in &mut right_rows[90..95] {
        row.cells[2] = CellValue::Int(999_999);
    }
    // Add 3 new rows (including a duplicate key for id=500 to test multiset pairing)
    let mut extra1 = left_rows[10].clone();
    extra1.id = 20_000;
    extra1.cells[0] = CellValue::Uint(20_000);
    let mut extra2 = left_rows[11].clone();
    extra2.id = 20_001;
    extra2.cells[0] = CellValue::Uint(20_001);
    let mut dup = left_rows[500].clone();
    dup.id = 20_002;
    right_rows.push(extra1);
    right_rows.push(extra2);
    right_rows.push(dup);

    let left = TableData {
        schema: schema.clone(),
        total_rows: left_rows.len(),
        rows: left_rows,
    };
    let right = TableData {
        schema,
        total_rows: right_rows.len(),
        rows: right_rows,
    };

    let diff = TableTextCompare::diff(&left, &right, &["id".into()]).unwrap();
    assert_eq!(diff.summary.total_left, 10_000);
    assert_eq!(diff.summary.total_right, 9_993);
    assert_eq!(diff.summary.removed, 10);
    assert_eq!(diff.summary.modified, 5);
    assert_eq!(diff.summary.added, 3);
    assert_eq!(diff.summary.unchanged, 9_985);

    let modified_rows: Vec<_> = diff.rows.iter().filter(|r| r.kind == DiffKind::Modified).collect();
    assert_eq!(modified_rows.len(), 5);
    assert_eq!(modified_rows[0].changed_columns.len(), 1);
    assert_eq!(modified_rows[0].changed_columns[0].column_id, "delta");

    let diff_table = diff.to_table_data();
    assert_eq!(diff_table.total_rows, 10_003);

    // Empty key_cols rejected
    assert!(matches!(
        TableTextCompare::diff(&left, &right, &[]),
        Err(TableError::InvalidKeyColumns(_))
    ));
}

#[test]
fn guap_query_rejects_standalone_amp_pipe_and_excessive_nesting() {
    for bad in ["host ~ foo|bar", "a = 1 & b = 2", "a = 1 | b = 2", "&", "|"] {
        assert!(
            matches!(GuapQuery::parse_filter(bad), Err(TableError::QueryParse(_))),
            "expected QueryParse error for {bad:?}"
        );
    }

    // Quoted '|' inside regex literal remains valid
    assert!(GuapQuery::parse_filter(r#"host ~ "foo|bar""#).is_ok());

    // 64 parens allowed; 65 parens rejected
    let ok_parens = format!("{}id == 1{}", "(".repeat(64), ")".repeat(64));
    assert!(GuapQuery::parse_filter(&ok_parens).is_ok());

    let too_many_parens = format!("{}id == 1{}", "(".repeat(65), ")".repeat(65));
    assert!(matches!(
        GuapQuery::parse_filter(&too_many_parens),
        Err(TableError::QueryParse(msg)) if msg.contains("depth")
    ));

    // >64 NOTs rejected
    let too_many_nots = format!("{}id == 1", "NOT ".repeat(65));
    assert!(matches!(
        GuapQuery::parse_filter(&too_many_nots),
        Err(TableError::QueryParse(msg)) if msg.contains("depth")
    ));
}

#[test]
fn table_text_compare_rejects_duplicate_left_column_ids() {
    let left = TableData {
        schema: TableSchema::new(
            "left",
            "Left",
            vec![
                ColumnDef::new("k", "Key 1", ColumnType::Text),
                ColumnDef::new("k", "Key 2", ColumnType::Text),
            ],
        ),
        rows: Vec::new(),
        total_rows: 0,
    };
    let right = TableData {
        schema: TableSchema::new(
            "right",
            "Right",
            vec![
                ColumnDef::new("k", "Key", ColumnType::Text),
                ColumnDef::new("v", "Value", ColumnType::Text),
            ],
        ),
        rows: Vec::new(),
        total_rows: 0,
    };

    assert!(matches!(
        TableTextCompare::diff(&left, &right, &["k".into()]),
        Err(TableError::SchemaMismatch(msg)) if msg.contains("left schema")
    ));
}

#[test]
fn filter_numeric_comparison_preserves_precision_above_2_pow_53() {
    let big = (1u64 << 53) + 1;
    let exact_pow53 = (1u64 << 53) as f64;
    let schema = TableSchema::new(
        "big_nums",
        "Big Numbers",
        vec![
            ColumnDef::new("u", "Uint", ColumnType::Uint),
            ColumnDef::new("i", "Int", ColumnType::Int),
        ],
    );
    let provider = InMemoryTableProvider::new(
        "big_nums",
        "Big Numbers",
        schema,
        vec![
            Row::new(0, vec![CellValue::Uint(big), CellValue::Int(-1)]),
            Row::new(1, vec![CellValue::Uint(1u64 << 53), CellValue::Int(0)]),
        ],
    );

    let eq_res = provider
        .query(&TableQuery {
            filter: Some(FilterExpr::Compare {
                column: "u".into(),
                op: CompareOp::Eq,
                value: CellValue::Float(exact_pow53),
            }),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(eq_res.total_rows, 1);
    assert_eq!(eq_res.rows[0].id, 1);

    let gt_res = provider
        .query(&TableQuery {
            filter: Some(FilterExpr::Compare {
                column: "u".into(),
                op: CompareOp::Gt,
                value: CellValue::Float(exact_pow53),
            }),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(gt_res.total_rows, 1);
    assert_eq!(gt_res.rows[0].id, 0);

    // Fractional negative comparison: -0.5 is > -1 and < 0
    let neg_res = provider
        .query(&TableQuery {
            filter: Some(FilterExpr::Compare {
                column: "i".into(),
                op: CompareOp::Lt,
                value: CellValue::Float(-0.5),
            }),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(neg_res.total_rows, 1);
    assert_eq!(neg_res.rows[0].id, 0);
}
