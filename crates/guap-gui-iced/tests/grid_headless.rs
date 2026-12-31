#![forbid(unsafe_code)]

use std::sync::Arc;

use guap_export::ExportFormat;
use guap_gui_iced::{DataGridMessage, IcedDataGrid};
use guap_table::{CellValue, ColumnDef, ColumnType, InMemoryTableProvider, Row, TableProvider, TableSchema};

fn make_provider(id: &'static str, title: &'static str, count: usize) -> Arc<dyn TableProvider> {
    let schema = TableSchema::new(
        id,
        title,
        vec![
            ColumnDef::new("idx", "Index", ColumnType::Uint),
            ColumnDef::new("label", "Label", ColumnType::Text),
            ColumnDef::new("size", "Size", ColumnType::BytesSize),
        ],
    );
    let rows = (0..count)
        .map(|i| {
            Row::new(
                i as u64,
                vec![
                    CellValue::Uint(i as u64),
                    CellValue::Text(format!("{id}-entry-{i:05}")),
                    CellValue::Bytes((i as u64) * 512),
                ],
            )
            .with_detail_json(serde_json::json!({ "entry": i, "tool": id }))
            .with_raw_bytes(vec![
                0xde,
                0xad,
                0xbe,
                0xef,
                u8::try_from(i & 0xff).expect("masked byte fits u8"),
            ])
        })
        .collect();

    Arc::new(InMemoryTableProvider::new(id, title, schema, rows))
}

#[test]
fn iced_grid_25k_paginated_and_all_messages_headless() {
    let tmp = tempfile::tempdir().unwrap();
    let p1 = make_provider("alpha_tool", "Alpha 25k", 25_000);
    let p2 = make_provider("beta_tool", "Beta 50", 50);

    let mut grid = IcedDataGrid::new(vec![p1, p2]).with_export_dir(tmp.path());

    assert_eq!(grid.total_rows(), 25_000);
    assert_eq!(grid.visible_rows().len(), 200);
    assert_eq!(grid.total_pages(), 125);
    assert_eq!(grid.active_tool_id(), Some("alpha_tool"));

    // Page navigation
    let _ = grid.update(DataGridMessage::SetPage(3));
    assert_eq!(grid.current_page(), 3);
    assert_eq!(grid.visible_rows()[0].id, 600);

    // SelectRow + ToggleHex + view() smoke check
    let _ = grid.update(DataGridMessage::SelectRow(0));
    assert_eq!(grid.selected_row().unwrap().id, 600);
    assert!(grid.show_hex_pane());
    let _ = grid.update(DataGridMessage::ToggleHex);
    assert!(!grid.show_hex_pane());
    let _ = grid.update(DataGridMessage::ToggleHex);
    assert!(grid.show_hex_pane());

    // SortColumn (desc on idx)
    let _ = grid.update(DataGridMessage::SortColumn(0)); // Asc -> page 0
    let _ = grid.update(DataGridMessage::SortColumn(0)); // Desc
    assert_eq!(grid.visible_rows()[0].id, 24_999);

    // FilterChanged
    let _ = grid.update(DataGridMessage::FilterChanged("entry-2499".into()));
    assert_eq!(grid.total_rows(), 10);
    assert_eq!(grid.visible_rows().len(), 10);

    // Export headlessly via with_export_dir (never spawns rfd dialog)
    let _ = grid.update(DataGridMessage::Export(ExportFormat::Csv));
    let manifest = grid.last_export_manifest().unwrap();
    assert_eq!(manifest.artifact_count, 1);
    assert!(tmp.path().join("alpha_tool.csv").exists());

    // Refresh
    let _ = grid.update(DataGridMessage::Refresh);
    assert_eq!(grid.total_rows(), 10);

    // SelectTool preserves active filter until cleared
    let _ = grid.update(DataGridMessage::SelectTool("beta_tool".into()));
    assert_eq!(grid.active_tool_id(), Some("beta_tool"));
    assert_eq!(grid.total_rows(), 0);

    let _ = grid.update(DataGridMessage::FilterChanged(String::new()));
    assert_eq!(grid.total_rows(), 50);

    // ToggleRegex clears selected_row just like FilterChanged/SortColumn/SetPage/SetPageSize
    let _ = grid.update(DataGridMessage::SelectRow(2));
    assert!(grid.selected_row().is_some());
    let _ = grid.update(DataGridMessage::ToggleRegex);
    assert!(grid.selected_row().is_none());

    // Ensure view() builds widget tree without panicking
    let _element = grid.view();
}

#[test]
fn iced_grid_renders_beyond_eight_columns_and_exports_all_formats() {
    let tmp = tempfile::tempdir().unwrap();
    let cols: Vec<ColumnDef> = (0..12)
        .map(|i| ColumnDef::new(format!("col_{i}"), format!("Column {i}"), ColumnType::Text))
        .collect();
    let schema = TableSchema::new("wide_tool", "Wide 12-Col Tool", cols);
    let cells: Vec<CellValue> = (0..12).map(|i| CellValue::Text(format!("val-{i}"))).collect();
    let provider = Arc::new(InMemoryTableProvider::new(
        "wide_tool",
        "Wide 12-Col Tool",
        schema,
        vec![Row::new(1, cells)],
    ));

    let mut grid = IcedDataGrid::new(vec![provider]).with_export_dir(tmp.path());
    assert_eq!(grid.columns().len(), 12);

    // TSV, JSONL, and HTML-Vertical export parity
    for fmt in [ExportFormat::Tsv, ExportFormat::Jsonl, ExportFormat::HtmlVertical] {
        let _ = grid.update(DataGridMessage::Export(fmt));
        assert!(grid.last_error().is_none(), "export {fmt} failed");
        assert!(tmp.path().join(format!("wide_tool.{}", fmt.extension())).is_file());
    }

    // Wide-table (>8 columns) view() renders cleanly with horizontal+vertical scrollbars
    let _wide_view = grid.view();
}
