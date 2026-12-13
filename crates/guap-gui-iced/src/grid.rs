use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use guap_export::{CustodyManifest, ExportFormat, ExportOptions, write_table_export};
use guap_table::{ColumnDef, FilterExpr, Row, SortDirection, TableData, TableProvider, TableQuery, TableSchema};
use iced::widget::{button, checkbox, column, container, row, rule, scrollable, space, text, text_input};
use iced::{Alignment, Element, Font, Length, Task, Theme};

pub const DEFAULT_PAGE_SIZE: usize = 200;

#[derive(Debug, Clone)]
pub enum DataGridMessage {
    SelectTool(String),
    FilterChanged(String),
    SortColumn(usize),
    SelectRow(usize),
    Export(ExportFormat),
    ToggleHex,
    Refresh,
    SetPage(usize),
    SetPageSize(usize),
    ToggleRegex,
    ToggleDarkMode,
    CopyInspector,
}

pub struct IcedDataGrid {
    providers: Vec<Arc<dyn TableProvider>>,
    active_tool_idx: usize,
    data: TableData,
    filter_text: String,
    use_regex: bool,
    sort_col: Option<usize>,
    sort_dir: SortDirection,
    page: usize,
    page_size: usize,
    selected_row: Option<usize>,
    show_hex_pane: bool,
    dark_mode: bool,
    export_dir: Option<PathBuf>,
    status_message: String,
    last_error: Option<String>,
    last_export_manifest: Option<CustodyManifest>,
}

impl IcedDataGrid {
    pub fn new(providers: Vec<Arc<dyn TableProvider>>) -> Self {
        let mut grid = Self {
            providers,
            active_tool_idx: 0,
            data: TableData {
                schema: TableSchema::new("empty", "No Tools Registered", Vec::new()),
                rows: Vec::new(),
                total_rows: 0,
            },
            filter_text: String::new(),
            use_regex: false,
            sort_col: None,
            sort_dir: SortDirection::Asc,
            page: 0,
            page_size: DEFAULT_PAGE_SIZE,
            selected_row: None,
            show_hex_pane: true,
            dark_mode: true,
            export_dir: None,
            status_message: "Ready".to_string(),
            last_error: None,
            last_export_manifest: None,
        };
        if !grid.providers.is_empty() {
            grid.sync_default_sort();
            grid.refresh();
        }
        grid
    }

    pub fn with_export_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.export_dir = Some(dir.into());
        self
    }

    pub fn with_dark_mode(mut self, dark_mode: bool) -> Self {
        self.dark_mode = dark_mode;
        self
    }

    pub fn with_page_size(mut self, page_size: usize) -> Self {
        self.page_size = page_size.max(1);
        self.page = 0;
        if !self.providers.is_empty() {
            self.refresh();
        }
        self
    }

    pub fn total_rows(&self) -> usize {
        self.data.total_rows
    }

    pub fn visible_rows(&self) -> &[Row] {
        &self.data.rows
    }

    pub fn columns(&self) -> &[ColumnDef] {
        &self.data.schema.columns
    }

    pub fn current_page(&self) -> usize {
        self.page
    }

    pub fn page_size(&self) -> usize {
        self.page_size
    }

    pub fn total_pages(&self) -> usize {
        if self.data.total_rows == 0 {
            1
        } else {
            self.data.total_rows.div_ceil(self.page_size)
        }
    }

    pub fn active_tool_id(&self) -> Option<&str> {
        self.providers.get(self.active_tool_idx).map(|p| p.tool_id())
    }

    pub fn selected_row(&self) -> Option<&Row> {
        self.selected_row.and_then(|idx| self.data.rows.get(idx))
    }

    pub fn show_hex_pane(&self) -> bool {
        self.show_hex_pane
    }

    pub fn dark_mode(&self) -> bool {
        self.dark_mode
    }

    pub fn status_message(&self) -> &str {
        &self.status_message
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn last_export_manifest(&self) -> Option<&CustodyManifest> {
        self.last_export_manifest.as_ref()
    }

    pub fn theme(&self) -> Theme {
        if self.dark_mode { Theme::Dark } else { Theme::Light }
    }

    fn active_provider(&self) -> Option<&Arc<dyn TableProvider>> {
        self.providers.get(self.active_tool_idx)
    }

    fn sync_default_sort(&mut self) {
        if let Some(provider) = self.active_provider() {
            let schema = provider.schema();
            if let Some((col, dir)) = schema.default_sort {
                self.sort_col = Some(col);
                self.sort_dir = dir;
            } else {
                self.sort_col = None;
                self.sort_dir = SortDirection::Asc;
            }
        }
    }

    fn build_query(&self, offset: usize, limit: Option<usize>) -> Result<TableQuery, String> {
        let filter = if self.filter_text.trim().is_empty() {
            None
        } else if self.use_regex {
            regex::Regex::new(&self.filter_text).map_err(|e| format!("Invalid regex: {e}"))?;
            Some(FilterExpr::Regex {
                column: None,
                pattern: self.filter_text.clone(),
            })
        } else {
            Some(FilterExpr::Contains {
                column: None,
                pattern: self.filter_text.clone(),
                case_sensitive: false,
            })
        };

        let sort = self.sort_col.map(|col| vec![(col, self.sort_dir)]).unwrap_or_default();

        Ok(TableQuery {
            filter,
            sort,
            columns: None,
            offset,
            limit,
        })
    }

    fn refresh(&mut self) {
        let Some(provider) = self.active_provider().cloned() else {
            return;
        };

        let query = match self.build_query(self.page.saturating_mul(self.page_size), Some(self.page_size)) {
            Ok(q) => q,
            Err(err) => {
                self.last_error = Some(err.clone());
                self.status_message = err;
                return;
            }
        };

        match provider.query(&query) {
            Ok(mut table_data) => {
                let total_pages = if table_data.total_rows == 0 {
                    1
                } else {
                    table_data.total_rows.div_ceil(self.page_size)
                };
                if self.page >= total_pages {
                    self.page = total_pages - 1;
                    if let Ok(q2) = self.build_query(self.page.saturating_mul(self.page_size), Some(self.page_size))
                        && let Ok(d2) = provider.query(&q2)
                    {
                        table_data = d2;
                    }
                }
                self.last_error = None;
                self.status_message = format!(
                    "{}: showing {} of {} matching rows (page {}/{})",
                    table_data.schema.title,
                    table_data.rows.len(),
                    table_data.total_rows,
                    self.page + 1,
                    total_pages
                );
                self.data = table_data;
                if self.selected_row.is_some_and(|idx| idx >= self.data.rows.len()) {
                    self.selected_row = None;
                }
            }
            Err(err) => {
                let msg = format!("Query failed: {err}");
                self.last_error = Some(msg.clone());
                self.status_message = msg;
            }
        }
    }

    fn format_inspector_text(&self) -> String {
        let Some(row) = self.selected_row() else {
            return "Select a row to inspect details and raw bytes.".to_string();
        };

        let mut out = String::new();
        let _ = writeln!(out, "Row ID: {}", row.id);
        for (idx, col) in self.data.schema.columns.iter().enumerate() {
            let val = row
                .cells
                .get(idx)
                .map(|c| c.format_human(col.col_type))
                .unwrap_or_default();
            let _ = writeln!(out, "{}: {}", col.label, val);
        }

        if let Some(detail) = &row.detail_json {
            let _ = writeln!(out, "\n--- Detail JSON ---");
            let pretty = serde_json::to_string_pretty(detail).unwrap_or_else(|_| detail.to_string());
            out.push_str(&pretty);
            out.push('\n');
        }

        if self.show_hex_pane
            && let Some(bytes) = &row.raw_bytes
        {
            let _ = writeln!(out, "\n--- Raw Bytes ({} bytes) ---", bytes.len());
            out.push_str(&format_hex_dump(bytes, 4096));
        }

        out
    }

    fn handle_export(&mut self, fmt: ExportFormat) {
        let Some(provider) = self.active_provider().cloned() else {
            return;
        };

        let safe_stem = guap_table::sanitize_export_filename_stem(provider.tool_id());
        let default_name = format!("{safe_stem}.{}", fmt.extension());
        let target_path = if let Some(dir) = &self.export_dir {
            dir.join(&default_name)
        } else {
            match rfd::FileDialog::new().set_file_name(&default_name).save_file() {
                Some(path) => path,
                None => {
                    self.status_message = "Export cancelled".to_string();
                    return;
                }
            }
        };

        let full_data = match self.build_query(0, None) {
            Ok(q) => match provider.query(&q) {
                Ok(d) => d,
                Err(e) => {
                    let msg = format!("Export query failed: {e}");
                    self.last_error = Some(msg.clone());
                    self.status_message = msg;
                    return;
                }
            },
            Err(e) => {
                self.last_error = Some(e.clone());
                self.status_message = e;
                return;
            }
        };

        match write_table_export(&full_data, &target_path, fmt, &ExportOptions::default()) {
            Ok(manifest) => {
                self.last_error = None;
                self.status_message = format!(
                    "Exported {} rows to {} (SHA-256 Merkle: {}...)",
                    full_data.rows.len(),
                    target_path.display(),
                    &manifest.merkle_root_sha256[..12.min(manifest.merkle_root_sha256.len())]
                );
                self.last_export_manifest = Some(manifest);
            }
            Err(err) => {
                let msg = format!("Export failed: {err}");
                self.last_error = Some(msg.clone());
                self.status_message = msg;
            }
        }
    }

    pub fn update(&mut self, msg: DataGridMessage) -> Task<DataGridMessage> {
        match msg {
            DataGridMessage::SelectTool(tool_id) => {
                if let Some(idx) = self.providers.iter().position(|p| p.tool_id() == tool_id) {
                    self.active_tool_idx = idx;
                    self.page = 0;
                    self.selected_row = None;
                    self.sync_default_sort();
                    if let Some(provider) = self.active_provider() {
                        self.data = TableData {
                            schema: provider.schema(),
                            rows: Vec::new(),
                            total_rows: 0,
                        };
                    }
                    self.refresh();
                } else {
                    self.status_message = format!("Unknown tool '{tool_id}'");
                }
            }
            DataGridMessage::FilterChanged(text) => {
                self.filter_text = text;
                self.page = 0;
                self.selected_row = None;
                self.refresh();
            }
            DataGridMessage::SortColumn(col_idx) => {
                let is_sortable = self.data.schema.columns.get(col_idx).is_some_and(|c| c.sortable);
                if is_sortable {
                    if self.sort_col == Some(col_idx) {
                        self.sort_dir = match self.sort_dir {
                            SortDirection::Asc => SortDirection::Desc,
                            SortDirection::Desc => SortDirection::Asc,
                        };
                    } else {
                        self.sort_col = Some(col_idx);
                        self.sort_dir = SortDirection::Asc;
                    }
                    self.page = 0;
                    self.selected_row = None;
                    self.refresh();
                }
            }
            DataGridMessage::SelectRow(row_idx) => {
                if row_idx < self.data.rows.len() {
                    self.selected_row = Some(row_idx);
                } else {
                    self.selected_row = None;
                }
            }
            DataGridMessage::Export(fmt) => {
                self.handle_export(fmt);
            }
            DataGridMessage::ToggleHex => {
                self.show_hex_pane = !self.show_hex_pane;
            }
            DataGridMessage::Refresh => {
                self.refresh();
            }
            DataGridMessage::SetPage(page) => {
                let max_page = self.total_pages().saturating_sub(1);
                self.page = page.min(max_page);
                self.selected_row = None;
                self.refresh();
            }
            DataGridMessage::SetPageSize(size) => {
                self.page_size = size.max(1);
                self.page = 0;
                self.selected_row = None;
                self.refresh();
            }
            DataGridMessage::ToggleRegex => {
                self.use_regex = !self.use_regex;
                self.page = 0;
                self.selected_row = None;
                self.refresh();
            }
            DataGridMessage::ToggleDarkMode => {
                self.dark_mode = !self.dark_mode;
            }
            DataGridMessage::CopyInspector => {
                let text = self.format_inspector_text();
                match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(text)) {
                    Ok(()) => self.status_message = "Copied inspector details to clipboard".to_string(),
                    Err(e) => self.status_message = format!("Clipboard unavailable: {e}"),
                }
            }
        }
        Task::none()
    }

    pub fn view(&self) -> Element<'_, DataGridMessage> {
        let mut sidebar_col = column![text("Tools").size(15)].spacing(6);
        for (idx, provider) in self.providers.iter().enumerate() {
            let id = provider.tool_id().to_string();
            let title = provider.schema().title;
            let btn = button(text(title).size(12))
                .on_press(DataGridMessage::SelectTool(id))
                .width(Length::Fill)
                .style(if idx == self.active_tool_idx {
                    button::primary
                } else {
                    button::secondary
                });
            sidebar_col = sidebar_col.push(btn);
        }

        let sidebar = container(scrollable(sidebar_col).height(Length::Fill))
            .width(Length::Fixed(210.0))
            .padding(8)
            .style(container::bordered_box);

        let toolbar = row![
            text("Filter:").size(12),
            text_input("Search or regex...", &self.filter_text)
                .on_input(DataGridMessage::FilterChanged)
                .size(12)
                .width(Length::Fixed(200.0)),
            checkbox(self.use_regex)
                .label("Regex")
                .on_toggle(|_| DataGridMessage::ToggleRegex),
            button(text("Refresh").size(11))
                .on_press(DataGridMessage::Refresh)
                .style(button::secondary),
            button(text("CSV").size(11))
                .on_press(DataGridMessage::Export(ExportFormat::Csv))
                .style(button::secondary),
            button(text("TSV").size(11))
                .on_press(DataGridMessage::Export(ExportFormat::Tsv))
                .style(button::secondary),
            button(text("JSON").size(11))
                .on_press(DataGridMessage::Export(ExportFormat::Json))
                .style(button::secondary),
            button(text("JSONL").size(11))
                .on_press(DataGridMessage::Export(ExportFormat::Jsonl))
                .style(button::secondary),
            button(text("HTML").size(11))
                .on_press(DataGridMessage::Export(ExportFormat::Html))
                .style(button::secondary),
            button(text("HTML-V").size(11))
                .on_press(DataGridMessage::Export(ExportFormat::HtmlVertical))
                .style(button::secondary),
            button(text("MD").size(11))
                .on_press(DataGridMessage::Export(ExportFormat::Markdown))
                .style(button::secondary),
            button(text(if self.show_hex_pane { "Hide Hex" } else { "Show Hex" }).size(11))
                .on_press(DataGridMessage::ToggleHex)
                .style(button::secondary),
            button(text(if self.dark_mode { "Light" } else { "Dark" }).size(11))
                .on_press(DataGridMessage::ToggleDarkMode)
                .style(button::secondary),
        ]
        .spacing(5)
        .align_y(Alignment::Center);

        let total_pages = self.total_pages();
        let prev_msg = (self.page > 0).then(|| DataGridMessage::SetPage(self.page - 1));
        let next_msg = (self.page + 1 < total_pages).then(|| DataGridMessage::SetPage(self.page + 1));

        let pagination_bar = row![
            text(format!(
                "{} | {} total rows | page {} / {}",
                self.data.schema.title,
                self.data.total_rows,
                self.page + 1,
                total_pages
            ))
            .size(12),
            space().width(Length::Fill),
            button(text("< Prev").size(11))
                .on_press_maybe(prev_msg)
                .style(button::secondary),
            button(text("Next >").size(11))
                .on_press_maybe(next_msg)
                .style(button::secondary),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let col_count = self.data.schema.columns.len();
        let wide_table = col_count > 8;
        let table_width: f32 = self
            .data
            .schema
            .columns
            .iter()
            .map(|c| f32::from(c.width_hint.clamp(90, 260)))
            .sum::<f32>()
            + (col_count.saturating_sub(1) as f32) * 6.0
            + 16.0;

        let mut header_row = row![].spacing(6).align_y(Alignment::Center);
        for (col_idx, col) in self.data.schema.columns.iter().enumerate() {
            let mut label = col.label.clone();
            if self.sort_col == Some(col_idx) {
                label.push_str(match self.sort_dir {
                    SortDirection::Asc => " ^",
                    SortDirection::Desc => " v",
                });
            }
            let col_width = if wide_table {
                Length::Fixed(f32::from(col.width_hint.clamp(90, 260)))
            } else {
                Length::FillPortion(1)
            };
            let btn = if col.sortable {
                button(text(label).size(11))
                    .on_press(DataGridMessage::SortColumn(col_idx))
                    .style(button::text)
                    .width(col_width)
            } else {
                button(text(label).size(11)).style(button::text).width(col_width)
            };
            header_row = header_row.push(btn);
        }

        let mut rows_col = column![header_row, rule::horizontal(1)].spacing(3);
        if wide_table {
            rows_col = rows_col.width(Length::Fixed(table_width));
        }
        if self.data.rows.is_empty() {
            rows_col = rows_col.push(container(text("No rows match the active filter.").size(13)).padding(12));
        } else {
            for (row_idx, row_item) in self.data.rows.iter().enumerate() {
                let mut cells_row = row![].spacing(6).align_y(Alignment::Center);
                for (col_idx, col_def) in self.data.schema.columns.iter().enumerate() {
                    let col_type = col_def.col_type;
                    let cell_str = row_item
                        .cells
                        .get(col_idx)
                        .map(|c| c.format_human(col_type))
                        .unwrap_or_default();
                    let col_width = if wide_table {
                        Length::Fixed(f32::from(col_def.width_hint.clamp(90, 260)))
                    } else {
                        Length::FillPortion(1)
                    };
                    cells_row = cells_row.push(text(cell_str).size(11).width(col_width));
                }
                let is_selected = self.selected_row == Some(row_idx);
                let row_btn = button(cells_row)
                    .on_press(DataGridMessage::SelectRow(row_idx))
                    .width(if wide_table {
                        Length::Fixed(table_width)
                    } else {
                        Length::Fill
                    })
                    .style(if is_selected { button::primary } else { button::text });
                rows_col = rows_col.push(row_btn);
            }
        }

        let grid_scroll = if wide_table {
            scrollable(rows_col)
                .direction(scrollable::Direction::Both {
                    vertical: scrollable::Scrollbar::default(),
                    horizontal: scrollable::Scrollbar::default(),
                })
                .width(Length::Fill)
                .height(Length::Fill)
        } else {
            scrollable(rows_col).height(Length::Fill)
        };

        let grid_pane = container(grid_scroll)
            .width(Length::FillPortion(3))
            .height(Length::Fill)
            .padding(6)
            .style(container::bordered_box);

        let inspector_header = row![
            text("Inspector").size(14),
            space().width(Length::Fill),
            button(text("Copy").size(11))
                .on_press(DataGridMessage::CopyInspector)
                .style(button::secondary),
        ]
        .align_y(Alignment::Center);

        let inspector_body =
            scrollable(text(self.format_inspector_text()).size(11).font(Font::MONOSPACE)).height(Length::Fill);

        let inspector_pane = container(column![inspector_header, rule::horizontal(1), inspector_body].spacing(6))
            .width(Length::FillPortion(2))
            .height(Length::Fill)
            .padding(8)
            .style(container::bordered_box);

        let workspace = row![grid_pane, inspector_pane].spacing(8).height(Length::Fill);
        let status_bar = container(text(&self.status_message).size(11))
            .padding(4)
            .width(Length::Fill);

        let main_col = column![toolbar, pagination_bar, workspace, status_bar]
            .spacing(8)
            .width(Length::Fill)
            .height(Length::Fill);

        row![sidebar, main_col]
            .spacing(8)
            .padding(8)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }
}

pub fn format_hex_dump(bytes: &[u8], max_bytes: usize) -> String {
    let slice = &bytes[..bytes.len().min(max_bytes)];
    let mut out = String::new();
    for (chunk_idx, chunk) in slice.chunks(16).enumerate() {
        let offset = chunk_idx * 16;
        let _ = write!(out, "{offset:08x}  ");
        for i in 0..16 {
            if i < chunk.len() {
                let _ = write!(out, "{:02x} ", chunk[i]);
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            let ch = if (0x20..=0x7e).contains(&b) { b as char } else { '.' };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    if bytes.len() > max_bytes {
        let _ = writeln!(out, "... ({} more bytes truncated)", bytes.len() - max_bytes);
    }
    out
}
