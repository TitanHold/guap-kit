use std::cmp::Ordering;
use std::fmt::{self, Write as _};

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::filter::FilterExpr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ColumnType {
    Text,
    Int,
    Uint,
    Float,
    Bool,
    Timestamp,
    BytesSize,
    IpAddr,
    MacAddr,
    Hex,
    Duration,
}

impl ColumnType {
    pub fn is_numeric(self) -> bool {
        matches!(
            self,
            Self::Int | Self::Uint | Self::Float | Self::BytesSize | Self::Duration
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDef {
    pub id: String,
    pub label: String,
    pub col_type: ColumnType,
    pub width_hint: u16,
    pub sortable: bool,
    pub filterable: bool,
}

impl ColumnDef {
    pub fn new(id: impl Into<String>, label: impl Into<String>, col_type: ColumnType) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            col_type,
            width_hint: 140,
            sortable: true,
            filterable: true,
        }
    }

    pub fn with_width_hint(mut self, width_hint: u16) -> Self {
        self.width_hint = width_hint;
        self
    }

    pub fn with_sortable(mut self, sortable: bool) -> Self {
        self.sortable = sortable;
        self
    }

    pub fn with_filterable(mut self, filterable: bool) -> Self {
        self.filterable = filterable;
        self
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub enum CellValue {
    #[default]
    Null,
    Text(String),
    Int(i64),
    Uint(u64),
    Float(f64),
    Bool(bool),
    Timestamp(DateTime<Utc>),
    Bytes(u64),
    Hex(Vec<u8>),
}

impl CellValue {
    fn rank(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Bool(_) => 1,
            Self::Int(_) => 2,
            Self::Uint(_) => 3,
            Self::Bytes(_) => 4,
            Self::Float(_) => 5,
            Self::Timestamp(_) => 6,
            Self::Text(_) => 7,
            Self::Hex(_) => 8,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn format_human(&self, col_type: ColumnType) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bytes(b) => format_bytes_human(*b),
            Self::Uint(b) if col_type == ColumnType::BytesSize => format_bytes_human(*b),
            Self::Int(ms) if col_type == ColumnType::Duration => format_duration_ms(*ms as i128),
            Self::Uint(ms) if col_type == ColumnType::Duration => format_duration_ms(*ms as i128),
            _ => self.to_string(),
        }
    }

    pub fn to_json_value(&self) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Text(s) => serde_json::Value::String(s.clone()),
            Self::Int(v) => serde_json::Value::Number((*v).into()),
            Self::Uint(v) => serde_json::Value::Number((*v).into()),
            Self::Float(v) => serde_json::Number::from_f64(*v)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            Self::Bool(b) => serde_json::Value::Bool(*b),
            Self::Timestamp(dt) => serde_json::Value::String(dt.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)),
            Self::Bytes(b) => serde_json::Value::Number((*b).into()),
            Self::Hex(bytes) => serde_json::Value::String(encode_hex_lower(bytes)),
        }
    }
}

fn cmp_f64(a: f64, b: f64) -> Ordering {
    match (a.is_nan(), b.is_nan()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => {
            if a == 0.0 && b == 0.0 {
                Ordering::Equal
            } else {
                a.total_cmp(&b)
            }
        }
    }
}

impl PartialEq for CellValue {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for CellValue {}

impl PartialOrd for CellValue {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CellValue {
    fn cmp(&self, other: &Self) -> Ordering {
        let rank_cmp = self.rank().cmp(&other.rank());
        if rank_cmp != Ordering::Equal {
            return rank_cmp;
        }
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::Bool(a), Self::Bool(b)) => a.cmp(b),
            (Self::Int(a), Self::Int(b)) => a.cmp(b),
            (Self::Uint(a), Self::Uint(b)) => a.cmp(b),
            (Self::Bytes(a), Self::Bytes(b)) => a.cmp(b),
            (Self::Float(a), Self::Float(b)) => cmp_f64(*a, *b),
            (Self::Timestamp(a), Self::Timestamp(b)) => a.cmp(b),
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            (Self::Hex(a), Self::Hex(b)) => a.cmp(b),
            _ => Ordering::Equal,
        }
    }
}

impl fmt::Display for CellValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => Ok(()),
            Self::Text(s) => f.write_str(s),
            Self::Int(v) => write!(f, "{v}"),
            Self::Uint(v) => write!(f, "{v}"),
            Self::Float(v) => {
                if v.is_nan() {
                    f.write_str("NaN")
                } else if *v == 0.0 {
                    f.write_str("0")
                } else {
                    write!(f, "{v}")
                }
            }
            Self::Bool(b) => f.write_str(if *b { "true" } else { "false" }),
            Self::Timestamp(dt) => f.write_str(&dt.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)),
            Self::Bytes(b) => write!(f, "{b}"),
            Self::Hex(bytes) => f.write_str(&encode_hex_lower(bytes)),
        }
    }
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn format_bytes_human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut unit_idx = 0usize;
    while val >= 1024.0 && unit_idx < UNITS.len() - 1 {
        val /= 1024.0;
        unit_idx += 1;
    }
    format!("{val:.2} {}", UNITS[unit_idx])
}

fn format_duration_ms(ms: i128) -> String {
    let abs = ms.unsigned_abs();
    let sign = if ms < 0 { "-" } else { "" };
    if abs < 1_000 {
        format!("{sign}{abs} ms")
    } else if abs < 60_000 {
        format!("{sign}{:.2} s", (abs as f64) / 1_000.0)
    } else if abs < 3_600_000 {
        let mins = abs / 60_000;
        let secs = (abs % 60_000) / 1_000;
        format!("{sign}{mins}m {secs}s")
    } else {
        let hrs = abs / 3_600_000;
        let mins = (abs % 3_600_000) / 60_000;
        let secs = (abs % 60_000) / 1_000;
        format!("{sign}{hrs}h {mins}m {secs}s")
    }
}

pub(crate) fn parse_timestamp_flexible(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(ndt.and_utc());
        }
    }
    if let Ok(nd) = NaiveDate::parse_from_str(s, "%Y-%m-%d")
        && let Some(ndt) = nd.and_hms_opt(0, 0, 0)
    {
        return Some(ndt.and_utc());
    }
    None
}

enum NumericKind {
    Int128(i128),
    Float64(f64),
}

fn as_numeric(v: &CellValue) -> Option<NumericKind> {
    match v {
        CellValue::Int(i) => Some(NumericKind::Int128(*i as i128)),
        CellValue::Uint(u) => Some(NumericKind::Int128(*u as i128)),
        CellValue::Bytes(b) => Some(NumericKind::Int128(*b as i128)),
        CellValue::Float(f) => Some(NumericKind::Float64(*f)),
        _ => None,
    }
}

pub(crate) fn compare_semantic(a: &CellValue, b: &CellValue) -> Option<Ordering> {
    match (a, b) {
        (CellValue::Null, CellValue::Null) => Some(Ordering::Equal),
        (CellValue::Null, _) | (_, CellValue::Null) => None,
        (CellValue::Float(x), _) if x.is_nan() => None,
        (_, CellValue::Float(y)) if y.is_nan() => None,
        (CellValue::Timestamp(dt), CellValue::Text(s)) => parse_timestamp_flexible(s).map(|parsed| dt.cmp(&parsed)),
        (CellValue::Text(s), CellValue::Timestamp(dt)) => parse_timestamp_flexible(s).map(|parsed| parsed.cmp(dt)),
        (CellValue::Bool(x), CellValue::Bool(y)) => Some(x.cmp(y)),
        (CellValue::Timestamp(x), CellValue::Timestamp(y)) => Some(x.cmp(y)),
        (CellValue::Text(x), CellValue::Text(y)) => Some(x.cmp(y)),
        (CellValue::Hex(x), CellValue::Hex(y)) => Some(x.cmp(y)),
        _ => {
            if let (Some(na), Some(nb)) = (as_numeric(a), as_numeric(b)) {
                match (na, nb) {
                    (NumericKind::Int128(x), NumericKind::Int128(y)) => Some(x.cmp(&y)),
                    (NumericKind::Float64(x), NumericKind::Float64(y)) => {
                        if x == 0.0 && y == 0.0 {
                            Some(Ordering::Equal)
                        } else {
                            x.partial_cmp(&y)
                        }
                    }
                    (NumericKind::Float64(x), NumericKind::Int128(y)) => compare_f64_i128(x, y),
                    (NumericKind::Int128(x), NumericKind::Float64(y)) => compare_f64_i128(y, x).map(Ordering::reverse),
                }
            } else {
                None
            }
        }
    }
}

fn compare_f64_i128(f: f64, i: i128) -> Option<Ordering> {
    if f.is_nan() {
        return None;
    }
    if f.is_infinite() {
        return Some(if f.is_sign_positive() {
            Ordering::Greater
        } else {
            Ordering::Less
        });
    }

    const TWO_POW_127: f64 = 170_141_183_460_469_231_731_687_303_715_884_105_728.0;
    if f < -TWO_POW_127 {
        return Some(Ordering::Less);
    }
    if f >= TWO_POW_127 {
        return Some(Ordering::Greater);
    }

    #[allow(clippy::cast_possible_truncation)]
    let trunc_i = f.trunc() as i128;
    match trunc_i.cmp(&i) {
        Ordering::Less => Some(Ordering::Less),
        Ordering::Greater => Some(Ordering::Greater),
        Ordering::Equal => {
            let fract = f.fract();
            if fract == 0.0 {
                Some(Ordering::Equal)
            } else if fract > 0.0 {
                Some(Ordering::Greater)
            } else {
                Some(Ordering::Less)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub id: u64,
    pub cells: Vec<CellValue>,
    pub detail_json: Option<serde_json::Value>,
    pub raw_bytes: Option<Vec<u8>>,
}

impl Row {
    pub fn new(id: u64, cells: Vec<CellValue>) -> Self {
        Self {
            id,
            cells,
            detail_json: None,
            raw_bytes: None,
        }
    }

    pub fn with_detail_json(mut self, detail_json: serde_json::Value) -> Self {
        self.detail_json = Some(detail_json);
        self
    }

    pub fn with_raw_bytes(mut self, raw_bytes: Vec<u8>) -> Self {
        self.raw_bytes = Some(raw_bytes);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
pub enum SortDirection {
    #[default]
    Asc,
    Desc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    pub tool_id: String,
    pub title: String,
    pub columns: Vec<ColumnDef>,
    pub default_sort: Option<(usize, SortDirection)>,
}

impl TableSchema {
    pub fn new(tool_id: impl Into<String>, title: impl Into<String>, columns: Vec<ColumnDef>) -> Self {
        Self {
            tool_id: tool_id.into(),
            title: title.into(),
            columns,
            default_sort: None,
        }
    }

    pub fn with_default_sort(mut self, col_idx: usize, dir: SortDirection) -> Self {
        self.default_sort = Some((col_idx, dir));
        self
    }

    pub fn column_index(&self, id_or_label: &str) -> Option<usize> {
        if let Some(idx) = self.columns.iter().position(|c| c.id == id_or_label) {
            return Some(idx);
        }
        if let Some(idx) = self.columns.iter().position(|c| c.id.eq_ignore_ascii_case(id_or_label)) {
            return Some(idx);
        }
        if let Some(idx) = self.columns.iter().position(|c| c.label == id_or_label) {
            return Some(idx);
        }
        self.columns
            .iter()
            .position(|c| c.label.eq_ignore_ascii_case(id_or_label))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TableQuery {
    pub filter: Option<FilterExpr>,
    pub sort: Vec<(usize, SortDirection)>,
    pub columns: Option<Vec<String>>,
    pub offset: usize,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableData {
    pub schema: TableSchema,
    pub rows: Vec<Row>,
    pub total_rows: usize,
}
