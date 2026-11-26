use crate::error::TableError;
use crate::filter::{CompareOp, FilterExpr};
use crate::model::{CellValue, SortDirection, TableData, TableQuery, TableSchema};
use crate::provider::{TableProvider, apply_query};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetNirQuery {
    pub columns: Option<Vec<String>>,
    pub filter_expr: Option<String>,
    pub sort: Vec<(String, SortDirection)>,
    pub offset: usize,
    pub limit: Option<usize>,
}

const MAX_FILTER_DEPTH: usize = 64;

impl GetNirQuery {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn parse_sort(spec: &str) -> Result<Vec<(String, SortDirection)>, TableError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for part in trimmed.split(',') {
            let item = part.trim();
            if item.is_empty() {
                return Err(TableError::QueryParse("empty sort column specification".into()));
            }
            if let Some((col, dir_str)) = item.split_once(':') {
                let col_name = col.trim();
                if col_name.is_empty() {
                    return Err(TableError::QueryParse("missing column name in sort spec".into()));
                }
                let dir = match dir_str.trim().to_ascii_lowercase().as_str() {
                    "asc" | "+" => SortDirection::Asc,
                    "desc" | "-" => SortDirection::Desc,
                    other => {
                        return Err(TableError::QueryParse(format!(
                            "invalid sort direction '{other}' (expected asc/desc)"
                        )));
                    }
                };
                out.push((col_name.to_string(), dir));
            } else if let Some(col) = item.strip_prefix('-') {
                let col_name = col.trim();
                if col_name.is_empty() {
                    return Err(TableError::QueryParse("missing column name after '-'".into()));
                }
                out.push((col_name.to_string(), SortDirection::Desc));
            } else if let Some(col) = item.strip_prefix('+') {
                let col_name = col.trim();
                if col_name.is_empty() {
                    return Err(TableError::QueryParse("missing column name after '+'".into()));
                }
                out.push((col_name.to_string(), SortDirection::Asc));
            } else {
                out.push((item.to_string(), SortDirection::Asc));
            }
        }
        Ok(out)
    }

    pub fn parse_filter(expr: &str) -> Result<FilterExpr, TableError> {
        let tokens = tokenize(expr)?;
        if tokens.is_empty() {
            return Err(TableError::QueryParse("empty filter expression".into()));
        }
        let mut parser = Parser { tokens, pos: 0 };
        let parsed = parser.parse_or(0)?;
        if parser.pos < parser.tokens.len() {
            return Err(TableError::QueryParse(format!(
                "unexpected trailing token {:?}",
                parser.tokens[parser.pos]
            )));
        }
        Ok(parsed)
    }

    pub fn to_table_query(&self, schema: &TableSchema) -> Result<TableQuery, TableError> {
        let filter = match &self.filter_expr {
            Some(expr) if !expr.trim().is_empty() => Some(Self::parse_filter(expr)?),
            _ => None,
        };
        let mut sort = Vec::with_capacity(self.sort.len());
        for (col_name, dir) in &self.sort {
            let idx = schema
                .column_index(col_name)
                .ok_or_else(|| TableError::InvalidColumn(col_name.clone()))?;
            sort.push((idx, *dir));
        }
        Ok(TableQuery {
            filter,
            sort,
            columns: self.columns.clone(),
            offset: self.offset,
            limit: self.limit,
        })
    }

    pub fn execute(&self, data: &TableData) -> Result<TableData, TableError> {
        let query = self.to_table_query(&data.schema)?;
        apply_query(&data.schema, &data.rows, &query)
    }

    pub fn execute_provider(&self, provider: &dyn TableProvider) -> Result<TableData, TableError> {
        let schema = provider.schema();
        let query = self.to_table_query(&schema)?;
        provider.query(&query)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Op(OpToken),
    Quoted(String),
    Ident(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpToken {
    Eq,
    Ne,
    Gt,
    Gte,
    Lt,
    Lte,
    Regex,
    Contains,
    IContains,
    StartsWith,
    EndsWith,
    IsNull,
    IsNotNull,
}

fn tokenize(input: &str) -> Result<Vec<Token>, TableError> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < chars.len() {
        let prev_i = i;
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            '&' => {
                if i + 1 < chars.len() && chars[i + 1] == '&' {
                    tokens.push(Token::And);
                    i += 2;
                } else {
                    return Err(TableError::QueryParse(
                        "unexpected standalone '&'; use '&&' or 'AND', or quote the value".into(),
                    ));
                }
            }
            '|' => {
                if i + 1 < chars.len() && chars[i + 1] == '|' {
                    tokens.push(Token::Or);
                    i += 2;
                } else {
                    return Err(TableError::QueryParse(
                        "unexpected standalone '|'; use '||' or 'OR', or quote the value".into(),
                    ));
                }
            }
            '!' if i + 1 < chars.len() && chars[i + 1] == '=' => {
                tokens.push(Token::Op(OpToken::Ne));
                i += 2;
            }
            '!' => {
                tokens.push(Token::Not);
                i += 1;
            }
            '=' if i + 1 < chars.len() && chars[i + 1] == '=' => {
                tokens.push(Token::Op(OpToken::Eq));
                i += 2;
            }
            '=' if i + 1 < chars.len() && chars[i + 1] == '~' => {
                tokens.push(Token::Op(OpToken::Regex));
                i += 2;
            }
            '=' => {
                tokens.push(Token::Op(OpToken::Eq));
                i += 1;
            }
            '~' => {
                tokens.push(Token::Op(OpToken::Regex));
                i += 1;
            }
            '<' if i + 1 < chars.len() && chars[i + 1] == '>' => {
                tokens.push(Token::Op(OpToken::Ne));
                i += 2;
            }
            '<' if i + 1 < chars.len() && chars[i + 1] == '=' => {
                tokens.push(Token::Op(OpToken::Lte));
                i += 2;
            }
            '<' => {
                tokens.push(Token::Op(OpToken::Lt));
                i += 1;
            }
            '>' if i + 1 < chars.len() && chars[i + 1] == '=' => {
                tokens.push(Token::Op(OpToken::Gte));
                i += 2;
            }
            '>' => {
                tokens.push(Token::Op(OpToken::Gt));
                i += 1;
            }
            '"' | '\'' => {
                let quote = c;
                i += 1;
                let mut buf = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let ch = chars[i];
                    if ch == '\\' {
                        i += 1;
                        if i >= chars.len() {
                            return Err(TableError::QueryParse("unterminated escape sequence".into()));
                        }
                        let esc = match chars[i] {
                            '\\' => '\\',
                            '"' => '"',
                            '\'' => '\'',
                            't' => '\t',
                            'n' => '\n',
                            'r' => '\r',
                            other => other,
                        };
                        buf.push(esc);
                        i += 1;
                    } else if ch == quote {
                        closed = true;
                        i += 1;
                        break;
                    } else {
                        buf.push(ch);
                        i += 1;
                    }
                }
                if !closed {
                    return Err(TableError::QueryParse("unterminated string literal".into()));
                }
                tokens.push(Token::Quoted(buf));
            }
            _ => {
                let start = i;
                while i < chars.len()
                    && !chars[i].is_whitespace()
                    && !matches!(chars[i], '(' | ')' | '=' | '!' | '<' | '>' | '~' | '&' | '|')
                {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                let lower = word.to_ascii_lowercase();
                let tok = match lower.as_str() {
                    "and" => Token::And,
                    "or" => Token::Or,
                    "not" => Token::Not,
                    "matches" => Token::Op(OpToken::Regex),
                    "contains" => Token::Op(OpToken::Contains),
                    "icontains" => Token::Op(OpToken::IContains),
                    "startswith" => Token::Op(OpToken::StartsWith),
                    "endswith" => Token::Op(OpToken::EndsWith),
                    "isnull" => Token::Op(OpToken::IsNull),
                    "isnotnull" => Token::Op(OpToken::IsNotNull),
                    _ => Token::Ident(word),
                };
                tokens.push(tok);
            }
        }
        debug_assert!(i > prev_i, "tokenizer failed to advance at index {prev_i}");
    }

    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn parse_or(&mut self, depth: usize) -> Result<FilterExpr, TableError> {
        if depth > MAX_FILTER_DEPTH {
            return Err(TableError::QueryParse("filter nesting depth exceeded".into()));
        }
        let mut items = vec![self.parse_and(depth)?];
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            items.push(self.parse_and(depth)?);
        }
        if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(FilterExpr::Or(items))
        }
    }

    fn parse_and(&mut self, depth: usize) -> Result<FilterExpr, TableError> {
        if depth > MAX_FILTER_DEPTH {
            return Err(TableError::QueryParse("filter nesting depth exceeded".into()));
        }
        let mut items = vec![self.parse_not(depth)?];
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            items.push(self.parse_not(depth)?);
        }
        if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(FilterExpr::And(items))
        }
    }

    fn parse_not(&mut self, depth: usize) -> Result<FilterExpr, TableError> {
        if depth > MAX_FILTER_DEPTH {
            return Err(TableError::QueryParse("filter nesting depth exceeded".into()));
        }
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            let inner = self.parse_not(depth + 1)?;
            Ok(FilterExpr::Not(Box::new(inner)))
        } else {
            self.parse_primary(depth)
        }
    }

    fn parse_primary(&mut self, depth: usize) -> Result<FilterExpr, TableError> {
        if depth > MAX_FILTER_DEPTH {
            return Err(TableError::QueryParse("filter nesting depth exceeded".into()));
        }
        match self.peek() {
            Some(Token::LParen) => {
                self.next();
                let inner = self.parse_or(depth + 1)?;
                match self.next() {
                    Some(Token::RParen) => Ok(inner),
                    other => Err(TableError::QueryParse(format!(
                        "expected ')' after expression, found {other:?}"
                    ))),
                }
            }
            Some(Token::Ident(_)) => self.parse_predicate(),
            other => Err(TableError::QueryParse(format!(
                "expected column name or '(', found {other:?}"
            ))),
        }
    }

    fn parse_predicate(&mut self) -> Result<FilterExpr, TableError> {
        let column = match self.next() {
            Some(Token::Ident(name)) => name,
            other => {
                return Err(TableError::QueryParse(format!(
                    "expected column identifier, found {other:?}"
                )));
            }
        };

        let op = match self.next() {
            Some(Token::Op(op)) => op,
            Some(Token::Ident(kw)) if kw.eq_ignore_ascii_case("is") => match self.next() {
                Some(Token::Not) => match self.next() {
                    Some(Token::Ident(n)) if n.eq_ignore_ascii_case("null") => OpToken::IsNotNull,
                    other => {
                        return Err(TableError::QueryParse(format!(
                            "expected 'null' after 'is not', found {other:?}"
                        )));
                    }
                },
                Some(Token::Ident(n)) if n.eq_ignore_ascii_case("null") => OpToken::IsNull,
                other => {
                    return Err(TableError::QueryParse(format!(
                        "expected 'null' or 'not null' after 'is', found {other:?}"
                    )));
                }
            },
            other => {
                return Err(TableError::QueryParse(format!(
                    "expected operator after column '{column}', found {other:?}"
                )));
            }
        };

        match op {
            OpToken::IsNull => return Ok(FilterExpr::IsNull { column }),
            OpToken::IsNotNull => return Ok(FilterExpr::IsNotNull { column }),
            _ => {}
        }

        let rhs = match self.next() {
            Some(Token::Quoted(s)) => (s, true),
            Some(Token::Ident(s)) => (s, false),
            other => {
                return Err(TableError::QueryParse(format!(
                    "expected literal value after operator, found {other:?}"
                )));
            }
        };

        let expr = match op {
            OpToken::Regex => FilterExpr::Regex {
                column: Some(column),
                pattern: rhs.0,
            },
            OpToken::Contains => FilterExpr::Contains {
                column: Some(column),
                pattern: rhs.0,
                case_sensitive: true,
            },
            OpToken::IContains => FilterExpr::Contains {
                column: Some(column),
                pattern: rhs.0,
                case_sensitive: false,
            },
            OpToken::StartsWith => FilterExpr::Compare {
                column,
                op: CompareOp::StartsWith,
                value: CellValue::Text(rhs.0),
            },
            OpToken::EndsWith => FilterExpr::Compare {
                column,
                op: CompareOp::EndsWith,
                value: CellValue::Text(rhs.0),
            },
            OpToken::Eq => FilterExpr::Compare {
                column,
                op: CompareOp::Eq,
                value: parse_literal(&rhs.0, rhs.1),
            },
            OpToken::Ne => FilterExpr::Compare {
                column,
                op: CompareOp::Ne,
                value: parse_literal(&rhs.0, rhs.1),
            },
            OpToken::Gt => FilterExpr::Compare {
                column,
                op: CompareOp::Gt,
                value: parse_literal(&rhs.0, rhs.1),
            },
            OpToken::Gte => FilterExpr::Compare {
                column,
                op: CompareOp::Gte,
                value: parse_literal(&rhs.0, rhs.1),
            },
            OpToken::Lt => FilterExpr::Compare {
                column,
                op: CompareOp::Lt,
                value: parse_literal(&rhs.0, rhs.1),
            },
            OpToken::Lte => FilterExpr::Compare {
                column,
                op: CompareOp::Lte,
                value: parse_literal(&rhs.0, rhs.1),
            },
            OpToken::IsNull | OpToken::IsNotNull => unreachable!(),
        };

        Ok(expr)
    }
}

fn parse_literal(raw: &str, was_quoted: bool) -> CellValue {
    if was_quoted {
        return CellValue::Text(raw.to_string());
    }
    if raw.eq_ignore_ascii_case("null") {
        return CellValue::Null;
    }
    if raw.eq_ignore_ascii_case("true") {
        return CellValue::Bool(true);
    }
    if raw.eq_ignore_ascii_case("false") {
        return CellValue::Bool(false);
    }
    if let Ok(i) = raw.parse::<i64>() {
        return CellValue::Int(i);
    }
    if let Ok(u) = raw.parse::<u64>() {
        return CellValue::Uint(u);
    }
    if let Ok(f) = raw.parse::<f64>()
        && f.is_finite()
    {
        return CellValue::Float(f);
    }
    CellValue::Text(raw.to_string())
}
