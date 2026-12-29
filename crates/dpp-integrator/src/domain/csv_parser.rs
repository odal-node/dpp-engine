//! CSV parser for bulk import uploads.
//! Strips Odal template annotations from column headers and enforces the row cap.

use std::collections::HashMap;

use thiserror::Error;

use super::battery_template::UNLESS_SECOND_LIFE;

/// Hard cap on the number of data rows produced from a single upload. Bounds the
/// memory a caller can force the parser/validator to allocate (shared by the CSV
/// and XLSX paths).
pub(crate) const MAX_ROWS: usize = 200_000;

/// Most bytes the parsed rows may hold, counting every column name and value as
/// it is kept. Shared by the CSV and XLSX readers, which build the same rows.
pub(crate) const MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;

/// Errors produced while parsing a CSV or XLSX file structure (not row-level
/// validation — those are handled by the validator).
#[derive(Debug, Error)]
pub enum ParseError {
    #[error("CSV error: {0}")]
    Csv(String),
    #[error("file is empty or has no header row")]
    Empty,
}

/// Parse CSV bytes into a list of rows.
///
/// Column headers are normalised: the suffixes in square brackets that Odal's
/// downloadable templates use are stripped and values are trimmed.
///
/// Empty rows (all cells blank) are silently skipped.
pub fn parse_csv(bytes: &[u8]) -> Result<Vec<HashMap<String, String>>, ParseError> {
    let mut reader = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .flexible(true)
        .delimiter(detect_delimiter(bytes))
        .from_reader(bytes);

    let headers: Vec<String> = reader
        .headers()
        .map_err(|e| ParseError::Csv(e.to_string()))?
        .iter()
        .map(normalize_header)
        .collect();

    if headers.iter().all(|h| h.is_empty()) {
        return Err(ParseError::Empty);
    }

    let mut rows: Vec<HashMap<String, String>> = Vec::new();
    let mut retained = 0usize;

    for result in reader.records() {
        let record = result.map_err(|e| ParseError::Csv(e.to_string()))?;
        let row: HashMap<String, String> = headers
            .iter()
            .zip(record.iter())
            .filter(|(k, v)| !k.is_empty() && !v.trim().is_empty())
            .map(|(k, v)| (k.clone(), v.trim().to_owned()))
            .collect();
        if !row.is_empty() {
            // Every row keeps its own copy of each column name, so a long header
            // multiplies with the row count. Refused once the total is over budget.
            retained = retained.saturating_add(row.iter().map(|(k, v)| k.len() + v.len()).sum());
            if retained > MAX_RETAINED_BYTES {
                return Err(ParseError::Csv(format!(
                    "the file's parsed content exceeds {MAX_RETAINED_BYTES} bytes"
                )));
            }
            rows.push(row);
            if rows.len() > MAX_ROWS {
                return Err(ParseError::Csv(format!(
                    "file contains too many rows; maximum is {MAX_ROWS}"
                )));
            }
        }
    }

    Ok(rows)
}

/// Detect the field delimiter from the first line: tab (TSV), semicolon
/// (European CSV, only when no comma is present), else comma. Mirrors the
/// delimiter handling the CLI used to do client-side.
fn detect_delimiter(bytes: &[u8]) -> u8 {
    let first_line = bytes.split(|&b| b == b'\n').next().unwrap_or(bytes);
    let has = |c: u8| first_line.contains(&c);
    if has(b'\t') {
        b'\t'
    } else if has(b';') && !has(b',') {
        b';'
    } else {
        b','
    }
}

/// Strip the annotation suffix of a template's header (`[REQUIRED]`, `[OPTIONAL]` or
/// [`UNLESS_SECOND_LIFE`]) and trim whitespace.
pub(crate) fn normalize_header(header: &str) -> String {
    header
        .replace(" [REQUIRED]", "")
        .replace(" [OPTIONAL]", "")
        .replace(&format!(" [{UNLESS_SECOND_LIFE}]"), "")
        .trim()
        .to_owned()
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_header_annotations() {
        assert_eq!(normalize_header("productName [REQUIRED]"), "productName");
        assert_eq!(
            normalize_header("recycledContentPct [OPTIONAL]"),
            "recycledContentPct"
        );
        assert_eq!(
            normalize_header("placedOnMarketDate [REQUIRED unless second-life]"),
            "placedOnMarketDate"
        );
        assert_eq!(normalize_header("plain"), "plain");
    }

    #[test]
    fn detects_delimiters() {
        assert_eq!(detect_delimiter(b"a\tb\tc\n"), b'\t');
        assert_eq!(detect_delimiter(b"a;b;c\n"), b';');
        assert_eq!(detect_delimiter(b"a,b,c\n"), b',');
        // Comma present alongside semicolons (quoted address) → comma wins.
        assert_eq!(detect_delimiter(b"a,b;c\n"), b',');
    }

    #[test]
    fn parses_semicolon_separated() {
        let csv = b"productName [REQUIRED];batchId [REQUIRED]\nWidget A;BATCH-001\n";
        let rows = parse_csv(csv).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get("productName").unwrap(), "Widget A");
        assert_eq!(rows[0].get("batchId").unwrap(), "BATCH-001");
    }

    #[test]
    fn parses_simple_csv() {
        let csv =
            b"productName [REQUIRED],batchId [REQUIRED]\nWidget A,BATCH-001\nWidget B,BATCH-002\n";
        let rows = parse_csv(csv).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get("productName").unwrap(), "Widget A");
        assert_eq!(rows[0].get("batchId").unwrap(), "BATCH-001");
    }

    #[test]
    fn skips_empty_rows() {
        let csv = b"productName [REQUIRED],batchId [REQUIRED]\nWidget A,BATCH-001\n,,\n\nWidget B,BATCH-002\n";
        let rows = parse_csv(csv).unwrap();
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn error_on_empty_file() {
        let csv = b"";
        assert!(parse_csv(csv).is_err());
    }

    /// Regression (red-team RT2-1): the CSV path must reject inputs that exceed
    /// the row cap so a single upload can't force an unbounded allocation.
    #[test]
    fn rejects_too_many_rows() {
        let mut csv = String::from("productName [REQUIRED]\n");
        for _ in 0..(MAX_ROWS + 1) {
            csv.push_str("Widget\n");
        }
        let err = parse_csv(csv.as_bytes()).unwrap_err();
        assert!(matches!(err, ParseError::Csv(_)), "got: {err:?}");
    }

    use proptest::prelude::*;

    proptest! {
        /// The CSV parser must never panic on arbitrary bytes, and every row it
        /// returns must carry the same key set (the header columns).
        #[test]
        fn parse_csv_never_panics_and_rows_are_uniform(
            bytes in proptest::collection::vec(any::<u8>(), 0..512)
        ) {
            if let Ok(rows) = parse_csv(&bytes)
                && let Some(first) = rows.first()
            {
                let keys: std::collections::BTreeSet<&String> = first.keys().collect();
                for row in &rows {
                    let row_keys: std::collections::BTreeSet<&String> = row.keys().collect();
                    prop_assert_eq!(&row_keys, &keys);
                }
            }
        }
    }
}
