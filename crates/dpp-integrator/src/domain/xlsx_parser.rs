//! XLSX parser for bulk import uploads.
//! Includes zip-bomb and pathological-attribute pre-scan guards before
//! delegating to calamine, and a dimension-bomb guard on the cells it reads.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{BufRead, Cursor, Read};

use calamine::{Data, DataRef, Range, Reader, Xlsx, XlsxError};
use quick_xml::Reader as XmlReader;
use quick_xml::events::Event;
use zip::ZipArchive;

use crate::domain::csv_parser::{MAX_RETAINED_BYTES, MAX_ROWS, ParseError, normalize_header};

/// Maximum dense-range size (cols × rows) of the worksheet that is read. calamine
/// materialises a dense `vec![_; rows*cols]` from the *actual* min/max cell
/// positions, so a file of 1 KB with two cells far apart asks for gigabytes (a
/// "dimension bomb"; calamine's own cap is 100 million cells). [`bounded_range`]
/// holds the cells to this *before* that allocation. (~160 MB at this cap.)
const MAX_DENSE_CELLS: u64 = 5_000_000;

/// Maximum total *decompressed* bytes read from the archive, enforced by
/// streaming so a zip-bomb (a tiny archive that inflates to gigabytes) is
/// rejected before calamine reads anything.
const MAX_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum attributes accepted on a single XML start/empty tag anywhere in the
/// archive. Defence in depth, not a patch: the quadratic duplicate-attribute
/// scan this originally guarded (RUSTSEC-2026-0194) is fixed upstream, and
/// both calamine and our own pre-scan now run quick-xml >= 0.41. The cap stays
/// because it bounds the input rather than trusting the parser — a crafted tag
/// with tens of thousands of attributes is still pathological work for any
/// implementation, and this rejects it before calamine, or the scan below,
/// touches it. A legitimate XLSX tag never carries more than a handful (a `<c>`
/// cell tops out around 6; a root `<worksheet>`/`<workbook>` tag's xmlns
/// declarations top out around a dozen).
const MAX_ATTRS_PER_TAG: usize = 64;

/// Most unique shared strings a workbook may declare. The reader reserves room
/// for the declared `uniqueCount` before it reads a single string, so that count
/// is capped first. `count`, the total number of references, sizes nothing.
const MAX_SHARED_STRINGS: u64 = 1_000_000;

/// Parse XLSX bytes into a list of rows.
///
/// Reads the first worksheet. The first row is treated as the header.
/// Column headers are normalised identically to [`super::csv_parser::parse_csv`].
/// Empty rows are silently skipped.
pub fn parse_xlsx(bytes: &[u8]) -> Result<Vec<HashMap<String, String>>, ParseError> {
    // Reject zip-bombs BEFORE calamine decompresses the archive.
    precheck_xlsx(bytes)?;

    let cursor = Cursor::new(bytes.to_vec());
    let mut wb: Xlsx<_> =
        Xlsx::new(cursor).map_err(|e| ParseError::Csv(format!("XLSX open error: {e}")))?;

    let sheet_names = wb.sheet_names().to_vec();
    let first_sheet = sheet_names.first().ok_or(ParseError::Empty)?.clone();

    // A borrowed range, not `worksheet_range`: that one gives every cell its own
    // `String`, so a shared string named by 100,000 cells was copied 100,000 times
    // before the retained-bytes budget below was looked at, and 32 KiB of text
    // became 3 GiB. Here a shared string is a `&str` into the workbook's own
    // table, and is copied only once the budget has accepted it.
    let range = bounded_range(&mut wb, &first_sheet)?;

    let mut rows_iter = range.rows();

    // First row → headers. They are retained like any other text, so they are
    // counted against the budget too, and before each is copied: a header row can
    // name one large shared string from every column, and with no data rows the
    // loop below would never have looked at the budget at all.
    let header_row = rows_iter.next().ok_or(ParseError::Empty)?;
    let mut retained = 0usize;
    let mut headers: Vec<String> = Vec::with_capacity(header_row.len());
    for cell in header_row {
        let text = cell_to_string(cell);
        retained = retained.saturating_add(text.len());
        if retained > MAX_RETAINED_BYTES {
            return Err(over_budget());
        }
        headers.push(normalize_header(&text));
    }

    if headers.iter().all(|h| h.is_empty()) {
        return Err(ParseError::Empty);
    }

    let header_count = headers.len();
    let mut result: Vec<HashMap<String, String>> = Vec::new();

    for row in rows_iter {
        let mut map = HashMap::new();
        for (i, cell) in row.iter().enumerate().take(header_count) {
            let key = &headers[i];
            if key.is_empty() {
                continue;
            }
            let value = cell_to_string(cell);
            if !value.is_empty() {
                retained = retained.saturating_add(key.len() + value.len());
                if retained > MAX_RETAINED_BYTES {
                    return Err(over_budget());
                }
                map.insert(key.clone(), value.into_owned());
            }
        }
        if !map.is_empty() {
            result.push(map);
            if result.len() > MAX_ROWS {
                return Err(ParseError::Csv(format!(
                    "file contains too many rows; maximum is {MAX_ROWS}"
                )));
            }
        }
    }

    Ok(result)
}

/// The cells of `sheet`, refused once the range they span passes
/// [`MAX_DENSE_CELLS`].
///
/// What `worksheet_range_ref` does, with the size looked at first. The position of
/// each cell is the one the reader gives, on the sheet the reader opened, so there
/// is no second reading of the file that has to agree with it. There was one, and
/// it did not: a sheet stored outside `xl/worksheets/`, a lower-case reference and
/// a cell placed by its row alone each went past it.
fn bounded_range<'a>(
    wb: &'a mut Xlsx<Cursor<Vec<u8>>>,
    sheet: &str,
) -> Result<Range<DataRef<'a>>, ParseError> {
    let unreadable = |e: XlsxError| ParseError::Csv(format!("XLSX range error: {e}"));
    let mut reader = match wb.worksheet_cells_reader(sheet) {
        Ok(reader) => reader,
        // A chart or dialog sheet holds no cells, which is not an error.
        Err(XlsxError::NotAWorksheet(_)) => return Ok(Range::default()),
        Err(e) => return Err(unreadable(e)),
    };

    let mut cells = Vec::new();
    let (mut first, mut last) = ((u32::MAX, u32::MAX), (0, 0));
    while let Some(cell) = reader.next_cell().map_err(unreadable)? {
        // A cell with a format and no value takes no room in the range.
        if matches!(cell.get_value(), DataRef::Empty) {
            continue;
        }
        let (row, col) = cell.get_position();
        first = (first.0.min(row), first.1.min(col));
        last = (last.0.max(row), last.1.max(col));
        let rows = u64::from(last.0 - first.0) + 1;
        let cols = u64::from(last.1 - first.1) + 1;
        if rows * cols > MAX_DENSE_CELLS {
            return Err(ParseError::Csv(format!(
                "XLSX worksheet implies an oversized dense range \
                 ({cols} cols × {rows} rows); maximum is {MAX_DENSE_CELLS} cells"
            )));
        }
        cells.push(cell);
    }
    Range::from_sparse(cells).map_err(|e| unreadable(e.into()))
}

/// A cell's text. A string cell is **borrowed** (trimmed), not copied, so its
/// length can be counted against the retained-bytes budget before any copy of it
/// is made.
fn cell_to_string<'a>(cell: &'a DataRef<'_>) -> Cow<'a, str> {
    match cell {
        DataRef::Empty | DataRef::Error(_) => Cow::Borrowed(""),
        DataRef::Bool(b) => Cow::Owned(b.to_string()),
        DataRef::Int(i) => Cow::Owned(i.to_string()),
        DataRef::Float(f) => {
            // Avoid scientific notation for whole numbers (e.g. GTINs stored as floats)
            if f.fract() == 0.0 && f.abs() < 1e15_f64 {
                Cow::Owned(format!("{:.0}", f))
            } else {
                Cow::Owned(f.to_string())
            }
        }
        DataRef::SharedString(s) => Cow::Borrowed(s.trim()),
        DataRef::String(s) => Cow::Borrowed(s.trim()),
        // Dates and durations: a few bytes each, formatted as they always were.
        other => Cow::Owned(Data::from(other.clone()).to_string()),
    }
}

fn over_budget() -> ParseError {
    ParseError::Csv(format!(
        "the workbook's parsed content exceeds {MAX_RETAINED_BYTES} bytes"
    ))
}

// ─── Bomb pre-scan ──────────────────────────────────────────────────────────────

/// A `Read` adapter that errors once a shared decompressed-byte budget is
/// exhausted, so a zip-bomb cannot be inflated without bound.
struct LimitedReader<'a, R> {
    inner: R,
    remaining: &'a mut u64,
}

impl<R: Read> Read for LimitedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if *self.remaining == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed size limit exceeded",
            ));
        }
        let cap = (buf.len() as u64).min(*self.remaining) as usize;
        let n = self.inner.read(&mut buf[..cap])?;
        *self.remaining -= n as u64;
        Ok(n)
    }
}

/// Reject malicious workbooks before calamine reads them:
/// - **zip-bomb**: total decompressed bytes are capped (`MAX_DECOMPRESSED_BYTES`),
///   enforced by streaming so a lying central-directory size can't bypass it.
/// - **pathological attributes**: every part named `.xml` or `.rels` (not just
///   worksheets) is scanned for tags exceeding `MAX_ATTRS_PER_TAG`.
///
/// How far apart the cells are is not judged here: see [`bounded_range`].
fn precheck_xlsx(bytes: &[u8]) -> Result<(), ParseError> {
    let mut zip = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| ParseError::Csv(format!("XLSX is not a valid zip: {e}")))?;

    let mut budget = MAX_DECOMPRESSED_BYTES;
    for i in 0..zip.len() {
        let entry = zip
            .by_index(i)
            .map_err(|e| ParseError::Csv(format!("XLSX entry error: {e}")))?;
        // A name that cannot be read is refused, not skipped: skipping would
        // leave that entry's XML unscanned.
        let name = entry
            .name()
            .map_err(|e| ParseError::Csv(format!("XLSX entry name error: {e}")))?;
        // The reader finds a part by its name case-insensitively and with `\` read
        // as `/`, so the checks name parts the same way: otherwise a part named
        // `xl/SharedStrings.xml` is read as the shared strings and escapes their cap.
        let name = name.replace('\\', "/").to_ascii_lowercase();
        let is_shared_strings = name == "sharedstrings.xml" || name.ends_with("/sharedstrings.xml");
        let is_xml = name.ends_with(".xml") || name.ends_with(".rels");
        let mut limited = LimitedReader {
            inner: entry,
            remaining: &mut budget,
        };
        if is_xml {
            scan_xml_entry(std::io::BufReader::new(limited), is_shared_strings)?;
        } else {
            // Non-XML entries (rare in an XLSX; e.g. embedded media): decompress
            // to a sink only to enforce the byte budget against zip-bombs.
            std::io::copy(&mut limited, &mut std::io::sink())
                .map_err(|e| ParseError::Csv(format!("XLSX decompression too large: {e}")))?;
        }
    }
    Ok(())
}

/// Stream an XML part and reject it if any tag exceeds `MAX_ATTRS_PER_TAG`
/// attributes, or (when `track_shared_strings` is set) it declares too many
/// shared strings. Returns early as soon as either cap is exceeded, so a bomb is
/// rejected without reading the whole file.
///
/// Deliberately uses `.attributes().with_checks(false)` rather than
/// `.attributes()`/`try_get_attribute`: the checked variants do a duplicate-name
/// scan over every attribute, so counting attributes with them would do the
/// very work this guard exists to bound. Keep it unchecked here regardless of
/// what the parser costs — a guard that scales with its input is not a guard.
fn scan_xml_entry<R: BufRead>(reader: R, track_shared_strings: bool) -> Result<(), ParseError> {
    let mut xml = XmlReader::from_reader(reader);
    let mut buf = Vec::new();
    loop {
        match xml.read_event_into(&mut buf) {
            Ok(Event::Eof) => break,
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                // The reader resolves a prefixed element to the same one as an
                // unprefixed one, so the check matches local names, as it does.
                let is_shared_strings_root =
                    track_shared_strings && e.local_name().as_ref() == "sst";
                let mut attr_count = 0usize;
                for attr in e.attributes().with_checks(false) {
                    attr_count += 1;
                    if attr_count > MAX_ATTRS_PER_TAG {
                        return Err(ParseError::Csv(format!(
                            "XLSX contains a tag with too many attributes; \
                                 maximum is {MAX_ATTRS_PER_TAG}"
                        )));
                    }
                    if let Ok(attr) = attr
                        && is_shared_strings_root
                        && attr.key.local_name().as_ref() == "uniqueCount"
                    {
                        // The reader reserves room for this many strings before
                        // reading any, so the declared `uniqueCount` is bounded
                        // here. `count` totals the references to them and sizes
                        // nothing; an ordinary large workbook exceeds the cap by it.
                        let declared = attr.value.trim().parse::<u64>().unwrap_or(0);
                        if declared > MAX_SHARED_STRINGS {
                            return Err(ParseError::Csv(format!(
                                "XLSX declares {declared} shared strings; \
                                 maximum is {MAX_SHARED_STRINGS}"
                            )));
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(e) => return Err(ParseError::Csv(format!("XLSX XML scan error: {e}"))),
        }
        buf.clear();
    }
    Ok(())
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_bytes_returns_error() {
        let result = parse_xlsx(&[]);
        assert!(result.is_err());
    }

    /// Build a minimal zip (one part is all `precheck_xlsx` needs) so we exercise
    /// the full archive → scan path, not just `scan_xml_entry`.
    fn zip_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let mut zw = zip::ZipWriter::new(Cursor::new(&mut buf));
            // `SimpleFileOptions`, not `FileOptions`: zip 8 made the latter
            // generic over its extended-data type, so a bare `default()` no
            // longer infers. This alias is the no-extra-data case these
            // fixtures want.
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for (name, data) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf
    }

    /// An entry name that is not valid UTF-8 is decoded (zip falls back to
    /// CP437) and the entry is still classified and scanned by it. The guard
    /// keys on the name, so a name it could not read would be a way to dodge the
    /// scan; this pins that it is not.
    #[test]
    fn a_non_utf8_entry_name_does_not_dodge_the_scan() {
        let bomb = attr_bomb_xml(MAX_ATTRS_PER_TAG + 1);
        let mut zip = zip_with(&[("xl/worksheets/s1.xml", &bomb)]);
        // Corrupt the byte after `xl/worksheets/` in the local header (name
        // starts at +30) and in the central directory entry (name at +46), so
        // the two agree. 0xFF is never valid UTF-8.
        const NAME_OFFSET: usize = "xl/worksheets/".len();
        assert_eq!(&zip[..4], b"PK\x03\x04", "first bytes are a local header");
        zip[30 + NAME_OFFSET] = 0xFF;
        let central = zip
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("a central directory entry");
        zip[central + 46 + NAME_OFFSET] = 0xFF;

        let err = precheck_xlsx(&zip).expect_err("the attribute bomb must still be caught");
        assert!(
            matches!(&err, ParseError::Csv(m) if m.contains("too many attributes")),
            "rejected by the XML scan, not for some other reason: {err:?}"
        );
    }

    /// Attribute-bomb guard: a tag with far more attributes than any real XLSX
    /// part uses must be rejected before calamine's checked attribute iteration
    /// (a duplicate-name scan over every attribute) ever sees it.
    fn attr_bomb_xml(count: usize) -> Vec<u8> {
        let mut attrs = String::new();
        for i in 0..count {
            attrs.push_str(&format!(" a{i}=\"x\""));
        }
        format!("<c{attrs}/>").into_bytes()
    }

    #[test]
    fn scan_rejects_attribute_bomb_in_worksheet() {
        let xml = attr_bomb_xml(MAX_ATTRS_PER_TAG + 1);
        let res = scan_xml_entry(Cursor::new(&xml[..]), false);
        assert!(
            res.is_err(),
            "a tag exceeding MAX_ATTRS_PER_TAG must be rejected"
        );
    }

    #[test]
    fn scan_accepts_tag_at_attribute_cap() {
        let xml = attr_bomb_xml(MAX_ATTRS_PER_TAG);
        let res = scan_xml_entry(Cursor::new(&xml[..]), false);
        assert!(res.is_ok(), "a tag exactly at the cap must be accepted");
    }

    /// The reader reserves room for a declared shared-string count before reading
    /// any strings, so a count past the cap is refused before that reservation.
    #[test]
    fn a_shared_string_count_past_the_cap_is_refused() {
        let declared = format!(
            r#"<sst xmlns="urn:s" count="1" uniqueCount="{}"/>"#,
            MAX_SHARED_STRINGS + 1
        );
        assert!(scan_xml_entry(Cursor::new(declared.as_bytes()), true).is_err());
        let small = br#"<sst xmlns="urn:s" count="1" uniqueCount="1"/>"#;
        assert!(scan_xml_entry(Cursor::new(&small[..]), true).is_ok());
    }

    /// `count` totals the references to shared strings, and 100,000 rows of eleven
    /// text columns already pass the cap by it. Only `uniqueCount` sizes the
    /// reader's reservation, so only it is capped.
    #[test]
    fn a_large_total_reference_count_is_accepted() {
        let declared = format!(
            r#"<sst xmlns="urn:s" count="{}" uniqueCount="1"/>"#,
            MAX_SHARED_STRINGS + 1
        );
        assert!(scan_xml_entry(Cursor::new(declared.as_bytes()), true).is_ok());
    }

    /// The reader finds the shared strings under any letter case, so a part named
    /// with other case is capped like the usual one.
    #[test]
    fn a_shared_strings_part_named_in_other_case_is_still_capped() {
        let declared = format!(
            r#"<sst xmlns="urn:s" count="1" uniqueCount="{}"/>"#,
            MAX_SHARED_STRINGS + 1
        );
        let sheet = br#"<worksheet><sheetData><c r="A1"/></sheetData></worksheet>"#;
        let zip = zip_with(&[
            ("xl/worksheets/sheet1.xml", sheet),
            ("xl/SharedStrings.xml", declared.as_bytes()),
        ]);
        assert!(precheck_xlsx(&zip).is_err());
    }

    /// The attribute-count guard must also cover non-worksheet XML parts
    /// (sharedStrings, styles, workbook.xml, …), since calamine parses all of
    /// them with the same vulnerable checked-attribute pattern.
    #[test]
    fn precheck_rejects_attribute_bomb_in_shared_strings() {
        let bomb = attr_bomb_xml(MAX_ATTRS_PER_TAG + 1);
        let sheet = br#"<worksheet><sheetData><c r="A1"/></sheetData></worksheet>"#;
        let zip = zip_with(&[
            ("xl/worksheets/sheet1.xml", sheet),
            ("xl/sharedStrings.xml", &bomb),
        ]);
        assert!(
            precheck_xlsx(&zip).is_err(),
            "an attribute bomb in a non-worksheet XML part must be rejected"
        );
    }

    /// A small, well-formed archive (worksheet + a non-worksheet entry exercising
    /// the zip-bomb sink branch) must pass the pre-scan.
    #[test]
    fn precheck_accepts_small_archive() {
        let sheet = br#"<worksheet><sheetData><c r="A1"/><c r="B2"/></sheetData></worksheet>"#;
        let shared = br#"<sst><si><t>hello</t></si></sst>"#;
        let zip = zip_with(&[
            ("xl/worksheets/sheet1.xml", sheet),
            ("xl/sharedStrings.xml", shared),
        ]);
        assert!(
            precheck_xlsx(&zip).is_ok(),
            "a small archive must be accepted"
        );
    }

    /// A workbook calamine opens: one sheet whose `<row>` elements are `rows`,
    /// over the shared-string table `shared`. `references` is the `count` the
    /// table declares, the total number of cells that name one of its strings.
    fn package(shared: &[&str], rows: &str, references: usize) -> Vec<u8> {
        package_with_sheet_at("worksheets/sheet1.xml", shared, rows, references)
    }

    /// [`package`] with its sheet stored at `target`, below `xl/`. The workbook says
    /// where its sheets are, and nothing holds that to a folder or a file name.
    fn package_with_sheet_at(
        target: &str,
        shared: &[&str],
        rows: &str,
        references: usize,
    ) -> Vec<u8> {
        let sheet = format!(
            r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>{rows}</sheetData></worksheet>"#
        );
        package_with_part_at(target, shared, &sheet, references)
    }

    /// [`package_with_sheet_at`] with `part` as the whole of the sheet's XML.
    fn package_with_part_at(
        target: &str,
        shared: &[&str],
        part: &str,
        references: usize,
    ) -> Vec<u8> {
        const MAIN: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
        const DOC: &str = "http://schemas.openxmlformats.org/officeDocument/2006";

        let content_types = r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>"#;
        let root_rels = format!(
            r#"<Relationships xmlns="{REL}"><Relationship Id="rId1" Type="{DOC}/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#
        );
        let workbook = format!(
            r#"<workbook xmlns="{MAIN}" xmlns:r="{DOC}/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#
        );
        let workbook_rels = format!(
            r#"<Relationships xmlns="{REL}"><Relationship Id="rId1" Type="{DOC}/relationships/worksheet" Target="{target}"/><Relationship Id="rId2" Type="{DOC}/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#
        );
        let strings: String = shared
            .iter()
            .map(|s| format!("<si><t>{s}</t></si>"))
            .collect();
        let shared_strings = format!(
            r#"<sst xmlns="{MAIN}" count="{references}" uniqueCount="{}">{strings}</sst>"#,
            shared.len()
        );

        zip_with(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("xl/workbook.xml", workbook.as_bytes()),
            ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
            ("xl/sharedStrings.xml", shared_strings.as_bytes()),
            (&format!("xl/{target}"), part.as_bytes()),
        ])
    }

    /// One column of text cells, each naming an entry of the shared-string table
    /// by index (`column[0]` is the header row).
    fn workbook(shared: &[&str], column: &[usize]) -> Vec<u8> {
        let rows: String = column
            .iter()
            .enumerate()
            .map(|(i, index)| {
                let r = i + 1;
                format!(r#"<row r="{r}"><c r="A{r}" t="s"><v>{index}</v></c></row>"#)
            })
            .collect();
        package(shared, &rows, column.len())
    }

    /// The A1-style letters of a 1-based column: 1 is `A`, 27 is `AA`.
    fn column_letters(mut column: usize) -> String {
        let mut letters = Vec::new();
        while column > 0 {
            column -= 1;
            letters.push(b'A' + (column % 26) as u8);
            column /= 26;
        }
        letters.reverse();
        String::from_utf8(letters).expect("ASCII letters")
    }

    /// A header row of `width` cells, all naming `shared[index]`, and no data
    /// rows at all. Linux-only like its one caller, so another platform's build
    /// of the tests has no unused function to fail `-D warnings`.
    #[cfg(target_os = "linux")]
    fn header_row_workbook(shared: &[&str], width: usize, index: usize) -> Vec<u8> {
        let cells: String = (1..=width)
            .map(|column| {
                format!(
                    r#"<c r="{}1" t="s"><v>{index}</v></c>"#,
                    column_letters(column)
                )
            })
            .collect();
        package(shared, &format!(r#"<row r="1">{cells}</row>"#), width)
    }

    /// Every way a workbook can put two cells far enough apart to ask for a range
    /// past the cap: ten million cells here, about 300 MB, from under 3 KB.
    ///
    /// 🚨 The size used to be worked out by a scan of our own, which had to agree
    /// with the reader about where a sheet is and where a cell is. In all of these
    /// but the first and the last it did not, and the reader allocated the range.
    /// What is held to the cap now is the position the reader itself gives.
    #[test]
    fn cells_too_far_apart_are_refused_however_they_are_written() {
        const HEADER: &str = r#"<row r="1"><c r="A1" t="s"><v>0</v></c></row>"#;
        let sheet = "worksheets/sheet1.xml";
        let plain = r#"<row r="625000"><c r="P625000" t="s"><v>0</v></c></row>"#;
        let implied = format!(
            r#"<row r="625000">{}</row>"#,
            r#"<c t="s"><v>0</v></c>"#.repeat(16)
        );
        let ways = [
            ("a plain reference", sheet, plain),
            ("a sheet in another folder", "data.xml", plain),
            (
                "a sheet with another extension",
                "worksheets/sheet1.dat",
                plain,
            ),
            (
                "a lower-case reference",
                sheet,
                r#"<row r="625000"><c r="p625000" t="s"><v>0</v></c></row>"#,
            ),
            ("cells placed by their row alone", sheet, &implied),
            (
                "a second reference under a prefix",
                sheet,
                r#"<row r="625000"><c r="P625000" x:r="A2" t="s"><v>0</v></c></row>"#,
            ),
            (
                "prefixed elements",
                sheet,
                r#"<x:row r="625000"><x:c r="P625000" t="s"><x:v>0</x:v></x:c></x:row>"#,
            ),
        ];

        let accepted: Vec<&str> = ways
            .iter()
            .filter(|(_, target, far)| {
                let rows = format!("{HEADER}{far}");
                let bytes = package_with_sheet_at(target, &["productName"], &rows, 2);
                assert!(bytes.len() < 3_000, "{} bytes", bytes.len());
                match parse_xlsx(&bytes) {
                    Err(ParseError::Csv(m)) if m.contains("oversized dense range") => false,
                    Err(other) => panic!("refused, but not for its size: {other:?}"),
                    Ok(_) => true,
                }
            })
            .map(|(way, ..)| *way)
            .collect();
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
    }

    /// What the cap counts is the block of cells that hold something, wherever on the
    /// sheet it stands: exactly five million are read and one row more is not.
    #[test]
    fn the_cap_is_on_the_block_that_holds_values() {
        let names = |rows: &str| {
            parse_xlsx(&package(&["productName", "Cotton Tee"], rows, 2)).map(|rows| {
                rows.iter()
                    .map(|r| r["productName"].clone())
                    .collect::<Vec<_>>()
            })
        };
        let data = r#"<row r="1"><c r="A1" t="s"><v>0</v></c></row>
            <row r="2"><c r="A2" t="s"><v>1</v></c></row>"#;

        // A format that reaches the last cell of the sheet, with no value in it.
        let styled = format!(r#"{data}<row r="1048576"><c r="XFD1048576" s="0"/></row>"#);
        assert_eq!(
            names(&styled).expect("two cells hold values"),
            ["Cotton Tee"]
        );

        let far_down = r#"<row r="1048575"><c r="XFD1048575" t="s"><v>0</v></c></row>
            <row r="1048576"><c r="XFD1048576" t="s"><v>1</v></c></row>"#;
        assert_eq!(names(far_down).expect("two adjacent cells"), ["Cotton Tee"]);

        let to_row =
            |last: u32| format!(r#"{data}<row r="{last}"><c r="P{last}" t="s"><v>1</v></c></row>"#);
        assert_eq!(16 * 312_500, MAX_DENSE_CELLS);
        assert_eq!(names(&to_row(312_500)).expect("at the cap"), ["Cotton Tee"]);
        assert!(names(&to_row(312_501)).is_err(), "one row past it");
    }

    /// A chart sheet listed first holds no cells, so there is nothing to import. That
    /// is an empty upload and not an unreadable one.
    #[test]
    fn a_chart_sheet_listed_first_leaves_no_rows_to_import() {
        let chart = r#"<chartsheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetViews/></chartsheet>"#;
        let bytes = package_with_part_at("chartsheets/sheet1.xml", &["productName"], chart, 0);

        let err = parse_xlsx(&bytes).expect_err("a chart sheet has no rows");

        assert!(matches!(err, ParseError::Empty), "{err:?}");
    }

    #[test]
    fn column_letters_follow_the_a1_scheme() {
        assert_eq!(column_letters(1), "A");
        assert_eq!(column_letters(26), "Z");
        assert_eq!(column_letters(27), "AA");
        assert_eq!(column_letters(16_384), "XFD");
    }

    /// A workbook of the size the import supports still parses: many rows naming
    /// a few shared strings, which is what a real catalogue export looks like.
    #[test]
    fn a_workbook_of_many_rows_naming_few_strings_still_parses() {
        const ROWS: usize = 20_000;
        let names: Vec<String> = (0..50).map(|i| format!("Product {i:02}")).collect();
        let mut shared: Vec<&str> = vec!["productName"];
        shared.extend(names.iter().map(String::as_str));
        let mut column = vec![0];
        column.extend((0..ROWS).map(|row| 1 + row % names.len()));
        let bytes = workbook(&shared, &column);

        let rows = parse_xlsx(&bytes).expect("a workbook of the supported size parses");

        assert_eq!(rows.len(), ROWS);
        assert_eq!(rows[0]["productName"], "Product 00");
        assert_eq!(rows[ROWS - 1]["productName"], "Product 49");
    }

    /// A workbook of the size the import supports still parses, text trimmed as
    /// before and a string shared by two cells read for each of them.
    #[test]
    fn an_ordinary_workbook_still_parses() {
        let bytes = workbook(
            &["productName", "Cotton Tee", "  Wool Hat  "],
            &[0, 1, 2, 1],
        );

        let rows = parse_xlsx(&bytes).expect("an ordinary workbook parses");

        let names: Vec<&str> = rows.iter().map(|r| r["productName"].as_str()).collect();
        assert_eq!(names, ["Cotton Tee", "Wool Hat", "Cotton Tee"]);
    }

    /// The process's peak resident memory, in KiB. `VmHWM` is a high-water mark,
    /// so a test sees growth past what the process had already reached: it can
    /// miss an allocation a sibling test made first, and cannot invent one. Each
    /// test runs in its own process under nextest, which is what `just test`
    /// uses.
    #[cfg(target_os = "linux")]
    fn peak_resident_kib() -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .expect("procfs is readable")
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())
            .expect("VmHWM is reported")
    }

    /// One shared string repeated down a column was copied into every cell before
    /// the retained-bytes budget was looked at: `worksheet_range` gives each cell
    /// its own `String`, and the whole range is built first. A workbook can pass
    /// every pre-scan check and still ask for gigabytes: 100,000 cells naming one
    /// 32 KiB string is about 3 GiB. This is the same shape at a size a test can
    /// afford, about 1 GiB if each cell is copied.
    ///
    /// What is asserted is the refusal, and that it was reached without the
    /// copies: the process grew by a fraction of what they would take.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_large_shared_string_repeated_down_a_column_is_refused_before_it_is_copied() {
        const CELLS: usize = 30_000;
        let big = "x".repeat(32 * 1024);
        let mut column = vec![0];
        column.extend(std::iter::repeat_n(1, CELLS));
        let bytes = workbook(&["productName", &big], &column);
        drop(big);

        let before = peak_resident_kib();
        let refused = parse_xlsx(&bytes).expect_err("past the retained-bytes budget");
        let grown_mib = peak_resident_kib().saturating_sub(before) / 1024;

        assert!(
            matches!(&refused, ParseError::Csv(m) if m.contains("exceeds")),
            "refused for the budget: {refused:?}"
        );
        assert!(
            grown_mib < 256,
            "refusing it took {grown_mib} MiB more than the process had used: the cells were \
             copied before the budget was checked"
        );
    }

    /// The header row is read before any data row, and was copied into `String`s
    /// before the budget was started, so a row of header cells naming one large
    /// shared string kept a copy of it for each cell. With no data rows the budget
    /// was never consulted at all. 16,000 cells is under the 16,384 columns a
    /// worksheet has, and about 500 MiB if each header is copied.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_header_row_naming_one_large_string_is_refused_before_it_is_copied() {
        const WIDTH: usize = 16_000;
        let big = "x".repeat(32 * 1024);
        let bytes = header_row_workbook(&[&big], WIDTH, 0);
        drop(big);

        let before = peak_resident_kib();
        let refused = parse_xlsx(&bytes).expect_err("past the retained-bytes budget");
        let grown_mib = peak_resident_kib().saturating_sub(before) / 1024;

        assert!(
            matches!(&refused, ParseError::Csv(m) if m.contains("exceeds")),
            "refused for the budget: {refused:?}"
        );
        assert!(
            grown_mib < 200,
            "refusing it took {grown_mib} MiB more than the process had used: the headers were \
             copied before the budget was checked"
        );
    }

    /// Calamine 0.39 keeps a cell error value it does not name as an error value
    /// rather than failing the sheet, so `#FOO!` reads as blank, as the named `#N/A`
    /// already did. Calamine 0.38 refused the whole sheet over it.
    #[test]
    fn an_error_value_calamine_does_not_name_reads_as_a_blank_cell() {
        let rows = r#"<row r="1"><c r="A1" t="s"><v>0</v></c></row>
            <row r="2"><c r="A2" t="s"><v>1</v></c></row>
            <row r="3"><c r="A3" t="e"><v>#N/A</v></c></row>
            <row r="4"><c r="A4" t="e"><v>#FOO!</v></c></row>"#;
        let bytes = package(&["productName", "Cotton Tee"], rows, 2);

        let parsed = parse_xlsx(&bytes).expect("an unnamed error value does not fail the sheet");

        let names: Vec<&str> = parsed.iter().map(|r| r["productName"].as_str()).collect();
        assert_eq!(names, ["Cotton Tee"]);
    }

    /// A workbook of one data sheet (`productName` over `Cotton Tee`) and one Excel 4.0
    /// macro sheet, listed first or second.
    fn workbook_with_macro_sheet(macro_first: bool) -> Vec<u8> {
        const MAIN: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
        const DOC: &str = "http://schemas.openxmlformats.org/officeDocument/2006";

        let sheets = if macro_first {
            r#"<sheet name="Macro1" sheetId="2" r:id="rId2"/><sheet name="Sheet1" sheetId="1" r:id="rId1"/>"#
        } else {
            r#"<sheet name="Sheet1" sheetId="1" r:id="rId1"/><sheet name="Macro1" sheetId="2" r:id="rId2"/>"#
        };
        let content_types = r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/></Types>"#;
        let root_rels = format!(
            r#"<Relationships xmlns="{REL}"><Relationship Id="rId1" Type="{DOC}/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#
        );
        let workbook = format!(
            r#"<workbook xmlns="{MAIN}" xmlns:r="{DOC}/relationships"><sheets>{sheets}</sheets></workbook>"#
        );
        let workbook_rels = format!(
            r#"<Relationships xmlns="{REL}"><Relationship Id="rId1" Type="{DOC}/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="{DOC}/relationships/xlMacrosheet" Target="macrosheets/sheet2.xml"/><Relationship Id="rId3" Type="{DOC}/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#
        );
        let shared_strings = format!(
            r#"<sst xmlns="{MAIN}" count="2" uniqueCount="2"><si><t>productName</t></si><si><t>Cotton Tee</t></si></sst>"#
        );
        let data_sheet = format!(
            r#"<worksheet xmlns="{MAIN}"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row><row r="2"><c r="A2" t="s"><v>1</v></c></row></sheetData></worksheet>"#
        );
        let macro_sheet = format!(
            r#"<worksheet xmlns="{MAIN}"><sheetData><row r="1"><c r="A1"><f>1+1</f></c></row></sheetData></worksheet>"#
        );

        zip_with(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("xl/workbook.xml", workbook.as_bytes()),
            ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
            ("xl/sharedStrings.xml", shared_strings.as_bytes()),
            ("xl/worksheets/sheet1.xml", data_sheet.as_bytes()),
            ("xl/macrosheets/sheet2.xml", macro_sheet.as_bytes()),
        ])
    }

    /// Calamine 0.39 opens a workbook that carries an Excel 4.0 macro sheet, where
    /// 0.38 refused the whole file. The import reads the first worksheet, so a macro
    /// sheet listed after the data sheet is passed over and the data imports.
    #[test]
    fn a_macro_sheet_after_the_data_sheet_does_not_stop_the_import() {
        let bytes = workbook_with_macro_sheet(false);

        let rows = parse_xlsx(&bytes).expect("the data sheet imports past the macro sheet");

        let names: Vec<&str> = rows.iter().map(|r| r["productName"].as_str()).collect();
        assert_eq!(names, ["Cotton Tee"]);
    }

    /// The import reads the first sheet, so a macro sheet listed first is the sheet it
    /// reads. A macro sheet has no cells the reader takes, so the upload has no rows
    /// and is refused as empty. The data sheet after it is not read in its place.
    #[test]
    fn a_macro_sheet_listed_first_leaves_no_rows_to_import() {
        let bytes = workbook_with_macro_sheet(true);

        let err = parse_xlsx(&bytes).expect_err("the first sheet is a macro sheet, so no rows");

        assert!(matches!(err, ParseError::Empty), "{err:?}");
    }

    /// The import builds the XLSX reader from an upload whose content type or file name
    /// says so, which a `.xls`, `.xlsb` or `.ods` upload can do. The XLSX reader is the
    /// only calamine reader the import constructs, so each of these is refused as not a
    /// workbook of that kind and never reaches a BIFF, BIFF12 or OpenDocument reader.
    #[test]
    fn xls_xlsb_and_ods_payloads_are_refused_as_not_xlsx() {
        // BIFF8 `.xls`: an OLE2 compound file, not a zip.
        let mut xls = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1".to_vec();
        xls.resize(512, 0);
        // OpenDocument `.ods`: a zip whose content is not an OOXML workbook.
        let ods = zip_with(&[
            (
                "mimetype",
                b"application/vnd.oasis.opendocument.spreadsheet",
            ),
            ("content.xml", b"<office:document-content/>"),
        ]);
        // `.xlsb`: an OPC package whose workbook part is binary BIFF12, not XML.
        let xlsb_root_rels = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.bin"/></Relationships>"#;
        let xlsb = zip_with(&[
            ("_rels/.rels", xlsb_root_rels.as_bytes()),
            ("xl/workbook.bin", b"\x8f\x01\x00\x00\x00\x00"),
        ]);

        for bytes in [&xls, &ods, &xlsb] {
            assert!(
                parse_xlsx(bytes).is_err(),
                "an upload that is not an XLSX workbook must be refused"
            );
        }
    }
}
