//! Excel export of the current Events grid (visible columns + matching rows).

use crate::grid_view::SerilogColumn;
use crate::model::LogEntry;
use rust_xlsxwriter::{Color, Format, FormatAlign, Workbook};
use std::path::Path;

const EXCEL_MAX_CHARS: usize = 32_767;

pub fn default_events_xlsx_name() -> String {
    format!(
        "serilog-events-{}.xlsx",
        chrono::Local::now().format("%Y%m%d-%H%M")
    )
}

pub fn write_events_xlsx(
    path: &Path,
    entries: &[LogEntry],
    indices: &[usize],
    columns: &[SerilogColumn],
) -> Result<(), String> {
    let mut workbook = Workbook::new();
    let worksheet = workbook.add_worksheet();
    worksheet
        .set_name("Events")
        .map_err(|e| format!("Could not name sheet: {e}"))?;

    let header = Format::new()
        .set_bold()
        .set_font_color(Color::White)
        .set_background_color(Color::RGB(0x1A1A1C))
        .set_align(FormatAlign::Left)
        .set_align(FormatAlign::VerticalCenter);
    let text = Format::new().set_align(FormatAlign::VerticalCenter);
    let number = Format::new()
        .set_align(FormatAlign::VerticalCenter)
        .set_num_format("0.###");
    let level_info = level_format(0x3B9EFF);
    let level_warn = level_format(0xFFC107);
    let level_err = level_format(0xFF6600);
    let level_fatal = level_format(0xFF1F1F);

    for (col, column) in columns.iter().enumerate() {
        worksheet
            .write_string_with_format(0, col as u16, column.label(), &header)
            .map_err(|e| format!("Could not write header: {e}"))?;
        let width = (column.width_px() as f64 / 7.0).clamp(10.0, 60.0);
        worksheet
            .set_column_width(col as u16, width)
            .map_err(|e| format!("Could not set column width: {e}"))?;
    }
    worksheet
        .set_row_height(0, 20)
        .map_err(|e| format!("Could not set header height: {e}"))?;
    worksheet
        .set_freeze_panes(1, 0)
        .map_err(|e| format!("Could not freeze header: {e}"))?;

    for (row_idx, &entry_idx) in indices.iter().enumerate() {
        let Some(entry) = entries.get(entry_idx) else {
            continue;
        };
        let excel_row = (row_idx + 1) as u32;
        for (col, column) in columns.iter().enumerate() {
            let mut value = column.cell_value(entry);
            if crate::prefs::load_ui_prefs().redact_secrets {
                value = crate::redact::redact_text(&value);
            }
            let excel_col = col as u16;
            if is_numeric_column(column) {
                if let Ok(n) = value.trim().parse::<f64>() {
                    worksheet
                        .write_number_with_format(excel_row, excel_col, n, &number)
                        .map_err(|e| format!("Could not write number: {e}"))?;
                    continue;
                }
            }
            let clipped = clip_excel(&value);
            if matches!(column, SerilogColumn::Level) {
                let fmt = match entry.level.as_str() {
                    "Warning" => &level_warn,
                    "Error" => &level_err,
                    "Fatal" => &level_fatal,
                    "Information" => &level_info,
                    _ => &text,
                };
                worksheet
                    .write_string_with_format(excel_row, excel_col, &clipped, fmt)
                    .map_err(|e| format!("Could not write level: {e}"))?;
            } else {
                worksheet
                    .write_string_with_format(excel_row, excel_col, &clipped, &text)
                    .map_err(|e| format!("Could not write cell: {e}"))?;
            }
        }
    }

    if !columns.is_empty() {
        let last_row = indices.len() as u32;
        let last_col = (columns.len() - 1) as u16;
        worksheet
            .autofilter(0, 0, last_row, last_col)
            .map_err(|e| format!("Could not add autofilter: {e}"))?;
    }

    workbook
        .save(path)
        .map_err(|e| format!("Could not save Excel file: {e}"))?;
    Ok(())
}

fn level_format(rgb: u32) -> Format {
    Format::new()
        .set_bold()
        .set_font_color(Color::RGB(rgb))
        .set_align(FormatAlign::VerticalCenter)
}

fn is_numeric_column(column: &SerilogColumn) -> bool {
    matches!(
        column,
        SerilogColumn::Property(name)
            if matches!(
                name.as_str(),
                "StatusCode"
                    | "Elapsed"
                    | "ElapsedMilliseconds"
                    | "ElapsedMs"
                    | "EdgeResponseStatus"
                    | "EdgeStatus"
                    | "OriginResponseStatus"
                    | "OriginStatus"
            )
    )
}

fn clip_excel(value: &str) -> String {
    if value.chars().count() <= EXCEL_MAX_CHARS {
        value.to_string()
    } else {
        value.chars().take(EXCEL_MAX_CHARS).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::LogLevel;
    use crate::parse::parse_ndjson;
    use std::path::Path;

    #[test]
    fn events_xlsx_writes_header_and_rows() {
        let line = r#"{"Timestamp":"2026-12-15T12:00:00Z","Level":"Error","MessageTemplate":"HTTP {RequestMethod} {RequestPath} responded {StatusCode}","Properties":{"RequestMethod":"POST","RequestPath":"/Auth/Account/Login","StatusCode":400,"Elapsed":12.5}}"#;
        let parsed = parse_ndjson(line, Path::new("test.json"), 0);
        let columns = vec![
            SerilogColumn::Timestamp,
            SerilogColumn::Level,
            SerilogColumn::Message,
            SerilogColumn::Property("StatusCode".into()),
            SerilogColumn::Property("Elapsed".into()),
        ];
        let path = std::env::temp_dir().join("serilog-events-export-test.xlsx");
        write_events_xlsx(&path, &parsed.entries, &[0], &columns).expect("xlsx write");
        let bytes = std::fs::read(&path).expect("read xlsx");
        assert!(bytes.starts_with(b"PK"), "xlsx is a zip archive");
        let _ = std::fs::remove_file(&path);
        assert_eq!(parsed.entries[0].level, LogLevel::Error);
    }
}
