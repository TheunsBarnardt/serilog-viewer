//! Incident report (PDF) and affected list (Excel). Records are masked unless full IDs are asked for.

use crate::attack_map::{build, column_x, curve, short_title, AttackMap, MapFilter, Outcome, BOX_H, BOX_W};
use crate::evidence::mask_record;
use crate::export_pdf::{
    assemble_pdf, fill_rect, stroke_line, text, text_width, Layout, CONTENT_BOTTOM, MARGIN, PAGE_H,
    PAGE_W,
};
use crate::format::clock;
use crate::investigate::{source_name, Affected, Impact, Incident, ACROSS_SOURCES};
use crate::investigate_view::{limits, Analysis};
use crate::marks::Marks;
use crate::ui::format_count;
use rust_xlsxwriter::{Color, Format, Workbook, XlsxError};
use std::collections::BTreeSet;
use std::path::Path;

/// More rows than this belong in the Excel list.
const PDF_ROWS: usize = 150;
const PDF_FINDINGS: usize = 60;

pub struct IncidentReport {
    pub analysis: Analysis,
    pub incident: Incident,
    pub marks: Marks,
    pub files: Vec<String>,
    pub full_ids: bool,
    pub tz: i32,
}

impl IncidentReport {
    fn time(&self, ms: i64) -> String {
        clock(ms, self.tz, true)
    }

    /// `2026-01-05 05:25:00`, which sorts correctly in Excel.
    fn stamp(&self, ms: i64) -> String {
        chrono::DateTime::from_timestamp_millis(ms)
            .map(|t| (t + chrono::Duration::minutes(i64::from(self.tz))).format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_default()
    }

    fn record(&self, a: &Affected) -> String {
        if self.full_ids { a.record.value.clone() } else { mask_record(&a.record) }
    }

    fn source(&self, label: &str) -> String {
        source_name(label, !self.full_ids)
    }

    fn affected(&self, impact: Impact) -> Vec<&Affected> {
        self.incident
            .affected
            .iter()
            .filter(|a| a.impact == impact && !self.marks.is_excluded(&a.key))
            .collect()
    }

    fn review(&self, key: &str) -> String {
        let mark = self.marks.get(key);
        let verdict = mark.verdict.map(|v| v.label()).unwrap_or("");
        [verdict, &mark.note].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(": ")
    }

    fn masking_note(&self) -> &'static str {
        if self.full_ids {
            "This file holds full client numbers, account IDs and email addresses. Store it safely."
        } else {
            "Client numbers, account IDs and email addresses are masked."
        }
    }
}

// ---- PDF ----

const INK: (f32, f32, f32) = (0.14, 0.14, 0.16);
const MUTED: (f32, f32, f32) = (0.40, 0.40, 0.43);

pub fn write_incident_pdf(path: &Path, report: &IncidentReport) -> Result<(), String> {
    let pages = draw(report);
    let mut doc = assemble_pdf(&pages.pages, "Serilog Analyzer - Incident report")?;
    doc.save(path).map_err(|e| format!("Could not save PDF: {e}"))?;
    Ok(())
}

fn draw(r: &IncidentReport) -> Layout {
    let mut p = Layout::new("Incident report");
    let i = &r.incident;
    let calls = &r.analysis.inv.calls;
    text(&mut p.buf, MARGIN, p.y, "F2", 18.0, "Incident report", (0.08, 0.08, 0.09));
    p.y -= 18.0;
    p.muted_line(&format!(
        "Written {}. Times are UTC{:+}.",
        r.stamp(chrono::Utc::now().timestamp_millis()),
        r.tz / 60
    ));
    p.wrapped_text(r.masking_note(), "F1", 9.0, MUTED);
    p.wrapped_text(&format!("Logs: {}", r.files.join(", ")), "F1", 9.0, MUTED);
    if let Some(edge) = &r.analysis.edge {
        p.wrapped_text(&format!("Client addresses from: {}", edge.file_name), "F1", 9.0, MUTED);
    }

    p.heading("Summary");
    let n = |impact| format_count(r.affected(impact).len());
    p.draw_kpi_row(&[
        ("Changed", n(Impact::Changed), rgb(Outcome::Changed)),
        ("Likely exposed", n(Impact::Exposed), rgb(Outcome::Exposed)),
        ("Possible", n(Impact::Possible), rgb(Outcome::Source)),
        ("Attempted only", n(Impact::Attempted), rgb(Outcome::Rejected)),
        ("Sources", format_count(i.sources.len()), rgb(Outcome::Source)),
    ]);
    let mut lines = vec![
        format!("First suspicious call: {}", r.stamp(i.first_ms)),
        format!("Last activity: {}", r.stamp(i.last_ms)),
    ];
    if let Some(c) = i.way_in.map(|c| &calls[c]) {
        lines.insert(1, format!(
            "Likely way in: {} {} at {} ({}, answered {})",
            c.method, c.route, r.stamp(c.time_ms), c.attack.unwrap_or("first success"), c.status
        ));
    }
    p.y -= 8.0;
    for line in lines {
        p.wrapped_text(&line, "F1", 10.0, INK);
    }

    p.heading("What these logs cannot show");
    for line in limits(i, r.analysis.inv.matched) {
        p.wrapped_text(&format!("- {line}"), "F1", 9.0, INK);
    }

    let map = build(&r.analysis.inv, i, &MapFilter::default(), &BTreeSet::new(), !r.full_ids);
    p.landscape_page(draw_map(r, &map));

    p.heading("What the attacker did, in order");
    let mut boxes: Vec<_> = map.boxes.iter().filter(|b| b.stage.is_some()).collect();
    boxes.sort_by_key(|b| b.order);
    let rows = boxes
        .iter()
        .map(|b| vec![r.time(b.first_ms), map.headers[b.column].clone(), b.title.clone(), format_count(b.calls.len()), b.results.clone()])
        .collect();
    table(&mut p, &[("First call", 82.0), ("Step", 72.0), ("Endpoint", 218.0), ("Calls", 40.0), ("Results", 103.0)], rows);

    p.heading("Findings");
    for f in i.findings.iter().take(PDF_FINDINGS) {
        p.ensure(40.0);
        let source = match i.sources.iter().find(|s| s.key == f.source) {
            Some(s) => r.source(&s.label),
            None if f.source == ACROSS_SOURCES => "several sources together".into(),
            None => String::new(),
        };
        p.wrapped_text(&format!("{} - {} ({source})", r.time(f.first_ms), f.title), "F2", 9.0, INK);
        p.wrapped_text(&f.detail, "F1", 8.5, INK);
        let review = r.review(&f.key);
        if !review.is_empty() {
            p.wrapped_text(&format!("Review: {review}"), "F1", 8.5, MUTED);
        }
        p.y -= 4.0;
    }
    if i.findings.len() > PDF_FINDINGS {
        p.muted_line(&format!("{} more findings are in the app.", format_count(i.findings.len() - PDF_FINDINGS)));
    }

    for impact in Impact::ALL {
        let rows = r.affected(impact);
        if rows.is_empty() {
            continue;
        }
        p.heading(&format!("{} ({})", impact.label(), format_count(rows.len())));
        p.wrapped_text(&format!("{}.", impact.meaning()), "F1", 9.0, MUTED);
        p.y -= 6.0;
        let cells = rows
            .iter()
            .take(PDF_ROWS)
            .map(|a| vec![
                a.record.kind.label().to_string(),
                r.record(a),
                a.routes[0].clone(),
                format_count(a.calls.len()),
                r.time(a.first_ms),
                r.marks.verdict(&a.key).map(|v| v.label().to_string()).unwrap_or_default(),
            ])
            .collect();
        table(&mut p, &[("Kind", 78.0), ("Record", 108.0), ("Where", 140.0), ("Calls", 34.0), ("First", 80.0), ("Review", 75.0)], cells);
        if rows.len() > PDF_ROWS {
            p.muted_line(&format!("{} more are in the Excel list.", format_count(rows.len() - PDF_ROWS)));
        }
        // Notes can be long, so they go below the table.
        for a in rows.iter().take(PDF_ROWS) {
            let note = r.marks.get(&a.key).note;
            if !note.is_empty() {
                p.wrapped_text(&format!("Note on {} {}: {note}", a.record.kind.label().to_lowercase(), r.record(a)), "F1", 8.5, INK);
            }
        }
    }

    p.heading("Sources");
    let rows = i
        .sources
        .iter()
        .take(PDF_ROWS)
        .map(|s| vec![r.source(&s.label), format_count(s.calls.len()), r.time(s.first_ms), r.time(s.last_ms), r.review(&s.key)])
        .collect();
    table(&mut p, &[("Source", 230.0), ("Calls", 40.0), ("First", 85.0), ("Last", 85.0), ("Review", 75.0)], rows);
    if i.sources.len() > PDF_ROWS {
        p.muted_line(&format!("{} more sources are in the Excel list.", format_count(i.sources.len() - PDF_ROWS)));
    }
    if !i.addresses.is_empty() {
        p.heading("Client addresses, from Cloudflare");
        let rows = i
            .addresses
            .iter()
            .take(PDF_ROWS)
            .map(|a| vec![a.ip.clone(), a.country.clone(), format_count(a.calls.len()), r.time(a.first_ms), r.time(a.last_ms), r.review(&a.key())])
            .collect();
        table(&mut p, &[("Address", 170.0), ("Country", 60.0), ("Calls", 40.0), ("First", 85.0), ("Last", 85.0), ("Review", 75.0)], rows);
        if i.addresses.len() > PDF_ROWS {
            p.muted_line(&format!("{} more addresses are in the Excel list.", format_count(i.addresses.len() - PDF_ROWS)));
        }
    }
    p.finish_page();
    p
}

fn table(p: &mut Layout, columns: &[(&str, f32)], rows: Vec<Vec<String>>) {
    const SIZE: f32 = 8.0;
    let header = |p: &mut Layout| {
        p.ensure(36.0);
        fill_rect(&mut p.buf, MARGIN, p.y - 5.0, PAGE_W - MARGIN * 2.0, 16.0, (0.12, 0.12, 0.13));
        let mut x = MARGIN + 4.0;
        for (name, width) in columns {
            text(&mut p.buf, x, p.y, "F2", SIZE, name, (1.0, 1.0, 1.0));
            x += width;
        }
        p.y -= 17.0;
    };
    header(p);
    for (n, row) in rows.iter().enumerate() {
        if p.y - 14.0 < CONTENT_BOTTOM {
            p.finish_page();
            p.start_page();
            header(p);
        }
        if n % 2 == 1 {
            fill_rect(&mut p.buf, MARGIN, p.y - 4.0, PAGE_W - MARGIN * 2.0, 14.0, (0.96, 0.96, 0.97));
        }
        let mut x = MARGIN + 4.0;
        for (cell, (_, width)) in row.iter().zip(columns) {
            let fits = ((width - 6.0) / text_width("x", SIZE, false)) as usize;
            text(&mut p.buf, x, p.y, "F1", SIZE, &short_title(cell, fits.max(4)), INK);
            x += width;
        }
        p.y -= 14.0;
    }
    p.y -= 6.0;
}

fn rgb(outcome: Outcome) -> (f32, f32, f32) {
    match outcome {
        Outcome::Source => (0.45, 0.47, 0.52),
        Outcome::Rejected => (0.62, 0.63, 0.66),
        Outcome::Succeeded => (0.15, 0.50, 0.85),
        Outcome::Changed => (0.85, 0.20, 0.20),
        Outcome::Exposed => (0.90, 0.60, 0.05),
    }
}

/// The attack map as shapes on one landscape page.
fn draw_map(r: &IncidentReport, map: &AttackMap) -> Vec<u8> {
    let (page_w, page_h) = (PAGE_H, PAGE_W);
    let mut buf = Vec::new();
    text(&mut buf, MARGIN, page_h - 40.0, "F2", 15.0, "Attack map", INK);
    text(&mut buf, MARGIN, page_h - 55.0, "F1", 9.0, "Left to right in time order. Solid lines are shown by the logs, dashed lines are inferred.", MUTED);
    let mut x = MARGIN;
    for outcome in Outcome::ALL {
        fill_rect(&mut buf, x, 52.0, 8.0, 8.0, rgb(outcome));
        text(&mut buf, x + 12.0, 52.0, "F1", 8.0, outcome.label(), MUTED);
        x += 24.0 + text_width(outcome.label(), 8.0, false);
    }
    if map.boxes.is_empty() {
        return buf;
    }
    let (room_w, room_h) = (page_w - MARGIN * 2.0, page_h - 150.0);
    let k = (room_w / map.width as f32).min(room_h / map.height as f32).min(1.0);
    let top = page_h - 80.0;
    let at = |(x, y): (f64, f64)| (MARGIN + x as f32 * k, top - y as f32 * k);
    for (n, header) in map.headers.iter().enumerate() {
        let (x, y) = at((column_x(n), 10.0));
        text(&mut buf, x, y, "F2", 12.0 * k, header, INK);
    }
    for link in &map.links {
        let [a, b, c, d] = curve(&map.boxes[link.from], &map.boxes[link.to]).map(at);
        let dash = if link.proven { "[] 0 d" } else { "[3 2] 0 d" };
        buf.extend_from_slice(
            format!(
                "0.55 0.56 0.60 RG 0.7 w {dash}\n{:.2} {:.2} m {:.2} {:.2} {:.2} {:.2} {:.2} {:.2} c S\n[] 0 d\n",
                a.0, a.1, b.0, b.1, c.0, c.1, d.0, d.1
            )
            .as_bytes(),
        );
        // Arrow head.
        buf.extend_from_slice(
            format!(
                "0.55 0.56 0.60 rg {:.2} {:.2} m {:.2} {:.2} l {:.2} {:.2} l f\n",
                d.0 + 5.0 * k, d.1, d.0 - 2.0 * k, d.1 + 3.5 * k, d.0 - 2.0 * k, d.1 - 3.5 * k
            )
            .as_bytes(),
        );
    }
    let (w, h) = (BOX_W as f32 * k, BOX_H as f32 * k);
    for b in &map.boxes {
        let (x, y) = at((b.x, b.y));
        fill_rect(&mut buf, x, y - h, w, h, (0.97, 0.97, 0.98));
        fill_rect(&mut buf, x, y - h, 3.0 * k, h, rgb(b.outcome));
        for (x1, y1, x2, y2) in [(x, y, x + w, y), (x, y - h, x + w, y - h), (x + w, y, x + w, y - h), (x, y, x, y - h)] {
            stroke_line(&mut buf, x1, y1, x2, y2, (0.80, 0.80, 0.83));
        }
        let left = x + 12.0 * k;
        text(&mut buf, left, y - 22.0 * k, "F2", 11.5 * k, &short_title(&b.title, 29), INK);
        let noun = if b.calls.len() == 1 { "call" } else { "calls" };
        let when = format!("{} {noun}, from {}", format_count(b.calls.len()), r.time(b.first_ms));
        text(&mut buf, left, y - 41.0 * k, "F1", 10.5 * k, &when, MUTED);
        text(&mut buf, left, y - 58.0 * k, "F1", 10.5 * k, &b.results, MUTED);
    }
    buf
}

// ---- Excel ----

pub fn write_affected_xlsx(path: &Path, report: &IncidentReport) -> Result<(), String> {
    build_workbook(report)
        .and_then(|mut book| book.save(path))
        .map_err(|e| format!("Could not save Excel file: {e}"))
}

fn build_workbook(r: &IncidentReport) -> Result<Workbook, XlsxError> {
    let mut book = Workbook::new();
    let head = Format::new().set_bold().set_font_color(Color::White).set_background_color(Color::RGB(0x1A1A1C));
    let bold = Format::new().set_bold();

    let sheet = book.add_worksheet();
    sheet.set_name("Affected")?;
    let columns = [
        ("Impact", 16.0), ("Kind", 18.0), ("Record", 40.0), ("Calls", 8.0), ("First", 18.0), ("Last", 18.0),
        ("Endpoints", 60.0), ("Sources", 40.0), ("Review", 14.0), ("Note", 40.0),
    ];
    for (c, (name, width)) in columns.iter().enumerate() {
        sheet.write_string_with_format(0, c as u16, *name, &head)?;
        sheet.set_column_width(c as u16, *width)?;
    }
    sheet.set_freeze_panes(1, 0)?;
    let mut row = 0;
    for impact in Impact::ALL {
        for a in r.affected(impact) {
            row += 1;
            let mark = r.marks.get(&a.key);
            let sources: Vec<String> = a.sources.iter().map(|s| r.source(s)).collect();
            let cells = [
                impact.label().to_string(),
                a.record.kind.label().to_string(),
                r.record(a),
                String::new(),
                r.stamp(a.first_ms),
                r.stamp(a.last_ms),
                a.routes.join(", "),
                sources.join(", "),
                mark.verdict.map(|v| v.label().to_string()).unwrap_or_default(),
                mark.note,
            ];
            for (c, cell) in cells.iter().enumerate().filter(|(_, c)| !c.is_empty()) {
                // Excel cells hold at most 32,767 characters.
                sheet.write_string(row, c as u16, cell.chars().take(32_000).collect::<String>())?;
            }
            sheet.write_number(row, 3, a.calls.len() as f64)?;
        }
    }
    sheet.autofilter(0, 0, row, columns.len() as u16 - 1)?;

    let sheet = book.add_worksheet();
    sheet.set_name("Sources")?;
    let columns = [("Source", 40.0), ("Score", 8.0), ("Calls", 8.0), ("First", 18.0), ("Last", 18.0), ("Review", 40.0)];
    for (c, (name, width)) in columns.iter().enumerate() {
        sheet.write_string_with_format(0, c as u16, *name, &head)?;
        sheet.set_column_width(c as u16, *width)?;
    }
    sheet.set_freeze_panes(1, 0)?;
    for (n, s) in r.incident.sources.iter().enumerate() {
        let row = n as u32 + 1;
        sheet.write_string(row, 0, r.source(&s.label))?;
        sheet.write_number(row, 1, f64::from(s.score))?;
        sheet.write_number(row, 2, s.calls.len() as f64)?;
        sheet.write_string(row, 3, r.stamp(s.first_ms))?;
        sheet.write_string(row, 4, r.stamp(s.last_ms))?;
        sheet.write_string(row, 5, r.review(&s.key))?;
    }

    if !r.incident.addresses.is_empty() {
        let sheet = book.add_worksheet();
        sheet.set_name("Addresses")?;
        let columns = [("Address", 40.0), ("Country", 12.0), ("Calls", 8.0), ("Exact matches", 14.0), ("First", 18.0), ("Last", 18.0), ("Days seen before", 16.0), ("Review", 40.0)];
        for (c, (name, width)) in columns.iter().enumerate() {
            sheet.write_string_with_format(0, c as u16, *name, &head)?;
            sheet.set_column_width(c as u16, *width)?;
        }
        sheet.set_freeze_panes(1, 0)?;
        for (n, a) in r.incident.addresses.iter().enumerate() {
            let row = n as u32 + 1;
            sheet.write_string(row, 0, &a.ip)?;
            sheet.write_string(row, 1, &a.country)?;
            sheet.write_number(row, 2, a.calls.len() as f64)?;
            sheet.write_number(row, 3, a.exact as f64)?;
            sheet.write_string(row, 4, r.stamp(a.first_ms))?;
            sheet.write_string(row, 5, r.stamp(a.last_ms))?;
            sheet.write_number(row, 6, a.known_days as f64)?;
            sheet.write_string(row, 7, r.review(&a.key()))?;
        }
    }

    let sheet = book.add_worksheet();
    sheet.set_name("About")?;
    sheet.set_column_width(0, 20)?;
    sheet.set_column_width(1, 110)?;
    let mut lines = vec![("Privacy".to_string(), r.masking_note().to_string())];
    lines.push(("Logs".into(), r.files.join(", ")));
    lines.push(("Times".into(), format!("UTC{:+}", r.tz / 60)));
    lines.extend(Impact::ALL.map(|i| (i.label().to_string(), format!("{}.", i.meaning()))));
    lines.extend(limits(&r.incident, r.analysis.inv.matched).into_iter().map(|l| ("Not in the logs".to_string(), l)));
    for (n, (name, value)) in lines.iter().enumerate() {
        sheet.write_string_with_format(n as u32, 0, name, &bold)?;
        sheet.write_string(n as u32, 1, value)?;
    }
    Ok(book)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigate::tests::attack_log;
    use crate::marks::Verdict;
    use calamine::{open_workbook_auto, Reader};
    use std::sync::Arc;

    fn report(full_ids: bool) -> IncidentReport {
        let analysis = Analysis::run(Arc::new(attack_log(Some("203.0.113.5"))), None);
        let mut marks = Marks::default();
        marks.set_verdict("record:Client:c4", Some(Verdict::Legitimate));
        marks.set_note("record:User:u-9", "Checked with support");
        IncidentReport { incident: analysis.inv.reviewed(&marks), analysis, marks, files: vec!["made-up.json".into()], full_ids, tz: 120 }
    }

    fn cells(r: &IncidentReport, name: &str) -> Vec<Vec<String>> {
        let path = std::env::temp_dir().join(format!("affected-{name}-{}.xlsx", std::process::id()));
        write_affected_xlsx(&path, r).unwrap();
        let mut book = open_workbook_auto(&path).unwrap();
        let rows = book.worksheet_range("Affected").unwrap().rows().map(|r| r.iter().map(|c| c.to_string()).collect()).collect();
        let _ = std::fs::remove_file(&path);
        rows
    }

    #[test]
    fn excel_is_masked_by_default_and_leaves_out_what_was_set_aside() {
        let masked = cells(&report(false), "masked");
        assert_eq!(masked[1][0], "Changed");
        assert_eq!(masked[1][9], "Checked with support");
        assert!(masked.iter().all(|r| r[2] != "u-9" && r[2] != "broken"));
        let full = cells(&report(true), "full");
        let records: Vec<&str> = full.iter().map(|r| r[2].as_str()).collect();
        assert!(records.contains(&"u-9") && records.contains(&"c3"));
        assert!(!records.contains(&"c4"), "marked legitimate");
    }

    #[test]
    fn pdf_has_a_landscape_map_and_masks_records() {
        let pages = draw(&report(false));
        let mut doc = assemble_pdf(&pages.pages, "t").unwrap();
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).unwrap();
        assert!(bytes.starts_with(b"%PDF"));
        let all = doc.extract_text(&(1..=doc.get_pages().len() as u32).collect::<Vec<_>>()).unwrap();
        for expected in ["Attack map", "Likely way in", "Findings", "Checked with support"] {
            assert!(all.contains(expected), "{expected} missing");
        }
        assert!(!all.contains("u-9"));
        let wide = doc.get_pages().values().filter(|id| {
            let page = doc.get_dictionary(**id).unwrap();
            let size = page.get(b"MediaBox").unwrap().as_array().unwrap();
            size[2].as_float().unwrap() > size[3].as_float().unwrap()
        }).count();
        assert_eq!(wide, 1);
    }

    #[test]
    fn an_empty_incident_still_exports() {
        let mut r = report(false);
        r.incident = Incident::default();
        assert!(!draw(&r).pages.is_empty());
        assert_eq!(cells(&r, "empty").len(), 1);
    }
}
