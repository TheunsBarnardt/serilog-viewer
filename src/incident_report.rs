//! Incident report (PDF) and affected list (Excel). Records are masked unless full IDs are asked for.

use crate::advice::to_fix;
use crate::attack_map::{
    build, build_full, column_x, curve, AttackMap, MapFilter, Outcome, BOX_H, BOX_W,
};
use crate::evidence::{mask_record, mask_tail, IpLink};
use crate::export_pdf::{
    assemble_pdf, fill_rect, stroke_line, text, text_width, wrap_text, Layout, CONTENT_BOTTOM,
    MARGIN, PAGE_H, PAGE_W,
};
use crate::format::clock;
use crate::investigate::{source_name, Affected, Finding, Impact, Incident, ACROSS_SOURCES};
use crate::investigate_view::{limits, Analysis};
use crate::marks::Marks;
use crate::model::LogEntry;
use crate::ui::format_count;
use rust_xlsxwriter::{Color, Format, Workbook, XlsxError};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

/// `incident-report-20261218.pdf` for one day, or a from-to range when the logs span days.
pub fn default_incident_file_name(stem: &str, ext: &str, entries: &[LogEntry], tz: i32) -> String {
    format!("{stem}-{}.{ext}", report_date_stamp(entries, tz))
}

fn report_date_stamp(entries: &[LogEntry], tz: i32) -> String {
    let mut first = None::<chrono::NaiveDate>;
    let mut last = None::<chrono::NaiveDate>;
    for entry in entries {
        let Some(ts) = entry.timestamp else { continue };
        let local = ts.with_timezone(&chrono::Utc) + chrono::Duration::minutes(i64::from(tz));
        let day = local.date_naive();
        first = Some(first.map_or(day, |d| d.min(day)));
        last = Some(last.map_or(day, |d| d.max(day)));
    }
    match (first, last) {
        (Some(start), Some(end)) if start == end => start.format("%Y%m%d").to_string(),
        (Some(start), Some(end)) => format!("{}-{}", start.format("%Y%m%d"), end.format("%Y%m%d")),
        _ => {
            let today = chrono::Local::now().date_naive();
            crate::prefs::load_log_setup()
                .selected_day(today)
                .format("%Y%m%d")
                .to_string()
        }
    }
}

/// More rows than this belong in the Excel list.
const PDF_ROWS: usize = 400;
const PDF_FINDINGS: usize = 200;
const PDF_STEP_CALLS: usize = 40;
const MAP_TOP: f32 = 80.0;
const MAP_BOTTOM: f32 = 72.0;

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
            .map(|t| {
                (t + chrono::Duration::minutes(i64::from(self.tz)))
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string()
            })
            .unwrap_or_default()
    }

    fn record(&self, a: &Affected) -> String {
        if self.full_ids {
            a.record.value.clone()
        } else {
            mask_record(&a.record)
        }
    }

    /// What was found and, for a change, who did it.
    fn explain(&self, f: &Finding) -> String {
        let by = self.analysis.inv.done_by(f, !self.full_ids);
        [Some(f.detail.clone()), by]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ")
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
        [verdict, &mark.note]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(": ")
    }

    fn masking_note(&self) -> &'static str {
        if self.full_ids {
            "This file holds full client numbers, account IDs and email addresses. Store it safely."
        } else {
            "Client numbers, account IDs and email addresses are masked."
        }
    }

    fn who(&self, call: usize) -> String {
        let c = &self.analysis.inv.calls[call];
        match &c.ip {
            IpLink::Unknown => c
                .user
                .as_ref()
                .map(|u| {
                    format!(
                        "User {}",
                        if self.full_ids {
                            u.clone()
                        } else {
                            mask_tail(u)
                        }
                    )
                })
                .unwrap_or_else(|| "Address not logged".into()),
            IpLink::Ambiguous(ips) => format!("One of {} addresses", ips.len()),
            link => format!("{} ({})", link.ip().unwrap_or(""), link.label()),
        }
    }

    fn signs(&self, key: &str) -> String {
        let titles: BTreeSet<&str> = self
            .analysis
            .inv
            .findings
            .iter()
            .filter(|f| f.source == key)
            .map(|f| f.title.as_str())
            .collect();
        titles.into_iter().collect::<Vec<_>>().join(", ")
    }

    fn source_label(&self, key: &str) -> String {
        match self.incident.sources.iter().find(|s| s.key == key) {
            Some(s) => self.source(&s.label),
            None if key == ACROSS_SOURCES => "several sources together".into(),
            None => String::new(),
        }
    }
}

// ---- PDF ----

const INK: (f32, f32, f32) = (0.14, 0.14, 0.16);
const MUTED: (f32, f32, f32) = (0.40, 0.40, 0.43);

pub fn write_incident_pdf(path: &Path, report: &IncidentReport) -> Result<(), String> {
    let pages = draw(report);
    let mut doc = assemble_pdf(&pages.pages, "Serilog Analyzer - Incident report")?;
    doc.save(path)
        .map_err(|e| format!("Could not save PDF: {e}"))?;
    Ok(())
}

fn draw(r: &IncidentReport) -> Layout {
    let mut p = Layout::new("Incident report");
    let i = &r.incident;
    let calls = &r.analysis.inv.calls;
    text(
        &mut p.buf,
        MARGIN,
        p.y,
        "F2",
        18.0,
        "Incident report",
        (0.08, 0.08, 0.09),
    );
    p.y -= 18.0;
    p.muted_line(&format!(
        "Written {}. Times are UTC{:+}.",
        r.stamp(chrono::Utc::now().timestamp_millis()),
        r.tz / 60
    ));
    p.wrapped_text(r.masking_note(), "F1", 9.0, MUTED);
    p.wrapped_text(
        &format!(
            "{} calls checked in {} Serilog events.",
            format_count(calls.len()),
            format_count(r.analysis.entries.len())
        ),
        "F1",
        9.0,
        MUTED,
    );
    p.wrapped_text(&format!("Logs: {}", r.files.join(", ")), "F1", 9.0, MUTED);
    if let Some(edge) = &r.analysis.edge {
        p.wrapped_text(
            &format!("Client addresses from: {}", edge.file_name),
            "F1",
            9.0,
            MUTED,
        );
    }

    let overview = build(
        &r.analysis.inv,
        i,
        &MapFilter::default(),
        &BTreeSet::new(),
        !r.full_ids,
    );
    let map = build_full(&r.analysis.inv, i, !r.full_ids);
    let map_steps = map.boxes.iter().filter(|b| b.stage.is_some()).count();
    if !i.sources.is_empty() {
        draw_alert(&mut p, r);
    }

    p.heading("Summary");
    let n = |impact| format_count(r.affected(impact).len());
    p.draw_kpi_row(&[
        ("Changed", n(Impact::Changed), rgb(Outcome::Changed)),
        ("Likely exposed", n(Impact::Exposed), rgb(Outcome::Exposed)),
        ("Possible", n(Impact::Possible), rgb(Outcome::Source)),
        (
            "Attempted only",
            n(Impact::Attempted),
            rgb(Outcome::Rejected),
        ),
        (
            "Sources",
            format_count(i.sources.len()),
            rgb(Outcome::Source),
        ),
    ]);
    let mut lines = vec![
        format!("First suspicious call: {}", r.stamp(i.first_ms)),
        format!("Last activity: {}", r.stamp(i.last_ms)),
        format!(
            "{} findings, {} steps on the attack map.",
            format_count(i.findings.len()),
            format_count(map_steps)
        ),
    ];
    if let Some(c) = i.way_in.map(|c| &calls[c]) {
        lines.insert(
            1,
            format!(
                "Likely way in: {} {} at {} ({}, answered {})",
                c.method,
                c.route,
                r.stamp(c.time_ms),
                c.attack.unwrap_or("first success"),
                c.status
            ),
        );
    }
    p.y -= 8.0;
    for line in lines {
        p.wrapped_text(&line, "F1", 10.0, INK);
    }

    let fixes = to_fix(&r.analysis.inv, i);
    if !fixes.is_empty() {
        p.heading("What to fix");
        p.muted_line("Most serious first. These changes are made in the app or its firewall.");
    }
    for (n, fix) in fixes.iter().enumerate() {
        p.ensure(52.0);
        let title = format!("{}. {} ({})", n + 1, fix.title, fix.severity.label());
        p.wrapped_text(&title, "F2", 9.5, INK);
        p.wrapped_text(&fix.place, "F1", 8.5, MUTED);
        for (label, line) in [("Risk", &fix.risk), ("Check now", &fix.check)] {
            if !line.is_empty() {
                p.wrapped_text(&format!("{label}: {line}"), "F1", 9.0, INK);
            }
        }
        for step in &fix.prevent {
            p.wrapped_text(&format!("- {step}"), "F1", 9.0, INK);
        }
        p.y -= 5.0;
    }

    p.heading("What these logs cannot show");
    for line in limits(i, &r.analysis.inv) {
        p.wrapped_text(&format!("- {line}"), "F1", 9.0, INK);
    }

    p.landscape_pages(draw_maps(r, &overview, map_steps));
    draw_flow(r, &mut p, &map);

    p.heading("Findings");
    if i.findings.is_empty() {
        p.muted_line("No findings left after review.");
    }
    for f in i.findings.iter().take(PDF_FINDINGS) {
        p.ensure(40.0);
        p.wrapped_text(
            &format!(
                "{} - {} ({})",
                r.time(f.first_ms),
                f.title,
                r.source_label(&f.source)
            ),
            "F2",
            9.0,
            INK,
        );
        p.wrapped_text(&r.explain(f), "F1", 8.5, INK);
        let review = r.review(&f.key);
        if !review.is_empty() {
            p.wrapped_text(&format!("Review: {review}"), "F1", 8.5, MUTED);
        }
        p.y -= 4.0;
    }
    if i.findings.len() > PDF_FINDINGS {
        p.muted_line(&format!(
            "{} more findings are in the app.",
            format_count(i.findings.len() - PDF_FINDINGS)
        ));
    }
    if !i.set_aside.is_empty() {
        p.heading("Set aside");
        p.muted_line(
            "Marked legitimate or ruled out. Their calls are left out of the map and the counts.",
        );
        for f in &i.set_aside {
            p.ensure(36.0);
            p.wrapped_text(
                &format!(
                    "{} - {} ({})",
                    r.time(f.first_ms),
                    f.title,
                    r.source_label(&f.source)
                ),
                "F2",
                9.0,
                INK,
            );
            p.wrapped_text(&r.explain(f), "F1", 8.5, INK);
            let review = r.review(&f.key);
            if !review.is_empty() {
                p.wrapped_text(&format!("Review: {review}"), "F1", 8.5, MUTED);
            }
            p.y -= 4.0;
        }
    }

    for impact in Impact::ALL {
        let rows = r.affected(impact);
        if rows.is_empty() {
            continue;
        }
        p.heading(&format!(
            "{} ({})",
            impact.label(),
            format_count(rows.len())
        ));
        p.wrapped_text(&format!("{}.", impact.meaning()), "F1", 9.0, MUTED);
        p.y -= 6.0;
        let cells = rows
            .iter()
            .take(PDF_ROWS)
            .map(|a| {
                vec![
                    a.record.kind.label().to_string(),
                    r.record(a),
                    a.routes.join(", "),
                    format_count(a.calls.len()),
                    r.time(a.first_ms),
                    r.marks
                        .verdict(&a.key)
                        .map(|v| v.label().to_string())
                        .unwrap_or_default(),
                ]
            })
            .collect();
        table(
            &mut p,
            &[
                ("Kind", 78.0),
                ("Record", 108.0),
                ("Where", 140.0),
                ("Calls", 34.0),
                ("First", 80.0),
                ("Review", 75.0),
            ],
            cells,
        );
        if rows.len() > PDF_ROWS {
            p.muted_line(&format!(
                "{} more are in the Excel list.",
                format_count(rows.len() - PDF_ROWS)
            ));
        }
        for a in rows.iter().take(PDF_ROWS) {
            let note = r.marks.get(&a.key).note;
            if !note.is_empty() {
                p.wrapped_text(
                    &format!(
                        "Note on {} {}: {note}",
                        a.record.kind.label().to_lowercase(),
                        r.record(a)
                    ),
                    "F1",
                    8.5,
                    INK,
                );
            }
        }
    }

    p.heading("Sources");
    let rows = i
        .sources
        .iter()
        .take(PDF_ROWS)
        .map(|s| {
            let mut signs = r.signs(&s.key);
            if !s.notes.is_empty() {
                if !signs.is_empty() {
                    signs.push_str(". ");
                }
                signs.push_str(&s.notes.join(". "));
            }
            vec![
                r.source(&s.label),
                signs,
                s.score.to_string(),
                format_count(s.calls.len()),
                r.time(s.first_ms),
                r.time(s.last_ms),
                r.review(&s.key),
            ]
        })
        .collect();
    table(
        &mut p,
        &[
            ("Source", 110.0),
            ("Signs", 145.0),
            ("Score", 36.0),
            ("Calls", 36.0),
            ("First", 78.0),
            ("Last", 78.0),
            ("Review", 52.0),
        ],
        rows,
    );
    if i.sources.len() > PDF_ROWS {
        p.muted_line(&format!(
            "{} more sources are in the Excel list.",
            format_count(i.sources.len() - PDF_ROWS)
        ));
    }
    if !i.addresses.is_empty() {
        p.heading("Client addresses, from Cloudflare");
        let rows = i
            .addresses
            .iter()
            .take(PDF_ROWS)
            .map(|a| {
                vec![
                    a.ip.clone(),
                    format!(
                        "{} exact, {} likely",
                        format_count(a.exact),
                        format_count(a.calls.len() - a.exact)
                    ),
                    a.country.clone(),
                    format_count(a.calls.len()),
                    r.time(a.first_ms),
                    r.time(a.last_ms),
                    r.review(&a.key()),
                ]
            })
            .collect();
        table(
            &mut p,
            &[
                ("Address", 110.0),
                ("Match", 90.0),
                ("Country", 50.0),
                ("Calls", 36.0),
                ("First", 78.0),
                ("Last", 78.0),
                ("Review", 73.0),
            ],
            rows,
        );
        if i.addresses.len() > PDF_ROWS {
            p.muted_line(&format!(
                "{} more addresses are in the Excel list.",
                format_count(i.addresses.len() - PDF_ROWS)
            ));
        }
    }
    p.finish_page();
    p
}

fn draw_alert(p: &mut Layout, r: &IncidentReport) {
    let i = &r.incident;
    let high = i
        .findings
        .iter()
        .any(|f| f.severity == crate::investigate::Severity::High);
    let fill = if high {
        (0.98, 0.90, 0.90)
    } else {
        (1.0, 0.94, 0.88)
    };
    let bar = if high {
        (0.85, 0.12, 0.12)
    } else {
        (0.90, 0.40, 0.05)
    };
    let mut lines = vec![format!(
        "{} suspicious {}, {} {}. First call {}.",
        format_count(i.sources.len()),
        if i.sources.len() == 1 {
            "source"
        } else {
            "sources"
        },
        format_count(i.findings.len()),
        if i.findings.len() == 1 {
            "finding"
        } else {
            "findings"
        },
        r.stamp(i.first_ms)
    )];
    if let Some(c) = i.way_in.map(|c| &r.analysis.inv.calls[c]) {
        lines.push(format!(
            "Likely way in: {} {} at {}.",
            c.method,
            c.route,
            r.stamp(c.time_ms)
        ));
    }
    let height = 28.0 + lines.len() as f32 * 13.0;
    p.ensure(height + 10.0);
    p.y -= 6.0;
    let top = p.y;
    let bottom = top - height;
    fill_rect(
        &mut p.buf,
        MARGIN,
        bottom,
        PAGE_W - MARGIN * 2.0,
        height,
        fill,
    );
    fill_rect(&mut p.buf, MARGIN, bottom, 4.0, height, bar);
    text(
        &mut p.buf,
        MARGIN + 14.0,
        top - 16.0,
        "F2",
        12.0,
        "ALERT  Attack activity found",
        bar,
    );
    let mut y = top - 32.0;
    for line in &lines {
        text(&mut p.buf, MARGIN + 14.0, y, "F1", 9.0, line, INK);
        y -= 13.0;
    }
    p.y = bottom - 12.0;
}

fn draw_flow(r: &IncidentReport, p: &mut Layout, map: &AttackMap) {
    p.heading("Attack flow");
    p.wrapped_text(
        "Each step in time order, with the reasons, records, links and calls behind it. Solid links are shown by the logs. Inferred links are only from timing or a likely match.",
        "F1",
        9.0,
        MUTED,
    );
    p.y -= 4.0;
    let mut steps: Vec<(usize, &crate::attack_map::MapBox)> = map
        .boxes
        .iter()
        .enumerate()
        .filter(|(_, b)| b.stage.is_some())
        .collect();
    steps.sort_by_key(|(_, b)| b.order);
    if steps.is_empty() {
        p.muted_line("No steps left after review.");
        return;
    }
    let calls = &r.analysis.inv.calls;
    for (n, (at, b)) in steps.iter().enumerate() {
        let members: HashSet<usize> = b.calls.iter().copied().collect();
        p.ensure(56.0);
        let span = match (r.time(b.first_ms), r.time(b.last_ms)) {
            (first, last) if first == last => first,
            (first, last) => format!("{first} to {last}"),
        };
        p.wrapped_text(
            &format!("{}. {}  ·  {}", n + 1, map.headers[b.column], b.title),
            "F2",
            10.0,
            INK,
        );
        let noun = if b.calls.len() == 1 { "call" } else { "calls" };
        p.wrapped_text(
            &format!(
                "{} {noun}, {span}. {}",
                format_count(b.calls.len()),
                b.results
            ),
            "F1",
            8.5,
            MUTED,
        );

        let reasons: Vec<_> = r
            .incident
            .findings
            .iter()
            .filter(|f| f.calls.iter().any(|c| members.contains(c)))
            .collect();
        if !reasons.is_empty() {
            p.wrapped_text("Why it is here", "F2", 8.5, INK);
            for f in reasons {
                p.wrapped_text(
                    &format!("{} ({})", f.title, r.source_label(&f.source)),
                    "F1",
                    8.5,
                    INK,
                );
                p.wrapped_text(&f.detail, "F1", 8.0, MUTED);
            }
        }

        let mut records: Vec<_> = b.calls.iter().flat_map(|&c| &calls[c].records).collect();
        records.sort();
        records.dedup();
        if !records.is_empty() {
            let shown: Vec<String> = records
                .iter()
                .take(16)
                .map(|rec| {
                    let value = if r.full_ids {
                        rec.value.clone()
                    } else {
                        mask_record(rec)
                    };
                    format!("{} {value}", rec.kind.label())
                })
                .collect();
            let extra = records.len().saturating_sub(16);
            let more = if extra == 0 {
                String::new()
            } else {
                format!(" and {} more", format_count(extra))
            };
            p.wrapped_text(
                &format!("Records: {}{more}", shown.join(", ")),
                "F1",
                8.0,
                INK,
            );
        }

        let links: Vec<String> = map
            .links
            .iter()
            .filter_map(|l| match (l.from == *at, l.to == *at) {
                (true, _) => Some(format!(
                    "To {}: {}{}",
                    map.boxes[l.to].title,
                    if l.proven { "" } else { "Inferred. " },
                    l.reason
                )),
                (_, true) => Some(format!(
                    "From {}: {}{}",
                    map.boxes[l.from].title,
                    if l.proven { "" } else { "Inferred. " },
                    l.reason
                )),
                _ => None,
            })
            .collect();
        if !links.is_empty() {
            p.wrapped_text("Links", "F2", 8.5, INK);
            for link in links.iter().take(8) {
                p.wrapped_text(link, "F1", 8.0, MUTED);
            }
            if links.len() > 8 {
                p.muted_line(&format!("{} more links.", format_count(links.len() - 8)));
            }
        }

        p.wrapped_text("Calls", "F2", 8.5, INK);
        for &c in b.calls.iter().take(PDF_STEP_CALLS) {
            let call = &calls[c];
            p.wrapped_text(
                &format!(
                    "{}  {}  {} {}  {}",
                    r.time(call.time_ms),
                    call.status,
                    call.method,
                    call.route,
                    r.who(c)
                ),
                "F1",
                8.0,
                INK,
            );
        }
        if b.calls.len() > PDF_STEP_CALLS {
            p.muted_line(&format!(
                "{} more calls in this step.",
                format_count(b.calls.len() - PDF_STEP_CALLS)
            ));
        }
        p.y -= 8.0;
    }
}

fn table(p: &mut Layout, columns: &[(&str, f32)], rows: Vec<Vec<String>>) {
    const SIZE: f32 = 8.0;
    let header = |p: &mut Layout| {
        p.ensure(36.0);
        fill_rect(
            &mut p.buf,
            MARGIN,
            p.y - 5.0,
            PAGE_W - MARGIN * 2.0,
            16.0,
            (0.12, 0.12, 0.13),
        );
        let mut x = MARGIN + 4.0;
        for (name, width) in columns {
            text(&mut p.buf, x, p.y, "F2", SIZE, name, (1.0, 1.0, 1.0));
            x += width;
        }
        p.y -= 17.0;
    };
    header(p);
    for (n, row) in rows.iter().enumerate() {
        let wrapped: Vec<Vec<String>> = row
            .iter()
            .zip(columns)
            .map(|(cell, (_, width))| {
                let chars = ((width - 6.0) / (SIZE * 0.48)).floor().max(4.0) as usize;
                wrap_text(cell, chars)
            })
            .collect();
        let lines = wrapped.iter().map(|c| c.len()).max().unwrap_or(1);
        let row_h = 6.0 + lines as f32 * 10.0;
        if p.y - row_h < CONTENT_BOTTOM {
            p.finish_page();
            p.start_page();
            header(p);
        }
        if n % 2 == 1 {
            fill_rect(
                &mut p.buf,
                MARGIN,
                p.y - row_h + 10.0,
                PAGE_W - MARGIN * 2.0,
                row_h,
                (0.96, 0.96, 0.97),
            );
        }
        let mut x = MARGIN + 4.0;
        for (cell_lines, (_, width)) in wrapped.iter().zip(columns) {
            let mut y = p.y;
            for line in cell_lines {
                text(&mut p.buf, x, y, "F1", SIZE, line, INK);
                y -= 10.0;
            }
            x += width;
        }
        p.y -= row_h;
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

fn draw_maps(r: &IncidentReport, map: &AttackMap, full_steps: usize) -> Vec<Vec<u8>> {
    let (page_w, page_h) = (PAGE_H, PAGE_W);
    let room_w = page_w - MARGIN * 2.0;
    let room_h = page_h - MAP_TOP - MAP_BOTTOM;
    let fit = if map.boxes.is_empty() {
        1.0
    } else {
        (room_w / map.width as f32)
            .min(room_h / map.height as f32)
            .min(1.0)
    };
    vec![map_page(r, map, fit, full_steps)]
}

/// The overview map on one landscape page. Long columns stay folded; the flow lists every step.
fn map_page(r: &IncidentReport, map: &AttackMap, k: f32, full_steps: usize) -> Vec<u8> {
    let (page_w, page_h) = (PAGE_H, PAGE_W);
    let mut buf = Vec::new();
    text(
        &mut buf,
        MARGIN,
        page_h - 40.0,
        "F2",
        15.0,
        "Attack map",
        INK,
    );
    let folded = map.boxes.iter().any(|b| b.folded > 0);
    let note = if folded {
        format!(
            "Left to right in time order. Solid lines are shown by the logs, dashed lines are inferred. Long columns are folded here. The attack flow lists all {} steps.",
            format_count(full_steps)
        )
    } else {
        "Left to right in time order. Solid lines are shown by the logs, dashed lines are inferred."
            .into()
    };
    text(&mut buf, MARGIN, page_h - 55.0, "F1", 9.0, &note, MUTED);
    let mut x = MARGIN;
    for outcome in Outcome::ALL {
        fill_rect(&mut buf, x, 52.0, 8.0, 8.0, rgb(outcome));
        text(&mut buf, x + 12.0, 52.0, "F1", 8.0, outcome.label(), MUTED);
        x += 24.0 + text_width(outcome.label(), 8.0, false);
    }
    if map.boxes.is_empty() {
        text(
            &mut buf,
            MARGIN,
            page_h - 90.0,
            "F1",
            10.0,
            "No steps left after review.",
            MUTED,
        );
        return buf;
    }
    let room_w = page_w - MARGIN * 2.0;
    let room_h = page_h - MAP_TOP - MAP_BOTTOM;
    let origin_x = MARGIN + ((room_w - map.width as f32 * k) / 2.0).max(0.0);
    let origin_top = page_h - MAP_TOP - ((room_h - map.height as f32 * k) / 2.0).max(0.0);
    let at = |(x, y): (f64, f64)| (origin_x + x as f32 * k, origin_top - y as f32 * k);
    for (n, header) in map.headers.iter().enumerate() {
        let (x, y) = at((column_x(n), 10.0));
        text(&mut buf, x, y, "F2", (12.0 * k).max(8.0), header, INK);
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
        buf.extend_from_slice(
            format!(
                "0.55 0.56 0.60 rg {:.2} {:.2} m {:.2} {:.2} l {:.2} {:.2} l f\n",
                d.0 + 5.0 * k,
                d.1,
                d.0 - 2.0 * k,
                d.1 + 3.5 * k,
                d.0 - 2.0 * k,
                d.1 - 3.5 * k
            )
            .as_bytes(),
        );
    }
    let (w, h) = (BOX_W as f32 * k, BOX_H as f32 * k);
    for b in &map.boxes {
        let (x, y) = at((b.x, b.y));
        fill_rect(&mut buf, x, y - h, w, h, (0.97, 0.97, 0.98));
        fill_rect(&mut buf, x, y - h, 3.0 * k, h, rgb(b.outcome));
        for (x1, y1, x2, y2) in [
            (x, y, x + w, y),
            (x, y - h, x + w, y - h),
            (x + w, y, x + w, y - h),
            (x, y, x, y - h),
        ] {
            stroke_line(&mut buf, x1, y1, x2, y2, (0.80, 0.80, 0.83));
        }
        let left = x + 12.0 * k;
        let title_chars = ((w - 18.0) / (11.5 * k * 0.54)).floor().max(8.0) as usize;
        text(
            &mut buf,
            left,
            y - 22.0 * k,
            "F2",
            (11.5 * k).max(7.0),
            &crate::attack_map::short_title(&b.title, title_chars),
            INK,
        );
        let noun = if b.calls.len() == 1 { "call" } else { "calls" };
        let when = format!(
            "{} {noun}, from {}",
            format_count(b.calls.len()),
            r.time(b.first_ms)
        );
        text(
            &mut buf,
            left,
            y - 41.0 * k,
            "F1",
            (10.5 * k).max(6.5),
            &when,
            MUTED,
        );
        let line = if b.folded > 0 {
            "The attack flow lists them"
        } else {
            b.results.as_str()
        };
        text(
            &mut buf,
            left,
            y - 58.0 * k,
            "F1",
            (10.5 * k).max(6.5),
            line,
            MUTED,
        );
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
    let head = Format::new()
        .set_bold()
        .set_font_color(Color::White)
        .set_background_color(Color::RGB(0x1A1A1C));
    let bold = Format::new().set_bold();

    let sheet = book.add_worksheet();
    sheet.set_name("Affected")?;
    let columns = [
        ("Impact", 16.0),
        ("Kind", 18.0),
        ("Record", 40.0),
        ("Calls", 8.0),
        ("First", 18.0),
        ("Last", 18.0),
        ("Endpoints", 60.0),
        ("Sources", 40.0),
        ("Review", 14.0),
        ("Note", 40.0),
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
                mark.verdict
                    .map(|v| v.label().to_string())
                    .unwrap_or_default(),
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
    let columns = [
        ("Source", 40.0),
        ("Score", 8.0),
        ("Calls", 8.0),
        ("First", 18.0),
        ("Last", 18.0),
        ("Review", 40.0),
    ];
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
        let columns = [
            ("Address", 40.0),
            ("Country", 12.0),
            ("Calls", 8.0),
            ("Exact matches", 14.0),
            ("First", 18.0),
            ("Last", 18.0),
            ("Days seen before", 16.0),
            ("Review", 40.0),
        ];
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
    lines.extend(
        limits(&r.incident, &r.analysis.inv)
            .into_iter()
            .map(|l| ("Not in the logs".to_string(), l)),
    );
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
        let analysis = Analysis::run(
            Arc::new(attack_log(Some("203.0.113.5"))),
            None,
            &Default::default(),
        );
        let mut marks = Marks::default();
        marks.set_verdict("record:Client:c4", Some(Verdict::Legitimate));
        marks.set_note("record:User:u-9", "Checked with support");
        IncidentReport {
            incident: analysis.inv.reviewed(&marks),
            analysis,
            marks,
            files: vec!["made-up.json".into()],
            full_ids,
            tz: 120,
        }
    }

    fn cells(r: &IncidentReport, name: &str) -> Vec<Vec<String>> {
        let path =
            std::env::temp_dir().join(format!("affected-{name}-{}.xlsx", std::process::id()));
        write_affected_xlsx(&path, r).unwrap();
        let mut book = open_workbook_auto(&path).unwrap();
        let rows = book
            .worksheet_range("Affected")
            .unwrap()
            .rows()
            .map(|r| r.iter().map(|c| c.to_string()).collect())
            .collect();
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
    fn pdf_has_a_landscape_map_flow_and_masks_records() {
        let pages = draw(&report(false));
        let mut doc = assemble_pdf(&pages.pages, "t").unwrap();
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).unwrap();
        assert!(bytes.starts_with(b"%PDF"));
        let all = doc
            .extract_text(&(1..=doc.get_pages().len() as u32).collect::<Vec<_>>())
            .unwrap();
        for expected in [
            "ALERT",
            "Attack activity found",
            "Attack map",
            "Attack flow",
            "Likely way in",
            "Findings",
            "Why it is here",
            "Checked with support",
            "Burst of rejected calls",
        ] {
            assert!(all.contains(expected), "{expected} missing");
        }
        assert!(!all.contains("u-9"));
        let wide = doc
            .get_pages()
            .values()
            .filter(|id| {
                let page = doc.get_dictionary(**id).unwrap();
                let size = page.get(b"MediaBox").unwrap().as_array().unwrap();
                size[2].as_float().unwrap() > size[3].as_float().unwrap()
            })
            .count();
        assert!(wide >= 1);
    }

    #[test]
    fn export_name_uses_the_report_date() {
        let r = report(false);
        assert_eq!(
            default_incident_file_name("incident-report", "pdf", &r.analysis.entries, r.tz),
            "incident-report-20260105.pdf"
        );
        assert_eq!(
            default_incident_file_name("affected-list", "xlsx", &r.analysis.entries, r.tz),
            "affected-list-20260105.xlsx"
        );
    }

    #[test]
    fn an_empty_incident_still_exports() {
        let mut r = report(false);
        r.incident = Incident::default();
        assert!(!draw(&r).pages.is_empty());
        assert_eq!(cells(&r, "empty").len(), 1);
    }
}
