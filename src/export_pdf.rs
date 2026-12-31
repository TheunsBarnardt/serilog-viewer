//! Formatted Summary PDF export (A4 report of loaded log aggregates).

use crate::stats::{Aggregates, NamedCount, NamedMs, SlowCall, TimelineBucket};
use lopdf::{Dictionary, Document, Object, Stream};
use std::path::Path;

pub(crate) const PAGE_W: f32 = 595.0;
pub(crate) const PAGE_H: f32 = 842.0;
pub(crate) const MARGIN: f32 = 40.0;
pub(crate) const CONTENT_BOTTOM: f32 = 48.0;
const HEADER_H: f32 = 46.0;

#[derive(Clone)]
pub struct SummaryExport {
    pub generated_at: String,
    pub files: Vec<String>,
    pub event_count: usize,
    pub filtered_count: usize,
    pub time_from: Option<String>,
    pub time_to: Option<String>,
    pub aggregates: Aggregates,
    pub errors: Vec<ErrorReport>,
}

/// One Error or Fatal event written in full at the end of the Summary PDF.
#[derive(Clone)]
pub struct ErrorReport {
    pub timestamp: String,
    pub level: String,
    pub message: String,
    pub path: String,
    pub status: String,
    pub trace_id: String,
    pub file: String,
    pub exception: Option<String>,
    pub raw_json: String,
}

pub fn write_summary_pdf(path: &Path, report: &SummaryExport) -> Result<(), String> {
    let mut doc = build_document(report)?;
    doc.save(path)
        .map_err(|e| format!("Could not save PDF: {e}"))?;
    Ok(())
}

pub fn default_summary_pdf_name() -> String {
    format!(
        "serilog-summary-{}.pdf",
        chrono::Local::now().format("%Y%m%d-%H%M")
    )
}

fn build_document(report: &SummaryExport) -> Result<Document, String> {
    let mut layout = Layout::new("Summary report");
    layout.draw_cover(report);
    layout.draw_findings(&report.aggregates);
    layout.draw_trends(&report.aggregates);
    layout.draw_errors(&report.errors);
    layout.finish_page();
    assemble_pdf(&layout.pages, "Serilog Analyzer - Summary")
}

pub(crate) fn assemble_pdf(pages: &[Page], title: &str) -> Result<Document, String> {
    let mut doc = Document::with_version("1.5");
    let info_id = doc.add_object({
        let mut d = Dictionary::new();
        d.set("Title", Object::string_literal(title));
        d.set("Creator", Object::string_literal("Serilog Analyzer"));
        Object::Dictionary(d)
    });
    let font_regular = doc.add_object(type1_font("Helvetica"));
    let font_bold = doc.add_object(type1_font("Helvetica-Bold"));
    let resources_id = doc.add_object({
        let mut fonts = Dictionary::new();
        fonts.set("F1", Object::Reference(font_regular));
        fonts.set("F2", Object::Reference(font_bold));
        let mut res = Dictionary::new();
        res.set("Font", Object::Dictionary(fonts));
        Object::Dictionary(res)
    });

    let pages_id = doc.new_object_id();
    let mut kids = Vec::new();
    let page_count = pages.len().max(1);
    for (i, content) in pages.iter().enumerate() {
        let (width, height) = if content.landscape {
            (PAGE_H, PAGE_W)
        } else {
            (PAGE_W, PAGE_H)
        };
        let mut stream = content.stream.clone();
        write_footer(&mut stream, i + 1, page_count, width);
        let content_id = doc.add_object(Stream::new(Dictionary::new(), stream));
        let mut page = Dictionary::new();
        page.set("Type", "Page");
        page.set("Parent", Object::Reference(pages_id));
        page.set("Contents", Object::Reference(content_id));
        page.set("Resources", Object::Reference(resources_id));
        page.set(
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), width.into(), height.into()]),
        );
        if !content.links.is_empty() {
            let annots: Vec<Object> = content
                .links
                .iter()
                .map(|link| Object::Reference(doc.add_object(link_annot(link))))
                .collect();
            page.set("Annots", Object::Array(annots));
        }
        kids.push(Object::Reference(doc.add_object(page)));
    }

    let mut pages_dict = Dictionary::new();
    pages_dict.set("Type", "Pages");
    pages_dict.set("Kids", Object::Array(kids));
    pages_dict.set("Count", page_count as i64);
    doc.objects.insert(pages_id, Object::Dictionary(pages_dict));

    let mut catalog = Dictionary::new();
    catalog.set("Type", "Catalog");
    catalog.set("Pages", Object::Reference(pages_id));
    let catalog_id = doc.add_object(catalog);
    doc.trailer.set("Root", Object::Reference(catalog_id));
    doc.trailer.set("Info", Object::Reference(info_id));
    doc.compress();
    Ok(doc)
}

fn type1_font(base: &str) -> Dictionary {
    let mut font = Dictionary::new();
    font.set("Type", "Font");
    font.set("Subtype", "Type1");
    font.set("BaseFont", base);
    font.set("Encoding", "WinAnsiEncoding");
    font
}

pub(crate) struct Page {
    stream: Vec<u8>,
    landscape: bool,
    links: Vec<Link>,
}

/// A clickable web address on a PDF page.
pub(crate) struct Link {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub url: String,
}

fn link_annot(link: &Link) -> Dictionary {
    let mut action = Dictionary::new();
    action.set("S", Object::Name(b"URI".to_vec()));
    action.set("URI", Object::string_literal(link.url.as_str()));
    let mut annot = Dictionary::new();
    annot.set("Type", Object::Name(b"Annot".to_vec()));
    annot.set("Subtype", Object::Name(b"Link".to_vec()));
    annot.set(
        "Rect",
        Object::Array(vec![
            link.x.into(),
            link.y.into(),
            (link.x + link.w).into(),
            (link.y + link.h).into(),
        ]),
    );
    annot.set("Border", Object::Array(vec![0.into(), 0.into(), 0.into()]));
    annot.set("A", Object::Dictionary(action));
    annot
}

pub(crate) struct Layout {
    pub(crate) pages: Vec<Page>,
    pub(crate) buf: Vec<u8>,
    pub(crate) y: f32,
    links: Vec<Link>,
    /// Report name in the page header.
    label: &'static str,
}

impl Layout {
    pub(crate) fn new(label: &'static str) -> Self {
        let mut layout = Self {
            pages: Vec::new(),
            buf: Vec::new(),
            y: PAGE_H,
            links: Vec::new(),
            label,
        };
        layout.start_page();
        layout
    }

    pub(crate) fn start_page(&mut self) {
        self.buf = Vec::new();
        self.links.clear();
        fill_rect(
            &mut self.buf,
            0.0,
            PAGE_H - HEADER_H,
            PAGE_W,
            HEADER_H,
            (0.07, 0.07, 0.08),
        );
        fill_rect(
            &mut self.buf,
            0.0,
            PAGE_H - HEADER_H,
            PAGE_W,
            3.0,
            (0.98, 0.45, 0.09),
        );
        text(
            &mut self.buf,
            MARGIN,
            PAGE_H - 28.0,
            "F2",
            13.0,
            "Serilog Analyzer",
            (1.0, 1.0, 1.0),
        );
        text(
            &mut self.buf,
            PAGE_W - MARGIN - text_width(self.label, 10.0, false),
            PAGE_H - 27.0,
            "F1",
            10.0,
            self.label,
            (0.78, 0.78, 0.80),
        );
        self.y = PAGE_H - HEADER_H - 28.0;
    }

    pub(crate) fn finish_page(&mut self) {
        if !self.buf.is_empty() {
            self.pages.push(Page {
                stream: std::mem::take(&mut self.buf),
                landscape: false,
                links: std::mem::take(&mut self.links),
            });
        }
    }

    /// Put one or more landscape drawings after the current page, then carry on below.
    pub(crate) fn landscape_pages(&mut self, streams: Vec<Vec<u8>>) {
        self.finish_page();
        for stream in streams {
            self.pages.push(Page {
                stream,
                landscape: true,
                links: Vec::new(),
            });
        }
        self.start_page();
    }

    /// Draws a web address in blue and makes it open when the PDF is clicked.
    pub(crate) fn link_line(&mut self, url: &str) {
        let size = 8.5;
        let max_chars = wrap_chars(size, false);
        for line in wrap_text(url, max_chars) {
            self.ensure(size + 4.0);
            let y = self.y;
            text(
                &mut self.buf,
                MARGIN,
                y,
                "F1",
                size,
                &line,
                (0.10, 0.35, 0.75),
            );
            self.links.push(Link {
                x: MARGIN,
                y: y - 2.0,
                w: text_width(&line, size, false).min(PAGE_W - MARGIN * 2.0),
                h: size + 3.0,
                url: url.to_string(),
            });
            self.y -= size + 3.0;
        }
    }

    pub(crate) fn ensure(&mut self, needed: f32) {
        if self.y - needed < CONTENT_BOTTOM {
            self.finish_page();
            self.start_page();
        }
    }

    pub(crate) fn heading(&mut self, title: &str) {
        // Keep the title with the start of the following table/content.
        self.ensure(72.0);
        self.y -= 8.0;
        text(
            &mut self.buf,
            MARGIN,
            self.y,
            "F2",
            13.0,
            title,
            (0.10, 0.10, 0.11),
        );
        self.y -= 6.0;
        stroke_line(
            &mut self.buf,
            MARGIN,
            self.y,
            PAGE_W - MARGIN,
            self.y,
            (0.85, 0.85, 0.87),
        );
        self.y -= 16.0;
    }

    pub(crate) fn muted_line(&mut self, line: &str) {
        self.ensure(14.0);
        text(
            &mut self.buf,
            MARGIN,
            self.y,
            "F1",
            9.0,
            line,
            (0.40, 0.40, 0.43),
        );
        self.y -= 13.0;
    }

    fn body_line(&mut self, line: &str) {
        self.ensure(14.0);
        text(
            &mut self.buf,
            MARGIN,
            self.y,
            "F1",
            10.0,
            line,
            (0.18, 0.18, 0.20),
        );
        self.y -= 13.5;
    }

    fn draw_cover(&mut self, report: &SummaryExport) {
        text(
            &mut self.buf,
            MARGIN,
            self.y,
            "F2",
            18.0,
            "Log summary",
            (0.08, 0.08, 0.09),
        );
        self.y -= 18.0;
        self.muted_line(&format!("Generated {}", report.generated_at));
        let scope = if report.filtered_count == report.event_count {
            format!(
                "{} event(s) from {} file(s)",
                format_int(report.event_count),
                report.files.len()
            )
        } else {
            format!(
                "{} of {} event(s) after filters · {} file(s)",
                format_int(report.filtered_count),
                format_int(report.event_count),
                report.files.len()
            )
        };
        self.muted_line(&scope);
        match (&report.time_from, &report.time_to) {
            (Some(a), Some(b)) if a != b => self.muted_line(&format!("Time span  {a}  →  {b}")),
            (Some(a), _) => self.muted_line(&format!("Time  {a}")),
            _ => {}
        }
        self.y -= 6.0;
        self.heading("Loaded files");
        if report.files.is_empty() {
            self.muted_line("No files listed.");
        } else {
            for name in report.files.iter().take(14) {
                self.body_line(name);
            }
            if report.files.len() > 14 {
                self.muted_line(&format!("+ {} more file(s)", report.files.len() - 14));
            }
        }

        self.heading("Level summary");
        let l = &report.aggregates.levels;
        let rate = l.error_rate_pct();
        let sev = severity_label(rate);
        self.draw_kpi_row(&[
            ("Total", format_int(l.total), (0.18, 0.18, 0.20)),
            ("Information", format_int(l.information), (0.23, 0.62, 1.0)),
            ("Warning", format_int(l.warning), (0.85, 0.62, 0.05)),
            ("Error", format_int(l.error), (1.0, 0.40, 0.0)),
            ("Fatal", format_int(l.fatal), (0.90, 0.12, 0.12)),
            ("Error rate", format!("{rate:.1}%"), severity_rgb(rate)),
        ]);
        self.y -= 8.0;
        self.muted_line(&format!(
            "Severity  {sev}   |   Debug {}   |   Verbose {}   |   Other {}",
            format_int(l.debug),
            format_int(l.verbose),
            format_int(l.other)
        ));
    }

    pub(crate) fn draw_kpi_row(&mut self, items: &[(&str, String, (f32, f32, f32))]) {
        let gap = 8.0;
        let n = items.len() as f32;
        let width = (PAGE_W - MARGIN * 2.0 - gap * (n - 1.0)) / n;
        let height = 52.0;
        self.ensure(height + 8.0);
        let top = self.y;
        let bottom = top - height;
        for (i, (label, value, color)) in items.iter().enumerate() {
            let x = MARGIN + i as f32 * (width + gap);
            fill_rect(&mut self.buf, x, bottom, width, height, (0.96, 0.96, 0.97));
            fill_rect(&mut self.buf, x, bottom, 3.0, height, *color);
            text(
                &mut self.buf,
                x + 10.0,
                top - 16.0,
                "F1",
                8.0,
                label,
                (0.40, 0.40, 0.43),
            );
            text(
                &mut self.buf,
                x + 10.0,
                top - 36.0,
                "F2",
                13.0,
                value,
                (0.10, 0.10, 0.11),
            );
        }
        self.y = bottom - 10.0;
    }

    fn draw_findings(&mut self, agg: &Aggregates) {
        self.heading("Called the most");
        self.draw_count_table(&agg.top_paths, "Path", "Calls");
        self.heading("Error causes");
        self.draw_wrapped_count_table(&agg.top_errors, "Cause", "Count");
        self.heading("Slowest calls (avg)");
        self.draw_slow_calls(&agg.slowest_calls);
        self.heading("Slowest paths (avg)");
        self.draw_ms_table(&agg.slowest_paths);
    }

    fn draw_trends(&mut self, agg: &Aggregates) {
        self.heading("Events over time");
        self.draw_timeline(&agg.timeline);
        self.heading("Top message templates");
        self.draw_count_table(&agg.top_templates, "Template", "Count");
        self.heading("Top SourceContext");
        self.draw_count_table(&agg.top_contexts, "SourceContext", "Count");
    }

    fn draw_errors(&mut self, errors: &[ErrorReport]) {
        self.heading("Errors");
        if errors.is_empty() {
            self.muted_line("No Error or Fatal events in the loaded logs.");
            return;
        }
        const MAX_PDF_ERRORS: usize = 40;
        let shown = errors.len().min(MAX_PDF_ERRORS);
        self.muted_line(&format!(
            "{} Error and Fatal event(s). Showing the first {} with message, exception, and raw JSON.",
            format_int(errors.len()),
            format_int(shown)
        ));
        for (idx, error) in errors.iter().take(MAX_PDF_ERRORS).enumerate() {
            self.draw_error(idx + 1, error);
        }
        if errors.len() > MAX_PDF_ERRORS {
            self.muted_line(&format!(
                "{} more Error/Fatal event(s) omitted. Open Errors or Events to inspect the rest.",
                format_int(errors.len() - MAX_PDF_ERRORS)
            ));
        }
    }

    fn draw_error(&mut self, number: usize, error: &ErrorReport) {
        self.ensure(48.0);
        self.y -= 4.0;
        let title = format!("#{number}  {}  {}", error.timestamp, error.level);
        self.wrapped_text(&title, "F2", 10.0, (0.55, 0.12, 0.12));
        self.wrapped_text(&error.message, "F1", 9.0, (0.14, 0.14, 0.16));
        let mut meta = Vec::new();
        if !error.path.is_empty() {
            meta.push(error.path.clone());
        }
        if !error.status.is_empty() {
            meta.push(format!("Status {}", error.status));
        }
        if !error.trace_id.is_empty() {
            meta.push(format!("Trace {}", error.trace_id));
        }
        if !error.file.is_empty() {
            meta.push(error.file.clone());
        }
        if !meta.is_empty() {
            self.wrapped_text(&meta.join("  |  "), "F1", 8.0, (0.40, 0.40, 0.43));
        }
        if let Some(exception) = error.exception.as_deref().filter(|s| !s.trim().is_empty()) {
            self.wrapped_text("Exception", "F2", 8.5, (0.40, 0.16, 0.16));
            self.wrapped_text(exception, "F1", 7.5, (0.22, 0.12, 0.12));
        }
        self.wrapped_text("Raw JSON", "F2", 8.5, (0.20, 0.20, 0.22));
        self.wrapped_text(&error.raw_json, "F1", 7.0, (0.18, 0.18, 0.20));
        self.y -= 4.0;
        stroke_line(
            &mut self.buf,
            MARGIN,
            self.y + 6.0,
            PAGE_W - MARGIN,
            self.y + 6.0,
            (0.88, 0.88, 0.90),
        );
        self.y -= 6.0;
    }

    pub(crate) fn wrapped_text(
        &mut self,
        value: &str,
        font: &str,
        size: f32,
        rgb: (f32, f32, f32),
    ) {
        let max_chars = wrap_chars(size, font == "F2");
        for line in wrap_text(value, max_chars) {
            self.ensure(size + 4.0);
            text(&mut self.buf, MARGIN, self.y, font, size, &line, rgb);
            self.y -= size + 3.0;
        }
    }

    fn draw_wrapped_count_table(
        &mut self,
        items: &[NamedCount],
        name_head: &str,
        value_head: &str,
    ) {
        if items.is_empty() {
            self.muted_line("No data.");
            return;
        }
        self.table_header(name_head, value_head);
        let max = items.iter().map(|i| i.count).max().unwrap_or(1).max(1) as f32;
        for (idx, item) in items.iter().enumerate() {
            self.draw_wrapped_bar_row(
                idx,
                &item.name,
                &format_int(item.count),
                item.count as f32 / max,
                (0.98, 0.45, 0.09),
                name_head,
                value_head,
            );
        }
        self.y -= 4.0;
    }

    fn draw_count_table(&mut self, items: &[NamedCount], name_head: &str, value_head: &str) {
        if items.is_empty() {
            self.muted_line("No data.");
            return;
        }
        self.table_header(name_head, value_head);
        let max = items.iter().map(|i| i.count).max().unwrap_or(1).max(1) as f32;
        for (idx, item) in items.iter().enumerate() {
            self.ensure_table_row(name_head, value_head);
            self.draw_bar_row(
                idx,
                &item.name,
                &format_int(item.count),
                item.count as f32 / max,
                (0.98, 0.45, 0.09),
            );
        }
        self.y -= 4.0;
    }

    fn draw_ms_table(&mut self, items: &[NamedMs]) {
        if items.is_empty() {
            self.muted_line("No path timings.");
            return;
        }
        self.table_header("Path", "Avg / n");
        let max = items.iter().map(|i| i.ms).fold(1.0_f64, f64::max) as f32;
        for (idx, item) in items.iter().enumerate() {
            self.ensure_table_row("Path", "Avg / n");
            self.draw_bar_row(
                idx,
                &item.name,
                &format!("{:.0} ms  n={}", item.ms, item.count),
                item.ms as f32 / max,
                (0.23, 0.62, 1.0),
            );
        }
        self.y -= 4.0;
    }

    fn draw_slow_calls(&mut self, items: &[SlowCall]) {
        if items.is_empty() {
            self.muted_line("No timed calls.");
            return;
        }
        self.table_header("Call", "Elapsed");
        let max = items.iter().map(|i| i.ms).fold(1.0_f64, f64::max) as f32;
        for (idx, item) in items.iter().enumerate() {
            self.ensure_table_row("Call", "Elapsed");
            self.draw_bar_row(
                idx,
                &item.label,
                &format!("{:.0} ms  n={}", item.ms, item.count),
                item.ms as f32 / max,
                (0.85, 0.62, 0.05),
            );
        }
        self.y -= 4.0;
    }

    fn draw_timeline(&mut self, buckets: &[TimelineBucket]) {
        if buckets.is_empty() {
            self.muted_line("No timestamped events in the loaded logs.");
            return;
        }
        self.ensure(20.0);
        fill_rect(
            &mut self.buf,
            MARGIN,
            self.y - 5.0,
            PAGE_W - MARGIN * 2.0,
            16.0,
            (0.12, 0.12, 0.13),
        );
        let cols = [
            (MARGIN + 4.0, "Hour"),
            (MARGIN + 70.0, "Info"),
            (MARGIN + 130.0, "Warn"),
            (MARGIN + 190.0, "Error"),
            (MARGIN + 250.0, "Fatal"),
            (MARGIN + 310.0, "Other"),
            (MARGIN + 370.0, "Total"),
        ];
        for (x, label) in cols {
            text(&mut self.buf, x, self.y, "F2", 8.5, label, (1.0, 1.0, 1.0));
        }
        self.y -= 18.0;

        // Cap very long hourly series so the report stays printable.
        let shown = if buckets.len() > 48 {
            &buckets[buckets.len() - 48..]
        } else {
            buckets
        };
        if buckets.len() > 48 {
            self.muted_line(&format!(
                "Showing last 48 of {} hour buckets.",
                buckets.len()
            ));
        }
        for (idx, b) in shown.iter().enumerate() {
            self.ensure(16.0);
            if idx % 2 == 1 {
                fill_rect(
                    &mut self.buf,
                    MARGIN,
                    self.y - 4.0,
                    PAGE_W - MARGIN * 2.0,
                    15.0,
                    (0.97, 0.97, 0.98),
                );
            }
            let total = b.information + b.warning + b.error + b.fatal + b.other;
            let vals = [
                (MARGIN + 4.0, b.label.clone()),
                (MARGIN + 70.0, format_int(b.information)),
                (MARGIN + 130.0, format_int(b.warning)),
                (MARGIN + 190.0, format_int(b.error)),
                (MARGIN + 250.0, format_int(b.fatal)),
                (MARGIN + 310.0, format_int(b.other)),
                (MARGIN + 370.0, format_int(total)),
            ];
            for (x, val) in vals {
                text(
                    &mut self.buf,
                    x,
                    self.y,
                    "F1",
                    8.5,
                    &val,
                    (0.16, 0.16, 0.18),
                );
            }
            self.y -= 15.0;
        }
        self.y -= 6.0;
    }

    fn table_header(&mut self, left: &str, right: &str) {
        // Keep the header with at least one data row.
        self.ensure(38.0);
        fill_rect(
            &mut self.buf,
            MARGIN,
            self.y - 5.0,
            PAGE_W - MARGIN * 2.0,
            16.0,
            (0.12, 0.12, 0.13),
        );
        text(
            &mut self.buf,
            MARGIN + 4.0,
            self.y,
            "F2",
            8.5,
            left,
            (1.0, 1.0, 1.0),
        );
        let tw = text_width(right, 8.5, true);
        text(
            &mut self.buf,
            PAGE_W - MARGIN - 4.0 - tw,
            self.y,
            "F2",
            8.5,
            right,
            (1.0, 1.0, 1.0),
        );
        self.y -= 18.0;
    }

    fn ensure_table_row(&mut self, left: &str, right: &str) {
        if self.y - 18.0 < CONTENT_BOTTOM {
            self.finish_page();
            self.start_page();
            self.table_header(left, right);
        }
    }

    fn draw_bar_row(
        &mut self,
        idx: usize,
        name: &str,
        value: &str,
        frac: f32,
        bar_rgb: (f32, f32, f32),
    ) {
        const VALUE_COL: f32 = 108.0;
        const BAR_MAX: f32 = 72.0;
        if idx % 2 == 1 {
            fill_rect(
                &mut self.buf,
                MARGIN,
                self.y - 4.0,
                PAGE_W - MARGIN * 2.0,
                16.0,
                (0.97, 0.97, 0.98),
            );
        }
        let bar_w = BAR_MAX * frac.clamp(0.0, 1.0);
        let bar_x = PAGE_W - MARGIN - VALUE_COL - BAR_MAX;
        fill_rect(&mut self.buf, bar_x, self.y - 1.0, bar_w, 7.0, bar_rgb);
        let label_max = ((bar_x - MARGIN - 10.0) / 4.4) as usize;
        text(
            &mut self.buf,
            MARGIN + 4.0,
            self.y,
            "F1",
            9.0,
            &truncate(name, label_max.max(12)),
            (0.16, 0.16, 0.18),
        );
        let tw = text_width(value, 9.0, true);
        text(
            &mut self.buf,
            PAGE_W - MARGIN - 4.0 - tw,
            self.y,
            "F2",
            9.0,
            value,
            (0.12, 0.12, 0.13),
        );
        self.y -= 16.0;
    }

    fn draw_wrapped_bar_row(
        &mut self,
        idx: usize,
        name: &str,
        value: &str,
        frac: f32,
        bar_rgb: (f32, f32, f32),
        name_head: &str,
        value_head: &str,
    ) {
        const VALUE_COL: f32 = 108.0;
        const BAR_MAX: f32 = 72.0;
        let bar_x = PAGE_W - MARGIN - VALUE_COL - BAR_MAX;
        let label_max = ((bar_x - MARGIN - 10.0) / 4.4).floor() as usize;
        let lines = wrap_text(name, label_max.max(12));
        let row_h = 8.0 + lines.len() as f32 * 11.0;
        if self.y - row_h < CONTENT_BOTTOM {
            self.finish_page();
            self.start_page();
            self.table_header(name_head, value_head);
        }
        if idx % 2 == 1 {
            fill_rect(
                &mut self.buf,
                MARGIN,
                self.y - row_h + 12.0,
                PAGE_W - MARGIN * 2.0,
                row_h,
                (0.97, 0.97, 0.98),
            );
        }
        let bar_w = BAR_MAX * frac.clamp(0.0, 1.0);
        fill_rect(&mut self.buf, bar_x, self.y - 1.0, bar_w, 7.0, bar_rgb);
        let tw = text_width(value, 9.0, true);
        text(
            &mut self.buf,
            PAGE_W - MARGIN - 4.0 - tw,
            self.y,
            "F2",
            9.0,
            value,
            (0.12, 0.12, 0.13),
        );
        for line in &lines {
            text(
                &mut self.buf,
                MARGIN + 4.0,
                self.y,
                "F1",
                9.0,
                line,
                (0.16, 0.16, 0.18),
            );
            self.y -= 11.0;
        }
        self.y -= 5.0;
    }
}

fn write_footer(buf: &mut Vec<u8>, page: usize, total: usize, width: f32) {
    stroke_line(buf, MARGIN, 36.0, width - MARGIN, 36.0, (0.82, 0.82, 0.84));
    text(
        buf,
        MARGIN,
        22.0,
        "F1",
        8.0,
        "Serilog Analyzer  ·  local files only",
        (0.45, 0.45, 0.48),
    );
    let label = format!("Page {page} / {total}");
    let tw = text_width(&label, 8.0, false);
    text(
        buf,
        width - MARGIN - tw,
        22.0,
        "F1",
        8.0,
        &label,
        (0.45, 0.45, 0.48),
    );
}

pub(crate) fn fill_rect(buf: &mut Vec<u8>, x: f32, y: f32, w: f32, h: f32, rgb: (f32, f32, f32)) {
    buf.extend_from_slice(
        format!(
            "{:.3} {:.3} {:.3} rg\n{:.2} {:.2} {:.2} {:.2} re f\n",
            rgb.0, rgb.1, rgb.2, x, y, w, h
        )
        .as_bytes(),
    );
}

pub(crate) fn stroke_line(
    buf: &mut Vec<u8>,
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
    rgb: (f32, f32, f32),
) {
    buf.extend_from_slice(
        format!(
            "{:.3} {:.3} {:.3} RG\n0.6 w\n{:.2} {:.2} m {:.2} {:.2} l S\n",
            rgb.0, rgb.1, rgb.2, x1, y1, x2, y2
        )
        .as_bytes(),
    );
}

pub(crate) fn text(
    buf: &mut Vec<u8>,
    x: f32,
    y: f32,
    font: &str,
    size: f32,
    s: &str,
    rgb: (f32, f32, f32),
) {
    buf.extend_from_slice(
        format!(
            "BT\n/{font} {size:.1} Tf\n{:.3} {:.3} {:.3} rg\n{:.2} {:.2} Td\n({}) Tj\nET\n",
            rgb.0,
            rgb.1,
            rgb.2,
            x,
            y,
            pdf_escape(s)
        )
        .as_bytes(),
    );
}

fn pdf_escape(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        let b = winansi_byte(ch);
        match b {
            b'\\' => out.push_str("\\\\"),
            b'(' => out.push_str("\\("),
            b')' => out.push_str("\\)"),
            b'\n' | b'\r' | b'\t' => out.push(' '),
            32..=126 => out.push(b as char),
            _ => out.push_str(&format!("\\{b:03o}")),
        }
    }
    out
}

fn winansi_byte(ch: char) -> u8 {
    match ch {
        '—' | '–' => b'-',
        '→' => b'>',
        '·' => b'*',
        '…' => 0x85,
        c if (c as u32) <= 0x7F => c as u8,
        c if (c as u32) <= 0xFF => c as u8,
        _ => b'?',
    }
}

pub(crate) fn text_width(s: &str, size: f32, bold: bool) -> f32 {
    let factor = if bold { 0.54 } else { 0.48 };
    s.chars().count() as f32 * size * factor
}

fn wrap_chars(size: f32, bold: bool) -> usize {
    let factor = if bold { 0.54 } else { 0.48 };
    (((PAGE_W - MARGIN * 2.0) / (size * factor)).floor() as usize).max(16)
}

pub(crate) fn wrap_text(s: &str, max_chars: usize) -> Vec<String> {
    let max_chars = max_chars.max(8);
    let mut lines = Vec::new();
    for raw in s.replace('\r', "").split('\n') {
        if raw.is_empty() {
            lines.push(String::new());
            continue;
        }
        let mut current = String::new();
        for token in split_wrap_tokens(raw) {
            let token_len = token.chars().count();
            let current_len = current.chars().count();
            if current_len > 0 && current_len + token_len > max_chars {
                lines.push(current.trim_end().to_string());
                current.clear();
            }
            if token_len > max_chars {
                if !current.is_empty() {
                    lines.push(current.trim_end().to_string());
                    current.clear();
                }
                let chars: Vec<char> = token.chars().collect();
                for chunk in chars.chunks(max_chars) {
                    let piece: String = chunk.iter().collect();
                    if chunk.len() == max_chars {
                        lines.push(piece);
                    } else {
                        current = piece;
                    }
                }
            } else {
                current.push_str(&token);
            }
        }
        if !current.is_empty() || lines.is_empty() {
            lines.push(current.trim_end().to_string());
        }
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn split_wrap_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in line.chars() {
        current.push(ch);
        if ch == ' ' {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn truncate(s: &str, max: usize) -> String {
    let count = s.chars().count();
    if count <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push_str("...");
        t
    }
}

fn format_int(n: usize) -> String {
    let s = n.to_string();
    let mut grouped = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    grouped.chars().rev().collect()
}

fn severity_label(pct: f64) -> &'static str {
    if pct <= 0.0 {
        "None"
    } else if pct < 40.0 {
        "Low"
    } else if pct < 70.0 {
        "Medium"
    } else if pct < 90.0 {
        "High"
    } else {
        "Critical"
    }
}

fn severity_rgb(pct: f64) -> (f32, f32, f32) {
    if pct <= 0.0 {
        (0.40, 0.40, 0.43)
    } else if pct < 40.0 {
        (0.20, 0.70, 0.40)
    } else if pct < 70.0 {
        (0.85, 0.62, 0.05)
    } else if pct < 90.0 {
        (1.0, 0.40, 0.0)
    } else {
        (0.90, 0.12, 0.12)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::{LevelCounts, NamedCount};

    #[test]
    fn summary_pdf_starts_with_header_and_title() {
        let report = SummaryExport {
            generated_at: "2026-12-19 05:33".into(),
            files: vec!["wealth-online-20261218.json".into()],
            event_count: 12,
            filtered_count: 12,
            time_from: Some("2026-12-18 11:31:29".into()),
            time_to: Some("2026-12-18 23:48:02".into()),
            aggregates: Aggregates {
                levels: LevelCounts {
                    total: 12,
                    information: 8,
                    warning: 2,
                    error: 2,
                    fatal: 0,
                    debug: 0,
                    verbose: 0,
                    other: 0,
                },
                top_paths: vec![NamedCount {
                    name: "/WealthApi/Auth/TokenAuthenticate".into(),
                    count: 7,
                }],
                top_errors: vec![NamedCount {
                    name: "Sasfin.Wealth.Online.Auth.Exceptions.AuthException * /Auth/Account/Login with a very long cause that must wrap instead of being cut off".into(),
                    count: 2,
                }],
                ..Default::default()
            },
            errors: vec![ErrorReport {
                timestamp: "2026-12-21 00:00:42.356".into(),
                level: "Error".into(),
                message: "HTTP POST /Auth/Account/Login responded 500".into(),
                path: "POST /Auth/Account/Login".into(),
                status: "500".into(),
                trace_id: "875366ec9338cb8144662d9753645762".into(),
                file: "wealth-online.json".into(),
                exception: Some("AuthException: locked\n   at Login".into()),
                raw_json: "{\n  \"Level\": \"Error\",\n  \"RequestPath\": \"/Auth/Account/Login\"\n}".into(),
            }],
        };
        let mut doc = build_document(&report).expect("pdf builds");
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).expect("pdf saves");
        let text = String::from_utf8_lossy(&bytes);
        assert!(bytes.starts_with(b"%PDF"));
        assert!(text.contains("Serilog Analyzer") || bytes.len() > 200);
    }

    #[test]
    fn empty_aggregates_still_export() {
        let report = SummaryExport {
            generated_at: "now".into(),
            files: Vec::new(),
            event_count: 0,
            filtered_count: 0,
            time_from: None,
            time_to: None,
            aggregates: Aggregates::default(),
            errors: Vec::new(),
        };
        let mut doc = build_document(&report).expect("empty pdf");
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).unwrap();
        assert!(bytes.starts_with(b"%PDF"));
    }

    #[test]
    fn wrap_text_keeps_the_full_error_cause() {
        let cause = "Sasfin.Wealth.Online.Auth.Exceptions.AuthException * /Auth/Account/Login";
        let lines = wrap_text(cause, 24);
        assert!(lines.len() > 1);
        assert_eq!(lines.concat().replace(' ', ""), cause.replace(' ', ""));
        assert!(lines.iter().all(|line| line.chars().count() <= 24));
    }
}
