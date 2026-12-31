//! Known risks PDF: what to update, where it is used, and the public page of each CVE.

use crate::cve::{long_day, App, Kind, Report, Risk, Severity, Urgency};
use crate::export_pdf::{assemble_pdf, text, Layout, MARGIN};
use crate::packages::Ecosystem;
use std::path::Path;

const INK: (f32, f32, f32) = (0.14, 0.14, 0.16);
const MUTED: (f32, f32, f32) = (0.40, 0.40, 0.43);
const GROUPS: [(Urgency, &str, &str); 3] = [
    (
        Urgency::First,
        "Fix first",
        "Already used in attacks, critical, or without security updates.",
    ),
    (
        Urgency::Next,
        "Fix next",
        "Serious, but not known to be used in attacks.",
    ),
    (
        Urgency::Later,
        "Fix with the next update",
        "Medium and low problems.",
    ),
];

pub struct RisksExport {
    pub generated_at: String,
    pub checked_at: String,
    pub only_app: Option<String>,
    pub changed: bool,
    pub report: Report,
    pub risks: Vec<Risk>,
}

pub fn default_risks_pdf_name() -> String {
    format!(
        "known-risks-{}.pdf",
        chrono::Local::now().format("%Y%m%d-%H%M")
    )
}

pub fn write_risks_pdf(path: &Path, export: &RisksExport) -> Result<(), String> {
    let pages = draw(export);
    let mut doc = assemble_pdf(&pages.pages, "Serilog Analyzer - Known risks")?;
    doc.save(path)
        .map_err(|e| format!("Could not save PDF: {e}"))?;
    Ok(())
}

fn draw(export: &RisksExport) -> Layout {
    let mut p = Layout::new("Known risks");
    text(
        &mut p.buf,
        MARGIN,
        p.y,
        "F2",
        18.0,
        "Known security problems",
        (0.08, 0.08, 0.09),
    );
    p.y -= 18.0;
    p.muted_line(&format!("Written {}", export.generated_at));
    if !export.checked_at.is_empty() {
        p.muted_line(&format!("Last checked {}", export.checked_at));
    }
    if let Some(app) = &export.only_app {
        p.muted_line(&format!("Only {app}"));
    }
    p.wrapped_text(&result_line(&export.risks), "F2", 11.0, INK);
    if export.changed {
        p.wrapped_text(
            "The apps or branches changed after this check. Check again before you send a new list.",
            "F1",
            9.0,
            (0.70, 0.28, 0.08),
        );
    }
    for missing in &export.report.missing {
        p.wrapped_text(missing, "F1", 9.0, (0.70, 0.28, 0.08));
    }
    p.wrapped_text(
        "A package on this list is not proof that the app can be attacked through it. Mistakes in the app's own code are never on these lists.",
        "F1",
        9.0,
        MUTED,
    );
    p.y -= 4.0;

    p.heading("Apps checked");
    if export.report.apps.is_empty() {
        p.muted_line("No apps were listed.");
    }
    for checked in &export.report.apps {
        if export
            .only_app
            .as_ref()
            .is_some_and(|name| checked.app.name() != *name)
        {
            continue;
        }
        p.wrapped_text(
            &app_line(&checked.app, checked.commit_date.as_deref()),
            "F2",
            10.0,
            INK,
        );
        if checked.packages > 0 {
            p.muted_line(&format!("{} packages checked", checked.packages));
        }
        for note in checked.server.iter().chain(checked.notes.iter()) {
            p.wrapped_text(note, "F1", 9.0, MUTED);
        }
        p.y -= 4.0;
    }

    if export.risks.is_empty() {
        p.heading("Result");
        p.wrapped_text(
            "No known problems were found in what was checked.",
            "F1",
            10.0,
            INK,
        );
        p.finish_page();
        return p;
    }

    for (urgency, title, about) in GROUPS {
        let group: Vec<&Risk> = export
            .risks
            .iter()
            .filter(|r| r.urgency() == urgency)
            .collect();
        if group.is_empty() {
            continue;
        }
        p.heading(&format!("{title} ({})", group.len()));
        p.wrapped_text(about, "F1", 9.0, MUTED);
        p.y -= 4.0;
        for risk in group {
            draw_risk(&mut p, risk);
        }
    }
    p.finish_page();
    p
}

fn draw_risk(p: &mut Layout, risk: &Risk) {
    p.ensure(88.0);
    p.wrapped_text(&risk_title(risk), "F2", 12.0, INK);
    p.wrapped_text(&kind_line(risk), "F1", 9.0, MUTED);
    p.wrapped_text(&format!("What to do: {}", risk.action()), "F1", 10.0, INK);
    p.wrapped_text("Where it is used", "F2", 10.0, INK);
    for used in &risk.uses {
        let how = if used.direct {
            "named by the app"
        } else {
            "brought in by another package"
        };
        p.wrapped_text(
            &format!("{}: {} ({how})", used.app, used.parts.join(", ")),
            "F1",
            9.0,
            INK,
        );
    }
    if risk.problems.is_empty() {
        p.y -= 8.0;
        return;
    }
    p.wrapped_text("Known problems", "F2", 10.0, INK);
    for problem in &risk.problems {
        p.ensure(64.0);
        p.wrapped_text(
            &format!(
                "{}  {}  {}",
                problem.label(),
                problem.severity.label(),
                problem.title
            ),
            "F2",
            10.0,
            severity_rgb(problem.severity),
        );
        if !problem.effect.is_empty() {
            p.wrapped_text(&problem.effect, "F1", 9.0, INK);
        }
        if let Some(exploited) = &problem.exploited {
            let mut line = format!(
                "On the list of problems used in attacks since {}.",
                long_day(&exploited.since)
            );
            if exploited.ransomware {
                line.push_str(" Also used for ransomware.");
            }
            p.wrapped_text(&line, "F1", 9.0, (0.70, 0.18, 0.12));
        }
        if let Some(url) = problem.cve_url() {
            p.muted_line("CVE");
            p.link_line(&url);
        }
        if problem.cve.is_some() || problem.id.starts_with("GHSA-") {
            p.muted_line("Advisory");
            p.link_line(&problem.advisory_url());
        } else {
            p.muted_line("Public page");
            p.link_line(&problem.url());
        }
        p.y -= 6.0;
    }
    p.y -= 6.0;
}

fn risk_title(risk: &Risk) -> String {
    match (risk.kind, &risk.fix, &risk.ended) {
        (Kind::DotNet, _, Some(day)) => {
            format!("{}  no security updates since {}", risk.name, long_day(day))
        }
        (Kind::FrameworkSite, ..) => risk.name.clone(),
        (_, Some(fix), _) => format!("{}  {} -> {fix}", risk.name, risk.version),
        (_, None, _) if !risk.version.is_empty() => {
            format!("{}  {}, no fixed version listed", risk.name, risk.version)
        }
        _ => risk.name.clone(),
    }
}

fn kind_line(risk: &Risk) -> String {
    let kind = match risk.kind {
        Kind::Package(Ecosystem::NuGet) => "NuGet package",
        Kind::Package(Ecosystem::Npm) => "npm package",
        Kind::DotNet => ".NET version",
        Kind::FrameworkSite => ".NET Framework website",
    };
    let mut parts = vec![kind.to_string(), risk.severity().label().to_string()];
    if risk.exploited() {
        parts.push("Used in attacks".into());
    }
    if risk.kind == Kind::DotNet {
        parts.push("No updates".into());
    }
    parts.join("  |  ")
}

fn app_line(app: &App, commit: Option<&str>) -> String {
    let mut line = app.name();
    if let Some(branch) = &app.branch {
        line += &format!("  branch {branch}");
    }
    if let Some(day) = commit.filter(|d| !d.is_empty()) {
        line += &format!("  last commit {}", long_day(day));
    }
    if !app.remote.is_empty() {
        line += &format!("  {}", app.remote);
    } else if !app.folder.as_os_str().is_empty() {
        line += &format!("  {}", app.folder.display());
    }
    line
}

fn result_line(risks: &[Risk]) -> String {
    let first = risks
        .iter()
        .filter(|r| r.urgency() == Urgency::First)
        .count();
    match (risks.len(), first) {
        (0, _) => "No known problems were found in what was checked.".into(),
        (1, 0) => "1 thing to update.".into(),
        (n, 0) => format!("{n} things to update. None needs to go first."),
        (n, first) => format!("{n} to update. Start with the {first} under Fix first."),
    }
}

fn severity_rgb(severity: Severity) -> (f32, f32, f32) {
    match severity {
        Severity::Critical | Severity::High => (0.70, 0.18, 0.12),
        Severity::Moderate => (0.70, 0.42, 0.08),
        Severity::Low => INK,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cve::{CheckedApp, Problem, Use};
    use crate::packages::Ecosystem;

    fn sample() -> RisksExport {
        let risk = Risk {
            kind: Kind::Package(Ecosystem::NuGet),
            name: "AutoMapper".into(),
            version: "16.2.0".into(),
            uses: vec![Use {
                app: "Shop".into(),
                parts: vec!["Shop.Web".into()],
                direct: true,
            }],
            fix: Some("16.3.0".into()),
            ended: None,
            problems: vec![Problem {
                id: "GHSA-xxxx".into(),
                cve: Some("CVE-2026-1234".into()),
                title: "Stops the app".into(),
                severity: Severity::High,
                effect: "An attacker can make the app stop.".into(),
                exploited: None,
            }],
        };
        RisksExport {
            generated_at: "2026-12-31 08:00".into(),
            checked_at: "31 December 2026 at 08:00".into(),
            only_app: None,
            changed: false,
            report: Report {
                checked_ms: 0,
                risks: vec![risk.clone()],
                apps: vec![CheckedApp {
                    app: App {
                        folder: "Shop".into(),
                        remote: "https://sasfin-tfs.visualstudio.com/Wealth%20Digital/_git/Shop"
                            .into(),
                        branch: Some("Otto1890/UAT".into()),
                    },
                    commit_date: Some("2026-12-30".into()),
                    packages: 12,
                    server: Vec::new(),
                    notes: Vec::new(),
                }],
                missing: Vec::new(),
            },
            risks: vec![risk],
        }
    }

    #[test]
    fn risks_pdf_includes_the_cve_url_and_the_fix() {
        let export = sample();
        let path = std::env::temp_dir().join(format!("known-risks-{}.pdf", std::process::id()));
        write_risks_pdf(&path, &export).expect("write pdf");
        let bytes = std::fs::read(&path).expect("read pdf");
        let _ = std::fs::remove_file(&path);
        assert!(bytes.starts_with(b"%PDF"));
        let doc = lopdf::Document::load_mem(&bytes).expect("parse pdf");
        let pages: Vec<u32> = (1..=doc.get_pages().len() as u32).collect();
        let text = doc.extract_text(&pages).unwrap_or_default();
        assert!(text.contains("AutoMapper"), "{text}");
        assert!(text.contains("16.3.0"), "{text}");
        assert!(
            text.contains("https://nvd.nist.gov/vuln/detail/CVE-2026-1234"),
            "{text}"
        );
        assert!(
            text.contains("https://github.com/advisories/GHSA-xxxx"),
            "{text}"
        );
        assert!(text.contains("Shop.Web"), "{text}");
        assert!(
            text.contains("An attacker can make the app stop."),
            "{text}"
        );
    }
}
