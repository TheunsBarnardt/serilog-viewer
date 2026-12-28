//! Attack map: groups the calls of an incident into boxes, links them, and lays them out.
//! The same layout is drawn as SVG on the page and as shapes in the PDF report.

use crate::evidence::{mask_record, mask_tail, Call, IpLink, Record, RecordKind};
use crate::investigate::{source_name, Incident, Investigation, Stage};
use crate::ui::format_count;
use dioxus::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const BOX_W: f64 = 204.0;
pub const BOX_H: f64 = 74.0;
pub const HEAD_H: f64 = 30.0;
const GAP_X: f64 = 58.0;
const GAP_Y: f64 = 16.0;
const PER_COLUMN: usize = 6;
const PER_OPEN_COLUMN: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Source,
    Rejected,
    Succeeded,
    Changed,
    Exposed,
}

impl Outcome {
    pub const ALL: [Outcome; 5] = [
        Self::Source,
        Self::Rejected,
        Self::Succeeded,
        Self::Changed,
        Self::Exposed,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Source => "Source",
            Self::Rejected => "Rejected or failed",
            Self::Succeeded => "Succeeded",
            Self::Changed => "Changed something",
            Self::Exposed => "Data likely exposed",
        }
    }

    pub fn css(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Rejected => "rejected",
            Self::Succeeded => "succeeded",
            Self::Changed => "changed",
            Self::Exposed => "exposed",
        }
    }

    fn of(stage: Stage) -> Self {
        match stage {
            Stage::Probing => Self::Rejected,
            Stage::WayIn | Stage::Access => Self::Succeeded,
            Stage::Changed => Self::Changed,
            Stage::Data => Self::Exposed,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MapBox {
    pub id: String,
    /// `None` for a source.
    pub stage: Option<Stage>,
    pub column: usize,
    pub title: String,
    pub outcome: Outcome,
    /// Indices into [`Investigation::calls`].
    pub calls: Vec<usize>,
    pub first_ms: i64,
    pub last_ms: i64,
    /// `200 x46, 500 x29`
    pub results: String,
    /// Set on source boxes.
    pub source_key: Option<String>,
    /// How many boxes are folded into this one.
    pub folded: usize,
    /// Position in time order, for the replay.
    pub order: usize,
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    pub from: usize,
    pub to: usize,
    /// True when the logs show the link. False when only the timing or a likely match does.
    pub proven: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AttackMap {
    pub boxes: Vec<MapBox>,
    pub links: Vec<Link>,
    pub headers: Vec<String>,
    pub width: f64,
    pub height: f64,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct MapFilter {
    /// [`crate::investigate::Source::key`]
    pub source: Option<String>,
    /// [`crate::investigate::Affected::key`]
    pub record: Option<String>,
}

pub fn column_x(column: usize) -> f64 {
    column as f64 * (BOX_W + GAP_X)
}

/// `open` holds the headers of columns that are shown in full.
pub fn build(
    inv: &Investigation,
    incident: &Incident,
    filter: &MapFilter,
    open: &BTreeSet<String>,
    redact: bool,
) -> AttackMap {
    build_inner(inv, incident, filter, open, redact, false)
}

/// Every source and endpoint, with nothing folded. Used by the incident PDF.
pub fn build_full(inv: &Investigation, incident: &Incident, redact: bool) -> AttackMap {
    build_inner(
        inv,
        incident,
        &MapFilter::default(),
        &BTreeSet::new(),
        redact,
        true,
    )
}

fn build_inner(
    inv: &Investigation,
    incident: &Incident,
    filter: &MapFilter,
    open: &BTreeSet<String>,
    redact: bool,
    full: bool,
) -> AttackMap {
    let calls = &inv.calls;
    let mut source_of: HashMap<usize, usize> = HashMap::new();
    for (n, source) in incident.sources.iter().enumerate() {
        source_of.extend(source.calls.iter().map(|&i| (i, n)));
    }
    let only: Option<HashSet<usize>> = filter.record.as_ref().map(|key| {
        let item = incident.affected.iter().find(|a| &a.key == key);
        item.map(|a| a.calls.iter().copied().collect())
            .unwrap_or_default()
    });
    let steps = incident.steps.iter().filter(|(i, _)| {
        let source = source_of.get(i).map(|&n| incident.sources[n].key.as_str());
        filter
            .source
            .as_deref()
            .is_none_or(|want| source == Some(want))
            && only.as_ref().is_none_or(|set| set.contains(i))
    });

    let mut by_source: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut by_stage: BTreeMap<Stage, BTreeMap<&str, Vec<usize>>> = BTreeMap::new();
    for &(i, stage) in steps {
        if let Some(&n) = source_of.get(&i) {
            by_source.entry(n).or_default().push(i);
        }
        by_stage
            .entry(stage)
            .or_default()
            .entry(&calls[i].route_key)
            .or_default()
            .push(i);
    }

    let mut map = AttackMap::default();
    if by_stage.is_empty() {
        return map;
    }
    let sources: Vec<Group> = by_source
        .into_iter()
        .map(|(n, idx)| {
            let source = &incident.sources[n];
            Group {
                id: source.key.clone(),
                title: source_name(&source.label, redact),
                weight: (source.score as usize, idx.len()),
                calls: idx,
                source_key: Some(source.key.clone()),
            }
        })
        .collect();
    map.add_column(calls, "Source", None, sources, open, full);
    for (stage, routes) in by_stage {
        let groups = routes
            .into_iter()
            .map(|(route, idx)| {
                let first = &calls[idx[0]];
                let notable = first.attack.is_some() || first.effect.is_sensitive_change();
                Group {
                    id: format!("{}:{route}", stage.label()),
                    title: first.route.clone(),
                    weight: (usize::from(notable), idx.len()),
                    calls: idx,
                    source_key: None,
                }
            })
            .collect();
        map.add_column(calls, stage.label(), Some(stage), groups, open, full);
    }

    map.links = link_boxes(calls, &map.boxes, redact);
    let mut order: Vec<usize> = (0..map.boxes.len()).collect();
    order.sort_by_key(|&b| (map.boxes[b].first_ms, map.boxes[b].column));
    for (position, b) in order.into_iter().enumerate() {
        map.boxes[b].order = position;
    }
    map.place();
    map
}

struct Group {
    id: String,
    title: String,
    /// The heaviest groups get their own box.
    weight: (usize, usize),
    calls: Vec<usize>,
    source_key: Option<String>,
}

impl AttackMap {
    fn add_column(
        &mut self,
        calls: &[Call],
        header: &str,
        stage: Option<Stage>,
        mut groups: Vec<Group>,
        open: &BTreeSet<String>,
        full: bool,
    ) {
        let column = self.headers.len();
        self.headers.push(header.to_string());
        let limit = if full {
            usize::MAX
        } else if open.contains(header) {
            PER_OPEN_COLUMN
        } else {
            PER_COLUMN
        };
        groups.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.id.cmp(&b.id)));
        // Folding a single box would save no room.
        let rest = if groups.len() > limit {
            groups.split_off(limit - 1)
        } else {
            Vec::new()
        };
        groups.sort_by_key(|g| calls[g.calls[0]].time_ms);

        let outcome = stage.map(Outcome::of).unwrap_or(Outcome::Source);
        let mut push = |id: String, title: String, idx: Vec<usize>, source_key, folded| {
            self.boxes.push(MapBox {
                id,
                stage,
                column,
                title,
                outcome,
                first_ms: calls[idx[0]].time_ms,
                last_ms: idx.last().map(|&i| calls[i].time_ms).unwrap_or(0),
                results: results(calls, &idx),
                calls: idx,
                source_key,
                folded,
                order: 0,
                x: 0.0,
                y: 0.0,
            });
        };
        for g in groups {
            push(g.id, g.title, g.calls, g.source_key, 0);
        }
        if !rest.is_empty() {
            let folded = rest.len();
            let noun = if stage.is_some() {
                "endpoints"
            } else {
                "sources"
            };
            let mut idx: Vec<usize> = rest.into_iter().flat_map(|g| g.calls).collect();
            idx.sort_unstable();
            push(
                format!("{header}:more"),
                format!("{} more {noun}", format_count(folded)),
                idx,
                None,
                folded,
            );
        }
    }

    fn place(&mut self) {
        let mut rows = vec![0usize; self.headers.len()];
        for b in &mut self.boxes {
            b.x = column_x(b.column);
            b.y = HEAD_H + rows[b.column] as f64 * (BOX_H + GAP_Y);
            rows[b.column] += 1;
        }
        let tallest = rows.iter().copied().max().unwrap_or(0);
        for b in &mut self.boxes {
            b.y += (tallest - rows[b.column]) as f64 * (BOX_H + GAP_Y) / 2.0;
        }
        self.width = column_x(rows.len()) - GAP_X;
        self.height = HEAD_H + tallest as f64 * (BOX_H + GAP_Y) - GAP_Y;
    }
}

// ---- Links ----

/// First and last call that carried each value.
type Seen<T> = BTreeMap<T, (i64, i64)>;

#[derive(Default)]
struct Traits<'a> {
    tokens: Seen<u64>,
    users: Seen<&'a str>,
    records: Seen<&'a Record>,
    recorded_ips: Seen<&'a str>,
    any_ips: Seen<&'a str>,
}

fn note<T: Ord>(seen: &mut Seen<T>, value: T, ms: i64) {
    let span = seen.entry(value).or_insert((ms, ms));
    *span = (span.0.min(ms), span.1.max(ms));
}

/// A value that both have, where `a` had it before `b` did.
fn carried<T: Ord + Copy>(a: &Seen<T>, b: &Seen<T>) -> Option<T> {
    a.iter()
        .find(|(v, from)| b.get(v).is_some_and(|to| from.0 <= to.1))
        .map(|(v, _)| *v)
}

impl<'a> Traits<'a> {
    fn of(calls: &'a [Call], idx: &[usize]) -> Self {
        let mut t = Self::default();
        for call in idx.iter().map(|&i| &calls[i]) {
            let ms = call.time_ms;
            if let Some(token) = &call.token {
                note(&mut t.tokens, token.key, ms);
                if let Some(user) = &token.user {
                    note(&mut t.users, user.as_str(), ms);
                }
            }
            if let Some(user) = &call.user {
                note(&mut t.users, user.as_str(), ms);
            }
            for record in &call.records {
                if record.kind == RecordKind::User {
                    note(&mut t.users, record.value.as_str(), ms);
                } else {
                    note(&mut t.records, record, ms);
                }
            }
            if let Some(ip) = call.ip.ip() {
                note(&mut t.any_ips, ip, ms);
                if call.ip.is_proven() {
                    note(&mut t.recorded_ips, ip, ms);
                }
            }
        }
        t
    }
}

struct Relation {
    strength: u8,
    proven: bool,
    reason: String,
}

fn relate(a: &Traits, b: &Traits, redact: bool) -> Relation {
    let proven = |strength, reason| Relation {
        strength,
        proven: true,
        reason,
    };
    if carried(&a.tokens, &b.tokens).is_some() {
        return proven(5, "Same login token".to_string());
    }
    if let Some(user) = carried(&a.users, &b.users) {
        let user = if redact {
            mask_tail(user)
        } else {
            user.to_string()
        };
        return proven(4, format!("Same user ID: {user}"));
    }
    if let Some(record) = carried(&a.records, &b.records) {
        let value = if redact {
            mask_record(record)
        } else {
            record.value.clone()
        };
        return proven(
            3,
            format!("Same {}: {value}", record.kind.label().to_lowercase()),
        );
    }
    if let Some(ip) = carried(&a.recorded_ips, &b.recorded_ips) {
        return proven(2, format!("Same address: {ip}"));
    }
    if let Some(ip) = carried(&a.any_ips, &b.any_ips) {
        return Relation {
            strength: 1,
            proven: false,
            reason: format!("Probably the same address: {ip}"),
        };
    }
    Relation {
        strength: 0,
        proven: false,
        reason: "Timing only: this came next".into(),
    }
}

/// Each box gets its strongest earlier link, plus up to two more that the logs prove.
fn link_boxes(calls: &[Call], boxes: &[MapBox], redact: bool) -> Vec<Link> {
    let traits: Vec<Traits> = boxes.iter().map(|b| Traits::of(calls, &b.calls)).collect();
    let mut links = Vec::new();
    for (to, target) in boxes.iter().enumerate() {
        if target.stage.is_none() {
            continue;
        }
        let mut options: Vec<(usize, Relation)> = boxes
            .iter()
            .enumerate()
            .filter(|(_, b)| b.column < target.column && b.first_ms <= target.last_ms)
            .filter_map(|(from, b)| {
                let relation = match b.stage {
                    Some(_) => relate(&traits[from], &traits[to], redact),
                    None => made_calls(calls, b, target)?,
                };
                Some((from, relation))
            })
            .collect();
        options.sort_by_key(|(from, r)| {
            let b = &boxes[*from];
            let gap = (target.first_ms - b.first_ms).abs();
            (std::cmp::Reverse((r.strength, b.column)), gap, *from)
        });
        for (n, (from, relation)) in options.into_iter().take(3).enumerate() {
            if n == 0 || relation.strength >= 3 {
                links.push(Link {
                    from,
                    to,
                    proven: relation.proven,
                    reason: relation.reason,
                });
            }
        }
    }
    // Every source leads somewhere.
    for (from, source) in boxes.iter().enumerate().filter(|(_, b)| b.stage.is_none()) {
        if links.iter().any(|l| l.from == from) {
            continue;
        }
        let first = boxes
            .iter()
            .enumerate()
            .filter_map(|(to, b)| {
                Some((to, b.first_ms, b.stage.and(made_calls(calls, source, b))?))
            })
            .min_by_key(|(_, first_ms, _)| *first_ms);
        if let Some((to, _, relation)) = first {
            links.push(Link {
                from,
                to,
                proven: relation.proven,
                reason: relation.reason,
            });
        }
    }
    links
}

/// Calls of a source inside another box.
fn made_calls(calls: &[Call], source: &MapBox, target: &MapBox) -> Option<Relation> {
    let set: HashSet<usize> = source.calls.iter().copied().collect();
    let shared: Vec<usize> = target
        .calls
        .iter()
        .copied()
        .filter(|i| set.contains(i))
        .collect();
    if shared.is_empty() {
        return None;
    }
    let n = format_count(shared.len());
    let known = shared
        .iter()
        .any(|&i| matches!(calls[i].ip, IpLink::Recorded(_)) || calls[i].user.is_some());
    Some(if known {
        Relation {
            strength: 2,
            proven: true,
            reason: format!("Made {n} of these calls"),
        }
    } else {
        Relation {
            strength: 0,
            proven: false,
            reason: "Grouped by time. The logs do not say who made these calls".into(),
        }
    })
}

/// `200 x46, 500 x29`
fn results(calls: &[Call], idx: &[usize]) -> String {
    let mut counts: BTreeMap<i64, usize> = BTreeMap::new();
    for &i in idx {
        *counts.entry(calls[i].status).or_default() += 1;
    }
    let mut list: Vec<_> = counts.into_iter().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut parts: Vec<String> = list
        .iter()
        .take(3)
        .map(|(s, n)| format!("{s} x{}", format_count(*n)))
        .collect();
    if list.len() > 3 {
        parts.push("...".into());
    }
    parts.join(", ")
}

/// Keeps the end of a route, which is the part that tells endpoints apart.
pub fn short_title(title: &str, max: usize) -> String {
    let count = title.chars().count();
    if count <= max {
        return title.to_string();
    }
    if title.starts_with('/') {
        let tail: String = title.chars().skip(count - (max - 1)).collect();
        // Start at a whole segment when one fits.
        return match tail.find('/') {
            Some(at) if at + 8 < tail.len() => format!("…{}", &tail[at..]),
            _ => format!("…{tail}"),
        };
    }
    format!("{}…", title.chars().take(max - 1).collect::<String>())
}

/// Control points of the curve between two boxes: start, two handles, end.
pub fn curve(a: &MapBox, b: &MapBox) -> [(f64, f64); 4] {
    let start = (a.x + BOX_W, a.y + BOX_H / 2.0);
    let end = (b.x - 7.0, b.y + BOX_H / 2.0);
    let bend = ((end.0 - start.0) / 2.0).max(30.0);
    [start, (start.0 + bend, start.1), (end.0 - bend, end.1), end]
}

// ---- Drawing ----

/// Pan, zoom and dragging run in `attack_map.js`, so they do not wait for a render.
#[component]
pub fn AttackMapView(
    map: AttackMap,
    selected: Option<String>,
    /// Show only the first boxes in time order. `None` shows all of them.
    step: Option<usize>,
    /// `(first, last)` label per box, in box order.
    times: Vec<String>,
    on_select: EventHandler<String>,
    on_unfold: EventHandler<String>,
) -> Element {
    // Changes when boxes appear or move, so the view is fitted again.
    let shape: String = map
        .boxes
        .iter()
        .map(|b| b.id.as_str())
        .collect::<Vec<_>>()
        .join("|");
    use_effect(use_reactive((&shape,), |(shape,)| {
        let shape = serde_json::to_string(&shape).unwrap_or_default();
        let _ = document::eval(&format!(
            "window.attackMap && window.attackMap.sync({shape});"
        ));
    }));

    use_effect(use_reactive((&selected,), |(selected,)| {
        if let Some(id) = selected {
            let id = serde_json::to_string(&id).unwrap_or_default();
            // The side panel is drawn in the same render, so wait for its layout.
            let _ = document::eval(&format!(
                "requestAnimationFrame(() => window.attackMap && window.attackMap.reveal({id}));"
            ));
        }
    }));

    let hidden = |b: usize| step.is_some_and(|s| map.boxes[b].order >= s);
    let picked = selected
        .as_ref()
        .and_then(|id| map.boxes.iter().position(|b| &b.id == id));
    rsx! {
        svg {
            id: "attack-map",
            class: "amap",
            role: "group",
            "aria-label": "Attack map, {map.boxes.len()} steps from left to right in time order",
            defs {
                marker {
                    id: "amap-arrow",
                    view_box: "0 0 8 8",
                    "refX": "6",
                    "refY": "4",
                    "markerWidth": "7",
                    "markerHeight": "7",
                    orient: "auto",
                    path { d: "M0 0L8 4L0 8z", class: "amap-arrow" }
                }
            }
            g { id: "attack-map-view",
                for (column, header) in map.headers.iter().enumerate() {
                    text {
                        key: "h-{header}",
                        class: "amap-head",
                        x: "{column_x(column)}",
                        y: "12",
                        "{header}"
                    }
                }
                for (n, link) in map.links.iter().enumerate() {
                    {
                        let [a, b, c, d] = curve(&map.boxes[link.from], &map.boxes[link.to]);
                        let touches = picked.is_some_and(|p| p == link.from || p == link.to);
                        let class = format!(
                            "amap-link{}{}{}",
                            if link.proven { "" } else { " inferred" },
                            if touches { " lit" } else { "" },
                            if hidden(link.from) || hidden(link.to) { " later" } else { "" },
                        );
                        rsx! {
                            path {
                                key: "l-{n}",
                                class: "{class}",
                                d: "M{a.0} {a.1}C{b.0} {b.1} {c.0} {c.1} {d.0} {d.1}",
                                "data-from": "{map.boxes[link.from].id}",
                                "data-to": "{map.boxes[link.to].id}",
                                "marker-end": "url(#amap-arrow)",
                                title { "{link.reason}" }
                            }
                        }
                    }
                }
                for (n, b) in map.boxes.iter().enumerate() {
                    {
                        let id = b.id.clone();
                        let header = map.headers[b.column].clone();
                        let folded = b.folded > 0;
                        let act = box_action(on_select, on_unfold, id.clone(), header, folded);
                        let on_key = act.clone();
                        let class = format!(
                            "amap-box {}{}{}{}",
                            b.outcome.css(),
                            if picked == Some(n) { " picked" } else { "" },
                            if folded { " folded" } else { "" },
                            if hidden(n) { " later" } else { "" },
                        );
                        let count = format_count(b.calls.len());
                        let noun = if b.calls.len() == 1 { "call" } else { "calls" };
                        rsx! {
                            g {
                                key: "{id}",
                                class: "{class}",
                                transform: "translate({b.x} {b.y})",
                                "data-box": "{id}",
                                "data-x": "{b.x}",
                                "data-y": "{b.y}",
                                role: "button",
                                tabindex: "0",
                                "aria-label": "{b.title}, {b.outcome.label()}, {count} {noun}",
                                onclick: move |_| act(),
                                onkeydown: move |e| {
                                    if e.key() == Key::Enter {
                                        e.prevent_default();
                                        on_key();
                                    }
                                },
                                title { "{b.title}" }
                                rect { class: "amap-body", width: "{BOX_W}", height: "{BOX_H}", rx: "9" }
                                rect { class: "amap-strip", y: "10", width: "3", height: "{BOX_H - 20.0}", rx: "1.5" }
                                text { class: "amap-title", x: "14", y: "23", "{short_title(&b.title, 29)}" }
                                text { class: "amap-line", x: "14", y: "42", "{count} {noun} · {times[n]}" }
                                text { class: "amap-line", x: "14", y: "59", if folded { "Click to show them" } else { "{b.results}" } }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn box_action(
    on_select: EventHandler<String>,
    on_unfold: EventHandler<String>,
    id: String,
    header: String,
    folded: bool,
) -> impl Fn() + Clone + 'static {
    move || {
        if folded {
            on_unfold.call(header.clone())
        } else {
            on_select.call(id.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigate::{analyze, tests::attack_log, Source};

    fn sample(filter: MapFilter) -> (Investigation, AttackMap) {
        let inv = analyze(&attack_log(Some("203.0.113.5")), None);
        let map = build(
            &inv,
            &inv.incident(Source::suspicious),
            &filter,
            &BTreeSet::new(),
            true,
        );
        (inv, map)
    }

    #[test]
    fn runs_left_to_right_and_every_box_has_calls() {
        let (inv, map) = sample(MapFilter::default());
        assert_eq!(
            map.headers,
            vec!["Source", "Probing", "Way in", "Changed", "Data read"]
        );
        assert!(map
            .boxes
            .iter()
            .all(|b| !b.calls.is_empty() && b.calls.iter().all(|&i| i < inv.calls.len())));
        assert!(map
            .links
            .iter()
            .all(|l| map.boxes[l.from].column < map.boxes[l.to].column));
        let linked: HashSet<usize> = map.links.iter().flat_map(|l| [l.from, l.to]).collect();
        assert_eq!(linked.len(), map.boxes.len(), "no box is left hanging");
    }

    #[test]
    fn recorded_addresses_are_proven_and_unknown_ones_are_not() {
        let (_, map) = sample(MapFilter::default());
        assert!(map.links.iter().all(|l| l.proven));
        let inv = analyze(&attack_log(None), None);
        let map = build(
            &inv,
            &inv.incident(Source::suspicious),
            &MapFilter::default(),
            &BTreeSet::new(),
            true,
        );
        assert!(map.links.iter().any(|l| !l.proven));
    }

    #[test]
    fn a_link_needs_the_shared_value_to_come_first() {
        let (inv, map) = sample(MapFilter::default());
        let of = |title: &str| {
            Traits::of(
                &inv.calls,
                &map.boxes
                    .iter()
                    .find(|b| b.title == title && b.stage != Some(Stage::Probing))
                    .unwrap()
                    .calls,
            )
        };
        let (role, read) = (
            of("/Api/Admin/AddUserRoles"),
            of("/Api/Portfolio/Dashboard"),
        );
        assert!(relate(&role, &read, true).proven);
        assert!(
            !relate(&read, &role, true).proven,
            "reading came after the role change"
        );
    }

    #[test]
    fn record_filter_keeps_only_its_calls() {
        let filter = MapFilter {
            record: Some("record:Client:77".into()),
            source: None,
        };
        let (inv, map) = sample(filter);
        assert!(!map.boxes.is_empty());
        for b in &map.boxes {
            assert!(b
                .calls
                .iter()
                .all(|&i| inv.calls[i].records.iter().any(|r| r.value == "77")));
        }
        let none = MapFilter {
            record: Some("record:Client:nobody".into()),
            source: None,
        };
        assert_eq!(sample(none).1, AttackMap::default());
    }

    #[test]
    fn long_columns_fold_and_unfold() {
        let lines: Vec<String> = (0..30)
            .map(|n| format!(
                "{{\"Timestamp\":\"2026-01-05T04:00:{n:02}Z\",\"Level\":\"Information\",\"MessageTemplate\":\"x\",\"Properties\":{{\"RequestMethod\":\"GET\",\"RequestPath\":\"/Api/Crm/Get{}?q=x'+or+1=1--\",\"StatusCode\":200,\"ClientIp\":\"203.0.113.5\"}}}}",
                char::from(b'a' + (n % 26) as u8).to_string().repeat(1 + n / 26)
            ))
            .collect();
        let entries =
            crate::parse::parse_ndjson(&lines.join("\n"), std::path::Path::new("t.json"), 0)
                .entries;
        let inv = analyze(&entries, None);
        let incident = inv.incident(Source::suspicious);
        let total = |map: &AttackMap| {
            map.boxes
                .iter()
                .filter(|b| b.stage.is_some())
                .map(|b| b.calls.len())
                .sum::<usize>()
        };
        let folded = build(
            &inv,
            &incident,
            &MapFilter::default(),
            &BTreeSet::new(),
            true,
        );
        assert_eq!(
            folded.boxes.iter().filter(|b| b.column == 1).count(),
            PER_COLUMN
        );
        assert_eq!(
            folded.boxes.iter().map(|b| b.folded).sum::<usize>(),
            30 - (PER_COLUMN - 1)
        );
        let open = build(
            &inv,
            &incident,
            &MapFilter::default(),
            &BTreeSet::from(["Way in".to_string()]),
            true,
        );
        assert_eq!(open.boxes.iter().filter(|b| b.column == 1).count(), 30);
        assert_eq!((total(&folded), total(&open)), (30, 30));
        let full = build_full(&inv, &incident, true);
        assert_eq!(full.boxes.iter().filter(|b| b.column == 1).count(), 30);
        assert_eq!(full.boxes.iter().map(|b| b.folded).sum::<usize>(), 0);
        assert_eq!(total(&full), 30);
    }

    #[test]
    fn long_routes_keep_their_end() {
        assert_eq!(short_title("/A/B", 20), "/A/B");
        assert_eq!(
            short_title("/WealthApi/Auth/CheckSomething", 24),
            "…/Auth/CheckSomething"
        );
        assert_eq!(
            short_title("203.0.113.5 and a long name", 12),
            "203.0.113.5…"
        );
    }
}
