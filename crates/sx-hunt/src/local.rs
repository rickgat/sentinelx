//! Evaluates a hunt query directly over a set of event rows.
//!
//! Gives the platform a working hunt surface over the events it ingested
//! itself, without a `ClickHouse` cluster. Queries reach this module only
//! after [`crate::compile::compile`] accepted them, so columns, aggregates
//! and limits have already been checked; the output has the same column
//! names the compiled SQL would produce.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde_json::{json, Value as Json};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::ast::{AggCall, AggKind, Comparison, HuntQuery, Predicate, Stage, TimeBound, Value};
use crate::compile::MAX_TOP_N;
use crate::executor::RowMap;

/// Run `query` over `rows` (newest first), as of `now`.
#[must_use]
pub fn evaluate(query: &HuntQuery, rows: Vec<RowMap>, now: OffsetDateTime) -> Vec<RowMap> {
    let mut rows = rows;
    let (mut summarize, mut project, mut top, mut window) = (None, None, None, None);
    for stage in &query.stages {
        match stage {
            Stage::Where(w) => rows.retain(|r| holds(&w.predicate, r)),
            Stage::Summarize(s) => summarize = Some(s),
            Stage::Project(p) => project = Some(p),
            Stage::Top(t) => top = Some(t),
            Stage::TimeWindow(t) => window = Some(t),
        }
    }
    if let Some(window) = window {
        rows.retain(|r| in_window(window, r, now));
    }
    if let Some(s) = summarize {
        rows = summarise(&s.aggregations, &s.by, &rows);
    }
    if let Some(t) = top {
        rows.sort_by(|a, b| order(a.get(&t.by), b.get(&t.by), t.descending));
        rows.truncate(usize::try_from(t.n).unwrap_or(0));
    } else {
        rows.truncate(usize::try_from(MAX_TOP_N).unwrap_or(usize::MAX));
    }
    if let (Some(p), None) = (project, summarize) {
        for row in &mut rows {
            row.retain(|column, _| p.fields.contains(column));
        }
    }
    rows
}

/// Parse the timestamps log sources emit: RFC 3339, the same with a
/// colon-less offset (Suricata), or a bare date.
#[must_use]
pub fn parse_time(raw: &str) -> Option<OffsetDateTime> {
    let raw = raw.trim();
    if let Ok(t) = OffsetDateTime::parse(raw, &Rfc3339) {
        return Some(t);
    }
    if raw.len() == 10 && raw.is_ascii() {
        return OffsetDateTime::parse(&format!("{raw}T00:00:00Z"), &Rfc3339).ok();
    }
    let split = raw.len().checked_sub(2)?;
    if !raw.is_ascii()
        || !matches!(
            raw.as_bytes().get(raw.len().checked_sub(5)?),
            Some(b'+' | b'-')
        )
    {
        return None;
    }
    OffsetDateTime::parse(
        &format!("{}:{}", raw.get(..split)?, raw.get(split..)?),
        &Rfc3339,
    )
    .ok()
}

fn in_window(window: &TimeBound, row: &RowMap, now: OffsetDateTime) -> bool {
    let Some(at) = row
        .get("event_time")
        .and_then(Json::as_str)
        .and_then(parse_time)
    else {
        return false;
    };
    match window {
        TimeBound::Ago(d) => {
            let secs = i64::try_from(d.unit.to_seconds(d.value)).unwrap_or(i64::MAX);
            now.checked_sub(time::Duration::seconds(secs))
                .is_none_or(|from| at >= from)
        }
        TimeBound::Between { from, to } => {
            parse_time(from).is_some_and(|f| at >= f) && parse_time(to).is_some_and(|t| at < t)
        }
    }
}

fn holds(p: &Predicate, row: &RowMap) -> bool {
    match p {
        Predicate::Compare { field, cmp, value } => {
            let cell = row.get(field).unwrap_or(&Json::Null);
            match cmp {
                Comparison::Eq => compare(cell, value) == Some(Ordering::Equal),
                Comparison::Neq => compare(cell, value) != Some(Ordering::Equal),
                Comparison::Gt => compare(cell, value) == Some(Ordering::Greater),
                Comparison::Lt => compare(cell, value) == Some(Ordering::Less),
                Comparison::Contains => text(cell, value).is_some_and(|(c, v)| c.contains(v)),
                Comparison::StartsWith => text(cell, value).is_some_and(|(c, v)| c.starts_with(v)),
            }
        }
        Predicate::In { field, values } => {
            let cell = row.get(field).unwrap_or(&Json::Null);
            values
                .iter()
                .any(|v| compare(cell, v) == Some(Ordering::Equal))
        }
        Predicate::And(all) => all.iter().all(|p| holds(p, row)),
        Predicate::Or(any) => any.iter().any(|p| holds(p, row)),
        Predicate::Not(inner) => !holds(inner, row),
    }
}

fn text<'a>(cell: &'a Json, value: &'a Value) -> Option<(&'a str, &'a str)> {
    match value {
        Value::String(v) => cell.as_str().map(|c| (c, v.as_str())),
        Value::Int(_) | Value::Float(_) => None,
    }
}

/// `None` when the cell is absent or of another type than the literal.
fn compare(cell: &Json, value: &Value) -> Option<Ordering> {
    match value {
        Value::String(v) => cell.as_str().map(|c| c.cmp(v.as_str())),
        Value::Int(v) => cell.as_i64().map_or_else(
            || {
                #[allow(clippy::cast_precision_loss)] // only reached for a float cell
                let v = *v as f64;
                cell.as_f64().and_then(|c| c.partial_cmp(&v))
            },
            |c| Some(c.cmp(v)),
        ),
        Value::Float(v) => cell.as_f64().and_then(|c| c.partial_cmp(v)),
    }
}

/// Sort order for `top`; rows without a value always come last.
fn order(a: Option<&Json>, b: Option<&Json>, descending: bool) -> Ordering {
    let (a, b) = (a.unwrap_or(&Json::Null), b.unwrap_or(&Json::Null));
    match (a.is_null(), b.is_null()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    let natural = match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => x.total_cmp(&y),
        _ => match (a.as_str(), b.as_str()) {
            (Some(x), Some(y)) => x.cmp(y),
            _ => a.to_string().cmp(&b.to_string()),
        },
    };
    if descending {
        natural.reverse()
    } else {
        natural
    }
}

fn summarise(aggregations: &[AggCall], by: &[String], rows: &[RowMap]) -> Vec<RowMap> {
    let mut groups: BTreeMap<String, Vec<&RowMap>> = BTreeMap::new();
    if by.is_empty() {
        groups.insert(String::new(), rows.iter().collect());
    } else {
        for row in rows {
            let key: Vec<&Json> = by
                .iter()
                .map(|c| row.get(c).unwrap_or(&Json::Null))
                .collect();
            groups.entry(json!(key).to_string()).or_default().push(row);
        }
    }
    groups
        .into_values()
        .map(|members| {
            let mut out = RowMap::new();
            for column in by {
                let cell = members.first().and_then(|r| r.get(column)).cloned();
                out.insert(column.clone(), cell.unwrap_or(Json::Null));
            }
            for agg in aggregations {
                out.insert(agg.output_name(), aggregate(agg, &members));
            }
            out
        })
        .collect()
}

fn aggregate(agg: &AggCall, rows: &[&RowMap]) -> Json {
    let cells = || {
        let field = agg.field.as_deref().unwrap_or_default();
        rows.iter()
            .filter_map(move |r| r.get(field))
            .filter(|v| !v.is_null())
    };
    match agg.kind {
        AggKind::Count => json!(rows.len()),
        AggKind::Dcount | AggKind::MakeSet => {
            let distinct: BTreeMap<String, &Json> = cells().map(|v| (v.to_string(), v)).collect();
            if agg.kind == AggKind::Dcount {
                json!(distinct.len())
            } else {
                Json::Array(distinct.into_values().cloned().collect())
            }
        }
        AggKind::Avg => {
            let values: Vec<f64> = cells().filter_map(Json::as_f64).collect();
            if values.is_empty() {
                return Json::Null;
            }
            #[allow(clippy::cast_precision_loss)] // row counts are far below 2^52
            let n = values.len() as f64;
            json!(values.iter().sum::<f64>() / n)
        }
        AggKind::Percentile => {
            let q = match agg.arg2 {
                Some(Value::Float(q)) => q,
                _ => return Json::Null,
            };
            let mut values: Vec<f64> = cells().filter_map(Json::as_f64).collect();
            values.sort_by(f64::total_cmp);
            quantile(&values, q).map_or(Json::Null, |v| json!(v))
        }
    }
}

/// Linear interpolation between closest ranks, like `ClickHouse`'s `quantile`.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)] // `rank` lies in 0..len, and len is far below 2^52
fn quantile(sorted: &[f64], q: f64) -> Option<f64> {
    let last = sorted.len().checked_sub(1)?;
    let rank = q.clamp(0.0, 1.0) * last as f64;
    let low = *sorted.get(rank.floor() as usize)?;
    let high = *sorted.get(rank.ceil() as usize)?;
    Some((high - low).mul_add(rank.fract(), low))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::compile::compile;
    use crate::parser::parse;

    fn row(time: &str, user: Option<&str>, severity: i64) -> RowMap {
        RowMap::from([
            ("event_time".to_owned(), json!(time)),
            ("user_name".to_owned(), json!(user)),
            ("severity_id".to_owned(), json!(severity)),
        ])
    }

    fn run(query: &str) -> Vec<RowMap> {
        let ast = parse(query).unwrap();
        compile(&ast, "t").unwrap();
        let rows = vec![
            row("2026-06-12T10:30:00Z", Some("alice"), 5),
            row("2026-06-12T10:00:00.000000+0000", Some("bob"), 3),
            row("2026-06-11T10:00:00Z", Some("alice"), 1),
            row("2026-06-01T10:00:00Z", None, 2),
        ];
        let now = parse_time("2026-06-12T11:00:00Z").unwrap();
        evaluate(&ast, rows, now)
    }

    fn users(rows: &[RowMap]) -> Vec<&str> {
        rows.iter()
            .map(|r| r["user_name"].as_str().unwrap_or("-"))
            .collect()
    }

    #[test]
    fn filters_and_time_window() {
        let users_of = |q: &str| users(&run(q)).join(",");
        assert_eq!(
            users_of(r#"events_raw | where user_name == "alice""#),
            "alice,alice"
        );
        assert_eq!(
            users_of(r#"events_raw | where not (user_name startswith "al")"#),
            "bob,-"
        );
        assert_eq!(
            users_of(r#"events_raw | where user_name contains "o" or severity_id > 4"#),
            "alice,bob"
        );
        assert_eq!(
            users_of(r#"events_raw | where user_name in ("bob", "carol")"#),
            "bob"
        );
    }

    #[test]
    fn top_sorts_and_limits_before_projecting() {
        let rows = run("events_raw | project user_name | top 2 by severity_id desc");
        assert_eq!(users(&rows), ["alice", "bob"]);
        assert_eq!(rows[0].len(), 1);
        let rows = run("events_raw | top 1 by severity_id asc");
        assert_eq!(rows[0]["severity_id"], 1);
    }

    #[test]
    fn summarise_groups_counts_and_ranks_by_the_count() {
        let rows = run(
            "events_raw | summarize count(), avg(severity_id) by user_name | top 1 by count_ desc",
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["user_name"], "alice");
        assert_eq!(rows[0]["count_"], 2);
        assert_eq!(rows[0]["avg_severity_id"], 3.0);
        let rows = run(r#"events_raw | where user_name == "zoe" | summarize count()"#);
        assert_eq!(rows[0]["count_"], 0);
    }

    #[test]
    fn ago_window_excludes_older_events() {
        let ast = HuntQuery {
            source: crate::ast::Source {
                name: "events_raw".to_owned(),
            },
            stages: vec![Stage::TimeWindow(TimeBound::Ago(crate::ast::Duration {
                value: 1,
                unit: crate::ast::DurationUnit::Hour,
            }))],
        };
        let now = parse_time("2026-06-12T11:00:00Z").unwrap();
        let rows = vec![
            row("2026-06-12T10:30:00Z", None, 1),
            row("2026-06-12T09:59:59Z", None, 2),
            row("not a time", None, 3),
        ];
        assert_eq!(evaluate(&ast, rows, now).len(), 1);
    }

    #[test]
    fn quantile_interpolates() {
        assert_eq!(quantile(&[1.0, 2.0, 3.0, 4.0], 0.5), Some(2.5));
        assert_eq!(quantile(&[], 0.5), None);
    }
}
