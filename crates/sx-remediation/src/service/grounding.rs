//! Checks that tie a copilot reply back to the workspace data it was given.
//!
//! The composition root numbers every record it shows the model (`[F1]` for a
//! finding, `[A1]` for an asset). These helpers read those references and CVE
//! ids back out of free text, so a reply can be compared with what the model
//! was actually shown.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::{Captures, Regex};

/// Every distinct CVE id in `text`, upper-cased.
#[must_use]
pub fn cve_ids(text: &str) -> BTreeSet<String> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bCVE-\d{4}-\d{4,}\b").ok())
        .as_ref()
        .map(|re| {
            re.find_iter(text)
                .map(|m| m.as_str().to_uppercase())
                .collect()
        })
        .unwrap_or_default()
}

/// Normalise the record references in `reply` and drop those not in `known`.
///
/// Returns the cleaned reply and the known references it cites, in order of
/// first use. `[F1, F2]` becomes `[F1] [F2]`; a bracket holding only unknown
/// references, or a range such as `[F1-F6]` that cites nothing in particular,
/// disappears.
#[must_use]
pub fn resolve_references(reply: &str, known: &BTreeSet<String>) -> (String, Vec<String>) {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"[ \t]?\[\s*([FA]\d{1,4}(?:\s*(?:,|;|&|dan|and|-|–)\s*[FA]\d{1,4})*)\s*\]").ok()
    });
    let Some(re) = re.as_ref() else {
        return (reply.to_owned(), Vec::new());
    };
    let mut cited: Vec<String> = Vec::new();
    let cleaned = re.replace_all(reply, |c: &Captures<'_>| {
        let whole = c.get(0).map_or("", |m| m.as_str());
        let inner = c.get(1).map_or("", |m| m.as_str());
        let refs: Vec<&str> = inner
            .split(|ch: char| !ch.is_ascii_alphanumeric())
            .filter(|r| known.contains(*r) && !inner.contains(['-', '–']))
            .collect();
        for r in &refs {
            if !cited.iter().any(|c| c == r) {
                cited.push((*r).to_owned());
            }
        }
        if refs.is_empty() {
            return String::new();
        }
        let lead = if whole.starts_with('[') { "" } else { " " };
        let list: Vec<String> = refs.iter().map(|r| format!("[{r}]")).collect();
        format!("{lead}{}", list.join(" "))
    });
    (cleaned.into_owned(), cited)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn known(refs: &[&str]) -> BTreeSet<String> {
        refs.iter().map(|r| (*r).to_owned()).collect()
    }

    #[test]
    fn cve_ids_are_deduplicated_and_upper_cased() {
        let ids = cve_ids("cve-2021-44228, CVE-2021-44228 and CVE-2024-12345; not CVE-20-1");
        assert_eq!(
            ids.into_iter().collect::<Vec<_>>(),
            ["CVE-2021-44228", "CVE-2024-12345"]
        );
    }

    #[test]
    fn unknown_references_are_dropped_and_known_ones_kept_in_order() {
        let (text, cited) = resolve_references(
            "Fix [F2, F9] then [F1]. Skip [F7]. [F2]. All [F1-F2]",
            &known(&["F1", "F2"]),
        );
        assert_eq!(text, "Fix [F2] then [F1]. Skip. [F2]. All");
        assert_eq!(cited, ["F2", "F1"]);
    }

    #[test]
    fn ordinary_brackets_and_owasp_codes_are_untouched() {
        let s = "OWASP A03 [see docs] arr[0] [REDACTED]";
        assert_eq!(resolve_references(s, &known(&["A3"])).0, s);
    }
}
