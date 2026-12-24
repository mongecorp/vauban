/// The CVE among `ids`, when they name one alone.
pub fn the_one_cve(ids: &[String]) -> Option<&String> {
    let mut cves = ids.iter().filter(|id| id.starts_with("CVE-"));
    let first = cves.next()?;
    cves.all(|cve| cve == first).then_some(first)
}

/// An advisory id as the feeds spell it: `CVE-` ids in capitals, `GHSA-` ids with their prefix in
/// capitals and the rest in lower case; any other id as typed, without surrounding spaces.
pub fn spelled_as_feeds_do(id: &str) -> String {
    let id = id.trim();
    let prefix = id.get(..5).unwrap_or_default();
    if id
        .get(..4)
        .is_some_and(|cve| cve.eq_ignore_ascii_case("CVE-"))
    {
        id.to_ascii_uppercase()
    } else if prefix.eq_ignore_ascii_case("GHSA-") {
        format!("GHSA-{}", id[5..].to_ascii_lowercase())
    } else {
        id.to_owned()
    }
}
