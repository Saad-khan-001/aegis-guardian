"""Hard evidence first - v1.6 "Hunt and Report - Global, Evidence
First".

Before AEGIS reports any threat to an authority, it must have HARD
EVIDENCE: exact indicators (URL, domain, IP, repo, CVE id) and the
same threat confirmed by 2+ INDEPENDENT sources (different feeds,
or a feed plus an official advisory). A single news story is not
enough to accuse anyone - a weak report can hurt an innocent person
and wastes the authority's time.

Evidence score 0-100:
- +25 per INDEPENDENT source, up to 50 (1 source = 25, 2 = 50).
- +10 per concrete indicator TYPE present (domains, repos, IPs,
  CVEs), up to 40.
- +20 when an official advisory backs it (source is NVD or CISA
  KEV, or a CVE id is present).
- Capped at 100.

Threshold 60: score >= 60 is READY TO REPORT; below is
INSUFFICIENT EVIDENCE - the threat stays on the 7-day watch and
AEGIS re-checks it the next day (evidence can grow: a second
source may report it tomorrow).

ANONYMITY: an evidence pack describes the THREAT only, never the
reporter. It has no name, no email, no phone, no location and no
account of the person running AEGIS. The report module runs the
same anonymity check on the pack text before it is saved (see
aegis/report.py) - a pack that somehow contains personal identity
is refused.

Standard library only.
"""

import datetime
import json
import os
import re

from aegis.daily_target import extract_indicators

# Evidence score 60 or more: strong enough to report.
EVIDENCE_THRESHOLD = 60

# The only two evidence statuses, in exact words.
STATUS_READY = "READY TO REPORT"
STATUS_INSUFFICIENT = "INSUFFICIENT EVIDENCE"

# Points per independent source (max 2 counted = 50), per
# indicator type present (max 4 types = 40), official advisory
# bonus (+20). Maximum possible 110, capped at 100.
POINTS_PER_SOURCE = 25
MAX_SOURCE_POINTS = 50
POINTS_PER_INDICATOR_TYPE = 10
OFFICIAL_ADVISORY_BONUS = 20
MAX_SCORE = 100

# VERIFY: an insufficient-evidence threat is re-checked for this
# many days (same window as v1.5 targeting).
VERIFY_DAYS = 7

# Sources that count as OFFICIAL advisories (a CVE database or a
# government exploited-vulnerability list - not a news story).
OFFICIAL_SOURCES = {"NVD", "CISA KEV"}

# Words too common to prove two items are about the SAME threat.
# Corroboration needs a shared indicator (CVE / domain / repo /
# IP) or at least 3 shared distinctive words.
_STOPWORDS = {
    "the", "and", "with", "from", "that", "this", "after", "before",
    "over", "under", "about", "into", "says", "said", "new", "more",
    "also", "than", "then", "when", "what", "which", "their", "there",
    "have", "has", "been", "were", "will", "would", "could", "should",
    "attack", "attacks", "threat", "threats", "security", "report",
    "reports", "users", "data", "system", "systems", "company",
    "companies", "vulnerability", "vulnerabilities",
}
_WORD_RE = re.compile(r"[a-z0-9][a-z0-9\-]{3,}", re.IGNORECASE)


def _distinctive_words(text):
    """Lower-case words (4+ chars) minus stopwords, as a set."""
    words = set(w.lower() for w in _WORD_RE.findall(text or ""))
    return words - _STOPWORDS


def _same_threat(item_a, item_b):
    """True when two items are about the SAME threat.

    Corroboration needs proof, not a shared topic: a shared CVE id,
    domain, repo or IP (an exact indicator), OR at least 3 shared
    distinctive words in the titles/summaries. Two stories about
    "AI agents" in general do NOT corroborate each other.
    """
    ind_a = extract_indicators(item_a)
    ind_b = extract_indicators(item_b)
    for kind in ("domains", "repos", "ips", "cves"):
        if set(ind_a[kind]) & set(ind_b[kind]):
            return True
    words_a = _distinctive_words("%s %s" % (item_a.get("title") or "",
                                            item_a.get("summary") or ""))
    words_b = _distinctive_words("%s %s" % (item_b.get("title") or "",
                                            item_b.get("summary") or ""))
    return len(words_a & words_b) >= 3


def corroborating_sources(item, candidates):
    """Independent sources confirming the SAME threat as `item`.

    Returns [{"source", "title", "url", "published"}, ...] - the
    primary item itself first, then one entry per other source.
    Candidates from the SAME source never count (two stories on one
    site are one source, not two). The primary item's own URL is
    never counted twice.
    """
    found = [{
        "source": item.get("source", ""),
        "title": item.get("title", ""),
        "url": item.get("url", ""),
        "published": item.get("published", ""),
    }]
    seen_sources = {item.get("source", "")}
    seen_urls = {item.get("url", "")}
    for cand in candidates or []:
        if cand.get("url", "") in seen_urls:
            continue
        if cand.get("source", "") in seen_sources:
            continue
        if not _same_threat(item, cand):
            continue
        seen_sources.add(cand.get("source", ""))
        seen_urls.add(cand.get("url", ""))
        found.append({
            "source": cand.get("source", ""),
            "title": cand.get("title", ""),
            "url": cand.get("url", ""),
            "published": cand.get("published", ""),
        })
    return found


def evidence_score(sources, indicators, official):
    """Score 0-100 from the evidence. See the module docstring."""
    points = min(MAX_SOURCE_POINTS,
                 POINTS_PER_SOURCE * len(sources))
    types_present = sum(
        1 for values in indicators.values() if values)
    points += POINTS_PER_INDICATOR_TYPE * types_present
    if official:
        points += OFFICIAL_ADVISORY_BONUS
    return min(MAX_SCORE, points)


def _slug_for(item):
    slug = re.sub(r"[^a-z0-9]+", "-",
                  (item.get("title") or "threat").lower()).strip("-")
    return slug[:48] or "threat"


def evidence_dir(project_root):
    """evidence/ at the project root (runtime output, git-ignored)."""
    return os.path.join(project_root, "evidence")


def pack_path_for(project_root, today, slug):
    return os.path.join(evidence_dir(project_root),
                        "%s-%s.json" % (today, slug))


def verify_until(today):
    """VERIFY window end: 7 days after the evidence date."""
    day = datetime.datetime.strptime(today, "%Y-%m-%d").date()
    return (day + datetime.timedelta(days=VERIFY_DAYS)).strftime("%Y-%m-%d")


def collect_evidence(item, candidates, project_root, today=None):
    """Build (and save) the evidence pack for one targeted threat.

    `item` is the targeted threat (title, url, summary, source,
    severity, score). `candidates` are other items that might
    corroborate it (today's fetched items + the seen store). The
    pack is written to evidence/YYYY-MM-DD-<slug>.json and returned
    as a dict. Calling it twice for the same threat on the same day
    returns the same pack (idempotent) - the file is only rewritten
    when the evidence score grew.
    """
    from aegis.report import check_anonymity

    today = today or datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y-%m-%d")
    slug = _slug_for(item)
    indicators = extract_indicators(item)
    sources = corroborating_sources(item, candidates)
    official = (
        item.get("source", "") in OFFICIAL_SOURCES
        or any(s["source"] in OFFICIAL_SOURCES for s in sources)
        or bool(indicators["cves"]))
    score = evidence_score(sources, indicators, official)
    status = (STATUS_READY if score >= EVIDENCE_THRESHOLD
              else STATUS_INSUFFICIENT)
    pack = {
        "threat_url": item.get("url", ""),
        "title": item.get("title", ""),
        "source": item.get("source", ""),
        "severity": item.get("severity", ""),
        "intel_score": item.get("score", 0),
        "evidence_score": score,
        "status": status,
        "sources": sources,
        "independent_sources": len(sources),
        "indicators": indicators,
        "official_advisory": official,
        "recommended_action": item.get(
            "recommended_action",
            "Follow the vendor's fix in the linked articles."),
        "collected_on": today,
        "verify_until": verify_until(today),
        "slug": slug,
    }
    path = pack_path_for(project_root, today, slug)
    os.makedirs(evidence_dir(project_root), exist_ok=True)
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            old = json.load(f)
        old["pack_path"] = path
        if old.get("evidence_score", 0) >= score:
            return old
    # ANONYMITY: the pack describes the threat only. Refuse to
    # save it if any personal identity slipped in (generic check
    # plus the local identity blocklist, when it exists).
    check_anonymity(json.dumps(pack, indent=2, sort_keys=True),
                    project_root)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(pack, f, indent=2, sort_keys=True)
    # VAULT (v1.7): seal the pack - SHA-256 + hash chain, mode
    # 0600 - so a changed pack is caught the next morning.
    from aegis.evidence_vault import seal_file
    seal_file(path, project_root, today=today)
    pack["pack_path"] = path
    return pack


def load_pack(project_root, today, slug):
    """Load an existing evidence pack, or None."""
    path = pack_path_for(project_root, today, slug)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)
