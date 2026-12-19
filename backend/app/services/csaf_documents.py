"""CSAF 2.0 documents: what a vendor says about which product versions, and whether that is yours.

Pure functions, no I/O. ``parse_document`` flattens a CSAF document into one
summary and a list of entries (one per vulnerability, product and status);
``entry_matches_item`` decides whether an entry covers an inventory item.

Vendors fill the product tree very differently, all three seen in real feeds:

* Siemens: ``product_name`` "Mendix Runtime V10" with ``product_version_range``
  ``vers:intdot/<10.24.30``; the line (V10) sits in the name.
* Cisco: ``product_family`` > ``product_version`` > ``service_pack`` "9.3(3)",
  one leaf per affected build, components tied in through relationships.
* BSI (WID): ``product_version_range`` "<2.4" next to ``product_version`` "2.4"
  with a CPE.
* Fortinet: vendor "Fortinet PSIRT", a ``product`` category the standard does not
  have, ranges written "FortiWeb/>=8.0.2|<=8.0.5" or "FortiAnalyzer/ 7.4 all
  versions" and versions "FortiWeb 8.0.6". ``_named_value`` reads those.

Matching is deliberately exact (fail closed, like the inventory matcher): the
vendor and product must name the inventory item (spelling and a trailing
"Software" aside) or its CPE must, and the version must be given. A product
leaf without any version says nothing about the version you run.
"""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Iterable
from urllib.parse import unquote

from dateutil import parser as date_parser

from app.services.inventory_matcher import _compare_versions, _version_in_range_string, _versions_equivalent

MAX_ENTRIES_PER_DOCUMENT = 3000
MAX_TEXT = 300

# product_status keys -> the four statuses Hecate keeps.
STATUS_GROUPS: dict[str, str] = {
    "known_affected": "affected",
    "first_affected": "affected",
    "last_affected": "affected",
    "fixed": "fixed",
    "first_fixed": "fixed",
    "known_not_affected": "not_affected",
    "under_investigation": "under_investigation",
}
PUBLIC_TLP = frozenset({"CLEAR", "WHITE"})
_SEVERITIES = ("critical", "high", "medium", "low")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
# "Mendix Runtime V10", "Windows Server 2019"? No: only a V-prefixed or dotted line counts,
# so a year in a product name ("Server 2019") never turns into a version filter.
_LINE_SUFFIX = re.compile(r"[\s_-]+(?:v(\d+(?:\.\d+)*)|(\d+\.\d+(?:\.\d+)*))$", re.IGNORECASE)
_TRAILING_WORDS = ("software", "firmware")
# Words a publisher puts after the company name ("Fortinet PSIRT", "Siemens ProductCERT").
_VENDOR_SUFFIXES = frozenset({
    "psirt", "productcert", "cert", "product", "security", "team", "response", "incident", "center", "centre",
    "inc", "incorporated", "corp", "corporation", "co", "kg", "gmbh", "ag", "se", "ltd", "llc", "plc", "&",
})
_NAMED = re.compile(r"^(?!vers:)([^/<>=|]*[A-Za-z][^/<>=|]*?)\s*/\s*(\S.*)$", re.IGNORECASE)
_ALL_VERSIONS = re.compile(r"^(?:(\d+(?:\.\d+)*)\s+)?all\s+versions?$", re.IGNORECASE)
_CONSTRAINTS = re.compile(r"^(?:[<>]=?|=|!=)\s*\S")
_VERSIONISH = re.compile(r"^(?:v?\d|[<>]=?\s*v?\d|=|!=|all\s+versions?$)", re.IGNORECASE)


def compact(value: Any) -> str:
    """Lowercase letters and digits only: "Red Hat" and "redhat" and "red-hat" are one vendor."""
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _text(value: Any, limit: int = MAX_TEXT) -> str:
    if not isinstance(value, str):
        return ""
    return re.sub(r"\s+", " ", value).strip()[:limit]


def _date(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = date_parser.isoparse(value)
    except (ValueError, OverflowError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


# ---------------------------------------------------------------------------
# CPE and vers
# ---------------------------------------------------------------------------


def cpe_parts(cpe: str | None) -> tuple[str, str, str] | None:
    """Vendor, product and version of a CPE 2.3 or 2.2 URI; ``*``/``-`` versions become ""."""
    if not cpe or not isinstance(cpe, str):
        return None
    value = cpe.strip()
    if value.lower().startswith("cpe:2.3:"):
        parts = re.split(r"(?<!\\):", value)
        if len(parts) < 6:
            return None
        vendor, product, version = parts[3], parts[4], parts[5]
    elif value.lower().startswith("cpe:/"):
        parts = value[5:].split(":")
        if len(parts) < 3:
            return None
        vendor, product = parts[1], parts[2]
        version = parts[3] if len(parts) > 3 else ""
    else:
        return None
    version = "" if version in ("*", "-") else version.replace("\\", "")
    return vendor.replace("\\", ""), product.replace("\\", ""), version


def _next_line(line: str) -> str:
    parts = line.split(".")
    parts[-1] = str(int(parts[-1]) + 1)
    return ".".join(parts)


def _range_spec(spec: str) -> str:
    """A range as a vers where the vendor wrote one without the scheme; anything else unchanged."""
    spec = spec.strip()
    if spec.lower().startswith("vers:"):
        return spec
    every = _ALL_VERSIONS.match(spec)
    if every:
        line = every.group(1)
        return f"vers:generic/>={line}|<{_next_line(line)}" if line else "vers:generic/*"
    # Only the "|" form needs it; "<2.4" and BSI's ">= 1.0, < 2.0" stay plain range strings.
    if _CONSTRAINTS.match(spec) and "|" in spec and "," not in spec:
        return "vers:generic/" + "|".join(part.strip() for part in spec.split("|") if part.strip())
    return spec


def _named_value(value: str, product: str) -> tuple[str, str]:
    """Split "FortiWeb/7.2.12" and "FortiWeb 8.0.6" into product name and the rest.

    Returns ``("", value)`` when the value does not start with a name.
    """
    match = _NAMED.match(value or "")
    if match:
        name, rest = match.group(1).strip(), match.group(2).strip()
        fits = not product or compact(name).startswith(compact(product)) or compact(product).startswith(compact(name))
        if fits and _VERSIONISH.match(rest):
            return name, rest
        return "", value
    if product and value.lower().startswith(product.lower() + " "):
        rest = value[len(product):].strip()
        if _VERSIONISH.match(rest):
            return product, rest
    return "", value


def vendor_keys(vendor: str) -> set[str]:
    """"Fortinet PSIRT" also answers to "Fortinet", "Endress+Hauser AG" to "Endress+Hauser"."""
    keys = {compact(vendor)}
    words = re.split(r"[\s,]+", (vendor or "").strip())
    while len(words) > 1 and re.sub(r"[^a-z&]", "", words[-1].lower()) in _VENDOR_SUFFIXES:
        words.pop()
        keys.add(compact(" ".join(words)))
    return {k for k in keys if k}


def _satisfies(version: str, op: str, bound: str) -> bool:
    cmp = _compare_versions(version, bound)
    if cmp is None:
        return False
    return {"<": cmp < 0, "<=": cmp <= 0, ">": cmp > 0, ">=": cmp >= 0, "=": cmp == 0}.get(op, False)


def vers_contains(version: str, vers: str) -> bool | None:
    """Whether ``version`` lies in a ``vers:`` range (the algorithm of the vers spec); None if it is no vers."""
    match = re.match(r"^\s*vers:([^/]+)/(.*)$", vers or "", re.IGNORECASE)
    if not match:
        return None
    body = match.group(2).strip()
    if body == "*":
        return True
    constraints: list[tuple[str, str]] = []
    for raw in body.split("|"):
        token = unquote(raw.strip())
        if not token:
            continue
        op = next((o for o in (">=", "<=", "!=", ">", "<", "=") if token.startswith(o)), "")
        bound = token[len(op):].strip()
        if bound:
            constraints.append((op or "=", bound))
    if not constraints:
        return None
    for op, bound in constraints:
        if op in ("=", "!=") and _compare_versions(version, bound) == 0:
            return op == "="
    ranges = [(op, bound) for op, bound in constraints if op not in ("=", "!=")]
    if not ranges:
        return False
    ranges.sort(key=functools.cmp_to_key(lambda a, b: _compare_versions(a[1], b[1]) or 0))
    first_op, first_bound = ranges[0]
    if first_op in ("<", "<=") and _satisfies(version, first_op, first_bound):
        return True
    last_op, last_bound = ranges[-1]
    if last_op in (">", ">=") and _satisfies(version, last_op, last_bound):
        return True
    for (low_op, low), (high_op, high) in zip(ranges, ranges[1:]):
        if (
            low_op in (">", ">=")
            and high_op in ("<", "<=")
            and _satisfies(version, low_op, low)
            and _satisfies(version, high_op, high)
        ):
            return True
    return False


# ---------------------------------------------------------------------------
# Product tree
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CsafProduct:
    product_id: str
    vendor: str
    product: str
    version: str = ""
    range: str = ""
    cpe: str = ""
    purl: str = ""


def _helper(product: dict[str, Any]) -> tuple[str, str]:
    helper = product.get("product_identification_helper")
    if not isinstance(helper, dict):
        return "", ""
    return _text(helper.get("cpe"), 400), _text(helper.get("purl"), 400)


def _from_full_name(product: dict[str, Any], vendor: str = "", name: str = "") -> CsafProduct | None:
    product_id = _text(product.get("product_id"), 200)
    if not product_id:
        return None
    cpe, purl = _helper(product)
    version = ""
    parts = cpe_parts(cpe)
    if parts:
        vendor = vendor or parts[0]
        name = name or parts[1]
        version = parts[2]
    return CsafProduct(product_id=product_id, vendor=vendor, product=name or _text(product.get("name")), version=version, cpe=cpe, purl=purl)


def flatten_products(product_tree: Any) -> dict[str, CsafProduct]:
    """Every product id of the tree with the vendor, product and version its branch path names."""
    products: dict[str, CsafProduct] = {}
    if not isinstance(product_tree, dict):
        return products

    def walk(branches: Any, vendor: str, family: str, name: str, version: str, rng: str, depth: int) -> None:
        if not isinstance(branches, list) or depth > 30:
            return
        for branch in branches:
            if not isinstance(branch, dict):
                continue
            category = branch.get("category")
            value = _text(branch.get("name"), 200)
            b_vendor, b_family, b_name, b_version, b_range = vendor, family, name, version, rng
            if category == "vendor":
                b_vendor = value
            elif category == "product_family":
                b_family = value
            elif category in ("product_name", "product"):
                b_name = value
            elif category in ("product_version", "service_pack", "patch_level", "product_version_range"):
                named, rest = _named_value(value, b_name or b_family)
                if named:
                    b_name = named
                if category == "product_version_range" or _ALL_VERSIONS.match(rest):
                    b_range, b_version = _range_spec(rest), ""
                else:
                    b_version, b_range = rest, ""
            leaf = branch.get("product")
            if isinstance(leaf, dict) and leaf.get("product_id"):
                cpe, purl = _helper(leaf)
                product_id = _text(leaf.get("product_id"), 200)
                parts = cpe_parts(cpe)
                products[product_id] = CsafProduct(
                    product_id=product_id,
                    vendor=b_vendor or (parts[0] if parts else ""),
                    product=b_name or b_family or (parts[1] if parts else ""),
                    version=b_version or ("" if b_range else (parts[2] if parts else "")),
                    range=b_range,
                    cpe=cpe,
                    purl=purl,
                )
            walk(branch.get("branches"), b_vendor, b_family, b_name, b_version, b_range, depth + 1)

    walk(product_tree.get("branches"), "", "", "", "", "", 0)
    for full in product_tree.get("full_product_names") or []:
        if isinstance(full, dict):
            parsed = _from_full_name(full)
            if parsed and parsed.product_id not in products:
                products[parsed.product_id] = parsed
    # A relationship names a new product id for "component X in product Y"; the
    # component (product_reference) is the thing with the version.
    for rel in product_tree.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        full = rel.get("full_product_name")
        ref = products.get(_text(rel.get("product_reference"), 200))
        if isinstance(full, dict) and full.get("product_id") and ref:
            new_id = _text(full.get("product_id"), 200)
            products.setdefault(new_id, CsafProduct(**{**ref.__dict__, "product_id": new_id}))
    return products


# ---------------------------------------------------------------------------
# Documents
# ---------------------------------------------------------------------------


@dataclass
class CsafDocument:
    tracking_id: str
    title: str
    category: str
    publisher: str
    publisher_category: str
    tlp: str | None
    url: str | None
    initial_release: datetime | None
    current_release: datetime | None
    severity: str | None
    cve_ids: list[str]
    entries: list[dict[str, Any]] = field(default_factory=list)
    truncated: bool = False


def _severity_word(value: Any) -> str | None:
    text = str(value or "").lower()
    mapping = {"kritisch": "critical", "hoch": "high", "mittel": "medium", "niedrig": "low", "moderate": "medium",
               "important": "high"}
    text = mapping.get(text, text)
    return text if text in _SEVERITIES else None


def _score_severity(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else None


def _document_url(document: dict[str, Any], fallback: str | None) -> str | None:
    """The page people read: an HTML self/external reference beats the JSON."""
    refs = [r for r in document.get("references") or [] if isinstance(r, dict) and isinstance(r.get("url"), str)]
    html = [r["url"] for r in refs if r.get("category") == "self" and not r["url"].lower().endswith(".json")]
    selfs = [r["url"] for r in refs if r.get("category") == "self"]
    for candidate in html + selfs + [fallback or ""]:
        if candidate.startswith(("https://", "http://")):
            return candidate[:500]
    return None


def line_of(product: str) -> str:
    """The release line a product name carries ("Mendix Runtime V11.12" -> "11.12"), or ""."""
    match = _LINE_SUFFIX.search(product or "")
    return (match.group(1) or match.group(2)) if match else ""


def product_name_keys(vendor: str, product: str) -> set[str]:
    """The spellings of a product name that count as the same product."""
    base = compact(product)
    names = {base}
    stripped = _LINE_SUFFIX.sub("", product or "")
    names.add(compact(stripped))
    for vendor_key in vendor_keys(vendor):
        for name in list(names):
            if name.startswith(vendor_key) and len(name) > len(vendor_key) + 1:
                names.add(name[len(vendor_key):])
    for name in list(names):
        for word in _TRAILING_WORDS:
            if name.endswith(word) and len(name) > len(word) + 1:
                names.add(name[: -len(word)])
    return {n for n in names if n}


def entry_keys(vendor: str, product: str, cpe: str) -> list[str]:
    keys: set[str] = set()
    names = product_name_keys(vendor, product)
    for vendor_key in vendor_keys(vendor):
        keys.update(f"{vendor_key}|{name}" for name in names)
    parts = cpe_parts(cpe)
    if parts and compact(parts[0]) and compact(parts[1]):
        keys.add(f"{compact(parts[0])}|{compact(parts[1])}")
    return sorted(keys)


def parse_document(data: Any, *, source_url: str | None = None) -> CsafDocument:
    """Summary and entries of one CSAF document. Raises ValueError for anything that is not CSAF 2.x."""
    if not isinstance(data, dict) or not isinstance(data.get("document"), dict):
        raise ValueError("not a CSAF document")
    document = data["document"]
    tracking = document.get("tracking") if isinstance(document.get("tracking"), dict) else {}
    tracking_id = _text(tracking.get("id"), 200)
    if not tracking_id or not str(document.get("csaf_version", "2.0")).startswith("2"):
        raise ValueError("not a CSAF 2 document")
    publisher = document.get("publisher") if isinstance(document.get("publisher"), dict) else {}
    distribution = document.get("distribution") if isinstance(document.get("distribution"), dict) else {}
    tlp = distribution.get("tlp") if isinstance(distribution.get("tlp"), dict) else {}
    aggregate = document.get("aggregate_severity") if isinstance(document.get("aggregate_severity"), dict) else {}

    products = flatten_products(data.get("product_tree"))
    entries: list[dict[str, Any]] = []
    cve_ids: list[str] = []
    worst: str | None = _severity_word(aggregate.get("text"))
    truncated = False
    for vuln in data.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        cve = _text(vuln.get("cve"), 40).upper()
        if not _CVE.match(cve):
            continue
        if cve not in cve_ids:
            cve_ids.append(cve)
        score_by_product: dict[str, float] = {}
        for score in vuln.get("scores") or []:
            if not isinstance(score, dict):
                continue
            cvss = score.get("cvss_v3") or score.get("cvss_v4") or score.get("cvss_v2") or {}
            base = cvss.get("baseScore") if isinstance(cvss, dict) else None
            if isinstance(base, (int, float)):
                for pid in score.get("products") or []:
                    score_by_product[str(pid)] = max(score_by_product.get(str(pid), 0.0), float(base))
        fix_by_product: dict[str, str] = {}
        for remediation in vuln.get("remediations") or []:
            if not isinstance(remediation, dict) or remediation.get("category") not in ("vendor_fix", "workaround", "mitigation"):
                continue
            details = _text(remediation.get("details"), 200)
            if remediation.get("category") != "vendor_fix":
                details = f"{remediation['category'].replace('_', ' ')}: {details}"[:200]
            for pid in remediation.get("product_ids") or []:
                fix_by_product.setdefault(str(pid), details)
        status_map = vuln.get("product_status") if isinstance(vuln.get("product_status"), dict) else {}
        for key, group in STATUS_GROUPS.items():
            for pid in status_map.get(key) or []:
                product = products.get(str(pid))
                if product is None:
                    continue
                if len(entries) >= MAX_ENTRIES_PER_DOCUMENT:
                    truncated = True
                    break
                score = score_by_product.get(product.product_id)
                severity = _score_severity(score)
                if group == "affected" and severity and (
                    worst is None or _SEVERITIES.index(severity) < _SEVERITIES.index(worst)
                ):
                    worst = severity
                entries.append({
                    "cve": cve,
                    "status": group,
                    "product_id": product.product_id,
                    "vendor": product.vendor,
                    "product": product.product,
                    "version": product.version,
                    "range": product.range,
                    "line": line_of(product.product),
                    "cpe": product.cpe,
                    "purl": product.purl,
                    "keys": entry_keys(product.vendor, product.product, product.cpe),
                    "fix": fix_by_product.get(product.product_id, "") if group == "affected" else "",
                    "score": score,
                    "severity": severity,
                })
    return CsafDocument(
        tracking_id=tracking_id,
        title=_text(document.get("title")) or tracking_id,
        category=_text(document.get("category"), 60),
        publisher=_text(publisher.get("name"), 200),
        publisher_category=_text(publisher.get("category"), 40),
        tlp=(_text(tlp.get("label"), 20).upper() or None),
        url=_document_url(document, source_url),
        initial_release=_date(tracking.get("initial_release_date")),
        current_release=_date(tracking.get("current_release_date")),
        severity=worst,
        cve_ids=cve_ids,
        entries=entries,
        truncated=truncated,
    )


# ---------------------------------------------------------------------------
# Matching against the inventory
# ---------------------------------------------------------------------------


def item_keys(item: dict[str, Any]) -> list[str]:
    """The vendor|product keys an inventory item answers to."""
    vendors = {compact(item.get("vendor_slug")), compact(item.get("vendor_name"))} - {""}
    products: set[str] = set()
    for value in (item.get("product_slug"), item.get("product_name")):
        if value:
            products.update(product_name_keys(str(item.get("vendor_name") or item.get("vendor_slug") or ""), str(value)))
    return sorted(f"{v}|{p}" for v in vendors for p in products)


def _segments(value: str) -> list[str]:
    return [s for s in re.split(r"[.\-_()]", value or "") if s]


def _on_line(version: str, line: str) -> bool:
    if not line:
        return True
    wanted = _segments(line)
    have = _segments(version)
    return len(have) >= len(wanted) and [h.lstrip("0") or "0" for h in have[: len(wanted)]] == [
        w.lstrip("0") or "0" for w in wanted
    ]


def version_matches(entry: dict[str, Any], version: str) -> bool:
    """Whether the entry's version or range covers ``version``. No version given = no evidence."""
    version = (version or "").strip()
    if not version:
        return False
    if not _on_line(version, str(entry.get("line") or "")):
        return False
    exact = str(entry.get("version") or "").strip()
    if exact:
        return _versions_equivalent(version, exact)
    rng = str(entry.get("range") or "").strip()
    if not rng:
        return False
    result = vers_contains(version, rng)
    if result is not None:
        return result
    return _version_in_range_string(version, rng)


def entry_matches_item(entry: dict[str, Any], item: dict[str, Any]) -> bool:
    keys = set(entry.get("keys") or [])
    return bool(keys.intersection(item_keys(item))) and version_matches(entry, str(item.get("version") or ""))


def _base_product(entry: dict[str, Any]) -> str:
    return compact(_LINE_SUFFIX.sub("", str(entry.get("product") or "")))


def matching_statements(entries: Iterable[dict[str, Any]], item: dict[str, Any]) -> list[dict[str, Any]]:
    """The entries that cover the item, one per (CVE, document, status), affected first.

    The most specific release line wins: when Siemens lists "Mendix Runtime V11"
    (< 11.17.0) and "Mendix Runtime V11.12" (< 11.12.9), version 11.12.10 is
    decided by the 11.12 line alone, which has its own fix.
    """
    version = str(item.get("version") or "")
    wanted = set(item_keys(item))
    candidates = [
        e for e in entries
        if wanted.intersection(e.get("keys") or []) and _on_line(version, str(e.get("line") or ""))
    ]
    depth: dict[tuple[Any, ...], int] = {}
    for entry in candidates:
        group = (entry.get("cve"), entry.get("doc_id"), _base_product(entry))
        depth[group] = max(depth.get(group, 0), len(_segments(str(entry.get("line") or ""))))
    seen: set[tuple[Any, ...]] = set()
    found: list[dict[str, Any]] = []
    order = {"affected": 0, "under_investigation": 1, "fixed": 2, "not_affected": 3}
    for entry in sorted(candidates, key=lambda e: order.get(str(e.get("status")), 9)):
        group = (entry.get("cve"), entry.get("doc_id"), _base_product(entry))
        if len(_segments(str(entry.get("line") or ""))) < depth[group] or not version_matches(entry, version):
            continue
        key = (entry.get("cve"), entry.get("doc_id"), entry.get("status"))
        if key in seen:
            continue
        seen.add(key)
        found.append(entry)
    return found


def affected_cves(entries: Iterable[dict[str, Any]], item: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """CVE -> the entries that say the item's version is affected, unless the same document also says fixed.

    A vendor that lists the version as affected under one product id and fixed
    under another (two spellings of one product) is read as fixed: the fixed
    statement is the narrower one.
    """
    statements = matching_statements(entries, item)
    fixed = {(e.get("cve"), e.get("doc_id")) for e in statements if e.get("status") in ("fixed", "not_affected")}
    out: dict[str, list[dict[str, Any]]] = {}
    for entry in statements:
        if entry.get("status") == "affected" and (entry.get("cve"), entry.get("doc_id")) not in fixed:
            out.setdefault(str(entry["cve"]), []).append(entry)
    return out


def tlp_allowed(label: str | None, *, allow_green: bool) -> bool:
    """Public data only: CLEAR/WHITE or none, GREEN when the source allows it, never AMBER or RED."""
    if not label:
        return True
    label = label.upper().replace("TLP:", "").strip()
    return label in PUBLIC_TLP or (allow_green and label == "GREEN")
