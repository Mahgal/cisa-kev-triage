#!/usr/bin/env python3
"""Triage a product/version inventory against CISA's 2026-11-25 KEV batch.

Stdlib-only Python 3. Reads a CSV with ``product,version`` columns and
classifies each row as EXPOSED, PATCHED, NOT IN BATCH, or ERROR by
comparing the stated version against the fixed versions for the 10
actively exploited vulnerabilities CISA added on 2026-11-25 under
BOD 26-04 (Danfoss AK-SM 800A, HPE Juniper Session Smart, Mitel
MiCollab, Vates Xen Orchestra).

This is version matching only: it never scans a live host and cannot
confirm that a vendor patch beyond the version number (for example
Mitel KB000129195) is actually applied.

Exit codes (normal runs):
    0  no EXPOSED rows and no input errors
    1  at least one EXPOSED row
    2  input error (missing header columns, malformed rows, unreadable file)

``--demo`` prints the verdict table for the bundled example inventory
and exits 0 so it can be used as a documentation/smoke check; use a
real inventory file for the gating exit codes above.
"""

import argparse
import csv
import json
import re
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_DATA = SCRIPT_DIR / "kev_2026_11_25.json"
DEMO_INVENTORY = SCRIPT_DIR / "examples" / "inventory.csv"

VERSION_RE = re.compile(r"\d+(?:\.\d+)*")


class InputError(Exception):
    """Raised for input problems that map to exit code 2."""


def parse_version(text):
    """Parse a dotted numeric version into a tuple of ints, or None.

    Tolerates a leading ``v`` and trailing non-numeric suffixes by
    taking the first dotted-number run (e.g. ``v7.1.7`` -> ``(7, 1, 7)``).
    Returns None when no numeric version is present.
    """
    if text is None:
        return None
    match = VERSION_RE.search(str(text).strip())
    if not match:
        return None
    return tuple(int(part) for part in match.group(0).split("."))


def _pad(version, length):
    return version + (0,) * (length - len(version))


def version_lt(a, b):
    """True if dotted version tuple a is strictly below b."""
    length = max(len(a), len(b))
    return _pad(a, length) < _pad(b, length)


def normalize_product(text):
    """Lowercase, treat ``-``/``_`` as spaces, collapse whitespace."""
    lowered = str(text).strip().lower().replace("-", " ").replace("_", " ")
    return re.sub(r"\s+", " ", lowered).strip()


def load_data(path=DEFAULT_DATA):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise InputError(f"cannot read data file {path}: {exc}") from exc


def match_family(product, families):
    """Return the family whose alias appears in the product name, or None."""
    normalized = normalize_product(product)
    if not normalized:
        return None
    for family in families:
        for alias in family.get("aliases", []):
            if normalize_product(alias) in normalized:
                return family
    return None


def _juniper_fixed(version):
    """Branch fix for Juniper Session Smart: 7.0.x/7.1.x/7.2.x branches.

    Versions below 7.0 are treated as exposed with 7.0.5 as the lowest
    branch fix; versions above the 7.2 branch are treated as patched.
    """
    major = version[0] if version else 0
    minor = version[1] if len(version) > 1 else 0
    if (major, minor) == (7, 0) or version_lt(version, (7, 0, 0)):
        return (7, 0, 5), "7.0.5"
    if (major, minor) == (7, 1):
        return (7, 1, 7), "7.1.7"
    if (major, minor) == (7, 2):
        return (7, 2, 3), "7.2.3"
    return (7, 2, 3), "7.2.3"


def _xen_fixed(version):
    """Branch fix for Xen Orchestra across its two numbering lines.

    Xen Orchestra 6.x and xo-server 5.x are parallel release lines for
    the same product. Mapping used here (documented in the README):
      6.9.x  -> 6.9.2    6.10.x -> 6.10.1   (<6.9 -> 6.9.2, >6.10 patched)
      5.211.x and below -> 5.211.2
      5.212.x / 5.213.x -> 5.213.1          (5.214+ patched)
    """
    major = version[0] if version else 0
    minor = version[1] if len(version) > 1 else 0
    if major == 5:
        if minor <= 211:
            return (5, 211, 2), "5.211.2 (xo-server)"
        return (5, 213, 1), "5.213.1 (xo-server)"
    if major == 6:
        if minor <= 9:
            return (6, 9, 2), "6.9.2"
        return (6, 10, 1), "6.10.1"
    if version_lt(version, (5, 0, 0)):
        return (5, 211, 2), "5.211.2 (xo-server)"
    return (6, 10, 1), "6.10.1"


def resolve_verdict(family, version):
    """Return (verdict, applicable_cves, fixed_display, earliest_deadline).

    ``version`` is a parsed tuple. A version exactly equal to a fixed
    version counts as PATCHED (the fix is included in that release).
    """
    family_id = family["id"]
    cves = family["cves"]

    if family_id == "danfoss-ak-sm-800a":
        applicable = [
            cve for cve in cves if version_lt(version, parse_version(cve["fixed"]))
        ]
        if not applicable:
            return "PATCHED", [], "4.2", None
        fixed_display = max(
            (parse_version(cve["fixed"]) for cve in applicable),
            key=lambda v: _pad(v, 4),
        )
        fixed_text = ".".join(str(part) for part in fixed_display)
        deadline = min(cve["deadline"] for cve in applicable)
        return "EXPOSED", applicable, fixed_text, deadline

    if family_id == "mitel-micollab":
        fixed = (10, 3, 0, 18)
        if version_lt(version, fixed):
            deadline = min(cve["deadline"] for cve in cves)
            return "EXPOSED", list(cves), "10.3.0.18 + KB000129195", deadline
        return "PATCHED", [], "10.3.0.18 + KB000129195", None

    if family_id == "juniper-session-smart":
        fixed, fixed_text = _juniper_fixed(version)
        if version_lt(version, fixed):
            return "EXPOSED", list(cves), fixed_text, cves[0]["deadline"]
        return "PATCHED", [], fixed_text, None

    if family_id == "xen-orchestra":
        fixed, fixed_text = _xen_fixed(version)
        if version_lt(version, fixed):
            return "EXPOSED", list(cves), fixed_text, cves[0]["deadline"]
        return "PATCHED", [], fixed_text, None

    # Fallback for any future family: compare against the first CVE fix.
    fixed = parse_version(cves[0]["fixed"]) if cves else None
    if fixed and version_lt(version, fixed):
        return "EXPOSED", list(cves), cves[0]["fixed"], cves[0]["deadline"]
    return "PATCHED", [], cves[0]["fixed"] if cves else "", None


def evaluate_rows(raw_rows, families):
    """Classify (product, version) string pairs. Returns (rows, summary)."""
    rows = []
    summary = {"EXPOSED": 0, "PATCHED": 0, "NOT IN BATCH": 0, "ERROR": 0}
    for product_raw, version_raw in raw_rows:
        product = "" if product_raw is None else str(product_raw).strip()
        version_text = "" if version_raw is None else str(version_raw).strip()
        row = {
            "product": product,
            "version": version_text,
            "verdict": "",
            "cves": [],
            "fixed": "",
            "deadline": None,
            "error": "",
        }
        if not product or not version_text:
            row["verdict"] = "ERROR"
            row["error"] = "missing product or version"
            rows.append(row)
            summary["ERROR"] += 1
            continue
        family = match_family(product, families)
        if family is None:
            row["verdict"] = "NOT IN BATCH"
            rows.append(row)
            summary["NOT IN BATCH"] += 1
            continue
        version = parse_version(version_text)
        if version is None:
            row["verdict"] = "ERROR"
            row["error"] = f"unparseable version {version_text!r}"
            rows.append(row)
            summary["ERROR"] += 1
            continue
        verdict, cves, fixed_text, deadline = resolve_verdict(family, version)
        row["verdict"] = verdict
        row["cves"] = cves
        row["fixed"] = fixed_text
        row["deadline"] = deadline
        rows.append(row)
        summary[verdict] += 1
    return rows, summary


def read_inventory(path):
    """Read (product, version) pairs from a CSV file.

    Header with product and version columns is required; extra columns
    are tolerated and header matching is case-insensitive. Blank rows
    are skipped. Raises InputError for unreadable files or bad headers.
    """
    try:
        fh = open(path, newline="", encoding="utf-8-sig")
    except OSError as exc:
        raise InputError(f"cannot open inventory {path}: {exc}") from exc
    with fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            raise InputError("inventory is empty: header row required")
        key_by_lower = {}
        for name in reader.fieldnames:
            if name is not None:
                key_by_lower.setdefault(name.strip().lower(), name)
        if "product" not in key_by_lower or "version" not in key_by_lower:
            raise InputError(
                "inventory header must include product and version columns"
            )
        product_key = key_by_lower["product"]
        version_key = key_by_lower["version"]
        pairs = []
        for record in reader:
            values = [
                "" if v is None else str(v).strip() for v in record.values()
            ]
            if not any(values):
                continue
            pairs.append((record.get(product_key), record.get(version_key)))
        return pairs


def evaluate_inventory(path, data):
    pairs = read_inventory(path)
    return evaluate_rows(pairs, data["families"])


def render(rows, summary, data):
    total_cves = sum(len(family["cves"]) for family in data["families"])
    lines = [
        f"CISA KEV triage - {data['batch_date']} batch (BOD 26-04)",
        f"{total_cves} CVEs, {len(data['families'])} product families",
        "",
        f"{'PRODUCT':<38} {'VERSION':<12} VERDICT",
        f"{'-' * 38} {'-' * 12} {'-' * 12}",
    ]
    for row in rows:
        lines.append(
            f"{row['product']:<38} {row['version']:<12} {row['verdict']}"
        )
        if row["verdict"] == "EXPOSED":
            cve_ids = ", ".join(cve["id"] for cve in row["cves"])
            lines.append(f"  CVEs: {cve_ids}")
            lines.append(
                f"  Fixed: {row['fixed']}  Deadline: {row['deadline']}"
            )
        elif row["verdict"] == "PATCHED":
            lines.append(f"  Fixed: {row['fixed']}")
        elif row["verdict"] == "NOT IN BATCH":
            lines.append("  Not among the 4 families in this batch")
        elif row["verdict"] == "ERROR":
            lines.append(f"  Error: {row['error']}")
    lines.append("")
    lines.append(
        "Summary: {EXPOSED} EXPOSED, {PATCHED} PATCHED, "
        "{NOT IN BATCH} NOT IN BATCH, {ERROR} errors "
        "({total} rows)".format(total=len(rows), **summary)
    )
    exposed_deadlines = [
        row["deadline"] for row in rows if row["verdict"] == "EXPOSED"
    ]
    if exposed_deadlines:
        lines.append(
            f"Earliest deadline among exposed: {min(exposed_deadlines)}"
        )
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Triage a product/version CSV against CISA's 2026-11-25 "
            "KEV batch (10 CVEs, BOD 26-04)."
        )
    )
    parser.add_argument(
        "inventory",
        nargs="?",
        help="CSV file with product,version columns",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="run against the bundled examples/inventory.csv and exit 0",
    )
    parser.add_argument(
        "--data",
        default=str(DEFAULT_DATA),
        help="path to the KEV batch JSON data file",
    )
    args = parser.parse_args(argv)

    try:
        data = load_data(Path(args.data))
        if args.demo:
            rows, summary = evaluate_inventory(DEMO_INVENTORY, data)
            sys.stdout.write(render(rows, summary, data))
            return 0
        if not args.inventory:
            parser.error("an inventory CSV path is required (or use --demo)")
        rows, summary = evaluate_inventory(Path(args.inventory), data)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    sys.stdout.write(render(rows, summary, data))
    if summary["ERROR"]:
        return 2
    if summary["EXPOSED"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
