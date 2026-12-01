# cisa-kev-triage

![cisa-kev-triage demo output](demo.png)

For admins triaging CISA's 2026-11-25 KEV batch, `cisa-kev-triage` checks a `product,version` CSV against all 10 CVEs and prints EXPOSED / PATCHED verdicts with fixed versions and deadlines, and the bundled 5-row demo runs in a median of 0.0609 s over 7 local runs (measured 2026-12-01).

## Why now

**Status 2026-12-01:** the 2026-11-28 remediate-by date has passed for 8 of the 10 CVEs; CVE-2025-41450 (Danfoss) and CVE-2026-133311 (Mitel) remain due **2026-12-09**. If this checker still prints EXPOSED for your inventory, you are past deadline on the first group and inside the final week on the second.

On 2026-11-25 CISA added 10 actively exploited vulnerabilities to its Known Exploited Vulnerabilities (KEV) catalog under BOD 26-04. The remediate-by date is **2026-11-28** for all of them except CVE-2025-41450 and CVE-2026-133311, which are due **2026-12-09**. If you run any of these four product families, you have days, not weeks, to know which hosts are below the fixed version:

| Product family | CVEs in this batch | Fixed version |
| --- | --- | --- |
| Danfoss AK-SM 800A | CVE-2023-25914, CVE-2023-25915 | firmware 3.3+ |
| Danfoss AK-SM 800A | CVE-2025-41450 | firmware 4.2+ |
| HPE Juniper Session Smart Conductor/Router | CVE-2026-103406 (CVSS 9.8) | 7.0.5 / 7.1.7 / 7.2.3, by branch |
| Mitel MiCollab | CVE-2026-133275, CVE-2026-133303, CVE-2026-133311, CVE-2026-133323 (CVSS 10.0), CVE-2026-133324 | 10.3.0.18 plus patch KB000129195 |
| Vates Xen Orchestra | CVE-2026-133469 (CVSS 9.8) | 6.9.2 / 6.10.1 (xo-server 5.211.2 / 5.213.1) |

## Quickstart (30 seconds)

No dependencies: Python 3 standard library only, nothing to install.

```bash
python3 cisa_kev_triage.py --demo
```

Then check your own inventory:

```bash
printf 'product,version\nMitel MiCollab,10.2\n' > inventory.csv
python3 cisa_kev_triage.py inventory.csv
echo $?
```

## Sample output

Real captured output of `python3 cisa_kev_triage.py --demo`:

```text
CISA KEV triage - 2026-11-25 batch (BOD 26-04)
10 CVEs, 4 product families

PRODUCT                                VERSION      VERDICT
-------------------------------------- ------------ ------------
Mitel MiCollab                         10.2         EXPOSED
  CVEs: CVE-2026-133275, CVE-2026-133303, CVE-2026-133311, CVE-2026-133323, CVE-2026-133324
  Fixed: 10.3.0.18 + KB000129195  Deadline: 2026-11-28
Xen Orchestra                          5.213.0      EXPOSED
  CVEs: CVE-2026-133469
  Fixed: 5.213.1 (xo-server)  Deadline: 2026-11-28
HPE Juniper Session Smart Conductor    7.1.7        PATCHED
  Fixed: 7.1.7
Danfoss AK-SM 800A                     4.2          PATCHED
  Fixed: 4.2
Acme Example Server                    1.0          NOT IN BATCH
  Not among the 4 families in this batch

Summary: 2 EXPOSED, 2 PATCHED, 1 NOT IN BATCH, 0 errors (5 rows)
Earliest deadline among exposed: 2026-11-28
```

## Input format

A CSV with a header row containing `product` and `version` columns. Extra columns are ignored, column order does not matter, and surrounding whitespace is tolerated. Product matching is case-insensitive against these aliases: `danfoss ak-sm 800a`, `juniper session smart`, `mitel micollab`, and `xen orchestra` / `xo-server`. See `examples/inventory.csv` for a working example.

Each row gets one verdict:

- **EXPOSED** — version is below the fixed version; the matching CVEs, fixed version, and earliest deadline are listed.
- **PATCHED** — version is at or above the fixed version. Exactly the fixed version counts as patched.
- **NOT IN BATCH** — the product is not one of the 4 families in this batch.
- **ERROR** — the row is malformed (missing product/version, or an unparseable version for a known product).

## Version matching notes

Versions are compared numerically, component by component (`7.1.7` vs `7.1.6`, not string order). Branch fixes are handled per family:

- **Juniper Session Smart:** 7.0.x is compared against 7.0.5, 7.1.x against 7.1.7, and 7.2.x against 7.2.3. Versions below 7.0 are treated as exposed (7.0.5 shown as the lowest branch fix); versions above the 7.2 branch are treated as patched.
- **Xen Orchestra:** the 6.x line and the xo-server 5.x line are parallel numbering for the same product, so both are accepted: 6.9.x against 6.9.2, 6.10.x against 6.10.1, 5.211.x and below against 5.211.2, and 5.212.x / 5.213.x against 5.213.1. Versions above those branches are treated as patched.
- **Danfoss AK-SM 800A:** the two firmware fixes are evaluated separately, so firmware 3.5 clears CVE-2023-25914/25915 but is still EXPOSED to CVE-2025-41450 until 4.2.
- **Mitel MiCollab:** 10.3.0.18 is the version boundary. The vendor fix also requires patch KB000129195, which a version string cannot confirm (see Scope).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No EXPOSED rows and no input errors |
| 1 | At least one EXPOSED row |
| 2 | Input error (missing `product`/`version` header, malformed rows, unreadable file) |

`--demo` always exits 0 so it works as a documentation and smoke check; use a real inventory file when you want the gating exit codes above.

## Scope

This tool does **version matching only**. It never scans a live host, never logs in anywhere, and cannot confirm that a patch beyond the version number (such as Mitel KB000129195) is actually applied — a PATCHED verdict means "the stated version is at or above the fixed version," nothing more. NOT IN BATCH means only that the product is not among this batch's 4 families; it is not a statement that the product is safe. The batch data is frozen in `kev_2026_11_25.json` (the 2026-11-25 additions only), so verdicts do not change when CISA publishes later batches.

## Tests

```bash
python3 tests/run_tests.py
```

18 tests cover exposed and patched matches, unknown products, malformed CSV rows, the exactly-fixed-version boundary, and empty inventories.

## License

MIT — see `LICENSE`.
