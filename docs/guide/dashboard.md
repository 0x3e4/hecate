# Dashboard

The Dashboard is what you land on at `/` — the at-a-glance home of Hecate. It answers the
questions you have most mornings: *what is being exploited right now,* *what got published today
that touches my stack,* and *what is the latest thing the feeds have brought in?* It also gives you the fastest possible path to a single
record: type an ID, press Enter, and you are on its detail page.

Nothing here needs a password, and nothing here is destructive. The page reads from the same
normalised vulnerability index the rest of Hecate uses, refreshes itself live as new data is
ingested, and links onward into the parts of the app where you do deeper work — the full
[Vulnerabilities](vulnerabilities.md) list and [Search & Query Builder](search.md).

![The Hecate Dashboard with the day's figures, the Needs attention panel beside the products that hit your inventory or scans, and the latest findings](../img/hecate-dash.png)

## Quick search

At the very top sits a single text box: *Search by ID, product or keyword.* From the second
character on, a short list of matches opens under it, sorted by what matters to you first:
CVEs in **Needs attention**, then those in your inventory or your scans (a scan finding, or a
package in a scan's SBOM at an affected version), then by severity, a KEV listing, EPSS and CVSS.
An exact ID you typed always comes first. Each entry shows the ID, its severity and the reasons it
ranks where it does (*Needs attention*, *In inventory*, the scan target, *KEV*, EPSS), and below a
line on what it is: the affected products and the start of its description. Pick one with the
mouse, or with the arrow keys and Enter; Escape closes the list. Press Enter on free text without
choosing and you get the best match, or the full search on the Vulnerabilities list when nothing
matches.

### Looking up one ID

Type any
identifier Hecate understands — a CVE (`CVE-2024-3094`), a GitHub advisory (`GHSA-…`), an OSV
malicious-package ID (`MAL-…`), a Python advisory (`PYSEC-…`), an ENISA ID (`EUVD-…`) — and hit
Enter. The input is trimmed and upper-cased for you, so case and stray whitespace never matter.

If the record exists locally, Hecate jumps straight to its detail page (resolving to the canonical
ID along the way, so looking up a GHSA that maps to a CVE lands you on the CVE). A small spinner and
a *Searching local database…* line show while the lookup runs, and the `×` button clears the box.

If the ID is **not** in the local database, a notice below the box offers to fetch it for you — see
[Fetching a missing ID](#fetching-a-missing-id) below.

!!! tip
    The box is for getting to a record quickly. To filter by vendor, product, severity, DQL or
    regex, use the [Vulnerabilities list](vulnerabilities.md) or the [Query Builder](search.md).

### Fetching a missing ID

When a lookup misses, Hecate can pull the record on demand. A notice opens over the page, says the
vulnerability hasn't been synchronised yet and offers a **Load from NVD/EUVD/GHSA** button (with a
**Cancel** alongside). Fetching writes to the database, so the notice says beforehand what it takes:
with sign-in, the button reads **Sign in and load** and the fetch starts on its own after the sign-in;
without sign-in but with a system password, you are asked for that password first; a signed-in role
below editor can't fetch, and the button is disabled.

Clicking it dispatches a one-off refresh for that single identifier against the upstream sources.
CVE-prefixed IDs are looked up by CVE number; everything else is resolved by its source ID. The
request runs in the background — you'll see a *Synchronizing "…" from upstream sources…* toast and a
spinner while it works. When the sync completes, Hecate navigates you to the freshly imported
record's detail page automatically. If none of NVD, EUVD or GHSA has the identifier, you get an
error toast explaining that it couldn't be found.

This is the same per-ID refresh mechanism the [detail page](vulnerabilities.md) exposes; the
Dashboard simply offers it at the point where you discover something is missing.

When fixes on [Fix first](fix-first.md) are past their deadline, a line above *Needs attention* says how many and links there.

## Needs attention

The *Needs attention* panel shows what is being exploited or warned about right now. A CVE appears
here when, in the last seven days, it was added to CISA's Known Exploited Vulnerabilities catalogue
or at least two CERTs or vendors named it. A CVE that only one of them named gets a row when it affects
your [inventory](inventory.md). Community feeds such as Mastodon accounts never put a CVE here on their
own: five people posting about it are not five CERTs. The panel goes by those dates, not by publication: most of these are older CVEs, and a
day view would never show them. It therefore stays the same when you step back through days, and it
still appears on a day with no new CVEs.

Anything confirmed in your inventory or found by your latest scans comes first and carries the same
clickable tag as elsewhere on the page. The rest is ordered by how many signals it has (CERTs, vendors
and a KEV listing), then by the number of community posts, severity and the newest listing. The first eight rows show and the rest fold away. Each row shows the severity, the CVE and the product, and
says why it is there: the sources that named it, CERTs and vendors first, each linking to its advisory, the day CISA listed it,
and a **Ransomware** tag where CISA records known ransomware use. Hover the KEV date for CISA's
remediation due date. **KEV listings** opens the catalogue additions in the
[Vulnerabilities](vulnerabilities.md) view, and **Advisories** opens the
[full overview](cert.md).

Scan findings that only one source named do not get a row: a single round-up can name dozens of kernel
CVEs that every container image carries, which is routine patching rather than an alarm. They sit at
the bottom of the panel as *N more in your scans, named by one source*, one row per product, open by
default; fold them and the browser remembers it. They stay in your scan results as usual.

SaaS services you [follow](services.md) add their own rows: an open incident of major or critical
impact on a component you use (any impact for a service marked business critical), and a security
notice of the last seven days that names a CVE or is rated high or critical. They update as soon as a
check finds the change.

The panel reloads whenever new data is ingested, and it is not shown when nothing qualifies.

### Advisory feeds

The feeds also power the [Advisories](cert.md) page. Hecate reads the public advisory feeds of CERT-FR, CERT-EU, NCSC-NL, the Canadian Centre for Cyber
Security and JPCERT/CC every two hours. Any RSS, RDF or Atom feed can be added, as one of three
[kinds](cert.md#kinds-of-source): `cert`, `vendor` or `community`.

**On the System page.** **System → Data → Advisory feeds** lists every feed, adds new ones with a name,
URL and kind, switches them on and off, and starts a run with **Read now**. Changes need the system
password. A Mastodon account has its feed at `https://<instance>/@<user>.rss`. A feed added here must
point at a public address: the backend fetches it, and what it reads is shown on a public page, so a
host that resolves to a private, loopback or link-local address is refused, both when it is saved and
before every run, and so is a URL with control characters. Set `CERT_FEEDS_ALLOW_PRIVATE_HOSTS=true` to read a feed on your internal network.

**In `.env`.** `CERT_FEEDS_EXTRA` takes comma-separated `Name|URL` or `Name|URL|kind` entries; without a
kind a feed counts as a CERT:

```bash
CERT_FEEDS_EXTRA=CERT.at|https://www.cert.at/cert-at.de.warnings.rss_2.0.xml,Cloudflare|https://blog.cloudflare.com/rss/|vendor
```

These feeds appear on the System page too, read-only, and a name used in `.env` cannot be taken by a
feed added in the UI. `CERT_FEEDS` replaces the built-in list, `CERT_FEEDS_ENABLED=false` turns the job
off for every feed, and **System → Data** shows the last run, including any feed that failed. The feed
list on the System page is for admins only; a key or password in a feed URL is shown as `***` there
and in the audit log all the same.

Use the feed's final URL, because redirects are not followed. If a CERT or vendor item names no CVE,
Hecate reads the advisory's page once, on the feed's own host; community posts never cost that request. A feed
that publishes neither is stored without CVEs and adds nothing: BSI's CERT-Bund feed is one of these,
which is why it is not in the list. CISA's advisory feed is absent because it refuses Hecate's client;
its KEV catalogue arrives as usual.

## Today's summary

Below the header is a snapshot of the vulnerabilities **published** within the selected calendar
day. A row of figures shows the total and the count per severity, and three lists further down break
that total down so you can see at a glance who and what is affected:

| List | What it shows |
| --- | --- |
| **Vendors** | The vendors named in the day's CVEs, each with a count |
| **Products** | The affected products (with their vendor), each with a count |
| **CVEs by severity** | Every CVE of the day, grouped under Critical / High / Medium / Low / Unknown headers that fold open |

Every entry is a link. Clicking a vendor or product opens the Vulnerabilities list pre-filtered to
that vendor (or vendor + product) **for that day**, expressed as a DQL query so you can refine it
further. Clicking a severity figure in the top row opens the list filtered to that severity for the
day, and clicking any individual CVE jumps straight to its detail page. Each CVE row also shows its known
aliases (GHSA, MAL, and so on) next to the primary ID.

### In your inventory or scans

Beside *Needs attention* sits the list of the day's CVEs that touch your stack, **one row per
product**: you patch a package once, however many CVEs that closes. A row shows the worst severity,
the product and its vendor, where it matched, and a count per severity such as `5 H 3 M 3 L`. Click
it to unfold the individual CVEs. A product with a single CVE links straight to that CVE. Products
are ordered by worst severity, inventory matches first within a severity; the first eight show and
the rest fold away.

If you maintain an [Environment Inventory](inventory.md), the page cross-references it using
the same version-aware matcher as the Inventory page itself: vendors, products, and CVEs confirmed to
affect an entry you declared (not just a name match) are marked with an **"in inventory"** tag and
floated to the top of their lists, and a figure in the top row tells you how many of the day's CVEs
affect your inventory. With no inventory configured, the page looks unchanged. Because the lists
refresh live as new CVEs arrive, newly published inventory-relevant issues highlight as soon as they
land.

The same widgets also cross-reference your **SCA scans** (the latest completed scan of each target): a
today-item is tagged with the **scan target's name** and floated up when it's a package in your
latest SBOMs or a CVE your scans found — so a brand-new CVE for a package you actually run stands out even
if your last scan predates it. Both tags are **clickable**: the "in inventory" tag opens the
[Inventory](inventory.md) page, and the SCA tag opens the most-recent [scan](../sca/scan-results.md) (for
the named target) that covers the item.

The day boundary is **timezone-aware**: "today" begins at local midnight in the timezone you set
under [Preferences](preferences.md), not at UTC midnight. This matters near midnight, where a UTC-based view
would briefly show the wrong day. Arrows beside the header step a day back or forward (`‹` / `›`),
the date field between them jumps to any day (your browser's own calendar, keyboard included; a
future date lands on today), and a **Today** button returns you to the current day. On a past day
the title reads *Dashboard*; the date field names the day. If a day has no newly published
CVEs, the page shows only the date navigator and *Needs attention*.

### Only my stack

**Dashboard: only my stack**, under [Preferences](preferences.md), narrows the whole page
to the CVEs that hit your inventory or your scans: an inventory match, a finding in a latest scan, or a package in a latest scan's SBOM at a
version the CVE affects. A CVE that only shares a product's name with something you run doesn't count.
With it on, a line under the title says so, and **Change** opens the preferences right there:

- the figures count only those CVEs (*In your stack* replaces the day's total, and the severity
  figures are no longer links, since the list they open covers the whole day);
- *Needs attention*, *CVEs by severity*, *Vendors* and *Products* keep only those CVEs and the vendors
  and products they belong to;
- *Latest findings* is hidden, because it lists the newest records of the whole database.

Like every preference it is kept in this browser, and on your account when you are signed in.
**Only my stack** on the [Advisories](cert.md) page is a separate filter of that page.

!!! note
    The day view counts vulnerabilities by their **publication** date, so a CVE that existed
    locally for a while but was only formally published today still appears here. For long-run
    trends and the full CVSS / EPSS distribution across the whole index, see
    [Statistics & Changelog](statistics.md).

## Latest findings

The bottom of the page is the live feed: the ten most recently ingested vulnerabilities, one line
each, with the severity, ID, product, vendor, CVSS, EPSS and publication time. Known-exploited CVEs
are tinted and carry an **Exploited** tag. Clicking a row opens the detail page, which holds
everything else: aliases, CWEs, affected versions, the assigner and the links to CVE.org, NVD, CIRCL
and the other sources. Product and vendor names link to the list filtered on them, the **copy**
button puts the IDs, severity, vendors, products, versions and summary on your clipboard, and **All
vulnerabilities** opens the full [list](vulnerabilities.md).

### Live auto-refresh

The feed keeps itself current. Hecate streams ingestion progress over Server-Sent Events, and the
Dashboard listens for `new_vulnerabilities` events — whenever a pipeline finishes importing fresh
records, the *Latest Findings* list reloads on its own. You'll see a quiet *Refreshing results…*
line while it does, and you never need to reload the page to see what just arrived.

## Where to go next

The Dashboard is a starting point, not a workbench. When you want to search the whole index, filter
by vendor or severity, or build a precise query, move to the
[Vulnerabilities list](vulnerabilities.md) and the [Search & Query Builder](search.md). To turn the
day's findings into ongoing alerts, set up a watch rule under
[System Settings](../admin/system.md).
