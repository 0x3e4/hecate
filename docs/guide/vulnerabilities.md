# Vulnerabilities

The Vulnerabilities section is where you work with the whole normalised index — every CVE, EUVD,
GHSA, OSV and MAL record Hecate has ingested, reconciled across nine feeds into one record apiece.
It has two halves that you move between constantly: a **list page** for finding the entries that
matter, and a **detail page** for understanding a single one in depth.

The list page (`/vulnerabilities`, labelled *Vulnerability Explorer*) is built for narrowing a
six-figure index down to the handful of records relevant to a question. You start broad — a keyword,
a vendor, a severity band — and add filters until the result set is something you can act on. Every
search you run is reflected in the URL, so a useful query is a link you can bookmark or share, and
worth-keeping queries can be saved as named searches.

The detail page (`/vulnerability/:id`) is the full dossier for one entry: its scores, affected
products, weaknesses and attack patterns, an optional AI write-up, a structural attack-path graph,
and a complete change history of how the record evolved as feeds enriched it. From here you can pull
a fresh copy from any upstream source and share the entry by link, Markdown, email, Teams or social
networks.

![The vulnerability list in DQL mode](../img/hecate-vuln-dql-filter.png)

## The list page

### Three search modes

Above the search box sits a pair of mode toggles — **DQL** and **REGEX** — that switch the input
between three behaviours. With neither active you are in **Keyword** mode, which matches against
vulnerability IDs and ranks by relevance; this is the default and the right choice for "find me
CVE-2024-3094" or "anything mentioning libxml". Pressing **DQL** switches to OpenSearch's Domain
Query Language for structured, field-level queries such as `severity:CRITICAL AND vendorSlugs:apache`.
Pressing **REGEX** matches a regular expression (case-insensitive) across a curated set of fields —
summary, title, vendor, product, references, aliases, identifiers, versions and CWEs — so a pattern
like `(injection|rce|xss)` sweeps everything at once.

The two advanced modes turn off the catalog filters (vendor/product autocomplete and the advanced
panel) because they express their constraints directly in the query text instead. The deep syntax for
both — operator reference, field names, worked examples and the visual field browser — lives in
[Search & Query Builder](search.md); this page covers only how the modes behave on the list.

Switching modes takes your query along. A keyword becomes the same search in DQL (the words joined
with AND, anything with special characters quoted, so `CVE-2021-44228` stays one term) or in regex
(the escaped text as a substring, `.*log4j.*`). Plain DQL text and a regex the switch wrote itself
go back the same way. A query that has no safe translation, such as a DQL with fields or a
hand-written pattern, is kept for its mode: the other mode starts empty, and switching back brings
your query back unchanged. Each mode also remembers its last query, so flipping between modes
without typing returns exactly what you had.

!!! tip "Short keyword searches are capped"
    A keyword shorter than three characters runs a prefix search capped at a few thousand results,
    so the page stays responsive. Enter at least three characters to load the full, unbounded list —
    the page tells you when the cap is in effect.

### Vendor, product and version filters

In keyword mode the search box is paired with **asset filters**: autocomplete pickers for vendor,
product and version drawn from Hecate's asset catalogue. Pick a vendor and the product picker scopes
to that vendor; pick a product and the version picker scopes to it in turn. These are the fastest way
to answer "what affects the software I actually run" without writing a query by hand. Selecting a
filter from a list row's chips automatically switches you into DQL mode and appends the matching
clause, so you can start by clicking and refine by typing.

Version chips carry their vendor and product with them: clicking one appends all three clauses, so
you get "this product at this version" rather than every product that ever shipped that version
number. The query is built with `affectedVersion:`, which matches advisories that merely *cover* the
version in a range as well as those that name it outright. When the chip is a range itself (some
advisories list "`>= 7.0.0, < 7.0.2`" instead of individual versions) Hecate resolves it to a version
inside that range, so the click still lands on real results — see
[Searching by the version you run](search.md#searching-by-the-version-you-run).

### The advanced filter panel

Below the asset filters, **Advanced Filters** expands a panel for everything that isn't a free-text
match. A badge on the toggle shows how many filters are currently active, and a **Clear all filters**
button at the bottom resets them in one click. The panel opens with five quick toggles —

- **Show rejected CVEs** — include entries the issuing authority has withdrawn
- **Show reserved CVEs** — include placeholder IDs with no published data yet
- **Exploited CVEs only** — restrict to entries on CISA's Known Exploited list
- **AI-analysed CVEs only** — restrict to entries that already carry an AI assessment
- **Only my stack** — restrict to entries that concern something you run: a finding of the latest scan
  of one of your SCA targets, a package in such a scan's SBOM at a version the advisory covers, or an
  inventory product whose version it affects. The same rule as the dashboard's
  [Only my stack](dashboard.md#only-my-stack), applied to the whole index. The set is worked out on the
  server and kept for five minutes; an inventory change takes effect at once, a finished scan within those
  five minutes. Notification rules that run a saved search do not apply this filter.

— and then a grid of structured filters. You can constrain **severity** (Critical / High / Medium /
Low / None) and **source** (NVD, EUVD, GHSA, OSV, CIRCL, KEV) as multi-select chips, set numeric
ranges for the **EPSS score** and the **CVSS score**, pick a specific **CVSS version**, filter by
**publication date** range, and match on **CWE** IDs or the **assigner** (with autocomplete from the
values present in your index).

A collapsible **CVSS Vector Components** section drills into the vector itself — attack vector, attack
complexity, privileges required, user interaction, scope, and the confidentiality / integrity /
availability impacts. The available options adapt to the CVSS version you selected: choosing 2.0
surfaces the v2 labels (access vector, authentication, partial/complete impacts), while 4.0 adds
attack requirements and the v4 user-interaction values.

### Results, page size and sort

Each result is a row showing its severity, ID, title, product, scores and source, with a running
**Found entries** count above the table. In the Product column, the product, vendor and version each
filter the list in one click, and a row folds open for its details. Exploited entries are marked so
they stand out. A page-size selector lets you show **25, 50, 100 or 200** entries per page, and
pagination walks the rest. A copy icon next to the count copies the whole visible page to the
clipboard as plain text, and each row carries its own copy button for a single entry's details.

!!! note "The list refreshes itself"
    When an ingestion publishes new vulnerabilities, the list picks them up over Server-Sent Events
    and reloads in place — you do not need to refresh the page to see freshly ingested CVEs.

### Saving a search

Once a query is worth keeping, the save (floppy-disk) button stores it as a named saved search. The
mode you used — keyword, DQL or regex — is preserved, so reopening the search restores the exact
state, and saved searches can additionally drive notification watch rules. If the current query
matches a search you already saved, the button turns into a delete (trash) button instead. Managing
the full list of saved searches is covered in [Search & Query Builder](search.md).

## The detail page

Opening any entry takes you to its detail page. The header lists every identifier the record is known
by as chips (CVE, EUVD, GHSA, MAL, PYSEC aliases), a severity tag, and — when applicable — a red
**REJECTED** banner. Below it sit external deep links that adapt to the ID type: CVE entries link out
to CVE.org, NVD, CIRCL, SecurityContext, EUVD and (after a week) Wazuh; GHSA, MAL and PYSEC aliases link to GitHub
Advisories, OSV and deps.dev. Every link that leaves Hecate carries an external-link icon and opens in a
new tab. A long description that arrives as one block of text is split into paragraphs at sentence
ends, so it reads like prose instead of a wall of text.

![The vulnerability detail page with scores, affected products and the tab bar](../img/hecate-vuln-detail.png)

The metadata rows beneath summarise source, EPSS score, exploited status, assigner, the
published / updated / ingested timestamps, and the affected vendors, products and versions. The
summary text follows, and then the tabbed body.

### The CVSS metric selector

A vulnerability often carries CVSS scores from several versions and sources at once (for example a
v3.1 score from NVD and a v4.0 score from a vendor). When more than one is present, a row of tabs
above the score lets you switch between them, each showing the full vector breakdown for that metric.
The newest version is selected by default.

### Severity by source

Since NIST stopped enriching most CVEs, the score of a CVE often comes from its CNA alone, and where NVD, the CNA,
GitHub and EUVD all score it, they can be far apart. **Severity by source**, above the CVSS breakdown, lists every
score Hecate has stored for the entry: the source (NVD, the CNA as NVD reports it, the assigner score EUVD carries,
GitHub's advisory, OSV), the CVSS version, base score, severity and vector. The row Hecate shows at the top of the
page is marked *shown*.

Which score is shown: the database set as `INGESTION_PRIORITY_VULN_DB` (NVD by default) writes the score; the
other one only fills it while it is empty. Within a record the newest CVSS version wins, with its highest base
score, so the shown score can be the CNA's.

When two sources score the same CVSS major version **2.0 or more points apart**, or land in **different severity
bands** (low / medium / high / critical), a note under the score row says the sources disagree and links to the
table. Scores of different CVSS versions are not compared: v2 and v4 score the same flaw differently by design.

### Exploit signals

Two blocks above the severity table say whether a vulnerability is easy to attack, from sources that
are not part of the advisory itself:

- **Public Nuclei template**: the [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
  repository has a template for this CVE, so anyone, attackers included, can check a host for it with
  one command. The block links the template. Hecate reads the repository's CVE index once a day
  (job *Nuclei Templates Sync*, about 4,800 CVEs).
- **VulnCheck KEV**: [VulnCheck's KEV](https://vulncheck.com/kev) lists CVEs with public reports of
  exploitation, often days or weeks before CISA's catalogue. The block shows when VulnCheck listed it (and
  CISA, if it did), ransomware use, and the first reports and public exploits. It is off until an
  administrator sets `VULNCHECK_API_TOKEN` to a free VulnCheck community token; VulnCheck's terms ask
  for the data to be named "VulnCheck KEV" wherever it is shown, which the block and the API do. Hecate
  reads it every 6 hours (job *VulnCheck KEV Sync*, shown on System → Data only with a token).

Both are kept in their own collection (`exploit_signals`), never on the vulnerability record: a template
appearing writes no change history. The signals also reach the API (`exploitSignals`), MCP
`get_vulnerability`, the AI analysis and the attack path, where a template raises *Exploit maturity* to
PoC and a VulnCheck KEV listing to high.

### Affected in your environment

If the entry matches something you have declared in your [Environment Inventory](inventory.md), a
red-bordered **Affected in your environment** callout appears directly under the summary. It lists
each matching inventory item with its version, deployment, environment and instance count, plus a
link straight to the inventory page. This is the bridge between "this CVE exists" and "this CVE is my
problem" — the matching logic and how to populate the inventory are covered in
[Environment Inventory](inventory.md).

### Affected in your scans

When this CVE (or one of its aliases) turns up in your [SCA scan](../sca-scanning.md) results, a red
**Affected in your scans** callout appears below the inventory block. It lists each affected scan
target with the offending package and version, the scanner that flagged it and a fix version when one
is known — every row linking straight to the covering scan. It's the reverse of the per-scan findings
view: instead of "what does this scan contain", it answers "which of my scanned projects does this
CVE touch".

It surfaces two kinds of match. A confirmed **finding** comes straight from a scan that flagged the
CVE. A package can also match through the **SBOM**: if a target's most recent scan catalogued the
package at a version that falls in this CVE's affected range — but the scan ran before the advisory
existed, so it was never flagged — the row is tagged *in SBOM · rescan to confirm*. Re-running that
scan turns it into a normal finding.

The SBOM match goes by package name, so a package from a language registry (npm, PyPI, Maven, Go,
Cargo, NuGet, RubyGems, Packagist, …) also has to belong to the advisory's vendor: the registry itself
(GHSA and OSV name it as the vendor), the package's namespace (`@angular`, `org.apache…`) or the
package's own name (NVD's `lodash:lodash`). npm's `console` therefore does not show up under Citrix
NetScaler Console. OS and binary packages (Debian, Alpine, RPM, generic binaries such as `node`) match
by name, because there the advisory's vendor is the project itself. A component reported without a
purl is placed in its registry by the scanner's package type (`cargo`, `npm`, `pip`, …), so a Rust
crate called `console` is no NetScaler Console either. The dashboard's scan chips follow the same rule.

### Possibly affected

Many advisories arrive without any version data: no affected versions, no CPE ranges, only a product name. The
version-checked blocks above then find nothing, and stay empty on purpose. For exactly these advisories (none of
the sources Hecate reads carries a version or a range), a dashed **Possibly affected: this advisory names no
affected versions yet** block lists the inventory items and the packages in each target's latest SBOM whose name
matches a product the advisory names, each linking to the inventory or the scan.

A name match is a reason to look, not a finding: Hecate can neither confirm nor rule it out. The registry rule from
above applies, and more strictly: a language-registry package only shows up when the advisory names a vendor that
fits it, so npm's `console` never appears under Citrix NetScaler Console. These matches appear only on the detail
page; dashboard counts, coverage chips and notifications ignore them. As soon as an advisory gains version data,
the block disappears and the version-checked blocks take over.

### The detail tabs

The body is organised into tabs, each badged with a count where one applies. They render only the
information the record actually has, so an entry with no references shows an empty References tab
rather than hiding it.

| Tab | What it shows |
| --- | --- |
| **CWE** | The Common Weakness Enumeration entries linked to the vulnerability, with titles. |
| **CAPEC** | Common Attack Pattern Enumeration & Classification patterns resolved from the CWEs at display time. |
| **References** | The deduplicated list of advisory and reference URLs. |
| **Affected Products** | Structured affected-product data — CPE version ranges, impacted-product version lists, or the raw CPE list, whichever the record carries. |
| **Attack Path** | A deterministic Mermaid graph of how the weakness could be abused, with an optional AI narrative (see below). |
| **AI Analysis** | AI-generated triage for this CVE — only shown when AI providers are configured. |
| **Change History** | Every recorded change to the record, expandable per entry with old/new field values, the job that made the change, and optional metadata. Entries show which sources were attached, not their raw data. |
| **Raw** | The full underlying document as formatted JSON. |

The **CISA Known Exploited Vulnerability** block, when present, sits above the tabs and surfaces the
ransomware-use flag and CISA's recommended action — a strong signal that an entry deserves immediate
attention.

### The Attack Path tab

The Attack Path tab visualises a single CVE as a structural chain —
`Entry → Asset → Package → CVE → CWE → CAPEC → Exploit → Impact → Fix` — rendered as a Mermaid graph
with colour-coded nodes and labelled likelihood, exploit-maturity and impact signals. The structure
is built deterministically from existing enrichment data (CWE/CAPEC catalogues, EPSS, KEV, your
inventory match, the CVSS vector), so it always renders without inventing anything, even when no AI
is configured. A disclaimer above the graph makes the "plausible, not proven" framing explicit.

![The Attack Path tab with the assessment labels and the Mermaid graph](../img/hecate-vuln-attackpath.png)

When at least one AI provider is configured, you can layer an optional prose **narrative** on top by
picking a provider and (optionally) adding context, then generating the scenario description. The
narrative is gated by the AI password and runs in the background. The mechanics of attack-path
narratives, refinement and the cross-CVE attack chain are covered in
[AI Analysis & Attack Paths](ai-analysis.md).

### Refreshing from a source

The refresh (circular-arrow) button in the tab bar opens a **Select source** dropdown that pulls a
fresh copy of the record from upstream — and crucially, it offers only the sources that apply to the
ID type. A CVE can be refreshed from **NVD, EUVD, CIRCL, GHSA** (when a GHSA alias exists) and **OSV**
(when a GHSA, MAL or PYSEC alias exists); an EUVD ID offers EUVD plus alias-resolved sources; a GHSA
ID offers GHSA only. The refresh runs asynchronously — the page tells you the job is queued and
updates the record in place when the backend finishes, then shows a summary of how many fields were
inserted, updated or skipped.

!!! note "Refresh is a write action"
    Pulling a fresh copy is a mutating operation and may prompt for a password if write protection is
    enabled. See [Security & Access Control](../security-access-control.md).

### An ID Hecate does not know yet

A link to a vulnerability Hecate has not ingested, from an advisory feed, a colleague or the
inventory, no longer ends in an error. The page first checks the database behind the search index:
a record that exists there but is missing from the index (a write whose indexing failed) is indexed
again and shown at once. Only a really unknown ID is fetched from **NVD, EUVD, CIRCL, GHSA and OSV**:

- It starts on its own when that needs no password, either because no system password is set or
  because this browser already holds it. The page shows *Fetching it…* with the elapsed time and
  reloads itself when the record arrives, even if the live connection drops in between.
- With a system password set and not yet entered, a **Fetch from sources** button asks for it first,
  so following a link never opens a password prompt by surprise.
- If no source knows the ID, the page says so (a CVE is often reserved before it is published) and
  links to cve.org, NVD, GitHub or OSV as fitting, with **Ask again**. A source that failed, such as a
  rate limit, is reported as such, not as "unknown".

IDs are recognised in the CVE, GHSA, MAL, EUVD, PYSEC, GO, OSV and RUSTSEC formats; anything else
is not fetched.

The dashboard search offers the same fetch for an unknown ID (**Load from NVD/EUVD/GHSA**). Fetching
is an editor action, and the notice says up front what it will ask for: a sign-in where sign-in is
configured (the button then reads **Sign in and load**), the system password where that is all there
is. Once you signed in or entered the password, the fetch starts on its own. A role below editor
disables the button; if you cancel the prompt, the message names what was missing instead of
reporting the ID as unknown upstream.

### Sharing and copying

The share button in the page header takes the entry elsewhere:

| Entry | What it does |
| --- | --- |
| **Copy link** | Copies the direct link to the entry. |
| **Copy as Markdown** | Copies the linked ID with severity, CVSS and exploitation, the title and the start of the summary as a quote — ready for a Jira, GitHub or GitLab ticket, or a chat that renders Markdown. |
| **Share via…** | Opens your system's share sheet (Signal, WhatsApp, Messages, …). Only shown where the browser supports it, usually on phones and on HTTPS. |
| **Share by email** | Opens your mail client with a formatted subject and body: scores, vector, CWEs, affected products and references. |
| **Share in Microsoft Teams** | Opens Teams' share dialog with the link and the headline. |
| **Share on Mastodon / Bluesky / LinkedIn / X** | Opens the network's composer with a pre-filled post: ID, severity, CVSS, an *Exploited* mark when the CVE is exploited, the title and the link. Bluesky and X posts are shortened to fit the networks' limits. Mastodon goes through the instance picker at `s2f.kytta.dev`. |
| **Copy JSON** / **Download JSON** | The full record without its change history, to the clipboard or as `<id>.json`. |

The links point at the address you opened Hecate under. On an internal instance, people outside your
network can't open them, so a post on a public network is mostly useful from a public instance like
[demo.hecate.pw](https://demo.hecate.pw). The copy button next to the share button copies a compact text block — IDs, severity,
vendors, products, the summary and the link — for quick pasting into a ticket or chat.

## Where to go next

For the full search-syntax reference and saved-search management, see
[Search & Query Builder](search.md). To turn matches into "this affects me" signals, populate your
[Environment Inventory](inventory.md). For AI triage, attack-path narratives and the cross-CVE attack
chain, see [AI Analysis & Attack Paths](ai-analysis.md). And for how write protection gates the
refresh and AI actions, see [Security & Access Control](../security-access-control.md).
