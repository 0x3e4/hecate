# Changelog

This page mirrors the project changelog in full. The canonical source lives in the repository at
[`CHANGELOG.md`](https://github.com/0x3e4/hecate/blob/main/CHANGELOG.md); GitHub Releases are
generated from it on every semver tag. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

!!! tip "Check your running version"
    The in-app **Support** page compares your running build SHA against the latest published image
    and tells you whether an update is available. See [Deployment](deployment.md#updating)
    for the upgrade command.

## [Unreleased]

### Added

### Changed

### Fixed

## [2.8.0] - 2026-12-31

### Added

- **Followed services**: a new **Services** page (sidebar group Environment) follows the SaaS and cloud services you use. Pick one of 20 known services (GitHub, Lovable, OpenAI, Claude, Cloudflare, Slack, AWS, Microsoft 365, Azure, Google Cloud, Okta, …) or give any status page: **Detect** reads it through the Statuspage API (Atlassian Statuspage, incident.io), its RSS/Atom feed or, for `status.cloud.microsoft` (Microsoft 365, Power Platform), the posts API behind Microsoft's page, lists its components so you can pick the ones you use, and names the right address when a URL redirects. Hecate reads status pages every 10 minutes and security feeds (optionally one category, such as *Security* on GitHub's blog) hourly, and searches CERT advisory titles for the service's name. Each service shows its state now, open incidents, maintenances, its latest security notice and a 180-day history, and the page lists what happened at all of them by kind and period; the first read is stored silently. On a phone each service is a card. A service can also read a configured CSAF source as its security notices, matched on product names (MSRC for Microsoft 365 and Azure is filled in from the known services; **Check** shows which documents and products match). Security notices that name CVEs join the Advisories page as vendor advisories (outages stay on the Services page), and the dashboard's **Needs attention** lists major outages of components you use and recent serious security notices. A new notification rule type, **Followed service**, sends incidents and maintenances (start and end, start only or every update, from a minimum impact), security notices and CERT mentions (template key `service_event`). MCP gains `list_followed_services` and `get_service_events`; services are part of the inventory backup. Every address must resolve to public addresses unless `SERVICES_ALLOW_PRIVATE_HOSTS` is set; see `SERVICES_*` in `.env.example`.

- **Vendor advisories (CSAF)**: System → Data gains **Vendor advisories (CSAF)**. Add a CSAF 2.0 provider by its `provider-metadata.json`, its domain, a ROLIE feed or a `changes.csv` directory, or pick one of 21 checked providers, grouped into CERTs (BSI WID, CISA, NCSC-NL), software and network (Microsoft, Cisco, Fortinet, Palo Alto Networks, Red Hat, Trend Micro) and industrial vendors (Siemens, Schneider Electric, ABB, SICK, Nozomi and seven CERT@VDE members such as Phoenix Contact, Beckhoff and WAGO). Fortinet, which runs no standard provider, is read through its PSIRT feed, whose items link the CSAF documents; Hecate reads its way of writing ranges (`FortiWeb/>=8.0.2|<=8.0.5`, *7.4 all versions*). Citrix NetScaler, Oracle, SAP, VMware, Juniper and Ivanti publish no CSAF; BSI's WID covers them in German. Hecate reads new and changed documents every two hours (the last 90 days on the first read, at most 500 per source and run, only TLP:CLEAR/WHITE unless GREEN is allowed per source, never AMBER or RED) and checks your inventory against the product tree version by version: single versions, `vers:` and plain ranges, CPEs, and Siemens' release lines judged by the most specific one. A CSAF match adds the CVE to the inventory item (with publisher, advisory and fix), marks it **CSAF** under *Affected in your environment*, and counts for **Only my stack** and Fix first; the vulnerability page lists **Vendor statements (CSAF)** product by product with your items first. Advisories naming CVEs also join the Advisories page. Checked against the live providers: 90 Siemens documents in 3 s, Cisco's NX-OS builds matched exactly. `CSAF_*` in `.env.example`, CLI `sync-csaf`, [docs](guide/csaf.md).
- **Fix first**: a new page (`/fix-first`, sidebar group Security) lists every vulnerability in your latest scans and your inventory with a deadline: exploited (KEV, VulnCheck KEV, MAL-\*) 7 days, critical 15, high 30, medium 90, low 180, one step tighter for internet-facing targets and systems, counted from when Hecate first saw it (a later KEV listing counts from the listing). Dismissed and VEX *not affected*/*fixed* findings stay off; what disappears is marked fixed, what returns starts over. Filters for overdue, due this week, open and fixed, search, urgency and source; CSV export; cards on a phone. The dashboard says how many fixes are overdue. Admins set the deadlines on System → Policies in one table: rules in the order they are checked, then *Everything else* with the default days. A rule gives groups their own days by group pattern (`prod` covers `prod/dmz`, `customer-*`), environment and exposure, picked from the groups and environments in use; first match wins, a cell left dashed keeps the default, and each rule shows how many open items it decides. The internet step-up can be switched off; each item names the rule that set its deadline. Rebuilt every 30 minutes (`remediation_sync`), [docs](guide/fix-first.md).
- **Weekly digest**: a new notification rule type sends one message a week at the weekday and hour you pick: open and overdue fixes, fixes done, new exploited and new vulnerabilities in your stack, CSAF documents read, systems that stopped reporting and incidents at followed services. **Send now** sends it at once; template key `weekly_digest`.
- Details sidebar on the vulnerability page: **Vendors** and **Products** link to the vendor or product in the explorer, as the affected-products table does.

### Changed

- Scanner: Grype 0.124.0 and Syft 1.58.0, built with Go 1.27.5, which clears the Go standard-library CVEs of the 0.122.1 / 1.57.2 binaries; OSV Scanner 2.8.1. Dive and Dockle are built with klauspost/compress 1.20.2 (CVE-2026-116591), Dive, OSV Scanner and Skopeo with OpenTelemetry 1.48.0. Each release is at least a week old. Waiting on upstream: x/net 0.64 in Grype and Syft, OpenTelemetry 1.48 in Trivy, mcp and wcmatch under Semgrep (1.190 still pins both), YamlDotNet and SharpCompress in DevSkim, docker/docker in Dive and Dockle.
- Frontend and docs images: busybox 1.37.0-r35 from Alpine (CVE-2026-124747, CVE-2026-38755, CVE-2025-60876).
- **Severity by source**: each source's CVSS vector sits on its own line under the source, across the table, instead of in a fifth column that a phone squeezed to a few characters per line. It breaks only between metrics and leaves out metrics set to `X` (not defined); the link carries the full vector.
- Details sidebar: Vendors, Products and Versions scroll after the same height (16rem). Versions used to scroll after 10rem while products ran on.
- Inventory → Products: **Add product** sits in the **Configuration management** header, like **Add system** on the Systems tab, and the **Runs on** / **Products on it** pickers list what is already linked first.
- VEX documents in `vex/` regenerated from images built on 2026-12-31 with this release's tools and the day's OS packages. New statements: busybox httpd and wget (CVE-2026-157324, CVE-2026-157325) are `not_affected` in the nginx images, http.client's choice among several Content-Length headers (CVE-2026-147483) in the backend and the sidecar, and Trivy's OTLP exporters (CVE-2026-162186, CVE-2026-162188, CVE-2026-162195), which never start. SQLite CVEs that Debian has not fixed yet are `not_affected` in the backend, which never loads the library, and `under_investigation` in the scanner, which does. wcmatch CVE-2026-141598 joins the open `affected` item under Semgrep. `under_investigation` without a fix yet: OpenSSL CVE-2026-120664 (deferred by Debian and Alpine), YamlDotNet CVE-2026-142212 in DevSkim, docker/docker CVE-2026-92543 in Dive and Dockle, and new Debian CVEs in curl, krb5 and perl.

### Fixed

- **MCP sign-ins no longer lapse**: MCP clients such as Claude lost their connection after 24 hours at most, and on every backend restart or update, because registered clients and tokens lived only in the backend's memory and Hecate issued no refresh tokens. Clients and tokens now live in MongoDB (collection `mcp_oauth`, tokens only as SHA-256 hashes), and every access token comes with a refresh token: the client renews its access before it runs out, each refresh replaces the refresh token, and one left unused for 30 days lapses (`MCP_ACCESS_TOKEN_TTL_HOURS`, default 24, `MCP_REFRESH_TOKEN_TTL_DAYS`, default 30, `0` switches refresh tokens off; audited as `token_refreshed`). Since a restart no longer signs anyone out, a user taken off `MCP_ALLOWED_USERS` loses access on their next request, and the new CLI command `mcp-revoke-tokens` signs out every client. Clients connected before this version sign in once more after the update. [docs](integrations/mcp.md#how-long-a-sign-in-lasts)
- Dashboard, **Needs attention**: a followed service's state takes the same column and size as a severity, without the dot, so service names start where the CVE ids do, also on a phone; with services in the panel the column is a little wider for every row.
- The CVSS vectors under **Severity by source** open the calculator again, marked with the external-link icon: FIRST's for CVSS 4.0, 3.1 and 3.0, NVD's for 2.0. The CVSS block's link for a 2.0 vector led to a FIRST page that no longer exists.

## [2.7.1] - 2026-12-17

### Changed

- Scanner: tools updated to Trivy 0.77.0, Semgrep 1.189.0 and govulncheck 1.11.0, built with Go 1.27.5; the Go modules built into Dive, Dockle, OSV Scanner and Skopeo moved to x/net 0.65.0, x/text 0.45.0, x/sys 0.51.0, x/crypto 0.61.0, go-jose 4.1.9, grpc 1.85.1 and xz 0.5.18. Each release is at least a week old; Grype 0.124.0, Syft 1.58.0 and OSV Scanner 2.8.0 came out this week and wait for the next round.
- Dependencies within their ranges, each at least a week old: backend (pydantic 2.14, pydantic-settings 2.16, cryptography 51, pymongo 4.20, protobuf 7.37), scanner (Starlette 1.10, httpx 0.29, pydantic 2.14), docs (Markdown 3.11.4, Babel 2.19), frontend (React 19.3, React Router 7.18.7, axios 1.22, Mermaid 11.17.2, ESLint 10.16) and pnpm 11.29.1.

- VEX documents in `vex/` regenerated from images built on 2026-12-17 with this release's tools and the day's OS packages. New since 2.7.0: glibc, curl, krb5 and SQLite CVEs that Debian has not fixed yet are `under_investigation` where the process loads the library; Grype 0.122.1's own binary (Go 1.27.3, x/net 0.62.0) is `affected` by six Go CVEs that govulncheck finds called, until a Grype release built with Go 1.27.5 is a week old. The statement on the Go toolchain's own module lines now names Go 1.27.5. semver 6.3.2 replaces 6.3.1 under Babel (CVE-2026-137201).
- Sidebar footer: **Preferences** and **Lock** are full-width rows that hover like the navigation links, and collapsing the sidebar is a round button on its right edge, level with the logo, instead of a row of its own.

### Fixed

- **Saved passwords lapse** (security): a system or target password typed into the web UI stayed in the browser for good and went out with every later change, with nothing on screen saying so. A phone unlocked once could still change settings, such as a target's kind and exposure, long after. Saved passwords now lapse after 8 hours without use, and passwords saved by earlier versions count as lapsed. While a password is saved, the sidebar's footer shows **Lock** with an open padlock, which forgets them all. The server checked the password on every change before too; this closes the gap on the device. See [Saved passwords lapse](security-access-control.md#saved-passwords-lapse).

## [2.7.0] - 2026-12-17

### Added

- **Scan history retention** ([#4](https://github.com/0x3e4/hecate/issues/4)): `SCA_SCAN_HISTORY_KEEP=N` keeps the newest N completed scans per target; older ones are deleted hourly with their findings and SBOM. Release scans stay, and so do failed or cancelled runs newer than the kept ones. Off by default (`0` keeps every scan). Pushed SBOMs store all their findings again on every change, so their history grew without bound.
- **Retired targets** ([#4](https://github.com/0x3e4/hecate/issues/4)): `POST /api/v1/scans/targets/sync` takes a prefix and every SBOM-import target id the source still runs under it (`{"prefix": "k8s:prod-eu/", "targetIds": [...]}`). Targets under the prefix that the list leaves out are retired: their history stays, but their latest scan leaves the consolidated Findings, SBOM and Security Alerts tabs, the badge counts, the dashboard, the advisories and the VEX rules. Listed retired targets come back, and so does any retired target on its next push. It takes the pushes' `sbom:import` token (limited by its target patterns) or an editor; `dryRun` reports the counts, and retiring more than half of the prefix's active targets needs `force` (else `409`). SCA → Targets hides retired targets behind **Show retired**; the target page shows **Retire** / **Bring back**. Audited as `scan_targets_synced`.

### Changed

- **Consolidated findings read a slim rollup** ([#4](https://github.com/0x3e4/hecate/issues/4)): the Findings tab across all targets, its badge and the dashboard coverage grouped every full finding document of every target's latest scan on each request (20 to 145 s with ~3,000 pushed targets). A new collection, `scan_findings_current`, holds one row per target, vulnerability, package and version of the latest completed scan (about 420 bytes, a fifth of a finding document: no advisory URLs, which are read for the shown page only), rebuilt when a scan completes or an SBOM is imported; existing scans are filled in at startup. A page groups only the sort keys of all rows and the full rows of its own 50 keys. Measured on MongoDB 8 with 600 targets and 265,000 current findings: about 0.4 s instead of 1.9 s, answers cached until the next scan, retirement or deletion. A new `(scan_id, package_type)` index on `scan_findings` serves the alert lists, and a `(status, target_id, created_at)` index on `scans` finds every target's latest scan in one index pass (4 ms instead of 110 ms at 77,000 scans; the old query grew with the scan history). MongoDB builds both on the first start, which takes a while on a large collection.

### Fixed

- **EPSS in search results** ([#5](https://github.com/0x3e4/hecate/issues/5)): the vulnerability list, its keyword search and `POST /vulnerabilities/search` showed `EPSS n/a` for every CVE while the detail page had the score. The search read the score under a key the index does not use; nothing has to be reindexed.
- **Consolidated findings sort** ([#4](https://github.com/0x3e4/hecate/issues/4)): sorting by severity put the labels in alphabetical order (critical, high, low, medium); it now goes by rank, critical first. Rows that share the sort value (one CVE in several versions) no longer change places between pages, so the pager no longer shows some rows twice and others never.
- **Targets tab: all targets** ([#4](https://github.com/0x3e4/hecate/issues/4)). The tab and the target filters of the other tabs read every target page by page. Before, they showed only the first 100, so with many SBOM imports most targets were missing.

## [2.6.0] - 2026-12-08

### Added

- **API tokens limited to targets** ([#3](https://github.com/0x3e4/hecate/issues/3)): a `scan:submit` or `sbom:import` token can carry target id patterns (`k8s:prod-eu/*`, `ghcr.io/acme/*`; `*` and `?`, case-insensitive), chosen under **Targets → Only matching targets** when it is created. It then writes only the targets they match, worked out the way the scan or import works them out, and runs no checks; anything else is `403`. Tokens without patterns behave as before. The token list shows the patterns, and the audit log records them.
- **Inventory → Systems grouped as a tree**: once systems have groups (set by hand, by a system list or Ansible), the list shows them like SCA → Targets, `/` nesting a group, each group's row with its system count, how many are not reporting, the worst severity and the findings, also when collapsed. A system in several groups appears under each but counts once per level; **By group** switches back to the flat list.
- **Group paths as a tree** on SCA → Targets: a `/` in a target's group (`prod-eu/shop/web`, as Kubernetes pushes set it) nests it, and every level shows how many targets it holds and their summed findings, also when collapsed. Groups without a `/` look as before.
- **NetBox as a system list**: a device or virtual machine list of NetBox's REST API (`/api/dcim/devices/`, `/api/virtualization/virtual-machines/`) is a list format of its own, detected like the others. Hecate follows NetBox's pages on the saved URL, takes the site (as *site/location*), role, tenant, cluster and tags as groups (a `/` inside a NetBox name stays part of it, so a tag *w/o backup* is one group, not two levels), makes virtual machines hosts, and reads `hecate_kind`, `hecate_exposure`, `hecate_environment`, `hecate_owner` and `hecate_notes` from custom fields. Tested against NetBox 4.7.6 with both token forms. See [NetBox](guide/inventory.md#netbox).
- **Link products from the system's side**: the system dialog on Inventory → Systems has **Products on it**, the other half of **Runs on** in the product dialog; both edit the same link. The API takes `productIds` on `POST` / `PUT /inventory/systems`, MCP `create_inventory_system` / `update_inventory_system` take `products` (item ids or names). See [Products on a system](guide/inventory.md#products-on-a-system).
- **Sort the audit log by actor**: click **Actor** (again for Z to A) or pick it under **Sort**, also on phones. The sort runs on the server over the whole log, with the job and status filters; each actor's rows stay newest first, scheduled jobs come last. `GET /audit/ingestion` takes `sort=started|actor|-actor`. See [Who did it](admin/audit.md#who-did-it).
- **Only my stack on the vulnerability list**: **Advanced filters** has **Only my stack**, which lists only vulnerabilities in your stack (a finding of a latest scan, an SBOM package at an affected version, or an inventory match), over the whole index and with every other filter. The set is built on the server, cached for five minutes and rebuilt on inventory changes; the URL and saved searches keep it. `GET /vulnerabilities` and `POST /vulnerabilities/search` take `onlyMyStack`. See [The advanced filter panel](guide/vulnerabilities.md#the-advanced-filter-panel).
- **Collapse or expand every group on Inventory → Systems** with one button next to **By group**.
- **A link to each system's page elsewhere**: systems carry an optional link (http or https, no credentials), shown as a small external-link icon next to the name on Inventory → Systems and editable in the system dialog. Lists from NetBox fill it with the device's or VM's NetBox page; CSV lists take a `link` (or `url`) column, Ansible and NetBox a `hecate_link` variable or custom field. The API, the backup and the MCP system tools carry it as `link`. See [Systems](guide/inventory.md#systems).
- **Pick systems and products with checkboxes**: **Runs on** in the product dialog and **Products on it** in the system dialog are a filterable checkbox list now; type part of a name and **All shown** picks every match at once. **Runs on** has a row of its own, and both dialogs are wider on desktop.
- **Environment and owner from the linked side**: picking the systems a product runs on (or the products on a system) fills an empty environment or owner when they agree on one, and offers it under a filled field. See [Products on a system](guide/inventory.md#products-on-a-system).

### Changed

- VEX documents in `vex/` regenerated from images built on 2026-12-08 with this release's tools and the day's OS packages. Debian's OpenSSL fixes take the backend's and scanner's open OpenSSL group from 15 CVEs to 2. New hand-written statements: Docker's Swarm overlay-network flaw CVE-2026-92542 in dive and dockle is `not_affected` (the sidecar runs no Docker daemon), cross-spawn CVE-2026-137197 and -137198 join -137199 as `not_affected` (only ESLint pulls it in, and the flaws need Windows), and DOMPurify CVE-2026-140391 and -144292 are `not_affected` (both bypass `SAFE_FOR_TEMPLATES`, which neither mermaid nor the frontend turns on). The updates to DOMPurify 3.5.0 and cross-spawn 7.1.1 follow once they pass the frontend's 14-day minimum release age. The beta.1 build, from 2026-12-02: Frontend and docs are down to three findings each (none open) with busybox 1.37.0-r32 and OpenSSL 3.5.10; the repository's React Router findings are gone with 7.18.5. New hand-written statements: cross-spawn CVE-2026-137199 and minimatch CVE-2026-140006 are `not_affected` in the repository (only ESLint pulls them in, a lint-time devDependency that ships in no image; minimatch's fix is 11.x, which ESLint does not accept), and the `x/net`, `x/text` and `x/crypto` lines of the Go toolchain's own `go.mod` the scanner carries are `not_affected` (govulncheck finds nothing in the toolchain binaries). OpenSSL CVE-2026-120666 joins the backend's and scanner's Debian OpenSSL group, which stays `under_investigation` until Debian ships fixes.
- Scanner: tools updated to Grype 0.122.1, TruffleHog 3.100.1, Semgrep 1.187.0 and govulncheck 1.10.0, each release at least a week old. Trivy 0.77.0 (1 December) follows once it is.
- **Inventory and System tabs stay out of the address**, like the SCA tabs: `/inventory` opens Products and `/system` General; links inside Hecate still open the right tab (Inventory → Systems from SCA and the target page, System → Policies from a VEX rule chip), and an old `?tab=` link still works once.
- **Buttons show that they are pressed**: every `.btn` darkens one step past hover and settles by a pixel while held (the primary falls back from the lighter hover gold to its own); a disabled button doesn't react.
- **API tokens** on System → Access Control: the list comes first and **New token** opens the form above it, like the other System lists; each scope shows its id (`scan:submit`) as in the list, and the list shows the token prefix under the name.
- **Server lists are now *system lists*** (System → Data, the import dialog, the token scope, audit labels and the docs): they bring in hosts, nodes, VMs and network devices alike, and they fill Inventory → Systems. Links to the old docs anchors still work.
- **System lists show their errors better**: a failed **Preview** or **Fetch now** is a toast instead of a red line under the table; the row's last fetch says *Failed* and gives the reason in quiet text. A 401 or 403 now says that the credential is missing or not accepted, a 404 that there is no list at the URL, and JSON that is no known list names the shapes Hecate reads.

### Fixed

- Frontend: React Router 7.18.5 (CVE-2026-139994 to -139999). Most of the six sit in server-side modes Hecate's client-only SPA does not use; the route-matching ReDoS (CVE-2026-139998) runs in the browser too, where a crafted link could stall the tab.
- **Images took the OS security fixes of their base image's build day only.** Every Dockerfile upgrades the distribution packages on top of its base image, but CI's layer cache kept that step from the day the base image last changed, so fixes released since (here Alpine's busybox 1.37.0-r32 and OpenSSL 3.5.10) never reached the frontend and docs images. The upgrade step now carries the build date in its cache key (`OS_PACKAGES_DATE`, set by CI), so it runs again once a day.
- **VEX rule names were cut off** in a scan's Findings table: a name longer than about 14rem was clipped without an ellipsis, and the chip sat a few pixels right of the status above it. It now sits flush under the status and wraps a long name.
- **Docs stayed at an old version after an update** when served from the `docs` compose service: it sits behind a profile, which `docker compose pull && docker compose up -d` skips. The deployment guide now sets `COMPOSE_PROFILES=docs` in `.env`.
- **Disabled buttons no longer light up on hover**: a disabled "Create token" turned the brighter gold under the pointer as if it could be clicked; icon buttons took the hover and pressed backgrounds too.
- **Long names no longer push pages sideways**: a long product, system, target, group, token or rule name, a long version (Go pseudo-versions) or a long URL wraps inside its cell now. Before, it stuck out of the screen on phones (SCA → Targets, Inventory → Systems, System → Access Control) or pushed a table's actions out of view on the desktop (notification rules, inventory products). On phones, a system group's header puts its name on one line and its figures on the next, under the name. The same goes for the scan pages: on the desktop the Findings and SBOM tables no longer grow wider than the page because of a long package name, purl or fix version, the advisory-fix and "version changed" chips no longer split their words, and on phones the release tag, the attack-chain stages, the supply-chain line, an advisory topic's sources and long CAPEC names stay on screen.
- **Scan charts no longer log errors on first render**: the History and severity charts drew with a negative width while their box was still 0 px wide.
- **Inventory → Products on a phone**: each product reads top to bottom again: the name on its own line, then version, worst severity and CVE count, the end-of-life status and the environment, with **DQL**, edit, duplicate and delete at the end. Before, the actions squeezed in beside the name and pushed the version and severity next to them. A product with one CVE says *1 CVE*.
- **A product's notes and owner can be removed again**: emptying **Notes** or **Owner** in the product dialog and saving kept the old text, because an empty field arrived as "no change". An empty field now clears it; a request that leaves the field out still keeps it.

## [2.5.0] - 2026-12-01

> **Existing instances: add the `osv-db` volume to the scanner.** A target with *no external lookups* has OSV-Scanner match against a local copy of the OSV database (npm's alone is about 220 MB). Without a volume that copy sits on the scanner's `/tmp` tmpfs and is downloaded again after every restart. Like the `grype-db` volume, add to your own `docker-compose.yml`:
>
> ```yaml
> services:
>   scanner:
>     environment:
>       OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: /osv-db
>     volumes:
>       - osv-db:/osv-db
> volumes:
>   osv-db:
> ```
>
> It only matters once a target uses no external lookups; without the volume everything else works as before.

### Added

- SBOM import: an optional `group` puts the target into an application group, as `kind` and `exposure` describe it: on `POST /api/v1/scans/import-sbom` as a field, on `/upload` as a query parameter, set only when given. For SBOMs pushed per running container, for example `prod/shop` for a cluster and namespace (#3).
- Inventory: **history entries can be corrected and removed**. Hover an entry (always shown on a phone): the pencil corrects its note, which then reads *edited* with who and when; the bin removes the entry after a confirmation. What an entry records (old and new value, source, time) stays as it was. Both take the inventory's editor rights and are written to the audit log with the entry's content (*Inventory history note edited* / *entry removed*), so a removed entry stays on record there. API: `PATCH` / `DELETE /api/v1/inventory/history/{entryId}`.
- SCA: **Secret verification** per scan target. On the target page of a repository, TruffleHog can verify the secrets it finds, skip that (`--no-verification`, nothing leaves the network), or follow the scanner's `TRUFFLEHOG_NO_VERIFICATION`. `PATCH /api/v1/scans/targets/{id}` takes `trufflehogVerification` (`true`, `false` or `null`), the target response carries it, and MCP `list_scan_targets` shows it. Scanner and backend have to be updated together for the setting to reach TruffleHog; an older scanner ignores it.
- SCA: **Hosts, nodes and other systems**. Systems Hecate doesn't scan itself (servers, VMs, workstations, Kubernetes nodes, running containers, on any OS) push an SBOM (Syft or Trivy from cron or Ansible, or any tool that exports CycloneDX or SPDX) to the SBOM import with a new API token scope, `sbom:import`, which creates and writes SBOM-import targets only. Imported SBOMs are now also matched by Grype in the scanner (`SCA_SBOM_IMPORT_SCANNERS`, default `grype`), which knows the distributions' backported fixes; for Debian / RHEL / Alpine packages its answer replaces Hecate's name match. A target can say what it is (host, Kubernetes node, container) and whether the internet reaches it (`kind`, `exposure`: on the import, in `PATCH /api/v1/scans/targets/{id}`, or the target page's **System** card); *Affected in your scans* lists internet-facing systems first with an *Internet-facing* chip. Guide: Hosts, Nodes & Other Systems, which also says where the inventory is the better fit (Windows and macOS programs, appliances).
- SCA: **No external lookups** per scan target, for private code: no package names, module paths or found secrets leave the network. The Hecate Analyzer skips its provenance check and doesn't ask npm / PyPI about lookalike names (such a candidate is reported with low confidence), OSV-Scanner matches against a local copy of the OSV database instead of sending the package list to api.osv.dev, TruffleHog doesn't verify, govulncheck downloads no modules (`GOPROXY=off`), Trivy runs with `--offline-scan`, and the backend skips release age / publisher lookups and bundled libraries. Set on the target page under **External lookups** (which also holds TruffleHog's secret verification), `noExternalLookups` in `PATCH /api/v1/scans/targets/{id}`; a scan that ran this way says so in its header. What still goes out (the clone or image pull, the public vulnerability databases, Semgrep's rules) is listed in the docs. `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` (default `/tmp/hecate-osv-db`) holds OSV-Scanner's local database.
- **Preferences & profile**: language, timezone and the dashboard view open in a small panel next to the entry at the bottom of the sidebar: **Preferences** (formerly *Language*) without sign-in, your name when signed in, where the panel adds your profile and **Sign out**. With OIDC the settings are saved to your account (`GET`/`PUT /api/v1/auth/me/preferences`, collection `user_preferences`), so they follow you to every browser; a first sign-in takes over what the browser had. Each change appears in the audit log.
- Dashboard: **only CVEs in my inventory or scans**, a preference, narrows the day's figures, *Needs attention*, *CVEs by severity*, *Vendors* and *Products* to the CVEs that hit your inventory or your scans (an inventory match, a scan finding or a package at an affected version in a latest SBOM) and hides *Latest findings*; a line under the title says so, and its **Change** opens the panel there. **Only my stack** on the Advisories page is now remembered in the browser.
- Dashboard: a **date field** between the day arrows jumps to any day; a past day's title reads *Dashboard*.
- SCA: **CycloneDX + vulnerabilities** export for DefectDojo. The scan's SBOM tab (and `GET /api/v1/scans/{id}/sbom/export?format=cyclonedx-json&vulnerabilities=true`) writes the CycloneDX SBOM with the scan's vulnerability findings: per package version the worst severity with its CVSS vector, the CWEs, a fix recommendation, the scanners' links and the VEX status as `analysis`, each linked to its component. DefectDojo's *CycloneDX Scan* parser imports it with real severities and packages, and `not_affected` / `fixed` arrive as mitigated (tested with DefectDojo 3.5.300; the VEX exports arrive there as all *Medium* or *Info*). Dismissed findings and SAST, secret and compliance findings are left out. Guide: Integrations → DefectDojo.
- SCA: **scanner reports as imports**. The SBOM import (SCA → SBOM, `POST /api/v1/scans/import-sbom` and `/upload`, the `sbom:import` token) also takes the JSON report of a Trivy, Grype or OSV-Scanner run made elsewhere, in a pipeline or on a host (`trivy rootfs --format json --list-all-pkgs /`), detected on its own or named with `format=trivy-json` / `grype-json` / `osv-scanner-json`. A CycloneDX file that lists vulnerabilities next to its components (Trivy's or Grype's CycloneDX output, another Hecate's *CycloneDX + vulnerabilities* export) is read the same way, its `analysis` as VEX statuses. Its findings are stored as the scanner reported them, under that scanner's name, and get what a scan's findings get (CVE for a GHSA id, severity from Hecate's database, VEX sources and rules); the packages it lists become the target's SBOM. Guide: Hosts, Nodes & Other Systems → Scanner reports.
- Inventory: **Systems**. The inventory gets two tabs, *Systems* and *Products*. A system is a server, VM, Kubernetes node or other place you run things; its SBOM or scanner report pushes land on it, so each row shows when it last reported (*No recent report* after three days, `INVENTORY_SYSTEM_STALE_DAYS`, or *Never reported*), its worst finding and the products on it, gaps first. A push with a `kind` creates its system; a system entered by hand (name, kind, exposure, environment, owner, groups, notes) picks up its first push by name. Kind and exposure stay the same on the system and its target. Products can name the systems they run on (*Runs on*). Existing SBOM-import targets with a kind become systems at startup. **SCA → Targets** now lists what Hecate scans and points to the inventory for the systems; `GET /api/v1/scans/targets?systems=false` leaves them out, and every target carries `systemId`. API: `/api/v1/inventory/systems` (list, create, change, remove; the inventory's editor gate), `systemIds` on inventory items; the inventory backup carries systems and links. New collection `inventory_systems`.
- Inventory: **server lists**. **Import list** on the Systems tab reads CSV, one name per line, an Ansible inventory (INI with groups, children, vars and host ranges, or YAML), the output of `ansible-inventory --list` (dynamic inventory plugins included) or Hecate JSON, previews what it would add, change, retire and bring back, and applies it. `hecate_kind`, `hecate_exposure`, `hecate_environment`, `hecate_owner` and `hecate_notes` set a system's fields as host or group variables. *Replace* retires the systems a list (by its name, e.g. `ansible-prod`) named before and no longer does: they stay with their history, hidden unless **Show retired** is ticked, and come back when a list names them again or they push an SBOM; a replace that would retire more than half of them needs `force`. Scripts send lists with a new token scope, `inventory:sync`: `POST /api/v1/inventory/systems/import` (JSON) and `/import/upload` (file). The guide has an Ansible play that sends the list and each host's SBOM. New backend dependency: PyYAML (`safe_load` only).
- Notifications: **Inventory system** rules. A new rule type watches the inventory's systems for three things, each ticked on its own: a report that brings findings the system's previous report did not have (the same vulnerability in the same package counts as known, also at a newer version; dismissed findings and VEX *not affected* / *fixed* are not news; a first report counts in full; with a lowest severity), a system that stopped reporting (checked hourly, `SCHEDULER_INVENTORY_SYSTEM_WATCH_MINUTES`; each silence is sent once, systems that never reported are left out, the first check after creating the rule only starts the clock), and systems a server list retired. Exposure, groups and systems narrow the rule. Event keys `system_findings`, `system_stale` and `system_retired` take message templates. SBOM imports of a system now send notifications; imports of other targets still do not. API: `ruleType: "system"` with `eventTypes`, `systemIds`, `systemGroups`, `systemExposure`; changing a rule's type restarts its watermark.
- MCP: **inventory systems**. `list_inventory_systems` (filter by report status reporting / stale / never, kind, exposure, group, search), `get_inventory_system`, `create_inventory_system`, `update_inventory_system`, `delete_inventory_system` and `import_inventory_system_list`, which applies a server list and previews unless called with `dry_run=false`. Systems are addressed by id or by name. `create_inventory_item` / `update_inventory_item` take `systems` to link an item to the systems it runs on. Server lists Hecate fetches itself are not offered over MCP. MCP tool count 47 → 53.
- Inventory: **fetched server lists**. **System → Data → Server lists** has Hecate fetch a list itself (a CMDB export, NetBox, an AWX inventory, a file on a web server) every 15 minutes up to weekly, in any of the import formats, and apply it like an import under the list's name, *Keep* or *Retire*. **Preview** and **Fetch now** per list; a failed fetch (unreachable, not a list, a retire of more than half) applies nothing, shows why on the row, and its first occurrence lands in the audit log and sends a *sync failed* notification. An optional credential header (e.g. `Authorization: Token …`) is sent over https only and never returned. Admins only; the URL takes the advisory feeds' guard: public hosts only unless `INVENTORY_LIST_SOURCES_ALLOW_PRIVATE_HOSTS=true`, no credentials in the URL, no redirects, 5 MB. API: `/api/v1/inventory/systems/sources` (list, add, change, remove, `/{id}/pull`). New collection `inventory_list_sources`.
- Inventory: **sorting and filters**. Sort by newest CVE activity (default), worst severity, number of CVEs, end of support, last edit or name; filter by environment, deployment and owner, or to items with CVEs, known-exploited CVEs, end of life or an available update. Each row shows when its newest CVE changed and marks changes since your previous visit as **new**. `GET /api/v1/inventory/{id}/affected-vulnerabilities` returns `lastChangeAt` per CVE.

### Changed

- SBOM import: a push with `kind=container` stays an SCA target instead of becoming an inventory system. Systems are the places (hosts, Kubernetes nodes, other), containers the workloads on them, and a cluster's hundreds of containers flooded the inventory. A system added by hand under the container's name still takes its pushes; systems already created from container pushes stay until you remove them.
- Inventory: a **note on its own** goes into an item's history. Leave **Running version** as it is, write the note and press **Add note**; the entry reads *Note*. MCP `update_inventory_item` with only `change_note` does the same (it used to answer "No fields to update"), and so does `PUT /api/v1/inventory/{id}` with only `changeNote`. Before, a note was only kept together with a version change.
- SCA: an **uploaded source ZIP** is now sent as a file (`POST /api/v1/scans/upload`, multipart) instead of base64 inside JSON. Base64 made the request about a third larger than the archive, so behind a proxy with a body limit (Cloudflare: 100 MB) a ZIP of about 70 MB was already refused. The new route takes the same credentials as a check (`X-API-Key` with the CI key or a `scan:submit` token, else an editor or the admin), the scanners and `targetName` / `commitSha` / `branch` / `pipelineUrl` as query parameters, and always runs as a check. `sourceArchiveBase64` on `POST /api/v1/scans` and `/scans/manual` still works.
- Dashboard: *N more in your scans, named by one source* under **Needs attention** is open by default and remembers being folded in this browser.
- Security alerts: the Hecate Analyzer's behaviour rules look at code, not prose. Comments and docstrings are blanked first, test suites are skipped, self-propagation (HEC-075) needs a publish command that runs on install or next to an npm token, runtime / tool downloads (HEC-077) need the actual installer, a secret scanner aimed at the home directory or the Shai-Hulud loader, and wiping (HEC-076), obfuscation (HEC-020), encoded payloads (HEC-012), per-OS payloads (HEC-081) and sandbox evasion (HEC-079) need their specific shape. On Hecate's own repository this takes the alerts from 40 to the 4 GitHub Actions notes. GitHub Actions on a tag: verified publishers (`actions/`, `github/`) are now low (HEC-050), third-party actions high (HEC-054).
- OpenAPI (`/api/docs`): `PATCH /api/v1/scans/targets/{id}` documents its fields (`name`, `autoScan`, `scanners`, `group`, `trufflehogVerification`) instead of a free-form object; the SBOM, VEX, findings and backup exports, the evidence bundle and the event stream name their content type and format; sign-in and callback are documented as redirects and sign-out with its response. A test now fails on an API route that is missing from the schema, takes an untyped body or has no described response.
- Scanner: tools updated to Trivy 0.76.2, Grype 0.122.0, Syft 1.57.2, OSV Scanner 2.7.1, TruffleHog 3.99.9, Semgrep 1.185.0, DevSkim 1.0.103 and skopeo 1.25.2, built with Go 1.27.4. Each release was at least a week old; the TruffleHog download is now checked against a pinned SHA-256 like DevSkim's.
- Backend: dnspython 2.9.2 (CVE-2026-128089; its WKS zone-file parser was never reached, pymongo only resolves `mongodb+srv://` names with it).
- VEX documents in `vex/` regenerated for all images (`hecate-backend`, `-frontend`, `-docs`, `-scanner`) and the repository, from images built with this release's base images and tools. The OpenSSL findings in the frontend and docs images are `not_affected`: their nginx serves and proxies plain HTTP and configures no TLS. The scanner's documents now cover govulncheck and the Go toolchain it carries (`go`, `gofmt` and the four compiler tools). Re-checked hand-written statements against the code they cite: the backend now uses `html.parser` (advisory-feed text, so CVE-2026-15308 is `affected` for the backend) and `tarfile` (the sharp-libvips manifest, read from an integrity-checked npm tarball); new assessments for the current CPython 3.14.10, dnspython, wcmatch (`affected`: Semgrep's path globs, bounded by its timeout) and OpenTelemetry / net/http in the Go tools. `vex/tools/collect.sh` runs the same Trivy, Grype and Syft versions the scanner ships and, like Hecate's scanner, also runs Grype on a Syft SBOM of the image; `generate.py backend scanner` updates only those sections of `STATUS.md`, each dated. Refreshed again for the release from images built on 2026-12-01: the three new React Router CVEs are `not_affected` (they are in server rendering, RSC and Framework mode; the frontend is a client-only SPA), CPython's Windows-only `tarfile` flaw (CVE-2026-107784) too, and GHSA-8r27-mm5g-38ww in `blakesmith/ar` is `affected` in the scanner like GO-2026-6905, the same flaw.
- Container images: `latest` is now the newest release instead of the newest build of `main`; `main` and `main-<sha>` keep following `main`. A pre-release tag (`2.5.0-beta.1`) builds images tagged with that version only, never `latest`, `2.5` or `2`, and a GitHub release marked as pre-release. Whoever wants every build of `main` pulls `:main`.
- Text uses the width of its section on desktop. Intros, hints, descriptions, empty states, AI reports and the vulnerability description used to stop at a fixed line length, about half the page on a wide screen, next to tables that ran the full width. Width limits stay only on inputs, dialogs and table cells.
- Multi-line fields grow with what is typed or pasted: server lists, VEX source URLs, notes, rule descriptions and the query builder show the whole text instead of a few lines with a scrollbar, up to 70 % of the window. Browsers without CSS `field-sizing` (Firefox, older Safari) get the same through a small script.
- Documentation: Installation & Deployment warns about reverse proxies that replace the API's error responses with their own page (the dashboard search then answers "Failed to fetch" for an unknown ID instead of offering to load it), and how to check for it.

### Fixed

- SBOM export of an imported SBOM: the components' own CycloneDX properties (such as Trivy's `aquasecurity:trivy:SrcName`) were dropped, so a re-import no longer matched distribution packages; they are kept (up to 32 per component) and exported again. Component names came out percent-encoded (`libstdc%2B%2B6` instead of `libstdc++6`), and Debian, RPM or Go packages got their distribution or module path as `group`; `group` is now only the npm scope, Maven groupId or Composer vendor (#2).
- Phone layout: the dashboard's day controls sit beside the title again, with a narrower date field, and **Today**, the arrows and the date field are all the same height (iOS drew the date field lower than the rest); a past day puts **Today** and the arrows on their own row, and *Only CVEs in your inventory or scans* runs under them across the full width instead of squeezing into the title column. A tapped arrow no longer keeps its hover fill on touch screens. In the preferences panel, the two language buttons no longer run into each other on iPhone (Safari laid the row out as a block), the time zone field is as high as the other controls, and the *Only my stack* explanation spans the whole row under the switch.
- Audit log: fetching a server list and adding, changing or removing one showed the raw event name (`inventory_list_pulled`, …) and could not be picked in the job filter; they now read *Server list fetched*, *added*, *updated*, *removed*.
- SBOM import ([#2](https://github.com/0x3e4/hecate/issues/2)): the findings Grype or Trivy report for an imported SBOM now get the passes of an image scan (CVE for GHSA-only advisories, fix versions checked against the installed release line, severity from Hecate's database), and so do Hecate's own matches, which used to stay at severity *unknown*. Without a distro-aware scanner, a distribution package is matched as its source package (`libc6` as `glibc`, from the purl's `upstream` or Trivy's `SrcName`) at its upstream version (`1:2.36-9+deb12u4` as `2.36`), and the finding says a backported fix cannot be seen that way. Distribution packages (deb, rpm, apk, alpm) no longer match an advisory whose vendor is only a language registry (a Debian `requests` is not PyPI's), in imports, *Affected in your scans* and the dashboard alike.
- URLs saved for VEX sources, server lists and advisory feeds are refused when they contain a control character (a NUL byte, CR, LF, tab); links in feed items with one are dropped. A NUL in a host name made the public-host check look up a shorter name than the one shown; no request followed, since httpx refuses such a URL, but the check should not see a different host than the user.
- SBOM import: VEX statuses and dismissals set on an imported target's findings carry over to its next import, as they do from scan to scan. A host pushing its SBOM every night used to start over each time.
- SBOM export (CycloneDX): every component is listed once per name and version with a `bom-ref`, instead of once per scanner, and the file passes the CycloneDX 1.5 schema. Scanner package types (`python-pkg`, `deb`, `npm`) are no longer written as the component `type`, which the schema refuses (they become `library`, the scanner's word stays in the `hecate:packageType` property), and licenses that are no SPDX identifier (Debian's `Expat`) go in as `name` instead of an invalid `id`. The tool version in the file is Hecate's own instead of a fixed `0.7.5`. This also applies to the SBOM in the evidence bundle.
- SCA targets list: the *Internet* and kind chips of a host or node sit in the name row instead of a line of their own under it.
- Sidebar: **Sign in** and the signed-in user take the full width of the sidebar like the navigation links; only the words used to react to the pointer.
- Dashboard search: loading an unknown ID from the sources without the right to do so no longer ends in "NVD/EUVD/GHSA may not contain this vulnerability". The not-found notice says beforehand what the fetch will ask for, in the instance's terms (a sign-in with OIDC, otherwise the system password), a role below editor disables it, and a cancelled prompt names what was missing. The notice and the "Searching…" line now open over the page like the suggestions instead of pushing the dashboard down.
- Web app: an action that needs a sign-in now continues after it. A `401` that a sign-in would open used to send the whole page to the identity provider, losing what you were doing; the app now asks first, signs you in through a small window (ending on `/signed-in`, no IdP change needed) and sends the refused request again, so the save, scan or fetch you clicked goes through. With sign-in configured the dialog leads with it and offers the password as an alternative where the backend takes one; without it, it asks for the password as before. Requests refused together share one prompt (a second one used to replace the first, which then never finished). An expired session is handled the same way.

## [2.4.0] - 2026-11-24

> **Existing instances: rebuild the search index after updating.** Case-insensitive vendor / product / alias search and the product-line slugs in `productSlugs` (Dynamics 365 Finance and Operations) only reach records when they are indexed again. Run once, after the new backend is up:
>
> ```bash
> docker compose exec backend python -m app.cli reindex-opensearch
> ```
>
> The new `.text` sub-fields of `vendors`, `products` and `aliases` are added to the existing index automatically at startup, no index recreation. Until a record is reindexed, DQL clauses on those fields match it exactly as before, so search keeps working while the reindex runs. The inventory matches (Wazuh, Dynamics 365) read MongoDB and are correct right after the update; the rejected Wazuh CVE and stored pre-release pins correct themselves with the record's next NVD / EUVD write, or at once with **Refresh** on its detail page.

### Added
- **Checks**: scan an image, a repository, a ZIP or an SBOM once without registering a target. A check shows a report at `/scans/check/<scan id>` (severity summary, affected packages, other findings, SBOM overview, CSV / JSON / CycloneDX / SPDX exports), appears in no list, on no dashboard and in no "Affected in your scans" block, gets no notifications, VEX sources or rules, and is deleted after `SCA_CHECK_RETENTION_DAYS` (default 7). Start it with **Check only** in the New scan dialog or at the SBOM import, send `"check": true` to `POST /scans` and the SBOM import endpoints, or call the MCP tool `trigger_scan` with `check=true` (its response carries `expiresAt` and the report path). A target password does not open a check: it needs the editor role, the system password, or the CI key / a `scan:submit` token.
- Scan targets can be renamed: **Rename** on the target page, or the pencil next to the name in the Targets tab (`PATCH /scans/targets/{id}` with `name`). The id stays the same, the target's earlier scans take the new name, and later scans keep it instead of putting the name derived from the reference back.
- `TRUFFLEHOG_NO_VERIFICATION=true` runs TruffleHog with `--no-verification`: found secrets are no longer sent to their provider's API to check them, and are all reported unverified (high).
- **Bundled native libraries**: sharp's prebuilt `@img/sharp-libvips-*` packages carry libvips and about 25 libraries it links (libheif, libxml2, libexpat, libpng, librsvg, ...) that no manifest names, so no scanner reported their CVEs. Hecate now reads the release's `versions.json` from the npm registry (integrity-checked, cached per release), adds each library to the SBOM with **bundled in** naming its package, and matches it by the CPE vendor and product its advisories use (scanner `bundled-libraries`). Fail-soft and time-boxed; `SCA_BUNDLED_LIBRARIES_ENABLED=false` turns it off.
- **Exploit signals** on the vulnerability page, the API (`exploitSignals`), MCP `get_vulnerability`, the AI analysis and the attack path: a **Public Nuclei template** block when projectdiscovery/nuclei-templates has a template for the CVE (read daily, job *Nuclei Templates Sync*, CLI `sync-nuclei`), and a **VulnCheck KEV** block with VulnCheck's exploitation reports, often ahead of CISA (opt-in with a free community token in `VULNCHECK_API_TOKEN`, every 6 hours, CLI `sync-vulncheck-kev`, labelled "VulnCheck KEV" as its terms ask). Both live in their own `exploit_signals` collection and write no change history; a template raises the attack path's exploit maturity to PoC, a VulnCheck KEV listing to high.
- CVE pages link to SecurityContext next to NVD and CIRCL.

### Changed
- Semgrep runs with its own `HOME` under `/tmp` for each scan (settings, log and caches), removed afterwards. It used to write into `/root`, the 50 MB tmpfs every scan shares.
- An uploaded ZIP and the API's `oneTime` flag now run as a check: the scan no longer shows up in the scan list, the Findings and SBOM tabs and on the dashboard, and is deleted after `SCA_CHECK_RETENTION_DAYS`. Scans made earlier with the one-time upload drop out of the lists too, but are not deleted.

### Fixed
- **Language** in the sidebar footer opened its dialog inside the sidebar on phones instead of over the whole page: the sliding sidebar's transform made it the frame of every fixed element in it. The dialog now renders at the page root.
- Needs attention on the dashboard: a long source name (a Mastodon account such as `@watchTowr@infosec.exchange`) ran past the edge of the card on phones. Source names now wrap; so do long advisory titles on the Advisories page.
- A rejected CVE could come back on the inventory and dashboard: the EUVD sync cleared the rejected flag the NVD had set, because EUVD only carries the CVE program's wording ("rejected or withdrawn by its CVE Numbering Authority"), which Hecate did not recognise. That wording now counts as a rejection, and EUVD can no longer clear one (CVE-2026-56401, Wazuh).
- A pre-release in a CPE's update field (`wazuh:5.0.0:beta1`) was read as the final release, so an advisory about the betas flagged 5.0.0. It now reads as `5.0.0-beta1`; service packs and updates are unchanged.
- Dynamics 365 Finance and Operations advisories (10.0.x, e.g. CVE-2023-24896, CVE-2023-36800) matched Dynamics 365 on-premises entries: NVD names the product line only as the CPE's target software. For Dynamics 365 the line now is its own product (`dynamics-365-for-finance-and-operations`) in the inventory match and the `affectedVersion:` index. Run `reindex-opensearch` for the search; stored pre-release pins and the Wazuh flag correct themselves with the next NVD / EUVD write of the record (or a refresh from the detail page).
- DQL search found nothing for any query with two free terms (`"Dynamics 365" "Microsoft"`, even `dynamics microsoft`): every term was looked up in every field of the index, OpenSearch refused the query over its clause limit, and the list showed "0 entries". Free terms now search a fixed set of fields (ID, title, description, aliases, vendors, products, versions, CPEs, CWEs, assigner, sources, KEV name and description), and a query OpenSearch refuses comes back with its reason instead of an empty list.
- Vendors, products and aliases ignore case in DQL: `vendors:Microsoft` and `vendors:microsoft` found different sets (EUVD writes "Microsoft", NVD "microsoft"), and `products:"Dynamics 365"` found nothing. The three fields gain a `.text` sub-field, added to existing indices at startup without recreating them; a DQL clause asks both the exact value and the words. Run `reindex-opensearch` once to fill it; until then the clauses match as before.
- `productSlugs` in the search index also carries product-line slugs (`dynamics-365-for-finance-and-operations`), so a DQL search for a line finds the advisories NVD files under the plain product. Takes effect after `reindex-opensearch`.
- Targets tab: the references under the target names now line up from row to row (the type label has a fixed width), and SBOM-import targets are labelled "SBOM" instead of "Source".

## [2.3.2] - 2026-11-18

### Added

### Changed
- Frontend and documentation images: the nginx runtime moves from `nginx:1.31.8-alpine` to `nginx:1.31.9-alpine-slim`. The slim variant leaves out `curl` and the dynamic modules (njs, image-filter, xslt, geoip, perl), none of which either image uses; `envsubst`, the entrypoint scripts and busybox `wget` (the docs healthcheck) are still there.

### Fixed

### Security
- nginx 1.31.9 fixes the critical HTTP/2 vulnerabilities CVE-2026-123633 and CVE-2026-123007. Neither Hecate image turned HTTP/2 on: both serve plain HTTP (frontend on 8080, docs on 80) without `http2`, so they were not directly exploitable. The nginx reverse-proxy template (`deploy/reverse-proxy/nginx.conf.example`) does use `http2 on` on 443: if your proxy in front of Hecate runs nginx, update it to 1.31.9 (mainline) or 1.30.7 (stable).

## [2.3.1] - 2026-11-17

### Added

### Changed

### Fixed

- Sidebar footer no longer squeezes the version next to its buttons

## [2.3.0] - 2026-11-17

> **Existing instances: the frontend port and the routing changed. Update Compose, `.env` and your reverse proxy before you start this version.**
>
> - The frontend container listens on **8080** instead of 4173 (it is nginx now, and 4173 was only the port of the old Node server). Point your reverse proxy at `hecate-frontend:8080` and change a published `"4173:4173"` to `"8080:8080"`. The image advertises only 8080; the `80/tcp` the nginx base image declared is gone.
> - The frontend is the gateway: send **everything**, including `/api`, `/mcp` and `/.well-known/oauth-*`, to the frontend. The backend publishes no port any more, and a proxy that still talks to `backend:8000` makes every client share one address for the brute-force throttle.
> - Take the network aliases `hecate-backend` / `hecate-frontend` and `BACKEND_UPSTREAM: http://hecate-backend:8000` from `docker-compose.yml.example`, and set `TRUSTED_PROXY_IPS=hecate-frontend` in `.env`. On a Docker network other projects share, the plain names `backend` and `frontend` also resolve to their containers.
> - Set `TRUSTED_PROXIES` on the frontend to your reverse proxy's address or network (`none` when nothing sits in front), and `MAX_UPLOAD_MB` (default 100). The frontend container reads no `.env` any more.
>
> Templates for nginx, Caddy and Traefik are in `deploy/reverse-proxy/`; details in the configuration reference under "Frontend gateway".

### Added

- **Import VEX** on the Findings tab and `POST /scans/vex/import` read OpenVEX as well as CycloneDX VEX; the format is detected. OpenVEX statements match by vulnerability and its aliases, and where a document gives one vulnerability different statuses per package, each statement only reaches the packages it names. A file in neither format is refused with a message instead of importing nothing.
- VEX over MCP: `set_finding_vex` sets or clears the status of findings (by finding ids, or target and vulnerability), `import_vex` imports a CycloneDX VEX or OpenVEX document, `get_target_vex_sources`, `set_target_vex_sources` and `apply_target_vex_sources` manage a target's VEX sources, and `export_scan_vex` returns a scan's statuses as CycloneDX VEX. The writes need the `mcp:write` scope; a status set this way counts as set by hand, so a VEX source never overwrites it. Findings returned over MCP now carry their VEX status and whether they are dismissed.
- Scan findings can be exported as CSV or JSON from the Findings tab of a scan: the ticked rows, or every row the current filter shows when none is ticked. The JSON file carries the scan and target metadata, the CSV opens in Excel with umlauts intact and neutralises values a spreadsheet would run as a formula.
- More ways to share a vulnerability from its detail page: **Copy as Markdown** (linked ID, severity, CVSS, title and summary for tickets and chats), the system share sheet where the browser offers it, Microsoft Teams, Bluesky, LinkedIn and X, and **Download JSON** next to **Copy JSON**. **Copy URL** is now **Copy link**, and the copy button in the header adds the link to its text block.
- A running NVD, EUVD, OSV or CPE sync shows its progress on **System → Data**: the records processed so far, live, and for an initial (full) NVD or EUVD sync a bar with the share of the source's total. The pipelines already recorded this progress, but nothing showed it, and the live event stream never sent it.
- AI analyses name the model that wrote them next to the provider ("OpenAI · gpt-5"), on the scan, the vulnerability, the attack path and the AI Analysis history. Earlier analyses show the provider alone.
- A new AI analysis builds on the previous one. A vulnerability's analysis gets its last analysis, a scan triage its own earlier ones or the last one of an earlier scan of the same target, and the model is asked to say what changed and whether the earlier priority still holds, trusting the current data where they differ. This also applies to the prompts the MCP `prepare_*` tools return.
- The timeline charts on **Statistics** zoom: drag across a chart with the mouse or a finger to narrow it to that period, use the quick ranges, and reset with the button, Escape or a double-click. The axis rescales to the window, and the cumulative chart keeps its absolute totals.
- Every bar on **Statistics** shows its share as a percentage, with count and share on hover. Each chart says what the share is of: the chart's own buckets for severity and EPSS, all vulnerabilities for sources, CWEs, vendors, products and assigners (one vulnerability can have several, so these don't add up to 100 %).
- The dashboard search suggests matches while you type: ID, product or keyword, sorted with what needs attention first, then what is in your inventory or scans, then by severity, KEV listing, EPSS and CVSS. Each entry shows why it ranks there and a line on what it is (products and the start of the description). Arrow keys and Enter pick one; Enter on free text opens the best match or the full search on the Vulnerabilities list.
- The publication trend on **Statistics** goes beyond 30 days (90 days, 1, 5 years, all), and both timeline charts refine as you zoom: a few months of the monthly history turn into weeks, then days. Buckets follow the timezone set under System → General.
- The Asset Vendors and Asset Products cards on **Statistics** rank the top 15 by vulnerability count, with aliases, products per vendor or known versions per product, and a catalogue search. Each entry opens the vulnerability list filtered to it.
- MCP `save_*` tools take an optional `model`, so an analysis saved by an assistant shows which model wrote it; the `prepare_*` instructions ask for it.
- Sign in to the web app through your identity provider over OpenID Connect (Keycloak, Authelia, Authentik, Zitadel, Pocket ID, Microsoft Entra ID and any other standards-compliant provider). Each person gets the admin, editor or viewer role from a group or role claim (`OIDC_ROLES_CLAIM`, `OIDC_ADMIN_GROUPS`, `OIDC_EDITOR_GROUPS`, `OIDC_VIEWER_GROUPS`). Setup guides are on the new *Sign-in (OIDC) & Roles* docs page.
- `AUTH_REQUIRE_LOGIN` (on by default once OIDC is configured) requires a sign-in for reading too. Scripts and CI keep working with `X-API-Key` (any API token or `SCA_API_KEY`) or the system password. Health, `/config` and the status badges stay public.
- Every write through the API is recorded in the audit log, allowed or refused, with who made it: the signed-in person and their role, or the password, API token or SCA key used. The record also holds the route, status and client IP. Sign-ins, failed sign-ins (with the reason), sign-outs and password-dialog checks get entries of their own, and the audit page has a new Actor column. A write refused because it came cross-site with someone's session cookie names that person as "session refused".
- The sidebar shows who is signed in, with their role and Sign out, or a Sign in button when sign-in is optional.
- Dependency scope on SBOM components and findings: Hecate reads whether a package is a runtime, optional or dev dependency from package-lock, pnpm, yarn, bun, poetry, uv, Pipfile, pyproject, composer, Maven, Gradle, .NET, Cargo and pubspec files, from CycloneDX `scope` and from Trivy's dev flag. When sources disagree, runtime wins. Findings and SBOM can be filtered by it, and a dev/optional chip marks the package.
- Automatic VEX rules on System → Policies: set a VEX status (and optionally dismiss) on findings matching target, group, type, dependency scope, CWE, package, ecosystem, severity or a "Windows/Apple OS only, Linux image" condition. They run after every scan and SBOM import and can be applied to the latest scans on demand, with three presets that start switched off. Rules never overwrite statuses set by hand, imported, from a VEX source or by reachability analysis, and remove their own statuses when they stop matching.
- VEX filter and sort on the scan Findings tab: filter by VEX status (including no status) and by who set it (manual, imported, VEX source, rule, reachability), and sort the VEX column by urgency.
- Review evidence for VEX: a status set by a person records the package version it was assessed at and an optional re-review date (also settable over MCP with `set_finding_vex`'s `review_due`). After a version change or a passed date the finding shows "version changed" or "review due" and appears under the new **Needs re-review** filter; saving again confirms it.
- The findings CSV/JSON export and the CycloneDX VEX export carry who set a status, the assessed version and the re-review date; the findings export also carries the dependency scope.
- New scanner **govulncheck** for Go source repositories. It reports a Go vulnerability only when the vulnerable function is reachable from your code, with the call path in the finding. Where a package is imported but its vulnerable code is never called, or not imported at all, it marks the other scanners' findings VEX **not_affected** (`vulnerable_code_not_in_execute_path` / `vulnerable_code_not_present`), shown with a **reachability** chip. These statements never replace one set by hand, imported, written over MCP or taken from a VEX source, and they go away again when a later scan shows the function is called.
- Supply-chain signals on SBOM components: **Fresh release** (published less than `SCA_FRESH_RELEASE_DAYS`, default 7 days, ago), **New publisher** (an npm version published by an account that published none of the versions before it, plus newly added maintainers) and **Unmaintained** (no release for `SCA_UNMAINTAINED_DAYS`, default two years). Looked up after every scan from deps.dev, Packagist and the npm registry and cached per package version. Shown as chips and a filter on the SBOM tab, counted in the scan header, and exported as CycloneDX properties.
- Package check for AI coding agents and CI: `GET /api/v1/packages/check` and the MCP tool `check_package` answer **block**, **warn** or **ok** before a dependency is installed, with the reasons (known malicious, vulnerable version, exploited or critical vulnerabilities, fresh release, new publisher, unmaintained, deprecated, unknown package) and a recommended version. The docs include a Claude Code hook that runs it before `npm install` / `pip install`.
- VEX export in OpenVEX 0.2.0 and CSAF 2.0 (profile VEX) next to CycloneDX: pick the format on the SBOM tab, or use `GET /api/v1/scans/{id}/vex/export?format=openvex|csaf` and the MCP `export_scan_vex` `format` argument. OpenVEX and CSAF list every vulnerability finding; ones nobody has assessed yet are marked under investigation. The CSAF publisher is set with `CSAF_PUBLISHER_NAME` / `CSAF_PUBLISHER_NAMESPACE` / `CSAF_PUBLISHER_CATEGORY` / `CSAF_PUBLISHER_CONTACT`.
- Release markers: mark a completed scan as a release (version label and note) from its header. The target page lists its releases, and a release scan cannot be deleted until the marker is removed.
- Evidence bundle: one ZIP per scan with the CycloneDX and SPDX SBOM, VEX in all three formats, a findings summary and a manifest with SHA-256 hashes (`GET /api/v1/scans/{id}/evidence-bundle`).
- Severity by source on the vulnerability page: every stored CVSS score (NVD, CNA, EUVD, GitHub, OSV) with its vector, which one Hecate shows and why, and a note when the sources disagree (2.0 points or more apart, or different severity bands).
- Possibly affected: for advisories that name no affected versions, the vulnerability page lists inventory items and latest-scan SBOM packages that match a named product by name only. They are kept apart from the version-confirmed matches and are not used anywhere else.
- `TRUSTED_PROXY_IPS` accepts CIDR ranges and host names next to addresses. A host name is resolved every 30 seconds and trusts exactly the addresses it points at, so `frontend` follows the gateway container across restarts without trusting the other containers on its network.

### Changed

- Tags with a pre-release suffix (`2.3.0-beta.1`) no longer create a GitHub release or GHCR images; only plain `X.Y.Z` tags do.
- Wide, ultrawide and 4K screens use their width: the content column grows from 1600 px to 2560 px from a 1920 px wide window, to 3200 px from 2560 px and to 3840 px from 3520 px, and the type grows a step at the last two. Running text keeps its line length; tables, lists and grids take the room.
- The AI Analysis page tries a password kept from an earlier visit on its own and opens straight away, and a wrong password is shown under the field instead of in a toast, with its own message once the attempts are throttled.
- On wide screens a vulnerability's description runs to 120 characters a line (140 from 2560 px) instead of 80, and the details column beside it widens; the list's expanded rows go from 75 to 110.
- Loading looks and behaves the same on every page. A first load shows grey placeholders in the shape of what is coming, with a quiet sheen and only after a short delay, so a fast answer shows nothing in between. Content that is fetched again stays on screen, dimmed, instead of turning back into placeholders (dashboard day change, scan lists, target page, inventory, malware feed, AI history, audit log, changelog). A button that is working keeps its label and shows a small spinner instead of `...` or a changed word, and only the button that was clicked shows it. Pages that refetched without any sign now dim while they do, screen readers hear one "loading" per region, and the start-up splash is translated.
- License policies on **System → Policies** show a spinner on Create/Save, Set default and Delete while the request runs, and the buttons can't be pressed twice. The notification channel, rule and template tables and the policy table dim while they reload after a change instead of swapping in silently.
- Deleting a scan target or a scan takes the system password; a target password no longer does. It still opens every other write on its target.
- Switching between Keyword, DQL and Regex on the vulnerability list takes the query along: a keyword becomes the same search in DQL (words joined with AND, special terms such as `CVE-2021-44228` quoted) or regex (`.*log4j.*`), and plain DQL or a converted regex goes back. A query without a safe translation stays with its mode, and each mode remembers its last query.
- AI reports use the width of the page: they run to 100 characters a line, 120 from a 1920 px wide window and 140 from 2560 px, instead of 65.
- **Only my stack** on the Advisories page narrows each topic to the CVEs you use: its title, severity and CVE table come from those alone, and a note says how many other CVEs the topic has. A topic that merged YOOtheme Pro and Brotli shows as Brotli when only Brotli is in your stack. A package in a scan's SBOM at an affected version now counts as in your stack, next to inventory matches and findings.
- The scan target page leads to the latest scan more directly: **Open latest scan** is the first button in the header, the severity figures open the latest scan with its findings filtered to that severity, a **Scan running** chip opens the running scan, and the date in the scan history opens its scan.
- The AI Analysis history shows the model as its own line next to the provider. Analyses from before Hecate recorded the model say "not recorded" instead of leaving it out, here and on the scan, vulnerability and attack-path pages.
- A signed-in admin opens the System and Audit pages without the system-password dialog. Signed-in editors and admins are no longer asked for target or system passwords their role already covers. The passwords, `SCA_API_KEY` and API tokens keep working alongside sign-in.
- Once OIDC is configured, writes are no longer open to anonymous callers when no password is set: they need a sign-in with a sufficient role or a configured password.
- Saved searches, inventory edits, vulnerability refreshes, AI analyses without an AI password, and creating targets are editor-level writes. Password callers still use the system password for them.
- The inventory history names the signed-in person for edits made in the web app.
- A target's VEX source now also replaces a status set by a VEX rule.
- A VEX source now also replaces a status set by the reachability analysis, as it already does for a VEX rule's status.
- The scanner image carries a trimmed Go toolchain for govulncheck (about 195 MB). Its module downloads go through `GOPROXY` (default `https://proxy.golang.org`, without `direct`), and `GOVULNCHECK_DB` points at a vulnerability-database mirror for offline sites.
- The VEX button on the scan's SBOM tab is now a format select (CycloneDX VEX, OpenVEX, CSAF 2.0).
- The frontend container is now Hecate's gateway: its nginx forwards `/api`, `/mcp` and `/.well-known/oauth-*` to the backend (SSE and MCP unbuffered), so the backend publishes no port in `docker-compose.yml.example` and a reverse proxy needs a single upstream. The nginx, Caddy and Traefik templates in `deploy/reverse-proxy/` send every request to the frontend. The gateway takes the client IP from `TRUSTED_PROXIES` (private networks by default), limits request bodies with `MAX_UPLOAD_MB` (100) and no longer receives the backend's `.env`. **Upgrading:** point your proxy's `/api`, `/mcp` and `/.well-known/oauth-*` routes at the frontend, remove the backend's `ports:` and set `TRUSTED_PROXY_IPS=frontend` in `.env`; a proxy that still talks to the backend directly keeps working as long as the backend keeps its port.

### Fixed

- The vulnerability list no longer shows a vertical scrollbar on its table. The product buttons in the last row reach a few pixels below the table, and a table box that only meant to scroll sideways scrolled down for them; table boxes now scroll sideways only, everywhere.
- The AI Analysis page no longer shows "AI password is missing or invalid" while its password dialog is still empty. It loaded the providers and the history before the password was entered, and both answered 401.
- An SBOM package from a language registry (npm, PyPI, Maven, Go, Cargo, NuGet, RubyGems, Packagist, …) no longer counts as affected by a CVE of another vendor's product that only shares its name. npm's `console` showed up under "Affected in your scans" for Citrix NetScaler Console (CVE-2026-120869), because `0.15.11` is numerically below `< 14.1-74.34`, and the dashboard tagged the CVE with that scan. Such a package now needs the advisory's vendor to be its registry (as GHSA and OSV write it), its namespace (`@angular`, `org.apache…`) or the package itself; OS and binary packages keep the plain name match. Confirmed scan findings were never affected.
- AI assessments, attack-path narratives and batch-analysis references on vulnerabilities no longer disappear when the record is written again. They live only in the search index, and every pipeline update, manual refresh, deps.dev enrichment and `reindex-opensearch` replaced the whole indexed document, so a CVE that NVD or EUVD touched after its analysis lost it. These writes now replace the document but keep those fields. Analyses lost before this release cannot be recovered; scan AI analyses and attack chains are stored in MongoDB and were never affected.
- The dot next to **SCA** in the sidebar no longer stays on after a scan has finished until the page is reloaded. It now follows the server's list of running scans and checks again on every scan event, reconnect and return to the tab. The live event stream also starts every connection with the jobs running now, so a client that missed a job's end while disconnected (or across a backend restart) drops it; this applies to the AI dot and to pages waiting for an analysis too. The AI dot also lights up for scan AI analyses and attack-path narratives, and the dot is announced to screen readers.
- The changelog no longer shows an older page when its pager is clicked again before the previous page has loaded.
- On the page that fetches an unknown vulnerability, screen readers no longer announce the elapsed seconds every second; they hear when the fetch starts and when it turns slow.
- The dashboard and the Advisories page no longer tag a CVE as "in your scans" because a scanned package merely has the same name. An SBOM package now counts only when its installed version lies in the CVE's affected range, the same check the vulnerability detail page uses; a scan finding with the CVE id counts as before.
- The dot next to **AI Analysis** in the sidebar lights up while a scan's AI analysis or attack-chain narrative runs. Both jobs reported nothing before, so the scan page also waited a fixed two minutes and then hid its loader, even when the analysis was still running or had failed; it now follows the job, reports a failure, and picks a running job up again after a reload.
- A second attack-chain narrative no longer stops its loader at once because an earlier narrative already existed.
- On a phone, the SCA target cards no longer squeeze the type and URL line under the Scan and Delete buttons: both are compact icon buttons next to the target name, and the line below gets the full width.
- pnpm v9 lockfiles (package keys without a leading slash) are read by Hecate's analyzer again, and pnpm package names containing an underscore are no longer cut short.
- The CycloneDX VEX export writes only CycloneDX's own justification values: OpenVEX labels (from reachability analysis or an OpenVEX import) are mapped to their CycloneDX counterpart, and a justification typed as free text moves into `detail` instead of making the document invalid.

### Security
- Sign-in uses Authorization Code with PKCE, state and nonce, and server-side sessions behind an opaque httpOnly, SameSite=Lax cookie. MongoDB stores only a hash of the cookie, and no access or refresh tokens are kept. ID tokens are checked against the provider's rotating keys; `none` and HMAC signatures are refused.
- Cookie-authenticated writes must carry the `X-Hecate-Request` header and are refused for cross-site requests.
- The AI analysis password stays required for everyone when it is set, and viewers cannot start AI analyses.
- The audit log is for admins only. With sign-in configured, only the admin role or the system password opens it, also when `AUTH_REQUIRE_LOGIN=false` keeps the rest public; without sign-in the system password closes it.
- The backend is no longer reachable from outside Docker Compose in the shipped setup, and it believes forwarded client addresses only from the frontend gateway, not from the scanner or other containers on the same network.
- The Compose example gives the backend and the frontend the network aliases `hecate-backend` and `hecate-frontend`, and the gateway and `TRUSTED_PROXY_IPS` use them. When Hecate's containers also joined a network other projects share, `backend` and `frontend` resolved to those projects' containers too: `/api` went to another backend in turn, and the backend trusted forwarded client addresses from every `frontend` on that network. Existing installs: set `BACKEND_UPSTREAM` on the frontend and `TRUSTED_PROXY_IPS` in `.env` to these aliases, or to the container names.
- An SBOM upload with a blank `targetName` (only spaces) is authorized against the target the file names, the one the import writes into. The gate used to check the default "SBOM Import" target, so its password, or no password on an install without `SYSTEM_PASSWORD` and OIDC, could overwrite any other password-protected SBOM-import target.
- An imported SBOM may carry at most `SCA_SBOM_IMPORT_MAX_COMPONENTS` (25,000) components. The dashboard's scan coverage keeps at most 64 versions of one package per scan and stops after a one-second budget. An SBOM with thousands of versions of one package had stalled the backend on every search suggestion and dashboard load.
- The package check and the supply-chain signals of a scan now see a new release within 15 minutes. The answer to "which version is latest" and "this version is not published yet" used to be cached for a day, so a takeover release went unflagged by an unpinned check, and by a scan after someone had checked that version in advance.
- A `go.mod` in a scanned repository can no longer freeze the scanner. The module line was found with a regular expression that took quadratic time on blank lines, on the scanner's only event loop; it is now read line by line, and the repository walk runs off the event loop.
- Signing in or out clears every write password the browser kept: the system password, all target passwords and the AI analysis password. They used to stay in local storage and went with the next account's writes, and the backend still accepts a matching system password from a signed-in viewer.
- A VEX rule's dismissal stays the rule's across a rescan. Carry-forward used to mark it as carried forward, so switching the rule off, deleting it or a finding that no longer matched it never un-hid the finding again.
- Dependency scope is matched within a package's ecosystem. An npm dev dependency `dummy-lib` used to mark a PyPI `dummy_lib` finding dev, which a dev-scope VEX rule then set to `not_affected`.
- `GET /packages/check` gives clients without a session `PACKAGE_CHECK_RATE_PER_MINUTE` (120) checks per minute and waits at most `PACKAGE_CHECK_RELEASE_TIMEOUT_SECONDS` (5) for registry data. Anonymous checks of made-up names used to queue every user's check behind the shared deps.dev rate limit, past the pre-install hook's timeout, after which the hook let installs through unchecked.
- The System settings stay closed when sign-in is optional: with OIDC configured, notification channels (their Apprise URLs carry tokens), rules and templates, backup exports, sync states and the advisory feed list need the admin role or the system password even with `AUTH_REQUIRE_LOGIN=false`. The System page loads nothing before it is unlocked and asks visitors to sign in as an admin. Without OIDC these reads follow the system password like every admin gate.
- SBOM rows from Trivy carry their purl again. Trivy 0.47 and later keep it under `Identifier.PURL`, which the parser didn't read, so every Trivy package was matched against advisories by name alone. A Rust crate called `console` in the vllm repository put Citrix NetScaler Console's CVE-2026-120869 under Needs attention without any finding in the scan. Rows that still have no purl take their ecosystem from the scanner's package type (`cargo`, `npm`, `pip`, …), so already stored scans are fixed without a rescan; only OS, binary and untyped rows keep the plain name match.
- VEX rules never judge a malicious package: a finding whose advisory id starts with `MAL-` is left alone by every rule (osv-scanner reports them as ordinary package findings, so a rule such as "dev dependencies → not affected" could mark a malicious package not affected). A status a rule set on one earlier is taken back on the next run.
- VEX rules: the package condition takes several wildcards separated by commas, and two new conditions match a CVE rejected by its CNA and an OS package the distribution ships no fix for. Five new presets: Linux kernel headers in container images (not affected, the container runs on the host's kernel), rejected CVEs, package managers in runtime images, OS packages the distribution won't fix, and low/negligible OS package findings in images; the last three mark findings under investigation to sort them apart.
- Trivy's `Status` is kept: an OS package the distribution won't fix, deferred, or whose release is end of life shows **Won't fix** / **Fix deferred** / **End of life** in the Fix column, like Grype's `wont-fix` already did.
- Language and display timezone moved from the System page to **Language** at the bottom of the sidebar. They are stored per browser, and since the System page became admin-only nobody else could change them.
- Documentation: new pages *Installation & Deployment* (services, ports, install, reverse proxy, building your own images, hosting the docs, updating, the Support page's statuses, backups) and *Environment Variables* (the former Configuration page, now listing every variable one by one, plus the bundled services' variables and the build arguments). Statements about open reads that no longer hold since the admin-only reads (System settings, audit log) are corrected across the docs and the README.
- Explanations moved out of the web app into the documentation: *Severity by source*, the advisory feed settings and the API token panel no longer name environment variables or explain configuration, and link the matching docs page instead (shown only when `DOCS_URL` is set).
- New docs page *Permissions*: what admin, editor and viewer can do in the web app.
- The Support page no longer offers an older release to a newer build: *Release available* only shows when the latest release is newer than the running version, and pre-release tags are never offered. Each component's status comes from GitHub's compare API, so a beta built before CI ran reads *Newer than the latest build*, and a commit that isn't on GitHub reads *Local build*, instead of *New build available*. The running version shows even without a build SHA; a local `docker compose build` needs the `HECATE_BUILD_SHA` build argument for the SHA (see Configuration).
- The Supply chain entry in the scan header sits on the same line as Status, Scanners and Commit.
- Hecate's own matching of SBOM packages against its vulnerability database (SBOM imports, and scan findings that arrive without a CVE) checks the vendor and the version, like "Affected in your scans". It used to match any product whose name contained the package name and took its newest CVE, so a `console` package got Citrix NetScaler Console CVEs, which then showed under Needs attention. Existing findings like that disappear with the next scan or import.
- The inventory no longer lists rejected CVEs (withdrawn by their CNA, duplicates). A rejected record matches no inventory item, on the inventory page, on the vulnerability page, on the dashboard and in inventory notifications.

## [2.2.1] - 2026-11-09

> **Existing instances: rebuild the search index after updating.** The affected-version fixes below change how version ranges are written to OpenSearch, and existing records only get the new ranges when they are indexed again. Run once, after the new backend is up:
>
> ```bash
> docker compose exec backend python -m app.cli reindex-opensearch
> ```
>
> The new fields (`versionRanges.startKey` / `endKey`) are added to the existing index automatically, no index recreation. Until a record is reindexed it is matched on its old ranges, so `affectedVersion:` keeps working while the reindex runs, but returns the old, partly wrong results for those records. Inventory pages and inventory alerts read MongoDB and are correct right after the update.

### Added

### Changed

- Frontend and documentation images: the nginx runtime moves from `nginx:1.30.6-alpine` to `nginx:1.31.8-alpine` (mainline).

### Fixed

- Repository scans no longer report the packages of SBOM or VEX files committed to the repository as its dependencies. OSV-Scanner read every `*.cdx.json`, `*.spdx.json` and `bom.json` it found, so a repository that ships the VEX of its container image (Hecate's own `vex/` folder) showed the image's Debian and Go packages as repository findings: 119 of 121 OSV-Scanner findings on the Hecate repository, and most of the 74 open vulnerabilities its badge showed. It now runs with `--x-disable-plugins sbom`, like Trivy and Grype it reads only lockfiles and manifests in a repository; an SBOM is checked by importing it as its own target.
- Without an AI provider the scan page no longer shows an AI analysis tab that could only say so (analyses stored earlier stay reachable), and the attack-path tab no longer sends you to a System setting that does not exist: providers are configured on the server, a local model through Ollama or vLLM included.
- `affectedVersion:` and the inventory matcher no longer count the platform a vulnerable product runs on. NVD lists it as a `vulnerable: false` entry ("Next.js before 12.0.5, running on Node.js 15 or later"), and those ranges were indexed as affected: `vendorSlugs=nodejs&productSlugs=node-js&dqlQuery=affectedVersion:24.22.1` returned the Next.js advisories CVE-2021-43803 and CVE-2022-36046, Python 3.14.10 returned the Odoo advisories CVE-2020-29396 and CVE-2021-32052, and inventory pages and inventory alerts flagged the same versions. Such entries are skipped in `impactedProducts`, in the CPE configurations, and for the flat CPE list, which carries no flag of its own; a missing flag still means affected. The NVD aggregation of `impactedProducts` no longer marks a product as not vulnerable because it is also a platform somewhere else in the advisory, and no longer mixes platform ranges into its versions.
- Version ranges are read by release branch. A version that is fixed on its own release line no longer falls into a range meant for another line: nginx 1.30.6 for CVE-2026-90439 (`>= 1.29.2, < 1.31.6`, `>= 1.30.4, < 1.30.5`; stable fixed in 1.30.5), Redis 7.4.12 for CVE-2026-81934 (one `< X` per line in the CVE record itself, matched through `< 8.10.1`). When an advisory gives a product's branch (first two version segments) a range of its own, only that range and exact versions decide for versions on that branch; a lone `< 3.0` keeps meaning everything older, and the rule stays off where NVD shows one product name for several packages (`target_sw`, as for the Azure Identity SDKs). Applied once to the spans, so the OpenSearch index, the inventory pages, inventory alerts and the "Affected in your scans" SBOM check give the same answer; NetScaler's per-branch build numbers, until now only known to the matcher, are indexed the same way.
- Ranges written with a space between their bounds, as OSV and GitHub do (`>=12.0.0 <12.0.5`), lost their upper bound and matched every later release.
- .NET advisories that list each NuGet runtime release one by one (CVE-2026-88092 and 18 more of 1,271 .NET advisories checked) filled the 512-range cap of the index, so the remaining packages were not searchable by version. Consecutive versions are folded into one range and overlapping ranges merged; the largest such advisory now needs 346. Pre-release bounds (`< 10.0.403-servicing.26523.112`, `>= 11.0.0-preview.1`) are indexed for final versions instead of being dropped, and a listed pre-release (`12.4.0b1`) no longer marks the final `12.4.0` as affected.
- Advisories that list every affected release one by one still ran past the per-record range cap of the index: Go modules with pseudo-versions (Argo Workflows needs 2,442 ranges from 3,550 listed versions, Traefik and NATS about 1,500), Magick.NET's 18 NuGet packages (about 2,000) and Cargo crates. The cap cut in order, so the last products of such a record were not searchable by version at all, and within a product the newest releases were the ones dropped. The cap is now 4,096 ranges per record (none of 66 affected records checked needs more), and a record that still exceeds it keeps every product's newest ranges. Inventory pages and alerts were not affected; they never used the cap.
- The affected-version index and the inventory matcher make the same decision by construction: both take, per product, the first source with version information (curated `impactedProducts`, then the CPE configurations, then the flat CPE list) from one shared function. The index used to merge all three, and where they disagreed the CPE data was mostly the one naming the *fixed* release (a Windows Server build, gRPC 1.56.3 and 1.58.3), so `affectedVersion:` returned fixed versions; on 462 sampled advisories index and matcher now agree on all 82,646 checked versions. A source that names a product without any usable version (`[]`, `*`, `n/a`) passes the decision on instead of answering "not affected". CPE ranges are evaluated per target platform, so one NVD product covering several packages is no longer read as release branches.
- The index stores versions as sort keys instead of a base-10000 number. Segments above 9999 used to be capped, so Windows builds 10.0.19044 and 10.0.19045 were the same version; pre-releases (`11.0.0-rc.1`) and letter releases could not be stored or searched at all.
- Letter releases and glued pre-releases are compared correctly in the matcher and the index: OpenSSL `1.0.2k` and Arista `4.26.9M` come after their number, Python's `12.4.0b1` and `1.2.0rc1` before it. OpenSSL 1.0.x inventory entries matched nothing before.
- When every fix in an advisory sits on a different major version (Node.js `< 20.18.2`, `< 22.12.1`; .NET 8, 9, 10), the release branch is the major: Node.js 20.19.0, past the 20.x fix, no longer matches `< 22.12.1`.
- The NVD aggregation wrote "from X upwards, no fix" into `impactedProducts` as a bare `X`, which every consumer read as exactly version X, so later releases were missed. It now writes `>= X`, and records stored before are read that way where their CPE data shows the open range.

## [2.2.0] - 2026-11-07

### Added

- Vulnerability detail page: an ID Hecate does not know is fetched from NVD, EUVD, CIRCL, GHSA and OSV instead of ending in an error, for example a CVE linked from an advisory or the inventory. It starts on its own when no password is needed (no system password set, or this browser holds it) and otherwise offers **Fetch from sources**, so a link never opens a password prompt by surprise. The page shows the elapsed time, reloads itself when the record arrives (through the refresh job's SSE event, with polling every 15 s in case the stream drops), says plainly when no source knows the ID, with links to cve.org, NVD, GitHub or OSV, and reports a failing source (a rate limit, an outage) as such. Only CVE, GHSA, MAL, EUVD, PYSEC, GO, OSV and RUSTSEC IDs are fetched.
- A page for addresses Hecate does not know, with a search box (an advisory ID opens its detail page, anything else searches the vulnerability list), instead of the silent redirect to the dashboard; and a crash page instead of React Router's default error, with **Reload page**, **Dashboard** and **Copy details** (version, path, time, error and stack) while the sidebar keeps working.
- VEX documents for Hecate's own images in [`vex/`](https://github.com/0x3e4/hecate/tree/main/vex): for every finding Trivy or Grype report in `hecate-backend`, `hecate-frontend`, `hecate-docs` and `hecate-scanner` (and the repository's lockfiles), one statement whether it affects Hecate and why, as OpenVEX (`trivy --vex`, `grype --vex`) and CycloneDX VEX (Hecate's own import). [`vex/STATUS.md`](https://github.com/0x3e4/hecate/blob/main/vex/STATUS.md) lists the current state. Most statements come from evidence collected from the image: `vex/tools/collect.sh` records the shared libraries the service's process maps and the `ldd` closure of every program it runs, so a base-image package the service never loads is `not_affected`, and runs `govulncheck -mode=binary` on the Go binaries, so a module without its vulnerable functions is `not_affected` and one with them `affected`. What evidence cannot decide is assessed by hand in `vex/assessments.toml`, with the code each statement relies on (libcurl, which git uses only for HTTP(S); the CPython CVEs against the stdlib modules the services call; Semgrep's MCP code; DevSkim's archive extraction). A loaded library whose CVEs have not been assessed stays `under_investigation`. With the documents applied, Trivy reports 123 of 186 findings for the backend and 216 of 322 for the scanner; for frontend and docs Grype's busybox finding goes away. See [VEX for Hecate's images](admin/vex.md).
- SCA: **VEX sources** per scan target. On the target page, up to five https URLs of CycloneDX VEX or OpenVEX documents, for example the VEX a vendor publishes for its image. Hecate fetches them when they are saved, after every scan and SBOM import, and on **Apply now**, and sets the status of the matching findings on all scans of the target, so nobody has to import the same document after every scan. A source never overwrites a status set by hand or imported; it removes its own statuses again when it stops mentioning a vulnerability, but only when every source could be read. Conflicting statuses for one vulnerability are applied per package. Because a target owner chooses the URL, the fetch is held to public hosts like the advisory feeds: https only, no credentials, no redirects, at most `SCA_VEX_SOURCE_MAX_BYTES` (10 MiB), `SCA_VEX_SOURCES_ALLOW_PRIVATE_HOSTS=true` for an intranet host. API: `PUT /api/v1/scans/targets/{id}/vex-sources`, `POST /api/v1/scans/targets/{id}/vex-sources/apply`; targets carry `vexSources` and `vexSourceStatus`. See [VEX sources](sca/scan-results.md#vex-sources).
- Advisory feeds have a kind: `cert`, `vendor` or `community`. CERTs and vendors count as independent voices; community feeds such as Mastodon accounts (`https://<instance>/@<user>.rss`) or personal blogs are context. Two community posts no longer put a CVE under *Needs attention*, a post naming two flaws no longer merges their topics, a post with more than three CVEs is a round-up, and community feeds never have their linked pages read. `CERT_FEEDS_EXTRA` takes `Name|URL|kind`; without a kind a feed stays a CERT, so existing configurations are unchanged.
- System → Data → **Advisory feeds**: lists every feed (the `.env` ones read-only), adds feeds with a name, URL and kind, switches them on and off, and starts a run with **Read now**. Writes need the system password and land in the audit log. A feed added there must resolve to a public address, checked when it is saved and before every run, because the backend fetches it and the result is shown on a public page; `CERT_FEEDS_ALLOW_PRIVATE_HOSTS=true` lifts that for intranet feeds. The list is public like the other lists, so keys and passwords in a feed URL show as `***`. API: `GET/POST /api/v1/advisory-feeds`, `PUT/DELETE /api/v1/advisory-feeds/{id}`, collection `advisory_feeds`.
- A feed item without a title, as every Mastodon post, is named after the beginning of its text.
- Vulnerability detail page: every link that leaves Hecate (CVE.org, NVD, CIRCL, Wazuh, EUVD, OSV, deps.dev, GHSA, references, CWE and CAPEC entries, the CVSS vector, the attack path's standards references) carries an external-link icon. They go through the new `ExternalLink` primitive, which opens a new tab with `rel="noopener noreferrer"`.

### Changed

- Error messages name their cause. `ErrorState` takes the caught error and says whether the backend did not answer, the request timed out, the server failed (with its HTTP status), a password was missing or refused, attempts were throttled or the record does not exist, keeps method, path, status and the server's message under *Technical details*, and can offer **Try again**. The full-page errors of the vulnerability, scan and target pages, the vulnerability list, scans, inventory, statistics, changelog, malware feed and advisories use it; the vulnerability list keeps the server's own message for a rejected query.
- Scanner: skopeo 1.24.1 is built statically from source with Go 1.27.3 and fixed `go-jose`, `x/crypto`, `x/net`, `x/text` and `grpc` modules, instead of Debian's skopeo 1.18, built with Go 1.24.4, in which govulncheck found 60 vulnerable stdlib functions. That also drops gpgme, gnupg and the CNI plugins Debian's package pulled in; the image writes the default `/etc/containers/policy.json`. The curl and unzip programs are purged after the build downloads (git keeps its libcurl). Trivy: 440 → 322 findings; Grype: critical 28 → 10, all of them in Debian's libcurl, which git uses and for which Debian has no fix yet (see the VEX for why they do not apply).
- The CERT page is now **Advisories** (`/advisories`; `/cert` forwards there). Checkboxes choose which kinds are shown, CERT and Vendor by default; topic rows name the CERTs and vendors and count the community posts; topics are sorted by the CERTs and vendors that agree, then by community posts. The source filter replaces the CERT filter. The kind is read when the page loads, so moving a feed to another kind also applies to what it already delivered.
- API: `GET /api/v1/stats/cert-advisories` returns `sources: [{name, kind}]` per topic instead of `certs`, and `kind` on every advisory and round-up; `GET /api/v1/stats/attention` returns `sources` (with `kind`) instead of `certs`. The sync job keeps its name `cert_feeds_sync` and is labelled *Advisory Feed Sync*.
- Container images: fewer known vulnerabilities, measured with Trivy 0.76.1 against the published `:latest` images. Frontend 20 → 0, docs 53 → 0, backend 196 → 186 with none left that has a fix, scanner 758 → 440 with no critical left (high 195 → 73).
  - Frontend: the runtime stage is `nginx:1.30.6-alpine` instead of `node:24-alpine` with `serve`, on the same port 4173. Every finding came from npm, corepack or `serve`'s dependencies (undici, minimatch, compression, ip-address, brace-expansion, glob), none of which a static page needs. `frontend/nginx.conf` caches the hashed `/assets/` for good, revalidates everything else and falls back to `index.html` for client-side routes. Security headers stay with the reverse proxy as before.
  - Docs and frontend run `apk upgrade` at build time, which brings curl 8.23, brotli 1.2.1 and expat 2.10 before the nginx tag is rebuilt.
  - Backend: pip is removed from the runtime image (its vendored urllib3, msgpack and setuptools were the only fixable Python findings), and `apt-get upgrade` takes Debian fixes released after the python image. The remaining findings are Debian packages without a fix.
  - Scanner: Trivy 0.76.1, Grype 0.121.1, Syft 1.56.0, Semgrep 1.183.0 (PyJWT ≥ 2.15, mcp 1.29). Dive 0.13.1, Dockle 0.4.15 and OSV Scanner 2.7.0 are built from their release tag (checked against the commit) with Go 1.27.3 and fixed `x/net`, `x/text`, `x/oauth2`, `klauspost/compress`, `xz`, `mapstructure` and `moby/sys/user` versions; Dive and Dockle have had no release since early 2025 and still shipped Go 1.24.1 / 1.22.10. Poetry now runs from a throwaway venv and leaves the image together with virtualenv and pip. What remains with a fix is waiting on upstream: an untagged `x/crypto` fix in Trivy, Grype, Syft and OSV Scanner, `docker/docker` 29 (moved to a new module path) in Dive and Dockle, the mcp and OpenTelemetry pins of Semgrep, and SharpCompress in DevSkim.
- Vulnerability detail page: a long description that arrives as one block is split into paragraphs at sentence ends (abbreviations such as `e.g.`, `Inc.` or `U.S.` and version numbers stay intact), and the text measure grows from 70 to 80 characters, so the description no longer looks cut off next to the full-width KEV panel. Blank lines and bullet lists in the source text are kept as before.

### Fixed

- Vulnerability detail page: a record MongoDB has but the search index lacks (left behind by a write whose indexing failed) answered "Could not load vulnerability", although the inventory, scans and change log listed it. The detail endpoint now finds it in MongoDB by ID or alias, indexes it again and shows it.
- Scan target page: every failure to load a target said "Target not found", a server error included. It now says that only for a missing target and offers **Try again** otherwise.
- VEX export: an **Affected** finding was exported with `analysis.state: "affected"`, which CycloneDX does not define, and every version status reused the analysis state. Affected is now `exploitable` (the import maps it back), and `affects[].versions[].status` is `affected`, `unaffected` or `unknown`.
- VEX import: `analysis.detail` was dropped whenever the statement also had a justification. It is now stored in the finding's VEX detail; a bulk update without a detail keeps the existing one.
- Inventory: an item of a product with many CVEs, such as WordPress, showed "No known vulnerabilities" and a CVE count of 0 although the vulnerability detail page listed it under *Affected in your environment*. The lookup cut the candidate list at 200 before checking versions, so only the oldest CVEs of the product were ever compared; the limit now counts matches. It also reads `impactedProducts` before a stale `impacted_products`, like the detail page.
- Inventory: when no CVE matches, the **DQL** button now asks with `affectedVersion:"<version>"` instead of `productVersions:"<version>"`, which only finds advisories that name the version literally and missed every range such as "4.7 through 7.1.3".

## [2.1.0] - 2026-11-04

### Added

- Inventory: **Duplicate** opens the add dialog with an item's values, including its endoflife.date link, for the next server or environment of the same product.
- Inventory: a version change can carry a note, such as a ticket, the server or the change request. It is stored in the history entry, not on the item, and can be given in the row, in the edit dialog, as `changeNote` on `PUT /api/v1/inventory/{id}`, as `note` per entry of `POST /api/v1/inventory/report`, and as `change_note` on the MCP tool `update_inventory_item`.
- `DOCS_URL` (default `https://docs.hecate.pw`): where the sidebar's Documentation link points, so an instance can link its own docs image or, with an empty value, show no link. Only `http(s)` URLs are used.
- Docs: screenshots open larger on a click, or with Enter or Space when focused; Escape, a click or the close button closes them. `assets/zoom.js` is served from the site itself, so nothing new loads from elsewhere.
- Self-hosted documentation: `docs/Dockerfile` builds the MkDocs site into an nginx image (`ghcr.io/0x3e4/hecate-docs`, compose profile `docs`, port `127.0.0.1:8001`). IBM Plex, the app's typeface, ships with the site instead of Google Fonts, and a Content-Security-Policy keeps every page on its own host. The build runs `mkdocs build --strict` in CI. `site_url` is `https://docs.hecate.pw/` and can be changed with `--build-arg DOCS_SITE_URL=...`; instant navigation needs it to match the host serving the site. Build dependencies are locked with Poetry (`docs/pyproject.toml`, `docs/poetry.lock`), for the image and for a local `mkdocs serve` alike; `docs/requirements.txt` is gone. Read the Docs is no longer used and `.readthedocs.yaml` is gone.
- SCA scans: the Scans tab filters by status (pending, running, completed, failed, cancelled).
- `SCA_SCAN_MAX_RUNTIME_SECONDS` (default `0`): how long a running scan may take before it is cancelled. `0` derives the limit per scan from the resource wait, the clone timeout and the slowest selected scanner's timeout, about 90 minutes with the defaults.

### Changed

- Docs: the site is titled "Hecate Cyber Defense - Documentation" and uses the app's colours (warm grey paper, gold accent) instead of Material's blue-grey, and a home or overview card opens its page from anywhere on the card, not only from its link.
- Inventory and the scan target page ask in a dialog before deleting an item or a target, instead of the browser's confirmation prompt.

### Fixed

- Security: a scanned repository could put the scanner's `SCANNER_AUTH` tokens into public findings. DevSkim follows symlinks, so a committed `settings.py -> /root/.git-credentials` made it report a token as a finding snippet. Repositories are now cloned with `core.symlinks=false`, and any link left in the checkout is removed before a scanner runs. The sidecar also no longer writes `~/.git-credentials` (git gets the token in memory, as it already did through `http.extraHeader`, and the anonymous retry after a rejected token is now really anonymous), and it removes `SCANNER_AUTH` from its environment at startup so scanners don't inherit it.
- Security: an SBOM import could write into a password-protected target with another target's password. The gate read `targetName` and `target_name` differently from the import, and did not see that an import without a name takes the name inside the SBOM. Both now resolve the target the same way, the upload route included, so an SBOM naming another target needs that target's password.
- Security: a scan request repeating a scanner name (`["semgrep", "semgrep", …]`) started one sidecar scan per entry, past `SCA_MAX_CONCURRENT_SCANS`, and auto-scan repeated it from the stored list. Scanner lists are de-duplicated and unknown names answer `400` (`422` from request validation). The sidecar itself now runs at most `SCANNER_MAX_CONCURRENT_SCANS` (default 20) `/scan` calls at once and runs a scanner once per call, and it refuses an uploaded archive while it doesn't fit into the free `/tmp` space left after the extractions already running.
- Security: every distinct malware-feed query stayed in an in-process cache for good, about 1 MB per page, so anonymous requests could fill the backend's memory. The cache now holds at most 256 pages and drops expired ones, and `offset` is capped at the OpenSearch result window as on `/vulnerabilities`.
- Security: a repository URL with credentials passed to the MCP tool `trigger_scan` was rejected, but stored verbatim in the publicly readable audit log. The audit log now masks the `user:token@` part of every URL in tool inputs and errors. For entries written before this fix, run `python -m app.cli scrub-audit-credentials` (`--dry-run` lists them first) and rotate every token it finds: anyone could read them until now.
- The backend kept the host's disk busy, and other services on it slowed down. Three things read the whole `vulnerabilities` collection, tens of GB on a full corpus. First, the NVD and EUVD syncs counted the records carrying their data after every run, on a field without an index. That count now comes from OpenSearch. Second, when OpenSearch failed, the statistics fell back to four MongoDB aggregations that kept running long after the request had given up. The fallback now retries OpenSearch once, then serves its last answer, and otherwise only runs index-backed counts limited to 3 s on the server. Third, every change-history entry held a full copy of the record, and each `sources` diff carried every raw upstream payload, so the history made up about 95 % of the collection. Entries now store only the changed fields, `sources` without its raw data. A re-fetch that only moves `sources[].ingested_at` no longer counts as a change. Existing entries shrink the next time their record changes, or all at once with `python -m app.cli compact-history` (`--dry-run`, `--pause` to throttle, `--start-after` to resume); run MongoDB's `compact` on the collection afterwards to give the space back. The deps.dev enrichment's history entries are capped at 25 like all others.

- Tables no longer scroll sideways on desktop widths. The dashboard's Latest findings showed a scrollbar at every width: the hidden label of the copy column stuck out of the table by one pixel, which `.visually-hidden` now takes back in with `margin: -1px`, for every place that uses it. On SCA Scans (Findings, Scans, Security Alerts, SBOM, Licenses, Scanner) long package names, versions, paths and hashes now wrap inside their cell instead of widening the table, and below 1200 px the cell padding tightens and the Findings target count gives way. The scan detail page switches its findings and SBOM tables to stacked rows whenever their columns do not fit, measured on the table rather than the window. The changelog table lets its time column wrap below 1200 px, and the SCA Scans tabs wrap to a second line instead of hiding the last ones off to the side.
- The dashboard's Today summary and the statistics page logged an OpenSearch 400 ("Text fields are not optimised for operations that require per-document field data … `vendorSlugs`") on every load when the index came from an older version that mapped the slug fields as text. Both queried the text field first and only retried on `.keyword` after the error. They now take each aggregation field's path from the live mapping, so the first request is correct. The retry also stopped adding `.keyword` to fields that are already keyword, which left those charts empty.
- Docs image: `assets/extra.css`, the fonts and the pages were cached for a day under unchanged names, so a new image kept showing the old styling. They are now revalidated on every load; only Material's hashed bundles are cached for good.
- Docs: links were blue instead of gold, because Material's own rule for the black slate palette outranked the theme's colours.
- SCA scans that were queued or running when Hecate restarted stayed `running` or `pending` for good, and their target kept showing a scan in progress. They are now cancelled at startup, and a watchdog cancels every five minutes any scan that lost its task or ran past its maximum runtime. The reason is shown as the scan's error.

## [2.0.0] - 2026-11-02

### Added

- Frontend design system: `frontend/src/tokens.css` (colour, type, spacing, motion tokens), `frontend/src/base.css`, shared primitives in `frontend/src/ui/primitives.tsx` + `primitives.css`, one stylesheet per screen in `frontend/src/screens/`, and the locked system description in `design.md`. Typeface is IBM Plex Sans, with IBM Plex Mono only for identifiers and code (self-hosted via `@fontsource`).
- `cleanAdvisoryText()` and `formatEcosystemName()` in `frontend/src/utils/advisoryText.ts`: display-only cleanup of OSV boilerplate and registry-qualified ecosystem names.
- API tokens with scopes on System → Access Control: `scan:submit` opens `POST /api/v1/scans`, `inventory:report` opens `POST /api/v1/inventory/report`. Each token has a name and an optional expiry, is sent as `X-API-Key`, is shown once and stored only as a hash, and can be revoked without touching the others. Managing tokens needs `SYSTEM_PASSWORD` and answers `403` without it. Creating and revoking appear in the audit log.
- `SCA_SCANNER_SECRET`: shared secret between the backend and the scanner sidecar, sent as `X-Scanner-Secret`. Once set, every sidecar route except `/health` needs it. It is needed as soon as anything but the backend can reach the sidecar, and on another host it also needs TLS in front. Unset, the sidecar behaves as before and logs a warning at startup.
- Dashboard: a **Needs attention** panel shows what was added to CISA KEV or named by at least two CERTs in the last seven days, and what one CERT named if it affects your inventory. Your stack comes first, each row links to the advisories behind it, and scan findings that only one CERT named fold away per product. It does not depend on the selected day. Backed by `GET /api/v1/stats/attention`.
- CERT advisory feeds: a new job, `cert_feeds_sync`, reads CERT-FR, CERT-EU, NCSC-NL, CCCS and JPCERT/CC every two hours into the `cert_advisories` collection. `CERT_FEEDS_EXTRA` adds your own feeds as `Name|URL` pairs, for example CERT.at. Start it from System → Data, `POST /api/v1/sync/trigger/cert-feeds` or `sync-cert`. An item that names no CVE has its advisory page read once, on the feed's own host. CISA's advisory feed is not included because it refuses Hecate's client; the KEV catalogue is unaffected.
- CERT page (`/cert`, sidebar group Security): what national CERTs warn about, with advisories that share a CVE merged into one topic. Rows show the worst severity, products, reporting CERTs and your stack; they fold open to every CVE and advisory. Filters cover search, CERT, severity, period and your stack. Advisories of 20 or more CVEs are listed as round-ups and not merged. Backed by `GET /api/v1/stats/cert-advisories`.
- Inventory change history: `GET /api/v1/inventory/history` and `GET /api/v1/inventory/{id}/history` record what changed, from where (web, report, MCP, restore) and who did it, also for deleted items.
- Inventory version reports: `POST /api/v1/inventory/report` lets a pipeline record the deployed version for up to 200 entries. An entry has to identify exactly one item; `ambiguous` and `not_found` change nothing and do not stop the batch, and reports never create items.
- Inventory: the latest release of a cycle from endoflife.date is offered as a one-click `Set to`. It is never applied automatically, because a version nobody deployed would clear real CVE matches.
- Asset catalog: the first 25 hits of a vendor or product search carry `vulnerabilityCount`, so look-alikes such as `wordpress` and `wordpress-foundation` can be told apart. The inventory form can search the product first and then fills in its vendor.
- New scanner settings: `HECATE_TIMEOUT_SECONDS` (default 600), `HECATE_MAX_PARSED_FILE_BYTES` (default 32 MiB) and `SOURCE_ARCHIVE_MAX_EXTRACTED_BYTES` (default 4 GiB).
- Target owners can change or remove their target's write password with the current one, from **Change password** on the target page. A target password also covers the scanner selection and importing an SBOM into an existing SBOM-import target. When only the system password can authorize a write, the UI asks for that one alone (`X-Write-Auth-Required: admin`).

### Changed

- **Full redesign of the web UI (all 18 routes).** Routes, API calls and handlers are unchanged; every screen was recomposed. Colour now carries meaning only: gold for the primary action, the current navigation item and focus; a dedicated severity scale for severity; everything else neutral. Card grids became full-width tables where items compare, each page has a single `h1`, and severity is always shown as a word as well as a colour.
- Dashboard: the page leads with what touches your inventory or SCA scans, one row per product with a count per severity, and the CVEs fold open. In the severity list only Critical opens by default, up to 12 rows; vendors and products follow as supporting lists; severity DQL links sit on the stat figures.
- Dashboard: latest findings are ten one-line rows with a link to the full list. Aliases, CWEs, versions, the assigner and the source links stay on the detail page.
- Dashboard on phones: the day arrows sit beside the title, and rows use the full width with the identifiers left and the product right.
- Dashboard: vendors and products in the CVE rows and in latest findings link to the vulnerability list filtered on them.
- Toasts have a close button and no longer cover the scroll-to-top button.
- Scrollbars: the sidebar has none, the tabs on the vulnerability page wrap on a desktop and swipe on a phone, and the remaining scrollbars are a thin thumb without arrows or track.
- Vulnerability list: rows are a dense table with a Product column (product, vendor and version each filter in one click) and start collapsed; the title column shows the cleaned advisory text, because `title` usually repeats the ID.
- Attack path graphs: Mermaid colours come from the design tokens at runtime; only CVE and impact nodes carry severity colour.
- `styles.css` shrank from about 3,800 to about 160 lines; screen rules moved to `frontend/src/screens/`.
- Copy: em dashes, glued arrows, middle-dot strings, uppercase labels and flag emoji are gone from the interface in both languages; a few labels were reworded as a result.
- Info pages: the MCP page now lists all 40 tools (it listed 30), the batch limit is described as configurable, and the pages use the full width.
- `POST /api/v1/vulnerabilities/lookup`: the local read stays public, but fetching a miss from upstream now takes `X-System-Password` when `SYSTEM_PASSWORD` is set, so an anonymous lookup with the default `autoSync` answers `401` on a miss. The identifier is limited to 128 characters of a fixed pattern (`422` otherwise).
- Manual refresh: when upstream has no data, a stored record or an ID that is not a CVE or EUVD ID now answers `skipped` instead of being replaced by a reserved placeholder.
- Scan targets: repository URLs with credentials are rejected, because the target id is that URL and target ids are public. Use `SCANNER_AUTH`; `ssh://git@host` stays valid. Existing targets with credentials in the URL will fail on their next scan. Image references naming a local source (`dir:`, `file:`, `sbom:`, `oci-dir:`, `docker-archive:` and similar) are rejected too.
- Uploaded source archives lose their `.git` directory on extraction, so a pipeline has to send `commitSha` itself.
- Scanner: symlinked manifests and manifests above `HECATE_MAX_PARSED_FILE_BYTES` are skipped. Archives are capped at 200,000 members and `SOURCE_ARCHIVE_MAX_EXTRACTED_BYTES`.
- Scanner sidecar: `entrypoint.sh` unsets `MONGO_*`, `OPENSEARCH_*`, `*PASSWORD*`, `*SECRET*`, `*API_KEY*` and `*_TOKEN` before start, keeping `TRIVY_*`, `GRYPE_*`, `SYFT_*`, `SEMGREP_*`, `SCANNER_AUTH` and `SCA_SCANNER_SECRET`. A custom variable with such a name no longer reaches the scanner.
- Failure lockout: ten wrong CI keys from one client now lock that route for 5 minutes, like every other secret check. Behind a reverse proxy set `TRUSTED_PROXY_IPS`, or all clients share one lockout; the backend logs `request.forwarded_header_from_untrusted_peer` once when it sees this.
- MCP audit log: the client IP comes from `get_security_client_ip`, so behind a proxy it shows the proxy until `TRUSTED_PROXY_IPS` is set.
- TruffleHog findings show only the last four characters of a secret of 20 or more characters, otherwise `***`. Existing findings keep the old form until the next scan.
- AI reports no longer render images, and every AI system prompt states that advisory and scan text is data.
- Limits: `POST /api/v1/cwe/bulk` and `POST /api/v1/capec/bulk` take at most 500 IDs, and the SBOM file upload is capped at `SCA_SOURCE_ARCHIVE_MAX_BYTES` (`413` above it).
- `GET /api/v1/status/scanner-health` probes `/stats` instead of `/health`, so a wrong scanner secret shows as an unreachable scanner.
- Asset catalog: vendor and product searches rank by relevance (exact name, then prefix, then word start, then substring, shorter names first) instead of alphabetically, which put WordPress itself behind 1,700 plugins.
- Dependency bumps for advisories: backend certifi 2026.10.23, dnspython 2.9.1 and pyasn1 0.6.5, scanner certifi 2026.10.23, frontend dompurify 3.4.17, follow-redirects 1.16.2, vite 7.3.7, vitest 4.1.12 and zod 4.6.7, docs mkdocs-material 9.7.7. katex stays on 0.16.47 for the reason given under 1.7.1, and minimatch on 10.2.6 because ESLint needs the 10.x line and the fix is in 11.0.1.

### Fixed

- Security: remote code execution through uploaded archives. A `.git/config` with `core.fsmonitor` in an archive ran a shell command in the scanner when Semgrep called `git ls-files`, and with the compose example the sidecar held the backend's whole `.env`. Without `SYSTEM_PASSWORD` this needed no authentication. `.git` is dropped on extraction, Git config is pinned at command scope, and secrets are removed from the sidecar environment. If a reachable instance ran without a system password, or untrusted parties held a CI key or a target password, rotate the secrets in `.env`.
- Security: anonymous writes through `POST /api/v1/vulnerabilities/lookup`. A miss synced from upstream without authentication, and an unknown ID could replace a stored record with a reserved placeholder. Lower-case CVE and EUVD IDs now find the stored record.
- Security: the attack path graph rendered package, product and target names as HTML, because Mermaid treats labels as HTML even with `htmlLabels: false`. Label text is now escaped, and directives can no longer change the render configuration.
- Security: the failure lockout did not cover target-scoped routes, the scan AI gate, the CI key or the AI read gate, so the admin password could be guessed without limit through any of them. Password hashing now also runs off the event loop.
- Security: a hostile repository could stall the scanner. A crafted `go.mod` pinned a regex and blocked `/check` and `/stats`, and a symlink to `/dev/zero` exhausted memory. The analyzer now runs as a child process that is killed at `HECATE_TIMEOUT_SECONDS`, and every file read is bounded.
- Security: a malformed lockfile such as a `composer.lock` containing `[]` switched off all later analysis, so a repository could hide from the malware detector. Each parser and detector now fails alone.
- Security: an image in an AI report could carry inventory details out on every view, through an instruction injected into advisory text. Web search during AI analysis is unchanged.
- Security: MCP dynamic client registration kept clients forever without a limit. It is now capped at 60 registrations per minute per client and 5,000 stored clients, with a 30-day idle expiry and size limits.
- Security: a non-string vulnerability ID in a VEX import reached MongoDB as an operator.
- API info page: the statement that all other endpoints are unauthenticated was out of date. It now describes the write gate (`X-System-Password`, `X-Target-Password`, `X-AI-Analysis-Password`).
- MCP info page: tool calls check the `mcp:write` scope on the token; the page claimed the source IP is re-validated at request time.
- CI/CD info page: `SCA_SCANNER_TIMEOUT_SECONDS` defaults to 2060, not 600.
- Malware feed and vulnerability pages: raw OSV markers (`_-= Per source details...`, `## Source: ...`) no longer appear in descriptions, or in the text that copy and email actions produce.
- Security: someone holding one target's write password could guess the admin password without ever being locked out, reading each answer from the response time. A request with a valid target password no longer compares the admin password, and one lockout counter now covers each secret across all routes, so a client gets ten guesses at the system password in total rather than ten per route. IPv6 clients count by their /64.
- Security: without `SYSTEM_PASSWORD` anyone could set or clear a target's write password. The first password on a target now needs the system password, and without one a target that has no password answers `403`; a target that has one can still be changed by its owner.
- AI analysis: a second analysis started after an earlier one picked up the earlier run's result, and the batch page listed it under the newly selected IDs. Each run now has a `runId` that the page waits for, and the batch result stays with the IDs it analysed. The same applied to single analyses and attack path narratives on the vulnerability page.
- Security: a scanned repository could make the scanner overwrite a file outside its checkout by placing a symlink where DevSkim writes its report, and could exhaust the sidecar's memory or keep it busy for hours through a huge `requirements.txt`. The report goes to its own directory, `requirements.txt` is read with the size and symlink checks every other manifest gets, and version pinning stops after 500 lookups or `HECATE_PIN_BUDGET_SECONDS`.
- Security: XML from CERT feeds and from scanned manifests (`pom.xml`, `*.csproj`, `packages.config`, `Directory.Packages.props`) is refused when it declares a DTD, checked by the parser itself; the earlier byte pattern missed a DTD behind a second processing instruction or in UTF-16, and rejected harmless feeds that start with a comment. Manifests are read with the same size and symlink checks as lockfiles.
- Security: links taken from data (references, scan findings, repository URLs, endoflife.date and CERT links) only open `http` and `https` URLs. Other schemes such as `search-ms:` or `file:` launch local programs when clicked.
- Security: the public search accepts at most 50 values per list filter and asks OpenSearch to stop after 10 seconds, `/stats/overview` is computed once a minute, and unknown CWE IDs are remembered and limited to ten upstream lookups per request, so one anonymous request can no longer tie up the cluster or the shared MITRE client.
- Security: with MCP enabled, `/mcp/oauth/authorize` is rate-limited per client, accepts only a well-formed S256 challenge and a bounded `state`, and caps pending sign-ins, so it can no longer be used to fill memory and the audit log.
- Scanner: `SCANNER_AUTH` git credentials are only sent to `https` repositories and are redacted in debug logs; Dive runs no longer share temporary files, which could show one image's layers in another scan; the sidecar no longer serves `/docs` and `/openapi.json` outside the secret check.
- VEX import and inventory restore ignore values of the wrong type instead of storing them, which could break later reads of a target's findings.
- Dashboard: the day summary loaded only the newest 200 CVEs, so on a busy day the severity lists fell short of the figures above them and inventory or scan matches past that point were lost. It now loads up to 2,000.
- Dashboard: the date in the heading follows the interface language.
- Dashboard: registry-qualified vendor names such as `Packagist:https://packages.drupal.org/8` are shown as `Packagist (packages.drupal.org)`.
- Inventory: a CVE or end-of-life cell could stay on its loading placeholder when the item list changed while a lookup was running.
- Dialogs: focused fields keep the visible focus ring, and the password prompt's field has an accessible name.

## [1.7.2] - 2026-10-22

### Added

- `OSV_INCREMENTAL_LOOKBACK_HOURS` (default `48`): incremental OSV syncs re-read `modified_id.csv` from this many hours before the cursor. Rows already processed with the same `modified` timestamp are skipped without an API call, so the overlap costs about one CSV download per ecosystem.

### Changed

- The frontend image is rebuilt on Node.js 24.22.1, which contains the October 2026 Node.js security release. The image uses the `node:24-alpine` tag, so no code change was needed. Its runtime only serves static files, which limits exposure to the client-side TLS, DNS and HTTP issues in that release.
- Documentation: README gains a Support section; DevSkim is now described as running on .NET 10 from the NuGet package, and the frontend as served by Node.js `serve` rather than nginx (README, `docs/architecture.md`, `scanner/README.md`, `SECURITY.md`, image description in `build-images.yml`).

### Fixed

- Malware feed / OSV sync: updates to existing advisories could be missed. OSV writes a record into its per-ecosystem export hours after the record's upstream `modified` timestamp, but the incremental sync advanced its cursor to the wall-clock time, so such rows ended up behind the cursor and were only picked up by the weekly full sync. Example: MAL-2026-2144 (litellm) gained version 1.107.0 at 22:01 UTC, but the export containing it was written hours later. The incremental sync now reads a lookback window (see Added).
- Malware feed / OSV sync: a new affected version on an existing package entry was never stored. `impactedProducts` from OSV was merged only by `(ecosystem, package)` key, so once `litellm` existed, a record update adding `1.107.0` changed nothing, not even after a full sync. New concrete versions are now merged into the existing entry; versions are never removed, and a broad `>=0` no longer overrides versions already resolved via deps.dev.
- Malware feed: a malicious package could appear twice. An OSV record that only *aliases* a MAL-* advisory (e.g. `PYSEC-2026-2` → `MAL-2026-2144`) was stored as its own document, so the feed counted 2 entries but showed 1 card. Such records now resolve to the MAL-* document, consistently in the OSV pipeline, the normalizer and the manual refresh. Existing duplicates are absorbed the next time their MAL-* record is synced.

## [1.7.1] - 2026-10-19

### Added

### Changed

- Dependency bumps (backend / poetry) for advisories published since 1.6.0: pyjwt 2.13.0 → 2.15.1 (one critical and six high advisories, fixed in 2.14.0), pymongo 4.18.0 → 4.19.0 (fixed in 4.18.2), urllib3 2.7.0 → 2.8.0, mcp 1.29.1 → 1.30.0 (fixed in 1.30.0, no major-version change needed). No other locked package changed.
- Dependency bumps (frontend / pnpm): axios 1.19.0 → 1.20.0 (seven high advisories, fixed in 1.20.0), dompurify 3.4.14 → 3.4.16, source-map-js 1.2.1 → 1.2.2, brace-expansion 5.0.9 → 5.0.12, and the `brace-expansion@1` override in `frontend/pnpm-workspace.yaml` 1.1.16 → 1.1.21. All new versions are older than the 14-day `minimumReleaseAge`.
- Documentation build: `pymdown-extensions` floor raised to `>=11.0.1` in `docs/requirements.txt` (advisory fixed in 11.0.1). The docs build with 12.3 produces the same output and warnings as before.
- Not updated: katex 0.16.47 (one low-severity advisory, fixed in 0.18.2) because mermaid 11 requires `katex ^0.16`; the fix arrives with mermaid 12, a major version.

### Fixed

- Semgrep failed on every scan with `ImportError: cannot import name '_ExtendedAttributes' from 'opentelemetry.util.types'`. The scanner Dockerfile copied only `pyproject.toml`, not `poetry.lock`, so Poetry re-resolved the scanner dependencies on each build, pulled a newer FastAPI (which requires `opentelemetry-api>=1.44`), and upgraded Semgrep's pinned `opentelemetry-api 1.37` in the shared site-packages. Semgrep now runs from its own virtualenv (`/opt/semgrep`), and the image installs the locked scanner dependencies. `httpx`, which the provenance checker imports but which previously arrived only as a Semgrep dependency, is now declared explicitly.

## [1.7.0] - 2026-10-19

### Added

- `MCP_ALLOWED_REDIRECT_HOSTS` (default `claude.ai,claude.com,localhost,127.0.0.1,::1`): CSV of hosts an MCP OAuth client may use as `redirect_uri`, checked at dynamic client registration and again at authorize. Entries match exact hosts, `*.example.com` matches subdomains, and `*` disables the check. Plain `http` is accepted only for loopback hosts, and redirect URIs with userinfo or a fragment are rejected. This stops a self-registered client from phishing tokens bound to another user's identity.
- Regression test suites for the security fixes below (`backend/tests/test_security_fixes.py`, `scanner/tests/test_argv_hardening.py`)

### Changed

- Bundled scanner toolchain updated: Grype 0.118.0 → 0.120.1, Syft 1.51.1 → 1.54.1, OSV Scanner 2.5.1 → 2.7.0, TruffleHog 3.97.4 → 3.99.2, DevSkim 1.0.59 → 1.0.100. Syft now emits CycloneDX 1.7; the backend parser does not depend on the spec version.
- DevSkim is now installed from the `Microsoft.CST.DevSkim.CLI` NuGet package, because GitHub releases after v1.0.59 publish no binaries. The scanner image extracts the framework-dependent `net10.0` build, keeps only the `linux-x64` native libraries, and verifies the package against a pinned SHA-256 (`DEVSKIM_VERSION` / `DEVSKIM_SHA256` build args). A `devskim` wrapper keeps the command line unchanged.
- The .NET runtime in the scanner image moved from .NET 8 to .NET 10 (LTS); .NET 8 reaches end of support on 2026-11-10. The runtime is copied from `mcr.microsoft.com/dotnet/runtime:10.0-noble`, since .NET 10 has no GA Debian image. Only the distro-agnostic `/usr/share/dotnet` is copied.
- `docker-compose.yml.example` now mounts a persistent `grype-db` volume for the scanner by default and sets `GRYPE_DB_CACHE_DIR=/grype-db` on the service, which overrides `.env`. The grype DB (now ~3 GB) is downloaded once instead of after every restart (measured: 80 s → 1 s on restart). It also no longer shares the `/tmp` tmpfs with scan workspaces, and a parallel download by the entrypoint prewarm and the first scan can no longer fill that tmpfs. Existing deployments should add the volume and the variable to their own `docker-compose.yml`.
- **Behavior change:** the MCP write-scope IP safelist and the auth brute-force throttle now take the client IP from a trusted proxy only. `X-Forwarded-For` is honoured only when the direct peer is listed in `TRUSTED_PROXY_IPS`, and then the right-most (proxy-appended) hop is used. Deployments that use `MCP_WRITE_IP_SAFELIST` behind a reverse proxy must set `TRUSTED_PROXY_IPS` to the proxy address, otherwise `mcp:write` is no longer granted.
- **Behavior change:** MCP OAuth authorize now requires a registered `client_id`, an exact `redirect_uri` match and a PKCE S256 `code_challenge`. Clients that register through DCR and use PKCE (Claude Desktop, `mcp-remote`) are unaffected.
- **Behavior change:** `MCP_AUTH_DISABLED` is ignored outside development-like `ENVIRONMENT` values, both when `/mcp` is mounted and in the request middleware. In production `/mcp` therefore always requires OAuth.
- Notification channel URLs are masked to `scheme://***` in the API and on the System page.
- OIDC emails that the identity provider marks `email_verified: false` are no longer matched against `MCP_ALLOWED_USERS`. Allow-listing by identity is unaffected.

### Fixed

- **Security:** `GET /notifications/channels` returned the full Apprise URLs, including embedded Slack/Discord webhook tokens, SMTP passwords and bot tokens, to any unauthenticated caller. The admin write gate only covers mutating methods, so this read was public. URLs are now redacted. Credentials configured before this fix should be rotated.
- **Security:** a spoofed left-most `X-Forwarded-For` hop granted the MCP `mcp:write` scope, even behind the shipped nginx template, and let a client rotate its brute-force lockout key.
- **Security:** MCP OAuth authorize skipped `redirect_uri` validation when `client_id` was empty or unknown, which sent auth codes to arbitrary URLs. PKCE was also optional.
- **Security:** unauthenticated search parameters (CPE, asset catalogue, scan findings, security alerts, SBOM) reached MongoDB `$regex` unescaped, which allowed catastrophic-backtracking ReDoS. All eight sinks now use an escaping, length-capped helper. The changelog unknown-source fallback regex is escaped as well, the malware-feed wildcard term is capped, and `searchTerm` / `dqlQuery` have a maximum length.
- **Security:** trivy, syft, grype and dockle now receive `--` before the scan target, so a target that starts with `-` can never be parsed as an option. Requirements pinning no longer writes through `requirements*.txt` symlinks or to files outside the cloned checkout.
- The example OpenSearch password from `.env.example` now triggers the insecure-default startup warning.
- The documentation-site changelog mirror was missing the `[1.6.0]` heading.

## [1.6.0] - 2026-09-04

### Added

### Changed

- Bundled scanner toolchain updated: Grype 0.116.0 → 0.118.0, Syft 1.49.0 → 1.51.1, OSV Scanner 2.4.0 → 2.5.1, TruffleHog 3.96.0 → 3.97.4
- Python floor raised to 3.14 in `backend/pyproject.toml` and `scanner/pyproject.toml` (`^3.13` → `^3.14`), together with ruff's `target-version` (`py313` → `py314`). The container images and CI already ran 3.14 exclusively, so this only drops an untested 3.13 compatibility claim — dependency resolution is byte-identical. Local development environments now have to be created on Python 3.14.
- Tooling pin: `packageManager` in `frontend/package.json` bumped from pnpm 10.33.4 → 11.22.0 (picked up automatically via Corepack in the frontend Dockerfile and by `pnpm/action-setup` in CI). pnpm 11 removed `onlyBuiltDependencies`, so `frontend/pnpm-workspace.yaml` now declares the equivalent `allowBuilds` map; with `strictDepBuilds` on by default an unapproved dependency install script fails the install instead of being skipped silently.
- Frontend linting moved to ESLint 10 (9.39.4 → 10.9.0). The unused `eslint-plugin-react` dependency was dropped — it was never referenced by `eslint.config.js` and was the only package blocking the upgrade. Lint results are unchanged.
- Dependency bumps (frontend / pnpm): axios 1.18.1 → 1.19.0, mermaid 11.16.0 → 11.17.0, react + react-dom 19.2.7 → 19.2.8, react-router-dom 7.18.1 → 7.18.2, typescript-eslint 8.63.0 → 8.67.0, vitest 4.1.10 → 4.1.11, globals 17.7.0 → 17.11.0, @types/react 19.2.17 → 19.2.18, @types/react-dom 19.2.3 → 19.2.4
- Dependency bumps (backend / poetry): cryptography 49.0.0 → 50.0.1, mcp 1.28.1 → 1.29.1, pymongo 4.17.0 → 4.18.0, pydantic-settings 2.14.2 → 2.15.0, google-auth 2.56.0 → 2.57.1, grpcio 1.82.1 → 1.83.1, protobuf 7.35.1 → 7.36.1, sse-starlette 3.4.6 → 3.4.10, coverage 7.15.2 → 7.16.0, certifi 2026.6.17 → 2026.7.22, plus transitive patch refreshes (annotated-doc, annotated-types, anyio, cffi, charset-normalizer, click, idna, packaging, pydantic, pygments, python-dotenv, typer, typing-inspection)
- Dependency bumps (scanner / poetry): fastapi 0.139.2 → 0.141.1, starlette 1.3.1 → 1.6.0, uvicorn 0.51.0 → 0.52.4, anyio 4.14.2 → 4.15.0, click 8.4.2 → 8.5.0, idna 3.18 → 3.19, pydantic 2.13.4 → 2.13.5 (colorama is no longer pulled in)
- Documentation sync: ESLint version in `frontend/README.md` plus a new note on pnpm's `allowBuilds` opt-in for dependency install scripts, an explicit Python 3.14 prerequisite on the local-setup instructions in `backend/README.md` and `scanner/README.md`, the Axios version in the `docs/architecture.md` tech-stack table, and the missing `[1.5.4]` section backfilled into the documentation-site changelog mirror

### Fixed

## [1.5.4] - 2026-07-24

### Added

### Changed

### Fixed

- **`affectedVersion:` matched advisories it shouldn't** — a search like `affectedVersion:7.0.1` returned WordPress advisories patched years before 7.0 existed, because a version-less wildcard CPE node (`cpe:2.3:a:wordpress:wordpress:*` with no bounds), which core advisories almost always carry, was indexed as an "all versions" range. Such bound-less wildcard nodes are now ignored, consistent with the rest of the version matching.
- **Clicking a version chip that is a range showed nothing** — chips built from an advisory's own range (`>= 7.0.0, < 7.0.2`) searched for that string literally and never matched. The chip now resolves to a concrete version inside the range and searches by coverage, so the click lands on the advisories affecting that version.

## [1.5.3] - 2026-07-24

### Added

### Changed

- Updated bundled syft and trufflehog scanner versions

### Fixed

- Query Builder field list stayed partly German in English mode

## [1.5.2] - 2026-07-24

### Added

- **Affected-version search** — the new `affectedVersion:` DQL field answers "which advisories affect the version I actually run?" by comparing against the version *ranges* an advisory declares, instead of only matching versions it names verbatim. An advisory for "WordPress 7.0.x before 7.0.2" records just the boundaries `7.0` and `7.0.2`, so searching for `7.0.1` previously found nothing despite 7.0.1 being affected; `vendorSlugs:"wordpress" AND productSlugs:"wordpress" AND affectedVersion:7.0.1` now returns it. Boundaries are exact (`< 7.0.2` excludes 7.0.2, `<= 6.8.2` includes it), and advisories with no usable version bound (`*`, `-`, `n/a`, `>=0`) never match rather than matching everything. Backed by a new nested `versionRanges` index built from curated range strings, NVD CPE bounds and concrete CPEs. **Records ingested or refreshed after this release get it automatically; run `poetry run python -m app.cli reindex-opensearch` once to backfill the existing corpus.**
- **Version chips now carry their vendor and product** — clicking a version on a result row builds a query for "this product at this version" instead of a bare version string that matched every product ever shipping that number. Concrete releases use the new range-covering match; advisory range strings that aren't a single version keep the literal term match.

### Changed

- Documentation sync for affected-version search, exact slug matching, the range-string normalisation, and the index-rebuild step in Getting Started.

### Fixed

- **DQL slug searches returned unrelated vendors and products** — `vendorSlugs:"wordpress"` also matched "Dokan WordPress Plugin", "WPMU DEV - Your All-in-One WordPress Platform" and "WordPress.com", because on indexes created before those fields were explicitly typed they were inferred as analyzed text and matched word-by-word. Hecate now inspects the live index mapping at startup and points slug / identifier clauses (`vendorSlugs`, `productSlugs`, `productVersions`, `productVersionIds`, `sourceNames`) at whichever path is exact, so existing deployments get precise matching without rebuilding the index. Wildcards (`vendorSlugs:*wordpress*`) still work and now span the whole slug; the display-name fields `vendors:` / `products:` stay word-based on purpose.
- **Inventory missed advisories whose version ranges use typographic operators** — a large share of European advisories express ranges as `4.7 ≤4.7.30`, `0 ≤2.4.7` or `n/a ≤6.8.2`. The parser read only the leading token and treated a whole-release-line range as the *exact* version `4.7`, so an inventory entry running 4.7.20 was never flagged. All of these shapes are now normalised before comparison, which also feeds the new affected-version index. A bare `n/a` is treated as "no version information" instead of an exact version.
- **Rebuilding the search index silently dropped data** — `reindex-opensearch` lost each record's impacted products, CPE configurations and CPE version tokens, because those fields could only be read back under their camelCase spelling while MongoDB stores them in snake_case. Affected-product data is now preserved across a rebuild.

## [1.5.1] - 2026-07-21

### Added

- **Reverse-proxy templates** — ready-to-adapt nginx, Caddy, and Traefik configs in `deploy/reverse-proxy/` that terminate TLS in front of Hecate and set a hardened HTTP security-header set (HSTS, a strict Content-Security-Policy, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and the cross-origin isolation headers). Documented in Getting Started, with cross-links from Security & Access Control and Configuration.

### Changed

### Fixed

- **Dependency vulnerabilities** — upgraded packages to clear seven CVEs flagged by SCA scanning: `starlette` 0.52.1 → 1.3.1 (fixes CVE-2026-48710, CVE-2026-48817, CVE-2026-48818, CVE-2026-54282, CVE-2026-54283), which required `fastapi` 0.128.5 → 0.139.2 because older FastAPI pinned `starlette` below 1.0; `pytest` 9.0.2 → 9.0.3 (CVE-2025-71176, dev-only); and the frontend transitive `brace-expansion` 1.1.15 → 1.1.16 (CVE-2026-13149), forced to the patched build via a pnpm override.

## [1.5.0] - 2026-07-21

### Added

- **Brute-force protection & constant-time secrets** — the admin / AI / SCA-key checks are now constant-time, and the password-check endpoints (`POST /api/v1/status/system-auth`, `/status/ai-auth`) plus the write gates throttle repeated failures per client and lock out with `HTTP 429` after too many, so a weak secret can't be guessed at full request rate.
- **`CORS_ORIGINS`** setting to scope which browser origins may read the API. The `*` default serves wildcard reads *without* credentials; set explicit origin(s) (e.g. `https://hecate.example.com`) to scope cross-origin access to your own frontend.
- **Insecure-default-secret startup check** — in any non-`development` environment, Hecate logs a warning when a secret is left at a known example/placeholder value (e.g. `MONGO_PASSWORD=changeme`).
- **CI quality gate** — container images now build only after the backend (ruff + pytest), scanner (pytest), and frontend (ESLint + TypeScript type-check + Vitest + build) checks pass; a red check blocks the push to the registry.

### Changed

- **CORS** no longer pairs a wildcard origin with `Access-Control-Allow-Credentials` (a spec-violating combination). Credentials are disabled under the `*` default; set `CORS_ORIGINS` to explicit origins to re-enable them.
- Documentation sync for CORS scoping, the auth throttle / constant-time comparison, the insecure-default-secret check, scan-target validation, and the CI gate.
- Dependency bumps. Backend: `apscheduler` 3.11.2 → 3.11.3, `google-auth` 2.55.1 → 2.56.0, `grpcio` 1.81.1 → 1.82.1, `typer` 0.26.8 → 0.27.0, `typing-extensions` 4.15.0 → 4.16.0, `websockets` 16.0 → 16.1.1, `sse-starlette` 3.4.5 → 3.4.6, `coverage` 7.14.3 → 7.15.2, plus transitive refreshes (`anyio`, `cffi`, `charset-normalizer`, `pyasn1`, `rpds-py`, `tzdata`, `tzlocal`). Scanner tools: Trivy 0.71.0 → 0.72.0, Grype v0.114.0 → v0.116.0, Syft v1.45.1 → v1.48.0, TruffleHog v3.95.6 → v3.95.9; deps `fastapi` 0.138.1 → 0.139.2, `uvicorn` 0.49.0 → 0.51.0. Frontend: `axios` ^1.17.0 → ^1.18.1, `mermaid` ^11.15.0 → ^11.16.0, `react-router-dom` ^7.17.0 → ^7.18.1, `vite` ^7.3.5 → ^7.3.6; added dev tooling `typescript-eslint`, `eslint-plugin-react-hooks`, `@eslint/js`, `globals`, `vitest`.

### Fixed

- **Scanner command-injection (RCE)** — a source-repo scan target's URL flowed unvalidated into `git clone` / `git ls-remote`, so a crafted target (a `ext::…` transport-helper or a `-`-prefixed value) could execute arbitrary commands inside the scanner container. Targets are now validated (scheme allowlist; `::` and leading `-` rejected) at both the API and the scanner, git runs with a restricted `GIT_ALLOW_PROTOCOL` and an end-of-options `--` separator, and the same guards cover the image-reference path.
- **CVSS vector parsing** — modified-environmental metrics (`MAV` / `MAC` / `MPR` / `MUI` / `MS`) and CVSS v4 metrics (`attackRequirements`, `automatable`, `recovery`, `valueDensity`, `vulnerabilityResponseEffort`) were expanded from a flat abbreviation table with colliding single-letter keys, so their labels were wrong (e.g. `modifiedScope:U` showed as *UNKNOWN* instead of *UNCHANGED*, `recovery:A` as *ACTIVE* instead of *AUTOMATIC*). Each metric now maps through its own table; base and impact metrics are unchanged.
- **Query Builder** — saving a search from the DQL Query Builder failed silently; it now saves correctly.
- **Scan detail** — the SAST tab's scanner label rendered blank; it now shows the scanner name(s).

## [1.4.2] - 2026-07-01

### Added

### Changed

### Fixed

- Fixed the dashboard "Today" stats endpoint crashing with a 500 error.

## [1.4.1] - 2026-07-01

### Added

### Changed

- Deleting a scan target now removes it from the list immediately; its scans, findings, SBOM and layer-analysis data are cleaned up in the background, with a startup sweep that catches anything left over from an interrupted delete.
- The dashboard "Today" inventory highlight now uses the same precise, version-aware matcher as the Inventory page instead of a vendor/product-only check.
- The scan-target detail page now shows **Top findings** and **SBOM changes** side by side on desktop.
- Documentation sync for the NetScaler version-matching fix, the SBOM-changes lookback, background target deletion, and the precise dashboard inventory highlight.

### Fixed

- **NetScaler ADC/Gateway** inventory version matching now treats each release branch's build counter independently, fixing cross-branch false positives/negatives (e.g. a patched build on one branch no longer matches an unrelated branch's fix threshold).
- The **SBOM changes** card on the scan-target detail page now shows the most recent scan whose dependencies actually changed, walking back through scan history so a run of unchanged auto-rescans no longer hides an earlier real change.

## [1.4.0] - 2026-06-26

### Added

- **SBOM changes** card on the scan-target detail page: shows how the software bill of materials changed between the target's two most-recent completed scans — components added, version-updated (`old → new`), and removed — annotated with the latest scan's date and commit short-hash. Shows a baseline line for targets with a single completed scan. Backed by a new `GET /api/v1/scans/targets/{id}/sbom-diff` endpoint.
- **Advisory fix hint in scan findings**: the Findings tab now surfaces a vulnerability's unaffected/patched versions (from the advisory's impacted-products data) as a teal "adv" chip next to the scanner's own fix version — filling the gap when a scanner reports no fix. Computed at read time, so it always reflects the current vulnerability database.
- **"Affected in your scans" block** on the vulnerability detail page (red, mirroring the "Affected in your environment" inventory callout): lists the SCA scan targets affected by this CVE (or its aliases), each linking to the covering scan. Two kinds of match — a confirmed scan **finding** (with scanner + fix), or an **SBOM** match where the package is in the target's latest scan at an affected version but the scan predates the advisory (tagged *in SBOM · rescan to confirm*), so newly-published CVEs surface even without a re-scan.

### Changed

- Documentation sync for the SBOM-changes card, the advisory fix hint in findings, and the affected-scans block on CVE detail.
- Dependency bumps. Backend: `mcp` 1.28.0 → 1.28.1, `click` 8.4.1 → 8.4.2, `typer` 0.26.7 → 0.26.8, `google-auth` 2.55.0 → 2.55.1, `anyio` 4.14.0 → 4.14.1, `coverage` 7.14.2 → 7.14.3. Scanner: `fastapi` 0.138.0 → 0.138.1, `anyio` 4.14.0 → 4.14.1, `click` 8.4.1 → 8.4.2. Frontend: `dompurify` 3.4.8 → 3.4.10, `es-toolkit` 1.47.0 → 1.47.1, `ts-dedent` 2.2.0 → 2.3.0, plus transitive refreshes (`acorn`, `caniuse-lite`, `baseline-browser-mapping`, `electron-to-chromium`, `es-iterator-helpers`, `function.prototype.name`, `side-channel`).

### Fixed

## [1.3.1] - 2026-06-22

### Added

- MCP tools to manage the Environment Inventory: `list_inventory_items` / `get_inventory_item` (read; each item carries its endoflife.date support status) and `create_inventory_item` / `update_inventory_item` / `delete_inventory_item` (write-scope gated). MCP tool count 35 → 40.
- The endoflife.date badge now shows the version's support-until date, an LTS chip, a "newer release line" hint, and a link to the product's endoflife.date page.
- The dashboard "Today" widgets now also highlight vendors/products/CVEs covered by your **SCA scans** (latest scan per target — by SBOM package or finding), floating them up with a teal tag labelled by the scan target. Both the inventory and scan tags are clickable — they open the Inventory page and the most-recent covering scan respectively.

### Changed

- Inventory items now render as compact status rows (click a row to expand its affecting CVEs) instead of cards, and the add/edit form opens from an **Add** icon button in the "Configuration management" header. Inventory edits refresh the row, its CVEs and the "Flagged CVEs" table instantly — no manual reload.
- The "Flagged CVEs" table's "Affected items" column now shows `product · version` instead of the item name.
- Documentation sync for the inventory MCP tools, the richer endoflife.date status, the compact-row UX, the auto-mapping fix, and the dashboard SCA cross-reference.
- Dependency bumps. Backend: `mcp` 1.27.2 → 1.28.0, `cryptography` 48.0.0 → 49.0.0, `google-auth` 2.53.0 → 2.55.0, `pydantic-settings` 2.14.1 → 2.14.2, `python-multipart` 0.0.30 → 0.0.32, `sse-starlette` 3.4.4 → 3.4.5, `tzlocal` 5.3.1 → 5.4.3, plus `anyio` / `certifi` / `coverage` / `grpcio` / `protobuf` / `pywin32` refreshes. Scanner: `fastapi` 0.136.3 → 0.138.0, `starlette` 1.2.1 → 1.3.1, `uvicorn` 0.48.0 → 0.49.0, `anyio` 4.13.0 → 4.14.0. Frontend: `axios` 1.16.1 → 1.17.0, `react`/`react-dom` 19.2.6 → 19.2.7, `react-router-dom` 7.15.1 → 7.17.0, `vite` 7.3.3 → 7.3.5.

### Fixed

- Editing an inventory item (e.g. a version bump) no longer wipes a manual endoflife.date product link — the auto-mapping only re-runs when the product itself changes.

## [1.3.0] - 2026-06-19

### Added

- End-of-life / support tracking for Environment Inventory items via endoflife.date: cards show active-support / security-support / end-of-life status, the cycle's latest release, and an "update available" hint. Products are auto-linked by name with a manual override (and clear) in the add/edit dialog. Configurable via `ENDOFLIFE_*` env vars and the `eolEnabled` runtime flag.
- "Flagged CVEs" table on the Inventory page listing every distinct CVE affecting any configured item, sorted by severity, each linked to its vulnerability detail page.
- Dashboard "Today" widgets now highlight configured-inventory vendors, products, and CVEs and float them to the top, with a count of how many of the day's CVEs touch your inventory.

### Changed

- The inventory add/edit form now opens in a modal dialog, and the "Your Inventory" section is renamed to "Configuration management".
- Documentation sync for the endoflife.date integration, the inventory matcher fix, and the dashboard inventory highlight.

### Fixed

- Inventory matching is now strictly fail-closed for version-less references: a bare `vendor:product:*` CPE (with no version bounds) or a broad `>=0` range string no longer matches a specific installed version. This removes false positives such as old phpBB add-on-module CVEs (CVE-2008-6301, CVE-2007-5688, CVE-2006-7168, CVE-2007-5173) being reported as affecting phpBB 3.3.17.

## [1.2.4] - 2026-06-11

### Added

- "Unaffected" / fixed-in versions column on the vulnerability detail page
- Search field to filter scan targets by name or URL on the SCA Targets tab

### Changed

- Redesigned per-target SCA overview with a metrics strip and severity bar

### Fixed

- Open SCA target pages whose URL contains encoded or unescaped characters
- Mobile dashboard "Today" loading bar no longer crowds the date arrows

## [1.2.3] - 2026-06-10

### Added

- Configurable AI batch-analysis limit, editable in System → General
- Pick vulnerabilities for AI Analyse from a saved search, not just live search

### Changed

- AI password alone authorizes AI analysis when set (no separate write password)
- App-wide toast notifications for consistent action feedback across pages
- AI analyses now return a one-shot report without follow-up questions
- Scanner tool bumps: grype 0.113.0 → 0.114.0, syft 1.45.0 → 1.45.1
- Expanded documentation site with admin, guide, integrations and SCA sections

### Fixed

## [1.2.2] - 2026-06-05

### Added

### Changed

- Restyle the per-target detail page to match the scan detail page: back-link inside the header, mobile horizontal-scroll tables, and bottom-right toast notifications instead of an inline banner.
- Unify all toast notifications onto one shared component, so success/error messages look and behave consistently across every page.
- Documentation sync: complete environment-variable reference on the Configuration page, grype SBOM-scanning behaviour, the new frontend components and the per-target history endpoint.

### Fixed

- Grype no longer times out re-cataloging large container images — it now matches against an SBOM that syft builds first (`grype sbom:`), with a direct-image fallback if that step fails.
- The write-password prompt is now a fully opaque, readable dialog titled "Password required".
- Page-level unlock dialogs (AI Analysis, System) no longer pop a second, spurious write-password prompt — the global prompt now only appears for genuine write-gate rejections.
- Container entrypoints are pinned to LF line endings so the scanner/frontend start from Windows/CRLF checkouts.

## [1.2.1] - 2026-06-04

### Added

- Per-target scan history is now paginated (Load more / Show all) and can page through all scans, not just the latest page.

### Changed

- Grype default scan timeout raised 1200 → 1800 s, and the grype vulnerability DB is pre-warmed at scanner startup so the first scan after a restart no longer spends its timeout budget downloading the DB. Persisting the DB across restarts is documented as an optional volume. If grype still times out on a very large target, raise `GRYPE_TIMEOUT_SECONDS` (e.g. 2400/3600) and recreate the scanner.
- Manage per-target write passwords from a dedicated System → Access Control tab.

### Fixed

## [1.2.0] - 2026-06-04

### Added

- Per-target SCA overview page at `/scans/targets/:targetId` (deep-linkable): metadata, severity rollup, auto-scan diagnostics, scan history, top findings, quick actions, and per-target write-protection controls. Target card titles now link here.
- Write protection for the REST API gated by `SYSTEM_PASSWORD`: all mutating requests (POST/PUT/PATCH/DELETE) require the `X-System-Password` admin header when set; reads stay open. Fail-open when unset.
- Per-target write passwords: assign a target its own write password (System → Target Access, or the target detail page) so an owner can manage that target's writes (settings, scans, findings/VEX, scan AI) via `X-Target-Password` without the admin password. Stored hashed (PBKDF2); the admin password always overrides. A 🔒 badge marks protected targets.
- AI analysis now requires the AI password (`AI_ANALYSIS_PASSWORD`) as a mandatory final layer on top of the write gate when configured.
- Read the Docs documentation site (`.readthedocs.yaml` + MkDocs Material under `docs/`) with a Documentation link in the sidebar.

### Changed

- Every scanner's subprocess timeout is now configurable via `<SCANNER>_TIMEOUT_SECONDS` (Grype default raised to 1200 s; DevSkim 1500, TruffleHog 300, all others 600). Hyphenated names use underscores (`osv-scanner` → `OSV_SCANNER_TIMEOUT_SECONDS`), and the backend → sidecar HTTP timeout auto-derives from these so a single scanner bump no longer requires touching `SCA_SCANNER_TIMEOUT_SECONDS`.

### Fixed

- Scanner provenance checks no longer flood the log with registry 404s: unresolved pnpm/npm version specifiers (`catalog:frontend`, `workspace:*`, …) are skipped before any lookup and dropped from the SBOM (the lockfile already supplies the real resolved versions), and PyPI attestations are now read from the package's JSON metadata instead of a malformed `pypi.org/integrity/` URL that always 404'd.
- Grype scans on large images / repositories no longer fail at the hardcoded 600 s subprocess timeout (default raised to 1200 s, configurable via `GRYPE_TIMEOUT_SECONDS`).

## [1.1.3] - 2026-06-03

### Added

### Changed
- Runtime bump: backend and scanner container images now build on `python:3.14-slim` (was `python:3.13-slim`). The backend runtime-stage `site-packages` COPY path was updated `python3.13` → `python3.14` accordingly.
- Scanner tool bumps: Trivy 0.69.3 → 0.71.0, Grype 0.112.0 → 0.113.0, Syft 1.44.0 → 1.45.0, Semgrep 1.114.0 → 1.164.0, TruffleHog 3.95.3 → 3.95.5. The obsolete `setuptools<74` pin was dropped from the Semgrep install — Semgrep 1.16x no longer imports `pkg_resources` and `python:3.14-slim` ships no setuptools.
- Dependency bumps (backend / poetry): click 8.4.0 → 8.4.1, coverage 7.14.0 → 7.14.1, grpcio 1.80.0 → 1.81.0, idna 3.15 → 3.18, mcp 1.27.1 → 1.27.2, pyjwt 2.12.1 → 2.13.0, pytest-asyncio 1.3.0 → 1.4.0, python-multipart 0.0.29 → 0.0.30, rpds-py 0.30.0 → 2026.5.1, typer 0.25.1 → 0.26.7
- Dependency bumps (scanner / poetry): click 8.4.0 → 8.4.1, fastapi 0.136.1 → 0.136.3, idna 3.15 → 3.18, starlette 1.0.0 → 1.2.1, uvicorn 0.47.0 → 0.48.0
- Dependency bumps (frontend / pnpm): axios 1.16.0 → 1.16.1, mermaid 11.14.0 → 11.15.0, react-router-dom 7.15.0 → 7.15.1, @types/react 19.2.14 → 19.2.15
- Documentation sync: Python 3.13 → 3.14 across README, docs/architecture.md, backend/README and scanner/README.

### Fixed
- Scanner /check no longer hangs on stuck git subprocesses

## [1.1.2] - 2026-05-21

### Added

### Changed
- Dependency bumps (backend / poetry): certifi 2026.4.22 → 2026.5.20, protobuf 7.34.1 → 7.35.0
- Dependency bumps (frontend / pnpm): react / react-dom 19.2.5 → 19.2.6, react-router-dom 7.14.2 → 7.15.0, vite 7.3.2 → 7.3.3

### Fixed

## [1.1.1] - 2026-05-18

### Added

### Changed
- Documentation sync with the 1.1.0 feature set: README CI/CD section rewritten to describe the actual GitHub Actions workflows (build-images, release) and GHCR registry; architecture.md CI/CD + container-registry section finalized; Support page added to every frontend route / view table (README, frontend/README, architecture.md); DevSkim now listed in every scanner enumeration, Mermaid diagram, and tech-stack row (architecture.md system context + deployment diagram, scanner/README integration diagram); router count bumped 19 → 20 (architecture.md, backend/README, README) with the new `malware` / `version` routers added to the API-layer listing; `sca_malware_alert` listed alongside the other notification rule types in the `notification_rules` collection description; `enrich-mal` / `purge-malware` added to the CLI block in architecture.md
- Dependency bumps (backend / poetry): click 8.3.3 → 8.4.0, coverage 7.13.5 → 7.14.0, google-auth 2.51.0 → 2.53.0, idna 3.13 → 3.15, markdown-it-py 4.1.0 → 4.2.0, mcp 1.27.0 → 1.27.1, pydantic-settings 2.14.0 → 2.14.1, python-multipart 0.0.27 → 0.0.29, requests 2.33.1 → 2.34.2, sse-starlette 3.4.2 → 3.4.4, urllib3 2.6.3 → 2.7.0
- Dependency bumps (scanner / poetry): click 8.3.3 → 8.4.0, idna 3.13 → 3.15, uvicorn 0.46.0 → 0.47.0
- Dependency bumps (frontend / pnpm): axios 1.15.2 → 1.16.0 (direct); transitive refreshes for `@babel/*`, `@iconify/utils`, and the `@rollup/rollup-*` platform binaries (4.60.2 → 4.60.3)
- Tooling pin: `packageManager` in `frontend/package.json` bumped from pnpm 10.33.0 → 10.33.4 (picked up automatically via Corepack in the frontend Dockerfile)

### Fixed

## [1.1.0] - 2026-05-17

### Added
- Continuous MAL-* watcher cross-checks new malware against existing SCA scans
- Regex search mode on the Vulnerabilities page and saved searches
- TruffleHog 3.95.3 (was 3.95.2)

### Changed
- `/check` probe now runs in parallel with scans (no more spurious skips under load)

### Fixed
- Surface real `/check` error (auth/DNS/TLS/timeout) on the target diagnostics row

## [1.0.2] - 2026-05-11

### Added

### Changed

### Fixed
- Running version on Support page now reflects pyproject.toml

## [1.0.1] - 2026-05-11

### Added
- GHCR package descriptions for backend / frontend / scanner

### Changed
- Support page: Version section moved to top, Support + Star side-by-side

### Fixed
- Support page badge shows "Up to date" when all components match latest

## [1.0.0] - 2026-05-11

Initial tagged release. Establishes the baseline for the semantic versioning timeline.
All prior development history is captured in the git log; future changes will be
tracked here.

### Added
- Scanner Breakdown tab on scan detail
- Per-component version check on the Support page
- Shields.io status badges for scans

### Changed
- Scanner subprocesses log via LOG_LEVEL

### Fixed
- DevSkim timeout handling