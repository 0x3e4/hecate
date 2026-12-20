# MCP Server

Hecate ships a built-in **Model Context Protocol (MCP)** server so an AI assistant — Claude Desktop,
Cursor, VS Code Copilot, or the Claude Code CLI — can talk to your vulnerability database in plain
language. Instead of opening the web UI to look something up, you ask your assistant "*am I affected
by any vulnerabilities in OpenClaw 2026.02.24?*" and it queries Hecate directly, joins the answer to
whatever else you are working on, and writes the result back where useful.

The server is mounted at `/mcp` on the same host as the rest of Hecate and exposes 55 tools spanning
CVE search and detail lookups, CPE and asset catalogues, CWE/CAPEC weakness data, database
statistics, and a large set of SCA queries (findings, SBOMs, scan history, comparisons, security
alerts). A handful of write tools can trigger scans and syncs, manage the environment inventory
(create/update/delete items, each with their endoflife.date support status, and the systems they run
on: servers, VMs, Kubernetes nodes, also from a system list), set VEX statuses,
import VEX documents and manage a target's VEX sources, and a set of AI-analysis
tool pairs let the assistant produce and persist vulnerability and scan triage using its own reasoning.

Authentication is **delegated OAuth 2.0** — there is no static API key. Hecate acts as an
authorization server toward your MCP client (Dynamic Client Registration + Authorization Code +
PKCE) but delegates the actual user login to an upstream identity provider you choose: GitHub,
Microsoft Entra ID, or any OIDC-compliant provider. Every session is tied to a real identity, and
every tool call lands in the audit log.

![Hecate MCP info page showing server URL, identity-provider setup and tool list](../img/hecate-mcp.png)

The in-app reference for all of this lives at **`/info/mcp`** — it shows your instance's exact server
URL and the redirect URI filled in with your hostname, so you can copy the values without guessing.

## Enabling the server

MCP is off by default and **fail-closed**: it is only mounted when `MCP_ENABLED=true` *and* either a
full OAuth provider is configured, or the dev-mode bypass is explicitly enabled. Configuration is
done entirely through `MCP_*` environment variables on the backend; changing them needs a backend
restart but no image rebuild. The full list lives in [Environment Variables](../configuration.md) — the keys
you will reach for most often are below.

| Variable | Default | What it controls |
| --- | --- | --- |
| `MCP_ENABLED` | `false` | Master on/off switch for the server. |
| `MCP_OAUTH_PROVIDER` | — | Upstream IdP: `github`, `microsoft`, or `oidc`. |
| `MCP_OAUTH_CLIENT_ID` | — | OAuth client ID issued by the IdP. |
| `MCP_OAUTH_CLIENT_SECRET` | — | OAuth client secret issued by the IdP. |
| `MCP_OAUTH_ISSUER` | — | OIDC discovery base URL, or the Microsoft tenant URL. Unused for GitHub. |
| `MCP_OAUTH_SCOPES` | provider default | Override the IdP scopes (space-separated). |
| `MCP_WRITE_IP_SAFELIST` | — | CSV of IPs/CIDRs whose sessions are granted write access. Empty = nobody can write. |
| `MCP_ALLOWED_USERS` | — | Optional CSV of allowed identities/emails. Empty = any IdP-authenticated user may read. |
| `MCP_ALLOWED_REDIRECT_HOSTS` | `claude.ai,claude.com,localhost,127.0.0.1,::1` | Hosts an MCP client may redirect to after login. Registrations with any other `redirect_uri` host are rejected, so a self-registered client can't phish tokens. Add `vscode.dev` (VS Code) or `anysphere.cursor-mcp` (Cursor) if you use those clients. |
| `MCP_RATE_LIMIT_PER_MINUTE` | `60` | Per-client request cap. |
| `MCP_MAX_RESULTS` | `50` | Maximum rows returned per query. |
| `MCP_MAX_CONCURRENT_CONNECTIONS` | `20` | Cap on simultaneous connections. |
| `MCP_PUBLIC_URL` | — | Pins the base URL advertised in OAuth metadata. Set it when a reverse proxy doesn't forward `Host`/`X-Forwarded-Host`, or several hostnames point at one backend. |
| `MCP_AUTH_DISABLED` | `false` | **Dev only.** Bypass OAuth entirely (see the warning below). |
| `MCP_ACCESS_TOKEN_TTL_HOURS` | `24` | Lifetime of an access token. |
| `MCP_REFRESH_TOKEN_TTL_DAYS` | `30` | A refresh token lapses after this many days without use. `0` = no refresh tokens: clients sign in again whenever the access token runs out. |

## Registering the identity-provider app

Because Hecate never holds user credentials, you register one OAuth application with your provider
and point it back at Hecate's callback. The redirect URI is always the same shape:

```text
https://<your-host>/mcp/oauth/idp/callback
```

For **GitHub**, create a new OAuth App under *Settings → Developers → OAuth Apps*, set the homepage
to `https://<your-host>` and the authorization callback to the URL above, then copy the Client ID and
a generated client secret into `MCP_OAUTH_PROVIDER=github`, `MCP_OAUTH_CLIENT_ID`, and
`MCP_OAUTH_CLIENT_SECRET`. GitHub needs no issuer.

For **Microsoft Entra ID**, register an app in the Entra admin center with a *Web* redirect URI
matching the callback, create a client secret under *Certificates & secrets*, and set the same three
variables plus `MCP_OAUTH_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0`.

For any **generic OIDC** provider — Authentik, Keycloak, Auth0, Zitadel, Okta, Google Workspace —
register a client with the redirect URI above and the `openid email profile` scopes, then set
`MCP_OAUTH_PROVIDER=oidc` together with the client ID, secret, and `MCP_OAUTH_ISSUER=https://your-idp/`.
Hecate fetches the discovery document from `{issuer}/.well-known/openid-configuration` at startup.

## Connecting Claude Desktop

Claude Desktop speaks OAuth natively, so no config file is needed. Open **Settings → Connectors → Add
custom connector**, enter the name `Hecate` and the URL `https://<your-host>/mcp`, and leave the
OAuth Client ID and Secret fields **empty** — Hecate registers the client for you via Dynamic Client
Registration. Click *Add*; a browser opens at claude.ai, then redirects to whichever identity
provider you configured. Sign in with your account and the connector is live.

!!! note "The first redirect goes through claude.ai"
    Claude Desktop validates remote MCP servers through the claude.ai connector backend, so the
    first step sends you to sign in to your Anthropic account before the flow hands off to *your*
    identity provider. That is expected.

If your client doesn't handle OAuth itself, the `mcp-remote` bridge runs the flow for you. It
requires Node.js and a small `claude_desktop_config.json` entry:

```json
{
  "mcpServers": {
    "hecate": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://<your-host>/mcp"]
    }
  }
}
```

For a single-user **local** instance you can skip the IdP entirely with the dev bypass: set
`MCP_ENABLED=true` and `MCP_AUTH_DISABLED=true`, restart the backend, then register the server with
`claude mcp add --transport http hecate https://<your-host>/mcp`. In this mode every request is
stamped with a synthetic `local-dev` identity carrying both read and write scopes.

!!! warning "Never expose the dev bypass"
    With `MCP_AUTH_DISABLED=true` *every* caller gets full read **and** write access — there is no IP
    gate on the bypass. Only use it on a backend bound to localhost or a private network, never on a
    publicly reachable instance. Bypassed requests are still recorded in the audit log as warnings so
    you can see what was called.

## How long a sign-in lasts

Hecate hands the client an access token (24 hours) and a refresh token. The client trades the
refresh token for a new pair before the access token runs out, so you sign in once and the
connector keeps working; each refresh replaces the refresh token, and one that goes unused for
`MCP_REFRESH_TOKEN_TTL_DAYS` (30 days) lapses. Registered clients and tokens are kept in MongoDB
(collection `mcp_oauth`, tokens only as SHA-256 hashes), so restarting or updating the backend
signs nobody out.

A refreshed token keeps the scope of the original sign-in, including `mcp:write`. Taking someone
off `MCP_ALLOWED_USERS` ends their access on their next request. To sign out every client at once,
run `docker compose exec backend python -m app.cli mcp-revoke-tokens`; a running backend drops the
tokens it has cached within a minute.

## Read tools vs. write tools

Reading is the default, low-friction path: any user who successfully authenticates with the
configured IdP can call every read tool. Writing is deliberately harder. A write tool only works if
the session carries the `mcp:write` scope, and that scope is granted **only when the browser IP at
authorize time falls inside `MCP_WRITE_IP_SAFELIST`** (CIDR blocks are supported). Leave the safelist
empty and nobody can trigger scans, syncs, or save analyses, no matter who they are. You can
additionally restrict *read* access to named people with `MCP_ALLOWED_USERS`.

The tools group into a few families. The assistant picks the right one automatically from your
question — you never name a tool by hand.

| Family | Access | What it covers |
| --- | --- | --- |
| Vulnerability lookup | read | `search_vulnerabilities`, `get_vulnerability` — keyword/vendor/product/version/severity search and full CVE/GHSA/OSV detail, including its exploit signals (public Nuclei template, VulnCheck KEV). |
| Reference catalogues | read | `search_cpe`, `search_vendors`, `search_products`, `get_cwe`, `get_capec`, `get_vulnerability_stats`. |
| SCA findings & SBOM | read | `get_scan_findings`, `get_scan_findings_by_scan`, `get_security_alerts`, `get_scan_sbom`, `get_sbom_components`, `get_sbom_facets`. |
| Scans & history | read | `list_scan_targets`, `list_target_groups`, `list_scans`, `get_sca_scan`, `get_target_scan_history`, `compare_scans`, `get_layer_analysis`, `find_findings_by_cve`. |
| Package check | read | `check_package(ecosystem, name, version?)` — before an install: verdict `block` / `warn` / `ok` for malicious, vulnerable, freshly released, taken-over or unmaintained packages, with reasons and a recommended version. See [Package check](package-check.md). |
| Attack-path & chain | read | `prepare_attack_path_analysis`, `refine_attack_path_analysis`, `prepare_scan_attack_chain_analysis`. |
| AI analysis (prepare) | read | `prepare_vulnerability_ai_analysis`, `prepare_vulnerabilities_ai_batch_analysis`, `prepare_scan_ai_analysis`. |
| Environment inventory | read + **write** | `list_inventory_items`, `get_inventory_item` (read; each item carries its endoflife.date status); `create_inventory_item`, `update_inventory_item`, `delete_inventory_item` (**write**; `systems` links an item to systems by id or name). |
| Inventory systems | read + **write** | `list_inventory_systems` (filter by `report_status` reporting / stale / never, `kind`, `exposure`, `group`, `search`; retired systems only with `include_retired`), `get_inventory_system` (read); `create_inventory_system`, `update_inventory_system` (`""` clears a field; `products` takes inventory item ids or names and replaces the products linked to the system, `[]` unlinks them; `link` is a page about the system elsewhere, http or https), `delete_inventory_system`, `import_inventory_system_list` (**write**). Systems are addressed by id or by name. Each carries its report status, last report, `latestScanId` / `latestSummary` (pass the scan id to the SCA tools for its packages and findings) and its linked products. `import_inventory_system_list` takes a [system list](../guide/inventory.md#system-lists) as text (CSV, plain names, Ansible INI / YAML / JSON) and **previews by default**: it applies only with `dry_run=false`, and a `replace` that would retire more than half of the list's systems needs `force`. System lists Hecate fetches itself stay in the web UI (admins only). |
| Followed services | read | `list_followed_services` (filter by `search`, `state` operational / maintenance / minor / major / critical / unknown), `get_service_events` (a service by id or name, `kinds` incident / maintenance / security / mention, `days`). Services carry their state now, open and upcoming events, the newest security notice and 30-day counts; events their status, impact, components, CVEs and severity. Following a service stays in the web UI, since it makes the backend fetch the addresses it is given. See [Followed Services](../guide/services.md). |
| VEX | read + **write** | `get_target_vex_sources`, `export_scan_vex` (read; `format` = `cyclonedx` (default), `openvex` or `csaf`, see [Exporting VEX](../sca/scan-results.md#exporting-vex)); `set_finding_vex` (by finding ids, or target + vulnerability; `null` clears; optional `review_due` re-review date `YYYY-MM-DD`), `import_vex` (CycloneDX VEX or OpenVEX, as object or JSON string), `set_target_vex_sources`, `apply_target_vex_sources` (**write**). A status set over MCP counts as set by hand (`vex_updated_by` = `<client> - MCP`), so a VEX source or VEX rule never overwrites it, and records the assessed package version (findings from `get_scan_findings_by_scan` carry `vexUpdatedBy`, `vexAssessedVersion`, `vexReviewDue`, `vexNeedsReview` / `vexReviewReason` and `dependencyScope`; SBOM components carry `scope`). Like the other write tools they need only the `mcp:write` scope, not the target password. |
| Actions & persistence | **write** | `trigger_scan` (with `check=true` it runs a [check](../sca-scanning.md#checks): no target, deleted after a few days, the response names the report page), `trigger_sync`, and every `save_*` analysis tool. The `save_*` tools take an optional `model` (the assistant's own model name, trimmed to 100 characters), stored with the analysis and shown next to the client's name; the `prepare_*` instructions ask for it. |

Every OAuth event and tool invocation is recorded with the caller's identity, email, source IP, and
granted scope. See [Security & Access Control](../security-access-control.md) for how this fits the
rest of Hecate's gating model.

## AI analysis: the prepare / save pattern

Hecate's MCP AI tools never call a server-side model. Instead they split the work into a read step
and a write step. A `prepare_*` tool returns Hecate's predefined system and user prompts plus the
full context it would otherwise send to a provider — including the relevant CVE data, scan findings,
and any matching environment-inventory impact. **Your assistant** then generates the analysis with
its own reasoning, and the matching `save_*` tool writes the result back onto the vulnerability or
scan document, tagged with an attribution like `Claude - MCP` so you can later see who produced it.

| Prepare (read) | Save (write) | Scope |
| --- | --- | --- |
| `prepare_vulnerability_ai_analysis` | `save_vulnerability_ai_analysis` | A single CVE / GHSA / EUVD. |
| `prepare_vulnerabilities_ai_batch_analysis` | `save_vulnerabilities_ai_batch_analysis` | Several vulnerabilities together, up to the batch limit (10 by default; admins change it on System → General, at most 100). |
| `prepare_scan_ai_analysis` | `save_scan_ai_analysis` | An SCA scan risk triage. |
| `prepare_attack_path_analysis` | `save_attack_path_analysis` | The attack-path narrative of one vulnerability. |
| `prepare_scan_attack_chain_analysis` | `save_scan_attack_chain_analysis` | The cross-CVE attack chain of one scan. |

Two attack-path tools follow the same idea. `prepare_attack_path_analysis` returns the deterministic
graph (entry → asset → package → CVE → CWE → CAPEC → exploit → impact → fix) and prompts for an
optional narrative, while `refine_attack_path_analysis` re-renders that graph under hypothetical
assumptions you supply — *what if this were internet-facing? what if no privileges were required?* —
purely read-only, writing nothing. Saving the final narrative still goes through the dedicated save
tool. Because saving is a write, the source IP must be in `MCP_WRITE_IP_SAFELIST` for any `save_*`
tool to succeed.

## Example prompts

Once connected, you simply ask in natural language and let the assistant choose tools:

- *I use OpenClaw version 2026.02.24 — am I affected by any vulnerabilities?*
- *Show me all critical Apache Tomcat vulnerabilities.*
- *Are there any actively exploited vulnerabilities right now?*
- *Which of my scanned images are affected by CVE-2024-1234?*
- *Before you add it: is the npm package left-pad safe to install?*
- *Which internet-facing hosts have stopped sending SBOMs?*
- *Here is my Ansible inventory: what would change if you applied it as the list ansible-prod?*
- *Compare the two latest scans of target hecate-backend and highlight regressions.*
- *Analyze CVE-2024-1234 with your own reasoning and save the result to Hecate.*
- *Triage the latest scan of target frontend and write the summary back to the scan.*

!!! tip "Pair MCP with TLS and network ACLs"
    The write safelist is an IP-based gate, not a substitute for transport security. Put Hecate
    behind TLS and restrict who can reach `/mcp` at the network layer, exactly as you would for the
    rest of the platform.
