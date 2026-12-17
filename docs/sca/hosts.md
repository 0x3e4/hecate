# Hosts, Nodes and Other Systems

Hecate scans container images and repositories itself. Everything else you run (servers, VMs,
workstations, Kubernetes nodes, appliances) it doesn't reach, but it can still know about it, in one
of two ways:

| The system | How it gets into Hecate |
| --- | --- |
| Something an SBOM tool can read: Linux servers and VMs, Kubernetes nodes, running containers, application directories on any OS | It pushes an **SBOM** of what is installed (this page) |
| Something no SBOM tool lists: Windows or macOS programs, firewalls, routers, storage, hypervisors, OT devices, a product you only know by name and version | An entry in the [**environment inventory**](../guide/inventory.md): vendor, product, version, matched against the advisories' version ranges |

Both end up in the same places: a vulnerability's page names the systems it affects, internet-facing
ones first, and the dashboard counts them. One overview of everything you run, without an agent to
install.

## What you get

- **One system each, in the inventory.** A push with `kind` `host`, `kubernetes-node` or `other` lands on
  [**Inventory → Systems**](../guide/inventory.md#systems), named after the system (the host name, the
  node), and every push is a new scan in its history. A `container` push stays an SCA target: containers
  are workloads on a system and come and go by the hundred (see
  [Kubernetes nodes and running containers](#kubernetes-nodes-and-running-containers)). The list shows which systems stopped
  reporting. A system entered there by hand, or named by a system list such as an Ansible inventory
  ([System lists](../guide/inventory.md#system-lists)), picks up its first push by name.
- **Distribution-aware matching.** A Debian, Ubuntu, RHEL or Alpine package carries the distribution's
  own version (`nginx 1.22.1-9+deb12u2`), often with security fixes backported into an old upstream
  number. Hecate hands the SBOM to Grype in the scanner, which knows the distributions' advisories, and
  takes its answer for those packages. Language packages (npm, PyPI, Maven, …) are matched by Grype and
  Hecate's own database together. All findings then go through what an image scan's findings get: a
  CVE for advisories that only carry a GHSA id, fix versions checked against the installed release
  line, the severity from Hecate's database, VEX sources and rules. See
  [Without a distro-aware scanner](#without-a-distro-aware-scanner) for what changes when Grype is not
  there.
- **Kind and exposure.** Mark a target as a host (a server, VM or workstation, whatever its OS),
  Kubernetes node, container or other, and as internet-facing or internal. A vulnerability's **Affected in your scans** block lists internet-facing systems first
  with an *Internet-facing* chip, so "where does the nginx with the RCE run, and is it exposed" is one
  page. Set them with the import (`kind`, `exposure`), on the target page's **System** card, or with
  `PATCH /api/v1/scans/targets/{id}` (`kind`, `exposure`; `null` clears).
- **Statuses that stay.** VEX statuses and dismissals set on a system's findings carry over to its next
  push, as they do from scan to scan.

## 1. Create a token

On **System → Access Control → API tokens**, **New token** creates a token; give it the scope
**Import SBOMs (hosts, nodes)** (`sbom:import`). It opens the two SBOM import endpoints and nothing else: it creates new
SBOM-import targets and writes existing ones, and is refused for repository and image targets. Give
each fleet or tool its own token, so one can be revoked alone. **Targets → Only matching targets**
holds a token to the target ids of its fleet, for example `k8s:prod-eu/*` for one cluster
([limit a token to targets](../security-access-control.md#limit-a-token-to-targets)).

## 2. Produce the SBOM on the system

Any tool that writes CycloneDX or SPDX JSON works: an SBOM generator, a software-distribution or
asset-management system that can export one, or a security tool that already produces them. On a Linux
system, Syft or Trivy over the root filesystem is the simplest; both name the operating system, which
the distribution matching needs.

=== "Syft"

    ```bash
    syft scan dir:/ \
      --exclude './proc/**' --exclude './sys/**' --exclude './dev/**' --exclude './run/**' \
      -o cyclonedx-json=/var/tmp/sbom.cdx.json
    ```

=== "Trivy"

    ```bash
    trivy rootfs --format cyclonedx --output /var/tmp/sbom.cdx.json /
    ```

## 3. Push it

```bash
curl -fsS -X POST \
  -H "X-API-Key: $HECATE_TOKEN" \
  -F "file=@/var/tmp/sbom.cdx.json" \
  "https://hecate.example.com/api/v1/scans/import-sbom/upload?targetName=$(hostname -f)&kind=host&exposure=internet"
```

- `targetName` picks the target; keep it stable (the FQDN) so every push lands in the same history.
- `kind` is `host`, `kubernetes-node`, `container` or `other`; `exposure` is `internet` or `internal`.
  Both are optional and only set when given, so a cron job doesn't have to repeat them, and a value
  changed on the target page stays until a push sends another one.
- `group` puts the target into an application group, as on the SCA Targets tab (for containers, say
  `prod/shop` for a cluster and namespace; each `/` is a level of the tree on that tab). Optional and only set when given, like `kind`.
- The JSON endpoint `POST /api/v1/scans/import-sbom` takes the same as fields: `sbom`, `targetName`
  (or `targetId`), `kind`, `exposure`, `group`.

The request waits until the SBOM is matched: a few seconds, longer on the first push after a scanner
restart, while Grype loads its database. Spread the schedule (a random delay) when hundreds of hosts
push at once.

### Cron

```bash
# /etc/cron.d/hecate-sbom: daily, at a random minute per host
17 3 * * * root sleep $((RANDOM % 1800)); /usr/local/bin/hecate-sbom.sh
```

with `hecate-sbom.sh` holding the two commands above and the token in a root-only file.

### Ansible

```yaml
- name: SBOM of the host
  ansible.builtin.command: >
    syft scan dir:/ --exclude './proc/**' --exclude './sys/**' --exclude './dev/**' --exclude './run/**'
    -o cyclonedx-json=/var/tmp/sbom.cdx.json
  changed_when: false

- name: Push it to Hecate
  ansible.builtin.command: >
    curl -fsS -X POST -H "X-API-Key: {{ hecate_token }}"
    -F file=@/var/tmp/sbom.cdx.json
    "{{ hecate_url }}/api/v1/scans/import-sbom/upload?targetName={{ inventory_hostname }}&kind=host&exposure={{ 'internet' if public_ip | default(false) else 'internal' }}"
  changed_when: false
  no_log: true
```

The exposure comes from your inventory (`public_ip` here), so it is set where you already know it.

## Scanner reports

If a system or a pipeline already runs Trivy, Grype or OSV-Scanner, push its JSON report instead of an
SBOM, to the same endpoints with the same token. Hecate recognises the format on its own (or take
`format=trivy-json`, `grype-json` or `osv-scanner-json`).

A CycloneDX file that lists vulnerabilities next to its components counts as a report too: Trivy's
`--format cyclonedx --scanners vuln`, Grype's `-o cyclonedx-json`, or the
[CycloneDX + vulnerabilities export](../integrations/defectdojo.md) of another Hecate. Its `analysis`
blocks come along as VEX statuses, so a file moved between two instances keeps what was assessed.
A CycloneDX VEX document (vulnerabilities without components) is not a report; it goes to the VEX
import of a scan.

=== "Trivy"

    ```bash
    trivy rootfs --format json --list-all-pkgs --output /var/tmp/report.json /
    ```

=== "Grype"

    ```bash
    grype dir:/ -o json --file /var/tmp/report.json
    ```

=== "OSV-Scanner"

    ```bash
    osv-scanner scan source --format json --all-packages -r /srv/app > /var/tmp/report.json
    ```

The report is that scanner's answer: its findings are stored as it reported them, no second scanner
runs over them, and they get what a scan's findings get (the CVE behind a GHSA id, severity from
Hecate's database, VEX sources and rules, statuses carried over). The scan names the scanner, so its
findings sit next to those of Hecate's own Trivy or Grype runs.

The system's SBOM is what the report lists. Trivy lists every package with `--list-all-pkgs`; Grype
lists only the vulnerable ones, OSV-Scanner too without `--all-packages`. An advisory published later
is matched against that SBOM (*Affected in your scans*, the malware watch), so a full list catches more;
where a scanner cannot give one, push an SBOM as well, to a target of its own.

Trivy and Grype name what they scanned; an OSV-Scanner report does not, so give it a `targetName`.

## Windows, macOS and other operating systems

Syft and Trivy also run on Windows and macOS (`syft scan dir:C:\ …`, `syft scan dir:/Applications …`),
but there they find what package managers and language ecosystems leave behind (npm, PyPI, NuGet, Go and
Java dependencies, some binaries), not the programs installed through the operating system's own
installer. Push those SBOMs the same way, with `kind=host`: they cover the application stacks on the
machine. For the installed programs themselves (Windows Server roles, Exchange, a desktop application)
add an [inventory](../guide/inventory.md) entry with the version; if your software-distribution or
asset-management tool can export a CycloneDX or SPDX file of its installed software, that file can be
pushed as the system's SBOM instead.

## Appliances and devices

Firewalls, routers, storage systems, hypervisors and OT devices have no package list to read. Add them
to the [inventory](../guide/inventory.md) with their version; Hecate matches them against the vendors'
advisories, flags them on the vulnerability page and in notifications, and shows their end-of-life
status. A deployment pipeline can keep the versions current through the version report
(`POST /api/v1/inventory/report`, token scope `inventory:report`).

## Kubernetes nodes and running containers

The same import serves them: push the SBOM of each node with `kind=kubernetes-node`, and of each
running workload with `kind=container`. Nodes become inventory systems; containers stay SCA targets,
grouped with `group` (for example `prod/shop`), so hundreds of them don't flood the inventory. A tool that
already produces these SBOMs, such as NeuVector, only needs a small job that posts each CycloneDX or SPDX
file it exports; with `targetId` set to a path such as `k8s:prod-eu/shop/web/nginx` and a token held to
`k8s:prod-eu/*`, one cluster's job cannot write another's targets. Container *images* you build
or pull are better scanned as image targets (**New scan**), which also runs the image-only checks.

![SCA → Targets with group paths as a tree](../img/hecate-sca-group-tree.png)

The group path is a tree on **SCA → Targets**: each level counts the targets below it and sums their
findings, so a collapsed cluster or namespace still says what it holds.

## Targets that are gone

A container that is removed, renamed or scaled to zero stops pushing, but its target and the findings
of its last scan would stay current forever. Waiting for "no push for N days" doesn't work: a good
pusher sends only on change, so a long-running container may stay quiet for weeks. Only the source
knows what is gone, so it says so. After each full sweep the pusher sends every target id it still
runs under its prefix:

```bash
curl -fsS -X POST "https://hecate.example.com/api/v1/scans/targets/sync" \
  -H "X-API-Key: $HECATE_TOKEN" -H "Content-Type: application/json" \
  -d '{"prefix": "k8s:prod-eu/", "targetIds": ["k8s:prod-eu/shop/web/nginx", "k8s:prod-eu/shop/api/app"]}'
```

SBOM-import targets under the prefix that the list leaves out are **retired**:

- Their history stays: scans, findings, SBOM, VEX statuses, releases.
- Their latest scan no longer counts as current: the consolidated **Findings**, **SBOM** and
  **Security Alerts** tabs, the badge counts, the dashboard, the advisories, *Affected in your scans*,
  the VEX rules and the MAL-* watcher leave it out.
- **SCA → Targets** hides them; **Show retired** lists them, dimmed. The target page shows when the
  target was retired and offers **Bring back**.
- The next push to a retired target brings it back, and so does a later sync that lists it again.

Only SBOM-import targets are touched; image and repository targets are scanned by Hecate itself. The
sync takes the same `sbom:import` token as the pushes, and a token [limited to target
patterns](../security-access-control.md#limit-a-token-to-targets) retires and brings back only the targets
its patterns match. Without a token it takes an editor (or the system password).

The answer counts what happened: `known` targets under the prefix, `active` before the sync, `alive`,
`retired`, `restored`, `unknown` (listed ids no target has yet; the sync creates nothing). Send
`"dryRun": true` to see the counts without changing anything. A sync that would retire **more than half**
of the prefix's active targets is refused with `409`, so one broken sweep (an empty list from a failed
API call) cannot empty the dashboard; send `"force": true` when it is right. Every sync is in the audit log
with its counts and the first 200 retired ids.

A target can also be retired by hand from its page (**Retire**, SBOM-import targets), for example the
one-off targets of job pods.

## Where it shows

![Inventory → Systems](../img/hecate-inventory-systems.png)

- **Inventory → Systems**: every system, when it last reported, its worst finding and the products that
  run on it.
- The **vulnerability page**: *Affected in your scans* names the system, its kind and *Internet-facing*,
  exposed systems first.
- The **target page** of each system: findings, SBOM, history, and the **System** card to set or
  change kind and exposure.
- The **dashboard** and **Advisories** count these systems like any other scanned target.
- **SCA → Targets** leaves them out and points to the inventory; the other SCA tabs (findings, SBOM,
  alerts) include them.

## Settings

| Variable | Default | |
| --- | --- | --- |
| `SCA_SBOM_IMPORT_SCANNERS` | `grype` | Scanners that also match an imported SBOM: `grype`, `trivy`, or both (`grype,trivy`). Trivy reads a CycloneDX SBOM's OS packages only with an `operating-system` component and `aquasecurity:trivy:SrcName` properties (Trivy's own output); Grype reads the purl's `distro` and `upstream`. Empty leaves only [Hecate's own match](#without-a-distro-aware-scanner). |
| `SCA_SBOM_IMPORT_MAX_COMPONENTS` | `25000` | Largest SBOM accepted. |
| `SCA_TARGET_SYNC_MAX_IDS` | `50000` | Most target ids one [target sync](#targets-that-are-gone) may list. |
| `SCA_SCAN_HISTORY_KEEP` | `0` | Completed scans kept per target; older ones are deleted hourly ([Targets](../sca-scanning.md#targets)). Worth setting for pushed SBOMs: every push stores all findings again. |
| `INVENTORY_SYSTEM_STALE_DAYS` | `3` | A system whose last report is older is listed as *No recent report*. |

### Without a distro-aware scanner

Without the scanner sidecar (`SCA_ENABLED=false` or unreachable), with `SCA_SBOM_IMPORT_SCANNERS` empty,
or when the scanner fails, an import still works, matched by Hecate's own data only. Hecate has no
advisories of the distributions, so it matches a distribution package the way the project it was built
from is known upstream:

- **By its source package.** `libc6` is matched as `glibc`, `libssl3` as `openssl`. The source comes
  from the purl's `upstream` qualifier (Syft and Grype write it; for RPMs the source RPM's file name) or
  from Trivy's `aquasecurity:trivy:SrcName` / `SrcVersion` properties. Without either, the package's
  own name is used.
- **At its upstream version.** `1:2.36-9+deb12u4` is read as `2.36`: the epoch, the distribution's
  revision and a repack suffix such as `+dfsg` are cut off.
- **Never against a language registry's advisory.** A Debian `requests` is not PyPI's `requests`.

A fix the distribution backported into an older upstream version still looks open this way, so these
findings say so in their description. For exact results keep Grype in the import.
