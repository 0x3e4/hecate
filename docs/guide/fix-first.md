# Fix First

**Fix first** (`/fix-first`, sidebar group **Security**) is one list of every vulnerability that hits
something you run, each with a deadline. It answers the question the other pages leave open: of
everything that is open, what has to be done next, and what is already late?

![Fix first: seven items overdue, eleven open, each row with its deadline, where it was found, its severity and the fix](../img/hecate-fix-first.png)

## What is on the list

An item is one vulnerability in one place:

- a package version in the **latest scan** of an [SCA target](../sca-scanning.md) (findings you
  dismissed, or marked VEX *not affected* or *fixed*, stay off the list; checks and retired targets
  too);
- a product in your [inventory](inventory.md), matched by the version data of the vulnerability
  record or by a vendor's [CSAF advisory](csaf.md).

The list is rebuilt every 30 minutes. **Rebuild** does it at once.

- A new item gets the date Hecate first saw it there. For a scan finding that is the first completed
  scan of the target that already had it; for an inventory product the later of when the item was
  added and when the vulnerability was published.
- An item that is no longer in the data (fixed by an update, the package removed, a VEX statement
  set) is moved to **Fixed** with that date.
- An item that comes back after it was fixed starts over with a new date.

## Urgency and deadlines

Every item has an urgency, and the urgency sets the deadline, counted from when the item was first seen:

| Urgency | When | Default deadline |
| --- | --- | --- |
| **Exploited** | Listed in CISA's KEV catalogue or VulnCheck KEV, or a malicious package (MAL-\*) | 7 days |
| **Critical** | Critical severity | 15 days |
| **High** | High severity | 30 days |
| **Medium** | Medium severity | 90 days |
| **Low** | Low or unknown severity | 180 days |

- An item on an **internet-facing** target or system (its *Exposure* on the target or inventory
  system page) moves one step up: a high finding there gets 15 days. Admins can switch this off.
- A finding that is listed as exploited later counts from the listing date: an old finding that
  appears in KEV today has seven days from today, not a deadline that passed long ago.

## Deadlines

Admins set the days on **System → Policies → Fix-first deadlines**: the default days per urgency,
whether internet-facing items move one step up, and **rules for groups**. New deadlines apply to
every open item at once; the change lands in the audit log with the old and new values.

![System → Policies: the default days, the internet switch, and two rules, "Customer DMZ" and "Production"](../img/hecate-fix-first-rules.png)

### Rules for groups

A rule gives a group of targets and systems its own days, for example three days for critical
findings in a customer DMZ, or more time for a test environment. A rule has a name, one or more
conditions and the days it changes:

**Groups**
:   Group patterns, separated by commas. A scan target's *App* group and the groups of the inventory
    systems an item is linked to count. A group covers what is below it: `prod` also matches
    `prod/dmz/web`. `*` and `?` are wildcards (`customer-*`, `*/dmz`).

**Environments**
:   The environment of the inventory item (prod, staging, dev) or of the linked system, compared
    without case.

**Exposure**
:   *Internet-facing* or *Internal*, as set on the target or system. An item whose exposure nobody
    set matches neither.

Every condition the rule sets must hold. The rules are checked from the top, and the **first rule
that fits** decides; move a narrower rule above a wider one. A day field left empty keeps the default
for that urgency. Each item on the Fix first page names the rule that set its deadline.

## Working with the list

The four figures at the top filter the list: **Overdue**, **Due in 7 days**, **Open** (everything
not fixed) and **Fixed in 30 days**. Below them: a search over CVE, package and target, the urgency,
and whether the item came from scans or the inventory. The filters are kept in this browser.

Each row shows the deadline (or how long it is overdue, and the rule that set it), the vulnerability, where it was found with
the package version (and the CSAF advisory for an inventory match), the severity, an *Exploited* and
*Internet-facing* mark, and the fix the scanner or the advisory names.

**Export CSV** downloads the list as filtered (up to 5,000 rows) with dates, urgency, severity,
CVSS, EPSS, place and fix, for a ticket system or a report.

On the dashboard a line above **Needs attention** says how many fixes are overdue or due this week
and links here. The [weekly digest](../integrations/notifications.md#weekly-digest) sends the same
figures to a channel.

## API

| Method | Path | |
| --- | --- | --- |
| `GET` | `/api/v1/remediation?state=open\|overdue\|due_soon\|resolved&tier=&source=scan\|inventory&search=&limit=&offset=` | The list and its figures |
| `GET` | `/api/v1/remediation/policy` | Default days, `internetStepUp` and `rules` |
| `PUT` | `/api/v1/remediation/policy` | Change them (admin) |
| `POST` | `/api/v1/remediation/refresh` | Rebuild now (editor) |

`REMEDIATION_ENABLED=false` turns the job off; `SCHEDULER_REMEDIATION_MINUTES` (30) sets how often
it runs.
