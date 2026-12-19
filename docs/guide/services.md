# Followed Services

The **Services** page (`/services`, sidebar group **Environment**) is for software you don't run
yourself: GitHub, Slack, Microsoft 365, your identity provider, the cloud. You can't scan them and they have no version to match, but they still break and
still publish security notices. Follow a service and Hecate reads three things for it:

- its **public status page**: what is broken right now, planned maintenance, and the history of both;
- its **security notices**: the vendor's advisory or blog feed, optionally only one category of it;
- **CERT advisories that name it**: the advisory feeds Hecate already reads (see [Advisories](cert.md)),
  searched for the service's name.

Services belong to the whole instance, like the rest of the inventory. Adding, changing and removing them
takes the editor role (or the system password) and lands in the audit log.

The page lists the services you follow with their state now, and under them **What happened**: the
incidents, running maintenances, security notices and CERT mentions of all of them, newest first. Pick
a kind (planned and finished maintenance only show under **Maintenance**) and a period of up to 180
days. On a phone each service becomes a card with its actions next to the name; its sources are in
the row's expansion.

![The Services page: each service with its state now and its latest security notice, Microsoft 365 expanded, and below it what happened at all of them](../img/hecate-services.png)

## Following a service

**Follow service** opens the dialog. The row of **known services** at the top fills everything in for
a service whose sources have been checked: GitHub, Lovable, OpenAI, Claude, Cloudflare, Zoom, Snowflake,
1Password, Jira and Confluence Cloud, Vercel, Stripe, Slack, Datadog, AWS, Microsoft 365, Azure,
Google Cloud, Okta, Zscaler. Any other service works the same way by hand.

![The follow dialog for GitHub: status page, the components followed, the blog feed limited to "Security"](../img/hecate-services-follow.png)

**Status page**
:   The address of the public status page, or of its RSS/Atom feed. **Detect** finds out what it is:

    - a page with the Statuspage API (`/api/v2/summary.json`), which Atlassian Statuspage and
      incident.io both offer, gives the state of every component, open incidents and scheduled
      maintenance. Maintenance that incident.io does not offer through the API comes from the page's
      feed.
    - a page with only a feed (Slack, Datadog, AWS, Azure, Zscaler) gives incidents and their status
      words. A feed has no overall state, so an incident counts as open while its last entry is less
      than three days old and does not say *resolved*.
    - Microsoft's own status pages on `status.cloud.microsoft` (`/m365` for Microsoft 365, `/ppac` for
      the Power Platform admin center) are scripts; Hecate reads the posts behind them. Microsoft 365
      gives the admin center and the consumer services (Outlook.com, OneDrive, Teams Free, Copilot and
      others) as components. Microsoft only posts there when an outage keeps admins out of **Service
      health** in the Microsoft 365 admin center, so the page is quiet most of the time; your tenant's
      own service health stays in the admin center. The posts have no history: an incident ends when
      its post is back to *Available*.
    - a page that needs a sign-in (Okta's), or one that only renders HTML, cannot be read; the service
      then shows **Unknown** and still gets its security notices and mentions.

    Hecate never follows a redirect. When the address redirects, the dialog names the address to use
    instead (`github.blog/feed/` → `blog.github.com/feed/`).

**Components you use**
:   After a detection, the page's components are listed. Pick the ones you depend on: an incident that
    names only other components stays in the history but does not change the state, appear under
    Needs attention or send a notification. None picked means every incident counts.

**Security notices**
:   Up to five feeds. A category limits a feed to entries carrying it (`Security` on GitHub's blog,
    which also posts about Copilot); **Check** reads the feed once and lists its categories, how many
    entries match and the newest one. CVE ids in a notice are picked up, its severity is the worst of
    those CVEs that Hecate knows, and a notice that names a CVE also joins the
    [Advisories](cert.md) page as a vendor advisory, so it merges into the topic of that CVE.

**Vendor advisories (CSAF)**
:   A [CSAF source](csaf.md) that admins set up on System → Data can also feed the service's security
    notices; see [below](#vendor-advisories-csaf).

**Look for in CERT advisories**
:   Words searched for, whole words only, in the titles of the advisories from the configured CERT,
    vendor and community feeds. Empty means the name. `GitHub` matches *"jetons GitHub"* but not
    *"GitHubber"*.

**Business critical**
:   Every incident of a business-critical service shows under **Needs attention** on the dashboard,
    not only major ones, and a notification rule can be limited to these services.

The first read of a service is stored without telling anyone: what was already on the status page, in
the feeds and in the last 30 days of advisories becomes its history, not a flood of notifications.
From then on Hecate reads status pages every 10 minutes and security feeds at most once an hour.
**Check now** on a row reads everything at once.

## What the list shows

**Status now** is the worst of the followed components (the page's overall state when none are picked) and the
open incidents:

| State | When |
| --- | --- |
| Major outage | an open incident of critical impact, or a component in major outage |
| Partial outage | an open incident of major impact, or a component in partial outage |
| Degraded | an open incident of minor impact, or a component with degraded performance |
| Maintenance | a maintenance in progress |
| Operational | nothing of the above |
| Unknown | no status page, or it could not be read (the reason is under the state) |

Clicking a row opens its history, newest first: incidents with their status and the components they
named (*not a component you follow* where that applies), maintenances, security notices with their
CVEs and severity, and the CERT advisories that named the service. Finished incidents keep their word
but lose their colour. Next to it, **Sources** shows each address, when it was last read and why the
last read failed, if it did. Events are kept for 180 days.

## Vendor advisories (CSAF)

Some vendors publish their advisories as CSAF documents with a product tree, Microsoft's MSRC above
all. A service can read up to three of the [CSAF sources](csaf.md) configured on **System → Data**:
pick the source and give the product names to look for, separated by commas. Each document of that
source that makes a statement about one of those products (affected, fixed or under investigation,
not *not affected*) becomes a security notice of the service, with the CVEs of those products, the
worst severity the document gives them and the product names it matched. A product name matches as
whole words anywhere in the document's product name: `Teams` matches *Microsoft Teams for Desktop*,
`Entra ID` matches *Microsoft Entra ID*. No product names means the words of **Look for in CERT
advisories**, else the service's name.

![A CSAF source in the follow dialog: MSRC with the Microsoft 365 products, and what Check found](../img/hecate-service-csaf.png)

**Check** counts the stored documents of the source that name the products and lists the product
names that matched, so a name that is too wide (`Microsoft 365` also covers the desktop *Microsoft
365 Apps*) or matches nothing shows before saving. When you pick **Microsoft 365** or **Microsoft
Azure** from the known services and MSRC is a configured source, the products are filled in.

Hecate reads nothing from the network for this: the documents are the ones the CSAF source already
stored, read again after each of its syncs. The first read is stored without notification, like a
feed's. A changed product list starts that source over, silently. Advisories of a source the service
reads this way are not reported a second time as *mentions*. Removing the CSAF source on System → Data
marks it *removed* on the service.

Editors pick from the configured sources by name; the source addresses stay with the admins.

## On other pages

- **Advisories**: a service's security notice that names a CVE counts as a vendor advisory there and
  joins the topic of that CVE. Outages and maintenance stay on the Services page.
- The **dashboard**'s **Needs attention** lists open incidents of major or critical impact that touch
  a followed component (any impact for a business-critical service), and security notices of the last
  seven days that name a CVE or are rated high or critical.

## Notifications

A notification rule of type **Followed service** (System → Notifications) sends one message per
change:

- **Incidents** and **Maintenances**: at the start and the end by default; *at start only*, or *on every
  update* (each new status from the page). Incidents can be limited to a minimum impact (minor, major,
  critical); one without an impact counts as minor. Incidents that only touch components you don't
  follow are not sent.
- **Security notices**: each new one, optionally only from a severity on.
- **Named in a CERT advisory**: each new advisory naming the service.

A rule can name the services it covers (none = all) and be limited to business-critical ones. It sends
at most ten messages per check; the template's event key is `service_event`, with the variables
`{icon}`, `{rule_name}`, `{service}`, `{kind}`, `{label}`, `{change}` (new, updated, resolved),
`{title}`, `{status}`, `{impact}`, `{severity}`, `{components}`, `{cves}`, `{origin}`, `{url}`,
`{latest_update}`, `{since}` and `{time}`. See [Notifications](../integrations/notifications.md).

## Settings

| Variable | Default | |
| --- | --- | --- |
| `SERVICES_WATCH_ENABLED` | `true` | `false` stops all reading; the tab says so |
| `SCHEDULER_SERVICE_WATCH_MINUTES` | `10` | how often status pages are read (2–1440) |
| `SERVICES_SECURITY_FEED_MINUTES` | `60` | how often a security feed is read at most (10–1440) |
| `SERVICES_TIMEOUT_SECONDS` | `20` | per request |
| `SERVICES_ALLOW_PRIVATE_HOSTS` | `false` | allow addresses that resolve to private networks |
| `SERVICES_EVENT_RETENTION_DAYS` | `180` | older events are deleted |

Every address must resolve to public addresses, checked before each request, unless
`SERVICES_ALLOW_PRIVATE_HOSTS` is set; Hecate reads at most 4 MB per answer and stores text only.
A status page on the internal network (a self-hosted Cachet or Upptime) needs that setting.

## API and MCP

The routes live under `/api/v1/inventory/services` (`GET` list, `GET /catalog`, `POST /detect`,
`GET /events`, `GET /csaf-sources`, `POST /csaf-check`, `POST` follow, `GET`/`PUT`/`DELETE /{id}`, `POST /{id}/check`, `GET /{id}/events`); see
the in-app API page. Over MCP, `list_followed_services` and `get_service_events` read them; following
a service stays in the web UI, since it makes the backend fetch the addresses it is given. Followed
services are part of the inventory backup (System → General), without their history.
