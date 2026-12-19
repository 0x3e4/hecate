# Vendor Advisories (CSAF)

Many vendors and CERTs publish their security advisories as **CSAF 2.0** documents: JSON files that
list, product by product and version by version, what is affected, what is fixed and what to do.
Hecate reads them and checks your [inventory](inventory.md) against the versions they name. This
fills the gap where the CVE record is vague: a CVE for "Mendix Runtime before 10.24.30" often reaches
NVD late or with a wildcard CPE, while Siemens' own advisory names every release line.

CSAF sources are set up by an admin on **System → Data → Vendor advisories (CSAF)**.

![System → Data: the known providers grouped into CERTs, software and network, and industrial vendors, Microsoft picked, and the sources Cisco, Fortinet and Siemens below](../img/hecate-csaf-sources.png)

## Adding a source

**Add source** opens the form. **Known providers** fills in name and address with one click; each of
them was checked on 2026-12-19 (documents listed, read and matched):

| Group | Provider | What it covers |
| --- | --- | --- |
| CERTs and coordinators | BSI (WID) | CERT-Bund advisories for products of many vendors, in German, including Citrix NetScaler, Fortinet, Oracle, SAP and VMware |
| | CISA | ICS advisories |
| | NCSC-NL | Advisories of the Dutch National Cyber Security Centre for products of many vendors |
| Software and network | Microsoft (MSRC) | One document per CVE with the fixed build per product (Windows, Office, Exchange, …); the VEX directory is left out |
| | Cisco PSIRT | Cisco software and hardware |
| | Fortinet PSIRT | FortiOS, FortiWeb, FortiManager and the rest, read through Fortinet's PSIRT feed (see below) |
| | Palo Alto Networks | PAN-OS, Prisma, Cortex |
| | Red Hat | Red Hat advisories (RHSA); the VEX directory, which lists every CVE, is left out |
| | Trend Micro | Trend Micro products |
| Industrial (OT) | Siemens ProductCERT | Siemens products (SIMATIC, SINEC, SCALANCE, Mendix) |
| | Schneider Electric, ABB, SICK | Their product advisories |
| | Phoenix Contact, Beckhoff, WAGO, Endress+Hauser, Festo, Weidmüller, Pepperl+Fuchs | Their product advisories, published through CERT@VDE |
| | Nozomi Networks | Nozomi's OT security products |

**Fortinet** runs no standard CSAF provider, but every item of its PSIRT RSS feed
(`https://filestore.fortinet.com/fortiguard/rss/ir.xml`) links the advisory's CSAF document, so
Hecate reads the feed. It holds the recent advisories (about 50), not the whole history. Fortinet also
writes its product tree its own way (vendor *Fortinet PSIRT*, ranges such as
`FortiWeb/>=8.0.2|<=8.0.5`, *7.4 all versions*); Hecate reads those as the ranges they mean.

**Not available as CSAF** (checked on 2026-12-19): Citrix NetScaler, Oracle, SAP, VMware/Broadcom,
Juniper, Ivanti, F5, Check Point and SonicWall publish no CSAF files Hecate can reach. BSI (WID)
covers most of them in German; their RSS feeds can be added as [advisory feeds](cert.md) for news.
SUSE publishes CSAF, but only as package updates without an affected or fixed status, which says
nothing about an inventory version.

Any other CSAF provider works the same way. The address can be

- its `provider-metadata.json`,
- a domain alone (`www.cisco.com`), which means `https://<domain>/.well-known/csaf/provider-metadata.json`,
- a ROLIE feed,
- a directory with a `changes.csv` (end the address with `/`), or
- an RSS or Atom feed whose items link a CSAF document (as Fortinet's does).

The BSI aggregator (`https://wid.cert-bund.de/.well-known/csaf-aggregator/aggregator.json`) lists
more providers and their addresses.

**Also read TLP:GREEN**
:   By default Hecate reads only `TLP:CLEAR` / `TLP:WHITE` documents. Tick this only if your
    organisation may receive the provider's GREEN documents; they then stay on this instance. `AMBER`
    and `RED` documents are never read. A GREEN feed that needs a login (BSI's) is skipped without
    stopping the open ones.

## How sources are read

The **CSAF Sync** job reads every enabled source every two hours (also listed on **System → Data**
under sync status; **Read now** on a row reads one source at once).

- The first read takes the documents of the last 90 days. After that only documents that are new or
  changed since the last read are fetched.
- At most 500 documents per source and run; the row says how many are left for the next run.
- A document whose release date has not changed is not fetched again.
- Hecate follows no redirects and refuses addresses that resolve to private networks. A failure is
  shown on the row (*Failed* and why) and does not touch what was read before.
- Documents are kept for two years after their last change. Removing a source deletes its documents.

Every document that names a CVE also appears on the [Advisories](cert.md) page, as a vendor or (for a
coordinator such as BSI or CISA) as a CERT voice.

## How versions are matched

A CSAF document describes products as a tree. Hecate takes every leaf and compares it with your
inventory items:

- **Product**: the item's vendor and product slugs against the vendor and product names in the tree
  and the CPE or purl a leaf carries. Name variants are compared without separators, release lines
  and words such as *software* or *firmware*, so `nx-os` meets *Cisco NX-OS Software*.
- **Version**: a leaf with a single version (`9.3(3)`) matches only that version. A version range
  (`vers:intdot/<10.24.30`, `<2.4`) matches every version inside it. A leaf without any version says
  nothing about yours and never matches.
- **Release lines**: Siemens names products per line (*Mendix Runtime V10*, *V11.6*, *V11.12*). Your
  version is judged by the most specific line it belongs to: 11.12.10 is checked against *V11.12*
  only, not also against the wider *V11*.
- A product the same document calls *fixed* or *not affected* for your version cancels an *affected*
  statement.

## Where it shows

- **Inventory**: a CVE that only a CSAF document names appears in the item's list of affecting
  vulnerabilities; every row carries the advisory (publisher, number, fix) when a CSAF document backs
  it.
- **Vulnerability page**: *Affected in your environment* marks CSAF matches with a **CSAF** chip, and
  **Vendor statements (CSAF)** lists what each document says, product by product, with your items
  first. A fix text shared by every product is shown once.
- **[Fix first](fix-first.md)** and **Only my stack** count CSAF matches like any other inventory
  match.
- **[Followed services](services.md#vendor-advisories-csaf)**: a service can read a source as its
  security notices, matched on product names (MSRC for Microsoft 365 and Azure, Cisco for Webex).

![Vendor statements on CVE-2021-1368: Cisco's advisory, the shared fix text, and the NX-OS build of "Core switches" marked as yours](../img/hecate-csaf-statements.png)

## Settings

| Variable | Default | |
| --- | --- | --- |
| `CSAF_ENABLED` | `true` | Read CSAF sources at all |
| `SCHEDULER_CSAF_INTERVAL_MINUTES` | `120` | How often sources are read |
| `CSAF_INITIAL_DAYS` | `90` | How far back the first read of a source goes |
| `CSAF_MAX_DOCUMENTS_PER_RUN` | `500` | Documents per source and run |
| `CSAF_MAX_FEED_MB` / `CSAF_MAX_DOCUMENT_MB` | `128` / `20` | Size limits; BSI's feed is about 50 MB |
| `CSAF_TIMEOUT_SECONDS` | `60` | Per request |
| `CSAF_RETENTION_DAYS` | `730` | How long documents are kept after their last change |
| `CSAF_ALLOW_PRIVATE_HOSTS` | `false` | Allow sources on private networks |

From the command line: `poetry run python -m app.cli sync-csaf`.
