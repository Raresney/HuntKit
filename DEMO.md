# HuntKit demo walkthrough

A full run against [`rest.vulnweb.com`](http://rest.vulnweb.com/), one of
Acunetix's public test sites, which are built to be vulnerable so security tools
can be tried on them.

The output below was captured on 2026-12-18. It ran inside the Docker image,
which has the external tools, with HuntKit's unreleased code from after 0.4.0. Workspaces live in `/data` there; on a normal install they are in
`~/.huntkit`. Your results will differ as the site, the URL archives and the
nuclei templates change.

## 1. Create a workspace and set scope

```console
$ huntkit init vulnweb -s rest.vulnweb.com
✓ workspace ready: /data/vulnweb
› in-scope: rest.vulnweb.com
› next:  huntkit recon rest.vulnweb.com -p vulnweb
```

## 2. The scope guard refuses out-of-scope targets

HuntKit does not run recon against a host you have not declared in scope:

```console
$ huntkit recon google.com -p vulnweb
✗ google.com is out of scope for 'vulnweb'.
› add it:  huntkit init vulnweb -s google.com
```

## 3. Run recon

This took about three minutes. `chaos` was skipped because it needs an API key.

```console
$ huntkit recon rest.vulnweb.com -p vulnweb
╭─────────────────────────────────────╮
│ recon rest.vulnweb.com  ->  vulnweb │
╰─────────────────────────────────────╯
» stage: subs
  • chaos: skipped (missing api key: chaos)
  • findomain: 2 found
  • subfinder: 1 found
  • amass: 0 found
  • assetfinder: 1 found
›   subs: +0 new, 1 total
» stage: resolve
  • dnsx: 1 found
›   resolve: +1 new, 1 total
» stage: live
» stage: ports
  • naabu: 1 found
  • httpx: 1 found
›   live: +1 new, 1 total
›   ports: +1 new, 1 total
» stage: urls
  • waybackurls: 0 found
  • hakrawler: 4 found
  • katana: 7 found
  • gau: 91 found
›   urls: +43 new, 43 total
                           Recon summary
┏━━━━━━━━━┳━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ stage   ┃ new ┃ total ┃ tools                                    ┃
┡━━━━━━━━━╇━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ subs    │ 0   │ 1     │ findomain, subfinder, amass, assetfinder │
│ resolve │ 1   │ 1     │ dnsx                                     │
│ live    │ 1   │ 1     │ httpx                                    │
│ ports   │ 1   │ 1     │ naabu                                    │
│ urls    │ 43  │ 43    │ waybackurls, hakrawler, katana, gau      │
└─────────┴─────┴───────┴──────────────────────────────────────────┘
✓ 46 new assets. Files under /data/vulnweb
» verifying signals against the live surface
✓ verified 0 signal(s). Re-run `huntkit verify` to refresh.
```

The last step probes signals that have a live check, such as an exposed `.git`
directory. This site has none of those, so it verified 0.

## 4. Analyze: where to look first

```console
$ huntkit analyze -p vulnweb
╭─────────────────╮
│ intel — vulnweb │
╰─────────────────╯
› hosts by priority: Low 1
                      Prioritised hosts
┏━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━┓
┃ host             ┃ priority ┃ score ┃ signals ┃ playbooks ┃
┡━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━┩
│ rest.vulnweb.com │ Low      │ 2     │ 1       │ bac, idor │
└──────────────────┴──────────┴───────┴─────────┴───────────┘
                      Attack paths (highest impact first)
┏━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━━━┓
┃ id   ┃ playbook                        ┃ severity ┃ hosts ┃ where            ┃
┡━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━━━┩
│ bac  │ Broken Access Control /         │ low      │ 1     │ rest.vulnweb.com │
│      │ Privilege Escalation            │          │       │                  │
│ idor │ IDOR / Broken Object-Level      │ low      │ 1     │ rest.vulnweb.com │
│      │ Authorization                   │          │       │                  │
└──────┴─────────────────────────────────┴──────────┴───────┴──────────────────┘
› open a playbook for the how-to:  huntkit playbook <id>
✓ 1 signals across 1 hosts — wrote /data/vulnweb/scans/intel.json
```

The one signal is `api_data.js`, the data file behind the site's apidoc
reference. It lists the API's endpoints, so the next thing to test is who may
call them. That is why HuntKit suggests the `bac` and `idor` playbooks.

## 5. Open a playbook

Each playbook also has payloads, bypasses, tools and references, cut here:

```console
$ huntkit playbook idor
╭──────────────────────────────────────────╮
│ IDOR / Broken Object-Level Authorization │
╰──────────────────────────────────────────╯
› severity high  ·  id idor
An object reference (id, uuid, filename) the server trusts without checking the
caller actually owns that object.
when: Any endpoint that takes an id/uuid/filename and returns or mutates object
data.
» Detection
  • 1. Map every request carrying an object id — numeric, uuid, hash, email,
filename.
  • 2. Create two accounts; replay account A's requests under A's session but
B's ids.
  • 3. Swap ids in path, query, body, JSON, and headers — not just the obvious
one.
  • 4. Decode wrapped ids: base64, hashids, ids inside a JWT or cookie, then
increment.
  • 5. Change the method (GET->POST/PUT/DELETE) on the same object id.
  • 6. Harvest ids from list/search/export endpoints and error messages.
  • 7. Test mass-assignment: add fields like role, owner_id, is_admin to the
body.
...
```

## 6. Scan

nuclei needed almost 12 minutes here, more than the default limit of 5 minutes per
tool. This run used a `huntkit.yaml` that raises it:

```yaml
tools:
  nuclei:
    timeout: 2400
```

```console
$ huntkit scan -p vulnweb -T nuclei
╭────────────────╮
│ scan — vulnweb │
╰────────────────╯
» scanning 43 target(s) with: nuclei
  • nuclei: 5 finding(s)
       Scan summary
┏━━━━━━━━━┳━━━━━━━━━━━━━━┓
┃ scanner ┃ result       ┃
┡━━━━━━━━━╇━━━━━━━━━━━━━━┩
│ nuclei  │ 5 finding(s) │
└─────────┴──────────────┘
✓ 5 finding(s) across 43 target(s). Details under /data/vulnweb/scans
› fold findings into host scoring:  huntkit analyze -p vulnweb
```

If a scanner does hit its limit, `scan` says the result is incomplete.

## 7. Analyze again

The scan findings now count towards the host's score:

```console
$ huntkit analyze -p vulnweb
╭─────────────────╮
│ intel — vulnweb │
╰─────────────────╯
› hosts by priority: Critical 1
                      Prioritised hosts
┏━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━┓
┃ host             ┃ priority ┃ score ┃ signals ┃ playbooks ┃
┡━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━┩
│ rest.vulnweb.com │ Critical │ 7     │ 2       │ bac, idor │
└──────────────────┴──────────┴───────┴─────────┴───────────┘
                               Notable exposures
┏━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┓
┃ severity ┃ host             ┃ finding                ┃ evidence              ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━┩
│ critical │ rest.vulnweb.com │ nuclei:                │ [CVE-2026-109618:vers │
│          │                  │ CVE-2026-109618:versio │ ion-eol-branch]       │
│          │                  │ n-eol-branch           │ http://rest.vulnweb.c │
│          │                  │                        │ om ["7.1.26"]         │
└──────────┴──────────────────┴────────────────────────┴───────────────────────┘
                      Attack paths (highest impact first)
┏━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━━━┓
┃ id   ┃ playbook                        ┃ severity ┃ hosts ┃ where            ┃
┡━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━━━┩
│ bac  │ Broken Access Control /         │ low      │ 1     │ rest.vulnweb.com │
│      │ Privilege Escalation            │          │       │                  │
│ idor │ IDOR / Broken Object-Level      │ low      │ 1     │ rest.vulnweb.com │
│      │ Authorization                   │          │       │                  │
└──────┴─────────────────────────────────┴──────────┴───────┴──────────────────┘
› open a playbook for the how-to:  huntkit playbook <id>
✓ 2 signals across 1 hosts — wrote /data/vulnweb/scans/intel.json
```

All five nuclei findings are the same match on five URLs, so they become one
signal. The template matched on the PHP version the server reports, `7.1.26`.
That makes it a lead: nothing here shows the bug can be exploited.

## 8. Report

```console
$ huntkit report -p vulnweb
╭──────────────────╮
│ report — vulnweb │
╰──────────────────╯
› hosts by priority: Critical 1
✓ md report → /data/vulnweb/reports/vulnweb-20261218-072533.md
```

The Markdown report starts like this. The finding is listed as a `lead` because
HuntKit has not confirmed it:

```markdown
# HuntKit Report — vulnweb

_Generated 2026-12-18 07:25 UTC_

**In scope:** rest.vulnweb.com

## Summary

| Priority | Hosts |
| --- | --- |
| Critical | 1 |
| High | 0 |
| Medium | 0 |
| Low | 0 |

2 signals across 1 hosts.

## Prioritised hosts

| Host | Priority | Score | Signals | Playbooks |
| --- | --- | --- | --- | --- |
| rest.vulnweb.com | Critical | 7 | 2 | bac, idor |

## Attack paths

| Playbook | id | Severity | Hosts | Where |
| --- | --- | --- | --- | --- |
| Broken Access Control / Privilege Escalation | `bac` | low | 1 | rest.vulnweb.com |
| IDOR / Broken Object-Level Authorization | `idor` | low | 1 | rest.vulnweb.com |

## Notable exposures

| Severity | State | Host | Finding | Evidence |
| --- | --- | --- | --- | --- |
| critical | lead | rest.vulnweb.com | nuclei: CVE-2026-109618:version-eol-branch | [CVE-2026-109618:version-eol-branch] [http] [critical] http://rest.vulnweb.com ["7.1.26"] |
...
```

After the tables come the recon counts and the full text of each suggested
playbook. `report -f html`, `json` and `sarif` write the same data in other
formats.

## The loop

```
init (scope) → recon → analyze → scan → analyze → playbook <id>
             → test by hand in Burp → report
```

With one workspace, `-p` can be left out of `analyze`, `scan` and `report`.

> Authorised testing only. Run HuntKit against assets you own or that are
> explicitly in scope for a bug bounty program or signed engagement.
