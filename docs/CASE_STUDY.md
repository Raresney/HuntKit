# Case study: from recon to SARIF in the GitHub Security tab

A real HuntKit run against `scanme.nmap.org`, the public host the Nmap project
[lets anyone scan](https://nmap.org/book/toc.html). It drives the toolchain,
scores the surface, and writes a SARIF document that GitHub shows under
Security, then Code scanning.

> `scanme.nmap.org` is maintained by the Nmap project so people can try
> scanners against it. Everything below is HuntKit's own output on that host,
> and nothing was exploited. The signals are leads to verify, not confirmed
> vulnerabilities.

## The run

The run uses the published full-toolchain image, so every recon tool is
already installed:

```bash
docker run --rm -v "$PWD:/work" -w /work --entrypoint sh \
  ghcr.io/raresney/huntkit:latest -ec '
    huntkit init scanme --scope scanme.nmap.org
    huntkit recon scanme.nmap.org -p scanme
    huntkit analyze -p scanme
    huntkit report  -p scanme -f sarif -o /work/scanme.sarif
  '
```

## What recon found

One host, two open ports, and 168 URLs from passive and active sources:

| Stage      | Count | Tools                                         |
| ---------- | ----: | --------------------------------------------- |
| subdomains |     1 | assetfinder, subfinder, findomain, amass      |
| resolved   |     1 | dnsx                                          |
| live       |     1 | httpx                                         |
| ports      |     2 | naabu                                         |
| urls       |   168 | hakrawler, waybackurls, katana, gau           |

HuntKit scored the surface as 1 host, priority High, score 17, with 6 signals,
and pointed it at three playbooks: `authn`, `bac` and `ssti`.

## The SARIF

`report -f sarif` turned the six signals into a valid
[SARIF 2.1.0](https://sarifweb.azurewebsites.net/) document. Each signal is a
result located at the affected host. Its severity sets both the SARIF `level`
and GitHub's `security-severity` score, and a stable fingerprint lets a tracker
de-duplicate it across runs. The file from this run is checked in at
[`examples/scanme.nmap.org.sarif`](../examples/scanme.nmap.org.sarif):

| Rule            | level     | severity      | category | finding                                        |
| --------------- | --------- | ------------- | -------- | ---------------------------------------------- |
| `svn-exposed`   | error     | high          | path     | Exposed `.svn` directory                       |
| `admin-panel`   | warning   | medium        | path     | Admin path: privileged surface                 |
| `joomla-admin`  | warning   | medium        | path     | Joomla administrator panel                     |
| `apache-status` | warning   | medium        | path     | Apache `server-status`: request and IP leak    |
| `lfi-param`     | warning   | medium        | param    | File or template parameter: test LFI and SSTI  |
| `ssh-open`      | note      | informational | port     | SSH exposed: check the version for CVEs        |

GitHub shows `error` as High, `warning` as Medium and `note` as Note, so the
results arrive in the Security tab already sorted by severity.

## Reaching the Security tab

The SARIF only has to be uploaded. The [reusable Action](../action.yml) runs
the whole sweep and hands the file to `github/codeql-action/upload-sarif`, so a
scheduled or manual workflow puts the findings into code scanning. See
[`examples/code-scanning.yml`](../examples/code-scanning.yml) for a workflow to
copy.

This repository reproduces this case study in
[`.github/workflows/demo-scan.yml`](../.github/workflows/demo-scan.yml). In the
Actions tab, pick "Demo scan → Security tab" and click Run workflow. When it
finishes, the six findings above appear under Security, then Code scanning:

![HuntKit's six findings in the GitHub code scanning tab](img/security-tab.png)

Each alert is attributed to HuntKit, located at `scanme.nmap.org`, and sorted
by GitHub into High, Medium or Low from its SARIF severity.
