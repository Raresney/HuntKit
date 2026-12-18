# Security Policy

If you find a vulnerability in HuntKit itself, please report it privately so
it can be fixed before it is public.

## Supported versions

Security fixes land on the latest released minor version. Older versions are
not patched; upgrade to the current release.

| Version | Supported |
| ------- | --------- |
| 0.5.x   | yes       |
| < 0.5   | no        |

## Reporting a vulnerability

Do not open a public issue for a security report. Use GitHub's private
vulnerability reporting instead:

1. Go to the [Security tab](https://github.com/Raresney/HuntKit/security/advisories/new).
2. Open a new draft advisory describing the issue.

Please include:

- the affected version or commit,
- what the vulnerability is and what an attacker can do with it,
- steps to reproduce (a minimal proof of concept helps a lot),
- a suggested fix, if you have one.

### What to expect

- An acknowledgement within a few days.
- A severity assessment and a fix timeline.
- Credit in the release notes when the fix ships, unless you would rather stay
  anonymous.

## Scope

In scope: issues in HuntKit's own code. Examples are command injection
through its orchestration layer, a scope-guard bypass that lets recon reach an
out-of-scope host, unsafe handling of tool output, and secrets leaking into
reports.

Out of scope: vulnerabilities in the third-party recon tools HuntKit drives
(report those to their maintainers), and anything that needs the operator to
point HuntKit at a target they are not authorised to test.

## Responsible use

HuntKit checks every run against a per-program scope list and is meant for
authorised testing only. Using it against systems you do not own or have
permission to test is misuse by the operator, not a vulnerability in HuntKit.
