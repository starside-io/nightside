# Security policy

Nightside 0.8.0 is released, on specification draft 2. It carries the 0.7 work and the 0.8 work together: there was no 0.7.0 release, only a release candidate. Nothing in this repository has been audited.

Do not rely on it to protect sources yet.

## Supported versions

Only the latest release gets security fixes, and a fix ships as a new release. Older releases and release candidates get none.

## Reporting a vulnerability

Report privately through GitHub private vulnerability reporting on [github.com/starside-io/nightside](https://github.com/starside-io/nightside): open the Security tab and choose "Report a vulnerability".

Do not open a public issue, pull request or discussion for a vulnerability.

Include what you can of:

- the affected part (spec section, crate, package or binary) and its version or commit
- what an attacker can do, and under which assumptions
- steps or a test case that reproduces it
- any fix or mitigation you have in mind

## Advisories

Advisories are published as GitHub security advisories on [github.com/starside-io/nightside](https://github.com/starside-io/nightside/security/advisories). None have been published yet.

When a release changes a suite or a default, its release notes carry a security advisory ([RELEASING.md](RELEASING.md), step 8).
