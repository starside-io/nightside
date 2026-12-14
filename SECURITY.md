# Security policy

Nightside 1.0.0 is released, on specification draft 2. It carries the 0.7 work and the 0.8 work together: there was no 0.7.0 or 0.8.0 release, only release candidates (0.7.0-rc.1, 0.8.0-rc.1 and 0.8.0-rc.2). Wire version 1 and the public API (the crates, the npm packages and the CLI) are stable from 1.0.0.

Nothing in this repository has been audited by an outside party. There was no outside audit before 1.0, and 1.0.0 shipped without one.

Do not rely on it to protect sources yet.

## Supported versions

1.0.x is supported: only the latest 1.0.x release gets security fixes, and a fix ships as a new release. Older releases and release candidates get none.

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
