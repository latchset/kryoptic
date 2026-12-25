# Security Policy

## Supported Versions

Generally, only the [latest release](https://github.com/latchset/kryoptic/releases/latest)
is supported in terms of security fixes.

## Reporting a Vulnerability

Use the [GitHub Security tab](https://github.com/latchset/kryoptic/security/advisories) to
[report security vulnerabilities](https://github.com/latchset/kryoptic/security/advisories/new).
We generally triage them within a few working days, but we do not
promise triage or resolution over holidays or during maintainer leave.

An issue is considered a security problem only if there is an
application that will likely use the APIs we provide in a way that will
make them exploitable with the uncovered issue. If an issue requires
unlikely configurations or uncommon ways to call APIs we reserve the
right to refuse to consider them as security issues.

Any crash bug caused by the improper use of APIs by an application is
NOT a security issue in the token. Specifically passing in incorrect
pointers or lengths or out of bounds values for parameters, where the
documentation makes it clear what the expected values are, will not be
considered a security issue in the token. In some cases we may be able
to add some hardening patches to "save" the application from misbehavior
but those will still not be handled as security issues in the token.
