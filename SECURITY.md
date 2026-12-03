# Security Policy

## Supported versions

Security fixes are made on `master` and released as a new version of the
[HtmlSanitizer](https://www.nuget.org/packages/HtmlSanitizer) NuGet package. Only the latest
release is supported; please upgrade before reporting an issue.

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report vulnerabilities privately through GitHub:
[**Report a vulnerability**](https://github.com/mganss/HtmlSanitizer/security/advisories/new)
(or the *Security* tab → *Report a vulnerability*).

A useful report includes:

- the HtmlSanitizer version (or commit) and target framework,
- the sanitizer configuration (allowed tags, attributes, schemes, CSS properties, event handlers),
- a minimal input that demonstrates the problem and the sanitized output,
- the impact, e.g. which browser executes or loads what.

## What to expect

- An acknowledgement, usually within a few days.
- Fixes are developed privately and released together with a
  [GitHub security advisory](https://github.com/mganss/HtmlSanitizer/security/advisories);
  a CVE is requested where appropriate.
- Reporters are credited in the advisory unless they prefer otherwise.

## Scope

In scope are inputs that make the output of `Sanitize`/`SanitizeDocument`/`SanitizeDom`
contain something the configuration was meant to remove, for example script execution,
disallowed tags, attributes or CSS, or URLs that bypass `AllowedSchemes` or the `FilterUrl`
event. Denial of service through inputs of reasonable size is also in scope.

Issues that only arise from an explicitly unsafe configuration (for example allowing `script`
tags or `on*` attributes) are not vulnerabilities.
