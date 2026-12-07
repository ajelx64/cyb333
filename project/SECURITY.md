<!-- file: SECURITY.md -->
# Security and responsible use

## Responsible use

`vt` performs active network scans. Use it only on systems you own or have written permission to
test, and stay within the dates and targets that permission covers. Unauthorized scanning can break
the law or your provider's terms of service.

The scope file is where this is enforced. `vt` refuses targets that are not listed, authorizations
that have expired, and ranges larger than a /24. It uses an unprivileged TCP connect scan,
limits the rate of port probes, and runs no exploit scripts.

## Handling results

Scan results and reports list systems and their weaknesses. `vt` makes those files readable only by
you, and git ignores the default folders. Share a report only with people who need it.

## Secrets

The only secret is the optional `NVD_API_KEY`, which `vt` reads from the environment. It is sent to
NVD as a request header and is not written to results or reports. Keep it in `.env`, and never commit it.

## Reporting a problem

Please do not post details of a vulnerability in a public issue. Open an issue that asks for a
private way to get in touch, and leave the details out.
