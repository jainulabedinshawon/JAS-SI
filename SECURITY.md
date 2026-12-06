# Security Policy

## Supported release

Security reports are accepted for the current repository default branch and the latest published JAS-SI Core release. The published Core release at the time of this policy is `v0.1.0`. Older versions may not receive fixes.

## Reporting a vulnerability

Please report suspected vulnerabilities privately by email to **jas.research.institute@gmail.com** with the subject line `[JAS-SI SECURITY] concise summary`.

Include, where safe:
- A concise description and affected component/version.
- Reproduction steps or a minimal proof of concept.
- The impact you believe is possible and any relevant logs with secrets and personal data removed.

Do not send passwords, API keys, private keys, database connection strings, customer records, or other live secrets. Do not publish an unpatched vulnerability in a public issue or discussion. Do not access, modify, or delete data belonging to other people while investigating.

## Response expectations

The project will make a reasonable effort to acknowledge and assess reports, but no fixed response or remediation SLA is currently offered. Please allow time for triage and coordinated remediation before public disclosure. There is currently no published bug-bounty program.

## Scope and limitations

- This policy describes a reporting channel; it is not a guarantee that every report will be accepted or that every deployment is covered.
- A passing CI run or a READY deployment is not proof that the system is free of vulnerabilities.
- Do not assume that a feature is deployed or operational merely because it exists in source code.
