# EXM-F-014: Approvers without phishing-resistant MFA registered (when `auth_methods` is available)

| | |
|---|---|
| Severity | high |
| Status | modelled |
| Since | v1.0 |
| ATT&CK | [T1621](https://attack.mitre.org/techniques/T1621/) Multi-Factor Authentication Request Generation, [T1111](https://attack.mitre.org/techniques/T1111/) Multi-Factor Authentication Interception |

## What it is

An enabled approver of a Multi Admin Approval (MAA) access policy has no
phishing-resistant authentication method registered. There is one finding
per approver and approver group. The detail lists the methods they have.

## Why it matters

An approver's account is the second key. If it can be phished, an attacker
who steals one admin session and one approver session can approve their
own request. Phishing-resistant methods "require an interaction between the
authentication method and the sign-in surface", so a relayed sign-in fails.

## How it is derived

- The `auth_methods` collector reads
  `/reports/authenticationMethods/userRegistrationDetails`. It needs
  `AuditLog.Read.All`. If it did not run, this check is skipped.
- An approver is a direct, enabled user member of an approver group.
  Disabled approvers are not checked.
- `methodsRegistered` is compared with `catalogs/auth_methods.yaml`. Learn
  lists the phishing-resistant methods by name: Windows Hello for Business
  or platform credential, FIDO2 security keys, and multifactor
  certificate-based authentication. Graph does not list every
  `methodsRegistered` value, so the value names are not verified (V-019).
- Certificate-based authentication has no known `methodsRegistered` value.
  An approver who uses only CBA is reported.
- Registered is not the same as required. A Conditional Access
  authentication strength is what enforces a method. Session 1 does not
  read Conditional Access.

## How to fix it

1. Register a FIDO2 security key, passkey or Windows Hello for Business for
   every approver.
2. Require the built-in **Phishing-resistant MFA** authentication strength
   for approvers in Conditional Access.

## References

- Microsoft Learn, "Conditional Access authentication strengths" (ms.date 2025-03-04), read 2026-12-01: <https://learn.microsoft.com/entra/identity/authentication/concept-authentication-strengths>
- Microsoft Graph, `userRegistrationDetails` resource: <https://learn.microsoft.com/graph/api/resources/userregistrationdetails?view=graph-rest-1.0>
- `docs/verify-list.md` V-019
