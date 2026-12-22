# Ex Machina diff

| | Old | New |
|---|---|---|
| Snapshot | `bluebook-forged-key.exm.db` | `bluebook-forged-key-next.exm.db` |
| Collected | 2026-12-01T00:00:00Z | 2026-12-08T00:00:00Z |
| Content hash | `064542a610f1` | `cdaf089175f4` |

EXM-R-001 threshold: 10% of the fleet.

## Blast radius

| | Old | New | Change |
|---|--:|--:|--:|
| managed devices | 100 | 104 | +4 |
| personal devices | 10 | 10 | 0 |
| principals that reach a device | 3 | 4 | +1 |
| widest reach (devices) | 100 | 104 | +4 |
| findings | 49 | 46 | -3 |
| critical | 20 | 16 | -4 |
| high | 21 | 22 | +1 |
| medium | 8 | 8 | 0 |
| low | 0 | 0 | 0 |

## Principals (4 changed)

| Principal | Change | Reach |
|---|---|---|
| zed@forged.bluebook.test | added | 0 → 40 devices, brake maa |
| BlueBook Autopatch | changed | 100 → 104 devices |
| nathan@forged.bluebook.test | changed | 100 → 104 devices |
| hal@forged.bluebook.test | changed | 40 → 40 devices, brake none → forgeable |

## Findings

3 new, 6 resolved, 15 changed.

### New

| Severity | ID | About | Details |
|---|---|---|---|
| critical | [EXM-F-017](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-017.md) | zed@forged.bluebook.test / MAA-Approvers | zed@forged.bluebook.test can reset the password of 1 of 2 enabled approvers in MAA-Approvers (ana@forged.bluebook.test), as Helpdesk Administrator. Signed in as one of them, it can approve requests for: Retire needs approval, Scripts need approval, Wipe needs approval. Conditional Access requires MFA at every sign-in for this approver (Require MFA for MAA approvers), who has an MFA method registered. A new password alone may then not be enough. The severity is unchanged because this is modelled, not tested (V-025). |
| high | [EXM-R-009](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-009.md) | zed@forged.bluebook.test | zed@forged.bluebook.test can wipe or retire 40 devices (0 personal), and no enabled Conditional Access policy requires MFA for them on every app. A stolen password is enough to sign in to any app that no policy covers. Policies that apply but leave a gap: "Admins need MFA or a compliant device" can be satisfied without MFA; "Require MFA for all users (report-only)" is report-only; "Require MFA off trusted networks" has other conditions (locations). |
| medium | [EXM-R-014](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-014.md) | zed@forged.bluebook.test / Helpdesk Administrator | zed@forged.bluebook.test can read BitLocker recovery keys through Helpdesk Administrator, for up to 94 Windows devices. Reading them is a Microsoft Entra action, so Intune RBAC scope and Multi Admin Approval do not apply. |

### Resolved

| Severity | ID | About |
|---|---|---|
| critical | [EXM-F-017](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-017.md) | pia@forged.bluebook.test / MAA-Approvers |
| critical | [EXM-R-001](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-001.md) | BlueBook Autopatch / retire |
| critical | [EXM-R-001](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-001.md) | hal@forged.bluebook.test / retire |
| critical | [EXM-R-001](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-001.md) | nathan@forged.bluebook.test / retire |
| high | [EXM-F-001](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-001.md) | retire |
| medium | [EXM-R-014](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-014.md) | pia@forged.bluebook.test / Helpdesk Administrator |

### Changed

| Severity | ID | About | Change |
|---|---|---|---|
| critical | [EXM-F-016](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-016.md) | nathan@forged.bluebook.test | devices 100 → 104 |
| critical | [EXM-R-001](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-001.md) | BlueBook Autopatch / delete | devices 100 → 104 |
| critical | [EXM-R-001](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-001.md) | BlueBook Autopatch / wipe | devices 100 → 104 |
| critical | [EXM-R-001](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-001.md) | nathan@forged.bluebook.test / delete | devices 100 → 104 |
| critical | [EXM-R-009](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-009.md) | nathan@forged.bluebook.test | devices 100 → 104 |
| high | [EXM-F-006](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-F-006.md) | BlueBook Autopatch / wipe / Wipe needs approval | devices 100 → 104 |
| high | [EXM-R-002](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-002.md) | BlueBook Autopatch / delete | devices 100 → 104 |
| high | [EXM-R-002](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-002.md) | BlueBook Autopatch / retire | devices 100 → 104 |
| high | [EXM-R-002](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-002.md) | BlueBook Autopatch / wipe | devices 100 → 104 |
| high | [EXM-R-004](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-004.md) | BlueBook Autopatch | devices 100 → 104 |
| high | [EXM-R-004](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-004.md) | nathan@forged.bluebook.test | devices 100 → 104 |
| high | [EXM-R-009](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-009.md) | hal@forged.bluebook.test | severity critical → high |
| high | [EXM-R-014](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-014.md) | BlueBook Autopatch / Intune Administrator | devices 90 → 94 |
| medium | [EXM-R-014](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-014.md) | hana@forged.bluebook.test / Helpdesk Administrator | devices 90 → 94 |
| medium | [EXM-R-015](https://github.com/danielguillaumont/ex-machina/blob/main/docs/findings/EXM-R-015.md) |  | devices 30 → 34 |

## Four Eyes coverage

| Capability | Old | New |
|---|---|---|
| retire | none | covered |

_Read-only. No changes were made to your tenant._
