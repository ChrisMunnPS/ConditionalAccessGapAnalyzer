# 🛡️ Conditional Access & MFA Gap Analyzer

A single-file **WPF PowerShell tool** that connects to Microsoft Graph (read-only) and analyses Microsoft Entra ID Conditional Access policies for **effective coverage gaps** — not just what the policies say, but who and what is actually protected.

It answers the questions a tenant report's policy list can't:

- Which enabled member accounts are covered by an **enforced** MFA policy — fully, partially, or not at all?
- Are privileged (directory role) accounts covered, and are they MFA registered?
- Is **legacy authentication** blocked by an enforced policy, only report-only, or not at all?
- Which **report-only** policies have no enforced equivalent?
- Which policies have **no assignments**, are **stale**, or reference **deleted groups/users/roles**?
- Are non-break-glass admins excluded from MFA policies? Is there an accidental **block-all** policy?
- Are guests covered? Do recent sign-ins show **successful legacy authentication** or successful matches against **report-only** policies?

Part of the same family as `TenantConfigReport` (posture report) and `Invoke-TenantCleanup.ps1` (stale/disabled licence cleanup). This tool focuses on access-control coverage and never writes to the tenant.

---

## Requirements

| Component | Requirement |
|---|---|
| OS | Windows (WPF) |
| PowerShell | Windows PowerShell 5.1+ or PowerShell 7+ (STA thread; the window requires STA) |
| Module | `Microsoft.Graph.Authentication` 2.x |

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
```

### Permissions (all read-only, delegated)

`Policy.Read.All` · `User.Read.All` · `Group.Read.All` · `Directory.Read.All` · `RoleManagement.Read.Directory` · `AuditLog.Read.All`

- **Global Reader** is sufficient for policies, users, groups, roles and MFA registration details.
- **Sign-in logs** (`/auditLogs/signIns`) need Entra ID P1/P2 (or an equivalent licence) and `AuditLog.Read.All`. If unavailable, the sign-in checks are skipped with a warning and the rest of the analysis still runs.
- **MFA registration details** come from `/reports/authenticationMethods/userRegistrationDetails`. If unavailable, registration checks are skipped with a warning.

---

## Running the tool

```powershell
pwsh -STA -File .\CAGapAnalyzer-GUI.ps1
# or
powershell.exe -STA -ExecutionPolicy Bypass -File .\CAGapAnalyzer-GUI.ps1
```

Parameters:

| Parameter | Description |
|---|---|
| `-OutputDirectory <path>` | Folder where exported reports are written. Defaults to `.\Reports` next to the script. Can also be changed in the window. |
| `-ValidateOnly` | Loads the XAML, binds controls, opens the worker runspace, verifies the injected functions and exits without showing the window. |
| `-SelfTest` | Runs the built-in sample analysis and writes HTML/Markdown/CSV/JSON exports without opening the window (no sign-in). |

### Using the window

1. **Connect to Graph** (optionally enter a Tenant ID or domain first). The header shows the signed-in operator and tenant.
2. Tune the **thresholds** if needed: MFA good %, MFA warn %, stale policy days, sign-in window days.
3. Select **Run Analysis** to collect live data and analyse it. **Run Sample Analysis** runs the same analysis against built-in fictitious data with no tenant connection.
4. Review the dashboard cards and tabs: **Findings & Remediation**, **Uncovered Accounts**, **MFA Not Registered**, **Policies**, **Legacy Sign-ins**, **Log**.
5. Select **Export Report** to write `CAGapReport.html`, `CAGapReport.md`, `CAGapFindings.csv` and `CAGapReport.json` into a timestamped folder under the output folder (Explorer opens automatically).

Everything is read-only; the tool never changes Conditional Access policies, users or roles.

---

## What is analysed

| Section | Checks |
|---|---|
| **MFA Coverage** | Enabled member accounts covered by an **enabled** policy with the `mfa` grant control for all apps, platforms, locations and browser + modern-auth client types. Reports Full / Partial / None coverage against the good/warn thresholds. |
| **MFA Registration** | Enabled member accounts registered for MFA (from Graph registration details), compared to the same thresholds. |
| **Admin Protection** | Enabled users holding active directory roles. Non-break-glass admins must be fully covered by an enforced MFA policy and MFA registered (Critical if not). Break-glass accounts (`breakglass`, `emergency`, `break-fix` in name or UPN) are reported separately and not counted as failures. |
| **Legacy Authentication** | An enforced policy that blocks `exchangeActiveSync` + `other` (or `all`) client apps for All users / All apps. Status is **Enforced**, **Partial** (exclusions or scope limits), **Report-only**, or **Not configured**. |
| **Policy Hygiene** | Report-only policies with no enforced equivalent; enabled/report-only policies with no user/group/role or app assignments; policies not modified in `-StalePolicyDays`; references to unknown users, groups or role templates. |
| **Exclusions** | Non-break-glass admins excluded from an MFA policy they would otherwise match; unconditional block policies covering All users / All apps with no exclusions, locations or platforms. |
| **Guest Access** | Enabled guest accounts without full enforced MFA coverage. |
| **Sign-in Evidence** | Successful legacy-auth sign-ins (`IMAP4`, `POP3`, `SMTP`, `Authenticated SMTP`, `Other clients`, `Exchange ActiveSync`) in the sign-in window; successful sign-ins whose applied policies were report-only (`reportOnly*` results). |

### Coverage rules (so the numbers are explainable)

- Only **enabled** policies count toward coverage. Report-only and disabled policies never count as protection.
- **Full MFA coverage** requires an enabled policy with the `mfa` grant control that includes the user (directly, via group membership, or via an included role), does not exclude the user (directly, via group or role), targets **All cloud apps**, all platforms, all locations, and covers client app types `all` or both `browser` and `mobileAppsAndDesktopClients`.
- A policy limited by apps, platforms, locations, client app types or exclusions gives **Partial** coverage.
- A full-scope `block` policy gives the state **Blocked** (protected but not via MFA, and listed as uncovered so it can be reviewed).
- MFA coverage percentages are computed over **enabled member** accounts only; guests are reported separately.
- Legacy-auth blocking requires the `block` grant control with `exchangeActiveSync` + `other` (or `all`) client app types, All users and All cloud apps. Any exclusion or scope limit downgrades it to **Partial**.

---

## Findings and remediation

Every check produces a finding with **Status** (Critical / Warning / OK), **Section**, **Check**, **Detail** and **Remediation**. Typical critical findings:

- Legacy authentication only blocked in report-only mode (or not at all)
- Successful legacy authentication sign-ins detected in the sign-in window
- Privileged accounts not covered by enforced MFA, or admins without MFA registration
- No enforced Conditional Access policies at all, or MFA coverage below the warn threshold
- An unconditional block-all policy

Typical warnings: MFA coverage/registration below target, report-only policies without an enforced equivalent, policies with no assignments, stale policies, missing object references, non-break-glass admin exclusions, guests not covered, successful sign-ins matching only report-only policies.

---

## Sample mode

`Run Sample Analysis` (or `-SelfTest`) uses a built-in fictitious Contoso tenant with deliberate gaps: a report-only legacy-auth block, an MFA policy with a deleted-group exclusion, a browser-only partial policy, a stale report-only pilot, a policy with no assignments, an uncovered admin break-glass account, uncovered guests, and successful legacy sign-ins. No sign-in or module is needed for sample mode.

Current sample expectations (also covered by Pester): **73.3%** MFA coverage (11/15), legacy status **Report-only**, **2 critical / 8 warning / 3 OK** findings, **6** uncovered accounts, **4** unregistered members, **3** successful legacy sign-ins.

---

## Outputs

```
Reports/
└── CAGapReport_<Tenant>_<yyyyMMdd-HHmmss>/
    ├── CAGapReport.html     dashboard cards + findings + detail tables (self-contained, offline)
    ├── CAGapReport.md       same content in Markdown
    ├── CAGapFindings.csv    Status, Section, Check, Detail, Remediation
    └── CAGapReport.json     complete report data (Meta, Summary, Findings, Policies, user lists)
```

---

## Tests and validation

```powershell
# Build validation (no window shown)
pwsh -STA -File .\CAGapAnalyzer-GUI.ps1 -ValidateOnly

# Sample analysis + exports, no window
pwsh -STA -File .\CAGapAnalyzer-GUI.ps1 -SelfTest

# Pester tests (pure analysis, policy helpers, exports)
Invoke-Pester ./Tests/CAGapAnalyzer.Tests.ps1 -Output Detailed
```

The Pester suite loads only the function definitions from the script's AST (no window or Graph calls) and covers break-glass detection, policy scope matching, user inclusion/exclusion, sample-tenant metrics, custom thresholds, admin/legacy/block-all edge cases, and all four export formats.

---

## Notes and limitations

- Active directory role assignments are read from `/directoryRoles` (active assignments only). PIM-eligible role assignments are not included, so eligible-only admins may not appear in Admin Protection.
- Group membership is read per group; very large tenants with thousands of groups will take longer to collect.
- Coverage is evaluated at the account level across "All cloud apps"; per-application coverage is not calculated.
- Sign-in collection is capped at 5,000 records in the window; the report records a warning if a section cannot be collected.
- This tool is read-only and does not replace a full design review of Conditional Access policies (e.g. named locations, device compliance state, risk conditions).
