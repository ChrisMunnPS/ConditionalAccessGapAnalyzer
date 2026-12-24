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
- Are **Exchange Online, SharePoint/OneDrive, Teams, Azure management, Microsoft Admin Portals and Microsoft Graph** each covered by enforced MFA — not just "All cloud apps"?
- Which **named locations / trusted locations** explain partial coverage, and which policies exclude `AllTrusted` or trusted named locations?
- What would enforcing each **report-only** policy have affected? (successful sign-ins, users and apps that matched it)
- What **changed since the previous report** (new, resolved, changed and unchanged findings)?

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
- **PIM eligible admins** come from `/roleManagement/directory/roleEligibilityScheduleInstances` and require Entra ID P2 (plus `RoleManagement.Read.Directory`). If unavailable, a warning is recorded and active roles are still checked.
- **Named locations** come from `/identity/conditionalAccess/namedLocations` and use `Policy.Read.All`. If unavailable, a warning is recorded and policy location IDs are shown as unresolved.

### Unattended / scheduled runs (app-only)

For scheduled tasks, Azure Automation or CI, run with app-only authentication. The same read permissions are needed as **Application** permissions (plus `Reports.Read.All` for authentication-method registration details) and admin consent must be granted:

`Policy.Read.All` · `User.Read.All` · `Group.Read.All` · `Directory.Read.All` · `RoleManagement.Read.Directory` · `AuditLog.Read.All` · `Reports.Read.All`

```powershell
# Certificate (thumbprint in CurrentUser\My or LocalMachine\My)
pwsh -STA -File .\CAGapAnalyzer-GUI.ps1 -Unattended -TenantId <tenant-id> -ClientId <app-id> -CertificateThumbprint <thumbprint> -OutputDirectory D:\Reports

# Client secret from the CAGAP_CLIENT_SECRET environment variable (avoid putting secrets on the command line)
$env:CAGAP_CLIENT_SECRET = '<secret>'
pwsh -STA -File .\CAGapAnalyzer-GUI.ps1 -Unattended -TenantId <tenant-id> -ClientId <app-id> -OutputDirectory D:\Reports

# Optional Teams incoming webhook summary (also read from CAGAP_TEAMS_WEBHOOK)
pwsh -STA -File .\CAGapAnalyzer-GUI.ps1 -Unattended -TenantId <tenant-id> -ClientId <app-id> -CertificateThumbprint <thumbprint> -TeamsWebhookUrl 'https://...'
```

Unattended mode is read-only: it connects app-only, collects the same data, writes the same exports (plus drift against the latest matching report in the output folder), prints findings to the host and exits with a non-zero code on failure. No webhook is posted unless a URL is supplied. The interactive GUI remains delegated and interactive by default.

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
| `-OutputDirectory <path>` | Folder where exported reports are written. Defaults to `.\Reports` next to the script. Can also be changed in the window. Also used to find the previous report for drift comparison. |
| `-ValidateOnly` | Loads the XAML, binds controls, opens the worker runspace, verifies the injected functions and exits without showing the window. |
| `-SelfTest` | Runs the built-in sample analysis and writes HTML/Markdown/CSV/JSON/remediation-plan exports without opening the window (no sign-in), including drift against the latest sample report in `-OutputDirectory`. |
| `-Unattended` | Runs headless with app-only authentication for scheduled tasks / Azure Automation. Requires `-TenantId`, `-ClientId` and either `-CertificateThumbprint` or `-ClientSecret` / `CAGAP_CLIENT_SECRET`. |
| `-MfaGoodPercent`, `-MfaWarnPercent`, `-StalePolicyDays`, `-SignInDays` | Default thresholds for unattended runs (same meaning as the GUI threshold boxes). |

### Using the window

1. **Connect to Graph** (optionally enter a Tenant ID or domain first). The header shows the signed-in operator and tenant.
2. Tune the **thresholds** if needed: MFA good %, MFA warn %, stale policy days, sign-in window days.
3. Select **Run Analysis** to collect live data and analyse it. **Run Sample Analysis** runs the same analysis against built-in fictitious data with no tenant connection.
4. Review the dashboard cards and tabs: **Findings & Remediation** (with status, section and "Baseline not enforced only" filters), **Microsoft Baseline**, **Workload Coverage**, **Report-only Impact**, **Named Locations**, **Drift**, **Privileged Accounts**, **Uncovered Accounts**, **MFA Not Registered**, **Policies**, **Legacy Sign-ins**, **Log**.
5. Select **Export Report** to write `CAGapReport.html`, `CAGapReport.md`, `CAGapFindings.csv`, `CAGapReport.json` and `CAGapRemediationPlan.md` into a timestamped folder under the output folder (Explorer opens automatically).

Everything is read-only; the tool never changes Conditional Access policies, users or roles. Graph collection retries throttled/transient responses using `Retry-After` (or capped exponential backoff) and adds a small delay between per-group membership calls.

---

## What is analysed

| Section | Checks |
|---|---|
| **MFA Coverage** | Enabled member accounts covered by an **enabled** policy with the `mfa` grant control or an authentication strength for all apps, platforms, locations and browser + modern-auth client types. Reports Full / Partial / None coverage against the good/warn thresholds. |
| **MFA Registration** | Enabled member accounts registered for MFA (from Graph registration details), compared to the same thresholds. |
| **Admin Protection** | Enabled users holding active directory roles **or PIM eligible role assignments** (users and role-assignable groups). Non-break-glass admins must be fully covered by an enforced MFA policy and MFA registered (Critical if not). Also checks that each admin has a **phishing-resistant method registered** (FIDO2, Windows Hello for Business, certificate-based authentication, passkey) and warns when one is missing. Break-glass accounts (`breakglass`, `emergency`, `break-fix` in name or UPN) are reported separately and not counted as failures. A **Privileged Accounts** table lists assignment type (Active / PIM eligible / both), roles, MFA coverage, MFA registration and phishing-resistant registration. |
| **Legacy Authentication** | An enforced policy that blocks `exchangeActiveSync` + `other` (or `all`) client apps for All users / All apps. Status is **Enforced**, **Partial** (exclusions or scope limits), **Report-only**, or **Not configured**. |
| **Policy Hygiene** | Report-only policies with no enforced equivalent; enabled/report-only policies with no user/group/role or app assignments; policies not modified in `-StalePolicyDays`; references to unknown users, groups or role templates. |
| **Exclusions** | Non-break-glass admins excluded from an MFA policy they would otherwise match; unconditional block policies covering All users / All apps with no exclusions, locations or platforms. |
| **Guest Access** | Enabled guest accounts without full enforced MFA coverage. |
| **Sign-in Evidence** | Successful legacy-auth sign-ins (`IMAP4`, `POP3`, `SMTP`, `Authenticated SMTP`, `Other clients`, `Exchange ActiveSync`) in the sign-in window; successful sign-ins whose applied policies were report-only (`reportOnly*` results), with an impact estimate per report-only policy (matched sign-ins, users, apps and breakdowns). |
| **Microsoft Baseline** | Status (`Enforced` / `Partial` / `Report-only` / `Not configured`) of Microsoft's recommended Conditional Access policy templates. Every template that is not enforced adds a warning finding with remediation and is shown in the **Microsoft Baseline** tab and exported tables. |
| **Named Locations** | Lists named locations (`ipNamedLocation` CIDR/IP ranges, `countryNamedLocation` countries) with their trusted flag and the policies referencing them; highlights policies excluding `AllTrusted` or trusted named locations in the policy inventory notes and locations text. |
| **Workload Coverage** | Per-workload full-scope enforced MFA coverage for enabled members: **Exchange Online**, **SharePoint Online / OneDrive**, **Microsoft Teams**, **Azure management**, **Microsoft Admin Portals** and **Microsoft Graph** (satisfied by an all-cloud-apps MFA policy or a full-scope policy targeting the workload app ID). Warns for any workload not fully enforced. |
| **Drift** | Compares findings with the latest previous `CAGapReport.json` for the same tenant and mode in the output folder: new, resolved, changed (status differs) and unchanged findings, plus the MFA coverage percentage delta. Shown in the **Drift** tab and HTML/Markdown exports. |

### Microsoft Conditional Access baseline

The tool maps the tenant's enabled and report-only policies against Microsoft's recommended Conditional Access templates (Microsoft Entra **Conditional Access policy templates** — Secure foundation, Zero Trust and Protect administrator) and reports what is **missing**, not just what exists:

| # | Template | Category | What counts as enforced |
|---|---|---|---|
| 1 | Require multifactor authentication for all users | Secure foundation | Enabled MFA (or authentication strength) policy for All users and full scope (all apps, platforms, locations, client apps `all` or browser + modern auth), with no exclusions (partial if exclusions/scope limits exist) |
| 2 | Require multifactor authentication for admins | Secure foundation | Every non-break-glass privileged account is fully covered by an enabled MFA policy |
| 3 | Require phishing-resistant multifactor authentication for administrators | Protect administrator | Enabled policy for admin roles using the built-in **Phishing-resistant MFA** authentication strength (`00000000-0000-0000-0000-000000000004`), covering all admins |
| 4 | Block legacy authentication | Secure foundation | Enabled block policy for All users, All apps, client apps `exchangeActiveSync` + `other` (or `all`), no exclusions |
| 5 | Require multifactor authentication for admins accessing Microsoft admin portals | Secure foundation | Enabled MFA policy targeting Microsoft Admin Portals for admins; also satisfied by an enforced all-users all-apps MFA policy |
| 6 | Require multifactor authentication for Azure management | Secure foundation | Enabled MFA policy targeting the Windows Azure Service Management API (`797f4846-ba00-4fd7-ba43-dac1f8f63013`); also satisfied by an enforced all-users all-apps MFA policy |
| 7 | Securing security info registration | Secure foundation | Enabled MFA policy targeting the user action `urn:user:registersecurityinfo` |
| 8 | Require compliant device | Secure foundation | Enabled compliant / hybrid-joined device policy for All users and full scope |
| 9 | Require compliant or Microsoft Entra hybrid joined device or multifactor authentication for all users | Secure foundation | Enabled policy with compliant/hybrid-joined **or** MFA grant for All users and full scope |
| 10 | Require multifactor authentication for guest access | Zero Trust | Every enabled guest account is fully covered by an enabled MFA policy |
| 11 | Require multifactor authentication for risky sign-ins | Zero Trust | Enabled policy with sign-in risk conditions (requires Entra ID P2) |
| 12 | Require password change for high-risk users | Zero Trust | Enabled policy with user risk conditions and `passwordChange` grant (requires Entra ID P2) |
| 13 | Block access for unknown or unsupported device platform | Zero Trust | Enabled block policy filtered on device platform for All users / All apps / all client apps |
| 14 | Require approved client apps or app protection policies | Zero Trust | Enabled policy requiring `approvedApplication` or `compliantApplication` |
| 15 | Require compliant or Microsoft Entra hybrid joined device for administrators | Protect administrator | Every non-break-glass admin is covered by an enabled compliant/hybrid-joined device policy |

Notes:

- Built-in authentication strengths are recognised as MFA, so a policy using the **Multifactor authentication** strength counts toward MFA coverage just like the `mfa` grant control.
- User-action policies (e.g. Register security information) and risk-conditioned policies never count as full-scope MFA coverage for all sign-ins.
- If **no** Conditional Access policies exist, the tool also reads the tenant's **Security Defaults** state (`/policies/identitySecurityDefaultsEnforcementPolicy`). With Security Defaults enabled, the missing-policy finding is a Warning rather than Critical and a separate note explains that the baseline statuses reflect CA policy configuration only.
- The sample tenant deliberately satisfies 3 templates, is partial on 2 (admin MFA and admin device) and leaves the other 10 as report-only or not configured.
- The sample tenant has two PIM eligible-only admins (one covered by an enforced MFA policy, one not) and only one of four admins with a phishing-resistant method registered, so the PIM and phishing-resistant checks are demonstrated.

### PIM eligible admins

Active role holders come from `/directoryRoles/{id}/members`. PIM eligible assignments come from `/roleManagement/directory/roleEligibilityScheduleInstances` and include group principals (their members are expanded using the group membership already collected). Eligible users are included in:

- admin coverage and MFA registration checks (marked `(PIM eligible)` in finding details),
- policy matching when a policy includes the role template,
- the **Privileged Accounts** table, HTML/Markdown exports and JSON (`Admins` array).

If the PIM endpoint is unavailable (for example, no Entra ID P2 licence or missing `RoleManagement.Read.Directory`), collection records a warning and the rest of the analysis continues with active roles only.

### Phishing-resistant MFA registration

`/reports/authenticationMethods/userRegistrationDetails` also returns `methodsRegistered`. A method is treated as phishing-resistant when it matches FIDO2, Windows Hello for Business, certificate-based authentication (`x509Certificate`), passkey variants (`passKeyDeviceBound`, `passKeySynced`, `passKeyDeviceBoundWindowsHello`, etc.) or macOS Secure Enclave. Every non-break-glass admin without one produces a Warning finding, and the **Privileged Accounts** table shows `Yes` / `No` / `Unknown`.

### Coverage rules (so the numbers are explainable)

- Only **enabled** policies count toward coverage. Report-only and disabled policies never count as protection.
- **Full MFA coverage** requires an enabled policy with the `mfa` grant control or an authentication strength that includes the user (directly, via group membership, or via an included role), does not exclude the user (directly, via group or role), targets **All cloud apps**, all platforms, all locations, covers client app types `all` or both `browser` and `mobileAppsAndDesktopClients`, and is not limited to a user action or a risk condition.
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

Typical warnings: MFA coverage/registration below target, report-only policies without an enforced equivalent, policies with no assignments, stale policies, missing object references, non-break-glass admin exclusions, guests not covered, successful sign-ins matching only report-only policies, workloads not fully covered by enforced MFA (under **Workload Coverage**), and any Microsoft baseline template that is Partial, Report-only or Not configured (under **Microsoft Baseline**).

### Report-only impact estimate

For every report-only policy with a matching `displayName`, the tool counts successful sign-ins in the window whose `appliedConditionalAccessPolicies` included a `reportOnly*` result for it. The **Report-only Impact** tab and exported table show matched sign-ins, distinct users and apps with counts (e.g. `noah@contoso.com (1)`), and the report-only findings include the same breakdown to help prioritise enforcement.

### Drift / comparison mode

When an analysis runs, the tool looks in the output folder for the newest `CAGapReport_*` folder containing a `CAGapReport.json` with the same tenant ID and sample/live mode. Findings are keyed by `Section|Check` and classified as **New**, **Resolved**, **Changed** (status changed) or **Unchanged**. The **Drift** tab, HTML/Markdown exports and the dashboard Findings card show the counts; JSON includes the `Drift` object. The first run in an empty folder simply reports no previous report. Drift compares analysis runs, so export after the analysis you want to compare (each exported folder contains its JSON).

### Remediation plan

Every export also writes `CAGapRemediationPlan.md`: baseline template gaps grouped by status (Not configured / Partial / Report-only) with priority (P1–P3), owner and action, followed by open findings grouped by section with priority, owner, detail and remediation. It is intended for ticketing or handing work to the identity, messaging, collaboration or security operations teams.

---

## Sample mode

`Run Sample Analysis` (or `-SelfTest`) uses a built-in fictitious Contoso tenant with deliberate gaps: a report-only legacy-auth block, an MFA policy with a deleted-group exclusion, a browser-only partial policy, a stale report-only pilot, a policy with no assignments, an uncovered admin break-glass account, uncovered guests, successful legacy sign-ins, two PIM eligible-only admins (one not covered by enforced MFA) and admins without phishing-resistant methods. It also contains policies that satisfy three Microsoft baseline templates, are partial on two and leave the remaining ten report-only or not configured. No sign-in or module is needed for sample mode.

Current sample expectations (also covered by Pester): **73.3%** MFA coverage (11/15), legacy status **Report-only**, **3 critical / 22 warning / 4 OK** findings of 29 (the extra warnings include the non-enforced Microsoft baseline templates and workloads without enforced coverage), Microsoft baseline **3 enforced / 2 partial / 4 report-only / 6 not configured** of 15, admins **3 of 4 covered** (2 PIM eligible-only), **1 of 4** admins with phishing-resistant registration, **6** uncovered accounts, **4** unregistered members, **3** successful legacy sign-ins, **13** CA policies (including an Exchange Online MFA policy), **2** named locations (1 trusted), workload matrix **1 enforced / 6** (Exchange Online), and report-only impact **2 policies matched across 3 successful sign-ins** (legacy pilot: 2 sign-ins, 2 users, 2 apps; legacy block: 1 sign-in).

---

## Outputs

```
Reports/
└── CAGapReport_<Tenant>_<yyyyMMdd-HHmmss>/
    ├── CAGapReport.html           dashboard cards + Microsoft baseline + workload coverage + report-only impact + findings + drift + privileged accounts + named locations + detail tables (self-contained, offline)
    ├── CAGapReport.md             same content in Markdown
    ├── CAGapFindings.csv          Status, Section, Check, Detail, Remediation
    ├── CAGapReport.json           complete report data (Meta, Summary, Findings, Baseline, Workloads, ReportOnlyImpact, NamedLocations, Admins, Policies, Drift, user lists)
    └── CAGapRemediationPlan.md    grouped remediation plan by baseline template / section with owner and priority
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

The Pester suite (**55 tests**) loads only the function definitions from the script's AST (no window or Graph calls) and covers break-glass detection, phishing-resistant method detection, policy scope matching, user inclusion/exclusion, sample-tenant metrics and baseline/admin results, custom thresholds, PIM eligible admin coverage (including group-eligible and role-targeted policy matching), phishing-resistant registration checks, admin/legacy/block-all edge cases, Security Defaults, authentication strengths, `ConvertTo-CANormalizedPolicy` against realistic Graph JSON, named locations and `AllTrusted` highlighting, workload coverage, report-only impact, retry/throttle helpers, drift comparison and persistence, remediation plan and all export formats, unattended parameters and the Teams webhook payload.

---

## Notes and limitations

- PIM eligible role assignments are read from `/roleManagement/directory/roleEligibilityScheduleInstances` (active eligibility windows only) and require Entra ID P2; eligible groups are expanded using the collected group membership. PIM for Groups membership (member eligibility, not role eligibility) and Azure resource roles (RBAC) are not evaluated.
- Phishing-resistant registration relies on `methodsRegistered` in the Graph registration-details report; if that report is unavailable, admin MFA/registration checks are skipped and the Privileged Accounts table shows `Unknown`.
- Group membership is read per group with a short delay between calls; very large tenants with thousands of groups will take longer to collect. Transient Graph errors and throttling (HTTP 408/429/5xx) are retried up to 5 times using `Retry-After` or capped exponential backoff.
- Coverage is evaluated at the account level across "All cloud apps". The workload matrix checks whether a full-scope enforced MFA policy applies to all apps or to each workload's app ID; it is a coverage indicator, not a per-request evaluation of every app in the tenant.
- Named locations and trusted-location exclusions are surfaced for explainability; `AllTrusted` is treated as a scope limitation (partial coverage), not as protection.
- Report-only impact is estimated from successful sign-ins in the collection window only (capped at 5,000 records) and matches policies by `displayName`; policies without a matching sign-in show zero. Drift compares against the latest exported JSON in the output folder for the same tenant/mode.
- Unattended app-only runs require the corresponding application permissions and admin consent; `Reports.Read.All` is needed for authentication-method registration details. The Teams webhook (if supplied) is outbound only.
- This tool is read-only and does not replace a full design review of Conditional Access policies (e.g. device compliance state, risk conditions, authentication flows).
