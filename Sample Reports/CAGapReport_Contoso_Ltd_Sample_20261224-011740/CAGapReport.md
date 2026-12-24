# Conditional Access & MFA Gap Report (SAMPLE DATA)

- **Tenant:** Contoso Ltd (Sample) (11111111-2222-3333-4444-555555555555)
- **Generated:** 2026-12-24 01:17:40 (v1.2.0)
- **Thresholds:** MFA good >= 90%, MFA warn >= 60%, stale policy >= 180 days, sign-in window 7 day(s)

## Summary

| Metric | Value |
|---|---|
| TotalUsers | 18 |
| EnabledUsers | 17 |
| EnabledMembers | 15 |
| EnabledGuests | 2 |
| AdminsTotal | 4 |
| AdminsCovered | 3 |
| BreakGlassAdmins | 1 |
| AdminsEligibleOnly | 2 |
| AdminsPimEligible | 2 |
| AdminsPhishingResistant | 1 |
| MfaCoveredUsers | 11 |
| MfaCoveredPercent | 73.3 |
| MfaPartialUsers | 4 |
| MfaUncoveredUsers | 0 |
| MfaBlockedUsers | 0 |
| MfaRegisteredPercent | 73.3 |
| RegistrationAvailable | True |
| UncoveredCount | 6 |
| PoliciesTotal | 13 |
| PoliciesEnabled | 9 |
| PoliciesReportOnly | 3 |
| PoliciesDisabled | 1 |
| LegacyStatus | Report-only |
| LegacyAuthBlocked | False |
| LegacyReportOnly | True |
| LegacySignIns | 3 |
| SecurityDefaultsEnabled | False |
| BaselineTotal | 15 |
| BaselineEnforced | 3 |
| BaselinePartial | 2 |
| BaselineReportOnly | 4 |
| BaselineNotConfigured | 6 |
| NamedLocationsTotal | 2 |
| NamedLocationsTrusted | 1 |
| WorkloadsTotal | 6 |
| WorkloadsEnforced | 1 |
| WorkloadsPartial | 5 |
| WorkloadsReportOnly | 0 |
| WorkloadsNotConfigured | 0 |
| ReportOnlyPoliciesMatched | 2 |
| ReportOnlyMatchedSignIns | 3 |
| FindingsCritical | 3 |
| FindingsWarning | 22 |
| FindingsOk | 4 |
| FindingsTotal | 29 |

## Microsoft Baseline (Recommended Conditional Access Templates)

| Category | Template | Status | Detail | Recommendation |
|---|---|---|---|---|
| Secure foundation | Require multifactor authentication for all users | Report-only | Only report-only: Require MFA for All Users (legacy pilot) | Create an enforced policy targeting All users and All resources with the Require multifactor authentication grant (or Multifactor authentication strength); exclude only break-glass accounts. |
| Secure foundation | Require multifactor authentication for admins | Partial | 3 of 4 admin account(s) covered; not covered: carlos@contoso.com. | Include all admin roles or an admin group in an enforced MFA policy; exclude only dedicated break-glass accounts. |
| Protect administrator | Require phishing-resistant multifactor authentication for administrators | Not configured | No policy requires the built-in Phishing-resistant MFA authentication strength for admins. | Require the built-in Phishing-resistant MFA authentication strength (00000000-0000-0000-0000-000000000004) for admin roles after registering FIDO2 / Windows Hello for Business / certificate-based authentication. |
| Secure foundation | Block legacy authentication | Report-only | Only report-only: Block legacy authentication | Review impact and switch the legacy authentication block policy from report-only to enabled. |
| Secure foundation | Require multifactor authentication for admins accessing Microsoft admin portals | Not configured | No enabled MFA policy targets Microsoft Admin Portals (and no enforced all-users MFA policy covers all apps). | Create an enforced policy targeting the Microsoft Admin Portals cloud app (or All resources) for admin roles, requiring MFA or phishing-resistant MFA. |
| Secure foundation | Require multifactor authentication for Azure management | Not configured | No enabled MFA policy targets the Windows Azure Service Management API (Azure management) app and no enforced all-users all-apps MFA policy exists. | Create an enforced policy targeting All users and the Azure management app (797f4846-ba00-4fd7-ba43-dac1f8f63013) requiring MFA. |
| Secure foundation | Securing security info registration | Enforced | Enforced by: Protect security info registration | Create an enforced policy targeting the user action Register security information (urn:user:registersecurityinfo) for All users, excluding guests and break-glass accounts, requiring MFA (typically outside trusted locations). |
| Secure foundation | Require compliant device | Not configured | No enabled policy requires a compliant or Microsoft Entra hybrid joined device for all users and all cloud apps. | Create an enforced policy targeting All users and All resources requiring a compliant or Microsoft Entra hybrid joined device (consider piloting first). |
| Secure foundation | Require compliant or Microsoft Entra hybrid joined device or multifactor authentication for all users | Not configured | No enabled policy offers the compliant/hybrid-joined device OR MFA choice for all users and all cloud apps. | Create an enforced policy targeting All users and All resources requiring compliant device OR Microsoft Entra hybrid joined device OR multifactor authentication (operator OR). |
| Zero Trust | Require multifactor authentication for guest access | Report-only | Only report-only: Require MFA for All Users (legacy pilot) | Enable the guest MFA policy after reviewing impact. |
| Zero Trust | Require multifactor authentication for risky sign-ins | Enforced | Enforced by: Require MFA for risky sign-ins | Requires Microsoft Entra ID P2. Create an enforced policy targeting All users and All cloud apps with sign-in risk Medium/High, requiring MFA (or blocking access for High). |
| Zero Trust | Require password change for high-risk users | Report-only | Only report-only: Require password change for high-risk users | Requires Microsoft Entra ID P2. Create an enforced policy targeting All users and All cloud apps with user risk High, requiring a secure password change (or block access). |
| Zero Trust | Block access for unknown or unsupported device platform | Enforced | Enforced by: Block unsupported device platforms | Create an enforced policy targeting All users and All cloud apps, with Device platforms Include All and Exclude the supported platforms (Android, iOS, Windows, macOS), Grant Block access. |
| Zero Trust | Require approved client apps or app protection policies | Not configured | No policy requires an approved client app or app protection policy. | Create an enforced policy for mobile platforms (Android/iOS) requiring approved client apps or app protection policies (Intune MAM). |
| Protect administrator | Require compliant or Microsoft Entra hybrid joined device for administrators | Partial | 2 of 4 admin account(s) covered; not covered: priya@contoso.com, carlos@contoso.com. | Extend the compliant/hybrid joined device policy to all admin roles. |

## Workload Coverage Matrix

| Workload | AppIds | EnforcedPolicies | ReportOnlyPolicies | CoveredMembers | TotalMembers | CoveragePercent | Status |
|---|---|---|---|---|---|---|---|
| Exchange Online | 00000002-0000-0ff1-ce00-000000000000 | Require MFA for All Staff, Require MFA and compliant device for admins, Draft policy - no assignments, Require MFA for Exchange Online | Require MFA for All Users (legacy pilot) | 15 | 15 | 100 | Enforced |
| SharePoint Online / OneDrive | 00000003-0000-0ff1-ce00-000000000000 | Require MFA for All Staff, Require MFA and compliant device for admins, Draft policy - no assignments | Require MFA for All Users (legacy pilot) | 11 | 15 | 73.3 | Partial |
| Microsoft Teams | cc15fd57-2c6c-4117-a88c-83b1d56b4bbe, 1fec8e78-bce4-4aaf-ab1b-5451cc387264 | Require MFA for All Staff, Require MFA and compliant device for admins, Draft policy - no assignments | Require MFA for All Users (legacy pilot) | 11 | 15 | 73.3 | Partial |
| Azure management | 797f4846-ba00-4fd7-ba43-dac1f8f63013 | Require MFA for All Staff, Require MFA and compliant device for admins, Draft policy - no assignments | Require MFA for All Users (legacy pilot) | 11 | 15 | 73.3 | Partial |
| Microsoft Admin Portals | c44b4083-3bb0-49c1-b47d-974e53cbdf3c, MicrosoftAdminPortals, 497effe9-df71-4043-a8bb-14cf78c4b63b, 00000006-0000-0ff1-ce00-000000000000, 80ccca67-54bd-44ab-8625-4b79c4dc7775 | Require MFA for All Staff, Require MFA and compliant device for admins, Draft policy - no assignments | Require MFA for All Users (legacy pilot) | 11 | 15 | 73.3 | Partial |
| Microsoft Graph | 00000003-0000-0000-c000-000000000000 | Require MFA for All Staff, Require MFA and compliant device for admins, Draft policy - no assignments | Require MFA for All Users (legacy pilot) | 11 | 15 | 73.3 | Partial |

## Report-only Impact Estimate

| Policy | MatchedSignIns | Users | UserBreakdown | Apps | AppBreakdown |
|---|---|---|---|---|---|
| Block legacy authentication | 1 | 1 | ava@contoso.com (1) | 1 | Office 365 Exchange Online (1) |
| Require MFA for All Users (legacy pilot) | 2 | 2 | noah@contoso.com (1), sophie@contoso.com (1) | 2 | Microsoft Teams (1), SharePoint Online (1) |
| Require password change for high-risk users | 0 | 0 | (none) | 0 | (none) |

## Findings & Remediation

| Status | Section | Check | Detail | Remediation |
|---|---|---|---|---|
| Warning | MFA Coverage | Enforced MFA coverage below target | 11 of 15 enabled member account(s) are covered by an enforced MFA policy (73.3%). 4 have only partial coverage, 0 are not covered at all. | Extend enforced MFA policies to the uncovered accounts (target 90%+). |
| Warning | MFA Registration | MFA registration below target | 11 of 15 enabled member account(s) are registered for MFA (73.3%). 4 account(s) are not registered. | Run a registration campaign and require MFA registration via Conditional Access so uncovered users cannot sign in without registering. |
| Critical | Admin Protection | Privileged accounts not covered by enforced MFA | 1 of 4 non-break-glass admin account(s) are not fully covered: carlos@contoso.com (PIM eligible) (Partial). Scope: 2 active, 2 PIM eligible-only. Break-glass account(s) excluded from this count: breakglass@contoso.com. | Include all admin roles or an admin group in an enforced MFA + compliant device policy; exclude only dedicated break-glass accounts. PIM eligible admins must also be covered so role activation cannot bypass MFA. |
| OK | Admin Protection | PIM eligible role assignments | 2 PIM eligible role assignment(s): priya@contoso.com (PIM eligible) -> User Administrator; carlos@contoso.com (PIM eligible) -> Exchange Administrator. Eligible admins are included in the admin coverage and registration checks. | Review PIM eligible assignments regularly and apply MFA / phishing-resistant MFA to admin roles. |
| OK | Admin Protection | Admin MFA registration | All 4 non-break-glass admin account(s) are MFA registered (2 active, 2 PIM eligible-only). | Maintain registration before granting privileged roles. |
| Warning | Admin Protection | Admins without phishing-resistant MFA method | 3 of 4 non-break-glass admin(s) have no phishing-resistant method registered: john@contoso.com, priya@contoso.com (PIM eligible), carlos@contoso.com (PIM eligible). | Register FIDO2 security keys, Windows Hello for Business, certificate-based authentication or passkeys for these admins before enforcing the phishing-resistant MFA template. |
| Critical | Legacy Authentication | Legacy authentication only blocked in report-only mode | Report-only policy: Block legacy authentication. Legacy protocols are still allowed. | Switch the legacy authentication block policy from report-only to enabled after reviewing impact. |
| Warning | Policy Hygiene | Report-only policies without an enforced equivalent | Report-only: Block legacy authentication, Require MFA for All Users (legacy pilot), Require password change for high-risk users. | Review impact and enable the report-only policies, or retire them if superseded. |
| Warning | Policy Hygiene | Policies with no assignments | Ineffective policies: Draft policy - no assignments. | Assign users/groups and cloud apps to these policies, or disable and delete them. |
| Warning | Policy Hygiene | Stale policies not reviewed recently | Not modified in 180+ days: Require MFA for All Users (legacy pilot) (2025-11-19). | Review these policies against current business requirements and remove obsolete ones. |
| Warning | Policy Hygiene | Policies reference missing objects | 'Require MFA for All Staff' references unknown group g-deleted-contractors | Open each policy in the Entra admin center and replace or remove the deleted objects. |
| OK | Exclusions | Admin exclusions in MFA policies | No non-break-glass admin account is excluded from an MFA policy it would otherwise match. | Keep exclusions limited to dedicated break-glass accounts. |
| Warning | Guest Access | Guests not covered by enforced MFA | 2 of 2 enabled guest account(s) lack full enforced MFA coverage: guest@fabrikam.com, guest2@fabrikam.com. | Include guests in an enforced MFA policy (All users or a guest-targeted policy). |
| Critical | Sign-in Evidence | Successful legacy authentication sign-ins detected | 3 successful legacy sign-in(s) from 3 account(s) in the last 7 day(s): ava@contoso.com, liam@contoso.com, tom@contoso.com. | Enable an enforced legacy authentication block policy and reset credentials for affected accounts. |
| Warning | Sign-in Evidence | Successful sign-ins matched report-only policies | In the last 7 day(s): 'Require MFA for All Users (legacy pilot)' matched 2 user(s) (2 successful sign-in(s); users: noah@contoso.com (1), sophie@contoso.com (1); apps: Microsoft Teams (1), SharePoint Online (1)); 'Block legacy authentication' matched 1 user(s) (1 successful sign-in(s); users: ava@contoso.com (1); apps: Office 365 Exchange Online (1)). | Review the impact and enable these policies, or confirm they are intentionally report-only. |
| Warning | Microsoft Baseline | Require multifactor authentication for all users | [Report-only] Only report-only: Require MFA for All Users (legacy pilot) | Create an enforced policy targeting All users and All resources with the Require multifactor authentication grant (or Multifactor authentication strength); exclude only break-glass accounts. |
| Warning | Microsoft Baseline | Require multifactor authentication for admins | [Partial] 3 of 4 admin account(s) covered; not covered: carlos@contoso.com. | Include all admin roles or an admin group in an enforced MFA policy; exclude only dedicated break-glass accounts. |
| Warning | Microsoft Baseline | Require phishing-resistant multifactor authentication for administrators | [Not configured] No policy requires the built-in Phishing-resistant MFA authentication strength for admins. | Require the built-in Phishing-resistant MFA authentication strength (00000000-0000-0000-0000-000000000004) for admin roles after registering FIDO2 / Windows Hello for Business / certificate-based authentication. |
| Warning | Microsoft Baseline | Block legacy authentication | [Report-only] Only report-only: Block legacy authentication | Review impact and switch the legacy authentication block policy from report-only to enabled. |
| Warning | Microsoft Baseline | Require multifactor authentication for admins accessing Microsoft admin portals | [Not configured] No enabled MFA policy targets Microsoft Admin Portals (and no enforced all-users MFA policy covers all apps). | Create an enforced policy targeting the Microsoft Admin Portals cloud app (or All resources) for admin roles, requiring MFA or phishing-resistant MFA. |
| Warning | Microsoft Baseline | Require multifactor authentication for Azure management | [Not configured] No enabled MFA policy targets the Windows Azure Service Management API (Azure management) app and no enforced all-users all-apps MFA policy exists. | Create an enforced policy targeting All users and the Azure management app (797f4846-ba00-4fd7-ba43-dac1f8f63013) requiring MFA. |
| Warning | Microsoft Baseline | Require compliant device | [Not configured] No enabled policy requires a compliant or Microsoft Entra hybrid joined device for all users and all cloud apps. | Create an enforced policy targeting All users and All resources requiring a compliant or Microsoft Entra hybrid joined device (consider piloting first). |
| Warning | Microsoft Baseline | Require compliant or Microsoft Entra hybrid joined device or multifactor authentication for all users | [Not configured] No enabled policy offers the compliant/hybrid-joined device OR MFA choice for all users and all cloud apps. | Create an enforced policy targeting All users and All resources requiring compliant device OR Microsoft Entra hybrid joined device OR multifactor authentication (operator OR). |
| Warning | Microsoft Baseline | Require multifactor authentication for guest access | [Report-only] Only report-only: Require MFA for All Users (legacy pilot) | Enable the guest MFA policy after reviewing impact. |
| Warning | Microsoft Baseline | Require password change for high-risk users | [Report-only] Only report-only: Require password change for high-risk users | Requires Microsoft Entra ID P2. Create an enforced policy targeting All users and All cloud apps with user risk High, requiring a secure password change (or block access). |
| Warning | Microsoft Baseline | Require approved client apps or app protection policies | [Not configured] No policy requires an approved client app or app protection policy. | Create an enforced policy for mobile platforms (Android/iOS) requiring approved client apps or app protection policies (Intune MAM). |
| Warning | Microsoft Baseline | Require compliant or Microsoft Entra hybrid joined device for administrators | [Partial] 2 of 4 admin account(s) covered; not covered: priya@contoso.com, carlos@contoso.com. | Extend the compliant/hybrid joined device policy to all admin roles. |
| OK | Named Locations | Named locations and trusted exclusions | 2 named location(s): Corporate Offices [IP, trusted] 198.51.100.0/24, 203.0.113.0/24; High Risk Countries [Country] Countries: CN, RU. Policies excluding trusted locations (AllTrusted or trusted named locations): Require MFA outside trusted locations, Protect security info registration. | Review named locations and policies that exclude AllTrusted or trusted named locations so partial coverage results are explainable and intentional. |
| Warning | Workload Coverage | Workloads without full enforced MFA coverage | 5 of 6 tracked workload(s) are not fully covered by an enforced MFA policy: SharePoint Online / OneDrive (11/15 covered, 73.3%); Microsoft Teams (11/15 covered, 73.3%); Azure management (11/15 covered, 73.3%); Microsoft Admin Portals (11/15 covered, 73.3%); Microsoft Graph (11/15 covered, 73.3%). | Add or extend enforced MFA policies to cover each workload (or an all-cloud-apps policy) for all enabled members. |

## Privileged Accounts (active + PIM eligible)

| DisplayName | UserPrincipalName | Assignment | Roles | Coverage | MfaRegistered | PhishingResistant |
|---|---|---|---|---|---|---|
| Break Glass Admin | breakglass@contoso.com | Active | Global Administrator | Partial | Yes | Yes |
| Carlos Mendes | carlos@contoso.com | PIM eligible | Exchange Administrator (eligible) | Partial | Yes | No |
| Jane Doe | jane@contoso.com | Active | Global Administrator | Full | Yes | Yes |
| John Smith | john@contoso.com | Active | Exchange Administrator | Full | Yes | No |
| Priya Nair | priya@contoso.com | PIM eligible | User Administrator (eligible) | Full | Yes | No |

## Named Locations and Trusted Exclusions

| DisplayName | Type | Trusted | Details | ReferencedBy |
|---|---|---|---|---|
| Corporate Offices | IP | Yes | 198.51.100.0/24, 203.0.113.0/24 | (none) |
| High Risk Countries | Country | No | Countries: CN, RU | (none) |

## Uncovered Accounts

| DisplayName | UserPrincipalName | Type | IsAdmin | Roles | Coverage | Reason |
|---|---|---|---|---|---|---|
| Break Glass Admin | breakglass@contoso.com | Member | Yes | Global Administrator | Partial | Only partial coverage from: Require MFA for browser access - all users, Require MFA outside trusted locations, Require MFA for risky sign-ins, Require MFA for Exchange Online (limited by client apps, platforms, locations, applications or exclusions). |
| Carlos Mendes | carlos@contoso.com | Member | Yes | Exchange Administrator | Partial | Only partial coverage from: Require MFA for browser access - all users, Require MFA outside trusted locations, Protect security info registration, Require MFA for risky sign-ins, Require MFA for Exchange Online (limited by client apps, platforms, locations, applications or exclusions). |
| Guest Two | guest2@fabrikam.com | Guest | No |  | Partial | Only partial coverage from: Require MFA for browser access - all users, Require MFA outside trusted locations, Protect security info registration, Require MFA for risky sign-ins, Require MFA for Exchange Online (limited by client apps, platforms, locations, applications or exclusions). |
| Guest User | guest@fabrikam.com | Guest | No |  | Partial | Only partial coverage from: Require MFA for browser access - all users, Require MFA outside trusted locations, Protect security info registration, Require MFA for risky sign-ins, Require MFA for Exchange Online (limited by client apps, platforms, locations, applications or exclusions). |
| Noah Wilson | noah@contoso.com | Member | No |  | Partial | Only partial coverage from: Require MFA for browser access - all users, Require MFA outside trusted locations, Protect security info registration, Require MFA for risky sign-ins, Require MFA for Exchange Online (limited by client apps, platforms, locations, applications or exclusions). |
| Oliver Davis | oliver@contoso.com | Member | No |  | Partial | Only partial coverage from: Require MFA for browser access - all users, Require MFA outside trusted locations, Protect security info registration, Require MFA for risky sign-ins, Require MFA for Exchange Online (limited by client apps, platforms, locations, applications or exclusions). |

## MFA Not Registered

| DisplayName | UserPrincipalName | IsAdmin |
|---|---|---|
| Grace Liu | grace@contoso.com | No |
| Liam O'Brien | liam@contoso.com | No |
| Oliver Davis | oliver@contoso.com | No |
| Tom Becker | tom@contoso.com | No |

## Conditional Access Policies

| DisplayName | State | IncludedUsers | ExcludedUsers | IncludedApps | Locations | ClientAppTypes | GrantControls | Modified | Notes |
|---|---|---|---|---|---|---|---|---|---|
| Require MFA for All Staff | Enabled | All Staff | 1 user(s), g-deleted-contractors (missing) | All cloud apps | Include: All; Exclude: (none) | all | mfa | 2026-11-09 | Missing group ref |
| Require MFA and compliant device for admins | Enabled | IT Admins | 1 user(s) | All cloud apps | Include: All; Exclude: (none) | all | mfa AND compliantDevice | 2026-12-04 |  |
| Block legacy authentication | Report-only | All users | (none) | All cloud apps | Include: All; Exclude: (none) | exchangeActiveSync, other | block | 2026-10-25 |  |
| Require MFA for browser access - all users | Enabled | All users | (none) | All cloud apps | Include: All; Exclude: (none) | browser | mfa | 2026-09-25 |  |
| Require MFA outside trusted locations | Enabled | All users | (none) | All cloud apps | Include: All; Exclude: All trusted locations [Corporate Offices] | all | mfa | 2026-08-26 | Excludes trusted locations (AllTrusted) |
| Require MFA for All Users (legacy pilot) | Report-only | All users | (none) | All cloud apps | Include: All; Exclude: (none) | all | mfa | 2025-11-19 | Stale |
| Finance MFA pilot | Disabled | All Staff | (none) | All cloud apps | Include: All; Exclude: (none) | all | mfa | 2025-08-11 | Disabled |
| Draft policy - no assignments | Enabled | (none) | (none) | All cloud apps | Include: All; Exclude: (none) | all | mfa | 2026-12-09 | No assignments |
| Protect security info registration | Enabled | All users | 1 user(s) | User action: Register security information | Include: All; Exclude: All trusted locations [Corporate Offices] | all | mfa | 2026-11-24 | Excludes trusted locations (AllTrusted) |
| Block unsupported device platforms | Enabled | All users | (none) | All cloud apps | Include: All; Exclude: (none) | all | block | 2026-11-29 |  |
| Require MFA for risky sign-ins | Enabled | All users | (none) | All cloud apps | Include: All; Exclude: (none) | all | mfa | 2026-11-14 |  |
| Require password change for high-risk users | Report-only | All users | (none) | All cloud apps | Include: All; Exclude: (none) | all | passwordChange | 2026-11-04 |  |
| Require MFA for Exchange Online | Enabled | All users | (none) | 1 app(s) | Include: All; Exclude: (none) | all | mfa | 2026-11-19 |  |

## Successful Legacy Authentication Sign-ins (last 7 day(s))

| UserPrincipalName | App | ClientApp | Time | IPAddress |
|---|---|---|---|---|
| tom@contoso.com | Office 365 Exchange Online | IMAP4 | 2026-12-23T01:17:39.8463848+00:00 | 203.0.113.10 |
| liam@contoso.com | Office 365 Exchange Online | POP3 | 2026-12-22T01:17:39.8463848+00:00 | 198.51.100.24 |
| ava@contoso.com | Office 365 Exchange Online | IMAP4 | 2026-12-22T01:17:39.8463848+00:00 | 192.0.2.55 |


