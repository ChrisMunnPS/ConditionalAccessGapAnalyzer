# Conditional Access & MFA Remediation Plan (SAMPLE DATA)

- **Tenant:** Contoso Ltd (Sample) (11111111-2222-3333-4444-555555555555)
- **Generated:** 2026-12-24 01:17:40 (v1.2.0)
- **Open items:** 3 critical, 22 warning (4 OK checks excluded)

## Baseline Template Gaps

### Not configured (6)

- [ ] **P1** Require phishing-resistant multifactor authentication for administrators (Protect administrator) - Owner: Identity & Access Management
  - Detail: No policy requires the built-in Phishing-resistant MFA authentication strength for admins.
  - Action: Require the built-in Phishing-resistant MFA authentication strength (00000000-0000-0000-0000-000000000004) for admin roles after registering FIDO2 / Windows Hello for Business / certificate-based authentication.
- [ ] **P1** Require multifactor authentication for admins accessing Microsoft admin portals (Secure foundation) - Owner: Identity & Access Management
  - Detail: No enabled MFA policy targets Microsoft Admin Portals (and no enforced all-users MFA policy covers all apps).
  - Action: Create an enforced policy targeting the Microsoft Admin Portals cloud app (or All resources) for admin roles, requiring MFA or phishing-resistant MFA.
- [ ] **P1** Require multifactor authentication for Azure management (Secure foundation) - Owner: Identity & Access Management
  - Detail: No enabled MFA policy targets the Windows Azure Service Management API (Azure management) app and no enforced all-users all-apps MFA policy exists.
  - Action: Create an enforced policy targeting All users and the Azure management app (797f4846-ba00-4fd7-ba43-dac1f8f63013) requiring MFA.
- [ ] **P1** Require compliant device (Secure foundation) - Owner: Identity & Access Management
  - Detail: No enabled policy requires a compliant or Microsoft Entra hybrid joined device for all users and all cloud apps.
  - Action: Create an enforced policy targeting All users and All resources requiring a compliant or Microsoft Entra hybrid joined device (consider piloting first).
- [ ] **P1** Require compliant or Microsoft Entra hybrid joined device or multifactor authentication for all users (Secure foundation) - Owner: Identity & Access Management
  - Detail: No enabled policy offers the compliant/hybrid-joined device OR MFA choice for all users and all cloud apps.
  - Action: Create an enforced policy targeting All users and All resources requiring compliant device OR Microsoft Entra hybrid joined device OR multifactor authentication (operator OR).
- [ ] **P1** Require approved client apps or app protection policies (Zero Trust) - Owner: Identity & Access Management
  - Detail: No policy requires an approved client app or app protection policy.
  - Action: Create an enforced policy for mobile platforms (Android/iOS) requiring approved client apps or app protection policies (Intune MAM).

### Partial (2)

- [ ] **P2** Require multifactor authentication for admins (Secure foundation) - Owner: Identity & Access Management
  - Detail: 3 of 4 admin account(s) covered; not covered: carlos@contoso.com.
  - Action: Include all admin roles or an admin group in an enforced MFA policy; exclude only dedicated break-glass accounts.
- [ ] **P2** Require compliant or Microsoft Entra hybrid joined device for administrators (Protect administrator) - Owner: Identity & Access Management
  - Detail: 2 of 4 admin account(s) covered; not covered: priya@contoso.com, carlos@contoso.com.
  - Action: Extend the compliant/hybrid joined device policy to all admin roles.

### Report-only (4)

- [ ] **P3** Require multifactor authentication for all users (Secure foundation) - Owner: Identity & Access Management
  - Detail: Only report-only: Require MFA for All Users (legacy pilot)
  - Action: Create an enforced policy targeting All users and All resources with the Require multifactor authentication grant (or Multifactor authentication strength); exclude only break-glass accounts.
- [ ] **P3** Block legacy authentication (Secure foundation) - Owner: Identity & Access Management
  - Detail: Only report-only: Block legacy authentication
  - Action: Review impact and switch the legacy authentication block policy from report-only to enabled.
- [ ] **P3** Require multifactor authentication for guest access (Zero Trust) - Owner: Identity & Access Management
  - Detail: Only report-only: Require MFA for All Users (legacy pilot)
  - Action: Enable the guest MFA policy after reviewing impact.
- [ ] **P3** Require password change for high-risk users (Zero Trust) - Owner: Identity & Access Management
  - Detail: Only report-only: Require password change for high-risk users
  - Action: Requires Microsoft Entra ID P2. Create an enforced policy targeting All users and All cloud apps with user risk High, requiring a secure password change (or block access).

## Findings Grouped by Section

### Admin Protection - Owner: Identity & Access Management

- [ ] **P1 [Critical]** Privileged accounts not covered by enforced MFA
  - Detail: 1 of 4 non-break-glass admin account(s) are not fully covered: carlos@contoso.com (PIM eligible) (Partial). Scope: 2 active, 2 PIM eligible-only. Break-glass account(s) excluded from this count: breakglass@contoso.com.
  - Action: Include all admin roles or an admin group in an enforced MFA + compliant device policy; exclude only dedicated break-glass accounts. PIM eligible admins must also be covered so role activation cannot bypass MFA.
- [ ] **P2 [Warning]** Admins without phishing-resistant MFA method
  - Detail: 3 of 4 non-break-glass admin(s) have no phishing-resistant method registered: john@contoso.com, priya@contoso.com (PIM eligible), carlos@contoso.com (PIM eligible).
  - Action: Register FIDO2 security keys, Windows Hello for Business, certificate-based authentication or passkeys for these admins before enforcing the phishing-resistant MFA template.

### Legacy Authentication - Owner: Messaging / Identity

- [ ] **P1 [Critical]** Legacy authentication only blocked in report-only mode
  - Detail: Report-only policy: Block legacy authentication. Legacy protocols are still allowed.
  - Action: Switch the legacy authentication block policy from report-only to enabled after reviewing impact.

### Sign-in Evidence - Owner: Security Operations

- [ ] **P1 [Critical]** Successful legacy authentication sign-ins detected
  - Detail: 3 successful legacy sign-in(s) from 3 account(s) in the last 7 day(s): ava@contoso.com, liam@contoso.com, tom@contoso.com.
  - Action: Enable an enforced legacy authentication block policy and reset credentials for affected accounts.
- [ ] **P2 [Warning]** Successful sign-ins matched report-only policies
  - Detail: In the last 7 day(s): 'Require MFA for All Users (legacy pilot)' matched 2 user(s) (2 successful sign-in(s); users: noah@contoso.com (1), sophie@contoso.com (1); apps: Microsoft Teams (1), SharePoint Online (1)); 'Block legacy authentication' matched 1 user(s) (1 successful sign-in(s); users: ava@contoso.com (1); apps: Office 365 Exchange Online (1)).
  - Action: Review the impact and enable these policies, or confirm they are intentionally report-only.

### Guest Access - Owner: Collaboration / Identity

- [ ] **P2 [Warning]** Guests not covered by enforced MFA
  - Detail: 2 of 2 enabled guest account(s) lack full enforced MFA coverage: guest@fabrikam.com, guest2@fabrikam.com.
  - Action: Include guests in an enforced MFA policy (All users or a guest-targeted policy).

### MFA Coverage - Owner: Identity & Access Management

- [ ] **P2 [Warning]** Enforced MFA coverage below target
  - Detail: 11 of 15 enabled member account(s) are covered by an enforced MFA policy (73.3%). 4 have only partial coverage, 0 are not covered at all.
  - Action: Extend enforced MFA policies to the uncovered accounts (target 90%+).

### MFA Registration - Owner: Identity & Access Management

- [ ] **P2 [Warning]** MFA registration below target
  - Detail: 11 of 15 enabled member account(s) are registered for MFA (73.3%). 4 account(s) are not registered.
  - Action: Run a registration campaign and require MFA registration via Conditional Access so uncovered users cannot sign in without registering.

### Microsoft Baseline - Owner: Identity & Access Management

- [ ] **P2 [Warning]** Block legacy authentication
  - Detail: [Report-only] Only report-only: Block legacy authentication
  - Action: Review impact and switch the legacy authentication block policy from report-only to enabled.
- [ ] **P2 [Warning]** Require approved client apps or app protection policies
  - Detail: [Not configured] No policy requires an approved client app or app protection policy.
  - Action: Create an enforced policy for mobile platforms (Android/iOS) requiring approved client apps or app protection policies (Intune MAM).
- [ ] **P2 [Warning]** Require compliant device
  - Detail: [Not configured] No enabled policy requires a compliant or Microsoft Entra hybrid joined device for all users and all cloud apps.
  - Action: Create an enforced policy targeting All users and All resources requiring a compliant or Microsoft Entra hybrid joined device (consider piloting first).
- [ ] **P2 [Warning]** Require compliant or Microsoft Entra hybrid joined device for administrators
  - Detail: [Partial] 2 of 4 admin account(s) covered; not covered: priya@contoso.com, carlos@contoso.com.
  - Action: Extend the compliant/hybrid joined device policy to all admin roles.
- [ ] **P2 [Warning]** Require compliant or Microsoft Entra hybrid joined device or multifactor authentication for all users
  - Detail: [Not configured] No enabled policy offers the compliant/hybrid-joined device OR MFA choice for all users and all cloud apps.
  - Action: Create an enforced policy targeting All users and All resources requiring compliant device OR Microsoft Entra hybrid joined device OR multifactor authentication (operator OR).
- [ ] **P2 [Warning]** Require multifactor authentication for admins
  - Detail: [Partial] 3 of 4 admin account(s) covered; not covered: carlos@contoso.com.
  - Action: Include all admin roles or an admin group in an enforced MFA policy; exclude only dedicated break-glass accounts.
- [ ] **P2 [Warning]** Require multifactor authentication for admins accessing Microsoft admin portals
  - Detail: [Not configured] No enabled MFA policy targets Microsoft Admin Portals (and no enforced all-users MFA policy covers all apps).
  - Action: Create an enforced policy targeting the Microsoft Admin Portals cloud app (or All resources) for admin roles, requiring MFA or phishing-resistant MFA.
- [ ] **P2 [Warning]** Require multifactor authentication for all users
  - Detail: [Report-only] Only report-only: Require MFA for All Users (legacy pilot)
  - Action: Create an enforced policy targeting All users and All resources with the Require multifactor authentication grant (or Multifactor authentication strength); exclude only break-glass accounts.
- [ ] **P2 [Warning]** Require multifactor authentication for Azure management
  - Detail: [Not configured] No enabled MFA policy targets the Windows Azure Service Management API (Azure management) app and no enforced all-users all-apps MFA policy exists.
  - Action: Create an enforced policy targeting All users and the Azure management app (797f4846-ba00-4fd7-ba43-dac1f8f63013) requiring MFA.
- [ ] **P2 [Warning]** Require multifactor authentication for guest access
  - Detail: [Report-only] Only report-only: Require MFA for All Users (legacy pilot)
  - Action: Enable the guest MFA policy after reviewing impact.
- [ ] **P2 [Warning]** Require password change for high-risk users
  - Detail: [Report-only] Only report-only: Require password change for high-risk users
  - Action: Requires Microsoft Entra ID P2. Create an enforced policy targeting All users and All cloud apps with user risk High, requiring a secure password change (or block access).
- [ ] **P2 [Warning]** Require phishing-resistant multifactor authentication for administrators
  - Detail: [Not configured] No policy requires the built-in Phishing-resistant MFA authentication strength for admins.
  - Action: Require the built-in Phishing-resistant MFA authentication strength (00000000-0000-0000-0000-000000000004) for admin roles after registering FIDO2 / Windows Hello for Business / certificate-based authentication.

### Policy Hygiene - Owner: Identity & Access Management

- [ ] **P2 [Warning]** Policies reference missing objects
  - Detail: 'Require MFA for All Staff' references unknown group g-deleted-contractors
  - Action: Open each policy in the Entra admin center and replace or remove the deleted objects.
- [ ] **P2 [Warning]** Policies with no assignments
  - Detail: Ineffective policies: Draft policy - no assignments.
  - Action: Assign users/groups and cloud apps to these policies, or disable and delete them.
- [ ] **P2 [Warning]** Report-only policies without an enforced equivalent
  - Detail: Report-only: Block legacy authentication, Require MFA for All Users (legacy pilot), Require password change for high-risk users.
  - Action: Review impact and enable the report-only policies, or retire them if superseded.
- [ ] **P2 [Warning]** Stale policies not reviewed recently
  - Detail: Not modified in 180+ days: Require MFA for All Users (legacy pilot) (2025-11-19).
  - Action: Review these policies against current business requirements and remove obsolete ones.

### Workload Coverage - Owner: Identity & Access Management

- [ ] **P2 [Warning]** Workloads without full enforced MFA coverage
  - Detail: 5 of 6 tracked workload(s) are not fully covered by an enforced MFA policy: SharePoint Online / OneDrive (11/15 covered, 73.3%); Microsoft Teams (11/15 covered, 73.3%); Azure management (11/15 covered, 73.3%); Microsoft Admin Portals (11/15 covered, 73.3%); Microsoft Graph (11/15 covered, 73.3%).
  - Action: Add or extend enforced MFA policies to cover each workload (or an all-cloud-apps policy) for all enabled members.


