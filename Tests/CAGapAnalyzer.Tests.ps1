#Requires -Modules Pester

<#
.SYNOPSIS
    Pester tests for the pure analysis and export functions in CAGapAnalyzer-GUI.ps1.

.DESCRIPTION
    The script is a single-file WPF tool, so the tests load only its function definitions from the AST
    (the window, worker runspace and Graph calls are not executed). They cover the policy matching and
    scope helpers, the gap-analysis engine using the built-in sample data, and the HTML/Markdown/CSV/JSON
    exports.

    Run from the repo root:
        Invoke-Pester ./Tests/CAGapAnalyzer.Tests.ps1 -Output Detailed
#>

BeforeAll {
    $scriptPath = Join-Path $PSScriptRoot '..' 'CAGapAnalyzer-GUI.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$null, [ref]$null)
    $defs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
    foreach ($d in $defs) { . ([scriptblock]::Create($d.Extent.Text)) }
    $script:ToolVersion = '1.0.0-test'

    function New-TestPolicy {
        param(
            [string]$State = 'enabled',
            [string[]]$IncludeUsers = @('All'),
            [string[]]$ExcludeUsers = @(),
            [string[]]$IncludeGroups = @(),
            [string[]]$ExcludeGroups = @(),
            [string[]]$IncludeRoles = @(),
            [string[]]$IncludeApplications = @('All'),
            [string[]]$ClientAppTypes = @('all'),
            [string[]]$IncludePlatforms = @('all'),
            [string[]]$ExcludePlatforms = @(),
            [string[]]$IncludeLocations = @('All'),
            [string[]]$ExcludeLocations = @(),
            [string[]]$GrantControls = @('mfa'),
            [string]$Operator = 'OR',
            [int]$ModifiedDaysAgo = 30,
            [string[]]$IncludeUserActions = @(),
            [string[]]$SignInRiskLevels = @(),
            [string[]]$UserRiskLevels = @(),
            [string]$AuthenticationStrength = ''
        )
        $now = Get-Date
        [PSCustomObject]@{
            id = [guid]::NewGuid().ToString(); displayName = 'Test Policy'; state = $State
            createdDateTime = $now.AddDays(-$ModifiedDaysAgo - 10); modifiedDateTime = $now.AddDays(-$ModifiedDaysAgo)
            includeUsers = $IncludeUsers; excludeUsers = $ExcludeUsers
            includeGroups = $IncludeGroups; excludeGroups = $ExcludeGroups
            includeRoles = $IncludeRoles; excludeRoles = @()
            includeApplications = $IncludeApplications; excludeApplications = @()
            includeUserActions = $IncludeUserActions
            includePlatforms = $IncludePlatforms; excludePlatforms = $ExcludePlatforms
            includeLocations = $IncludeLocations; excludeLocations = $ExcludeLocations
            clientAppTypes = $ClientAppTypes; grantControls = $GrantControls; grantOperator = $Operator
            signInRiskLevels = $SignInRiskLevels; userRiskLevels = $UserRiskLevels
            authenticationStrength = $AuthenticationStrength
        }
    }

    function New-TestUser {
        param([string]$Id, [string]$Name, [string]$Upn, [bool]$Enabled = $true, [string]$Type = 'Member', $MfaRegistered = $true, [string[]]$Methods = @())
        [PSCustomObject]@{
            id = $Id; displayName = $Name; userPrincipalName = $Upn; accountEnabled = $Enabled; userType = $Type
            onPremisesSyncEnabled = $false; mfaRegistered = $MfaRegistered
            methodsRegistered = @($Methods)
            phishingResistantRegistered = if ($null -eq $MfaRegistered) { $null } else { Test-CAPhishingResistantMethod -Methods @($Methods) }
        }
    }

    function New-MinimalData {
        param($Users, $Groups = @(), $Roles = @(), $Policies = @(), $SignIns = @(), [bool]$SecurityDefaultsEnabled = $false, $EligibleRoleAssignments = @(), $NamedLocations = @())
        @{ IsSample = $true; TenantName = 'Test Tenant'; TenantId = 'test-tenant'; Users = $Users; Groups = $Groups; Roles = $Roles; EligibleRoleAssignments = $EligibleRoleAssignments; NamedLocations = $NamedLocations; Policies = $Policies; SignIns = $SignIns; Warnings = @(); CollectedAt = (Get-Date); SecurityDefaultsEnabled = $SecurityDefaultsEnabled }
    }
}

Describe 'Test-CAIsBreakGlass' {
    It 'detects break-glass style accounts by name or UPN' {
        Test-CAIsBreakGlass -User (New-TestUser -Id 'u1' -Name 'Break Glass Admin' -Upn 'admin@contoso.com') | Should -BeTrue
        Test-CAIsBreakGlass -User (New-TestUser -Id 'u2' -Name 'Ops' -Upn 'emergency@contoso.com') | Should -BeTrue
        Test-CAIsBreakGlass -User (New-TestUser -Id 'u3' -Name 'Break-Fix Account' -Upn 'ops@contoso.com') | Should -BeTrue
        Test-CAIsBreakGlass -User (New-TestUser -Id 'u4' -Name 'Jane Doe' -Upn 'jane@contoso.com') | Should -BeFalse
    }
}

Describe 'Test-CAPhishingResistantMethod' {
    It 'recognises FIDO2, Windows Hello, certificate, passkey and platform-bound methods' {
        Test-CAPhishingResistantMethod -Methods @('fido2') | Should -BeTrue
        Test-CAPhishingResistantMethod -Methods @('windowsHelloForBusiness') | Should -BeTrue
        Test-CAPhishingResistantMethod -Methods @('x509Certificate') | Should -BeTrue
        Test-CAPhishingResistantMethod -Methods @('passKeyDeviceBound') | Should -BeTrue
        Test-CAPhishingResistantMethod -Methods @('FIDO2') | Should -BeTrue
        Test-CAPhishingResistantMethod -Methods @('microsoftAuthenticatorPush', 'passKeySynced') | Should -BeTrue
    }

    It 'rejects non-phishing-resistant or empty methods' {
        Test-CAPhishingResistantMethod -Methods @('microsoftAuthenticatorPush', 'sms', 'softwareOath', 'email', 'mobilePhone') | Should -BeFalse
        Test-CAPhishingResistantMethod -Methods @() | Should -BeFalse
        Test-CAPhishingResistantMethod -Methods $null | Should -BeFalse
    }
}

Describe 'MFA grant helpers' {
    It 'counts built-in mfa and any authentication strength as MFA' {
        (New-TestPolicy -GrantControls @('mfa')) | ForEach-Object { Test-CAPolicyGrantsMfa -Policy $_ | Should -BeTrue }
        (New-TestPolicy -GrantControls @() -AuthenticationStrength '00000000-0000-0000-0000-000000000002') | ForEach-Object { Test-CAPolicyGrantsMfa -Policy $_ | Should -BeTrue }
        (New-TestPolicy -GrantControls @('compliantDevice')) | ForEach-Object { Test-CAPolicyGrantsMfa -Policy $_ | Should -BeFalse }
    }

    It 'recognises only the built-in phishing-resistant authentication strength' {
        (New-TestPolicy -GrantControls @() -AuthenticationStrength '00000000-0000-0000-0000-000000000004') | ForEach-Object { Test-CAPolicyIsPhishingResistant -Policy $_ | Should -BeTrue }
        (New-TestPolicy -GrantControls @() -AuthenticationStrength '00000000-0000-0000-0000-000000000002') | ForEach-Object { Test-CAPolicyIsPhishingResistant -Policy $_ | Should -BeFalse }
        (New-TestPolicy -GrantControls @('mfa')) | ForEach-Object { Test-CAPolicyIsPhishingResistant -Policy $_ | Should -BeFalse }
    }

    It 'does not treat user-action or risk-conditioned policies as full-scope MFA coverage' {
        (New-TestPolicy -IncludeUserActions @('urn:user:registersecurityinfo')) | ForEach-Object { Test-CAPolicyFullScope -Policy $_ -Purpose 'Mfa' | Should -BeFalse }
        (New-TestPolicy -SignInRiskLevels @('high', 'medium')) | ForEach-Object { Test-CAPolicyFullScope -Policy $_ -Purpose 'Mfa' | Should -BeFalse }
        (New-TestPolicy -UserRiskLevels @('high')) | ForEach-Object { Test-CAPolicyFullScope -Policy $_ -Purpose 'Mfa' | Should -BeFalse }
    }
}

Describe 'Test-CAPolicyFullScope' {
    It 'accepts an all-users/all-apps/all-clients MFA policy' {
        $p = New-TestPolicy -ClientAppTypes @('all') -GrantControls @('mfa')
        Test-CAPolicyFullScope -Policy $p -Purpose 'Mfa' | Should -BeTrue
    }

    It 'rejects a browser-only policy for MFA coverage' {
        $p = New-TestPolicy -ClientAppTypes @('browser')
        Test-CAPolicyFullScope -Policy $p -Purpose 'Mfa' | Should -BeFalse
    }

    It 'accepts browser + mobileAppsAndDesktopClients for MFA coverage' {
        $p = New-TestPolicy -ClientAppTypes @('browser', 'mobileAppsAndDesktopClients')
        Test-CAPolicyFullScope -Policy $p -Purpose 'Mfa' | Should -BeTrue
    }

    It 'recognises Exchange ActiveSync + other as legacy coverage' {
        $p = New-TestPolicy -ClientAppTypes @('exchangeActiveSync', 'other') -GrantControls @('block')
        Test-CAPolicyFullScope -Policy $p -Purpose 'Legacy' | Should -BeTrue
        Test-CAPolicyFullScope -Policy $p -Purpose 'Mfa' | Should -BeFalse
    }

    It 'rejects policies with platform, location, application or exclusion limits' {
        (New-TestPolicy -IncludePlatforms @('windows')) | ForEach-Object { Test-CAPolicyFullScope -Policy $_ -Purpose 'Mfa' | Should -BeFalse }
        (New-TestPolicy -IncludeLocations @('All') -ExcludeLocations @('AllTrusted')) | ForEach-Object { Test-CAPolicyFullScope -Policy $_ -Purpose 'Mfa' | Should -BeFalse }
        (New-TestPolicy -IncludeApplications @('app-1')) | ForEach-Object { Test-CAPolicyFullScope -Policy $_ -Purpose 'Mfa' | Should -BeFalse }
        (New-TestPolicy -ExcludePlatforms @('ios')) | ForEach-Object { Test-CAPolicyFullScope -Policy $_ -Purpose 'Mfa' | Should -BeFalse }
    }
}

Describe 'Get-CAPolicyUserMatch' {
    It 'matches All users unless the user is excluded directly or by group' {
        $p = New-TestPolicy -IncludeUsers @('All') -ExcludeUsers @('u2') -ExcludeGroups @('g-ex')
        $m1 = Get-CAPolicyUserMatch -Policy $p -UserId 'u1' -UserGroupIds @('g1') -UserRoleTemplateIds @()
        $m1.Applies | Should -BeTrue
        $m2 = Get-CAPolicyUserMatch -Policy $p -UserId 'u2' -UserGroupIds @('g1') -UserRoleTemplateIds @()
        $m2.Applies | Should -BeFalse
        $m2.Excluded | Should -BeTrue
        $m3 = Get-CAPolicyUserMatch -Policy $p -UserId 'u3' -UserGroupIds @('g-ex') -UserRoleTemplateIds @()
        $m3.Applies | Should -BeFalse
    }

    It 'requires inclusion by user, group or role when not All' {
        $p = New-TestPolicy -IncludeUsers @() -IncludeGroups @('g1') -IncludeRoles @('role-1')
        (Get-CAPolicyUserMatch -Policy $p -UserId 'u1' -UserGroupIds @('g1') -UserRoleTemplateIds @()).Applies | Should -BeTrue
        (Get-CAPolicyUserMatch -Policy $p -UserId 'u2' -UserGroupIds @() -UserRoleTemplateIds @('role-1')).Applies | Should -BeTrue
        (Get-CAPolicyUserMatch -Policy $p -UserId 'u3' -UserGroupIds @('g-other') -UserRoleTemplateIds @('role-other')).Applies | Should -BeFalse
    }
}

Describe 'Invoke-CAGapAnalysis (sample tenant)' {
    BeforeAll {
        $script:SampleData = Get-CASampleData
        $script:SampleReport = Invoke-CAGapAnalysis -Data $script:SampleData
    }

    It 'returns the expected summary metrics' {
        $s = $script:SampleReport.Summary
        $s.EnabledMembers | Should -Be 15
        $s.MfaCoveredUsers | Should -Be 11
        $s.MfaCoveredPercent | Should -Be 73.3
        $s.AdminsTotal | Should -Be 4
        $s.AdminsCovered | Should -Be 3
        $s.BreakGlassAdmins | Should -Be 1
        $s.AdminsPimEligible | Should -Be 2
        $s.AdminsEligibleOnly | Should -Be 2
        $s.AdminsPhishingResistant | Should -Be 1
        $s.LegacyStatus | Should -Be 'Report-only'
        $s.LegacyAuthBlocked | Should -BeFalse
        $s.LegacySignIns | Should -Be 3
        $s.UncoveredCount | Should -Be 6
        $s.BaselineTotal | Should -Be 15
        $s.BaselineEnforced | Should -Be 3
        $s.BaselineReportOnly | Should -Be 4
        $s.BaselineNotConfigured | Should -Be 6
        $s.BaselinePartial | Should -Be 2
    }

    It 'evaluates the Microsoft recommended Conditional Access templates' {
        $byTemplate = @{}
        foreach ($row in $script:SampleReport.Baseline) { $byTemplate[$row.Template] = $row.Status }
        $byTemplate['Require multifactor authentication for all users'] | Should -Be 'Report-only'
        $byTemplate['Require multifactor authentication for admins'] | Should -Be 'Partial'
        $byTemplate['Block legacy authentication'] | Should -Be 'Report-only'
        $byTemplate['Securing security info registration'] | Should -Be 'Enforced'
        $byTemplate['Require phishing-resistant multifactor authentication for administrators'] | Should -Be 'Not configured'
        $byTemplate['Require multifactor authentication for risky sign-ins'] | Should -Be 'Enforced'
        $byTemplate['Require password change for high-risk users'] | Should -Be 'Report-only'
        $byTemplate['Block access for unknown or unsupported device platform'] | Should -Be 'Enforced'
        $byTemplate['Require multifactor authentication for Azure management'] | Should -Be 'Not configured'
        $byTemplate['Require compliant or Microsoft Entra hybrid joined device for administrators'] | Should -Be 'Partial'
    }

    It 'adds a warning finding for every baseline template that is not enforced' {
        $baselineWarnings = @($script:SampleReport.Findings | Where-Object { $_.Section -eq 'Microsoft Baseline' -and $_.Status -eq 'Warning' })
        $baselineWarnings.Count | Should -Be (15 - 3)
        ($baselineWarnings | ForEach-Object { $_.Check }) | Should -Contain 'Block legacy authentication'
    }

    It 'lists active and PIM eligible admins with coverage and phishing-resistant registration' {
        $rows = @{}
        foreach ($row in $script:SampleReport.Admins) { $rows[$row.UserPrincipalName] = $row }
        $rows['carlos@contoso.com'].Assignment | Should -Be 'PIM eligible'
        $rows['carlos@contoso.com'].Coverage | Should -Be 'Partial'
        $rows['carlos@contoso.com'].PhishingResistant | Should -Be 'No'
        $rows['priya@contoso.com'].Assignment | Should -Be 'PIM eligible'
        $rows['priya@contoso.com'].Coverage | Should -Be 'Full'
        $rows['priya@contoso.com'].PhishingResistant | Should -Be 'No'
        $rows['jane@contoso.com'].Assignment | Should -Be 'Active'
        $rows['jane@contoso.com'].PhishingResistant | Should -Be 'Yes'
        $rows['john@contoso.com'].PhishingResistant | Should -Be 'No'
        $rows['breakglass@contoso.com'].Roles | Should -Be 'Global Administrator'
    }

    It 'reports PIM eligible admins missing enforced MFA coverage as critical' {
        $crit = @($script:SampleReport.Findings | Where-Object { $_.Section -eq 'Admin Protection' -and $_.Status -eq 'Critical' })
        $crit.Count | Should -Be 1
        $crit[0].Detail | Should -Match 'carlos@contoso\.com \(PIM eligible\)'
        $crit[0].Detail | Should -Match '2 PIM eligible-only'
        @($script:SampleReport.Findings | Where-Object { $_.Check -eq 'PIM eligible role assignments' -and $_.Status -eq 'OK' }).Count | Should -Be 1
    }

    It 'flags admins without a phishing-resistant method as a warning' {
        $prFinding = @($script:SampleReport.Findings | Where-Object { $_.Check -eq 'Admins without phishing-resistant MFA method' })
        $prFinding.Count | Should -Be 1
        $prFinding[0].Status | Should -Be 'Warning'
        $prFinding[0].Detail | Should -Match '3 of 4'
        $prFinding[0].Detail | Should -Match 'john@contoso\.com'
        $prFinding[0].Detail | Should -Match 'priya@contoso\.com \(PIM eligible\)'
        $prFinding[0].Detail | Should -Match 'carlos@contoso\.com \(PIM eligible\)'
    }

    It 'flags report-only legacy authentication and successful legacy sign-ins as critical' {
        $crit = @($script:SampleReport.Findings | Where-Object { $_.Status -eq 'Critical' })
        @($crit | Where-Object { $_.Section -eq 'Legacy Authentication' }).Count | Should -Be 1
        @($crit | Where-Object { $_.Section -eq 'Sign-in Evidence' }).Count | Should -Be 1
    }

    It 'flags policy hygiene problems (report-only, no assignments, stale, missing group)' {
        $checks = @($script:SampleReport.Findings | Where-Object { $_.Section -eq 'Policy Hygiene' -and $_.Status -eq 'Warning' } | ForEach-Object { $_.Check })
        ($checks -join ' | ') | Should -Match 'Report-only policies without an enforced equivalent'
        ($checks -join ' | ') | Should -Match 'no assignments'
        ($checks -join ' | ') | Should -Match 'Stale policies'
        ($checks -join ' | ') | Should -Match 'missing objects'
    }

    It 'lists uncovered accounts including guests and break-glass admin' {
        $upns = @($script:SampleReport.UncoveredUsers | ForEach-Object { $_.UserPrincipalName })
        $upns | Should -Contain 'guest@fabrikam.com'
        $upns | Should -Contain 'breakglass@contoso.com'
        $upns | Should -Not -Contain 'jane@contoso.com'
        $upns | Should -Not -Contain 'tom@contoso.com'
    }

    It 'lists enabled members that are not MFA registered' {
        @($script:SampleReport.UnregisteredUsers).Count | Should -Be 4
        @($script:SampleReport.UnregisteredUsers | ForEach-Object { $_.UserPrincipalName }) | Should -Contain 'tom@contoso.com'
    }

    It 'respects custom thresholds' {
        $strict = Invoke-CAGapAnalysis -Data $script:SampleData -MfaGoodPercent 95 -MfaWarnPercent 80 -StalePolicyDays 100
        $strict.Meta.Thresholds.MfaGoodPercent | Should -Be 95
        $strict.Meta.Thresholds.MfaWarnPercent | Should -Be 80
        $mfaFinding = @($strict.Findings | Where-Object { $_.Section -eq 'MFA Coverage' })[0]
        $mfaFinding.Status | Should -Be 'Critical'
        $stale = @($strict.Findings | Where-Object { $_.Check -match 'Stale' })[0]
        $stale.Status | Should -Be 'Warning'
    }

    It 'marks admin protection critical when a regular admin is not covered or not registered' {
        $data = Get-CASampleData
        $data.Policies = @($data.Policies | Where-Object { $_.displayName -ne 'Require MFA and compliant device for admins' })
        $data.Users = @($data.Users | ForEach-Object { if ($_.id -eq 'u02') { $_.mfaRegistered = $false }; $_ })
        $report = Invoke-CAGapAnalysis -Data $data
        $adminFindings = @($report.Findings | Where-Object { $_.Section -eq 'Admin Protection' })
        @($adminFindings | Where-Object { $_.Status -eq 'Critical' }).Count | Should -Be 2
    }
}

Describe 'Invoke-CAGapAnalysis (synthetic edge cases)' {
    It 'reports legacy authentication as Enforced when an enabled block policy covers everyone' {
        $users = @((New-TestUser -Id 'u1' -Name 'Jane' -Upn 'jane@t.com'))
        $policies = @(
            (New-TestPolicy -ClientAppTypes @('all') -GrantControls @('mfa')),
            (New-TestPolicy -ClientAppTypes @('exchangeActiveSync', 'other') -GrantControls @('block'))
        )
        $report = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users -Policies $policies)
        $report.Summary.LegacyStatus | Should -Be 'Enforced'
        $report.Summary.MfaCoveredPercent | Should -Be 100
        @($report.Findings | Where-Object { $_.Section -eq 'Legacy Authentication' -and $_.Status -eq 'OK' }).Count | Should -Be 1
    }

    It 'reports Security Defaults as a warning instead of critical when no CA policies exist' {
        $users = @((New-TestUser -Id 'u1' -Name 'Jane' -Upn 'jane@t.com'))
        $withSd = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users -SecurityDefaultsEnabled $true)
        @($withSd.Findings | Where-Object { $_.Check -eq 'No Conditional Access policies (Security Defaults enabled)' -and $_.Status -eq 'Warning' }).Count | Should -Be 1
        @($withSd.Findings | Where-Object { $_.Check -eq 'No enforced Conditional Access policies' }).Count | Should -Be 0
        @($withSd.Findings | Where-Object { $_.Check -eq 'Security Defaults is enabled' -and $_.Status -eq 'Warning' }).Count | Should -Be 1
        $withSd.Summary.SecurityDefaultsEnabled | Should -BeTrue

        $withoutSd = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users)
        @($withoutSd.Findings | Where-Object { $_.Check -eq 'No enforced Conditional Access policies' -and $_.Status -eq 'Critical' }).Count | Should -Be 1
    }

    It 'counts an authentication strength policy as MFA coverage and marks the baseline enforced' {
        $users = @((New-TestUser -Id 'u1' -Name 'Jane' -Upn 'jane@t.com'))
        $policies = @(
            (New-TestPolicy -GrantControls @() -AuthenticationStrength '00000000-0000-0000-0000-000000000002'),
            (New-TestPolicy -ClientAppTypes @('exchangeActiveSync', 'other') -GrantControls @('block')),
            (New-TestPolicy -IncludeApplications @() -IncludeUserActions @('urn:user:registersecurityinfo'))
        )
        $report = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users -Policies $policies)
        $report.Summary.MfaCoveredPercent | Should -Be 100
        $report.Summary.LegacyStatus | Should -Be 'Enforced'
        $byTemplate = @{}
        foreach ($row in $report.Baseline) { $byTemplate[$row.Template] = $row.Status }
        $byTemplate['Require multifactor authentication for all users'] | Should -Be 'Enforced'
        $byTemplate['Block legacy authentication'] | Should -Be 'Enforced'
        $byTemplate['Securing security info registration'] | Should -Be 'Enforced'
        @($report.Findings | Where-Object { $_.Section -eq 'Microsoft Baseline' -and $_.Status -eq 'Warning' -and $_.Check -in @('Require multifactor authentication for all users', 'Block legacy authentication', 'Securing security info registration') }).Count | Should -Be 0
    }

    It 'includes PIM eligible admins in coverage and registration even without an active role' {
        $users = @(
            (New-TestUser -Id 'u1' -Name 'Eligible Admin' -Upn 'eligible@t.com' -Methods @('microsoftAuthenticatorPush')),
            (New-TestUser -Id 'u2' -Name 'Active Admin' -Upn 'active@t.com' -Methods @('fido2'))
        )
        $roles = @([PSCustomObject]@{ id = 'r1'; displayName = 'Exchange Administrator'; roleTemplateId = 'rt-exchange'; memberIds = @('u2') })
        $eligible = @([PSCustomObject]@{ principalId = 'u1'; roleTemplateId = 'rt-exchange'; roleDisplayName = 'Exchange Administrator'; memberType = 'Direct' })
        $policies = @((New-TestPolicy -GrantControls @('mfa')))
        $report = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users -Roles $roles -EligibleRoleAssignments $eligible -Policies $policies)
        $report.Summary.AdminsTotal | Should -Be 2
        $report.Summary.AdminsCovered | Should -Be 2
        $report.Summary.AdminsEligibleOnly | Should -Be 1
        $report.Summary.AdminsPimEligible | Should -Be 1
        $eligibleRow = @($report.Admins | Where-Object { $_.UserPrincipalName -eq 'eligible@t.com' })[0]
        $eligibleRow.Assignment | Should -Be 'PIM eligible'
        $eligibleRow.Roles | Should -Be 'Exchange Administrator (eligible)'
        $eligibleRow.Coverage | Should -Be 'Full'
        @($report.Findings | Where-Object { $_.Section -eq 'Admin Protection' -and $_.Status -eq 'Critical' }).Count | Should -Be 0
        @($report.Findings | Where-Object { $_.Check -eq 'PIM eligible role assignments' -and $_.Status -eq 'OK' }).Count | Should -Be 1

        # Without the all-users policy the eligible admin is uncovered.
        $uncovered = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users -Roles $roles -EligibleRoleAssignments $eligible -Policies @())
        $uncovered.Summary.AdminsCovered | Should -Be 0
        $crit = @($uncovered.Findings | Where-Object { $_.Section -eq 'Admin Protection' -and $_.Status -eq 'Critical' -and $_.Check -eq 'Privileged accounts not covered by enforced MFA' })
        $crit.Count | Should -Be 1
        $crit[0].Detail | Should -Match 'eligible@t\.com \(PIM eligible\)'
    }

    It 'matches PIM eligible users to role-targeted policies and expands eligible group assignments' {
        $users = @(
            (New-TestUser -Id 'u1' -Name 'Role Eligible' -Upn 'role@t.com' -Methods @('fido2')),
            (New-TestUser -Id 'u2' -Name 'Group Eligible' -Upn 'group@t.com' -Methods @('fido2'))
        )
        $groups = @([PSCustomObject]@{ id = 'g-role'; displayName = 'Role Group'; groupTypes = @(); membershipRule = ''; memberIds = @('u2') })
        $eligible = @(
            [PSCustomObject]@{ principalId = 'u1'; roleTemplateId = 'rt-role'; roleDisplayName = 'Security Administrator'; memberType = 'Direct' },
            [PSCustomObject]@{ principalId = 'g-role'; roleTemplateId = 'rt-role'; roleDisplayName = 'Security Administrator'; memberType = 'Group' }
        )
        $policies = @((New-TestPolicy -IncludeUsers @() -IncludeRoles @('rt-role') -GrantControls @('mfa')))
        $report = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users -Groups $groups -EligibleRoleAssignments $eligible -Policies $policies)
        $report.Summary.AdminsTotal | Should -Be 2
        $report.Summary.AdminsCovered | Should -Be 2
        $report.Summary.AdminsEligibleOnly | Should -Be 2
        @($report.Findings | Where-Object { $_.Section -eq 'Admin Protection' -and $_.Status -eq 'Critical' }).Count | Should -Be 0
        @($report.Admins | ForEach-Object { $_.Coverage }) | Should -Not -Contain 'None'
    }

    It 'reports admins without phishing-resistant registration and passes when all have one' {
        $policies = @((New-TestPolicy -GrantControls @('mfa')))
        $roles = @([PSCustomObject]@{ id = 'r1'; displayName = 'Global Administrator'; roleTemplateId = 'rt-ga'; memberIds = @('u1', 'u2') })
        $users = @(
            (New-TestUser -Id 'u1' -Name 'Key Admin' -Upn 'key@t.com' -Methods @('fido2')),
            (New-TestUser -Id 'u2' -Name 'Phone Admin' -Upn 'phone@t.com' -Methods @('microsoftAuthenticatorPush', 'sms'))
        )
        $report = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users -Roles $roles -Policies $policies)
        $report.Summary.AdminsPhishingResistant | Should -Be 1
        $prFinding = @($report.Findings | Where-Object { $_.Check -eq 'Admins without phishing-resistant MFA method' })
        $prFinding.Count | Should -Be 1
        $prFinding[0].Status | Should -Be 'Warning'
        $prFinding[0].Detail | Should -Match 'phone@t\.com'
        $prFinding[0].Detail | Should -Not -Match 'key@t\.com'

        $users[1] = New-TestUser -Id 'u2' -Name 'Phone Admin' -Upn 'phone@t.com' -Methods @('windowsHelloForBusiness')
        $clean = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users -Roles $roles -Policies $policies)
        $clean.Summary.AdminsPhishingResistant | Should -Be 2
        @($clean.Findings | Where-Object { $_.Check -eq 'Admin phishing-resistant MFA registration' -and $_.Status -eq 'OK' }).Count | Should -Be 1
        @($clean.Findings | Where-Object { $_.Section -eq 'Admin Protection' -and $_.Status -eq 'Warning' }).Count | Should -Be 0
    }

    It 'flags an unconditional block-all policy as critical' {
        $users = @((New-TestUser -Id 'u1' -Name 'Jane' -Upn 'jane@t.com'))
        $policies = @((New-TestPolicy -GrantControls @('block') -ClientAppTypes @('all')))
        $report = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users -Policies $policies)
        @($report.Findings | Where-Object { $_.Check -match 'blocks all users' -and $_.Status -eq 'Critical' }).Count | Should -Be 1
    }

    It 'flags an admin excluded from an MFA policy as a warning' {
        $users = @((New-TestUser -Id 'u1' -Name 'Jane' -Upn 'jane@t.com'))
        $roles = @([PSCustomObject]@{ id = 'r1'; displayName = 'Global Administrator'; roleTemplateId = 'rt1'; memberIds = @('u1') })
        $policies = @((New-TestPolicy -IncludeUsers @('All') -ExcludeUsers @('u1') -IncludeRoles @('rt1') -GrantControls @('mfa')))
        $report = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users -Roles $roles -Policies $policies)
        @($report.Findings | Where-Object { $_.Check -match 'Admins excluded from MFA' -and $_.Status -eq 'Warning' }).Count | Should -Be 1
    }

    It 'does not count disabled users or guests in member MFA coverage' {
        $users = @(
            (New-TestUser -Id 'u1' -Name 'Enabled Member' -Upn 'a@t.com' -Enabled $true -Type 'Member'),
            (New-TestUser -Id 'u2' -Name 'Disabled Member' -Upn 'b@t.com' -Enabled $false -Type 'Member'),
            (New-TestUser -Id 'u3' -Name 'Guest User' -Upn 'g@t.com' -Enabled $true -Type 'Guest')
        )
        $policies = @((New-TestPolicy -GrantControls @('mfa')))
        $report = Invoke-CAGapAnalysis -Data (New-MinimalData -Users $users -Policies $policies)
        $report.Summary.EnabledMembers | Should -Be 1
        $report.Summary.EnabledGuests | Should -Be 1
        $report.Summary.MfaCoveredUsers | Should -Be 1
        $report.Summary.MfaCoveredPercent | Should -Be 100
    }
}

Describe 'Report exports' {
    BeforeAll {
        $script:Report = Invoke-CAGapAnalysis -Data (Get-CASampleData)
        $script:OutDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cagap-test-" + [guid]::NewGuid().ToString('N'))
        $script:Export = Export-CAReport -Report $script:Report -OutputDirectory $script:OutDir
    }

    AfterAll {
        if ($script:OutDir -and (Test-Path -LiteralPath $script:OutDir)) { Remove-Item -LiteralPath $script:OutDir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'writes HTML, Markdown, CSV, JSON and remediation plan files into a timestamped folder' {
        $script:Export.Folder | Should -Match 'CAGapReport_'
        Test-Path -LiteralPath $script:Export.Html | Should -BeTrue
        Test-Path -LiteralPath $script:Export.Markdown | Should -BeTrue
        Test-Path -LiteralPath $script:Export.Csv | Should -BeTrue
        Test-Path -LiteralPath $script:Export.Json | Should -BeTrue
        Test-Path -LiteralPath $script:Export.RemediationPlan | Should -BeTrue
    }

    It 'HTML contains dashboard cards, new sections and the sample badge' {
        $html = Get-Content -LiteralPath $script:Export.Html -Raw
        $html | Should -Match 'SAMPLE DATA'
        $html | Should -Match 'Findings &amp; Remediation'
        $html | Should -Match 'Microsoft Baseline &mdash; Recommended Conditional Access Templates'
        $html | Should -Match 'Require multifactor authentication for all users'
        $html | Should -Match 'Privileged Accounts \(active \+ PIM eligible\)'
        $html | Should -Match 'carlos@contoso\.com'
        $html | Should -Match 'Legacy authentication only blocked in report-only mode'
        $html | Should -Match 'MFA COVERAGE'
        $html | Should -Match 'Workload Coverage Matrix'
        $html | Should -Match 'Report-only Impact Estimate'
        $html | Should -Match 'Named Locations and Trusted Exclusions'
        $html | Should -Match 'Corporate Offices'
    }

    It 'Markdown contains the summary and all export sections' {
        $md = Get-Content -LiteralPath $script:Export.Markdown -Raw
        $md | Should -Match '# Conditional Access & MFA Gap Report \(SAMPLE DATA\)'
        $md | Should -Match '\| Status \| Section \| Check \| Detail \| Remediation \|'
        $md | Should -Match 'Microsoft Baseline \(Recommended Conditional Access Templates\)'
        $md | Should -Match 'Privileged Accounts \(active \+ PIM eligible\)'
        $md | Should -Match 'LegacyStatus \| Report-only'
        $md | Should -Match 'Workload Coverage Matrix'
        $md | Should -Match 'Report-only Impact Estimate'
        $md | Should -Match 'Named Locations and Trusted Exclusions'
    }

    It 'remediation plan groups open items by baseline template and section with owner and priority' {
        $plan = Get-Content -LiteralPath $script:Export.RemediationPlan -Raw
        $plan | Should -Match '# Conditional Access & MFA Remediation Plan \(SAMPLE DATA\)'
        $plan | Should -Match '## Baseline Template Gaps'
        $plan | Should -Match '### Not configured'
        $plan | Should -Match '### Report-only'
        $plan | Should -Match 'Owner: Identity & Access Management'
        $plan | Should -Match '\*\*P1'
        $plan | Should -Match '## Findings Grouped by Section'
    }

    It 'CSV has a header row and no type-information line' {
        $csv = @(Get-Content -LiteralPath $script:Export.Csv)
        $csv[0] | Should -Match '^"?Status"?,"?Section"?,"?Check"?,"?Detail"?,"?Remediation"?$'
        ($csv | Where-Object { $_ -match '^#TYPE' }).Count | Should -Be 0
        $csv.Count | Should -Be ($script:Report.Findings.Count + 1)
    }

    It 'JSON round-trips with findings and thresholds' {
        $json = Get-Content -LiteralPath $script:Export.Json -Raw | ConvertFrom-Json
        $json.Summary.LegacyStatus | Should -Be 'Report-only'
        $json.Meta.Thresholds.MfaGoodPercent | Should -Be 90
        @($json.Findings).Count | Should -Be $script:Report.Findings.Count
        $json.Summary.WorkloadsTotal | Should -Be 6
        $json.Summary.NamedLocationsTotal | Should -Be 2
    }
}

Describe 'ConvertTo-CANormalizedPolicy (realistic Graph JSON)' {
    BeforeAll {
        $script:GraphJson = @'
{
  "id": "11111111-aaaa-bbbb-cccc-222222222222",
  "displayName": "Require phishing-resistant MFA for admins",
  "state": "enabledForReportingButNotEnforced",
  "createdDateTime": "2025-01-10T09:00:00Z",
  "modifiedDateTime": "2025-06-15T12:30:00Z",
  "conditions": {
    "users": {
      "includeUsers": [],
      "excludeUsers": ["u-break-glass"],
      "includeGroups": ["g-admins"],
      "excludeGroups": [],
      "includeRoles": ["62e90394-69f5-4237-9190-012177145e10"],
      "excludeRoles": []
    },
    "applications": {
      "includeApplications": ["All"],
      "excludeApplications": ["00000002-0000-0ff1-ce00-000000000000"],
      "includeUserActions": [],
      "includeAuthenticationContextClassReferences": []
    },
    "platforms": { "includePlatforms": ["all"], "excludePlatforms": ["iOS"] },
    "locations": { "includeLocations": ["All"], "excludeLocations": ["AllTrusted"] },
    "clientAppTypes": ["browser", "mobileAppsAndDesktopClients"],
    "signInRiskLevels": ["high", "medium"],
    "userRiskLevels": []
  },
  "grantControls": {
    "operator": "OR",
    "builtInControls": [],
    "authenticationStrength": {
      "id": "00000000-0000-0000-0000-000000000004",
      "displayName": "Phishing-resistant MFA",
      "policyType": "builtIn"
    }
  }
}
'@
        $script:Normalized = ConvertTo-CANormalizedPolicy -Policy ($script:GraphJson | ConvertFrom-Json)
    }

    It 'maps Graph state values to the analyser state names' {
        $script:Normalized.state | Should -Be 'reportOnly'
        $script:Normalized.displayName | Should -Be 'Require phishing-resistant MFA for admins'
    }

    It 'flattens users, groups, roles, applications and conditions' {
        $n = $script:Normalized
        $n.includeUsers.Count | Should -Be 0
        $n.excludeUsers | Should -Be @('u-break-glass')
        $n.includeGroups | Should -Be @('g-admins')
        $n.includeRoles | Should -Be @('62e90394-69f5-4237-9190-012177145e10')
        $n.includeApplications | Should -Be @('All')
        $n.excludeApplications | Should -Be @('00000002-0000-0ff1-ce00-000000000000')
        $n.includePlatforms | Should -Be @('all')
        $n.excludePlatforms | Should -Be @('iOS')
        $n.includeLocations | Should -Be @('All')
        $n.excludeLocations | Should -Be @('AllTrusted')
        $n.clientAppTypes | Should -Be @('browser', 'mobileAppsAndDesktopClients')
        $n.signInRiskLevels | Should -Be @('high', 'medium')
        $n.userRiskLevels.Count | Should -Be 0
    }

    It 'captures the authentication strength and operator' {
        $script:Normalized.authenticationStrength | Should -Be '00000000-0000-0000-0000-000000000004'
        $script:Normalized.grantOperator | Should -Be 'OR'
        $script:Normalized.grantControls.Count | Should -Be 0
    }

    It 'recognises the built-in phishing-resistant strength and treats exclusions as non-full-scope' {
        Test-CAPolicyGrantsMfa -Policy $script:Normalized | Should -BeTrue
        Test-CAPolicyIsPhishingResistant -Policy $script:Normalized | Should -BeTrue
        Test-CAPolicyFullScope -Policy $script:Normalized -Purpose 'Mfa' | Should -BeFalse
        Test-CAPolicyCoversWorkload -Policy $script:Normalized -AppIds @('00000002-0000-0ff1-ce00-000000000000') | Should -BeFalse
    }
}

Describe 'Named locations, workload coverage and report-only impact' {
    BeforeAll {
        $script:Report = Invoke-CAGapAnalysis -Data (Get-CASampleData)
    }

    It 'lists named locations with trust state and references' {
        @($script:Report.NamedLocations).Count | Should -Be 2
        $corp = @($script:Report.NamedLocations | Where-Object { $_.DisplayName -eq 'Corporate Offices' })[0]
        $corp.Type | Should -Be 'IP'
        $corp.Trusted | Should -Be 'Yes'
        $corp.Details | Should -Match '198\.51\.100\.0/24'
        $risk = @($script:Report.NamedLocations | Where-Object { $_.DisplayName -eq 'High Risk Countries' })[0]
        $risk.Type | Should -Be 'Country'
        $risk.Trusted | Should -Be 'No'
        $risk.Details | Should -Match 'Countries: CN, RU'
    }

    It 'resolves AllTrusted exclusions and highlights them in the policy inventory' {
        $p5 = @($script:Report.Policies | Where-Object { $_.DisplayName -eq 'Require MFA outside trusted locations' })[0]
        $p5.Locations | Should -Match 'All trusted locations \[Corporate Offices\]'
        $p5.Notes | Should -Match 'Excludes trusted locations \(AllTrusted\)'
        @($script:Report.Findings | Where-Object { $_.Section -eq 'Named Locations' -and $_.Detail -match 'Require MFA outside trusted locations' }).Count | Should -Be 1
    }

    It 'builds a workload coverage matrix for all tracked workloads' {
        @($script:Report.Workloads).Count | Should -Be 6
        $names = @($script:Report.Workloads | ForEach-Object { $_.Workload })
        $names | Should -Contain 'Exchange Online'
        $names | Should -Contain 'SharePoint Online / OneDrive'
        $names | Should -Contain 'Microsoft Teams'
        $names | Should -Contain 'Azure management'
        $names | Should -Contain 'Microsoft Admin Portals'
        $names | Should -Contain 'Microsoft Graph'
        $exo = @($script:Report.Workloads | Where-Object { $_.Workload -eq 'Exchange Online' })[0]
        $exo.Status | Should -Be 'Enforced'
        $exo.EnforcedPolicies | Should -Match 'Require MFA for Exchange Online'
        $teams = @($script:Report.Workloads | Where-Object { $_.Workload -eq 'Microsoft Teams' })[0]
        $teams.Status | Should -Not -Be 'Enforced'
        $script:Report.Summary.WorkloadsEnforced | Should -Be 1
        @($script:Report.Findings | Where-Object { $_.Section -eq 'Workload Coverage' -and $_.Status -eq 'Warning' }).Count | Should -Be 1
    }

    It 'estimates report-only policy impact from successful sign-ins by user and app' {
        $impact = @($script:Report.ReportOnlyImpact)
        $pilot = @($impact | Where-Object { $_.Policy -eq 'Require MFA for All Users (legacy pilot)' })[0]
        $pilot.MatchedSignIns | Should -Be 2
        $pilot.Users | Should -Be 2
        $pilot.Apps | Should -Be 2
        $pilot.UserBreakdown | Should -Match 'noah@contoso\.com \(1\)'
        $pilot.AppBreakdown | Should -Match 'Microsoft Teams \(1\)'
        $legacy = @($impact | Where-Object { $_.Policy -eq 'Block legacy authentication' })[0]
        $legacy.MatchedSignIns | Should -Be 1
        $script:Report.Summary.ReportOnlyPoliciesMatched | Should -Be 2
        $script:Report.Summary.ReportOnlyMatchedSignIns | Should -Be 3
    }
}

Describe 'Retry and throttle helpers' {
    It 'identifies throttling and transient Graph errors but not client errors' {
        $e429 = [System.Management.Automation.ErrorRecord]::new([System.Exception]::new('Response status code does not indicate success: 429 (Too Many Requests).'), 'Invoke', 'NotSpecified', $null)
        $e503 = [System.Management.Automation.ErrorRecord]::new([System.Exception]::new('ServiceUnavailable: 503'), 'Invoke', 'NotSpecified', $null)
        $e403 = [System.Management.Automation.ErrorRecord]::new([System.Exception]::new('Forbidden: 403'), 'Invoke', 'NotSpecified', $null)
        Test-CATransientGraphError -ErrorRecord $e429 | Should -BeTrue
        Test-CATransientGraphError -ErrorRecord $e503 | Should -BeTrue
        Test-CATransientGraphError -ErrorRecord $e403 | Should -BeFalse
    }

    It 'honours Retry-After when present and falls back to capped exponential backoff' {
        $e = [System.Management.Automation.ErrorRecord]::new([System.Exception]::new('429 TooManyRequests Retry-After: 7'), 'Invoke', 'NotSpecified', $null)
        Get-CAGraphRetryDelay -ErrorRecord $e -Attempt 1 | Should -Be 7000
        $plain = [System.Management.Automation.ErrorRecord]::new([System.Exception]::new('429 TooManyRequests'), 'Invoke', 'NotSpecified', $null)
        Get-CAGraphRetryDelay -ErrorRecord $plain -Attempt 1 -BaseDelayMs 500 | Should -Be 500
        Get-CAGraphRetryDelay -ErrorRecord $plain -Attempt 2 -BaseDelayMs 500 | Should -Be 1000
        Get-CAGraphRetryDelay -ErrorRecord $plain -Attempt 10 -BaseDelayMs 500 -MaxDelaySeconds 60 | Should -Be 60000
    }
}

Describe 'Drift comparison' {
    BeforeAll {
        $script:Current = Invoke-CAGapAnalysis -Data (Get-CASampleData)
        $script:Previous = Invoke-CAGapAnalysis -Data (Get-CASampleData)
        # Simulate vector changes: one resolved finding, one changed status and one new finding.
        $script:Previous.Findings = @($script:Previous.Findings | Where-Object { $_.Check -ne 'Named locations and trusted exclusions' })
        $first = @($script:Previous.Findings | Where-Object { $_.Status -eq 'Warning' })[0]
        $first.Status = 'OK'
        $script:Previous.Findings = @($script:Previous.Findings) + @([PSCustomObject]@{ Status = 'Warning'; Section = 'Sign-in Evidence'; Check = 'Legacy finding that was fixed'; Detail = 'old'; Remediation = 'old' })
    }

    It 'classifies new, resolved, changed and unchanged findings' {
        $drift = Compare-CAReport -Current $script:Current -Previous $script:Previous
        $drift.Compared | Should -BeTrue
        $drift.NewCount | Should -Be 1
        $drift.ResolvedCount | Should -Be 1
        $drift.ChangedCount | Should -Be 1
        $drift.UnchangedCount | Should -Be ($script:Current.Findings.Count - 2)
        @($drift.Items | Where-Object { $_.Change -eq 'Resolved' })[0].Check | Should -Be 'Legacy finding that was fixed'
        @($drift.Items | Where-Object { $_.Change -eq 'Changed' })[0].Status | Should -Not -Be @($drift.Items | Where-Object { $_.Change -eq 'Changed' })[0].PreviousStatus
    }

    It 'loads the latest matching previous report from the output folder' {
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("cagap-drift-" + [guid]::NewGuid().ToString('N'))
        try {
            $prevExport = Export-CAReport -Report $script:Previous -OutputDirectory $tmp
            $found = Get-CALatestPreviousReport -OutputDirectory $tmp -TenantId '11111111-2222-3333-4444-555555555555' -IsSample $true
            $found | Should -Not -BeNullOrEmpty
            $found.Folder | Should -Be $prevExport.Folder
            (Get-CALatestPreviousReport -OutputDirectory $tmp -TenantId 'other-tenant' -IsSample $true) | Should -BeNullOrEmpty
            (Get-CALatestPreviousReport -OutputDirectory $tmp -TenantId '11111111-2222-3333-4444-555555555555' -IsSample $false) | Should -BeNullOrEmpty
            $withDrift = Add-CAReportDrift -Report $script:Current -OutputDirectory $tmp -TenantId '11111111-2222-3333-4444-555555555555' -IsSample $true
            $withDrift.Drift.Compared | Should -BeTrue
            $withDrift.Drift.NewCount | Should -Be 1
        } finally {
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }

    It 'renders drift in the HTML and Markdown exports when present' {
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("cagap-driftrender-" + [guid]::NewGuid().ToString('N'))
        try {
            $report = Invoke-CAGapAnalysis -Data (Get-CASampleData)
            $null = Export-CAReport -Report $script:Previous -OutputDirectory $tmp
            $report = Add-CAReportDrift -Report $report -OutputDirectory $tmp -TenantId ([string]$report.Meta.TenantId) -IsSample $true
            $html = ConvertTo-CAHtmlReport -Report $report
            $md = ConvertTo-CAMarkdownReport -Report $report
            $html | Should -Match 'Drift vs Previous Report'
            $md | Should -Match '## Drift vs Previous Report'
            $md | Should -Match 'Legacy finding that was fixed'
        } finally {
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
}

Describe 'Unattended parameter surface and Teams payload' {
    It 'exposes unattended app-only parameters and keeps delegated defaults' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..' 'CAGapAnalyzer-GUI.ps1'), [ref]$null, [ref]$null)
        $paramNames = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        foreach ($p in @('Unattended', 'TenantId', 'ClientId', 'CertificateThumbprint', 'ClientSecret', 'TeamsWebhookUrl', 'OutputDirectory', 'SelfTest', 'ValidateOnly')) {
            $paramNames | Should -Contain $p
        }
    }

    It 'builds a Teams webhook summary payload from a report' {
        $report = Invoke-CAGapAnalysis -Data (Get-CASampleData)
        $payload = ConvertTo-CATeamsPayload -Report $report -ExportFolder 'C:\Reports\Sample'
        $payload['@type'] | Should -Be 'MessageCard'
        $payload.title | Should -Match 'SAMPLE DATA'
        $payload.text | Should -Match 'MFA coverage'
        $payload.text | Should -Match 'Report exported to'
    }
}
