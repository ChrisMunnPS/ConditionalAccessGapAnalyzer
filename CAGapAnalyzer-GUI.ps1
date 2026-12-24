#Requires -Version 5.1
<#
.SYNOPSIS
    WPF tool that analyses Microsoft Entra ID Conditional Access policies for MFA, admin and legacy-auth coverage gaps.

.DESCRIPTION
    Connects to Microsoft Graph (read-only), downloads Conditional Access policies, users, groups, directory
    roles, authentication-method registration details and recent sign-ins, then computes effective coverage:

      * Which enabled member accounts are covered by an enforced MFA policy (full, partial or none)
      * Which privileged (directory role) accounts - active and PIM eligible - are covered, MFA registered
        and have a phishing-resistant method registered
      * Whether legacy authentication is blocked by an enforced policy, only report-only, or not at all
      * Report-only policies with no enforced equivalent
      * Policies with no assignments, stale policies, broken group/user references
      * Exclusions of non-break-glass admins, block-all policies, guest coverage
      * Successful legacy-auth sign-ins and sign-ins that only matched report-only policies
      * Named locations and trusted-location exclusions behind partial coverage
      * Per-workload MFA coverage for Exchange Online, SharePoint/OneDrive, Teams, Azure management,
        Microsoft Admin Portals and Microsoft Graph
      * Report-only policy impact estimates from successful sign-ins (users and apps)
      * Drift against the previous report in the output folder (new, resolved, changed, unchanged findings)

    The window shows dashboard cards, a findings table with filters, Microsoft baseline, workload coverage,
    report-only impact, named locations, drift, uncovered/unregistered users, the policy inventory and
    sign-in evidence. Reports can be exported to HTML, Markdown, CSV, JSON and a remediation plan.

    Sample mode runs the same analysis against built-in fictitious data with no tenant connection.
    Unattended/scheduled mode runs app-only (certificate or client secret) and can post a summary to Teams.

.PARAMETER OutputDirectory
    Folder where exported reports are written. Defaults to .\Reports next to the script.

.PARAMETER ValidateOnly
    Loads the UI, verifies worker function injection, and exits without showing the window.

.PARAMETER SelfTest
    Runs the built-in sample analysis and writes the exports to -OutputDirectory without opening the window.

.PARAMETER Unattended
    Runs headless for scheduled tasks / Azure Automation. Requires -TenantId and app-only credentials
    (-ClientId with -CertificateThumbprint or -ClientSecret / CAGAP_CLIENT_SECRET).

.PARAMETER TenantId
    Tenant ID or domain for unattended app-only authentication.

.PARAMETER ClientId
    Application (client) ID for unattended app-only authentication.

.PARAMETER CertificateThumbprint
    Certificate thumbprint for app-only authentication (current user or local machine certificate store).

.PARAMETER ClientSecret
    Client secret for app-only authentication. Prefer the CAGAP_CLIENT_SECRET environment variable.

.PARAMETER TeamsWebhookUrl
    Optional Microsoft Teams incoming webhook URL for an unattended run summary. Also read from
    CAGAP_TEAMS_WEBHOOK. No webhook is posted unless this is supplied.

.NOTES
    Version : 1.2.0
    Requires: Windows PowerShell 5.1+ or PowerShell 7+ (Windows, STA thread for the GUI)
    Module  : Microsoft.Graph.Authentication (2.x)

    Required Microsoft Graph delegated permissions (all read-only for the GUI):
        Policy.Read.All, User.Read.All, Group.Read.All, Directory.Read.All,
        RoleManagement.Read.Directory, AuditLog.Read.All
    For app-only unattended runs, grant the equivalent application permissions and Reports.Read.All
    (for authentication-method registration details). Teams webhook posting is outbound only and never
    writes to Entra ID or Conditional Access.
#>

[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [switch]$ValidateOnly,
    [switch]$SelfTest,
    [switch]$Unattended,
    [string]$TenantId,
    [string]$ClientId,
    [string]$CertificateThumbprint,
    [string]$ClientSecret,
    [string]$TeamsWebhookUrl,
    [int]$MfaGoodPercent = 90,
    [int]$MfaWarnPercent = 60,
    [int]$StalePolicyDays = 180,
    [int]$SignInDays = 7
)

$script:ToolVersion = '1.2.0'
$script:RequiredGraphScopes = @(
    'Policy.Read.All',
    'User.Read.All',
    'Group.Read.All',
    'Directory.Read.All',
    'RoleManagement.Read.Directory',
    'AuditLog.Read.All'
)
$script:BreakGlassPattern = '(break.?glass|emergency|break.?fix)'
$script:LegacyClientApps = @('IMAP4', 'POP3', 'SMTP', 'Authenticated SMTP', 'Other clients', 'Exchange ActiveSync')
$script:WorkloadDefinitions = @(
    [PSCustomObject]@{ Name = 'Exchange Online'; AppIds = @('00000002-0000-0ff1-ce00-000000000000') }
    [PSCustomObject]@{ Name = 'SharePoint Online / OneDrive'; AppIds = @('00000003-0000-0ff1-ce00-000000000000') }
    [PSCustomObject]@{ Name = 'Microsoft Teams'; AppIds = @('cc15fd57-2c6c-4117-a88c-83b1d56b4bbe', '1fec8e78-bce4-4aaf-ab1b-5451cc387264') }
    [PSCustomObject]@{ Name = 'Azure management'; AppIds = @('797f4846-ba00-4fd7-ba43-dac1f8f63013') }
    [PSCustomObject]@{ Name = 'Microsoft Admin Portals'; AppIds = @('c44b4083-3bb0-49c1-b47d-974e53cbdf3c', 'MicrosoftAdminPortals', '497effe9-df71-4043-a8bb-14cf78c4b63b', '00000006-0000-0ff1-ce00-000000000000', '80ccca67-54bd-44ab-8625-4b79c4dc7775') }
    [PSCustomObject]@{ Name = 'Microsoft Graph'; AppIds = @('00000003-0000-0000-c000-000000000000') }
)

function Get-CAWorkloadDefinition {
    <# Built-in workload matrix definitions (self-contained so the worker runspace has them too). #>
    return @(
        [PSCustomObject]@{ Name = 'Exchange Online'; AppIds = @('00000002-0000-0ff1-ce00-000000000000') }
        [PSCustomObject]@{ Name = 'SharePoint Online / OneDrive'; AppIds = @('00000003-0000-0ff1-ce00-000000000000') }
        [PSCustomObject]@{ Name = 'Microsoft Teams'; AppIds = @('cc15fd57-2c6c-4117-a88c-83b1d56b4bbe', '1fec8e78-bce4-4aaf-ab1b-5451cc387264') }
        [PSCustomObject]@{ Name = 'Azure management'; AppIds = @('797f4846-ba00-4fd7-ba43-dac1f8f63013') }
        [PSCustomObject]@{ Name = 'Microsoft Admin Portals'; AppIds = @('c44b4083-3bb0-49c1-b47d-974e53cbdf3c', 'MicrosoftAdminPortals', '497effe9-df71-4043-a8bb-14cf78c4b63b', '00000006-0000-0ff1-ce00-000000000000', '80ccca67-54bd-44ab-8625-4b79c4dc7775') }
        [PSCustomObject]@{ Name = 'Microsoft Graph'; AppIds = @('00000003-0000-0000-c000-000000000000') }
    )
}

function Get-CARequiredGraphScope {
    <# Delegated read-only scopes required by the interactive GUI (self-contained for the worker runspace). #>
    return @('Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'Directory.Read.All', 'RoleManagement.Read.Directory', 'AuditLog.Read.All')
}

# ===================================================================================================
# LOGGING AND ERROR HELPERS
# ===================================================================================================

function Get-CAErrorText {
    param($ErrorRecord)
    if ($null -eq $ErrorRecord) { return 'Unknown error.' }
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) {
        return [string]$ErrorRecord.Exception.Message
    }
    if ($ErrorRecord -is [System.Exception]) { return [string]$ErrorRecord.Message }
    return [string]$ErrorRecord
}

function Write-CALog {
    <# Enqueues a log entry for the UI (and echoes to the worker host). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Sync,
        [ValidateSet('INFO', 'OK', 'WARN', 'ERROR', 'STEP')][string]$Level = 'INFO',
        [string]$Category = 'General',
        [Parameter(Mandatory)][string]$Message
    )
    $entry = [PSCustomObject]@{
        Time     = (Get-Date).ToString('HH:mm:ss')
        Level    = $Level
        Category = $Category
        Message  = $Message
    }
    if ($Sync -and $Sync.LogQueue) { $Sync.LogQueue.Enqueue($entry) }
    if ($Sync -and $Sync.Headless) {
        Write-Host ("[{0}] [{1}] [{2}] {3}" -f $entry.Time, $entry.Level, $entry.Category, $entry.Message)
    }
}

function Initialize-CAWorker {
    [CmdletBinding()]
    param($Sync, [string]$ToolVersion, [string]$GraphVersion)
    $Sync.ToolVersion = $ToolVersion
    $Sync.GraphVersion = $GraphVersion
    $Sync.Status = 'Ready.'
    Write-CALog -Sync $Sync -Level 'INFO' -Category 'Startup' -Message ("CA Gap Analyzer v{0} started. Microsoft.Graph.Authentication {1}." -f $ToolVersion, $(if ($GraphVersion) { $GraphVersion } else { 'not installed' }))
}

# ===================================================================================================
# GRAPH CONNECTION AND LIVE DATA COLLECTION
# ===================================================================================================

function Get-CAGraphRetryDelay {
    <# Returns the delay in milliseconds before retrying a throttled/transient Graph call. #>
    param($ErrorRecord, [int]$Attempt = 1, [int]$BaseDelayMs = 500, [int]$MaxDelaySeconds = 60)
    $retryAfter = $null
    try {
        if ($ErrorRecord -and $ErrorRecord.Exception -and $ErrorRecord.Exception.Response) {
            $resp = $ErrorRecord.Exception.Response
            if ($resp.Headers) {
                $ra = $resp.Headers.RetryAfter
                if ($ra) {
                    if ($ra.Delta) { $retryAfter = [double]$ra.Delta.TotalSeconds }
                    elseif ($ra.Date) { $retryAfter = ($ra.Date - [datetime]::UtcNow).TotalSeconds }
                }
                if ($null -eq $retryAfter) {
                    $raw = $null
                    if ($resp.Headers.TryGetValues('Retry-After', [ref]$raw)) {
                        foreach ($v in @($raw)) {
                            $parsed = 0.0
                            if ([double]::TryParse([string]$v, [ref]$parsed)) { $retryAfter = $parsed; break }
                        }
                    }
                }
            }
        }
    } catch { }
    if ($null -eq $retryAfter) {
        $msg = Get-CAErrorText $ErrorRecord
        if ($msg -match '(?i)retry[- ]after[:= ]+(\d+)') { $retryAfter = [double]$Matches[1] }
    }
    if ($null -eq $retryAfter) {
        $retryAfter = ($BaseDelayMs / 1000.0) * [math]::Pow(2, [math]::Max(0, $Attempt - 1))
    }
    if ($retryAfter -lt 0) { $retryAfter = 0 }
    if ($retryAfter -gt $MaxDelaySeconds) { $retryAfter = $MaxDelaySeconds }
    $ms = [int][math]::Ceiling($retryAfter * 1000)
    if ($ms -lt 1) { $ms = 1 }
    return $ms
}

function Test-CATransientGraphError {
    <# True for throttling (429) and transient 5xx/network errors that are safe to retry for read-only calls. #>
    param($ErrorRecord)
    $status = $null
    try {
        if ($ErrorRecord -and $ErrorRecord.Exception -and $ErrorRecord.Exception.Response -and $ErrorRecord.Exception.Response.StatusCode) {
            $status = [int]$ErrorRecord.Exception.Response.StatusCode
        }
    } catch { }
    if ($null -ne $status -and $status -in @(408, 429, 500, 502, 503, 504)) { return $true }
    $msg = Get-CAErrorText $ErrorRecord
    if ($msg -match '(?i)(\b429\b|TooManyRequests|throttl|ServiceUnavailable|\b503\b|\b504\b|GatewayTimeout|temporarily unavailable|connection (was )?closed|timed out|timeout)') { return $true }
    return $false
}

function Invoke-CAGraphRequest {
    <# Single read-only Graph request with Retry-After / exponential-backoff retry for 429 and transient failures. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [string]$Method = 'GET',
        [int]$MaxRetries = 5,
        [int]$BaseDelayMs = 500,
        [int]$MaxDelaySeconds = 60,
        [switch]$NoRetry,
        $Sync
    )
    $attempt = 0
    while ($true) {
        try {
            return (Invoke-MgGraphRequest -Method $Method -Uri $Uri -ErrorAction Stop)
        } catch {
            $attempt++
            if ($NoRetry -or $attempt -gt $MaxRetries -or -not (Test-CATransientGraphError -ErrorRecord $_)) { throw }
            $delayMs = Get-CAGraphRetryDelay -ErrorRecord $_ -Attempt $attempt -BaseDelayMs $BaseDelayMs -MaxDelaySeconds $MaxDelaySeconds
            if ($Sync) { Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message ("Graph request throttled/transient (attempt {0}/{1}); retrying in {2} ms: {3}" -f $attempt, $MaxRetries, $delayMs, $Uri) }
            Start-Sleep -Milliseconds $delayMs
        }
    }
}

function Connect-CAGraph {
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingConvertToSecureStringWithPlainText', '', Justification = 'App-only client secret is supplied at runtime by the operator via -ClientSecret or the CAGAP_CLIENT_SECRET environment variable.')]
    param(
        [Parameter(Mandatory)]$Sync,
        [string]$TenantId,
        [string]$ClientId,
        [string]$CertificateThumbprint,
        [string]$ClientSecret,
        [switch]$AppOnly
    )

    $Sync.Busy = $true
    $Sync.Status = 'Connecting to Microsoft Graph...'
    try {
        if (-not (Get-Module -ListAvailable -Name 'Microsoft.Graph.Authentication')) {
            throw 'Microsoft.Graph.Authentication is not installed. Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
        }
        Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
        $requiredScopes = @(Get-CARequiredGraphScope)
        $useAppOnly = ($AppOnly -or -not [string]::IsNullOrWhiteSpace($ClientId))
        if ($useAppOnly) {
            if ([string]::IsNullOrWhiteSpace($TenantId)) { throw 'TenantId is required for app-only (unattended) authentication.' }
            if ([string]::IsNullOrWhiteSpace($ClientId)) { throw 'ClientId is required for app-only (unattended) authentication.' }
            $connectParams = @{ TenantId = $TenantId.Trim(); NoWelcome = $true }
            if (-not [string]::IsNullOrWhiteSpace($CertificateThumbprint)) {
                $connectParams['ClientId'] = $ClientId.Trim()
                $connectParams['CertificateThumbprint'] = $CertificateThumbprint.Trim()
            } elseif (-not [string]::IsNullOrWhiteSpace($ClientSecret)) {
                $secureSecret = ConvertTo-SecureString -String $ClientSecret -AsPlainText -Force
                $connectParams['ClientSecretCredential'] = New-Object System.Management.Automation.PSCredential($ClientId.Trim(), $secureSecret)
            } else {
                throw 'App-only authentication requires -CertificateThumbprint or -ClientSecret (or CAGAP_CLIENT_SECRET).'
            }
        } else {
            $connectParams = @{ Scopes = $requiredScopes; NoWelcome = $true }
            if (-not [string]::IsNullOrWhiteSpace($TenantId)) { $connectParams['TenantId'] = $TenantId.Trim() }
        }
        Connect-MgGraph @connectParams -ErrorAction Stop
        $ctx = Get-MgContext
        if (-not $ctx) { throw 'Connect-MgGraph returned no context.' }

        $Sync.GraphConnected = $true
        $Sync.GraphAccount = [string]$ctx.Account
        $Sync.GraphTenantId = [string]$ctx.TenantId
        $Sync.GraphScopes = @($ctx.Scopes)
        $Sync.GraphAppOnly = [bool]$useAppOnly
        if (-not $useAppOnly) {
            $missing = @($requiredScopes | Where-Object { $_ -notin @($ctx.Scopes) })
            $Sync.MissingScopes = $missing
        } else {
            $missing = @()
            $Sync.MissingScopes = @()
        }

        Write-CALog -Sync $Sync -Level 'OK' -Category 'Connect' -Message ("Connected to Microsoft Graph as {0} (tenant {1}){2}." -f $ctx.Account, $ctx.TenantId, $(if ($useAppOnly) { ' using app-only authentication' } else { '' }))
        if ($useAppOnly) {
            Write-CALog -Sync $Sync -Level 'INFO' -Category 'Permissions' -Message 'App-only authentication in use; delegated scope validation skipped. Ensure application permissions are consented.'
        } else {
            Write-CALog -Sync $Sync -Level 'INFO' -Category 'Permissions' -Message ("Delegated scopes: {0}" -f (@($ctx.Scopes) -join ', '))
            if ($missing.Count -gt 0) {
                Write-CALog -Sync $Sync -Level 'WARN' -Category 'Permissions' -Message ("Missing required scopes: {0}. Some sections may be skipped." -f ($missing -join ', '))
            }
        }

        try {
            $org = Invoke-CAGraphRequest -Uri 'https://graph.microsoft.com/v1.0/organization?$select=displayName,id' -Sync $Sync
            $orgValue = @($org.value)
            if ($orgValue.Count -gt 0) {
                $Sync.TenantName = [string]$orgValue[0].displayName
                Write-CALog -Sync $Sync -Level 'INFO' -Category 'Connect' -Message ("Tenant: {0}" -f $Sync.TenantName)
            }
        } catch {
            Write-CALog -Sync $Sync -Level 'WARN' -Category 'Connect' -Message ("Could not read organization details: {0}" -f (Get-CAErrorText $_))
        }
    } catch {
        $Sync.GraphConnected = $false
        $Sync.LastError = Get-CAErrorText $_
        Write-CALog -Sync $Sync -Level 'ERROR' -Category 'Connect' -Message ("Graph connection failed: {0}" -f $Sync.LastError)
    } finally {
        $Sync.Busy = $false
        $Sync.Status = if ($Sync.GraphConnected) { 'Connected. Ready to analyse.' } else { 'Not connected.' }
    }
}

function Get-CAGraphCollection {
    <# Reads a Graph collection, following @odata.nextLink paging, with Retry-After/throttle retry on each page. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [int]$MaxItems = 50000,
        [int]$MaxRetries = 5,
        [int]$BaseDelayMs = 500,
        [int]$MaxDelaySeconds = 60,
        [switch]$NoRetry,
        $Sync
    )
    $items = New-Object System.Collections.Generic.List[object]
    $next = $Uri
    while ($next -and $items.Count -lt $MaxItems) {
        $attempt = 0
        while ($true) {
            try {
                $resp = Invoke-MgGraphRequest -Method GET -Uri $next -ErrorAction Stop
                break
            } catch {
                $attempt++
                if ($NoRetry -or $attempt -gt $MaxRetries -or -not (Test-CATransientGraphError -ErrorRecord $_)) { throw }
                $delayMs = Get-CAGraphRetryDelay -ErrorRecord $_ -Attempt $attempt -BaseDelayMs $BaseDelayMs -MaxDelaySeconds $MaxDelaySeconds
                if ($Sync) { Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message ("Graph collection throttled/transient (attempt {0}/{1}); retrying in {2} ms." -f $attempt, $MaxRetries, $delayMs) }
                Start-Sleep -Milliseconds $delayMs
            }
        }
        if ($null -eq $resp) { break }
        $value = $null
        if ($resp -is [System.Collections.IDictionary]) {
            if ($resp.Contains('value')) { $value = $resp['value'] }
            $next = if ($resp.Contains('@odata.nextLink')) { [string]$resp['@odata.nextLink'] } else { $null }
        } else {
            $value = $resp.value
            $next = [string]$resp.'@odata.nextLink'
        }
        if ($value) {
            foreach ($v in @($value)) {
                if ($items.Count -ge $MaxItems) { break }
                $items.Add($v)
            }
        }
        if (-not $next) { break }
    }
    return $items.ToArray()
}

function ConvertTo-CANormalizedPolicy {
    <# Flattens a Graph conditionalAccessPolicy into the analyser's policy shape. #>
    [CmdletBinding()]
    param($Policy)
    $cond = $Policy.conditions
    $usersCond = if ($cond) { $cond.users } else { $null }
    $appsCond = if ($cond) { $cond.applications } else { $null }
    $platCond = if ($cond) { $cond.platforms } else { $null }
    $locCond = if ($cond) { $cond.locations } else { $null }
    $grant = $Policy.grantControls

    $includeApps = @()
    if ($appsCond) {
        foreach ($a in @($appsCond.includeApplications)) {
            if ($null -eq $a) { continue }
            if ($a -is [string]) { $includeApps += $a }
            elseif ($a.PSObject.Properties['appId']) { $includeApps += [string]$a.appId }
        }
    }
    $excludeApps = @()
    if ($appsCond) {
        foreach ($a in @($appsCond.excludeApplications)) {
            if ($null -eq $a) { continue }
            if ($a -is [string]) { $excludeApps += $a }
            elseif ($a.PSObject.Properties['appId']) { $excludeApps += [string]$a.appId }
        }
    }

    $state = [string]$Policy.state
    if ($state -eq 'enabledForReportingButNotEnforced') { $state = 'reportOnly' }

    $authStrengthId = ''
    if ($grant -and $grant.authenticationStrength -and $grant.authenticationStrength.id) {
        $authStrengthId = [string]$grant.authenticationStrength.id
    }

    [PSCustomObject]@{
        id                  = [string]$Policy.id
        displayName         = [string]$Policy.displayName
        state               = $state
        createdDateTime     = $Policy.createdDateTime
        modifiedDateTime    = $Policy.modifiedDateTime
        includeUsers        = @($usersCond.includeUsers | Where-Object { $_ })
        excludeUsers        = @($usersCond.excludeUsers | Where-Object { $_ })
        includeGroups       = @($usersCond.includeGroups | Where-Object { $_ })
        excludeGroups       = @($usersCond.excludeGroups | Where-Object { $_ })
        includeRoles        = @($usersCond.includeRoles | Where-Object { $_ })
        excludeRoles        = @($usersCond.excludeRoles | Where-Object { $_ })
        includeApplications = @($includeApps)
        excludeApplications = @($excludeApps)
        includeUserActions  = @($appsCond.includeUserActions | Where-Object { $_ })
        includePlatforms    = @($platCond.includePlatforms | Where-Object { $_ })
        excludePlatforms    = @($platCond.excludePlatforms | Where-Object { $_ })
        includeLocations    = @($locCond.includeLocations | Where-Object { $_ })
        excludeLocations    = @($locCond.excludeLocations | Where-Object { $_ })
        clientAppTypes      = @($cond.clientAppTypes | Where-Object { $_ })
        signInRiskLevels    = @($cond.signInRiskLevels | Where-Object { $_ })
        userRiskLevels      = @($cond.userRiskLevels | Where-Object { $_ })
        grantControls       = @($grant.builtInControls | Where-Object { $_ })
        authenticationStrength = $authStrengthId
        grantOperator       = if ($grant) { [string]$grant.operator } else { '' }
    }
}

function Get-CALiveData {
    <# Collects everything the analyser needs from Graph into a normalised hashtable. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Sync, [int]$SignInDays = 7, [int]$GroupDelayMs = 40)

    $Sync.Busy = $true
    $Sync.Status = 'Collecting tenant data...'
    $data = @{
        IsSample  = $false
        TenantName = [string]$Sync.TenantName
        TenantId  = [string]$Sync.GraphTenantId
        Users     = @()
        Groups    = @()
        Roles     = @()
        EligibleRoleAssignments = @()
        NamedLocations = @()
        Policies  = @()
        SignIns   = @()
        Warnings  = @()
        CollectedAt = (Get-Date)
    }
    $warnings = New-Object System.Collections.Generic.List[string]
    try {
        Write-CALog -Sync $Sync -Level 'STEP' -Category 'Collect' -Message 'Reading Conditional Access policies...'
        try {
            $rawPolicies = Get-CAGraphCollection -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' -Sync $Sync
            $data.Policies = @($rawPolicies | ForEach-Object { ConvertTo-CANormalizedPolicy -Policy $_ })
            Write-CALog -Sync $Sync -Level 'OK' -Category 'Collect' -Message ("Collected {0} Conditional Access polic(ies)." -f @($data.Policies).Count)
        } catch {
            $msg = "Conditional Access policies unavailable: $(Get-CAErrorText $_)"
            $warnings.Add($msg); Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message $msg
        }

        try {
            $sdResp = Invoke-CAGraphRequest -Uri 'https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy' -Sync $Sync
            $sdValue = $null
            if ($sdResp -is [System.Collections.IDictionary]) { $sdValue = $sdResp['isEnabled'] } else { $sdValue = $sdResp.isEnabled }
            if ($null -ne $sdValue) {
                $data.SecurityDefaultsEnabled = [bool]$sdValue
                Write-CALog -Sync $Sync -Level 'INFO' -Category 'Collect' -Message ("Security Defaults enabled: {0}" -f $data.SecurityDefaultsEnabled)
            }
        } catch {
            $msg = "Security Defaults state unavailable: $(Get-CAErrorText $_)"
            $warnings.Add($msg); Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message $msg
        }

        Write-CALog -Sync $Sync -Level 'STEP' -Category 'Collect' -Message 'Reading named locations...'
        try {
            $rawLocations = Get-CAGraphCollection -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations' -Sync $Sync
            $locationList = New-Object System.Collections.Generic.List[object]
            foreach ($loc in $rawLocations) {
                $ipRanges = New-Object System.Collections.Generic.List[string]
                foreach ($range in @($loc.ipRanges)) {
                    if ($null -eq $range) { continue }
                    if ($range.cidrAddress) { $ipRanges.Add([string]$range.cidrAddress) }
                    elseif ($range.ipAddress) { $ipRanges.Add([string]$range.ipAddress) }
                }
                $countries = @()
                if ($loc.countriesAndRegions) { $countries = @($loc.countriesAndRegions | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
                $locationList.Add([PSCustomObject]@{
                        id                                 = [string]$loc.id
                        displayName                        = [string]$loc.displayName
                        type                               = [string]$loc.type
                        isTrusted                          = [bool]$loc.isTrusted
                        ipRanges                           = @($ipRanges.ToArray())
                        countriesAndRegions                = @($countries)
                        includeUnknownCountriesAndRegions  = [bool]$loc.includeUnknownCountriesAndRegions
                    })
            }
            $data.NamedLocations = $locationList.ToArray()
            Write-CALog -Sync $Sync -Level 'OK' -Category 'Collect' -Message ("Collected {0} named location(s)." -f $locationList.Count)
        } catch {
            $msg = "Named locations unavailable: $(Get-CAErrorText $_)"
            $warnings.Add($msg); Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message $msg
        }

        Write-CALog -Sync $Sync -Level 'STEP' -Category 'Collect' -Message 'Reading users...'
        try {
            $rawUsers = Get-CAGraphCollection -Uri 'https://graph.microsoft.com/v1.0/users?$select=id,displayName,userPrincipalName,accountEnabled,userType,onPremisesSyncEnabled&$top=999' -Sync $Sync
            $regByUpn = @{}
            $regAvailable = $false
            try {
                $regs = Get-CAGraphCollection -Uri 'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails?$top=999' -Sync $Sync
                foreach ($r in $regs) {
                    if ($r.userPrincipalName) { $regByUpn[([string]$r.userPrincipalName).ToLowerInvariant()] = $r }
                }
                $regAvailable = $true
                Write-CALog -Sync $Sync -Level 'OK' -Category 'Collect' -Message ("Collected MFA registration details for {0} user(s)." -f $regs.Count)
            } catch {
                $msg = "MFA registration details unavailable: $(Get-CAErrorText $_)"
                $warnings.Add($msg); Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message $msg
            }
            $data.Users = @(foreach ($u in $rawUsers) {
                    $upnKey = ([string]$u.userPrincipalName).ToLowerInvariant()
                    $reg = $regByUpn[$upnKey]
                    $methods = @()
                    if ($regAvailable -and $reg -and $reg.methodsRegistered) {
                        $methods = @($reg.methodsRegistered | Where-Object { $_ } | ForEach-Object { [string]$_ })
                    }
                    [PSCustomObject]@{
                        id                    = [string]$u.id
                        displayName           = [string]$u.displayName
                        userPrincipalName     = [string]$u.userPrincipalName
                        accountEnabled        = [bool]$u.accountEnabled
                        userType              = if ($u.userType) { [string]$u.userType } else { 'Member' }
                        onPremisesSyncEnabled = [bool]$u.onPremisesSyncEnabled
                        mfaRegistered         = if ($regAvailable -and $reg) { [bool]$reg.isMfaRegistered } elseif ($regAvailable) { $false } else { $null }
                        methodsRegistered     = @($methods)
                        phishingResistantRegistered = if ($regAvailable) { Test-CAPhishingResistantMethod -Methods $methods } else { $null }
                    }
                })
            Write-CALog -Sync $Sync -Level 'OK' -Category 'Collect' -Message ("Collected {0} user(s)." -f @($data.Users).Count)
        } catch {
            $msg = "Users unavailable: $(Get-CAErrorText $_)"
            $warnings.Add($msg); Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message $msg
        }

        Write-CALog -Sync $Sync -Level 'STEP' -Category 'Collect' -Message 'Reading groups and members...'
        try {
            $rawGroups = Get-CAGraphCollection -Uri 'https://graph.microsoft.com/v1.0/groups?$select=id,displayName,groupTypes,membershipRule&$top=999' -Sync $Sync
            $groupList = New-Object System.Collections.Generic.List[object]
            $groupIndex = 0
            foreach ($g in $rawGroups) {
                $memberIds = @()
                try {
                    $members = Get-CAGraphCollection -Uri ("https://graph.microsoft.com/v1.0/groups/{0}/members?`$select=id&`$top=999" -f $g.id) -MaxItems 10000 -Sync $Sync
                    $memberIds = @($members | ForEach-Object { [string]$_.id })
                } catch {
                    $warnings.Add("Members of group '$($g.displayName)' unavailable: $(Get-CAErrorText $_)")
                }
                $groupIndex++
                if ($GroupDelayMs -gt 0 -and $groupIndex -lt @($rawGroups).Count) { Start-Sleep -Milliseconds $GroupDelayMs }
                $groupList.Add([PSCustomObject]@{
                        id             = [string]$g.id
                        displayName    = [string]$g.displayName
                        groupTypes     = @($g.groupTypes)
                        membershipRule = [string]$g.membershipRule
                        memberIds      = @($memberIds)
                    })
            }
            $data.Groups = $groupList.ToArray()
            Write-CALog -Sync $Sync -Level 'OK' -Category 'Collect' -Message ("Collected {0} group(s)." -f @($data.Groups).Count)
        } catch {
            $msg = "Groups unavailable: $(Get-CAErrorText $_)"
            $warnings.Add($msg); Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message $msg
        }

        Write-CALog -Sync $Sync -Level 'STEP' -Category 'Collect' -Message 'Reading directory roles...'
        try {
            $rawRoles = Get-CAGraphCollection -Uri 'https://graph.microsoft.com/v1.0/directoryRoles?$select=id,displayName,roleTemplateId' -Sync $Sync
            $roleList = New-Object System.Collections.Generic.List[object]
            foreach ($r in $rawRoles) {
                $memberIds = @()
                try {
                    $members = Get-CAGraphCollection -Uri ("https://graph.microsoft.com/v1.0/directoryRoles/{0}/members?`$select=id&`$top=999" -f $r.id) -Sync $Sync
                    $memberIds = @($members | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.user' -or $_.id } | ForEach-Object { [string]$_.id })
                } catch {
                    $warnings.Add("Members of role '$($r.displayName)' unavailable: $(Get-CAErrorText $_)")
                }
                $roleList.Add([PSCustomObject]@{
                        id             = [string]$r.id
                        displayName    = [string]$r.displayName
                        roleTemplateId = [string]$r.roleTemplateId
                        memberIds      = @($memberIds)
                    })
            }
            $data.Roles = $roleList.ToArray()
            Write-CALog -Sync $Sync -Level 'OK' -Category 'Collect' -Message ("Collected {0} active directory role(s)." -f @($data.Roles).Count)
        } catch {
            $msg = "Directory roles unavailable: $(Get-CAErrorText $_)"
            $warnings.Add($msg); Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message $msg
        }

        Write-CALog -Sync $Sync -Level 'STEP' -Category 'Collect' -Message 'Reading PIM eligible role assignments...'
        try {
            $roleDefNames = @{}
            try {
                $roleDefs = Get-CAGraphCollection -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName' -Sync $Sync
                foreach ($rd in $roleDefs) { if ($rd.id) { $roleDefNames[[string]$rd.id] = [string]$rd.displayName } }
            } catch {
                Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message ("Role definitions unavailable; eligible role names may show IDs: {0}" -f (Get-CAErrorText $_))
            }
            foreach ($r in @($data.Roles)) {
                $rtid = [string]$r.roleTemplateId
                if ($rtid -and -not $roleDefNames.ContainsKey($rtid)) { $roleDefNames[$rtid] = [string]$r.displayName }
            }
            $rawEligible = Get-CAGraphCollection -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal($select=id,displayName,userPrincipalName,userType,accountEnabled)' -Sync $Sync
            $eligList = New-Object System.Collections.Generic.List[object]
            foreach ($e in $rawEligible) {
                $principalId = [string]$e.principalId
                if ([string]::IsNullOrWhiteSpace($principalId)) { continue }
                $rdId = [string]$e.roleDefinitionId
                $roleName = if ($roleDefNames.ContainsKey($rdId)) { $roleDefNames[$rdId] } else { $rdId }
                $eligList.Add([PSCustomObject]@{
                        principalId     = $principalId
                        roleTemplateId  = $rdId
                        roleDisplayName = $roleName
                        memberType      = [string]$e.memberType
                        startDateTime   = $e.startDateTime
                        endDateTime     = $e.endDateTime
                    })
            }
            $data.EligibleRoleAssignments = $eligList.ToArray()
            Write-CALog -Sync $Sync -Level 'OK' -Category 'Collect' -Message ("Collected {0} PIM eligible role assignment(s)." -f $eligList.Count)
        } catch {
            $msg = "PIM eligible role assignments unavailable (Entra ID P2 / RoleManagement.Read.Directory may be required): $(Get-CAErrorText $_)"
            $warnings.Add($msg); Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message $msg
        }

        Write-CALog -Sync $Sync -Level 'STEP' -Category 'Collect' -Message ("Reading sign-ins from the last {0} day(s)..." -f $SignInDays)
        try {
            $since = (Get-Date).AddDays(-1 * $SignInDays).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            $filter = [System.Uri]::EscapeDataString("createdDateTime ge $since")
            $rawSignIns = Get-CAGraphCollection -Uri ("https://graph.microsoft.com/v1.0/auditLogs/signIns?`$filter={0}&`$top=999" -f $filter) -MaxItems 5000 -Sync $Sync
            $data.SignIns = @(foreach ($s in $rawSignIns) {
                    $applied = @()
                    foreach ($ap in @($s.appliedConditionalAccessPolicies)) {
                        if ($null -eq $ap) { continue }
                        $applied += [PSCustomObject]@{ displayName = [string]$ap.displayName; result = [string]$ap.result }
                    }
                    [PSCustomObject]@{
                        userPrincipalName          = [string]$s.userPrincipalName
                        appDisplayName             = [string]$s.appDisplayName
                        clientAppUsed              = [string]$s.clientAppUsed
                        createdDateTime            = $s.createdDateTime
                        status                     = if ($s.status -and [int]$s.status.errorCode -eq 0) { 'success' } else { 'failure' }
                        conditionalAccessStatus    = [string]$s.conditionalAccessStatus
                        appliedConditionalAccessPolicies = @($applied)
                        ipAddress                  = [string]$s.ipAddress
                    }
                })
            Write-CALog -Sync $Sync -Level 'OK' -Category 'Collect' -Message ("Collected {0} sign-in record(s)." -f @($data.SignIns).Count)
        } catch {
            $msg = "Sign-in logs unavailable (Entra ID P1/P2 may be required): $(Get-CAErrorText $_)"
            $warnings.Add($msg); Write-CALog -Sync $Sync -Level 'WARN' -Category 'Collect' -Message $msg
        }

        $data.Warnings = $warnings.ToArray()
        $Sync.Data = $data
        Write-CALog -Sync $Sync -Level 'OK' -Category 'Collect' -Message 'Data collection complete.'
    } catch {
        $Sync.LastError = Get-CAErrorText $_
        Write-CALog -Sync $Sync -Level 'ERROR' -Category 'Collect' -Message ("Data collection failed: {0}" -f $Sync.LastError)
        throw
    } finally {
        $Sync.Busy = $false
        $Sync.Status = 'Data collected.'
    }
    return $data
}

# ===================================================================================================
# BUILT-IN SAMPLE DATA (fictitious Contoso tenant with deliberate gaps)
# ===================================================================================================

function Get-CASampleData {
    [CmdletBinding()]
    param()
    $now = Get-Date
    $u = {
        param($id, $name, $upn, $enabled, $type, $mfa, $methods = @())
        [PSCustomObject]@{
            id = $id; displayName = $name; userPrincipalName = $upn; accountEnabled = $enabled
            userType = $type; onPremisesSyncEnabled = $false; mfaRegistered = $mfa
            methodsRegistered = @($methods)
            phishingResistantRegistered = if ($null -eq $mfa) { $null } else { Test-CAPhishingResistantMethod -Methods @($methods) }
        }
    }
    $users = @(
        (& $u 'u01' 'Jane Doe' 'jane@contoso.com' $true 'Member' $true @('fido2', 'microsoftAuthenticatorPush'))
        (& $u 'u02' 'John Smith' 'john@contoso.com' $true 'Member' $true @('microsoftAuthenticatorPush', 'sms'))
        (& $u 'u03' 'Break Glass Admin' 'breakglass@contoso.com' $true 'Member' $true @('windowsHelloForBusiness', 'fido2'))
        (& $u 'u04' 'Priya Nair' 'priya@contoso.com' $true 'Member' $true @('microsoftAuthenticatorPush', 'softwareOath'))
        (& $u 'u05' 'Tom Becker' 'tom@contoso.com' $true 'Member' $false @())
        (& $u 'u06' 'Aisha Khan' 'aisha@contoso.com' $true 'Member' $true @('microsoftAuthenticatorPush'))
        (& $u 'u07' "Liam O'Brien" 'liam@contoso.com' $true 'Member' $false @())
        (& $u 'u08' 'Sophie Martin' 'sophie@contoso.com' $true 'Member' $true @('microsoftAuthenticatorPush', 'sms'))
        (& $u 'u09' 'Noah Wilson' 'noah@contoso.com' $true 'Member' $true @('passKeyDeviceBound'))
        (& $u 'u10' 'Mia Taylor' 'mia@contoso.com' $false 'Member' $false @())
        (& $u 'u11' 'Ethan Brown' 'ethan@contoso.com' $true 'Member' $true @('microsoftAuthenticatorPush'))
        (& $u 'u12' 'Ava Johnson' 'ava@contoso.com' $true 'Member' $true @('microsoftAuthenticatorPush', 'sms'))
        (& $u 'u13' 'Oliver Davis' 'oliver@contoso.com' $true 'Member' $false @())
        (& $u 'u14' 'Isla Thomas' 'isla@contoso.com' $true 'Member' $true @('microsoftAuthenticatorPush'))
        (& $u 'u15' 'Guest User' 'guest@fabrikam.com' $true 'Guest' $false @())
        (& $u 'u16' 'Guest Two' 'guest2@fabrikam.com' $true 'Guest' $true @('microsoftAuthenticatorPush'))
        (& $u 'u17' 'Carlos Mendes' 'carlos@contoso.com' $true 'Member' $true @('microsoftAuthenticatorPush'))
        (& $u 'u18' 'Grace Liu' 'grace@contoso.com' $true 'Member' $false @())
    )
    $groups = @(
        [PSCustomObject]@{ id = 'g1'; displayName = 'All Staff'; groupTypes = @(); membershipRule = ''; memberIds = @('u04', 'u05', 'u06', 'u07', 'u08', 'u09', 'u10', 'u11', 'u12', 'u14', 'u18') }
        [PSCustomObject]@{ id = 'g2'; displayName = 'IT Admins'; groupTypes = @(); membershipRule = ''; memberIds = @('u01', 'u02', 'u03') }
        [PSCustomObject]@{ id = 'g3'; displayName = 'Contractors'; groupTypes = @(); membershipRule = ''; memberIds = @('u17') }
    )
    $roles = @(
        [PSCustomObject]@{ id = 'r1'; displayName = 'Global Administrator'; roleTemplateId = '62e90394-69f5-4237-9190-012177145e10'; memberIds = @('u01', 'u03') }
        [PSCustomObject]@{ id = 'r2'; displayName = 'Exchange Administrator'; roleTemplateId = '29232cdf-9323-42fd-ade2-1d097af3e4de'; memberIds = @('u02') }
    )
    $eligible = @(
        [PSCustomObject]@{ principalId = 'u04'; roleTemplateId = 'fe930be7-5e62-47db-91af-98c3a49a38b1'; roleDisplayName = 'User Administrator'; memberType = 'Direct'; startDateTime = $now.AddDays(-60); endDateTime = $null }
        [PSCustomObject]@{ principalId = 'u17'; roleTemplateId = '29232cdf-9323-42fd-ade2-1d097af3e4de'; roleDisplayName = 'Exchange Administrator'; memberType = 'Direct'; startDateTime = $now.AddDays(-120); endDateTime = $null }
    )
    $namedLocations = @(
        [PSCustomObject]@{ id = 'nl1'; displayName = 'Corporate Offices'; type = 'ipNamedLocation'; isTrusted = $true; ipRanges = @('198.51.100.0/24', '203.0.113.0/24'); countriesAndRegions = @(); includeUnknownCountriesAndRegions = $false }
        [PSCustomObject]@{ id = 'nl2'; displayName = 'High Risk Countries'; type = 'countryNamedLocation'; isTrusted = $false; ipRanges = @(); countriesAndRegions = @('CN', 'RU'); includeUnknownCountriesAndRegions = $false }
    )
    $p = {
        param($id, $name, $state, $includeUsers, $excludeUsers, $includeGroups, $excludeGroups, $includeRoles, $includeApps, $clientAppTypes, $includePlatforms, $includeLocations, $excludeLocations, $grants, $operator, $modifiedDaysAgo, $excludePlatforms = @(), $includeUserActions = @(), $signInRiskLevels = @(), $userRiskLevels = @(), $authenticationStrength = '')
        [PSCustomObject]@{
            id = $id; displayName = $name; state = $state
            createdDateTime = $now.AddDays(-1 * $modifiedDaysAgo - 30); modifiedDateTime = $now.AddDays(-1 * $modifiedDaysAgo)
            includeUsers = @($includeUsers); excludeUsers = @($excludeUsers)
            includeGroups = @($includeGroups); excludeGroups = @($excludeGroups)
            includeRoles = @($includeRoles); excludeRoles = @()
            includeApplications = @($includeApps); excludeApplications = @()
            includeUserActions = @($includeUserActions)
            includePlatforms = @($includePlatforms); excludePlatforms = @($excludePlatforms)
            includeLocations = @($includeLocations); excludeLocations = @($excludeLocations)
            clientAppTypes = @($clientAppTypes); grantControls = @($grants); grantOperator = $operator
            signInRiskLevels = @($signInRiskLevels); userRiskLevels = @($userRiskLevels)
            authenticationStrength = $authenticationStrength
        }
    }
    $policies = @(
        (& $p 'p1' 'Require MFA for All Staff' 'enabled' @() @('u09') @('g1') @('g-deleted-contractors') @() @('All') @('all') @('all') @('All') @() @('mfa') 'OR' 45)
        (& $p 'p2' 'Require MFA and compliant device for admins' 'enabled' @() @('u03') @('g2') @() @() @('All') @('all') @('all') @('All') @() @('mfa', 'compliantDevice') 'AND' 20)
        (& $p 'p3' 'Block legacy authentication' 'reportOnly' @('All') @() @() @() @() @('All') @('exchangeActiveSync', 'other') @('all') @('All') @() @('block') 'OR' 60)
        (& $p 'p4' 'Require MFA for browser access - all users' 'enabled' @('All') @() @() @() @() @('All') @('browser') @('all') @('All') @() @('mfa') 'OR' 90)
        (& $p 'p5' 'Require MFA outside trusted locations' 'enabled' @('All') @() @() @() @() @('All') @('all') @('all') @('All') @('AllTrusted') @('mfa') 'OR' 120)
        (& $p 'p6' 'Require MFA for All Users (legacy pilot)' 'reportOnly' @('All') @() @() @() @() @('All') @('all') @('all') @('All') @() @('mfa') 'OR' 400)
        (& $p 'p7' 'Finance MFA pilot' 'disabled' @() @() @('g1') @() @() @('All') @('all') @('all') @('All') @() @('mfa') 'OR' 500)
        (& $p 'p8' 'Draft policy - no assignments' 'enabled' @() @() @() @() @() @('All') @('all') @('all') @('All') @() @('mfa') 'OR' 15)
        (& $p 'p9' 'Protect security info registration' 'enabled' @('All') @('u03') @() @() @() @() @('all') @('all') @('All') @('AllTrusted') @('mfa') 'OR' 30 @() @('urn:user:registersecurityinfo'))
        (& $p 'p10' 'Block unsupported device platforms' 'enabled' @('All') @() @() @() @() @('All') @('all') @('all') @('All') @() @('block') 'OR' 25 @('android', 'iOS', 'windows', 'macOS'))
        (& $p 'p11' 'Require MFA for risky sign-ins' 'enabled' @('All') @() @() @() @() @('All') @('all') @('all') @('All') @() @('mfa') 'OR' 40 @() @() @('high', 'medium'))
        (& $p 'p12' 'Require password change for high-risk users' 'reportOnly' @('All') @() @() @() @() @('All') @('all') @('all') @('All') @() @('passwordChange') 'OR' 50 @() @() @() @('high'))
        (& $p 'p13' 'Require MFA for Exchange Online' 'enabled' @('All') @() @() @() @() @('00000002-0000-0ff1-ce00-000000000000') @('all') @('all') @('All') @() @('mfa') 'OR' 35)
    )
    $signIns = @(
        [PSCustomObject]@{ userPrincipalName = 'tom@contoso.com'; appDisplayName = 'Office 365 Exchange Online'; clientAppUsed = 'IMAP4'; createdDateTime = $now.AddDays(-1).ToString('o'); status = 'success'; conditionalAccessStatus = 'notApplied'; appliedConditionalAccessPolicies = @(); ipAddress = '203.0.113.10' }
        [PSCustomObject]@{ userPrincipalName = 'liam@contoso.com'; appDisplayName = 'Office 365 Exchange Online'; clientAppUsed = 'POP3'; createdDateTime = $now.AddDays(-2).ToString('o'); status = 'success'; conditionalAccessStatus = 'notApplied'; appliedConditionalAccessPolicies = @(); ipAddress = '198.51.100.24' }
        [PSCustomObject]@{ userPrincipalName = 'ava@contoso.com'; appDisplayName = 'Office 365 Exchange Online'; clientAppUsed = 'IMAP4'; createdDateTime = $now.AddDays(-2).ToString('o'); status = 'success'; conditionalAccessStatus = 'success'; appliedConditionalAccessPolicies = @([PSCustomObject]@{ displayName = 'Block legacy authentication'; result = 'reportOnlySuccess' }); ipAddress = '192.0.2.55' }
        [PSCustomObject]@{ userPrincipalName = 'jane@contoso.com'; appDisplayName = 'Microsoft Teams'; clientAppUsed = 'Browser'; createdDateTime = $now.AddDays(-1).ToString('o'); status = 'success'; conditionalAccessStatus = 'success'; appliedConditionalAccessPolicies = @([PSCustomObject]@{ displayName = 'Require MFA and compliant device for admins'; result = 'success' }); ipAddress = '192.0.2.20' }
        [PSCustomObject]@{ userPrincipalName = 'noah@contoso.com'; appDisplayName = 'Microsoft Teams'; clientAppUsed = 'Browser'; createdDateTime = $now.AddHours(-8).ToString('o'); status = 'success'; conditionalAccessStatus = 'success'; appliedConditionalAccessPolicies = @([PSCustomObject]@{ displayName = 'Require MFA for All Users (legacy pilot)'; result = 'reportOnlySuccess' }); ipAddress = '192.0.2.31' }
        [PSCustomObject]@{ userPrincipalName = 'sophie@contoso.com'; appDisplayName = 'SharePoint Online'; clientAppUsed = 'Browser'; createdDateTime = $now.AddHours(-5).ToString('o'); status = 'success'; conditionalAccessStatus = 'success'; appliedConditionalAccessPolicies = @([PSCustomObject]@{ displayName = 'Require MFA for All Users (legacy pilot)'; result = 'reportOnlySuccess' }, [PSCustomObject]@{ displayName = 'Block legacy authentication'; result = 'notApplied' }); ipAddress = '192.0.2.42' }
    )
    return @{
        IsSample = $true
        TenantName = 'Contoso Ltd (Sample)'
        TenantId = '11111111-2222-3333-4444-555555555555'
        Users = $users
        Groups = $groups
        Roles = $roles
        EligibleRoleAssignments = $eligible
        NamedLocations = $namedLocations
        Policies = $policies
        SignIns = $signIns
        Warnings = @()
        CollectedAt = $now
        SecurityDefaultsEnabled = $false
    }
}

# ===================================================================================================
# ANALYSIS ENGINE (pure functions — no Graph calls, fully testable)
# ===================================================================================================

function Test-CAPhishingResistantMethod {
    <# True when the registered authentication methods include at least one phishing-resistant method. #>
    param([string[]]$Methods)
    $phishingResistant = @(
        'fido2', 'fido2securitykey', 'windowshelloforbusiness', 'x509certificate',
        'passkey', 'passkeydevicebound', 'passkeydeviceboundauthenticator', 'passkeydeviceboundwindowshello', 'passkeysynced',
        'macossecurityenclavekey'
    )
    foreach ($m in @($Methods)) {
        if ($m -and ($phishingResistant -contains ([string]$m).ToLowerInvariant())) { return $true }
    }
    return $false
}

function Test-CAIsBreakGlass {
    param($User)
    if ($null -eq $User) { return $false }
    $pattern = '(break.?glass|emergency|break.?fix)'
    return (([string]$User.displayName -match $pattern) -or ([string]$User.userPrincipalName -match $pattern))
}

function Get-CAPolicyUserMatch {
    <# Returns Included / Excluded / Applies for a user against one policy. #>
    param($Policy, [string]$UserId, [string[]]$UserGroupIds, [string[]]$UserRoleTemplateIds)
    $includeUsers = @($Policy.includeUsers)
    $excludeUsers = @($Policy.excludeUsers)
    $includeGroups = @($Policy.includeGroups)
    $excludeGroups = @($Policy.excludeGroups)
    $includeRoles = @($Policy.includeRoles)
    $excludeRoles = @($Policy.excludeRoles)

    $included = $false
    if ($includeUsers -contains 'All' -or $includeUsers -contains $UserId) { $included = $true }
    if (-not $included -and $includeGroups.Count -gt 0) {
        foreach ($g in $includeGroups) { if ($UserGroupIds -contains $g) { $included = $true; break } }
    }
    if (-not $included -and $includeRoles.Count -gt 0) {
        foreach ($r in $includeRoles) { if ($UserRoleTemplateIds -contains $r) { $included = $true; break } }
    }

    $excluded = $false
    if ($excludeUsers -contains 'All' -or $excludeUsers -contains $UserId) { $excluded = $true }
    if (-not $excluded -and $excludeGroups.Count -gt 0) {
        foreach ($g in $excludeGroups) { if ($UserGroupIds -contains $g) { $excluded = $true; break } }
    }
    if (-not $excluded -and $excludeRoles.Count -gt 0) {
        foreach ($r in $excludeRoles) { if ($UserRoleTemplateIds -contains $r) { $excluded = $true; break } }
    }
    return [PSCustomObject]@{ Included = $included; Excluded = $excluded; Applies = ($included -and -not $excluded) }
}

function Test-CAPolicyGrantsMfa {
    <# True when the policy requires MFA via the built-in mfa control or any authentication strength. #>
    param($Policy)
    if ($null -eq $Policy) { return $false }
    if (@($Policy.grantControls) -contains 'mfa') { return $true }
    if ($Policy.PSObject.Properties['authenticationStrength'] -and -not [string]::IsNullOrWhiteSpace([string]$Policy.authenticationStrength)) { return $true }
    return $false
}

function Test-CAPolicyIsPhishingResistant {
    param($Policy)
    if ($null -eq $Policy) { return $false }
    if (-not $Policy.PSObject.Properties['authenticationStrength']) { return $false }
    return ([string]$Policy.authenticationStrength -eq '00000000-0000-0000-0000-000000000004')
}

function Test-CAPolicyFullScope {
    <# True when the policy applies to all apps, platforms and locations and covers the client app types for the purpose (Mfa or Legacy). #>
    param($Policy, [ValidateSet('Mfa', 'Legacy', 'Any')][string]$Purpose = 'Any')
    # User-action policies (e.g. register security information) and risk-conditioned policies never provide
    # full all-sign-in coverage.
    if (@($Policy.includeUserActions).Count -gt 0) { return $false }
    if (@($Policy.signInRiskLevels).Count -gt 0) { return $false }
    if (@($Policy.userRiskLevels).Count -gt 0) { return $false }
    $apps = @($Policy.includeApplications)
    if ($apps -notcontains 'All') { return $false }
    if (@($Policy.excludeApplications).Count -gt 0) { return $false }
    $plat = @($Policy.includePlatforms)
    if ($plat.Count -gt 0 -and $plat -notcontains 'all') { return $false }
    if (@($Policy.excludePlatforms).Count -gt 0) { return $false }
    $loc = @($Policy.includeLocations)
    if ($loc.Count -gt 0 -and $loc -notcontains 'All') { return $false }
    if (@($Policy.excludeLocations).Count -gt 0) { return $false }
    $types = @($Policy.clientAppTypes)
    if ($Purpose -eq 'Mfa') {
        if ($types -contains 'all') { return $true }
        return (($types -contains 'browser') -and ($types -contains 'mobileAppsAndDesktopClients'))
    }
    if ($Purpose -eq 'Legacy') {
        if ($types -contains 'all') { return $true }
        return (($types -contains 'exchangeActiveSync') -and ($types -contains 'other'))
    }
    return ($types -contains 'all')
}

function Get-CAPolicyDisplayState {
    param([string]$State)
    switch ($State) {
        'enabled' { return 'Enabled' }
        'reportOnly' { return 'Report-only' }
        'disabled' { return 'Disabled' }
        default { return $State }
    }
}

function Test-CAPolicyCoversWorkload {
    <# True when the policy requires MFA for full-scope sign-ins to the workload (all apps or one of the workload app IDs). #>
    param($Policy, [string[]]$AppIds)
    if ($null -eq $Policy) { return $false }
    if (@($Policy.includeUserActions).Count -gt 0) { return $false }
    if (@($Policy.signInRiskLevels).Count -gt 0) { return $false }
    if (@($Policy.userRiskLevels).Count -gt 0) { return $false }
    if (-not (Test-CAPolicyGrantsMfa -Policy $Policy)) { return $false }
    $apps = @($Policy.includeApplications)
    $targets = ($apps -contains 'All')
    if (-not $targets) {
        foreach ($a in @($AppIds)) { if ($apps -contains $a) { $targets = $true; break } }
    }
    if (-not $targets) { return $false }
    if ($apps -contains 'All') {
        $excluded = @($Policy.excludeApplications)
        $allExcluded = $true
        foreach ($a in @($AppIds)) { if ($excluded -notcontains $a) { $allExcluded = $false; break } }
        if ($allExcluded) { return $false }
    }
    $plat = @($Policy.includePlatforms)
    if ($plat.Count -gt 0 -and $plat -notcontains 'all') { return $false }
    if (@($Policy.excludePlatforms).Count -gt 0) { return $false }
    $loc = @($Policy.includeLocations)
    if ($loc.Count -gt 0 -and $loc -notcontains 'All') { return $false }
    if (@($Policy.excludeLocations).Count -gt 0) { return $false }
    $types = @($Policy.clientAppTypes)
    if ($types -contains 'all') { return $true }
    return (($types -contains 'browser') -and ($types -contains 'mobileAppsAndDesktopClients'))
}

function Get-CANamedLocationTypeText {
    param([string]$Type)
    switch ($Type) {
        'ipNamedLocation' { return 'IP' }
        'countryNamedLocation' { return 'Country' }
        default { return $Type }
    }
}

function Get-CANamedLocationDetail {
    <# Human-readable IP ranges / countries for one named location. #>
    param($Location)
    if ($null -eq $Location) { return '' }
    $parts = @()
    if (@($Location.ipRanges).Count -gt 0) { $parts += (@($Location.ipRanges | Sort-Object) -join ', ') }
    if (@($Location.countriesAndRegions).Count -gt 0) { $parts += ('Countries: ' + (@($Location.countriesAndRegions | Sort-Object) -join ', ')) }
    if ($Location.includeUnknownCountriesAndRegions) { $parts += 'Includes unknown countries/regions' }
    if ($parts.Count -eq 0) { return '(no ranges or countries)' }
    return ($parts -join '; ')
}

function Get-CALocationDisplayText {
    <# Resolves policy include/exclude location IDs to readable named-location text. #>
    param($Policy, $NamedLocations)
    $byId = @{}
    foreach ($nl in @($NamedLocations)) { if ($nl.id) { $byId[[string]$nl.id] = $nl } }
    $describe = {
        param([string]$Id)
        if ($Id -eq 'All') { return 'All' }
        if ($Id -eq 'AllTrusted') {
            $trusted = @($NamedLocations | Where-Object { $_.isTrusted -eq $true })
            if ($trusted.Count -gt 0) { return ('All trusted locations [' + (@($trusted | ForEach-Object { $_.displayName }) -join ', ') + ']') }
            return 'All trusted locations'
        }
        if ($byId.ContainsKey($Id)) {
            $nl = $byId[$Id]
            $trust = if ($nl.isTrusted) { ', trusted' } else { '' }
            return ("{0} [{1}{2}]" -f $nl.displayName, (Get-CANamedLocationDetail -Location $nl), $trust)
        }
        return ("{0} (unknown named location)" -f $Id)
    }
    $inc = @($Policy.includeLocations | Where-Object { $_ } | ForEach-Object { & $describe ([string]$_) })
    $exc = @($Policy.excludeLocations | Where-Object { $_ } | ForEach-Object { & $describe ([string]$_) })
    $incText = if ($inc.Count -gt 0) { $inc -join ', ' } else { 'All' }
    $excText = if ($exc.Count -gt 0) { $exc -join ', ' } else { '(none)' }
    return ("Include: {0}; Exclude: {1}" -f $incText, $excText)
}

function Get-CARemediationOwner {
    param([string]$Section)
    switch ($Section) {
        'Admin Protection' { return 'Identity & Access Management' }
        'MFA Coverage' { return 'Identity & Access Management' }
        'MFA Registration' { return 'Identity & Access Management' }
        'Legacy Authentication' { return 'Messaging / Identity' }
        'Exclusions' { return 'Identity & Access Management' }
        'Guest Access' { return 'Collaboration / Identity' }
        'Sign-in Evidence' { return 'Security Operations' }
        'Policy Hygiene' { return 'Identity & Access Management' }
        'Microsoft Baseline' { return 'Identity & Access Management' }
        'Workload Coverage' { return 'Identity & Access Management' }
        'Named Locations' { return 'Network / Identity' }
        default { return 'Identity & Access Management' }
    }
}

function Get-CAReportFindingKey {
    param($Finding)
    return ("{0}|{1}" -f [string]$Finding.Section, [string]$Finding.Check)
}

function Compare-CAReport {
    <# Compares the current report findings against a previous report (new / resolved / changed / unchanged). #>
    param([Parameter(Mandatory)]$Current, [Parameter(Mandatory)]$Previous)
    $prevMap = @{}
    foreach ($f in @($Previous.Findings)) {
        $key = Get-CAReportFindingKey -Finding $f
        $prevMap[$key] = $f
    }
    $currMap = @{}
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($f in @($Current.Findings)) {
        $key = Get-CAReportFindingKey -Finding $f
        $currMap[$key] = $f
        if ($prevMap.ContainsKey($key)) {
            $pf = $prevMap[$key]
            if ([string]$pf.Status -ne [string]$f.Status) {
                $items.Add([PSCustomObject]@{ Change = 'Changed'; Status = [string]$f.Status; PreviousStatus = [string]$pf.Status; Section = [string]$f.Section; Check = [string]$f.Check; Detail = [string]$f.Detail; PreviousDetail = [string]$pf.Detail })
            } else {
                $items.Add([PSCustomObject]@{ Change = 'Unchanged'; Status = [string]$f.Status; PreviousStatus = [string]$pf.Status; Section = [string]$f.Section; Check = [string]$f.Check; Detail = [string]$f.Detail; PreviousDetail = [string]$pf.Detail })
            }
        } else {
            $items.Add([PSCustomObject]@{ Change = 'New'; Status = [string]$f.Status; PreviousStatus = ''; Section = [string]$f.Section; Check = [string]$f.Check; Detail = [string]$f.Detail; PreviousDetail = '' })
        }
    }
    foreach ($pf in @($Previous.Findings)) {
        $key = Get-CAReportFindingKey -Finding $pf
        if (-not $currMap.ContainsKey($key)) {
            $items.Add([PSCustomObject]@{ Change = 'Resolved'; Status = ''; PreviousStatus = [string]$pf.Status; Section = [string]$pf.Section; Check = [string]$pf.Check; Detail = ''; PreviousDetail = [string]$pf.Detail })
        }
    }
    $order = @{ 'New' = 0; 'Changed' = 1; 'Resolved' = 2; 'Unchanged' = 3 }
    $sorted = @($items | Sort-Object @{ Expression = { $order[[string]$_.Change] } }, Section, Check)
    $curSum = $Current.Summary
    $prevSum = $Previous.Summary
    $mfaDelta = $null
    try { $mfaDelta = [math]::Round(([double]$curSum.MfaCoveredPercent - [double]$prevSum.MfaCoveredPercent), 1) } catch { }
    return [PSCustomObject]@{
        Compared              = $true
        PreviousGeneratedAt   = [string]$Previous.Meta.GeneratedAt
        PreviousTenantName    = [string]$Previous.Meta.TenantName
        NewCount              = @($sorted | Where-Object { $_.Change -eq 'New' }).Count
        ResolvedCount         = @($sorted | Where-Object { $_.Change -eq 'Resolved' }).Count
        ChangedCount          = @($sorted | Where-Object { $_.Change -eq 'Changed' }).Count
        UnchangedCount        = @($sorted | Where-Object { $_.Change -eq 'Unchanged' }).Count
        MfaCoveredPercentDelta = $mfaDelta
        PreviousFindingsCritical = $prevSum.FindingsCritical
        PreviousFindingsWarning  = $prevSum.FindingsWarning
        PreviousFindingsOk       = $prevSum.FindingsOk
        Items                 = @($sorted)
    }
}

function Get-CALatestPreviousReport {
    <# Loads the newest CAGapReport.json in OutputDirectory that matches the tenant/sample mode. #>
    param([string]$OutputDirectory, [string]$TenantId, [bool]$IsSample = $false)
    if ([string]::IsNullOrWhiteSpace($OutputDirectory) -or -not (Test-Path -LiteralPath $OutputDirectory)) { return $null }
    $folders = @(Get-ChildItem -LiteralPath $OutputDirectory -Directory -Filter 'CAGapReport_*' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    foreach ($folder in $folders) {
        $jsonPath = Join-Path $folder.FullName 'CAGapReport.json'
        if (-not (Test-Path -LiteralPath $jsonPath)) { continue }
        try {
            $report = Get-Content -LiteralPath $jsonPath -Raw -ErrorAction Stop | ConvertFrom-Json
            if (-not $report -or -not $report.Meta -or -not $report.Summary) { continue }
            if ([string]$report.Meta.TenantId -ne [string]$TenantId) { continue }
            if ([bool]$report.Meta.IsSample -ne [bool]$IsSample) { continue }
            return [PSCustomObject]@{ Report = $report; Folder = $folder.FullName; JsonPath = $jsonPath; LastWriteTime = $folder.LastWriteTime }
        } catch {
            continue
        }
    }
    return $null
}

function Add-CAReportDrift {
    <# Compares a report against the latest matching previous report in OutputDirectory and stores it in Report.Drift. #>
    param([Parameter(Mandatory)]$Report, [string]$OutputDirectory, [string]$TenantId, [bool]$IsSample = $false)
    $prev = Get-CALatestPreviousReport -OutputDirectory $OutputDirectory -TenantId $TenantId -IsSample $IsSample
    if ($prev) {
        $Report.Drift = Compare-CAReport -Current $Report -Previous $prev.Report
    }
    return $Report
}

function ConvertTo-CATeamsPayload {
    <# Builds a Microsoft Teams incoming webhook MessageCard summarising an unattended run. #>
    param([Parameter(Mandatory)]$Report, [string]$ExportFolder = '')
    $s = $Report.Summary
    $theme = if ($s.FindingsCritical -gt 0) { 'B42318' } elseif ($s.FindingsWarning -gt 0) { 'B25E09' } else { '0F7B3E' }
    $title = "Conditional Access & MFA Gap Report - {0}" -f $Report.Meta.TenantName
    if ($Report.Meta.IsSample) { $title = $title + ' (SAMPLE DATA)' }
    $lines = @(
        ("MFA coverage: **{0}%** ({1}/{2} enabled members)" -f $s.MfaCoveredPercent, $s.MfaCoveredUsers, $s.EnabledMembers)
        ("Admins covered: **{0}/{1}** ({2} PIM eligible, {3} phishing-resistant)" -f $s.AdminsCovered, $s.AdminsTotal, $s.AdminsPimEligible, $s.AdminsPhishingResistant)
        ("Legacy authentication: **{0}** ({1} successful legacy sign-in(s))" -f $s.LegacyStatus, $s.LegacySignIns)
        ("Microsoft baseline: **{0}/{1}** enforced ({2} partial, {3} report-only, {4} not configured)" -f $s.BaselineEnforced, $s.BaselineTotal, $s.BaselinePartial, $s.BaselineReportOnly, $s.BaselineNotConfigured)
        ("Findings: **{0} critical**, **{1} warning**, **{2} OK**" -f $s.FindingsCritical, $s.FindingsWarning, $s.FindingsOk)
    )
    $critical = @($Report.Findings | Where-Object { $_.Status -eq 'Critical' })
    foreach ($f in @($critical | Select-Object -First 5)) { $lines += ("- CRITICAL: {0} - {1}" -f $f.Check, $f.Detail) }
    if ($ExportFolder) { $lines += ("Report exported to: {0}" -f $ExportFolder) }
    return [ordered]@{
        '@type'      = 'MessageCard'
        '@context'   = 'http://schema.org/extensions'
        summary      = $title
        themeColor   = $theme
        title        = $title
        text         = ($lines -join "`n`n")
    }
}

function Send-CATeamsSummary {
    <# Posts a summary MessageCard to a Teams incoming webhook (outbound only). #>
    param([Parameter(Mandatory)][string]$WebhookUrl, [Parameter(Mandatory)]$Report, [string]$ExportFolder = '')
    $payload = ConvertTo-CATeamsPayload -Report $Report -ExportFolder $ExportFolder
    $body = $payload | ConvertTo-Json -Depth 5
    $null = Invoke-RestMethod -Uri $WebhookUrl -Method Post -ContentType 'application/json' -Body $body -ErrorAction Stop
}

function Invoke-CAGapAnalysis {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Data,
        [int]$MfaGoodPercent = 90,
        [int]$MfaWarnPercent = 60,
        [int]$StalePolicyDays = 180,
        [int]$SignInDays = 7
    )

    $now = Get-Date
    $thresholds = [ordered]@{
        MfaGoodPercent = $MfaGoodPercent
        MfaWarnPercent = $MfaWarnPercent
        StalePolicyDays = $StalePolicyDays
        SignInDays = $SignInDays
    }

    $users = @($Data.Users)
    $groups = @($Data.Groups)
    $roles = @($Data.Roles)
    $policies = @($Data.Policies)
    $signIns = @($Data.SignIns)
    $warnings = @($Data.Warnings)
    $namedLocations = @()
    if ($Data.NamedLocations) { $namedLocations = @($Data.NamedLocations) }
    $workloadDefs = @(Get-CAWorkloadDefinition)

    # ---- Lookup maps ------------------------------------------------------------------------------
    $userById = @{}
    foreach ($usr in $users) { $userById[[string]$usr.id] = $usr }
    $groupById = @{}
    $userGroupIds = @{}
    foreach ($g in $groups) {
        $gid = [string]$g.id
        $groupById[$gid] = $g
        foreach ($m in @($g.memberIds)) {
            $mid = [string]$m
            if (-not $userGroupIds.ContainsKey($mid)) { $userGroupIds[$mid] = New-Object System.Collections.Generic.List[string] }
            $userGroupIds[$mid].Add($gid)
        }
    }
    $userRoleTemplates = @{}
    $userRoleNames = @{}
    $userActiveRoleNames = @{}
    $userEligibleRoleNames = @{}
    $activeAdminIds = New-Object System.Collections.Generic.HashSet[string]
    $eligibleAdminIds = New-Object System.Collections.Generic.HashSet[string]
    $adminIds = New-Object System.Collections.Generic.HashSet[string]
    $roleTemplatesKnown = New-Object System.Collections.Generic.HashSet[string]
    foreach ($r in $roles) {
        $tid = [string]$r.roleTemplateId
        if ($tid) { $null = $roleTemplatesKnown.Add($tid) }
        foreach ($m in @($r.memberIds)) {
            $mid = [string]$m
            $null = $activeAdminIds.Add($mid)
            $null = $adminIds.Add($mid)
            if (-not $userRoleTemplates.ContainsKey($mid)) { $userRoleTemplates[$mid] = New-Object System.Collections.Generic.List[string] }
            if ($tid -and -not $userRoleTemplates[$mid].Contains($tid)) { $userRoleTemplates[$mid].Add($tid) }
            if (-not $userRoleNames.ContainsKey($mid)) { $userRoleNames[$mid] = New-Object System.Collections.Generic.List[string] }
            if (-not $userRoleNames[$mid].Contains([string]$r.displayName)) { $userRoleNames[$mid].Add([string]$r.displayName) }
            if (-not $userActiveRoleNames.ContainsKey($mid)) { $userActiveRoleNames[$mid] = New-Object System.Collections.Generic.List[string] }
            if (-not $userActiveRoleNames[$mid].Contains([string]$r.displayName)) { $userActiveRoleNames[$mid].Add([string]$r.displayName) }
        }
    }

    # PIM eligible role assignments. These users can activate the role, so they are included in admin
    # coverage, registration and policy-role matching. A principal can be a user or a role-assignable group.
    $eligibleRoleAssignments = @()
    if ($Data.EligibleRoleAssignments) { $eligibleRoleAssignments = @($Data.EligibleRoleAssignments) }
    foreach ($e in $eligibleRoleAssignments) {
        $principal = [string]$e.principalId
        if ([string]::IsNullOrWhiteSpace($principal)) { continue }
        $tid = [string]$e.roleTemplateId
        if ($tid) { $null = $roleTemplatesKnown.Add($tid) }
        $rname = if ($e.roleDisplayName) { [string]$e.roleDisplayName } elseif ($tid) { $tid } else { 'Unknown role' }
        $targets = @()
        if ($userById.ContainsKey($principal)) { $targets = @($principal) }
        elseif ($groupById.ContainsKey($principal)) { $targets = @($groupById[$principal].memberIds | ForEach-Object { [string]$_ }) }
        foreach ($mid in $targets) {
            if (-not $userById.ContainsKey($mid)) { continue }
            $null = $eligibleAdminIds.Add($mid)
            $null = $adminIds.Add($mid)
            if (-not $userRoleTemplates.ContainsKey($mid)) { $userRoleTemplates[$mid] = New-Object System.Collections.Generic.List[string] }
            if ($tid -and -not $userRoleTemplates[$mid].Contains($tid)) { $userRoleTemplates[$mid].Add($tid) }
            if (-not $userRoleNames.ContainsKey($mid)) { $userRoleNames[$mid] = New-Object System.Collections.Generic.List[string] }
            if (-not $userRoleNames[$mid].Contains($rname)) { $userRoleNames[$mid].Add($rname) }
            if (-not $userEligibleRoleNames.ContainsKey($mid)) { $userEligibleRoleNames[$mid] = New-Object System.Collections.Generic.List[string] }
            if (-not $userEligibleRoleNames[$mid].Contains($rname)) { $userEligibleRoleNames[$mid].Add($rname) }
        }
    }

    $enabledPolicies = @($policies | Where-Object { $_.state -eq 'enabled' })
    $reportOnlyPolicies = @($policies | Where-Object { $_.state -eq 'reportOnly' })
    $disabledPolicies = @($policies | Where-Object { $_.state -eq 'disabled' })
    $enabledUsers = @($users | Where-Object { $_.accountEnabled })
    $enabledMembers = @($enabledUsers | Where-Object { $_.userType -ne 'Guest' })
    $enabledGuests = @($enabledUsers | Where-Object { $_.userType -eq 'Guest' })

    $findings = New-Object System.Collections.Generic.List[object]
    $addFinding = {
        param($Status, $Section, $Check, $Detail, $Remediation)
        $findings.Add([PSCustomObject]@{ Status = $Status; Section = $Section; Check = $Check; Detail = $Detail; Remediation = $Remediation })
    }

    # ---- Per-user MFA coverage --------------------------------------------------------------------
    $coverageByUser = @{}
    $uncoveredUsers = New-Object System.Collections.Generic.List[object]
    foreach ($usr in $users) {
        $uid = [string]$usr.id
        $ug = @(); if ($userGroupIds.ContainsKey($uid)) { $ug = @($userGroupIds[$uid]) }
        $ur = @(); if ($userRoleTemplates.ContainsKey($uid)) { $ur = @($userRoleTemplates[$uid]) }

        $fullMfa = $false
        $blocked = $false
        $partial = $false
        $partialNames = New-Object System.Collections.Generic.List[string]
        foreach ($pol in $enabledPolicies) {
            $grants = @($pol.grantControls)
            $hasMfa = Test-CAPolicyGrantsMfa -Policy $pol
            $hasBlock = $grants -contains 'block'
            if (-not ($hasMfa -or $hasBlock)) { continue }
            $match = Get-CAPolicyUserMatch -Policy $pol -UserId $uid -UserGroupIds $ug -UserRoleTemplateIds $ur
            if (-not $match.Applies) { continue }
            $full = Test-CAPolicyFullScope -Policy $pol -Purpose 'Mfa'
            if ($hasMfa) {
                if ($full) { $fullMfa = $true }
                else { $partial = $true; if ($partialNames -notcontains [string]$pol.displayName) { $partialNames.Add([string]$pol.displayName) } }
            } elseif ($hasBlock -and $full) {
                $blocked = $true
            }
        }
        $state = 'None'
        $reason = 'No enabled policy requiring MFA or blocking access applies.'
        if ($fullMfa) { $state = 'Full'; $reason = 'Covered by an enforced MFA policy.' }
        elseif ($partial) { $state = 'Partial'; $reason = ('Only partial coverage from: {0} (limited by client apps, platforms, locations, applications or exclusions).' -f ($partialNames -join ', ')) }
        elseif ($blocked) { $state = 'Blocked'; $reason = 'Access is blocked by an enforced policy rather than protected with MFA.' }
        $coverageByUser[$uid] = [PSCustomObject]@{ State = $state; Reason = $reason }

        if ($usr.accountEnabled -and $state -ne 'Full') {
            $isAdmin = $adminIds.Contains($uid)
            $roleNames = if ($userRoleNames.ContainsKey($uid)) { @($userRoleNames[$uid]) -join ', ' } else { '' }
            $uncoveredUsers.Add([PSCustomObject]@{
                    DisplayName       = [string]$usr.displayName
                    UserPrincipalName = [string]$usr.userPrincipalName
                    Type              = if ($usr.userType -eq 'Guest') { 'Guest' } else { 'Member' }
                    IsAdmin           = if ($isAdmin) { 'Yes' } else { 'No' }
                    Roles             = $roleNames
                    Coverage          = $state
                    Reason            = $reason
                })
        }
    }

    $mfaCovered = @($enabledMembers | Where-Object { $coverageByUser[[string]$_.id].State -eq 'Full' })
    $mfaPartial = @($enabledMembers | Where-Object { $coverageByUser[[string]$_.id].State -eq 'Partial' })
    $mfaNone = @($enabledMembers | Where-Object { $coverageByUser[[string]$_.id].State -eq 'None' })
    $mfaBlocked = @($enabledMembers | Where-Object { $coverageByUser[[string]$_.id].State -eq 'Blocked' })
    $memberTotal = @($enabledMembers).Count
    $mfaCoveredPercent = if ($memberTotal -gt 0) { [math]::Round(($mfaCovered.Count / $memberTotal) * 100, 1) } else { 0.0 }

    # ---- MFA coverage finding ---------------------------------------------------------------------
    $coverageDetail = ("{0} of {1} enabled member account(s) are covered by an enforced MFA policy ({2}%). {3} have only partial coverage, {4} are not covered at all." -f $mfaCovered.Count, $memberTotal, $mfaCoveredPercent, $mfaPartial.Count, $mfaNone.Count)
    if ($memberTotal -eq 0) {
        & $addFinding 'Warning' 'MFA Coverage' 'MFA coverage could not be evaluated' 'No enabled member accounts were returned.' 'Verify User.Read.All / Directory.Read.All consent and that the tenant has enabled member accounts.'
    } elseif ($enabledPolicies.Count -eq 0) {
        $sdEnabledNow = ($Data.SecurityDefaultsEnabled -eq $true)
        if ($sdEnabledNow) {
            & $addFinding 'Warning' 'MFA Coverage' 'No Conditional Access policies (Security Defaults enabled)' ("{0} enabled member account(s) exist; no Conditional Access policies are configured and Security Defaults is enabled. Coverage below is calculated from CA policies only." -f $memberTotal) 'Security Defaults provides a baseline (MFA, legacy auth block). If you need granular control, disable Security Defaults only after enforcing equivalent Conditional Access policies.'
        } else {
            & $addFinding 'Critical' 'MFA Coverage' 'No enforced Conditional Access policies' ("{0} enabled member account(s) exist but there are no enabled Conditional Access policies." -f $memberTotal) 'Create enforced Conditional Access policies requiring MFA for all users (or enable Security Defaults) and block legacy authentication.'
        }
    } elseif ($mfaCoveredPercent -ge $MfaGoodPercent) {
        & $addFinding 'OK' 'MFA Coverage' 'Enforced MFA coverage' $coverageDetail 'Maintain coverage as users and groups change; review uncovered accounts listed in this report.'
    } elseif ($mfaCoveredPercent -ge $MfaWarnPercent) {
        & $addFinding 'Warning' 'MFA Coverage' 'Enforced MFA coverage below target' $coverageDetail ("Extend enforced MFA policies to the uncovered accounts (target {0}%+)." -f $MfaGoodPercent)
    } else {
        & $addFinding 'Critical' 'MFA Coverage' 'Enforced MFA coverage critically low' $coverageDetail ("Urgently extend enforced MFA policies to all enabled member accounts (target {0}%+)." -f $MfaGoodPercent)
    }

    # ---- MFA registration -------------------------------------------------------------------------
    $regKnown = @($enabledMembers | Where-Object { $null -ne $_.mfaRegistered })
    $regAvailable = ($regKnown.Count -gt 0)
    $registeredUsers = @($regKnown | Where-Object { $_.mfaRegistered -eq $true })
    $unregisteredUsers = @($enabledMembers | Where-Object { $_.mfaRegistered -eq $false })
    $registeredPercent = if ($regKnown.Count -gt 0) { [math]::Round(($registeredUsers.Count / $regKnown.Count) * 100, 1) } else { 0.0 }
    if ($regAvailable) {
        $regDetail = ("{0} of {1} enabled member account(s) are registered for MFA ({2}%). {3} account(s) are not registered." -f $registeredUsers.Count, $regKnown.Count, $registeredPercent, $unregisteredUsers.Count)
        if ($registeredPercent -ge $MfaGoodPercent) {
            & $addFinding 'OK' 'MFA Registration' 'MFA registration coverage' $regDetail 'Maintain registration campaigns for new joiners.'
        } elseif ($registeredPercent -ge $MfaWarnPercent) {
            & $addFinding 'Warning' 'MFA Registration' 'MFA registration below target' $regDetail 'Run a registration campaign and require MFA registration via Conditional Access so uncovered users cannot sign in without registering.'
        } else {
            & $addFinding 'Critical' 'MFA Registration' 'MFA registration critically low' $regDetail 'Enable the Microsoft managed registration campaign and enforce MFA registration for all users.'
        }
    }

    # ---- Admin coverage ---------------------------------------------------------------------------
    $admins = @($enabledUsers | Where-Object { $adminIds.Contains([string]$_.id) })
    $breakGlassAdmins = @($admins | Where-Object { Test-CAIsBreakGlass -User $_ })
    $regularAdmins = @($admins | Where-Object { -not (Test-CAIsBreakGlass -User $_) })
    $eligibleOnlyAdmins = @($regularAdmins | Where-Object { -not $activeAdminIds.Contains([string]$_.id) })
    $adminsCovered = @($regularAdmins | Where-Object { $coverageByUser[[string]$_.id].State -eq 'Full' })
    $adminsUncovered = @($regularAdmins | Where-Object { $coverageByUser[[string]$_.id].State -ne 'Full' })
    $formatAdmin = {
        param($User)
        $label = [string]$User.userPrincipalName
        if (-not $activeAdminIds.Contains([string]$User.id)) { $label = "{0} (PIM eligible)" -f $label }
        return $label
    }
    $adminMix = ''
    if ($regularAdmins.Count -gt 0) { $adminMix = (" ({0} active, {1} PIM eligible-only)" -f ($regularAdmins.Count - $eligibleOnlyAdmins.Count), $eligibleOnlyAdmins.Count) }
    $bgNote = ''
    if ($breakGlassAdmins.Count -gt 0) { $bgNote = (" Break-glass account(s) excluded from this count: {0}." -f (@($breakGlassAdmins | ForEach-Object { $_.userPrincipalName }) -join ', ')) }
    if ($admins.Count -eq 0) {
        & $addFinding 'OK' 'Admin Protection' 'Privileged accounts' 'No enabled users hold an active or PIM eligible directory role.' 'Review role assignments regularly.'
    } elseif ($adminsUncovered.Count -eq 0) {
        & $addFinding 'OK' 'Admin Protection' 'Enforced MFA coverage for privileged accounts' ("All {0} non-break-glass admin account(s) are covered by an enforced MFA policy{1}.{2}" -f $regularAdmins.Count, $adminMix, $bgNote) 'Consider phishing-resistant MFA (FIDO2 / certificate-based authentication) for admins.'
    } else {
        $names = @($adminsUncovered | ForEach-Object { "{0} ({1})" -f (& $formatAdmin $_), (($coverageByUser[[string]$_.id]).State) }) -join ', '
        & $addFinding 'Critical' 'Admin Protection' 'Privileged accounts not covered by enforced MFA' ("{0} of {1} non-break-glass admin account(s) are not fully covered: {2}. Scope: {3} active, {4} PIM eligible-only.{5}" -f $adminsUncovered.Count, $regularAdmins.Count, $names, ($regularAdmins.Count - $eligibleOnlyAdmins.Count), $eligibleOnlyAdmins.Count, $bgNote) 'Include all admin roles or an admin group in an enforced MFA + compliant device policy; exclude only dedicated break-glass accounts. PIM eligible admins must also be covered so role activation cannot bypass MFA.'
    }
    if ($eligibleRoleAssignments.Count -gt 0) {
        $eligibleNames = @($eligibleRoleAssignments | ForEach-Object {
                $rname = if ($_.roleDisplayName) { [string]$_.roleDisplayName } else { [string]$_.roleTemplateId }
                $principal = [string]$_.principalId
                if ($userById.ContainsKey($principal)) { "{0} -> {1}" -f (& $formatAdmin $userById[$principal]), $rname }
                elseif ($groupById.ContainsKey($principal)) { "{0} (group) -> {1}" -f $groupById[$principal].displayName, $rname }
                else { "{0} -> {1}" -f $principal, $rname }
            }) -join '; '
        & $addFinding 'OK' 'Admin Protection' 'PIM eligible role assignments' ("{0} PIM eligible role assignment(s): {1}. Eligible admins are included in the admin coverage and registration checks." -f $eligibleRoleAssignments.Count, $eligibleNames) 'Review PIM eligible assignments regularly and apply MFA / phishing-resistant MFA to admin roles.'
    }
    if ($regAvailable) {
        $adminsUnregistered = @($regularAdmins | Where-Object { $_.mfaRegistered -eq $false })
        if ($adminsUnregistered.Count -eq 0) {
            & $addFinding 'OK' 'Admin Protection' 'Admin MFA registration' ("All {0} non-break-glass admin account(s) are MFA registered{1}." -f $regularAdmins.Count, $adminMix) 'Maintain registration before granting privileged roles.'
        } else {
            & $addFinding 'Critical' 'Admin Protection' 'Admins without MFA registration' ("Not registered: {0}." -f (@($adminsUnregistered | ForEach-Object { & $formatAdmin $_ }) -join ', ')) 'Require MFA registration before role activation and enable the registration campaign.'
        }
        if ($regularAdmins.Count -gt 0) {
            $noPrAdmins = @($regularAdmins | Where-Object { $_.phishingResistantRegistered -ne $true })
            if ($noPrAdmins.Count -eq 0) {
                & $addFinding 'OK' 'Admin Protection' 'Admin phishing-resistant MFA registration' ("All {0} non-break-glass admin account(s) have a phishing-resistant method registered (FIDO2, Windows Hello for Business, certificate-based authentication or passkey).{1}" -f $regularAdmins.Count, $adminMix) 'Maintain at least two phishing-resistant methods per admin where possible.'
            } else {
                & $addFinding 'Warning' 'Admin Protection' 'Admins without phishing-resistant MFA method' ("{0} of {1} non-break-glass admin(s) have no phishing-resistant method registered: {2}." -f $noPrAdmins.Count, $regularAdmins.Count, (@($noPrAdmins | ForEach-Object { & $formatAdmin $_ }) -join ', ')) 'Register FIDO2 security keys, Windows Hello for Business, certificate-based authentication or passkeys for these admins before enforcing the phishing-resistant MFA template.'
            }
        }
    }

    # ---- Legacy authentication --------------------------------------------------------------------
    $legacyEnforcedFull = @()
    $legacyEnforcedPartial = @()
    $legacyReportOnly = @()
    foreach ($pol in $enabledPolicies) {
        $grants = @($pol.grantControls)
        if ($grants -notcontains 'block') { continue }
        if (-not (Test-CAPolicyFullScope -Policy $pol -Purpose 'Legacy')) { continue }
        $incUsers = @($pol.includeUsers)
        if ($incUsers -notcontains 'All') { continue }
        $hasExclusions = (@($pol.excludeUsers).Count + @($pol.excludeGroups).Count + @($pol.excludeRoles).Count) -gt 0
        if ($hasExclusions) { $legacyEnforcedPartial += $pol } else { $legacyEnforcedFull += $pol }
    }
    foreach ($pol in $reportOnlyPolicies) {
        $grants = @($pol.grantControls)
        if ($grants -notcontains 'block') { continue }
        if (-not (Test-CAPolicyFullScope -Policy $pol -Purpose 'Legacy')) { continue }
        if (@($pol.includeUsers) -notcontains 'All') { continue }
        $legacyReportOnly += $pol
    }
    $legacyStatus = 'Not configured'
    if ($legacyEnforcedFull.Count -gt 0) { $legacyStatus = 'Enforced' }
    elseif ($legacyEnforcedPartial.Count -gt 0) { $legacyStatus = 'Partial' }
    elseif ($legacyReportOnly.Count -gt 0) { $legacyStatus = 'Report-only' }

    if ($legacyStatus -eq 'Enforced') {
        & $addFinding 'OK' 'Legacy Authentication' 'Legacy authentication blocked' ("Enforced policy: {0}." -f (@($legacyEnforcedFull | ForEach-Object { $_.displayName }) -join ', ')) 'Keep the policy enforced and monitor legacy sign-in attempts.'
    } elseif ($legacyStatus -eq 'Partial') {
        & $addFinding 'Warning' 'Legacy Authentication' 'Legacy authentication block has exclusions' ("Policy: {0}. Exclusions mean legacy authentication is not blocked for everyone." -f (@($legacyEnforcedPartial | ForEach-Object { $_.displayName }) -join ', ')) 'Limit exclusions to dedicated break-glass accounts only.'
    } elseif ($legacyStatus -eq 'Report-only') {
        & $addFinding 'Critical' 'Legacy Authentication' 'Legacy authentication only blocked in report-only mode' ("Report-only policy: {0}. Legacy protocols are still allowed." -f (@($legacyReportOnly | ForEach-Object { $_.displayName }) -join ', ')) 'Switch the legacy authentication block policy from report-only to enabled after reviewing impact.'
    } else {
        & $addFinding 'Critical' 'Legacy Authentication' 'Legacy authentication is not blocked' 'No enabled or report-only policy blocks legacy authentication client apps for all users.' 'Create an enforced Conditional Access policy targeting All users, All cloud apps, client apps Exchange ActiveSync and Other clients, with Block access.'
    }

    # ---- Report-only policies without an enforced equivalent -------------------------------------
    $reportOnlyUnmatched = New-Object System.Collections.Generic.List[object]
    foreach ($rp in $reportOnlyPolicies) {
        $grants = @($rp.grantControls)
        $purpose = 'Mfa'
        if ($grants -contains 'block') { $purpose = 'Legacy' }
        $matched = $false
        foreach ($ep in $enabledPolicies) {
            $eGrants = @($ep.grantControls)
            $sharesControl = $false
            foreach ($g in $grants) { if ($eGrants -contains $g) { $sharesControl = $true; break } }
            if (-not $sharesControl -and (Test-CAPolicyGrantsMfa -Policy $rp) -and (Test-CAPolicyGrantsMfa -Policy $ep)) { $sharesControl = $true }
            if (-not $sharesControl) { continue }
            if (@($ep.includeUsers) -notcontains 'All') { continue }
            if (-not (Test-CAPolicyFullScope -Policy $ep -Purpose $purpose)) { continue }
            $matched = $true; break
        }
        if (-not $matched) { $reportOnlyUnmatched.Add($rp) }
    }
    if ($reportOnlyPolicies.Count -eq 0) {
        & $addFinding 'OK' 'Policy Hygiene' 'Report-only policies' 'No Conditional Access policies are in report-only mode.' 'Use report-only mode for testing new policies before enforcing them.'
    } elseif ($reportOnlyUnmatched.Count -eq 0) {
        & $addFinding 'OK' 'Policy Hygiene' 'Report-only policies have enforced equivalents' ("{0} report-only polic(ies) found; each has an enforced policy with equivalent controls." -f $reportOnlyPolicies.Count) 'Retire report-only pilots once the enforced policy is validated.'
    } else {
        & $addFinding 'Warning' 'Policy Hygiene' 'Report-only policies without an enforced equivalent' ("Report-only: {0}." -f (@($reportOnlyUnmatched | ForEach-Object { $_.displayName }) -join ', ')) 'Review impact and enable the report-only policies, or retire them if superseded.'
    }

    # ---- Policy hygiene: no assignments, stale, broken references ---------------------------------
    $noAssignment = @()
    $stale = @()
    $broken = New-Object System.Collections.Generic.List[string]
    $knownUserIds = New-Object System.Collections.Generic.HashSet[string]
    foreach ($usr in $users) { $null = $knownUserIds.Add([string]$usr.id) }
    $specialPrincipals = @('All', 'None', 'GuestsOrExternalUsers', 'Guests', 'ExternalUsers')

    foreach ($pol in $policies) {
        if ($pol.state -eq 'disabled') { continue }
        $hasInclude = (@($pol.includeUsers).Count + @($pol.includeGroups).Count + @($pol.includeRoles).Count) -gt 0
        $hasApps = (@($pol.includeApplications).Count + @($pol.includeUserActions).Count) -gt 0
        if (-not $hasInclude -or -not $hasApps) { $noAssignment += $pol }

        if ($pol.modifiedDateTime) {
            try {
                $modified = [datetime]$pol.modifiedDateTime
                if (($now - $modified).TotalDays -ge $StalePolicyDays) { $stale += $pol }
            } catch { }
        }

        foreach ($gid in @($pol.includeGroups) + @($pol.excludeGroups)) {
            if (-not $groupById.ContainsKey([string]$gid)) { $broken.Add(("'{0}' references unknown group {1}" -f $pol.displayName, $gid)) }
        }
        foreach ($uid in @($pol.includeUsers) + @($pol.excludeUsers)) {
            if ($specialPrincipals -contains [string]$uid) { continue }
            if (-not $knownUserIds.Contains([string]$uid)) { $broken.Add(("'{0}' references unknown user {1}" -f $pol.displayName, $uid)) }
        }
        foreach ($rid in @($pol.includeRoles) + @($pol.excludeRoles)) {
            if (-not $roleTemplatesKnown.Contains([string]$rid)) { $broken.Add(("'{0}' references unknown role template {1}" -f $pol.displayName, $rid)) }
        }
    }

    if ($noAssignment.Count -eq 0) {
        & $addFinding 'OK' 'Policy Hygiene' 'Policy assignments' 'Every enabled or report-only policy includes at least one user/group/role and application.' 'No action required.'
    } else {
        & $addFinding 'Warning' 'Policy Hygiene' 'Policies with no assignments' ("Ineffective policies: {0}." -f (@($noAssignment | ForEach-Object { $_.displayName }) -join ', ')) 'Assign users/groups and cloud apps to these policies, or disable and delete them.'
    }
    if ($stale.Count -eq 0) {
        & $addFinding 'OK' 'Policy Hygiene' 'Policy freshness' ("No enabled or report-only policy is older than {0} days." -f $StalePolicyDays) 'Review Conditional Access policies periodically.'
    } else {
        & $addFinding 'Warning' 'Policy Hygiene' 'Stale policies not reviewed recently' ("Not modified in {0}+ days: {1}." -f $StalePolicyDays, (@($stale | ForEach-Object { "{0} ({1:yyyy-MM-dd})" -f $_.displayName, ([datetime]$_.modifiedDateTime) }) -join ', ')) 'Review these policies against current business requirements and remove obsolete ones.'
    }
    if ($broken.Count -eq 0) {
        & $addFinding 'OK' 'Policy Hygiene' 'Policy references' 'All user, group and role references in policies resolve to existing objects.' 'No action required.'
    } else {
        & $addFinding 'Warning' 'Policy Hygiene' 'Policies reference missing objects' ($broken -join '; ') 'Open each policy in the Entra admin center and replace or remove the deleted objects.'
    }

    # ---- Admin exclusions -------------------------------------------------------------------------
    $excludedAdmins = New-Object System.Collections.Generic.List[string]
    foreach ($pol in $enabledPolicies) {
        if (-not (Test-CAPolicyGrantsMfa -Policy $pol)) { continue }
        foreach ($usr in $regularAdmins) {
            $uid = [string]$usr.id
            $ug = @(); if ($userGroupIds.ContainsKey($uid)) { $ug = @($userGroupIds[$uid]) }
            $ur = @(); if ($userRoleTemplates.ContainsKey($uid)) { $ur = @($userRoleTemplates[$uid]) }
            $match = Get-CAPolicyUserMatch -Policy $pol -UserId $uid -UserGroupIds $ug -UserRoleTemplateIds $ur
            if ($match.Included -and $match.Excluded) {
                $entry = ("{0} excluded from '{1}'" -f $usr.userPrincipalName, $pol.displayName)
                if ($excludedAdmins -notcontains $entry) { $excludedAdmins.Add($entry) }
            }
        }
    }
    if ($excludedAdmins.Count -eq 0) {
        & $addFinding 'OK' 'Exclusions' 'Admin exclusions in MFA policies' 'No non-break-glass admin account is excluded from an MFA policy it would otherwise match.' 'Keep exclusions limited to dedicated break-glass accounts.'
    } else {
        & $addFinding 'Warning' 'Exclusions' 'Admins excluded from MFA policies' ($excludedAdmins -join '; ') 'Remove admin exclusions and rely only on break-glass accounts for emergency access.'
    }

    # ---- Block-all policy -------------------------------------------------------------------------
    $blockAll = @()
    foreach ($pol in $enabledPolicies) {
        $grants = @($pol.grantControls)
        if ($grants -notcontains 'block') { continue }
        if (@($pol.includeUsers) -notcontains 'All' -or @($pol.includeApplications) -notcontains 'All') { continue }
        $hasExclusions = (@($pol.excludeUsers).Count + @($pol.excludeGroups).Count + @($pol.excludeRoles).Count + @($pol.excludeLocations).Count + @($pol.excludePlatforms).Count) -gt 0
        if ($hasExclusions) { continue }
        $loc = @($pol.includeLocations)
        if ($loc.Count -gt 0 -and $loc -notcontains 'All') { continue }
        $plat = @($pol.includePlatforms)
        if ($plat.Count -gt 0 -and $plat -notcontains 'all') { continue }
        $blockAll += $pol
    }
    if ($blockAll.Count -gt 0) {
        & $addFinding 'Critical' 'Exclusions' 'Policy blocks all users with no exclusions' ("Unconditional block policy: {0}." -f (@($blockAll | ForEach-Object { $_.displayName }) -join ', ')) 'Add intended conditions (locations, risk, apps) or exclusions; otherwise all users including admins are locked out.'
    }

    # ---- Guest coverage ---------------------------------------------------------------------------
    $guestsUncovered = @($enabledGuests | Where-Object { $coverageByUser[[string]$_.id].State -ne 'Full' })
    if ($enabledGuests.Count -eq 0) {
        & $addFinding 'OK' 'Guest Access' 'Guest MFA coverage' 'No enabled guest accounts found.' 'No action required.'
    } elseif ($guestsUncovered.Count -eq 0) {
        & $addFinding 'OK' 'Guest Access' 'Guest MFA coverage' ("All {0} enabled guest account(s) are covered by an enforced MFA policy." -f $enabledGuests.Count) 'Maintain guest MFA requirements.'
    } else {
        & $addFinding 'Warning' 'Guest Access' 'Guests not covered by enforced MFA' ("{0} of {1} enabled guest account(s) lack full enforced MFA coverage: {2}." -f $guestsUncovered.Count, $enabledGuests.Count, (@($guestsUncovered | ForEach-Object { $_.userPrincipalName }) -join ', ')) 'Include guests in an enforced MFA policy (All users or a guest-targeted policy).'
    }

    # ---- Sign-in evidence -------------------------------------------------------------------------
    $signInCutoff = $now.AddDays(-1 * $SignInDays)
    $legacyClientApps = @('IMAP4', 'POP3', 'SMTP', 'Authenticated SMTP', 'Other clients', 'Exchange ActiveSync')
    $legacySignIns = @()
    $reportOnlyHits = @{}
    $reportOnlyStats = @{}
    foreach ($rp in $reportOnlyPolicies) {
        $reportOnlyStats[[string]$rp.displayName] = @{ SignIns = 0; Users = @{}; Apps = @{} }
    }
    foreach ($s in $signIns) {
        if ($s.createdDateTime) {
            try { if ([datetime]$s.createdDateTime -lt $signInCutoff) { continue } } catch { }
        }
        if ($s.status -ne 'success') { continue }
        if ($legacyClientApps -contains [string]$s.clientAppUsed) { $legacySignIns += $s }
        $seenReportOnlyPolicies = New-Object System.Collections.Generic.HashSet[string]
        foreach ($ap in @($s.appliedConditionalAccessPolicies)) {
            if ($null -eq $ap) { continue }
            if ([string]$ap.result -like 'reportOnly*') {
                $name = [string]$ap.displayName
                if (-not $reportOnlyHits.ContainsKey($name)) { $reportOnlyHits[$name] = New-Object System.Collections.Generic.List[string] }
                $uKey = [string]$s.userPrincipalName
                if (-not $reportOnlyHits[$name].Contains($uKey)) { $reportOnlyHits[$name].Add($uKey) }
                if ($seenReportOnlyPolicies.Add($name)) {
                    if (-not $reportOnlyStats.ContainsKey($name)) { $reportOnlyStats[$name] = @{ SignIns = 0; Users = @{}; Apps = @{} } }
                    $st = $reportOnlyStats[$name]
                    $st.SignIns = [int]$st.SignIns + 1
                    if ($uKey) {
                        if ($st.Users.ContainsKey($uKey)) { $st.Users[$uKey] = [int]$st.Users[$uKey] + 1 } else { $st.Users[$uKey] = 1 }
                    }
                    $appKey = if ($s.appDisplayName) { [string]$s.appDisplayName } else { '(unknown app)' }
                    if ($st.Apps.ContainsKey($appKey)) { $st.Apps[$appKey] = [int]$st.Apps[$appKey] + 1 } else { $st.Apps[$appKey] = 1 }
                }
            }
        }
    }
    $reportOnlyImpact = @(foreach ($rp in $reportOnlyPolicies) {
            $pname = [string]$rp.displayName
            $st = if ($reportOnlyStats.ContainsKey($pname)) { $reportOnlyStats[$pname] } else { @{ SignIns = 0; Users = @{}; Apps = @{} } }
            $userBreakdown = @($st.Users.GetEnumerator() | Sort-Object @{ Expression = { $_.Value }; Descending = $true }, @{ Expression = { $_.Key } } | ForEach-Object { "{0} ({1})" -f $_.Key, $_.Value }) -join ', '
            $appBreakdown = @($st.Apps.GetEnumerator() | Sort-Object @{ Expression = { $_.Value }; Descending = $true }, @{ Expression = { $_.Key } } | ForEach-Object { "{0} ({1})" -f $_.Key, $_.Value }) -join ', '
            [PSCustomObject]@{
                Policy        = $pname
                MatchedSignIns = [int]$st.SignIns
                Users         = $st.Users.Count
                UserBreakdown = if ($userBreakdown) { $userBreakdown } else { '(none)' }
                Apps          = $st.Apps.Count
                AppBreakdown  = if ($appBreakdown) { $appBreakdown } else { '(none)' }
            }
        })
    if (@($signIns).Count -eq 0) {
        & $addFinding 'OK' 'Sign-in Evidence' 'Sign-in log evidence' ("No sign-in records were available for the last {0} day(s) (tenant may lack Entra ID P1/P2 or AuditLog.Read.All)." -f $SignInDays) 'Review legacy authentication and report-only policy impact in the Entra sign-in logs.'
    } else {
        if ($legacySignIns.Count -eq 0) {
            & $addFinding 'OK' 'Sign-in Evidence' 'Successful legacy authentication sign-ins' ("No successful legacy authentication sign-ins in the last {0} day(s)." -f $SignInDays) 'No action required.'
        } else {
            $usersLegacy = @($legacySignIns | ForEach-Object { [string]$_.userPrincipalName } | Sort-Object -Unique)
            & $addFinding 'Critical' 'Sign-in Evidence' 'Successful legacy authentication sign-ins detected' ("{0} successful legacy sign-in(s) from {1} account(s) in the last {2} day(s): {3}." -f $legacySignIns.Count, $usersLegacy.Count, $SignInDays, ($usersLegacy -join ', ')) 'Enable an enforced legacy authentication block policy and reset credentials for affected accounts.'
        }
        if ($reportOnlyHits.Count -eq 0) {
            & $addFinding 'OK' 'Sign-in Evidence' 'Report-only policy matches' ("No successful sign-in matched only a report-only policy in the last {0} day(s)." -f $SignInDays) 'No action required.'
        } else {
            $parts = @()
            foreach ($k in $reportOnlyHits.Keys) {
                $impact = @($reportOnlyImpact | Where-Object { $_.Policy -eq $k } | Select-Object -First 1)
                $impactText = ''
                if ($impact.Count -gt 0) { $impactText = (" ({0} successful sign-in(s); users: {1}; apps: {2})" -f $impact[0].MatchedSignIns, $impact[0].UserBreakdown, $impact[0].AppBreakdown) }
                $parts += ("'{0}' matched {1} user(s){2}" -f $k, $reportOnlyHits[$k].Count, $impactText)
            }
            & $addFinding 'Warning' 'Sign-in Evidence' 'Successful sign-ins matched report-only policies' ("In the last {0} day(s): {1}." -f $SignInDays, ($parts -join '; ')) 'Review the impact and enable these policies, or confirm they are intentionally report-only.'
        }
    }

    # ---- Policy inventory -------------------------------------------------------------------------
    $policyRows = @(foreach ($pol in $policies) {
            $notes = New-Object System.Collections.Generic.List[string]
            if ($pol.state -eq 'disabled') { $notes.Add('Disabled') }
            $hasInclude = (@($pol.includeUsers).Count + @($pol.includeGroups).Count + @($pol.includeRoles).Count) -gt 0
            $hasApps = (@($pol.includeApplications).Count + @($pol.includeUserActions).Count) -gt 0
            if ($pol.state -ne 'disabled' -and (-not $hasInclude -or -not $hasApps)) { $notes.Add('No assignments') }
            if ($pol.state -ne 'disabled' -and $pol.modifiedDateTime) {
                try { if (($now - [datetime]$pol.modifiedDateTime).TotalDays -ge $StalePolicyDays) { $notes.Add('Stale') } } catch { }
            }
            foreach ($gid in @($pol.includeGroups) + @($pol.excludeGroups)) { if (-not $groupById.ContainsKey([string]$gid)) { $notes.Add('Missing group ref'); break } }
            $excludedLocationIds = @($pol.excludeLocations | Where-Object { $_ } | ForEach-Object { [string]$_ })
            if ($excludedLocationIds -contains 'AllTrusted') { $notes.Add('Excludes trusted locations (AllTrusted)') }
            foreach ($exL in $excludedLocationIds) {
                $exLoc = @($namedLocations | Where-Object { [string]$_.id -eq $exL -and $_.isTrusted -eq $true } | Select-Object -First 1)
                if ($exLoc.Count -gt 0) { $notes.Add(("Excludes trusted named location '{0}'" -f $exLoc[0].displayName)) }
            }
            $incU = @($pol.includeUsers); $incG = @($pol.includeGroups); $incR = @($pol.includeRoles)
            $userText = if ($incU -contains 'All') { 'All users' } elseif ($incU.Count -gt 0) { "{0} user(s)" -f $incU.Count } else { '' }
            if ($incG.Count -gt 0) { $gNames = @($incG | ForEach-Object { if ($groupById.ContainsKey([string]$_)) { $groupById[[string]$_].displayName } else { "$_ (missing)" } }); $userText = (@($userText) + @($gNames) | Where-Object { $_ }) -join ' + ' }
            if ($incR.Count -gt 0) { $userText = (@($userText) + @(("{0} role(s)" -f $incR.Count)) | Where-Object { $_ }) -join ' + ' }
            if (-not $userText) { $userText = '(none)' }
            $exU = @($pol.excludeUsers); $exG = @($pol.excludeGroups)
            $excludeParts = @()
            if ($exU.Count -gt 0) { $excludeParts += ("{0} user(s)" -f $exU.Count) }
            if ($exG.Count -gt 0) { $gNames = @($exG | ForEach-Object { if ($groupById.ContainsKey([string]$_)) { $groupById[[string]$_].displayName } else { "$_ (missing)" } }); $excludeParts += $gNames }
            $modifiedText = ''
            if ($pol.modifiedDateTime) { try { $modifiedText = ([datetime]$pol.modifiedDateTime).ToString('yyyy-MM-dd') } catch { $modifiedText = [string]$pol.modifiedDateTime } }
            [PSCustomObject]@{
                DisplayName     = [string]$pol.displayName
                State           = (Get-CAPolicyDisplayState -State ([string]$pol.state))
                IncludedUsers   = $userText
                ExcludedUsers   = if ($excludeParts.Count -gt 0) { $excludeParts -join ', ' } else { '(none)' }
                IncludedApps    = if (@($pol.includeUserActions).Count -gt 0) { 'User action: ' + (@($pol.includeUserActions | ForEach-Object { if ($_ -eq 'urn:user:registersecurityinfo') { 'Register security information' } elseif ($_ -eq 'urn:user:registerdevice') { 'Register device' } else { [string]$_ } }) -join ', ') } elseif (@($pol.includeApplications) -contains 'All') { 'All cloud apps' } else { "{0} app(s)" -f @($pol.includeApplications).Count }
                Locations       = Get-CALocationDisplayText -Policy $pol -NamedLocations $namedLocations
                ClientAppTypes  = if (@($pol.clientAppTypes) -contains 'all') { 'all' } else { (@($pol.clientAppTypes) -join ', ') }
                GrantControls   = if (@($pol.grantControls).Count -gt 0) { (@($pol.grantControls) -join (" {0} " -f $pol.grantOperator)).Trim() } else { '(none)' }
                Modified        = $modifiedText
                Notes           = $notes -join '; '
            }
        })

    # ---- Microsoft Conditional Access baseline (Microsoft recommended templates) ------------------
    # Reference: Microsoft Entra "Conditional Access policy templates" (Secure foundation, Zero Trust,
    # Protect administrator) and the phishing-resistant MFA for administrators guidance.
    $baseline = New-Object System.Collections.Generic.List[object]
    $addBaselineItem = {
        param($Category, $Template, $Status, $Detail, $Recommendation)
        $baseline.Add([PSCustomObject]@{ Category = $Category; Template = $Template; Status = $Status; Detail = $Detail; Recommendation = $Recommendation })
        if ($Status -ne 'Enforced') {
            & $addFinding 'Warning' 'Microsoft Baseline' $Template ("[{0}] {1}" -f $Status, $Detail) $Recommendation
        }
    }
    $namesOf = { param($List) (@($List | ForEach-Object { [string]$_.displayName }) -join ', ') }

    function Get-CABaselinePolicyStatus {
        param($Candidates, [scriptblock]$Predicate, [switch]$ExclusionsMakePartial)
        $enabled = @($Candidates | Where-Object { $_.state -eq 'enabled' -and (& $Predicate $_) })
        $reportOnly = @($Candidates | Where-Object { $_.state -eq 'reportOnly' -and (& $Predicate $_) })
        if ($enabled.Count -gt 0) {
            if ($ExclusionsMakePartial) {
                $clean = @($enabled | Where-Object { (@($_.excludeUsers).Count + @($_.excludeGroups).Count + @($_.excludeRoles).Count) -eq 0 })
                if ($clean.Count -eq 0) { return @{ Status = 'Partial'; Policies = $enabled } }
            }
            return @{ Status = 'Enforced'; Policies = $enabled }
        }
        if ($reportOnly.Count -gt 0) { return @{ Status = 'Report-only'; Policies = $reportOnly } }
        return @{ Status = 'Not configured'; Policies = @() }
    }

    function Get-CABaselineDetail {
        param([string]$Status, $Policies, [string]$MissingText)
        switch ($Status) {
            'Enforced' { return ("Enforced by: {0}" -f (& $namesOf $Policies)) }
            'Partial' { return ("Partially enforced (exclusions or scope limits) by: {0}" -f (& $namesOf $Policies)) }
            'Report-only' { return ("Only report-only: {0}" -f (& $namesOf $Policies)) }
            default { return $MissingText }
        }
    }

    $mfaForAllPredicate = { param($p) (Test-CAPolicyGrantsMfa -Policy $p) -and (@($p.includeUsers) -contains 'All') -and (Test-CAPolicyFullScope -Policy $p -Purpose 'Mfa') }

    # B1 — Require multifactor authentication for all users
    $r = Get-CABaselinePolicyStatus -Candidates $policies -Predicate $mfaForAllPredicate -ExclusionsMakePartial
    & $addBaselineItem 'Secure foundation' 'Require multifactor authentication for all users' $r.Status (Get-CABaselineDetail -Status $r.Status -Policies $r.Policies -MissingText 'No enabled policy requires MFA for all users across all cloud apps, platforms, locations and client apps.') 'Create an enforced policy targeting All users and All resources with the Require multifactor authentication grant (or Multifactor authentication strength); exclude only break-glass accounts.'
    $mfaAllStatus = $r.Status

    # B2 — Require multifactor authentication for admins
    if ($regularAdmins.Count -eq 0) {
        & $addBaselineItem 'Secure foundation' 'Require multifactor authentication for admins' 'Enforced' 'No enabled non-break-glass privileged accounts were found.' 'Review directory role assignments regularly.'
    } elseif ($adminsUncovered.Count -eq 0) {
        & $addBaselineItem 'Secure foundation' 'Require multifactor authentication for admins' 'Enforced' ("All {0} non-break-glass admin account(s) are covered by an enforced MFA policy." -f $regularAdmins.Count) 'Consider phishing-resistant MFA for admins.'
    } elseif ($adminsCovered.Count -gt 0) {
        & $addBaselineItem 'Secure foundation' 'Require multifactor authentication for admins' 'Partial' ("{0} of {1} admin account(s) covered; not covered: {2}." -f $adminsCovered.Count, $regularAdmins.Count, (@($adminsUncovered | ForEach-Object { $_.userPrincipalName }) -join ', ')) 'Include all admin roles or an admin group in an enforced MFA policy; exclude only dedicated break-glass accounts.'
    } else {
        $roAdminPolicies = @($reportOnlyPolicies | Where-Object { (Test-CAPolicyGrantsMfa -Policy $_) -and ((@($_.includeRoles).Count -gt 0) -or (@($_.includeUsers) -contains 'All')) })
        if ($roAdminPolicies.Count -gt 0) {
            & $addBaselineItem 'Secure foundation' 'Require multifactor authentication for admins' 'Report-only' ("Only report-only: {0}. None of the {1} non-break-glass admin account(s) is fully covered by an enforced MFA policy." -f (& $namesOf $roAdminPolicies), $regularAdmins.Count) 'Enable the admin MFA policy and include all admin roles or an admin group.'
        } else {
            & $addBaselineItem 'Secure foundation' 'Require multifactor authentication for admins' 'Not configured' ("None of the {0} non-break-glass admin account(s) is covered by an enforced MFA policy." -f $regularAdmins.Count) 'Include all admin roles or an admin group in an enforced MFA policy; exclude only dedicated break-glass accounts.'
        }
    }

    # B3 — Require phishing-resistant MFA for administrators
    $phishPolicies = @($policies | Where-Object {
            (Test-CAPolicyIsPhishingResistant -Policy $_) -and (@($_.includeApplications) -contains 'All') -and
            ((@($_.includeRoles).Count -gt 0) -or (@($_.includeUsers) -contains 'All') -or (@($_.includeGroups).Count -gt 0))
        })
    $phishEnabled = @($phishPolicies | Where-Object { $_.state -eq 'enabled' })
    $phishReportOnly = @($phishPolicies | Where-Object { $_.state -eq 'reportOnly' })
    if ($regularAdmins.Count -eq 0) {
        & $addBaselineItem 'Protect administrator' 'Require phishing-resistant multifactor authentication for administrators' 'Enforced' 'No enabled non-break-glass privileged accounts were found.' 'Apply phishing-resistant MFA to admin roles as soon as admins exist.'
    } else {
        $phishUncovered = New-Object System.Collections.Generic.List[string]
        $phishCoveredCount = 0
        foreach ($adm in $regularAdmins) {
            $aid = [string]$adm.id
            $aug = @(); if ($userGroupIds.ContainsKey($aid)) { $aug = @($userGroupIds[$aid]) }
            $aur = @(); if ($userRoleTemplates.ContainsKey($aid)) { $aur = @($userRoleTemplates[$aid]) }
            $hit = $false
            foreach ($pp in $phishEnabled) {
                if ((Get-CAPolicyUserMatch -Policy $pp -UserId $aid -UserGroupIds $aug -UserRoleTemplateIds $aur).Applies) { $hit = $true; break }
            }
            if ($hit) { $phishCoveredCount++ } else { $phishUncovered.Add([string]$adm.userPrincipalName) }
        }
        if ($phishEnabled.Count -gt 0 -and $phishUncovered.Count -eq 0) {
            & $addBaselineItem 'Protect administrator' 'Require phishing-resistant multifactor authentication for administrators' 'Enforced' ("All {0} non-break-glass admin account(s) are covered by phishing-resistant MFA policy: {1}." -f $regularAdmins.Count, (& $namesOf $phishEnabled)) 'Maintain phishing-resistant method registration (FIDO2, Windows Hello for Business, certificate-based authentication).'
        } elseif ($phishEnabled.Count -gt 0 -and $phishCoveredCount -gt 0) {
            & $addBaselineItem 'Protect administrator' 'Require phishing-resistant multifactor authentication for administrators' 'Partial' ("{0} of {1} admin account(s) covered by phishing-resistant MFA; not covered: {2}." -f $phishCoveredCount, $regularAdmins.Count, ($phishUncovered -join ', ')) 'Extend the phishing-resistant MFA policy to all admin roles and exclude only break-glass accounts.'
        } elseif ($phishReportOnly.Count -gt 0) {
            & $addBaselineItem 'Protect administrator' 'Require phishing-resistant multifactor authentication for administrators' 'Report-only' ("Only report-only: {0}." -f (& $namesOf $phishReportOnly)) 'Register phishing-resistant methods for admins, then enable the policy.'
        } else {
            & $addBaselineItem 'Protect administrator' 'Require phishing-resistant multifactor authentication for administrators' 'Not configured' 'No policy requires the built-in Phishing-resistant MFA authentication strength for admins.' 'Require the built-in Phishing-resistant MFA authentication strength (00000000-0000-0000-0000-000000000004) for admin roles after registering FIDO2 / Windows Hello for Business / certificate-based authentication.'
        }
    }

    # B4 — Block legacy authentication
    if ($legacyStatus -eq 'Enforced') {
        & $addBaselineItem 'Secure foundation' 'Block legacy authentication' 'Enforced' ("Enforced by: {0}" -f (& $namesOf $legacyEnforcedFull)) 'Keep the policy enforced and monitor legacy sign-in attempts.'
    } elseif ($legacyStatus -eq 'Partial') {
        & $addBaselineItem 'Secure foundation' 'Block legacy authentication' 'Partial' ("Enforced with exclusions or scope limits by: {0}" -f (& $namesOf $legacyEnforcedPartial)) 'Remove exclusions and scope limits so legacy protocols are blocked for all users; exclude only break-glass accounts.'
    } elseif ($legacyStatus -eq 'Report-only') {
        & $addBaselineItem 'Secure foundation' 'Block legacy authentication' 'Report-only' ("Only report-only: {0}" -f (& $namesOf $legacyReportOnly)) 'Review impact and switch the legacy authentication block policy from report-only to enabled.'
    } else {
        & $addBaselineItem 'Secure foundation' 'Block legacy authentication' 'Not configured' 'No policy blocks legacy authentication client apps for all users.' 'Create an enforced policy targeting All users, All cloud apps, client apps Exchange ActiveSync and Other clients, with Block access.'
    }

    # B5 — Require MFA for admins accessing Microsoft admin portals
    $adminPortalApps = @('MicrosoftAdminPortals', 'c44b4083-3bb0-49c1-b47d-974e53cbdf3c', '497effe9-df71-4043-a8bb-14cf78c4b63b', '00000006-0000-0ff1-ce00-000000000000', '80ccca67-54bd-44ab-8625-4b79c4dc7775')
    $portalPredicate = { param($p) $apps = @($p.includeApplications); $targets = $false; foreach ($a in $adminPortalApps) { if ($apps -contains $a) { $targets = $true; break } }; $targets -and (Test-CAPolicyGrantsMfa -Policy $p) -and ((@($p.includeUsers) -contains 'All') -or (@($p.includeRoles).Count -gt 0)) }
    $r = Get-CABaselinePolicyStatus -Candidates $policies -Predicate $portalPredicate -ExclusionsMakePartial
    if ($r.Status -in @('Not configured', 'Report-only') -and $mfaAllStatus -eq 'Enforced') {
        & $addBaselineItem 'Secure foundation' 'Require multifactor authentication for admins accessing Microsoft admin portals' 'Enforced' 'Covered by the enforced all-users MFA policy targeting all cloud apps.' 'Optionally add a dedicated admin portals policy requiring phishing-resistant MFA for admins.'
    } else {
        & $addBaselineItem 'Secure foundation' 'Require multifactor authentication for admins accessing Microsoft admin portals' $r.Status (Get-CABaselineDetail -Status $r.Status -Policies $r.Policies -MissingText 'No enabled MFA policy targets Microsoft Admin Portals (and no enforced all-users MFA policy covers all apps).') 'Create an enforced policy targeting the Microsoft Admin Portals cloud app (or All resources) for admin roles, requiring MFA or phishing-resistant MFA.'
    }

    # B6 — Require MFA for Azure management
    $azureMgmtAppId = '797f4846-ba00-4fd7-ba43-dac1f8f63013'
    $azurePredicate = { param($p) (Test-CAPolicyGrantsMfa -Policy $p) -and (@($p.includeApplications) -contains $azureMgmtAppId) -and (@($p.includeUsers) -contains 'All') }
    $r = Get-CABaselinePolicyStatus -Candidates $policies -Predicate $azurePredicate -ExclusionsMakePartial
    if ($r.Status -in @('Not configured', 'Report-only') -and $mfaAllStatus -eq 'Enforced') {
        & $addBaselineItem 'Secure foundation' 'Require multifactor authentication for Azure management' 'Enforced' 'Covered by the enforced all-users MFA policy targeting all cloud apps.' 'Optionally add a dedicated policy for the Windows Azure Service Management API (Azure management) app.'
    } else {
        & $addBaselineItem 'Secure foundation' 'Require multifactor authentication for Azure management' $r.Status (Get-CABaselineDetail -Status $r.Status -Policies $r.Policies -MissingText 'No enabled MFA policy targets the Windows Azure Service Management API (Azure management) app and no enforced all-users all-apps MFA policy exists.') 'Create an enforced policy targeting All users and the Azure management app (797f4846-ba00-4fd7-ba43-dac1f8f63013) requiring MFA.'
    }

    # B7 — Securing security info registration
    $regPredicate = { param($p) (@($p.includeUserActions) -contains 'urn:user:registersecurityinfo') -and (Test-CAPolicyGrantsMfa -Policy $p) }
    $r = Get-CABaselinePolicyStatus -Candidates $policies -Predicate $regPredicate
    & $addBaselineItem 'Secure foundation' 'Securing security info registration' $r.Status (Get-CABaselineDetail -Status $r.Status -Policies $r.Policies -MissingText 'No policy protects the Register security information user action.') 'Create an enforced policy targeting the user action Register security information (urn:user:registersecurityinfo) for All users, excluding guests and break-glass accounts, requiring MFA (typically outside trusted locations).'

    # B8 — Require compliant device
    $compliantPredicate = { param($p) $g = @($p.grantControls); (($g -contains 'compliantDevice') -or ($g -contains 'domainJoinedDevice')) -and (@($p.includeUsers) -contains 'All') -and (Test-CAPolicyFullScope -Policy $p -Purpose 'Mfa') }
    $r = Get-CABaselinePolicyStatus -Candidates $policies -Predicate $compliantPredicate -ExclusionsMakePartial
    & $addBaselineItem 'Secure foundation' 'Require compliant device' $r.Status (Get-CABaselineDetail -Status $r.Status -Policies $r.Policies -MissingText 'No enabled policy requires a compliant or Microsoft Entra hybrid joined device for all users and all cloud apps.') 'Create an enforced policy targeting All users and All resources requiring a compliant or Microsoft Entra hybrid joined device (consider piloting first).'

    # B9 — Require compliant or hybrid joined device OR MFA for all users
    $compliantOrMfaPredicate = { param($p) $g = @($p.grantControls); (($g -contains 'compliantDevice') -or ($g -contains 'domainJoinedDevice')) -and (Test-CAPolicyGrantsMfa -Policy $p) -and (@($p.includeUsers) -contains 'All') -and (Test-CAPolicyFullScope -Policy $p -Purpose 'Mfa') }
    $r = Get-CABaselinePolicyStatus -Candidates $policies -Predicate $compliantOrMfaPredicate -ExclusionsMakePartial
    & $addBaselineItem 'Secure foundation' 'Require compliant or Microsoft Entra hybrid joined device or multifactor authentication for all users' $r.Status (Get-CABaselineDetail -Status $r.Status -Policies $r.Policies -MissingText 'No enabled policy offers the compliant/hybrid-joined device OR MFA choice for all users and all cloud apps.') 'Create an enforced policy targeting All users and All resources requiring compliant device OR Microsoft Entra hybrid joined device OR multifactor authentication (operator OR).'

    # B10 — Require MFA for guest access
    if ($enabledGuests.Count -eq 0) {
        & $addBaselineItem 'Zero Trust' 'Require multifactor authentication for guest access' 'Enforced' 'No enabled guest accounts were found.' 'Apply the guest MFA policy when guests are invited.'
    } elseif ($guestsUncovered.Count -eq 0) {
        & $addBaselineItem 'Zero Trust' 'Require multifactor authentication for guest access' 'Enforced' ("All {0} enabled guest account(s) are covered by an enforced MFA policy." -f $enabledGuests.Count) 'Maintain guest MFA coverage.'
    } else {
        $coveredGuestCount = $enabledGuests.Count - $guestsUncovered.Count
        $roGuestPolicies = @($reportOnlyPolicies | Where-Object { (Test-CAPolicyGrantsMfa -Policy $_) -and ((@($_.includeUsers) -contains 'All') -or (@($_.includeUsers) -contains 'GuestsOrExternalUsers') -or (@($_.includeUsers) -contains 'Guests')) })
        if ($coveredGuestCount -gt 0) {
            & $addBaselineItem 'Zero Trust' 'Require multifactor authentication for guest access' 'Partial' ("{0} of {1} enabled guest account(s) covered; not covered: {2}." -f $coveredGuestCount, $enabledGuests.Count, (@($guestsUncovered | ForEach-Object { $_.userPrincipalName }) -join ', ')) 'Include guests in an enforced MFA policy (All users or a guest-targeted policy).'
        } elseif ($roGuestPolicies.Count -gt 0) {
            & $addBaselineItem 'Zero Trust' 'Require multifactor authentication for guest access' 'Report-only' ("Only report-only: {0}" -f (& $namesOf $roGuestPolicies)) 'Enable the guest MFA policy after reviewing impact.'
        } else {
            & $addBaselineItem 'Zero Trust' 'Require multifactor authentication for guest access' 'Not configured' ("None of the {0} enabled guest account(s) is covered by an enforced MFA policy." -f $enabledGuests.Count) 'Create an enforced policy targeting All users (or guest/external users) requiring MFA, or include guests in the all-users MFA policy.'
        }
    }

    # B11 — Require MFA for risky sign-ins (Entra ID P2)
    $riskyPredicate = { param($p) (@($p.signInRiskLevels).Count -gt 0) -and ((Test-CAPolicyGrantsMfa -Policy $p) -or (@($p.grantControls) -contains 'block')) -and (@($p.includeUsers) -contains 'All') -and (@($p.includeApplications) -contains 'All') }
    $r = Get-CABaselinePolicyStatus -Candidates $policies -Predicate $riskyPredicate
    & $addBaselineItem 'Zero Trust' 'Require multifactor authentication for risky sign-ins' $r.Status (Get-CABaselineDetail -Status $r.Status -Policies $r.Policies -MissingText 'No policy responds to sign-in risk (signInRiskLevels).') 'Requires Microsoft Entra ID P2. Create an enforced policy targeting All users and All cloud apps with sign-in risk Medium/High, requiring MFA (or blocking access for High).'

    # B12 — Require password change for high-risk users (Entra ID P2)
    $riskUserPredicate = { param($p) (@($p.userRiskLevels).Count -gt 0) -and (@($p.grantControls) -contains 'passwordChange') -and (@($p.includeUsers) -contains 'All') -and (@($p.includeApplications) -contains 'All') }
    $r = Get-CABaselinePolicyStatus -Candidates $policies -Predicate $riskUserPredicate
    & $addBaselineItem 'Zero Trust' 'Require password change for high-risk users' $r.Status (Get-CABaselineDetail -Status $r.Status -Policies $r.Policies -MissingText 'No policy responds to user risk (userRiskLevels) with a password change requirement.') 'Requires Microsoft Entra ID P2. Create an enforced policy targeting All users and All cloud apps with user risk High, requiring a secure password change (or block access).'

    # B13 — Block access for unknown or unsupported device platform
    $unsupportedPlatformPredicate = { param($p) $g = @($p.grantControls); $platInc = @($p.includePlatforms); $platEx = @($p.excludePlatforms); $platFiltered = (($platInc.Count -gt 0 -and $platInc -notcontains 'all') -or $platEx.Count -gt 0); ($g -contains 'block') -and $platFiltered -and (@($p.includeUsers) -contains 'All') -and (@($p.includeApplications) -contains 'All') -and (@($p.clientAppTypes) -contains 'all') }
    $r = Get-CABaselinePolicyStatus -Candidates $policies -Predicate $unsupportedPlatformPredicate
    & $addBaselineItem 'Zero Trust' 'Block access for unknown or unsupported device platform' $r.Status (Get-CABaselineDetail -Status $r.Status -Policies $r.Policies -MissingText 'No enabled block policy filters on device platform to block unknown or unsupported platforms.') 'Create an enforced policy targeting All users and All cloud apps, with Device platforms Include All and Exclude the supported platforms (Android, iOS, Windows, macOS), Grant Block access.'

    # B14 — Require approved client apps or app protection policies
    $approvedAppPredicate = { param($p) $g = @($p.grantControls); ($g -contains 'compliantApplication') -or ($g -contains 'approvedApplication') }
    $r = Get-CABaselinePolicyStatus -Candidates $policies -Predicate $approvedAppPredicate
    & $addBaselineItem 'Zero Trust' 'Require approved client apps or app protection policies' $r.Status (Get-CABaselineDetail -Status $r.Status -Policies $r.Policies -MissingText 'No policy requires an approved client app or app protection policy.') 'Create an enforced policy for mobile platforms (Android/iOS) requiring approved client apps or app protection policies (Intune MAM).'

    # B15 — Require compliant or hybrid joined device for administrators
    $adminDevicePolicies = @($policies | Where-Object {
            $g = @($_.grantControls)
            (($g -contains 'compliantDevice') -or ($g -contains 'domainJoinedDevice')) -and (@($_.includeApplications) -contains 'All') -and
            ((@($_.includeRoles).Count -gt 0) -or (@($_.includeUsers) -contains 'All') -or (@($_.includeGroups).Count -gt 0))
        })
    $adminDeviceEnabled = @($adminDevicePolicies | Where-Object { $_.state -eq 'enabled' })
    $adminDeviceReportOnly = @($adminDevicePolicies | Where-Object { $_.state -eq 'reportOnly' })
    if ($regularAdmins.Count -eq 0) {
        & $addBaselineItem 'Protect administrator' 'Require compliant or Microsoft Entra hybrid joined device for administrators' 'Enforced' 'No enabled non-break-glass privileged accounts were found.' 'Apply the device requirement to admin roles once admins exist.'
    } else {
        $adminDeviceUncovered = New-Object System.Collections.Generic.List[string]
        $adminDeviceCoveredCount = 0
        foreach ($adm in $regularAdmins) {
            $aid = [string]$adm.id
            $aug = @(); if ($userGroupIds.ContainsKey($aid)) { $aug = @($userGroupIds[$aid]) }
            $aur = @(); if ($userRoleTemplates.ContainsKey($aid)) { $aur = @($userRoleTemplates[$aid]) }
            $hit = $false
            foreach ($dp in $adminDeviceEnabled) {
                if ((Get-CAPolicyUserMatch -Policy $dp -UserId $aid -UserGroupIds $aug -UserRoleTemplateIds $aur).Applies) { $hit = $true; break }
            }
            if ($hit) { $adminDeviceCoveredCount++ } else { $adminDeviceUncovered.Add([string]$adm.userPrincipalName) }
        }
        if ($adminDeviceEnabled.Count -gt 0 -and $adminDeviceUncovered.Count -eq 0) {
            & $addBaselineItem 'Protect administrator' 'Require compliant or Microsoft Entra hybrid joined device for administrators' 'Enforced' ("All {0} non-break-glass admin account(s) are covered by device policy: {1}." -f $regularAdmins.Count, (& $namesOf $adminDeviceEnabled)) 'Maintain device compliance for admin workstations.'
        } elseif ($adminDeviceEnabled.Count -gt 0 -and $adminDeviceCoveredCount -gt 0) {
            & $addBaselineItem 'Protect administrator' 'Require compliant or Microsoft Entra hybrid joined device for administrators' 'Partial' ("{0} of {1} admin account(s) covered; not covered: {2}." -f $adminDeviceCoveredCount, $regularAdmins.Count, ($adminDeviceUncovered -join ', ')) 'Extend the compliant/hybrid joined device policy to all admin roles.'
        } elseif ($adminDeviceReportOnly.Count -gt 0) {
            & $addBaselineItem 'Protect administrator' 'Require compliant or Microsoft Entra hybrid joined device for administrators' 'Report-only' ("Only report-only: {0}" -f (& $namesOf $adminDeviceReportOnly)) 'Review impact and enable the admin device policy.'
        } else {
            & $addBaselineItem 'Protect administrator' 'Require compliant or Microsoft Entra hybrid joined device for administrators' 'Not configured' 'No enabled policy requires a compliant or Microsoft Entra hybrid joined device for admins.' 'Create an enforced policy targeting admin roles and All resources requiring a compliant or Microsoft Entra hybrid joined device.'
        }
    }

    # ---- Named locations awareness ----------------------------------------------------------------
    $namedLocationRows = @(foreach ($nl in $namedLocations) {
            $nlId = [string]$nl.id
            $refs = @($policies | Where-Object { (@($_.includeLocations) + @($_.excludeLocations)) -contains $nlId } | ForEach-Object { [string]$_.displayName } | Sort-Object -Unique)
            [PSCustomObject]@{
                DisplayName  = [string]$nl.displayName
                Type         = Get-CANamedLocationTypeText -Type ([string]$nl.type)
                Trusted      = if ($nl.isTrusted) { 'Yes' } else { 'No' }
                Details      = Get-CANamedLocationDetail -Location $nl
                ReferencedBy = if ($refs.Count -gt 0) { $refs -join ', ' } else { '(none)' }
            }
        })
    $trustedLocations = @($namedLocations | Where-Object { $_.isTrusted -eq $true })
    $trustedExclusionPolicies = New-Object System.Collections.Generic.List[string]
    foreach ($pol in $policies) {
        if ($pol.state -eq 'disabled') { continue }
        $exIds = @($pol.excludeLocations | Where-Object { $_ } | ForEach-Object { [string]$_ })
        $hits = @()
        if ($exIds -contains 'AllTrusted') { $hits += 'AllTrusted' }
        foreach ($exId in $exIds) {
            if (@($trustedLocations | Where-Object { [string]$_.id -eq $exId }).Count -gt 0) { $hits += $exId }
        }
        if ($hits.Count -gt 0 -and -not $trustedExclusionPolicies.Contains([string]$pol.displayName)) { $trustedExclusionPolicies.Add([string]$pol.displayName) }
    }
    if ($namedLocations.Count -eq 0) {
        if ($trustedExclusionPolicies.Count -gt 0) {
            & $addFinding 'OK' 'Named Locations' 'Named locations and trusted exclusions' ("No named locations are defined. Policies excluding trusted locations: {0} (AllTrusted resolves to no configured trusted named locations)." -f ($trustedExclusionPolicies -join ', ')) 'Review whether trusted-location exclusions are intentional; add named locations so exclusions are visible and auditable.'
        } else {
            & $addFinding 'OK' 'Named Locations' 'Named locations' 'No named locations are configured. Policies use All locations without trusted-location exclusions.' 'Add named locations for corporate egress IPs or blocked countries so location-based exclusions are explicit.'
        }
    } else {
        $locDetailParts = @(foreach ($nl in $namedLocations) {
                $trustText = if ($nl.isTrusted) { ', trusted' } else { '' }
                "{0} [{1}{2}] {3}" -f $nl.displayName, (Get-CANamedLocationTypeText -Type ([string]$nl.type)), $trustText, (Get-CANamedLocationDetail -Location $nl)
            })
        $locDetail = ("{0} named location(s): {1}." -f $namedLocations.Count, ($locDetailParts -join '; '))
        if ($trustedExclusionPolicies.Count -gt 0) {
            $locDetail += (" Policies excluding trusted locations (AllTrusted or trusted named locations): {0}." -f ($trustedExclusionPolicies -join ', '))
        }
        & $addFinding 'OK' 'Named Locations' 'Named locations and trusted exclusions' $locDetail 'Review named locations and policies that exclude AllTrusted or trusted named locations so partial coverage results are explainable and intentional.'
    }

    # ---- Workload coverage matrix -----------------------------------------------------------------
    $workloadRows = New-Object System.Collections.Generic.List[object]
    foreach ($wd in $workloadDefs) {
        $wAppIds = @($wd.AppIds)
        $wEnabledPolicies = @($enabledPolicies | Where-Object { Test-CAPolicyCoversWorkload -Policy $_ -AppIds $wAppIds })
        $wReportOnlyPolicies = @($reportOnlyPolicies | Where-Object { Test-CAPolicyCoversWorkload -Policy $_ -AppIds $wAppIds })
        $wCovered = 0
        foreach ($member in $enabledMembers) {
            $mid = [string]$member.id
            $mug = @(); if ($userGroupIds.ContainsKey($mid)) { $mug = @($userGroupIds[$mid]) }
            $mur = @(); if ($userRoleTemplates.ContainsKey($mid)) { $mur = @($userRoleTemplates[$mid]) }
            foreach ($wpol in $wEnabledPolicies) {
                if ((Get-CAPolicyUserMatch -Policy $wpol -UserId $mid -UserGroupIds $mug -UserRoleTemplateIds $mur).Applies) { $wCovered++; break }
            }
        }
        $wTotal = $enabledMembers.Count
        $wPct = if ($wTotal -gt 0) { [math]::Round(($wCovered / $wTotal) * 100, 1) } else { 0.0 }
        $wStatus = 'Not configured'
        if ($wTotal -gt 0) {
            if ($wCovered -eq $wTotal) { $wStatus = 'Enforced' }
            elseif ($wCovered -gt 0) { $wStatus = 'Partial' }
            elseif ($wReportOnlyPolicies.Count -gt 0) { $wStatus = 'Report-only' }
        } elseif ($wEnabledPolicies.Count -gt 0) {
            $wStatus = 'Enforced'
        } elseif ($wReportOnlyPolicies.Count -gt 0) {
            $wStatus = 'Report-only'
        }
        $wPolicyText = if ($wEnabledPolicies.Count -gt 0) { @($wEnabledPolicies | ForEach-Object { [string]$_.displayName }) -join ', ' } else { '(none)' }
        $wReportOnlyText = if ($wReportOnlyPolicies.Count -gt 0) { @($wReportOnlyPolicies | ForEach-Object { [string]$_.displayName }) -join ', ' } else { '(none)' }
        $workloadRows.Add([PSCustomObject]@{
                Workload              = [string]$wd.Name
                AppIds                = ($wAppIds -join ', ')
                EnforcedPolicies      = $wPolicyText
                ReportOnlyPolicies    = $wReportOnlyText
                CoveredMembers        = $wCovered
                TotalMembers          = $wTotal
                CoveragePercent       = $wPct
                Status                = $wStatus
            })
    }
    $workloadsNotEnforced = @($workloadRows.ToArray() | Where-Object { $_.Status -ne 'Enforced' })
    if ($workloadRows.Count -eq 0) {
        & $addFinding 'OK' 'Workload Coverage' 'Per-workload MFA coverage' 'No workload definitions are available.' 'No action required.'
    } elseif ($workloadsNotEnforced.Count -eq 0) {
        & $addFinding 'OK' 'Workload Coverage' 'Per-workload MFA coverage' ("All {0} tracked workloads have full enforced MFA coverage for enabled members." -f $workloadRows.Count) 'Maintain coverage for new workloads and monitor policy changes.'
    } else {
        $wParts = @($workloadsNotEnforced | ForEach-Object { "{0} ({1}/{2} covered, {3}%)" -f $_.Workload, $_.CoveredMembers, $_.TotalMembers, $_.CoveragePercent })
        & $addFinding 'Warning' 'Workload Coverage' 'Workloads without full enforced MFA coverage' ("{0} of {1} tracked workload(s) are not fully covered by an enforced MFA policy: {2}." -f $workloadsNotEnforced.Count, $workloadRows.Count, ($wParts -join '; ')) 'Add or extend enforced MFA policies to cover each workload (or an all-cloud-apps policy) for all enabled members.'
    }

    # ---- Security Defaults note -------------------------------------------------------------------
    $sdEnabled = ($Data.SecurityDefaultsEnabled -eq $true)
    if ($sdEnabled) {
        & $addFinding 'Warning' 'Microsoft Baseline' 'Security Defaults is enabled' 'Security Defaults is enabled. Conditional Access policies are not evaluated while Security Defaults is on; the baseline statuses and MFA coverage reflect CA policy configuration only.' 'If you need Conditional Access, disable Security Defaults only after enforcing equivalent policies; otherwise Security Defaults provides MFA, legacy-auth block and admin protection.'
    }

    # ---- Admin inventory (active + PIM eligible) --------------------------------------------------
    $adminRows = @(foreach ($adm in ($admins | Sort-Object displayName)) {
            $uid = [string]$adm.id
            $isActive = $activeAdminIds.Contains($uid)
            $isEligible = $eligibleAdminIds.Contains($uid)
            $assignment = if ($isActive -and $isEligible) { 'Active + PIM eligible' } elseif ($isEligible) { 'PIM eligible' } else { 'Active' }
            $roleParts = @()
            if ($isActive -and $userActiveRoleNames.ContainsKey($uid)) { $roleParts += @($userActiveRoleNames[$uid]) }
            if ($isEligible -and $userEligibleRoleNames.ContainsKey($uid)) {
                foreach ($rn in @($userEligibleRoleNames[$uid])) { $roleParts += ("{0} (eligible)" -f $rn) }
            }
            $cov = if ($coverageByUser.ContainsKey($uid)) { $coverageByUser[$uid].State } else { 'None' }
            [PSCustomObject]@{
                DisplayName       = [string]$adm.displayName
                UserPrincipalName = [string]$adm.userPrincipalName
                Assignment        = $assignment
                Roles             = if ($roleParts.Count -gt 0) { $roleParts -join ', ' } else { '' }
                Coverage          = $cov
                MfaRegistered     = if ($null -eq $adm.mfaRegistered) { 'Unknown' } elseif ($adm.mfaRegistered) { 'Yes' } else { 'No' }
                PhishingResistant = if ($null -eq $adm.phishingResistantRegistered) { 'Unknown' } elseif ($adm.phishingResistantRegistered) { 'Yes' } else { 'No' }
            }
        })
    $adminsPimEligibleCount = @($regularAdmins | Where-Object { $eligibleAdminIds.Contains([string]$_.id) }).Count
    $adminsPhishingResistantCount = if ($regAvailable) { @($regularAdmins | Where-Object { $_.phishingResistantRegistered -eq $true }).Count } else { 0 }

    # ---- Summary ----------------------------------------------------------------------------------
    $crit = @($findings | Where-Object { $_.Status -eq 'Critical' }).Count
    $warn = @($findings | Where-Object { $_.Status -eq 'Warning' }).Count
    $ok = @($findings | Where-Object { $_.Status -eq 'OK' }).Count

    $summary = [ordered]@{
        TotalUsers           = @($users).Count
        EnabledUsers         = $enabledUsers.Count
        EnabledMembers       = $memberTotal
        EnabledGuests        = $enabledGuests.Count
        AdminsTotal          = $regularAdmins.Count
        AdminsCovered        = $adminsCovered.Count
        BreakGlassAdmins     = $breakGlassAdmins.Count
        AdminsEligibleOnly   = $eligibleOnlyAdmins.Count
        AdminsPimEligible    = $adminsPimEligibleCount
        AdminsPhishingResistant = $adminsPhishingResistantCount
        MfaCoveredUsers      = $mfaCovered.Count
        MfaCoveredPercent    = $mfaCoveredPercent
        MfaPartialUsers      = $mfaPartial.Count
        MfaUncoveredUsers    = $mfaNone.Count
        MfaBlockedUsers      = $mfaBlocked.Count
        MfaRegisteredPercent = $registeredPercent
        RegistrationAvailable = $regAvailable
        UncoveredCount       = $uncoveredUsers.Count
        PoliciesTotal        = @($policies).Count
        PoliciesEnabled      = $enabledPolicies.Count
        PoliciesReportOnly   = $reportOnlyPolicies.Count
        PoliciesDisabled     = $disabledPolicies.Count
        LegacyStatus         = $legacyStatus
        LegacyAuthBlocked    = ($legacyStatus -eq 'Enforced')
        LegacyReportOnly     = ($legacyStatus -eq 'Report-only')
        LegacySignIns        = $legacySignIns.Count
        SecurityDefaultsEnabled = $sdEnabled
        BaselineTotal        = $baseline.Count
        BaselineEnforced     = @($baseline | Where-Object { $_.Status -eq 'Enforced' }).Count
        BaselinePartial      = @($baseline | Where-Object { $_.Status -eq 'Partial' }).Count
        BaselineReportOnly   = @($baseline | Where-Object { $_.Status -eq 'Report-only' }).Count
        BaselineNotConfigured = @($baseline | Where-Object { $_.Status -eq 'Not configured' }).Count
        NamedLocationsTotal  = $namedLocations.Count
        NamedLocationsTrusted = $trustedLocations.Count
        WorkloadsTotal       = $workloadRows.Count
        WorkloadsEnforced    = @($workloadRows.ToArray() | Where-Object { $_.Status -eq 'Enforced' }).Count
        WorkloadsPartial     = @($workloadRows.ToArray() | Where-Object { $_.Status -eq 'Partial' }).Count
        WorkloadsReportOnly  = @($workloadRows.ToArray() | Where-Object { $_.Status -eq 'Report-only' }).Count
        WorkloadsNotConfigured = @($workloadRows.ToArray() | Where-Object { $_.Status -eq 'Not configured' }).Count
        ReportOnlyPoliciesMatched = @($reportOnlyImpact | Where-Object { $_.MatchedSignIns -gt 0 }).Count
        ReportOnlyMatchedSignIns  = [int](@($reportOnlyImpact | ForEach-Object { [int]$_.MatchedSignIns } | Measure-Object -Sum).Sum)
        FindingsCritical     = $crit
        FindingsWarning      = $warn
        FindingsOk           = $ok
        FindingsTotal        = $findings.Count
    }

    $meta = [ordered]@{
        GeneratedAt = $now.ToString('yyyy-MM-dd HH:mm:ss')
        ToolVersion = $script:ToolVersion
        TenantName  = [string]$Data.TenantName
        TenantId    = [string]$Data.TenantId
        IsSample    = [bool]$Data.IsSample
        Thresholds  = $thresholds
        Warnings    = @($warnings)
    }

    return [ordered]@{
        Meta              = $meta
        Summary           = $summary
        Findings          = $findings.ToArray()
        Baseline          = $baseline.ToArray()
        Workloads         = @($workloadRows.ToArray())
        ReportOnlyImpact  = @($reportOnlyImpact)
        NamedLocations    = @($namedLocationRows)
        Admins            = @($adminRows)
        Policies          = @($policyRows)
        Drift             = $null
        UncoveredUsers    = @($uncoveredUsers | Sort-Object @{ Expression = { if ($_.IsAdmin -eq 'Yes') { 0 } else { 1 } } }, DisplayName)
        UnregisteredUsers = @($unregisteredUsers | Sort-Object DisplayName | ForEach-Object {
                [PSCustomObject]@{
                    DisplayName       = [string]$_.displayName
                    UserPrincipalName = [string]$_.userPrincipalName
                    IsAdmin           = if ($adminIds.Contains([string]$_.id)) { 'Yes' } else { 'No' }
                }
            })
        LegacySignIns     = @($legacySignIns | ForEach-Object {
                [PSCustomObject]@{
                    UserPrincipalName = [string]$_.userPrincipalName
                    App               = [string]$_.appDisplayName
                    ClientApp         = [string]$_.clientAppUsed
                    Time              = [string]$_.createdDateTime
                    IPAddress         = [string]$_.ipAddress
                }
            })
    }
}

# ===================================================================================================
# REPORT EXPORT (HTML / Markdown / CSV / JSON)
# ===================================================================================================

function ConvertTo-CAHtmlText {
    param($Value)
    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function ConvertTo-CAStatusClass {
    param([string]$Status)
    switch ($Status) {
        'Critical' { return 'critical' }
        'Not configured' { return 'critical' }
        'Warning' { return 'warning' }
        'Partial' { return 'warning' }
        'Report-only' { return 'warning' }
        'OK' { return 'ok' }
        'Enforced' { return 'ok' }
        default { return 'info' }
    }
}

function ConvertTo-CAHtmlTable {
    param([string[]]$Columns, $Rows, [string]$EmptyText = 'None.')
    if ($null -eq $Rows -or @($Rows).Count -eq 0) { return ("<p class=""muted"">{0}</p>" -f (ConvertTo-CAHtmlText $EmptyText)) }
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.AppendLine('<div class="table-wrap"><table><thead><tr>')
    foreach ($c in $Columns) { $null = $sb.Append(('<th>{0}</th>' -f (ConvertTo-CAHtmlText $c))) }
    $null = $sb.AppendLine('</tr></thead><tbody>')
    foreach ($r in @($Rows)) {
        $null = $sb.Append('<tr>')
        foreach ($c in $Columns) {
            $val = $r.$c
            $cls = ''
            if ($c -eq 'Status') { $cls = ' class="status {0}"' -f (ConvertTo-CAStatusClass ([string]$val)) }
            $null = $sb.Append(('<td{0}>{1}</td>' -f $cls, (ConvertTo-CAHtmlText $val)))
        }
        $null = $sb.AppendLine('</tr>')
    }
    $null = $sb.AppendLine('</tbody></table></div>')
    return $sb.ToString()
}

function ConvertTo-CAHtmlReport {
    param([Parameter(Mandatory)]$Report)
    $meta = $Report.Meta
    $s = $Report.Summary
    $t = $meta.Thresholds
    $sampleBadge = ''
    if ($meta.IsSample) { $sampleBadge = '<span class="badge-sample">SAMPLE DATA</span>' }

    $legacyClass = switch ($s.LegacyStatus) { 'Enforced' { 'ok' } 'Partial' { 'warning' } 'Report-only' { 'critical' } default { 'critical' } }

    $cards = @(
        @{ Label = 'MFA Coverage'; Value = ("{0}%" -f $s.MfaCoveredPercent); Sub = ("{0} of {1} enabled members covered" -f $s.MfaCoveredUsers, $s.EnabledMembers); Class = if ($s.MfaCoveredPercent -ge $t.MfaGoodPercent) { 'ok' } elseif ($s.MfaCoveredPercent -ge $t.MfaWarnPercent) { 'warning' } else { 'critical' } }
        @{ Label = 'Admin Protection'; Value = ("{0} / {1}" -f $s.AdminsCovered, $s.AdminsTotal); Sub = ("{0} PIM eligible · {1} break-glass admin(s)" -f $s.AdminsPimEligible, $s.BreakGlassAdmins); Class = if ($s.AdminsCovered -eq $s.AdminsTotal) { 'ok' } else { 'critical' } }
        @{ Label = 'Legacy Authentication'; Value = $s.LegacyStatus; Sub = ("{0} successful legacy sign-in(s)" -f $s.LegacySignIns); Class = $legacyClass }
        @{ Label = 'Conditional Access Policies'; Value = ("{0}" -f $s.PoliciesEnabled); Sub = ("{0} enabled · {1} report-only · {2} disabled" -f $s.PoliciesEnabled, $s.PoliciesReportOnly, $s.PoliciesDisabled); Class = 'info' }
        @{ Label = 'Uncovered Accounts'; Value = ("{0}" -f $s.UncoveredCount); Sub = ("{0} not MFA registered" -f @($Report.UnregisteredUsers).Count); Class = if ($s.UncoveredCount -eq 0) { 'ok' } else { 'warning' } }
        @{ Label = 'Findings'; Value = ("{0} critical · {1} warning" -f $s.FindingsCritical, $s.FindingsWarning); Sub = ("{0} OK checks" -f $s.FindingsOk); Class = if ($s.FindingsCritical -gt 0) { 'critical' } elseif ($s.FindingsWarning -gt 0) { 'warning' } else { 'ok' } }
        @{ Label = 'Microsoft Baseline'; Value = ("{0} / {1}" -f $s.BaselineEnforced, $s.BaselineTotal); Sub = ("{0} not configured · {1} report-only · {2} partial" -f $s.BaselineNotConfigured, $s.BaselineReportOnly, $s.BaselinePartial); Class = if ($s.BaselineNotConfigured -gt 0 -or $s.BaselineReportOnly -gt 0) { 'warning' } else { 'ok' } }
    )
    $cardsHtml = [System.Text.StringBuilder]::new()
    foreach ($c in $cards) {
        $null = $cardsHtml.AppendLine(('<div class="card {0}"><div class="card-label">{1}</div><div class="card-value">{2}</div><div class="card-sub">{3}</div></div>' -f $c.Class, (ConvertTo-CAHtmlText $c.Label), (ConvertTo-CAHtmlText $c.Value), (ConvertTo-CAHtmlText $c.Sub)))
    }

    $baselineHtml = ConvertTo-CAHtmlTable -Columns @('Category', 'Template', 'Status', 'Detail', 'Recommendation') -Rows $Report.Baseline -EmptyText 'No baseline evaluation available.'
    $workloadsHtml = ConvertTo-CAHtmlTable -Columns @('Workload', 'AppIds', 'EnforcedPolicies', 'ReportOnlyPolicies', 'CoveredMembers', 'TotalMembers', 'CoveragePercent', 'Status') -Rows $Report.Workloads -EmptyText 'No workload coverage data available.'
    $reportOnlyHtml = ConvertTo-CAHtmlTable -Columns @('Policy', 'MatchedSignIns', 'Users', 'UserBreakdown', 'Apps', 'AppBreakdown') -Rows $Report.ReportOnlyImpact -EmptyText 'No report-only policies.'
    $findingsHtml = ConvertTo-CAHtmlTable -Columns @('Status', 'Section', 'Check', 'Detail', 'Remediation') -Rows $Report.Findings -EmptyText 'No findings.'
    $adminsHtml = ConvertTo-CAHtmlTable -Columns @('DisplayName', 'UserPrincipalName', 'Assignment', 'Roles', 'Coverage', 'MfaRegistered', 'PhishingResistant') -Rows $Report.Admins -EmptyText 'No enabled privileged accounts found.'
    $namedLocationsHtml = ConvertTo-CAHtmlTable -Columns @('DisplayName', 'Type', 'Trusted', 'Details', 'ReferencedBy') -Rows $Report.NamedLocations -EmptyText 'No named locations configured.'
    $uncoveredHtml = ConvertTo-CAHtmlTable -Columns @('DisplayName', 'UserPrincipalName', 'Type', 'IsAdmin', 'Roles', 'Coverage', 'Reason') -Rows $Report.UncoveredUsers -EmptyText 'Every enabled account is covered by an enforced MFA policy.'
    $unregisteredHtml = ConvertTo-CAHtmlTable -Columns @('DisplayName', 'UserPrincipalName', 'IsAdmin') -Rows $Report.UnregisteredUsers -EmptyText 'No unregistered accounts (or registration data unavailable).'
    $policiesHtml = ConvertTo-CAHtmlTable -Columns @('DisplayName', 'State', 'IncludedUsers', 'ExcludedUsers', 'IncludedApps', 'Locations', 'ClientAppTypes', 'GrantControls', 'Modified', 'Notes') -Rows $Report.Policies -EmptyText 'No Conditional Access policies found.'
    $signInsHtml = ConvertTo-CAHtmlTable -Columns @('UserPrincipalName', 'App', 'ClientApp', 'Time', 'IPAddress') -Rows $Report.LegacySignIns -EmptyText 'No successful legacy authentication sign-ins in the window.'

    $driftHtml = ''
    if ($Report.Drift -and $Report.Drift.Compared) {
        $d = $Report.Drift
        $deltaText = if ($null -ne $d.MfaCoveredPercentDelta) { (" MFA coverage delta: {0}%." -f $d.MfaCoveredPercentDelta) } else { '' }
        $driftSummary = ("Previous report: {0} ({1}). New: {2}; resolved: {3}; changed: {4}; unchanged: {5}.{6}" -f (ConvertTo-CAHtmlText $d.PreviousGeneratedAt), (ConvertTo-CAHtmlText $d.PreviousTenantName), $d.NewCount, $d.ResolvedCount, $d.ChangedCount, $d.UnchangedCount, $deltaText)
        $driftTable = ConvertTo-CAHtmlTable -Columns @('Change', 'Status', 'PreviousStatus', 'Section', 'Check', 'Detail') -Rows $d.Items -EmptyText 'No findings to compare.'
        $driftHtml = ('<section><h2>Drift vs Previous Report</h2><p class="muted">{0}</p>{1}</section>' -f $driftSummary, $driftTable)
    }

    $warningHtml = ''
    if (@($meta.Warnings).Count -gt 0) {
        $li = (@($meta.Warnings) | ForEach-Object { '<li>{0}</li>' -f (ConvertTo-CAHtmlText $_) }) -join ''
        $warningHtml = ('<section><h2>Collection Warnings</h2><ul class="warnings">{0}</ul></section>' -f $li)
    }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Conditional Access &amp; MFA Gap Report - $(ConvertTo-CAHtmlText $meta.TenantName)</title>
<style>
  body { font-family: Segoe UI, Arial, sans-serif; margin: 0; background: #f1f4f8; color: #1f2d3d; font-size: 13px; }
  header { background: #12263a; color: #fff; padding: 22px 28px; }
  header h1 { margin: 0; font-size: 22px; font-weight: 600; }
  header .sub { color: #a9c1d9; margin-top: 4px; font-size: 12px; }
  .badge-sample { background: #f59e0b; color: #12263a; font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 10px; margin-left: 8px; vertical-align: middle; }
  main { padding: 20px 28px 40px; max-width: 1500px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .card { background: #fff; border: 1px solid #dce3eb; border-left: 5px solid #1b5e9e; border-radius: 8px; padding: 14px 16px; }
  .card.ok { border-left-color: #0f7b3e; } .card.warning { border-left-color: #b25e09; } .card.critical { border-left-color: #b42318; }
  .card-label { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #64748b; font-weight: 600; }
  .card-value { font-size: 20px; font-weight: 700; margin: 4px 0 2px; color: #17324d; }
  .card-sub { font-size: 11.5px; color: #64748b; }
  section { background: #fff; border: 1px solid #dce3eb; border-radius: 8px; padding: 16px 18px; margin-bottom: 16px; }
  h2 { font-size: 15px; margin: 0 0 10px; color: #17324d; }
  table { border-collapse: collapse; width: 100%; }
  th { background: #eef2f6; text-align: left; padding: 7px 9px; font-size: 11.5px; color: #334155; border-bottom: 1px solid #cbd5e1; white-space: nowrap; }
  td { padding: 7px 9px; border-bottom: 1px solid #e8edf2; vertical-align: top; }
  .table-wrap { overflow-x: auto; }
  td.status { font-weight: 700; white-space: nowrap; }
  td.status.critical { color: #b42318; } td.status.warning { color: #b25e09; } td.status.ok { color: #0f7b3e; }
  .muted { color: #64748b; margin: 4px 0; }
  .warnings { margin: 0; padding-left: 18px; color: #b25e09; }
  footer { color: #64748b; font-size: 11.5px; margin-top: 8px; }
</style>
</head>
<body>
<header>
  <h1>Conditional Access &amp; MFA Gap Report $sampleBadge</h1>
  <div class="sub">$(ConvertTo-CAHtmlText $meta.TenantName) &middot; Tenant $(ConvertTo-CAHtmlText $meta.TenantId) &middot; Generated $([System.Net.WebUtility]::HtmlEncode($meta.GeneratedAt)) &middot; v$([System.Net.WebUtility]::HtmlEncode($meta.ToolVersion))</div>
</header>
<main>
  <div class="cards">$($cardsHtml.ToString())</div>
  <section><h2>Microsoft Baseline &mdash; Recommended Conditional Access Templates</h2><p class="muted">Status of Microsoft's recommended Conditional Access policy templates (Secure foundation, Zero Trust, Protect administrator). Statuses: Enforced / Partial / Report-only / Not configured.</p>$baselineHtml</section>
  <section><h2>Workload Coverage Matrix</h2><p class="muted">Per-workload full-scope enforced MFA coverage for enabled members (All cloud apps policies or policies targeting the workload app ID).</p>$workloadsHtml</section>
  <section><h2>Report-only Impact Estimate</h2><p class="muted">Successful sign-ins in the window that matched each report-only policy, broken down by user and app.</p>$reportOnlyHtml</section>
  <section><h2>Findings &amp; Remediation</h2>$findingsHtml</section>
  $driftHtml
  <section><h2>Privileged Accounts (active + PIM eligible)</h2><p class="muted">Active role holders come from /directoryRoles; PIM eligible assignments come from /roleManagement/directory/roleEligibilityScheduleInstances. Phishing-resistant = FIDO2, Windows Hello for Business, certificate-based authentication or passkey.</p>$adminsHtml</section>
  <section><h2>Named Locations and Trusted Exclusions</h2><p class="muted">Named locations from /identity/conditionalAccess/namedLocations; trusted-location exclusions (AllTrusted or trusted named locations) are highlighted in the policy table and findings.</p>$namedLocationsHtml</section>
  <section><h2>Uncovered Accounts (not fully covered by an enforced MFA policy)</h2>$uncoveredHtml</section>
  <section><h2>MFA Not Registered</h2>$unregisteredHtml</section>
  <section><h2>Conditional Access Policies</h2>$policiesHtml</section>
  <section><h2>Successful Legacy Authentication Sign-ins (last $([int]$t.SignInDays) day(s))</h2>$signInsHtml</section>
  $warningHtml
  <footer>Thresholds: MFA good &ge; $($t.MfaGoodPercent)% &middot; MFA warn &ge; $($t.MfaWarnPercent)% &middot; stale policy &ge; $($t.StalePolicyDays) days &middot; sign-in window $($t.SignInDays) day(s). A grouped remediation plan is exported as CAGapRemediationPlan.md.</footer>
</main>
</body>
</html>
"@
    return $html
}

function ConvertTo-CAMarkdownReport {
    param([Parameter(Mandatory)]$Report)
    $meta = $Report.Meta
    $s = $Report.Summary
    $t = $meta.Thresholds
    $sb = [System.Text.StringBuilder]::new()
    $titleSuffix = ''
    if ($meta.IsSample) { $titleSuffix = ' (SAMPLE DATA)' }
    $null = $sb.AppendLine("# Conditional Access & MFA Gap Report$titleSuffix")
    $null = $sb.AppendLine()
    $null = $sb.AppendLine(("- **Tenant:** {0} ({1})" -f $meta.TenantName, $meta.TenantId))
    $null = $sb.AppendLine(("- **Generated:** {0} (v{1})" -f $meta.GeneratedAt, $meta.ToolVersion))
    $null = $sb.AppendLine(("- **Thresholds:** MFA good >= {0}%, MFA warn >= {1}%, stale policy >= {2} days, sign-in window {3} day(s)" -f $t.MfaGoodPercent, $t.MfaWarnPercent, $t.StalePolicyDays, $t.SignInDays))
    $null = $sb.AppendLine()
    $null = $sb.AppendLine('## Summary')
    $null = $sb.AppendLine()
    $null = $sb.AppendLine('| Metric | Value |')
    $null = $sb.AppendLine('|---|---|')
    foreach ($k in $s.Keys) { $null = $sb.AppendLine(("| {0} | {1} |" -f $k, $s[$k])) }
    $null = $sb.AppendLine()

    $appendTable = {
        param($Heading, $Rows, [string[]]$Columns, [string]$Empty)
        $null = $sb.AppendLine("## $Heading")
        $null = $sb.AppendLine()
        if ($null -eq $Rows -or @($Rows).Count -eq 0) { $null = $sb.AppendLine($Empty); $null = $sb.AppendLine(); return }
        $null = $sb.AppendLine(('| {0} |' -f ($Columns -join ' | ')))
        $null = $sb.AppendLine(('|{0}|' -f (($Columns | ForEach-Object { '---' }) -join '|')))
        foreach ($r in @($Rows)) {
            $cells = @()
            foreach ($c in $Columns) {
                $v = [string]$r.$c
                $v = $v -replace '\|', '\|' -replace "`r?`n", ' '
                $cells += $v
            }
            $null = $sb.AppendLine(('| {0} |' -f ($cells -join ' | ')))
        }
        $null = $sb.AppendLine()
    }

    & $appendTable 'Microsoft Baseline (Recommended Conditional Access Templates)' $Report.Baseline @('Category', 'Template', 'Status', 'Detail', 'Recommendation') 'No baseline evaluation available.'
    & $appendTable 'Workload Coverage Matrix' $Report.Workloads @('Workload', 'AppIds', 'EnforcedPolicies', 'ReportOnlyPolicies', 'CoveredMembers', 'TotalMembers', 'CoveragePercent', 'Status') 'No workload coverage data available.'
    & $appendTable 'Report-only Impact Estimate' $Report.ReportOnlyImpact @('Policy', 'MatchedSignIns', 'Users', 'UserBreakdown', 'Apps', 'AppBreakdown') 'No report-only policies.'
    & $appendTable 'Findings & Remediation' $Report.Findings @('Status', 'Section', 'Check', 'Detail', 'Remediation') 'No findings.'
    if ($Report.Drift -and $Report.Drift.Compared) {
        $d = $Report.Drift
        $deltaText = if ($null -ne $d.MfaCoveredPercentDelta) { (" MFA coverage delta: {0}%." -f $d.MfaCoveredPercentDelta) } else { '' }
        $null = $sb.AppendLine('## Drift vs Previous Report')
        $null = $sb.AppendLine()
        $null = $sb.AppendLine(("Previous report: {0} ({1}). New: {2}; resolved: {3}; changed: {4}; unchanged: {5}.{6}" -f $d.PreviousGeneratedAt, $d.PreviousTenantName, $d.NewCount, $d.ResolvedCount, $d.ChangedCount, $d.UnchangedCount, $deltaText))
        $null = $sb.AppendLine()
        & $appendTable 'Drift Items' $d.Items @('Change', 'Status', 'PreviousStatus', 'Section', 'Check', 'Detail') 'No findings to compare.'
    }
    & $appendTable 'Privileged Accounts (active + PIM eligible)' $Report.Admins @('DisplayName', 'UserPrincipalName', 'Assignment', 'Roles', 'Coverage', 'MfaRegistered', 'PhishingResistant') 'No enabled privileged accounts found.'
    & $appendTable 'Named Locations and Trusted Exclusions' $Report.NamedLocations @('DisplayName', 'Type', 'Trusted', 'Details', 'ReferencedBy') 'No named locations configured.'
    & $appendTable 'Uncovered Accounts' $Report.UncoveredUsers @('DisplayName', 'UserPrincipalName', 'Type', 'IsAdmin', 'Roles', 'Coverage', 'Reason') 'Every enabled account is covered by an enforced MFA policy.'
    & $appendTable 'MFA Not Registered' $Report.UnregisteredUsers @('DisplayName', 'UserPrincipalName', 'IsAdmin') 'No unregistered accounts (or registration data unavailable).'
    & $appendTable 'Conditional Access Policies' $Report.Policies @('DisplayName', 'State', 'IncludedUsers', 'ExcludedUsers', 'IncludedApps', 'Locations', 'ClientAppTypes', 'GrantControls', 'Modified', 'Notes') 'No Conditional Access policies found.'
    & $appendTable ("Successful Legacy Authentication Sign-ins (last {0} day(s))" -f $t.SignInDays) $Report.LegacySignIns @('UserPrincipalName', 'App', 'ClientApp', 'Time', 'IPAddress') 'No successful legacy authentication sign-ins in the window.'

    if (@($meta.Warnings).Count -gt 0) {
        $null = $sb.AppendLine('## Collection Warnings')
        $null = $sb.AppendLine()
        foreach ($w in @($meta.Warnings)) { $null = $sb.AppendLine("- $w") }
        $null = $sb.AppendLine()
    }
    return $sb.ToString()
}

function ConvertTo-CARemediationPlanMarkdown {
    <# Builds a remediation plan grouped by baseline template / finding section, with owner and priority. #>
    param([Parameter(Mandatory)]$Report)
    $meta = $Report.Meta
    $s = $Report.Summary
    $sb = [System.Text.StringBuilder]::new()
    $titleSuffix = ''
    if ($meta.IsSample) { $titleSuffix = ' (SAMPLE DATA)' }
    $null = $sb.AppendLine("# Conditional Access & MFA Remediation Plan$titleSuffix")
    $null = $sb.AppendLine()
    $null = $sb.AppendLine(("- **Tenant:** {0} ({1})" -f $meta.TenantName, $meta.TenantId))
    $null = $sb.AppendLine(("- **Generated:** {0} (v{1})" -f $meta.GeneratedAt, $meta.ToolVersion))
    $null = $sb.AppendLine(("- **Open items:** {0} critical, {1} warning ({2} OK checks excluded)" -f $s.FindingsCritical, $s.FindingsWarning, $s.FindingsOk))
    $null = $sb.AppendLine()

    $baselineGaps = @($Report.Baseline | Where-Object { $_.Status -ne 'Enforced' })
    if ($baselineGaps.Count -gt 0) {
        $null = $sb.AppendLine('## Baseline Template Gaps')
        $null = $sb.AppendLine()
        foreach ($group in @($baselineGaps | Group-Object -Property Status | Sort-Object @{ Expression = { switch ($_.Name) { 'Not configured' { 0 } 'Partial' { 1 } 'Report-only' { 2 } default { 3 } } } })) {
            $null = $sb.AppendLine(("### {0} ({1})" -f $group.Name, $group.Count))
            $null = $sb.AppendLine()
            foreach ($b in @($group.Group)) {
                $owner = Get-CARemediationOwner -Section 'Microsoft Baseline'
                $priority = switch ([string]$b.Status) { 'Not configured' { 'P1' } 'Partial' { 'P2' } default { 'P3' } }
                $null = $sb.AppendLine(("- [ ] **{0}** {1} ({2}) - Owner: {3}" -f $priority, $b.Template, $b.Category, $owner))
                if ($b.Detail) { $null = $sb.AppendLine(("  - Detail: {0}" -f $b.Detail)) }
                if ($b.Recommendation) { $null = $sb.AppendLine(("  - Action: {0}" -f $b.Recommendation)) }
            }
            $null = $sb.AppendLine()
        }
    }

    $openFindings = @($Report.Findings | Where-Object { $_.Status -ne 'OK' })
    $priorityOrder = @{ 'Critical' = 0; 'Warning' = 1 }
    if ($openFindings.Count -gt 0) {
        $null = $sb.AppendLine('## Findings Grouped by Section')
        $null = $sb.AppendLine()
        $sections = @($openFindings | Group-Object -Property Section | Sort-Object @{ Expression = { $min = ($_.Group | ForEach-Object { $priorityOrder[[string]$_.Status] } | Measure-Object -Minimum).Minimum; $min } }, Name)
        foreach ($sec in $sections) {
            $owner = Get-CARemediationOwner -Section ([string]$sec.Name)
            $null = $sb.AppendLine(("### {0} - Owner: {1}" -f $sec.Name, $owner))
            $null = $sb.AppendLine()
            foreach ($f in @($sec.Group | Sort-Object @{ Expression = { $priorityOrder[[string]$_.Status] } }, Check)) {
                $priority = if ($f.Status -eq 'Critical') { 'P1' } else { 'P2' }
                $null = $sb.AppendLine(("- [ ] **{0} [{1}]** {2}" -f $priority, $f.Status, $f.Check))
                if ($f.Detail) { $null = $sb.AppendLine(("  - Detail: {0}" -f $f.Detail)) }
                if ($f.Remediation) { $null = $sb.AppendLine(("  - Action: {0}" -f $f.Remediation)) }
            }
            $null = $sb.AppendLine()
        }
    } elseif ($baselineGaps.Count -eq 0) {
        $null = $sb.AppendLine('No open remediation items: all checks passed and all baseline templates are enforced.')
        $null = $sb.AppendLine()
    }
    return $sb.ToString()
}

function Export-CAReport {
    <# Writes HTML, Markdown, CSV (findings), JSON and remediation-plan exports into a timestamped folder. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Report, [Parameter(Mandatory)][string]$OutputDirectory)

    if (-not (Test-Path -LiteralPath $OutputDirectory)) {
        $null = New-Item -ItemType Directory -Path $OutputDirectory -Force -ErrorAction Stop
    }
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $tenantSlug = ([string]$Report.Meta.TenantName) -replace '[^A-Za-z0-9]+', '_'
    $tenantSlug = $tenantSlug.Trim('_')
    if (-not $tenantSlug) { $tenantSlug = 'tenant' }
    $folder = Join-Path -Path $OutputDirectory -ChildPath ("CAGapReport_{0}_{1}" -f $tenantSlug, $stamp)
    $null = New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop

    $htmlPath = Join-Path $folder 'CAGapReport.html'
    $mdPath = Join-Path $folder 'CAGapReport.md'
    $csvPath = Join-Path $folder 'CAGapFindings.csv'
    $jsonPath = Join-Path $folder 'CAGapReport.json'
    $planPath = Join-Path $folder 'CAGapRemediationPlan.md'

    Set-Content -LiteralPath $htmlPath -Value (ConvertTo-CAHtmlReport -Report $Report) -Encoding UTF8
    Set-Content -LiteralPath $mdPath -Value (ConvertTo-CAMarkdownReport -Report $Report) -Encoding UTF8
    Set-Content -LiteralPath $planPath -Value (ConvertTo-CARemediationPlanMarkdown -Report $Report) -Encoding UTF8
    $csvRows = @($Report.Findings | ForEach-Object {
            [PSCustomObject]@{ Status = $_.Status; Section = $_.Section; Check = $_.Check; Detail = $_.Detail; Remediation = $_.Remediation }
        })
    if ($csvRows.Count -gt 0) {
        $csvLines = @($csvRows | ConvertTo-Csv | Where-Object { $_ -notmatch '^#TYPE ' })
        Set-Content -LiteralPath $csvPath -Value $csvLines -Encoding UTF8
    } else {
        Set-Content -LiteralPath $csvPath -Value '"Status","Section","Check","Detail","Remediation"' -Encoding UTF8
    }
    Set-Content -LiteralPath $jsonPath -Value (ConvertTo-Json -InputObject $Report -Depth 10) -Encoding UTF8

    return [PSCustomObject]@{ Folder = $folder; Html = $htmlPath; Markdown = $mdPath; Csv = $csvPath; Json = $jsonPath; RemediationPlan = $planPath }
}

# ===================================================================================================
# HEADLESS SELF-TEST (sample data -> analysis -> export, no window)
# ===================================================================================================

if ($SelfTest) {
    $outDir = if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory } else { Join-Path -Path $PSScriptRoot -ChildPath 'Reports' }
    $sampleData = Get-CASampleData
    $sampleReport = Invoke-CAGapAnalysis -Data $sampleData
    $sampleReport = Add-CAReportDrift -Report $sampleReport -OutputDirectory $outDir -TenantId ([string]$sampleData.TenantId) -IsSample $true
    $sampleExport = Export-CAReport -Report $sampleReport -OutputDirectory $outDir
    Write-Host ("SelfTest: sample analysis produced {0} finding(s): {1} critical, {2} warning, {3} OK." -f $sampleReport.Summary.FindingsTotal, $sampleReport.Summary.FindingsCritical, $sampleReport.Summary.FindingsWarning, $sampleReport.Summary.FindingsOk)
    Write-Host ("SelfTest: MFA coverage {0}% ({1}/{2}); legacy status {3}; uncovered {4}." -f $sampleReport.Summary.MfaCoveredPercent, $sampleReport.Summary.MfaCoveredUsers, $sampleReport.Summary.EnabledMembers, $sampleReport.Summary.LegacyStatus, $sampleReport.Summary.UncoveredCount)
    Write-Host ("SelfTest: workloads {0} enforced / {1} total; named locations {2} ({3} trusted); report-only policies matched {4} across {5} sign-in(s)." -f $sampleReport.Summary.WorkloadsEnforced, $sampleReport.Summary.WorkloadsTotal, $sampleReport.Summary.NamedLocationsTotal, $sampleReport.Summary.NamedLocationsTrusted, $sampleReport.Summary.ReportOnlyPoliciesMatched, $sampleReport.Summary.ReportOnlyMatchedSignIns)
    if ($sampleReport.Drift -and $sampleReport.Drift.Compared) {
        Write-Host ("SelfTest: drift vs previous report: {0} new, {1} resolved, {2} changed, {3} unchanged." -f $sampleReport.Drift.NewCount, $sampleReport.Drift.ResolvedCount, $sampleReport.Drift.ChangedCount, $sampleReport.Drift.UnchangedCount)
    }
    Write-Host ("SelfTest: exports written to {0} (including {1})" -f $sampleExport.Folder, (Split-Path -Leaf $sampleExport.RemediationPlan))
    return
}

# ===================================================================================================
# UNATTENDED / SCHEDULED MODE (app-only auth, headless, optional Teams webhook)
# ===================================================================================================

if ($Unattended) {
    $outDir = if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory } else { Join-Path -Path $PSScriptRoot -ChildPath 'Reports' }
    $secret = $ClientSecret
    if ([string]::IsNullOrWhiteSpace($secret)) { $secret = [Environment]::GetEnvironmentVariable('CAGAP_CLIENT_SECRET') }
    $webhook = $TeamsWebhookUrl
    if ([string]::IsNullOrWhiteSpace($webhook)) { $webhook = [Environment]::GetEnvironmentVariable('CAGAP_TEAMS_WEBHOOK') }
    if ([string]::IsNullOrWhiteSpace($TenantId) -or [string]::IsNullOrWhiteSpace($ClientId)) {
        throw 'Unattended mode requires -TenantId and -ClientId.'
    }
    if ([string]::IsNullOrWhiteSpace($CertificateThumbprint) -and [string]::IsNullOrWhiteSpace($secret)) {
        throw 'Unattended mode requires -CertificateThumbprint or -ClientSecret (or the CAGAP_CLIENT_SECRET environment variable).'
    }
    $headlessSync = [hashtable]::Synchronized(@{
            LogQueue       = (New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]')
            Headless       = $true
            Status         = 'Starting unattended run...'
            Busy           = $false
            GraphConnected = $false
            GraphAccount   = $null
            GraphTenantId  = $null
            GraphScopes    = @()
            MissingScopes  = @()
            GraphAppOnly   = $true
            TenantName     = $null
            Data           = $null
            Report         = $null
            LastExport     = $null
            LastError      = $null
        })
    Write-Host ("Unattended: CA Gap Analyzer v{0} starting app-only run for tenant {1}." -f $script:ToolVersion, $TenantId)
    Connect-CAGraph -Sync $headlessSync -TenantId $TenantId -ClientId $ClientId -CertificateThumbprint $CertificateThumbprint -ClientSecret $secret -AppOnly
    if (-not $headlessSync.GraphConnected) { throw ("Graph connection failed: {0}" -f $headlessSync.LastError) }
    $data = Get-CALiveData -Sync $headlessSync -SignInDays $SignInDays
    $report = Invoke-CAGapAnalysis -Data $data -MfaGoodPercent $MfaGoodPercent -MfaWarnPercent $MfaWarnPercent -StalePolicyDays $StalePolicyDays -SignInDays $SignInDays
    $report = Add-CAReportDrift -Report $report -OutputDirectory $outDir -TenantId ([string]$data.TenantId) -IsSample $false
    $export = Export-CAReport -Report $report -OutputDirectory $outDir
    Write-Host ("Unattended: MFA coverage {0}% ({1}/{2}); legacy status {3}; uncovered {4}; findings {5} critical / {6} warning / {7} OK." -f $report.Summary.MfaCoveredPercent, $report.Summary.MfaCoveredUsers, $report.Summary.EnabledMembers, $report.Summary.LegacyStatus, $report.Summary.UncoveredCount, $report.Summary.FindingsCritical, $report.Summary.FindingsWarning, $report.Summary.FindingsOk)
    if ($report.Drift -and $report.Drift.Compared) {
        Write-Host ("Unattended: drift vs previous report: {0} new, {1} resolved, {2} changed, {3} unchanged." -f $report.Drift.NewCount, $report.Drift.ResolvedCount, $report.Drift.ChangedCount, $report.Drift.UnchangedCount)
    }
    Write-Host ("Unattended: exports written to {0}" -f $export.Folder)
    if (-not [string]::IsNullOrWhiteSpace($webhook)) {
        try {
            Send-CATeamsSummary -WebhookUrl $webhook -Report $report -ExportFolder $export.Folder
            Write-Host 'Unattended: Teams webhook summary posted.'
        } catch {
            Write-Host ("Unattended: Teams webhook summary failed: {0}" -f (Get-CAErrorText $_))
        }
    }
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }
    return
}

# ===================================================================================================
# WPF WINDOW, WORKER RUNSPACE, EVENT WIRING AND MAIN LOOP
# ===================================================================================================

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase

$script:OutputDirectoryResolved = if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory } else { Join-Path -Path $PSScriptRoot -ChildPath 'Reports' }

$logQueue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
$sync = [hashtable]::Synchronized(@{
        LogQueue       = $logQueue
        Status         = 'Starting...'
        Busy           = $false
        GraphConnected = $false
        GraphAccount   = $null
        GraphTenantId  = $null
        GraphScopes    = @()
        MissingScopes  = @()
        TenantName     = $null
        Data           = $null
        Report         = $null
        LastExport     = $null
        LastError      = $null
    })
$script:Sync = $sync

$script:GraphModule = Get-Module -ListAvailable -Name 'Microsoft.Graph.Authentication' | Sort-Object Version -Descending | Select-Object -First 1
$script:GraphModuleAvailable = ($null -ne $script:GraphModule)
$graphVersionText = if ($script:GraphModuleAvailable) { [string]$script:GraphModule.Version } else { '' }

$mainXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Conditional Access &amp; MFA Gap Analyzer" Height="900" Width="1400" MinHeight="720" MinWidth="1160"
        WindowStartupLocation="CenterScreen" Background="#F1F4F8" FontFamily="Segoe UI" FontSize="13"
        UseLayoutRounding="True" TextOptions.TextFormattingMode="Display">
  <Window.Resources>
    <Style x:Key="Btn" TargetType="Button">
      <Setter Property="Height" Value="32"/>
      <Setter Property="Padding" Value="12,0"/>
      <Setter Property="Background" Value="#FFFFFF"/>
      <Setter Property="Foreground" Value="#1F2D3D"/>
      <Setter Property="BorderBrush" Value="#C7D2DE"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                    BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" SnapsToDevicePixels="True">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" Margin="{TemplateBinding Padding}" RecognizesAccessKey="True"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bd" Property="Opacity" Value="0.86"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="Bd" Property="Opacity" Value="0.72"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Bd" Property="Opacity" Value="0.42"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="BtnPrimary" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#1B5E9E"/><Setter Property="BorderBrush" Value="#1B5E9E"/><Setter Property="Foreground" Value="#FFFFFF"/>
    </Style>
    <Style x:Key="BtnAccent" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="#0F7B3E"/><Setter Property="BorderBrush" Value="#0F7B3E"/><Setter Property="Foreground" Value="#FFFFFF"/>
    </Style>
    <Style x:Key="Tb" TargetType="TextBox">
      <Setter Property="Height" Value="32"/><Setter Property="Padding" Value="7,4"/><Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="BorderBrush" Value="#C7D2DE"/><Setter Property="BorderThickness" Value="1"/><Setter Property="Background" Value="#FFFFFF"/><Setter Property="Foreground" Value="#1F2D3D"/>
    </Style>
    <Style x:Key="Hint" TargetType="TextBlock">
      <Setter Property="FontSize" Value="11.5"/><Setter Property="Foreground" Value="#64748B"/><Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="CardBorder" TargetType="Border">
      <Setter Property="Background" Value="#FFFFFF"/><Setter Property="BorderBrush" Value="#DCE3EB"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="BorderThickness" Value="1,1,1,1"/><Setter Property="CornerRadius" Value="8"/><Setter Property="Padding" Value="12,10"/><Setter Property="Margin" Value="0,0,8,0"/>
    </Style>
    <Style x:Key="CardLabel" TargetType="TextBlock">
      <Setter Property="FontSize" Value="10.5"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#64748B"/>
    </Style>
    <Style x:Key="CardValue" TargetType="TextBlock">
      <Setter Property="FontSize" Value="19"/><Setter Property="FontWeight" Value="Bold"/><Setter Property="Foreground" Value="#17324D"/><Setter Property="Margin" Value="0,2,0,0"/>
    </Style>
    <Style x:Key="CardSub" TargetType="TextBlock">
      <Setter Property="FontSize" Value="11"/><Setter Property="Foreground" Value="#64748B"/><Setter Property="TextWrapping" Value="Wrap"/>
    </Style>
    <Style TargetType="DataGrid">
      <Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="IsReadOnly" Value="True"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="#E8EDF2"/>
      <Setter Property="RowBackground" Value="#FFFFFF"/><Setter Property="AlternatingRowBackground" Value="#F8FAFC"/>
      <Setter Property="BorderBrush" Value="#DCE3EB"/><Setter Property="BorderThickness" Value="1"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="FontSize" Value="12"/>
    </Style>
  </Window.Resources>

  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <!-- Header -->
    <Border Grid.Row="0" Background="#12263A" Padding="20,14">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <StackPanel Grid.Column="0">
          <TextBlock Text="Conditional Access &amp; MFA Gap Analyzer" Foreground="#FFFFFF" FontSize="20" FontWeight="SemiBold"/>
          <TextBlock Text="Read-only analysis of enforced MFA, admin, legacy-auth and policy hygiene coverage" Foreground="#A9C1D9" FontSize="12" Margin="0,3,0,0"/>
        </StackPanel>
        <StackPanel Grid.Column="1" HorizontalAlignment="Right" VerticalAlignment="Center">
          <TextBlock x:Name="HeaderOperatorText" Text="Not connected" Foreground="#FFFFFF" FontSize="12" HorizontalAlignment="Right" TextTrimming="CharacterEllipsis" MaxWidth="420"/>
          <TextBlock x:Name="HeaderVersionText" Text="v1.2.0" Foreground="#8FA9C4" FontSize="11" HorizontalAlignment="Right" Margin="0,3,0,0"/>
        </StackPanel>
      </Grid>
    </Border>

    <!-- Connection bar -->
    <Border Grid.Row="1" Background="#FFFFFF" BorderBrush="#DCE3EB" BorderThickness="0,0,0,1" Padding="20,10">
      <WrapPanel Orientation="Horizontal" VerticalAlignment="Center">
        <TextBlock Text="Tenant ID / domain" Style="{StaticResource Hint}" Margin="0,0,6,0"/>
        <TextBox x:Name="TenantInput" Style="{StaticResource Tb}" Width="210" Margin="0,0,8,0"/>
        <Button x:Name="GraphConnectButton" Content="Connect to Graph" Style="{StaticResource BtnPrimary}" Margin="0,0,8,0"/>
        <Button x:Name="RunButton" Content="Run Analysis" Style="{StaticResource BtnAccent}" Margin="0,0,8,0" IsEnabled="False"/>
        <Button x:Name="SampleButton" Content="Run Sample Analysis" Style="{StaticResource Btn}" Margin="0,0,8,0"/>
        <Button x:Name="ExportButton" Content="Export Report" Style="{StaticResource Btn}" IsEnabled="False" Margin="0,0,8,0"/>
        <TextBlock Text="Output folder" Style="{StaticResource Hint}" Margin="10,0,6,0"/>
        <TextBox x:Name="OutputInput" Style="{StaticResource Tb}" Width="230"/>
      </WrapPanel>
    </Border>

    <!-- Thresholds bar -->
    <Border Grid.Row="2" Background="#F8FAFC" BorderBrush="#DCE3EB" BorderThickness="0,0,0,1" Padding="20,6">
      <WrapPanel Orientation="Horizontal" VerticalAlignment="Center">
        <TextBlock Text="Thresholds:" Style="{StaticResource Hint}" FontWeight="SemiBold" Margin="0,0,8,0"/>
        <TextBlock Text="MFA good %" Style="{StaticResource Hint}" Margin="0,0,4,0"/><TextBox x:Name="MfaGoodInput" Text="90" Style="{StaticResource Tb}" Width="48" Height="26" Margin="0,0,10,0"/>
        <TextBlock Text="MFA warn %" Style="{StaticResource Hint}" Margin="0,0,4,0"/><TextBox x:Name="MfaWarnInput" Text="60" Style="{StaticResource Tb}" Width="48" Height="26" Margin="0,0,10,0"/>
        <TextBlock Text="Stale policy days" Style="{StaticResource Hint}" Margin="0,0,4,0"/><TextBox x:Name="StaleDaysInput" Text="180" Style="{StaticResource Tb}" Width="52" Height="26" Margin="0,0,10,0"/>
        <TextBlock Text="Sign-in window days" Style="{StaticResource Hint}" Margin="0,0,4,0"/><TextBox x:Name="SignInDaysInput" Text="7" Style="{StaticResource Tb}" Width="48" Height="26" Margin="0,0,10,0"/>
        <TextBlock Text="All Graph calls are read-only." Style="{StaticResource Hint}"/>
      </WrapPanel>
    </Border>

    <!-- Dashboard cards -->
    <UniformGrid Grid.Row="3" Columns="7" Margin="20,14,12,4">
      <Border x:Name="CardMfa" Style="{StaticResource CardBorder}">
        <StackPanel><TextBlock Text="MFA COVERAGE" Style="{StaticResource CardLabel}"/><TextBlock x:Name="CardMfaValue" Text="—" Style="{StaticResource CardValue}"/><TextBlock x:Name="CardMfaSub" Text="Not analysed yet" Style="{StaticResource CardSub}"/></StackPanel>
      </Border>
      <Border x:Name="CardBaseline" Style="{StaticResource CardBorder}">
        <StackPanel><TextBlock Text="MICROSOFT BASELINE" Style="{StaticResource CardLabel}"/><TextBlock x:Name="CardBaselineValue" Text="—" Style="{StaticResource CardValue}"/><TextBlock x:Name="CardBaselineSub" Text="Not analysed yet" Style="{StaticResource CardSub}"/></StackPanel>
      </Border>
      <Border x:Name="CardAdmin" Style="{StaticResource CardBorder}">
        <StackPanel><TextBlock Text="ADMIN PROTECTION" Style="{StaticResource CardLabel}"/><TextBlock x:Name="CardAdminValue" Text="—" Style="{StaticResource CardValue}"/><TextBlock x:Name="CardAdminSub" Text="Not analysed yet" Style="{StaticResource CardSub}"/></StackPanel>
      </Border>
      <Border x:Name="CardLegacy" Style="{StaticResource CardBorder}">
        <StackPanel><TextBlock Text="LEGACY AUTHENTICATION" Style="{StaticResource CardLabel}"/><TextBlock x:Name="CardLegacyValue" Text="—" Style="{StaticResource CardValue}"/><TextBlock x:Name="CardLegacySub" Text="Not analysed yet" Style="{StaticResource CardSub}"/></StackPanel>
      </Border>
      <Border x:Name="CardPolicy" Style="{StaticResource CardBorder}">
        <StackPanel><TextBlock Text="CA POLICIES" Style="{StaticResource CardLabel}"/><TextBlock x:Name="CardPolicyValue" Text="—" Style="{StaticResource CardValue}"/><TextBlock x:Name="CardPolicySub" Text="Not analysed yet" Style="{StaticResource CardSub}"/></StackPanel>
      </Border>
      <Border x:Name="CardUncovered" Style="{StaticResource CardBorder}">
        <StackPanel><TextBlock Text="UNCOVERED ACCOUNTS" Style="{StaticResource CardLabel}"/><TextBlock x:Name="CardUncoveredValue" Text="—" Style="{StaticResource CardValue}"/><TextBlock x:Name="CardUncoveredSub" Text="Not analysed yet" Style="{StaticResource CardSub}"/></StackPanel>
      </Border>
      <Border x:Name="CardFindings" Style="{StaticResource CardBorder}">
        <StackPanel><TextBlock Text="FINDINGS" Style="{StaticResource CardLabel}"/><TextBlock x:Name="CardFindingsValue" Text="—" Style="{StaticResource CardValue}"/><TextBlock x:Name="CardFindingsSub" Text="Not analysed yet" Style="{StaticResource CardSub}"/></StackPanel>
      </Border>
    </UniformGrid>

    <!-- Tabs -->
    <TabControl x:Name="MainTabs" Grid.Row="4" Margin="20,6,20,8" Background="#FFFFFF" BorderBrush="#DCE3EB">
      <TabItem Header="Findings &amp; Remediation">
        <Grid>
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
          <Border Grid.Row="0" Background="#F8FAFC" BorderBrush="#DCE3EB" BorderThickness="0,0,0,1" Padding="10,6">
            <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
              <TextBlock Text="Status" Style="{StaticResource Hint}" Margin="0,0,4,0"/>
              <ComboBox x:Name="StatusFilterCombo" Width="120" Height="26" Margin="0,0,12,0"/>
              <TextBlock Text="Section" Style="{StaticResource Hint}" Margin="0,0,4,0"/>
              <ComboBox x:Name="SectionFilterCombo" Width="190" Height="26" Margin="0,0,12,0"/>
              <CheckBox x:Name="BaselineNotEnforcedCheck" Content="Baseline not enforced only" VerticalAlignment="Center" Margin="0,0,12,0"/>
              <TextBlock x:Name="FindingsFilterText" Text="" Style="{StaticResource Hint}"/>
            </StackPanel>
          </Border>
          <DataGrid x:Name="FindingsGrid" Grid.Row="1">
          <DataGrid.Columns>
            <DataGridTemplateColumn Header="Status" Width="90">
              <DataGridTemplateColumn.CellTemplate>
                <DataTemplate>
                  <TextBlock Text="{Binding Status}" FontWeight="Bold">
                    <TextBlock.Style>
                      <Style TargetType="TextBlock">
                        <Setter Property="Foreground" Value="#1F2D3D"/>
                        <Style.Triggers>
                          <DataTrigger Binding="{Binding Status}" Value="Critical"><Setter Property="Foreground" Value="#B42318"/></DataTrigger>
                          <DataTrigger Binding="{Binding Status}" Value="Warning"><Setter Property="Foreground" Value="#B25E09"/></DataTrigger>
                          <DataTrigger Binding="{Binding Status}" Value="OK"><Setter Property="Foreground" Value="#0F7B3E"/></DataTrigger>
                        </Style.Triggers>
                      </Style>
                    </TextBlock.Style>
                  </TextBlock>
                </DataTemplate>
              </DataGridTemplateColumn.CellTemplate>
            </DataGridTemplateColumn>
            <DataGridTextColumn Header="Section" Binding="{Binding Section}" Width="150"/>
            <DataGridTextColumn Header="Check" Binding="{Binding Check}" Width="240"/>
            <DataGridTextColumn Header="Detail" Binding="{Binding Detail}" Width="*"/>
            <DataGridTextColumn Header="Remediation" Binding="{Binding Remediation}" Width="320"/>
          </DataGrid.Columns>
        </DataGrid>
        </Grid>
      </TabItem>
      <TabItem Header="Microsoft Baseline">
        <DataGrid x:Name="BaselineGrid">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Category" Binding="{Binding Category}" Width="130"/>
            <DataGridTemplateColumn Header="Status" Width="110">
              <DataGridTemplateColumn.CellTemplate>
                <DataTemplate>
                  <TextBlock Text="{Binding Status}" FontWeight="Bold">
                    <TextBlock.Style>
                      <Style TargetType="TextBlock">
                        <Setter Property="Foreground" Value="#1F2D3D"/>
                        <Style.Triggers>
                          <DataTrigger Binding="{Binding Status}" Value="Enforced"><Setter Property="Foreground" Value="#0F7B3E"/></DataTrigger>
                          <DataTrigger Binding="{Binding Status}" Value="Partial"><Setter Property="Foreground" Value="#B25E09"/></DataTrigger>
                          <DataTrigger Binding="{Binding Status}" Value="Report-only"><Setter Property="Foreground" Value="#B25E09"/></DataTrigger>
                          <DataTrigger Binding="{Binding Status}" Value="Not configured"><Setter Property="Foreground" Value="#B42318"/></DataTrigger>
                        </Style.Triggers>
                      </Style>
                    </TextBlock.Style>
                  </TextBlock>
                </DataTemplate>
              </DataGridTemplateColumn.CellTemplate>
            </DataGridTemplateColumn>
            <DataGridTextColumn Header="Recommended template" Binding="{Binding Template}" Width="260"/>
            <DataGridTextColumn Header="Detail" Binding="{Binding Detail}" Width="*"/>
            <DataGridTextColumn Header="Recommendation" Binding="{Binding Recommendation}" Width="320"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="Workload Coverage">
        <DataGrid x:Name="WorkloadsGrid">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Workload" Binding="{Binding Workload}" Width="210"/>
            <DataGridTextColumn Header="Enforced policies" Binding="{Binding EnforcedPolicies}" Width="230"/>
            <DataGridTextColumn Header="Report-only policies" Binding="{Binding ReportOnlyPolicies}" Width="200"/>
            <DataGridTextColumn Header="Covered" Binding="{Binding CoveredMembers}" Width="70"/>
            <DataGridTextColumn Header="Total" Binding="{Binding TotalMembers}" Width="60"/>
            <DataGridTextColumn Header="Coverage %" Binding="{Binding CoveragePercent}" Width="80"/>
            <DataGridTemplateColumn Header="Status" Width="110">
              <DataGridTemplateColumn.CellTemplate>
                <DataTemplate>
                  <TextBlock Text="{Binding Status}" FontWeight="Bold">
                    <TextBlock.Style>
                      <Style TargetType="TextBlock">
                        <Setter Property="Foreground" Value="#1F2D3D"/>
                        <Style.Triggers>
                          <DataTrigger Binding="{Binding Status}" Value="Enforced"><Setter Property="Foreground" Value="#0F7B3E"/></DataTrigger>
                          <DataTrigger Binding="{Binding Status}" Value="Partial"><Setter Property="Foreground" Value="#B25E09"/></DataTrigger>
                          <DataTrigger Binding="{Binding Status}" Value="Report-only"><Setter Property="Foreground" Value="#B25E09"/></DataTrigger>
                          <DataTrigger Binding="{Binding Status}" Value="Not configured"><Setter Property="Foreground" Value="#B42318"/></DataTrigger>
                        </Style.Triggers>
                      </Style>
                    </TextBlock.Style>
                  </TextBlock>
                </DataTemplate>
              </DataGridTemplateColumn.CellTemplate>
            </DataGridTemplateColumn>
            <DataGridTextColumn Header="App IDs" Binding="{Binding AppIds}" Width="*"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="Report-only Impact">
        <DataGrid x:Name="ReportOnlyGrid">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Policy" Binding="{Binding Policy}" Width="240"/>
            <DataGridTextColumn Header="Matched sign-ins" Binding="{Binding MatchedSignIns}" Width="110"/>
            <DataGridTextColumn Header="Users" Binding="{Binding Users}" Width="60"/>
            <DataGridTextColumn Header="User breakdown" Binding="{Binding UserBreakdown}" Width="260"/>
            <DataGridTextColumn Header="Apps" Binding="{Binding Apps}" Width="55"/>
            <DataGridTextColumn Header="App breakdown" Binding="{Binding AppBreakdown}" Width="*"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="Named Locations">
        <DataGrid x:Name="NamedLocationsGrid">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Name" Binding="{Binding DisplayName}" Width="200"/>
            <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="80"/>
            <DataGridTemplateColumn Header="Trusted" Width="75">
              <DataGridTemplateColumn.CellTemplate>
                <DataTemplate>
                  <TextBlock Text="{Binding Trusted}" FontWeight="Bold">
                    <TextBlock.Style>
                      <Style TargetType="TextBlock">
                        <Setter Property="Foreground" Value="#1F2D3D"/>
                        <Style.Triggers>
                          <DataTrigger Binding="{Binding Trusted}" Value="Yes"><Setter Property="Foreground" Value="#0F7B3E"/></DataTrigger>
                        </Style.Triggers>
                      </Style>
                    </TextBlock.Style>
                  </TextBlock>
                </DataTemplate>
              </DataGridTemplateColumn.CellTemplate>
            </DataGridTemplateColumn>
            <DataGridTextColumn Header="Ranges / countries" Binding="{Binding Details}" Width="*"/>
            <DataGridTextColumn Header="Referenced by" Binding="{Binding ReferencedBy}" Width="280"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="Drift">
        <Grid>
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
          <Border Grid.Row="0" Background="#F8FAFC" BorderBrush="#DCE3EB" BorderThickness="0,0,0,1" Padding="10,6">
            <TextBlock x:Name="DriftSummaryText" Text="No previous report found in the output folder." Style="{StaticResource Hint}" TextWrapping="Wrap"/>
          </Border>
          <DataGrid x:Name="DriftGrid" Grid.Row="1">
            <DataGrid.Columns>
              <DataGridTemplateColumn Header="Change" Width="90">
                <DataGridTemplateColumn.CellTemplate>
                  <DataTemplate>
                    <TextBlock Text="{Binding Change}" FontWeight="Bold">
                      <TextBlock.Style>
                        <Style TargetType="TextBlock">
                          <Setter Property="Foreground" Value="#1F2D3D"/>
                          <Style.Triggers>
                            <DataTrigger Binding="{Binding Change}" Value="New"><Setter Property="Foreground" Value="#B42318"/></DataTrigger>
                            <DataTrigger Binding="{Binding Change}" Value="Changed"><Setter Property="Foreground" Value="#B25E09"/></DataTrigger>
                            <DataTrigger Binding="{Binding Change}" Value="Resolved"><Setter Property="Foreground" Value="#0F7B3E"/></DataTrigger>
                          </Style.Triggers>
                        </Style>
                      </TextBlock.Style>
                    </TextBlock>
                  </DataTemplate>
                </DataGridTemplateColumn.CellTemplate>
              </DataGridTemplateColumn>
              <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="80"/>
              <DataGridTextColumn Header="Previous status" Binding="{Binding PreviousStatus}" Width="100"/>
              <DataGridTextColumn Header="Section" Binding="{Binding Section}" Width="150"/>
              <DataGridTextColumn Header="Check" Binding="{Binding Check}" Width="240"/>
              <DataGridTextColumn Header="Detail" Binding="{Binding Detail}" Width="*"/>
            </DataGrid.Columns>
          </DataGrid>
        </Grid>
      </TabItem>
      <TabItem Header="Privileged Accounts">
        <DataGrid x:Name="AdminsGrid">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Display name" Binding="{Binding DisplayName}" Width="170"/>
            <DataGridTextColumn Header="UPN" Binding="{Binding UserPrincipalName}" Width="210"/>
            <DataGridTextColumn Header="Assignment" Binding="{Binding Assignment}" Width="120"/>
            <DataGridTextColumn Header="Roles" Binding="{Binding Roles}" Width="230"/>
            <DataGridTextColumn Header="MFA coverage" Binding="{Binding Coverage}" Width="95"/>
            <DataGridTextColumn Header="MFA registered" Binding="{Binding MfaRegistered}" Width="100"/>
            <DataGridTextColumn Header="Phishing-resistant" Binding="{Binding PhishingResistant}" Width="115"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="Uncovered Accounts">
        <DataGrid x:Name="UncoveredGrid">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Display name" Binding="{Binding DisplayName}" Width="150"/>
            <DataGridTextColumn Header="UPN" Binding="{Binding UserPrincipalName}" Width="210"/>
            <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="70"/>
            <DataGridTextColumn Header="Admin" Binding="{Binding IsAdmin}" Width="60"/>
            <DataGridTextColumn Header="Roles" Binding="{Binding Roles}" Width="170"/>
            <DataGridTextColumn Header="Coverage" Binding="{Binding Coverage}" Width="80"/>
            <DataGridTextColumn Header="Reason" Binding="{Binding Reason}" Width="*"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="MFA Not Registered">
        <DataGrid x:Name="UnregisteredGrid">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Display name" Binding="{Binding DisplayName}" Width="220"/>
            <DataGridTextColumn Header="UPN" Binding="{Binding UserPrincipalName}" Width="300"/>
            <DataGridTextColumn Header="Admin" Binding="{Binding IsAdmin}" Width="80"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="Policies">
        <DataGrid x:Name="PoliciesGrid">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Policy" Binding="{Binding DisplayName}" Width="240"/>
            <DataGridTextColumn Header="State" Binding="{Binding State}" Width="85"/>
            <DataGridTextColumn Header="Included users" Binding="{Binding IncludedUsers}" Width="200"/>
            <DataGridTextColumn Header="Excluded users" Binding="{Binding ExcludedUsers}" Width="160"/>
            <DataGridTextColumn Header="Apps" Binding="{Binding IncludedApps}" Width="100"/>
            <DataGridTextColumn Header="Locations" Binding="{Binding Locations}" Width="220"/>
            <DataGridTextColumn Header="Client apps" Binding="{Binding ClientAppTypes}" Width="150"/>
            <DataGridTextColumn Header="Grant controls" Binding="{Binding GrantControls}" Width="150"/>
            <DataGridTextColumn Header="Modified" Binding="{Binding Modified}" Width="85"/>
            <DataGridTextColumn Header="Notes" Binding="{Binding Notes}" Width="*"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="Legacy Sign-ins">
        <DataGrid x:Name="LegacyGrid">
          <DataGrid.Columns>
            <DataGridTextColumn Header="User" Binding="{Binding UserPrincipalName}" Width="240"/>
            <DataGridTextColumn Header="App" Binding="{Binding App}" Width="230"/>
            <DataGridTextColumn Header="Client app" Binding="{Binding ClientApp}" Width="130"/>
            <DataGridTextColumn Header="Time (UTC)" Binding="{Binding Time}" Width="200"/>
            <DataGridTextColumn Header="IP address" Binding="{Binding IPAddress}" Width="*"/>
          </DataGrid.Columns>
        </DataGrid>
      </TabItem>
      <TabItem Header="Log">
        <TextBox x:Name="LogBox" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12" BorderThickness="0" Padding="8" Background="#0F172A" Foreground="#E2E8F0"/>
      </TabItem>
    </TabControl>

    <!-- Footer -->
    <Border Grid.Row="5" Background="#FFFFFF" BorderBrush="#DCE3EB" BorderThickness="0,1,0,0" Padding="20,8">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <TextBlock x:Name="FooterStatus" Grid.Column="0" Text="Starting..." Style="{StaticResource Hint}"/>
        <ProgressBar x:Name="BusyBar" Grid.Column="1" Width="140" Height="10" IsIndeterminate="False" Visibility="Hidden" Foreground="#1B5E9E"/>
      </Grid>
    </Border>
  </Grid>
</Window>
'@

$reader = New-Object System.Xml.XmlNodeReader ([xml]$mainXaml)
$window = [Windows.Markup.XamlReader]::Load($reader)
$window.Add_Loaded({
        try { $window.Activate() | Out-Null } catch { }
    })

$controlNames = @(
    'TenantInput', 'GraphConnectButton', 'RunButton', 'SampleButton', 'ExportButton', 'OutputInput',
    'MfaGoodInput', 'MfaWarnInput', 'StaleDaysInput', 'SignInDaysInput', 'HeaderOperatorText', 'FooterStatus', 'BusyBar',
    'CardMfa', 'CardMfaValue', 'CardMfaSub', 'CardBaseline', 'CardBaselineValue', 'CardBaselineSub',
    'CardAdmin', 'CardAdminValue', 'CardAdminSub',
    'CardLegacy', 'CardLegacyValue', 'CardLegacySub', 'CardPolicy', 'CardPolicyValue', 'CardPolicySub',
    'CardUncovered', 'CardUncoveredValue', 'CardUncoveredSub', 'CardFindings', 'CardFindingsValue', 'CardFindingsSub',
    'MainTabs', 'FindingsGrid', 'BaselineGrid', 'AdminsGrid', 'UncoveredGrid', 'UnregisteredGrid', 'PoliciesGrid', 'LegacyGrid', 'LogBox',
    'HeaderVersionText', 'StatusFilterCombo', 'SectionFilterCombo', 'BaselineNotEnforcedCheck', 'FindingsFilterText',
    'WorkloadsGrid', 'ReportOnlyGrid', 'NamedLocationsGrid', 'DriftGrid', 'DriftSummaryText'
)
foreach ($controlName in $controlNames) {
    $control = $window.FindName($controlName)
    if ($null -eq $control) { throw ("The UI control '{0}' was not found in the window XAML." -f $controlName) }
    Set-Variable -Name $controlName -Value $control -Scope Script
}

# ---- Shared brushes and UI state --------------------------------------------------------------------
$script:BrushOk = (New-Object System.Windows.Media.BrushConverter).ConvertFromString('#0F7B3E')
$script:BrushMuted = (New-Object System.Windows.Media.BrushConverter).ConvertFromString('#64748B')
$script:BrushWarn = (New-Object System.Windows.Media.BrushConverter).ConvertFromString('#B25E09')
$script:BrushError = (New-Object System.Windows.Media.BrushConverter).ConvertFromString('#B42318')
$script:BrushInfo = (New-Object System.Windows.Media.BrushConverter).ConvertFromString('#1B5E9E')
$script:PendingOp = $null
$script:Timer = $null

# ---- Background worker runspace ---------------------------------------------------------------------
$workerFunctionNames = @(
    'Get-CAErrorText', 'Write-CALog', 'Initialize-CAWorker', 'Connect-CAGraph', 'Get-CAGraphCollection',
    'Get-CAGraphRetryDelay', 'Test-CATransientGraphError', 'Invoke-CAGraphRequest',
    'Get-CAWorkloadDefinition', 'Get-CARequiredGraphScope',
    'ConvertTo-CANormalizedPolicy', 'Get-CALiveData', 'Get-CASampleData', 'Test-CAIsBreakGlass',
    'Get-CAPolicyUserMatch', 'Test-CAPhishingResistantMethod', 'Test-CAPolicyGrantsMfa', 'Test-CAPolicyIsPhishingResistant', 'Test-CAPolicyFullScope', 'Get-CAPolicyDisplayState',
    'Test-CAPolicyCoversWorkload', 'Get-CANamedLocationTypeText', 'Get-CANamedLocationDetail', 'Get-CALocationDisplayText',
    'Get-CARemediationOwner', 'Get-CAReportFindingKey', 'Compare-CAReport', 'Get-CALatestPreviousReport', 'Add-CAReportDrift',
    'ConvertTo-CATeamsPayload', 'Send-CATeamsSummary', 'Invoke-CAGapAnalysis',
    'ConvertTo-CAHtmlText', 'ConvertTo-CAStatusClass', 'ConvertTo-CAHtmlTable', 'ConvertTo-CAHtmlReport',
    'ConvertTo-CAMarkdownReport', 'ConvertTo-CARemediationPlanMarkdown', 'Export-CAReport'
)

$iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
foreach ($fnName in $workerFunctionNames) {
    $cmd = Get-Command -Name $fnName -CommandType Function -ErrorAction Stop
    $entry = New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry -ArgumentList $fnName, $cmd.Definition
    $iss.Commands.Add($entry)
}
$runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
$runspace.Name = 'CAGapWorker'
$runspace.ApartmentState = [System.Threading.ApartmentState]::MTA
$runspace.ThreadOptions = [System.Management.Automation.Runspaces.PSThreadOptions]::ReuseThread
$runspace.Open()
$script:WorkerRunspace = $runspace

# ---- ValidateOnly: verify XAML and runspace, then exit without showing the window -------------------
if ($ValidateOnly) {
    $probeScript = @'
param($namesCsv)
$missing = @()
foreach ($n in ($namesCsv -split ',')) {
    if (-not (Get-Command -Name $n -CommandType Function -ErrorAction SilentlyContinue)) { $missing += $n }
}
$missing -join ','
'@
    $probe = [powershell]::Create()
    $probe.Runspace = $runspace
    $null = $probe.AddScript($probeScript)
    $null = $probe.AddArgument(($workerFunctionNames -join ','))
    $missingText = ''
    try {
        $probeResult = @($probe.Invoke())
        $missingText = (@($probeResult | ForEach-Object { [string]$_ } | Where-Object { $_ }) -join ',')
    } finally {
        $probe.Dispose()
    }
    try { $runspace.Close() } catch { }
    try { $runspace.Dispose() } catch { }
    $script:WorkerRunspace = $null
    if ($missingText) { throw ('ValidateOnly failed: worker functions missing from the runspace: {0}' -f $missingText) }
    Write-Host ('ValidateOnly: XAML loaded ({0} named controls bound), window created, worker runspace opened with {1} injected functions.' -f $controlNames.Count, $workerFunctionNames.Count)
    Write-Host ('ValidateOnly: Graph module available = {0} ({1}).' -f $script:GraphModuleAvailable, $graphVersionText)
    return
}

# ---- Initialise worker settings inside the background runspace --------------------------------------
$init = [powershell]::Create()
$init.Runspace = $runspace
$null = $init.AddScript({ param($SyncArg, $ToolVersion, $GraphVer) Initialize-CAWorker -Sync $SyncArg -ToolVersion $ToolVersion -GraphVersion $GraphVer })
$null = $init.AddArgument($sync)
$null = $init.AddArgument($script:ToolVersion)
$null = $init.AddArgument($graphVersionText)
try { $null = $init.Invoke() } finally { $init.Dispose() }

# ===================================================================================================
# UI HELPERS
# ===================================================================================================

function Add-CAUiLog {
    param([string]$Level, [string]$Message)
    $time = (Get-Date).ToString('HH:mm:ss')
    $script:LogBox.AppendText(("[{0}] [{1}] {2}`r`n" -f $time, $Level, $Message))
    $script:LogBox.ScrollToEnd()
}

function Set-CACardState {
    param($Border, [string]$State)
    switch ($State) {
        'ok' { $Border.BorderBrush = $script:BrushOk }
        'warning' { $Border.BorderBrush = $script:BrushWarn }
        'critical' { $Border.BorderBrush = $script:BrushError }
        default { $Border.BorderBrush = $script:BrushInfo }
    }
}

function Update-CAFindingsFilter {
    $report = $script:Sync.Report
    if ($null -eq $report) { return }
    $all = @($report.Findings)
    $statusSel = 'All statuses'
    try { if ($script:StatusFilterCombo.SelectedItem) { $statusSel = [string]$script:StatusFilterCombo.SelectedItem } } catch { }
    $sectionSel = 'All sections'
    try { if ($script:SectionFilterCombo.SelectedItem) { $sectionSel = [string]$script:SectionFilterCombo.SelectedItem } } catch { }
    $baselineOnly = $false
    try { $baselineOnly = [bool]$script:BaselineNotEnforcedCheck.IsChecked } catch { }
    $notEnforced = @{}
    if ($baselineOnly) {
        foreach ($b in @($report.Baseline)) {
            if ([string]$b.Status -ne 'Enforced') { $notEnforced[[string]$b.Template] = $true }
        }
    }
    $filtered = @($all | Where-Object {
            $f = $_
            if ($baselineOnly) {
                if ([string]$f.Section -ne 'Microsoft Baseline') { return $false }
                if (-not $notEnforced.ContainsKey([string]$f.Check)) { return $false }
            }
            if ($statusSel -ne 'All statuses' -and [string]$f.Status -ne $statusSel) { return $false }
            if ($sectionSel -ne 'All sections' -and [string]$f.Section -ne $sectionSel) { return $false }
            return $true
        })
    $script:FindingsGrid.ItemsSource = $filtered
    $script:FindingsFilterText.Text = ("Showing {0} of {1} finding(s)." -f $filtered.Count, $all.Count)
}

function Update-CAUiFromSync {
    $s = $script:Sync
    if ($s.GraphConnected) {
        $script:HeaderOperatorText.Text = ("{0} · {1}" -f $s.GraphAccount, $(if ($s.TenantName) { $s.TenantName } else { $s.GraphTenantId }))
        $script:RunButton.IsEnabled = $true
    } else {
        $script:HeaderOperatorText.Text = 'Not connected'
        $script:RunButton.IsEnabled = $false
    }

    $report = $s.Report
    if ($null -eq $report) { return }
    $sum = $report.Summary
    $t = $report.Meta.Thresholds

    $script:CardMfaValue.Text = ("{0}%" -f $sum.MfaCoveredPercent)
    $script:CardMfaSub.Text = ("{0} of {1} enabled members covered" -f $sum.MfaCoveredUsers, $sum.EnabledMembers)
    $mfaState = 'critical'
    if ($sum.MfaCoveredPercent -ge $t.MfaGoodPercent) { $mfaState = 'ok' } elseif ($sum.MfaCoveredPercent -ge $t.MfaWarnPercent) { $mfaState = 'warning' }
    Set-CACardState -Border $script:CardMfa -State $mfaState

    $baselineState = 'ok'
    if ($sum.BaselineNotConfigured -gt 0) { $baselineState = 'critical' } elseif ($sum.BaselineReportOnly -gt 0 -or $sum.BaselinePartial -gt 0) { $baselineState = 'warning' }
    $script:CardBaselineValue.Text = ("{0} / {1}" -f $sum.BaselineEnforced, $sum.BaselineTotal)
    $script:CardBaselineSub.Text = ("{0} not configured · {1} report-only · {2} partial" -f $sum.BaselineNotConfigured, $sum.BaselineReportOnly, $sum.BaselinePartial)
    Set-CACardState -Border $script:CardBaseline -State $baselineState

    $script:CardAdminValue.Text = ("{0} / {1}" -f $sum.AdminsCovered, $sum.AdminsTotal)
    $script:CardAdminSub.Text = ("{0} PIM eligible · {1} break-glass admin(s)" -f $sum.AdminsPimEligible, $sum.BreakGlassAdmins)
    Set-CACardState -Border $script:CardAdmin -State $(if ($sum.AdminsCovered -eq $sum.AdminsTotal) { 'ok' } else { 'critical' })

    $script:CardLegacyValue.Text = [string]$sum.LegacyStatus
    $script:CardLegacySub.Text = ("{0} successful legacy sign-in(s)" -f $sum.LegacySignIns)
    $legacyState = switch ($sum.LegacyStatus) { 'Enforced' { 'ok' } 'Partial' { 'warning' } default { 'critical' } }
    Set-CACardState -Border $script:CardLegacy -State $legacyState

    $script:CardPolicyValue.Text = [string]$sum.PoliciesEnabled
    $script:CardPolicySub.Text = ("{0} enabled · {1} report-only · {2} disabled" -f $sum.PoliciesEnabled, $sum.PoliciesReportOnly, $sum.PoliciesDisabled)
    Set-CACardState -Border $script:CardPolicy -State 'info'

    $script:CardUncoveredValue.Text = [string]$sum.UncoveredCount
    $script:CardUncoveredSub.Text = ("{0} not MFA registered" -f @($report.UnregisteredUsers).Count)
    Set-CACardState -Border $script:CardUncovered -State $(if ($sum.UncoveredCount -eq 0) { 'ok' } else { 'warning' })

    $script:CardFindingsValue.Text = ("{0} critical · {1} warning" -f $sum.FindingsCritical, $sum.FindingsWarning)
    $drift = $report.Drift
    if ($drift -and $drift.Compared) {
        $script:CardFindingsSub.Text = ("{0} new · {1} resolved vs previous · {2} OK" -f $drift.NewCount, $drift.ResolvedCount, $sum.FindingsOk)
    } else {
        $script:CardFindingsSub.Text = ("{0} OK check(s)" -f $sum.FindingsOk)
    }
    $findingsState = 'ok'
    if ($sum.FindingsCritical -gt 0) { $findingsState = 'critical' } elseif ($sum.FindingsWarning -gt 0) { $findingsState = 'warning' }
    Set-CACardState -Border $script:CardFindings -State $findingsState

    $sectionItems = @('All sections') + @($report.Findings | ForEach-Object { [string]$_.Section } | Sort-Object -Unique)
    $prevSection = $null
    try { if ($script:SectionFilterCombo.SelectedItem) { $prevSection = [string]$script:SectionFilterCombo.SelectedItem } } catch { }
    $script:SectionFilterCombo.ItemsSource = $sectionItems
    if ($prevSection -and $sectionItems -contains $prevSection) { $script:SectionFilterCombo.SelectedItem = $prevSection } else { $script:SectionFilterCombo.SelectedIndex = 0 }
    Update-CAFindingsFilter

    $script:BaselineGrid.ItemsSource = @($report.Baseline)
    $script:WorkloadsGrid.ItemsSource = @($report.Workloads)
    $script:ReportOnlyGrid.ItemsSource = @($report.ReportOnlyImpact)
    $script:NamedLocationsGrid.ItemsSource = @($report.NamedLocations)
    $script:AdminsGrid.ItemsSource = @($report.Admins)
    $script:UncoveredGrid.ItemsSource = @($report.UncoveredUsers)
    $script:UnregisteredGrid.ItemsSource = @($report.UnregisteredUsers)
    $script:PoliciesGrid.ItemsSource = @($report.Policies)
    $script:LegacyGrid.ItemsSource = @($report.LegacySignIns)
    if ($drift -and $drift.Compared) {
        $deltaText = if ($null -ne $drift.MfaCoveredPercentDelta) { (" MFA coverage delta: {0}%." -f $drift.MfaCoveredPercentDelta) } else { '' }
        $script:DriftSummaryText.Text = ("Previous report: {0} ({1}). New: {2}; resolved: {3}; changed: {4}; unchanged: {5}.{6}" -f $drift.PreviousGeneratedAt, $drift.PreviousTenantName, $drift.NewCount, $drift.ResolvedCount, $drift.ChangedCount, $drift.UnchangedCount, $deltaText)
        $script:DriftGrid.ItemsSource = @($drift.Items)
    } else {
        $script:DriftSummaryText.Text = 'No previous report found in the output folder for this tenant/mode. Drift appears after a second analysis or export.'
        $script:DriftGrid.ItemsSource = @()
    }
    $script:ExportButton.IsEnabled = $true
}

function Start-CAUiOperation {
    param([string]$Name, [scriptblock]$Script, [object[]]$Arguments, [string]$StartMessage)
    if ($script:PendingOp) {
        Add-CAUiLog 'WARN' 'Another operation is still running. Wait for it to finish.'
        return
    }
    $ps = [powershell]::Create()
    $ps.Runspace = $script:WorkerRunspace
    $null = $ps.AddScript($Script)
    foreach ($a in $Arguments) { $null = $ps.AddArgument($a) }
    try {
        $handle = $ps.BeginInvoke()
    } catch {
        $ps.Dispose()
        Add-CAUiLog 'ERROR' ("Could not start {0}: {1}" -f $Name, (Get-CAErrorText $_))
        return
    }
    $script:PendingOp = @{ PowerShell = $ps; Handle = $handle; Name = $Name }
    $script:Sync.Busy = $true
    $script:Sync.Status = $StartMessage
    $script:BusyBar.IsIndeterminate = $true
    $script:BusyBar.Visibility = [System.Windows.Visibility]::Visible
    Add-CAUiLog 'STEP' $StartMessage
}

function Complete-CAUiOperation {
    $op = $script:PendingOp
    if (-not $op) { return }
    $script:PendingOp = $null
    try {
        $null = $op.PowerShell.EndInvoke($op.Handle)
    } catch {
        $errText = Get-CAErrorText $_
        Add-CAUiLog 'ERROR' ("{0} failed: {1}" -f $op.Name, $errText)
    }
    foreach ($err in @($op.PowerShell.Streams.Error)) {
        if ($null -ne $err) { Add-CAUiLog 'ERROR' ("{0}: {1}" -f $op.Name, (Get-CAErrorText $err)) }
    }
    $op.PowerShell.Dispose()
    $script:Sync.Busy = $false
    $script:BusyBar.IsIndeterminate = $false
    $script:BusyBar.Visibility = [System.Windows.Visibility]::Hidden
    if ($op.Name -eq 'Export' -and $script:Sync.LastExport) {
        $folder = [string]$script:Sync.LastExport.Folder
        Add-CAUiLog 'OK' ("Report exported to {0}" -f $folder)
        try { Start-Process -FilePath 'explorer.exe' -ArgumentList @($folder) | Out-Null } catch { }
    }
    Update-CAUiFromSync
}

function Get-CAIntInput {
    param($TextBox, [int]$Default, [int]$Min, [int]$Max)
    $value = 0
    if (-not [int]::TryParse(([string]$TextBox.Text).Trim(), [ref]$value)) { return $Default }
    if ($value -lt $Min -or $value -gt $Max) { return $Default }
    return $value
}

function Invoke-CAUiTick {
    $s = $script:Sync
    if (-not $s) { return }
    $sb = [System.Text.StringBuilder]::new()
    $entry = $null
    $drained = 0
    while ($drained -lt 300 -and $s.LogQueue.TryDequeue([ref]$entry)) {
        $drained++
        $null = $sb.AppendLine(("[{0}] [{1}] [{2}] {3}" -f $entry.Time, $entry.Level, $entry.Category, $entry.Message))
    }
    if ($sb.Length -gt 0) {
        $script:LogBox.AppendText($sb.ToString())
        $script:LogBox.ScrollToEnd()
    }
    if ($script:PendingOp -and $script:PendingOp.Handle.IsCompleted) {
        Complete-CAUiOperation
    }
    $script:FooterStatus.Text = if ($s.Status) { [string]$s.Status } else { 'Ready.' }
}

# ===================================================================================================
# EVENT HANDLERS
# ===================================================================================================

$script:OutputInput.Text = $script:OutputDirectoryResolved
$script:HeaderVersionText.Text = ("v{0}" -f $script:ToolVersion)
$script:StatusFilterCombo.ItemsSource = @('All statuses', 'Critical', 'Warning', 'OK')
$script:StatusFilterCombo.SelectedIndex = 0

$script:StatusFilterCombo.Add_SelectionChanged({ try { Update-CAFindingsFilter } catch { } })
$script:SectionFilterCombo.Add_SelectionChanged({ try { Update-CAFindingsFilter } catch { } })
$script:BaselineNotEnforcedCheck.Add_Click({ try { Update-CAFindingsFilter } catch { } })

$script:GraphConnectButton.Add_Click({
        $tenant = ([string]$script:TenantInput.Text).Trim()
        Start-CAUiOperation -Name 'Connect' -StartMessage 'Connecting to Microsoft Graph...' -Arguments @($script:Sync, $tenant) -Script {
            param($SyncArg, $TenantId)
            Connect-CAGraph -Sync $SyncArg -TenantId $TenantId
        }
    })

$script:SampleButton.Add_Click({
        $good = Get-CAIntInput -TextBox $script:MfaGoodInput -Default 90 -Min 1 -Max 100
        $warn = Get-CAIntInput -TextBox $script:MfaWarnInput -Default 60 -Min 0 -Max 99
        if ($warn -ge $good) { $warn = [math]::Max(0, $good - 10) }
        $stale = Get-CAIntInput -TextBox $script:StaleDaysInput -Default 180 -Min 1 -Max 3650
        $signInDays = Get-CAIntInput -TextBox $script:SignInDaysInput -Default 7 -Min 1 -Max 90
        $out = ([string]$script:OutputInput.Text).Trim()
        if ([string]::IsNullOrWhiteSpace($out)) { $out = $script:OutputDirectoryResolved }
        Start-CAUiOperation -Name 'Analysis' -StartMessage 'Running analysis on built-in sample data...' -Arguments @($script:Sync, $true, $good, $warn, $stale, $signInDays, $out) -Script {
            param($SyncArg, $UseSample, $MfaGood, $MfaWarn, $StaleDays, $SignInDays, $OutDir)
            if ($UseSample) {
                $data = Get-CASampleData
                $SyncArg.Data = $data
                Write-CALog -Sync $SyncArg -Level 'OK' -Category 'Collect' -Message 'Loaded built-in fictitious sample data (no tenant connection).'
            } else {
                $data = Get-CALiveData -Sync $SyncArg -SignInDays $SignInDays
            }
            $report = Invoke-CAGapAnalysis -Data $data -MfaGoodPercent $MfaGood -MfaWarnPercent $MfaWarn -StalePolicyDays $StaleDays -SignInDays $SignInDays
            $report = Add-CAReportDrift -Report $report -OutputDirectory $OutDir -TenantId ([string]$data.TenantId) -IsSample ([bool]$data.IsSample)
            if ($report.Drift -and $report.Drift.Compared) {
                Write-CALog -Sync $SyncArg -Level 'INFO' -Category 'Drift' -Message ("Drift vs previous report: {0} new, {1} resolved, {2} changed, {3} unchanged." -f $report.Drift.NewCount, $report.Drift.ResolvedCount, $report.Drift.ChangedCount, $report.Drift.UnchangedCount)
            }
            $SyncArg.Report = $report
            Write-CALog -Sync $SyncArg -Level 'OK' -Category 'Analysis' -Message ("Analysis complete: {0} critical, {1} warning, {2} OK finding(s)." -f $report.Summary.FindingsCritical, $report.Summary.FindingsWarning, $report.Summary.FindingsOk)
            $SyncArg.Status = ("Analysis complete ({0} critical, {1} warning)." -f $report.Summary.FindingsCritical, $report.Summary.FindingsWarning)
        }
    })

$script:RunButton.Add_Click({
        if (-not $script:Sync.GraphConnected) {
            Add-CAUiLog 'WARN' 'Connect to Microsoft Graph first, or use Run Sample Analysis.'
            return
        }
        $good = Get-CAIntInput -TextBox $script:MfaGoodInput -Default 90 -Min 1 -Max 100
        $warn = Get-CAIntInput -TextBox $script:MfaWarnInput -Default 60 -Min 0 -Max 99
        if ($warn -ge $good) { $warn = [math]::Max(0, $good - 10) }
        $stale = Get-CAIntInput -TextBox $script:StaleDaysInput -Default 180 -Min 1 -Max 3650
        $signInDays = Get-CAIntInput -TextBox $script:SignInDaysInput -Default 7 -Min 1 -Max 90
        $out = ([string]$script:OutputInput.Text).Trim()
        if ([string]::IsNullOrWhiteSpace($out)) { $out = $script:OutputDirectoryResolved }
        Start-CAUiOperation -Name 'Analysis' -StartMessage 'Collecting tenant data and analysing Conditional Access coverage...' -Arguments @($script:Sync, $good, $warn, $stale, $signInDays, $out) -Script {
            param($SyncArg, $MfaGood, $MfaWarn, $StaleDays, $SignInDays, $OutDir)
            $data = Get-CALiveData -Sync $SyncArg -SignInDays $SignInDays
            $report = Invoke-CAGapAnalysis -Data $data -MfaGoodPercent $MfaGood -MfaWarnPercent $MfaWarn -StalePolicyDays $StaleDays -SignInDays $SignInDays
            $report = Add-CAReportDrift -Report $report -OutputDirectory $OutDir -TenantId ([string]$data.TenantId) -IsSample ([bool]$data.IsSample)
            if ($report.Drift -and $report.Drift.Compared) {
                Write-CALog -Sync $SyncArg -Level 'INFO' -Category 'Drift' -Message ("Drift vs previous report: {0} new, {1} resolved, {2} changed, {3} unchanged." -f $report.Drift.NewCount, $report.Drift.ResolvedCount, $report.Drift.ChangedCount, $report.Drift.UnchangedCount)
            }
            $SyncArg.Report = $report
            Write-CALog -Sync $SyncArg -Level 'OK' -Category 'Analysis' -Message ("Analysis complete: {0} critical, {1} warning, {2} OK finding(s)." -f $report.Summary.FindingsCritical, $report.Summary.FindingsWarning, $report.Summary.FindingsOk)
            $SyncArg.Status = ("Analysis complete ({0} critical, {1} warning)." -f $report.Summary.FindingsCritical, $report.Summary.FindingsWarning)
        }
    })

$script:ExportButton.Add_Click({
        if (-not $script:Sync.Report) {
            Add-CAUiLog 'WARN' 'Run an analysis before exporting.'
            return
        }
        $out = ([string]$script:OutputInput.Text).Trim()
        if ([string]::IsNullOrWhiteSpace($out)) { $out = $script:OutputDirectoryResolved }
        Start-CAUiOperation -Name 'Export' -StartMessage 'Exporting HTML, Markdown, CSV, JSON and remediation plan...' -Arguments @($script:Sync, $out) -Script {
            param($SyncArg, $OutDir)
            $result = Export-CAReport -Report $SyncArg.Report -OutputDirectory $OutDir
            $SyncArg.LastExport = $result
            Write-CALog -Sync $SyncArg -Level 'OK' -Category 'Export' -Message ("Exports written to {0}" -f $result.Folder)
            $SyncArg.Status = ("Exported to {0}" -f $result.Folder)
        }
    })

$script:Timer = New-Object System.Windows.Threading.DispatcherTimer
$script:Timer.Interval = [TimeSpan]::FromMilliseconds(200)
$script:Timer.Add_Tick({ Invoke-CAUiTick })
$script:Timer.Start()

Add-CAUiLog 'INFO' ("Conditional Access & MFA Gap Analyzer v{0} ready. Graph module available: {1}. All operations are read-only." -f $script:ToolVersion, $script:GraphModuleAvailable)
Update-CAUiFromSync

$null = $window.ShowDialog()

if ($script:Timer) { try { $script:Timer.Stop() } catch { } }
if ($script:PendingOp) {
    try { $script:PendingOp.PowerShell.Stop() } catch { }
    try { $script:PendingOp.PowerShell.Dispose() } catch { }
}
try { if ($script:Sync.GraphConnected) { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } } catch { }
try { $runspace.Close() } catch { }
try { $runspace.Dispose() } catch { }
