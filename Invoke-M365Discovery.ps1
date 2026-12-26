<#
.SYNOPSIS
    Read-only Microsoft 365 / Entra ID discovery for a cybersecurity assessment.

.DESCRIPTION
    WHAT THIS SCRIPT DOES
      - Opens your browser so you can sign in to Microsoft 365 as an administrator.
      - Reads tenant configuration from Microsoft Graph (Microsoft's official API)
        using READ-ONLY permissions.
      - Writes the results as CSV and JSON files into ONE new folder next to this
        script. You review that folder, then send it to the assessor.

    WHAT THIS SCRIPT NEVER DOES
      - It makes no changes to the tenant. Every request to Microsoft Graph is an
        HTTP GET (a read). The permissions it asks for all end in ".Read" or
        ".Read.All", so Microsoft would refuse a change even if one were attempted.
      - It does not read mailbox contents, files, Teams messages or passwords.
      - It does not send anything to anyone. The only hosts contacted are
        login.microsoftonline.com (sign-in) and graph.microsoft.com (reading),
        plus Microsoft's short-lived report download URL for the usage CSV.
        The script refuses to call any other Graph address.
      - It does not create an app registration, a secret, or any standing access.
      - It does not save your sign-in. The access token is kept in memory and is
        discarded when the script ends. No refresh token is requested.
      - It installs nothing, unless you use -IncludeExchange and answer Y when it
        asks whether to install Microsoft's Exchange Online module.

    HOW SIGN-IN WORKS
      The script uses Microsoft's own public application "Microsoft Graph Command
      Line Tools" (the same one the official Graph PowerShell module uses). The
      first time, Microsoft shows a consent screen listing the read-only
      permissions below. Accept it for yourself. You do NOT need to tick "Consent
      on behalf of your organization".

      To remove that consent afterwards: Entra admin center > Enterprise
      applications > Microsoft Graph Command Line Tools > Permissions > User
      consent > revoke.

    PERMISSIONS REQUESTED (all delegated, all read-only)
      User.Read.All                             users
      Directory.Read.All                        tenant, domains, licenses, devices, apps
      Policy.Read.All                           Conditional Access and sign-in policies
      AuditLog.Read.All                         last sign-in dates, sign-in log, MFA registration
      RoleManagement.Read.Directory             admin role assignments
      UserAuthenticationMethod.Read.All         which MFA methods each user has registered
      Reports.Read.All                          usage report (last activity per user)
      ReportSettings.Read.All                   whether usage reports hide user names
      SecurityEvents.Read.All                   Secure Score
      DeviceManagementManagedDevices.Read.All   Intune devices (if Intune is used)
      SharePointTenantSettings.Read.All         external sharing settings
      OnPremDirectorySynchronization.Read.All   directory sync settings

    HOW TO RUN
      From any Windows PC, in a normal PowerShell window:

        powershell.exe -ExecutionPolicy Bypass -File .\Invoke-M365Discovery.ps1

      Sign in with a Global Administrator account. (A Global Reader works too,
      once a Global Administrator has accepted the consent screen for the
      organization.)

      Optional: add -IncludeExchange to also collect mailbox forwarding, inbox
      rules and mail security settings. That part uses Microsoft's
      ExchangeOnlineManagement module and only "Get-" commands.

.PARAMETER TenantId
    Tenant ID or domain (for example contoso.com). Defaults to the tenant of the account that signs in.

.PARAMETER OutputPath
    Folder to write results to. Defaults to a new timestamped folder next to this script.

.PARAMETER IncludeExchange
    Also collect Exchange Online settings. Needs the ExchangeOnlineManagement module.

.PARAMETER UseDeviceCode
    Sign in by typing a code at https://microsoft.com/devicelogin instead of the browser pop-up.

.PARAMETER LegacySignInDays
    How many days of legacy-protocol sign-ins to collect. Default 30.

.NOTES
    Version: 1.0.1
    Requires: Windows PowerShell 5.1 or PowerShell 7. No modules.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9.-]+$')]
    [string]$TenantId = 'organizations',
    [string]$OutputPath = '',
    [switch]$IncludeExchange,
    [switch]$UseDeviceCode,
    [int]$LegacySignInDays = 30
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '1.0.1'

# Microsoft's public "Microsoft Graph Command Line Tools" application ID.
$ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
$LoginBase = 'https://login.microsoftonline.com'
$GraphBase = 'https://graph.microsoft.com'

# Every permission requested is read-only.
$Scopes = @(
    'User.Read.All',
    'Directory.Read.All',
    'Policy.Read.All',
    'AuditLog.Read.All',
    'RoleManagement.Read.Directory',
    'UserAuthenticationMethod.Read.All',
    'Reports.Read.All',
    'ReportSettings.Read.All',
    'SecurityEvents.Read.All',
    'DeviceManagementManagedDevices.Read.All',
    'SharePointTenantSettings.Read.All',
    'OnPremDirectorySynchronization.Read.All'
)
$ScopeString = ($Scopes | ForEach-Object { '{0}/{1}' -f $GraphBase, $_ }) -join ' '

# Older Windows versions need TLS 1.2 switched on explicitly.
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

# ---------------------------------------------------------------------------
# Output folder and logging helpers
# ---------------------------------------------------------------------------
if (-not $OutputPath) {
    $baseFolder = $PSScriptRoot
    if (-not $baseFolder) { $baseFolder = (Get-Location).Path }
    $OutputPath = Join-Path $baseFolder ('M365-Discovery_{0}' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$LogFile = Join-Path $OutputPath 'run_log.txt'

function Write-Log {
    # Writes one line to the screen and to run_log.txt in the output folder.
    param([string]$Message, [string]$Level = 'INFO', [switch]$Quiet)
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 's'), $Level, $Message
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
    if ($Quiet) { return }
    if ($Level -eq 'INFO') { Write-Host $line }
    elseif ($Level -eq 'SKIPPED') { Write-Host $line -ForegroundColor Yellow }
    else { Write-Host $line -ForegroundColor Red }
}

function Save-Csv {
    # Writes rows to a CSV file in the output folder.
    param($Rows, [string]$FileName)
    $rowArray = @($Rows | Where-Object { $null -ne $_ })
    if ($rowArray.Count -eq 0) {
        Write-Log ('{0} - nothing found, file not written' -f $FileName)
        return
    }
    $path = Join-Path $OutputPath $FileName
    $rowArray | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
    Write-Log ('Wrote {0} ({1} rows)' -f $FileName, $rowArray.Count)
}

function Invoke-Section {
    # Runs one collection section. If it fails (for example the tenant lacks the
    # license for that feature), the reason is logged and the script carries on.
    param([string]$Name, [scriptblock]$Action)
    Write-Log ('START {0}' -f $Name)
    try {
        & $Action
    }
    catch {
        Write-Log ('{0} did not complete: {1}' -f $Name, $_.Exception.Message) 'SKIPPED'
    }
}

function Join-Values {
    # Turns a list into one text cell for the CSV.
    param($Values)
    (@($Values) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_" }) -join '; '
}

function Format-Date {
    # Shows a date as UTC text, the same way on every PowerShell version.
    param($Value)
    if (-not $Value) { return '' }
    try { return ([datetime]$Value).ToUniversalTime().ToString('yyyy-MM-dd HH:mm') }
    catch { return "$Value" }
}

function Get-DaysSince {
    param($Value)
    if (-not $Value) { return '' }
    try { return [int]((Get-Date).ToUniversalTime() - ([datetime]$Value).ToUniversalTime()).TotalDays }
    catch { return '' }
}

function New-InfoRow {
    param([string]$Category, [string]$Name, $Value)
    [pscustomobject]@{ Category = $Category; Name = $Name; Value = "$Value" }
}

function Get-HttpErrorInfo {
    # Pulls the status code and Microsoft's error text out of a failed web request.
    # Includes a ResponseStream fallback for Windows PowerShell 5.1.
    param($ErrorRecord)
    $status = 0
    $code = ''
    $message = $ErrorRecord.Exception.Message
    $retryAfter = 0
    $response = $null
    try { $response = $ErrorRecord.Exception.Response } catch { }
    if ($response) {
        try { $status = [int]$response.StatusCode } catch { }
        $retryValue = $null
        try { $retryValue = $response.Headers['Retry-After'] } catch { }
        if (-not $retryValue) { try { $retryValue = $response.Headers.RetryAfter.Delta.TotalSeconds } catch { } }
        if ($retryValue) { try { $retryAfter = [int]$retryValue } catch { } }
    }

    $rawBody = $null
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) {
        $rawBody = $ErrorRecord.ErrorDetails.Message
    }
    elseif ($response) {
        try {
            $stream = $response.GetResponseStream()
            if ($stream) {
                $reader = New-Object System.IO.StreamReader($stream)
                try { $rawBody = $reader.ReadToEnd() }
                finally { $reader.Dispose() }
            }
        }
        catch { }
    }

    if ($rawBody) {
        try {
            $json = $rawBody | ConvertFrom-Json
            if ($json.error -is [string]) {
                $code = $json.error
                $message = '{0}: {1}' -f $json.error, $json.error_description
            }
            elseif ($json.error) {
                $code = $json.error.code
                $message = '{0}: {1}' -f $json.error.code, $json.error.message
            }
        }
        catch { $message = $rawBody }
    }
    [pscustomobject]@{ Status = $status; Code = $code; Message = $message; RetryAfter = $retryAfter }
}

# ---------------------------------------------------------------------------
# Sign-in. Two ways: browser pop-up (default) or device code (-UseDeviceCode).
# Both are standard Microsoft sign-in flows. No password is seen by this script.
# ---------------------------------------------------------------------------
function ConvertTo-Base64Url {
    param([byte[]]$Bytes)
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Get-TokenWithBrowser {
    # Standard "authorization code with PKCE" sign-in:
    #   1. Listen on a random port on THIS computer only (localhost).
    #   2. Open the Microsoft sign-in page in the default browser.
    #   3. Microsoft sends the browser back to localhost with a one-time code.
    #   4. Exchange that code with Microsoft for an access token.
    $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $verifierBytes = New-Object byte[] 32
    $random.GetBytes($verifierBytes)
    $verifier = ConvertTo-Base64Url $verifierBytes
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    $challenge = ConvertTo-Base64Url ($sha256.ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier)))
    $stateBytes = New-Object byte[] 16
    $random.GetBytes($stateBytes)
    $state = ConvertTo-Base64Url $stateBytes

    # Find a free port on localhost.
    $probe = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, 0)
    $probe.Start()
    $port = $probe.LocalEndpoint.Port
    $probe.Stop()
    $redirectUri = 'http://localhost:{0}' -f $port

    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add(('http://localhost:{0}/' -f $port))
    $listener.Start()
    $query = $null
    try {
        $authUrl = '{0}/{1}/oauth2/v2.0/authorize?client_id={2}&response_type=code&redirect_uri={3}&response_mode=query&scope={4}&state={5}&code_challenge={6}&code_challenge_method=S256&prompt=select_account' -f `
            $LoginBase, $TenantId, $ClientId, [uri]::EscapeDataString($redirectUri), [uri]::EscapeDataString($ScopeString), $state, $challenge
        Write-Host 'Opening your browser for Microsoft sign-in. If it does not open, copy this address into a browser on this computer:'
        Write-Host $authUrl
        try { Start-Process $authUrl } catch { Write-Host 'The browser could not be opened automatically.' -ForegroundColor Yellow }

        # Wait up to 5 minutes for Microsoft to send the browser back.
        $deadline = (Get-Date).AddMinutes(5)
        while (-not $query) {
            $pending = $listener.BeginGetContext($null, $null)
            $remaining = $deadline - (Get-Date)
            if ($remaining.TotalSeconds -le 0 -or -not $pending.AsyncWaitHandle.WaitOne($remaining)) {
                throw 'Sign-in timed out after 5 minutes. Run the script again, or use -UseDeviceCode.'
            }
            $context = $listener.EndGetContext($pending)
            $q = $context.Request.QueryString
            $page = '<html><body style="font-family:Segoe UI,Arial"><h3>Sign-in complete.</h3><p>You can close this tab and return to PowerShell.</p></body></html>'
            $buffer = [Text.Encoding]::UTF8.GetBytes($page)
            $context.Response.ContentType = 'text/html'
            $context.Response.ContentLength64 = $buffer.Length
            $context.Response.OutputStream.Write($buffer, 0, $buffer.Length)
            $context.Response.OutputStream.Close()
            if ($q['code'] -or $q['error']) { $query = $q }
        }
    }
    finally {
        $listener.Stop()
        $listener.Close()
    }

    if ($query['error']) { throw ('Microsoft sign-in failed: {0} - {1}' -f $query['error'], $query['error_description']) }
    if ($query['state'] -ne $state) { throw 'Sign-in response did not match this request (state mismatch). Nothing was collected.' }

    $body = @{
        client_id     = $ClientId
        grant_type    = 'authorization_code'
        code          = $query['code']
        redirect_uri  = $redirectUri
        code_verifier = $verifier
        scope         = $ScopeString
    }
    try {
        $token = Invoke-RestMethod -Method Post -Uri ('{0}/{1}/oauth2/v2.0/token' -f $LoginBase, $TenantId) -Body $body -ContentType 'application/x-www-form-urlencoded'
    }
    catch {
        throw ('Microsoft did not issue a token: {0}' -f (Get-HttpErrorInfo $_).Message)
    }
    return $token.access_token
}

function Get-TokenWithDeviceCode {
    # Standard "device code" sign-in: Microsoft shows a short code, you type it
    # at https://microsoft.com/devicelogin in any browser.
    $device = Invoke-RestMethod -Method Post -Uri ('{0}/{1}/oauth2/v2.0/devicecode' -f $LoginBase, $TenantId) `
        -Body @{ client_id = $ClientId; scope = $ScopeString } -ContentType 'application/x-www-form-urlencoded'
    Write-Host ''
    Write-Host $device.message -ForegroundColor Cyan
    Write-Host ''
    $interval = [int]$device.interval
    if ($interval -lt 1) { $interval = 5 }
    $deadline = (Get-Date).AddSeconds([int]$device.expires_in)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds $interval
        try {
            $token = Invoke-RestMethod -Method Post -Uri ('{0}/{1}/oauth2/v2.0/token' -f $LoginBase, $TenantId) -ContentType 'application/x-www-form-urlencoded' -Body @{
                grant_type  = 'urn:ietf:params:oauth:grant-type:device_code'
                client_id   = $ClientId
                device_code = $device.device_code
            }
            return $token.access_token
        }
        catch {
            $info = Get-HttpErrorInfo $_
            if ($info.Code -eq 'authorization_pending') { continue }
            if ($info.Code -eq 'slow_down') { $interval += 5; continue }
            throw ('Microsoft sign-in failed: {0}' -f $info.Message)
        }
    }
    throw 'Sign-in timed out. Run the script again.'
}

# ---------------------------------------------------------------------------
# Microsoft Graph helpers. GET requests only.
# ---------------------------------------------------------------------------
function Invoke-GraphGet {
    # Sends ONE read (GET) request to Microsoft Graph and returns the answer.
    # A path such as "/users" is sent to https://graph.microsoft.com/v1.0/users.
    param([string]$Uri, [hashtable]$ExtraHeaders = @{})
    if ($Uri -notmatch '^https://') { $Uri = '{0}/v1.0{1}' -f $GraphBase, $Uri }
    if (-not $Uri.StartsWith($GraphBase + '/')) { throw ('Refusing to call an address that is not Microsoft Graph: {0}' -f $Uri) }
    $headers = @{ Authorization = 'Bearer {0}' -f $script:AccessToken }
    foreach ($key in $ExtraHeaders.Keys) { $headers[$key] = $ExtraHeaders[$key] }
    Write-Log ('GET {0}' -f $Uri) -Quiet

    for ($attempt = 1; $attempt -le 6; $attempt++) {
        try {
            return Invoke-RestMethod -Method Get -Uri $Uri -Headers $headers
        }
        catch {
            $info = Get-HttpErrorInfo $_
            # 429 = Microsoft asks us to slow down. 503/504 = temporary problem. Wait and retry.
            if (($info.Status -eq 429 -or $info.Status -eq 503 -or $info.Status -eq 504) -and $attempt -lt 6) {
                $wait = $info.RetryAfter
                if ($wait -lt 1) { $wait = 5 * $attempt }
                if ($wait -gt 120) { $wait = 120 }
                Start-Sleep -Seconds $wait
                continue
            }
            throw ('HTTP {0} {1}' -f $info.Status, $info.Message)
        }
    }
}

function Get-GraphAll {
    # Reads every page of a Graph list and returns all the items.
    param([string]$Uri, [hashtable]$ExtraHeaders = @{}, [int]$MaxItems = 0)
    $items = New-Object System.Collections.Generic.List[object]
    $next = $Uri
    while ($next) {
        $response = Invoke-GraphGet -Uri $next -ExtraHeaders $ExtraHeaders
        if ($null -eq $response) { break }
        if ($response.PSObject.Properties.Name -contains 'value') {
            foreach ($item in @($response.value)) { if ($null -ne $item) { $items.Add($item) } }
        }
        else {
            $items.Add($response)
        }
        $next = $response.'@odata.nextLink'
        if ($MaxItems -gt 0 -and $items.Count -ge $MaxItems) { break }
    }
    return $items.ToArray()
}

# Small caches so the same object is not requested twice.
$script:AccessToken = $null
$script:ObjectCache = @{}
$script:ServicePrincipals = $null
$script:ResourceCache = @{}

function Resolve-DirectoryObject {
    # Turns an object ID (a GUID) into a readable name and type.
    param([string]$Id)
    if (-not $Id) { return $null }
    if ($script:ObjectCache.ContainsKey($Id)) { return $script:ObjectCache[$Id] }
    $result = [pscustomobject]@{ Id = $Id; Type = 'unknown'; DisplayName = ('(unknown or deleted: {0})' -f $Id); UserPrincipalName = '' }
    try {
        $o = Invoke-GraphGet ('/directoryObjects/{0}' -f $Id)
        $type = "$($o.'@odata.type')".Replace('#microsoft.graph.', '')
        $result = [pscustomobject]@{ Id = $Id; Type = $type; DisplayName = $o.displayName; UserPrincipalName = $o.userPrincipalName }
    }
    catch { }
    $script:ObjectCache[$Id] = $result
    return $result
}

function Resolve-Names {
    # Turns a list of IDs into readable names. Keywords such as "All" are kept as they are.
    param($Ids, [hashtable]$Lookup = $null)
    $names = foreach ($id in @($Ids)) {
        if (-not $id) { continue }
        if ($Lookup -and $Lookup.ContainsKey("$id")) { $Lookup["$id"]; continue }
        if ("$id" -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
            $o = Resolve-DirectoryObject "$id"
            if ($o.UserPrincipalName) { $o.UserPrincipalName } else { $o.DisplayName }
        }
        else { "$id" }
    }
    Join-Values $names
}

function Get-ServicePrincipals {
    # The list of applications (service principals) in the tenant, read once.
    if ($null -eq $script:ServicePrincipals) {
        $script:ServicePrincipals = @(Get-GraphAll '/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId,publisherName,tags,signInAudience&$top=999')
    }
    return $script:ServicePrincipals
}

# ---------------------------------------------------------------------------
# START
# ---------------------------------------------------------------------------
Write-Log ('Microsoft 365 discovery script version {0} started on {1}' -f $ScriptVersion, $env:COMPUTERNAME)
Write-Log ('Output folder: {0}' -f $OutputPath)
Write-Log ('Read-only permissions requested: {0}' -f ($Scopes -join ', '))

try {
    try {
        if ($UseDeviceCode) { $script:AccessToken = Get-TokenWithDeviceCode }
        else { $script:AccessToken = Get-TokenWithBrowser }
    }
    catch {
        Write-Log ('Sign-in failed, nothing was collected: {0}' -f $_.Exception.Message) 'ERROR'
        Write-Host 'If the browser sign-in is blocked on this computer, try again with -UseDeviceCode.' -ForegroundColor Yellow
        return
    }
    if (-not $script:AccessToken) {
        Write-Log 'Sign-in returned no access token, nothing was collected.' 'ERROR'
        return
    }
    Write-Log 'Signed in. Starting read-only collection.'

    $script:Users = @()
    $script:UserById = @{}
    $script:SkuNameById = @{}
    $script:RoleNameById = @{}
    $script:HasEntraP1 = $false
    $script:SignedInUpn = ''

    # --- 1. Tenant, domains, licenses, directory sync --------------------------
    Invoke-Section 'Tenant, domains, licenses and directory sync' {
        $rows = New-Object System.Collections.Generic.List[object]

        try {
            $me = Invoke-GraphGet '/me?$select=userPrincipalName,displayName'
            $script:SignedInUpn = $me.userPrincipalName
            $rows.Add((New-InfoRow 'Collection' 'Collected by' $me.userPrincipalName))
        }
        catch { Write-Log ('Signed-in account not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
        $rows.Add((New-InfoRow 'Collection' 'Collected at (UTC)' (Format-Date (Get-Date))))
        $rows.Add((New-InfoRow 'Collection' 'Script version' $ScriptVersion))

        $org = @(Get-GraphAll '/organization')[0]
        $rows.Add((New-InfoRow 'Tenant' 'Name' $org.displayName))
        $rows.Add((New-InfoRow 'Tenant' 'Tenant ID' $org.id))
        $rows.Add((New-InfoRow 'Tenant' 'Created (UTC)' (Format-Date $org.createdDateTime)))
        $rows.Add((New-InfoRow 'Tenant' 'Country' $org.countryLetterCode))
        $rows.Add((New-InfoRow 'Directory sync' 'AD sync enabled' ([bool]$org.onPremisesSyncEnabled)))
        $rows.Add((New-InfoRow 'Directory sync' 'Last sync (UTC)' (Format-Date $org.onPremisesLastSyncDateTime)))
        $rows.Add((New-InfoRow 'Directory sync' 'Hours since last sync' $(if ($org.onPremisesLastSyncDateTime) { [int](((Get-Date).ToUniversalTime() - ([datetime]$org.onPremisesLastSyncDateTime).ToUniversalTime()).TotalHours) } else { '' })))
        if ($org.PSObject.Properties.Name -contains 'onPremisesLastPasswordSyncDateTime') {
            $rows.Add((New-InfoRow 'Directory sync' 'Last password sync (UTC)' (Format-Date $org.onPremisesLastPasswordSyncDateTime)))
        }

        # Which sync features are on (password hash sync, writeback and so on).
        try {
            $syncSettings = @(Get-GraphAll '/directory/onPremisesSynchronization')
            foreach ($s in $syncSettings) {
                if ($s.features) {
                    foreach ($p in $s.features.PSObject.Properties) {
                        if ($p.Name -like '@*') { continue }
                        $rows.Add((New-InfoRow 'Directory sync feature' $p.Name $p.Value))
                    }
                }
            }
        }
        catch { Write-Log ('Directory sync feature settings not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
        Save-Csv $rows 'm365_tenant.csv'

        # Domains.
        $domains = @(Get-GraphAll '/domains')
        $domainRows = foreach ($d in $domains) {
            [pscustomobject]@{
                Domain                   = $d.id
                AuthenticationType       = $d.authenticationType
                IsDefault                = $d.isDefault
                IsInitial                = $d.isInitial
                IsVerified               = $d.isVerified
                SupportedServices        = (Join-Values $d.supportedServices)
                PasswordValidityDays     = $d.passwordValidityPeriodInDays
                PasswordNotificationDays = $d.passwordNotificationWindowInDays
            }
        }
        Save-Csv $domainRows 'm365_domains.csv'

        # Licenses the tenant owns.
        $skus = @(Get-GraphAll '/subscribedSkus')
        $skuRows = foreach ($sku in $skus) {
            $script:SkuNameById["$($sku.skuId)"] = $sku.skuPartNumber
            $premiumPlans = @($sku.servicePlans | Where-Object { $_.servicePlanName -in @('AAD_PREMIUM', 'AAD_PREMIUM_P2') -and $_.provisioningStatus -ne 'Disabled' })
            if ($sku.capabilityStatus -eq 'Enabled' -and $premiumPlans.Count -gt 0) { $script:HasEntraP1 = $true }
            [pscustomobject]@{
                License              = $sku.skuPartNumber
                Status               = $sku.capabilityStatus
                Purchased            = $sku.prepaidUnits.enabled
                Assigned             = $sku.consumedUnits
                IncludesEntraPremium = (Join-Values ($premiumPlans | ForEach-Object { $_.servicePlanName }))
            }
        }
        Save-Csv $skuRows 'm365_licenses.csv'
        if ($script:HasEntraP1) { Write-Log 'Entra ID P1 or P2 detected.' }
        else { Write-Log 'No Entra ID P1/P2 license detected. Conditional Access, last sign-in dates and the sign-in log are expected to be unavailable in this tenant.' 'SKIPPED' }
    }

    # --- 2. Users ---------------------------------------------------------------
    Invoke-Section 'Users' {
        $select = 'id,userPrincipalName,displayName,accountEnabled,userType,mail,jobTitle,department,createdDateTime,creationType,externalUserState,lastPasswordChangeDateTime,passwordPolicies,onPremisesSyncEnabled,onPremisesLastSyncDateTime,onPremisesSamAccountName,assignedLicenses'
        $users = $null
        $hasSignIn = $false
        try {
            # Last sign-in dates need Entra ID P1 or P2. Try with them first.
            $users = @(Get-GraphAll ('/users?$select={0},signInActivity&$top=100' -f $select))
            $hasSignIn = $true
        }
        catch {
            Write-Log ('Last sign-in dates not available (needs Entra ID P1 or P2): {0}' -f $_.Exception.Message) 'SKIPPED'
            $users = @(Get-GraphAll ('/users?$select={0}&$top=500' -f $select))
        }
        $script:Users = $users
        foreach ($u in $users) { $script:UserById["$($u.id)"] = $u }

        $rows = foreach ($u in $users) {
            $licenses = foreach ($l in @($u.assignedLicenses)) {
                if ($null -eq $l) { continue }
                if ($script:SkuNameById.ContainsKey("$($l.skuId)")) { $script:SkuNameById["$($l.skuId)"] } else { "$($l.skuId)" }
            }
            $s = $u.signInActivity
            [pscustomobject]@{
                UserPrincipalName              = $u.userPrincipalName
                DisplayName                    = $u.displayName
                AccountEnabled                 = $u.accountEnabled
                UserType                       = $u.userType
                SyncedFromAD                   = ([bool]$u.onPremisesSyncEnabled)
                OnPremSamAccountName           = $u.onPremisesSamAccountName
                CreatedUtc                     = (Format-Date $u.createdDateTime)
                CreationType                   = $u.creationType
                GuestInviteState               = $u.externalUserState
                LastPasswordChangeUtc          = (Format-Date $u.lastPasswordChangeDateTime)
                PasswordAgeDays                = (Get-DaysSince $u.lastPasswordChangeDateTime)
                PasswordPolicies               = $u.passwordPolicies
                LastInteractiveSignInUtc       = $(if ($hasSignIn) { Format-Date $s.lastSignInDateTime } else { 'not available' })
                LastNonInteractiveSignInUtc    = $(if ($hasSignIn) { Format-Date $s.lastNonInteractiveSignInDateTime } else { 'not available' })
                LastSuccessfulSignInUtc        = $(if ($hasSignIn) { Format-Date $s.lastSuccessfulSignInDateTime } else { 'not available' })
                DaysSinceLastInteractiveSignIn = $(if ($hasSignIn) { Get-DaysSince $s.lastSignInDateTime } else { '' })
                Licenses                       = (Join-Values $licenses)
                JobTitle                       = $u.jobTitle
                Department                     = $u.department
                Mail                           = $u.mail
                ObjectId                       = $u.id
            }
        }
        Save-Csv $rows 'm365_users.csv'
    }

    # --- 3. Admin roles ---------------------------------------------------------
    Invoke-Section 'Admin role assignments' {
        $definitions = @(Get-GraphAll '/roleManagement/directory/roleDefinitions?$select=id,displayName,isBuiltIn,templateId')
        $builtIn = @{}
        foreach ($d in $definitions) {
            $script:RoleNameById["$($d.id)"] = $d.displayName
            if ($d.templateId) { $script:RoleNameById["$($d.templateId)"] = $d.displayName }
            $builtIn["$($d.id)"] = $d.isBuiltIn
        }

        $rows = New-Object System.Collections.Generic.List[object]

        function Add-RoleRows {
            # Adds one row per person or app holding the role. Groups are expanded to their members.
            param($Assignment, [string]$AssignmentType)
            $roleName = $script:RoleNameById["$($Assignment.roleDefinitionId)"]
            if (-not $roleName) { $roleName = "$($Assignment.roleDefinitionId)" }
            $principal = Resolve-DirectoryObject "$($Assignment.principalId)"
            $enabled = ''
            if ($script:UserById.ContainsKey("$($principal.Id)")) { $enabled = $script:UserById["$($principal.Id)"].accountEnabled }
            $rows.Add([pscustomobject]@{
                Role = $roleName; AssignmentType = $AssignmentType; PrincipalType = $principal.Type
                PrincipalName = $principal.DisplayName; UserPrincipalName = $principal.UserPrincipalName
                AccountEnabled = $enabled; ViaGroup = ''; Scope = $Assignment.directoryScopeId
                BuiltInRole = $builtIn["$($Assignment.roleDefinitionId)"]; PrincipalId = $principal.Id
            })
            if ($principal.Type -eq 'group') {
                try {
                    $members = @(Get-GraphAll ('/groups/{0}/transitiveMembers?$select=id,displayName,userPrincipalName' -f $principal.Id))
                    foreach ($m in $members) {
                        $memberEnabled = ''
                        if ($script:UserById.ContainsKey("$($m.id)")) { $memberEnabled = $script:UserById["$($m.id)"].accountEnabled }
                        $rows.Add([pscustomobject]@{
                            Role = $roleName; AssignmentType = $AssignmentType
                            PrincipalType = "$($m.'@odata.type')".Replace('#microsoft.graph.', '')
                            PrincipalName = $m.displayName; UserPrincipalName = $m.userPrincipalName
                            AccountEnabled = $memberEnabled; ViaGroup = $principal.DisplayName; Scope = $Assignment.directoryScopeId
                            BuiltInRole = $builtIn["$($Assignment.roleDefinitionId)"]; PrincipalId = $m.id
                        })
                    }
                }
                catch { Write-Log ('Members of role group {0} not read: {1}' -f $principal.DisplayName, $_.Exception.Message) 'SKIPPED' }
            }
        }

        # Permanent (active) assignments.
        $assignments = @(Get-GraphAll '/roleManagement/directory/roleAssignments')
        foreach ($a in $assignments) { Add-RoleRows $a 'Active' }

        # Eligible assignments exist only where Privileged Identity Management (Entra ID P2) is used.
        try {
            $eligible = @(Get-GraphAll '/roleManagement/directory/roleEligibilitySchedules')
            foreach ($e in $eligible) { Add-RoleRows $e 'Eligible (PIM)' }
        }
        catch { Write-Log ('Eligible (PIM) role assignments not available (needs Entra ID P2): {0}' -f $_.Exception.Message) 'SKIPPED' }

        Save-Csv $rows 'm365_admin_roles.csv'
    }

    # --- 4. Conditional Access --------------------------------------------------
    Invoke-Section 'Conditional Access policies' {
        # Named locations (trusted IP ranges and countries) used by the policies.
        $locationNames = @{}
        try {
            $locations = @(Get-GraphAll '/identity/conditionalAccess/namedLocations')
            $locationRows = foreach ($l in $locations) {
                $locationNames["$($l.id)"] = $l.displayName
                [pscustomobject]@{
                    Name                    = $l.displayName
                    Type                    = "$($l.'@odata.type')".Replace('#microsoft.graph.', '')
                    IsTrusted               = $l.isTrusted
                    IpRanges                = (Join-Values ($l.ipRanges | ForEach-Object { $_.cidrAddress }))
                    Countries               = (Join-Values $l.countriesAndRegions)
                    IncludeUnknownCountries = $l.includeUnknownCountriesAndRegions
                    ModifiedUtc             = (Format-Date $l.modifiedDateTime)
                }
            }
            Save-Csv $locationRows 'm365_named_locations.csv'
        }
        catch { Write-Log ('Named locations not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

        $policies = @(Get-GraphAll '/identity/conditionalAccess/policies')
        if ($policies.Count -eq 0) {
            Write-Log 'No Conditional Access policies exist in this tenant. See m365_auth_settings.csv for security defaults status.'
            return
        }

        # Application IDs to names.
        $appNames = @{}
        try { foreach ($sp in (Get-ServicePrincipals)) { $appNames["$($sp.appId)"] = $sp.displayName } }
        catch { Write-Log ('Application names not read, IDs are shown instead: {0}' -f $_.Exception.Message) 'SKIPPED' }

        $jsonFolder = Join-Path $OutputPath 'conditional_access_json'
        New-Item -ItemType Directory -Path $jsonFolder -Force | Out-Null

        $rows = foreach ($p in $policies) {
            # Full policy as JSON, exactly as Microsoft returns it.
            $safeName = ("$($p.displayName)" -replace '[^A-Za-z0-9 _.-]', '_').Trim()
            if ($safeName.Length -gt 80) { $safeName = $safeName.Substring(0, 80) }
            $jsonPath = Join-Path $jsonFolder ('{0}_{1}.json' -f $safeName, $p.id)
            $p | ConvertTo-Json -Depth 20 | Out-File -FilePath $jsonPath -Encoding UTF8

            $c = $p.conditions
            $g = $p.grantControls
            $grant = @()
            if ($g) {
                $grant += @($g.builtInControls | Where-Object { $_ })
                if ($g.authenticationStrength) { $grant += ('authenticationStrength: {0}' -f $g.authenticationStrength.displayName) }
                if (@($g.termsOfUse | Where-Object { $_ }).Count -gt 0) { $grant += 'termsOfUse' }
                if (@($g.customAuthenticationFactors | Where-Object { $_ }).Count -gt 0) { $grant += 'customAuthenticationFactor' }
            }
            $session = ''
            if ($p.sessionControls) { $session = ($p.sessionControls | ConvertTo-Json -Depth 6 -Compress) }
            $deviceFilter = ''
            if ($c.devices -and $c.devices.deviceFilter) { $deviceFilter = '{0}: {1}' -f $c.devices.deviceFilter.mode, $c.devices.deviceFilter.rule }
            $guests = ''
            if ($c.users.includeGuestsOrExternalUsers) { $guests = $c.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes }
            $excludedGuests = ''
            if ($c.users.excludeGuestsOrExternalUsers) { $excludedGuests = $c.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes }

            [pscustomobject]@{
                Name                = $p.displayName
                State               = $p.state
                CreatedUtc          = (Format-Date $p.createdDateTime)
                ModifiedUtc         = (Format-Date $p.modifiedDateTime)
                IncludeUsers        = (Resolve-Names $c.users.includeUsers)
                ExcludeUsers        = (Resolve-Names $c.users.excludeUsers)
                IncludeGroups       = (Resolve-Names $c.users.includeGroups)
                ExcludeGroups       = (Resolve-Names $c.users.excludeGroups)
                IncludeRoles        = (Resolve-Names $c.users.includeRoles $script:RoleNameById)
                ExcludeRoles        = (Resolve-Names $c.users.excludeRoles $script:RoleNameById)
                IncludeGuestTypes   = $guests
                ExcludeGuestTypes   = $excludedGuests
                IncludeApplications = (Resolve-Names $c.applications.includeApplications $appNames)
                ExcludeApplications = (Resolve-Names $c.applications.excludeApplications $appNames)
                UserActions         = (Join-Values $c.applications.includeUserActions)
                ClientAppTypes      = (Join-Values $c.clientAppTypes)
                IncludePlatforms    = (Join-Values $c.platforms.includePlatforms)
                ExcludePlatforms    = (Join-Values $c.platforms.excludePlatforms)
                IncludeLocations    = (Resolve-Names $c.locations.includeLocations $locationNames)
                ExcludeLocations    = (Resolve-Names $c.locations.excludeLocations $locationNames)
                SignInRiskLevels    = (Join-Values $c.signInRiskLevels)
                UserRiskLevels      = (Join-Values $c.userRiskLevels)
                DeviceFilter        = $deviceFilter
                GrantOperator       = $(if ($g) { $g.operator } else { '' })
                GrantControls       = (Join-Values $grant)
                SessionControls     = $session
                PolicyId            = $p.id
            }
        }
        Save-Csv $rows 'm365_conditional_access.csv'
        Write-Log ('Wrote {0} policy JSON files to conditional_access_json' -f $policies.Count)
    }

    # --- 5. Tenant-wide sign-in and security settings ---------------------------
    Invoke-Section 'Sign-in and security settings' {
        $rows = New-Object System.Collections.Generic.List[object]

        try {
            $sd = Invoke-GraphGet '/policies/identitySecurityDefaultsEnforcementPolicy'
            $rows.Add((New-InfoRow 'Security defaults' 'Enabled' $sd.isEnabled))
        }
        catch { Write-Log ('Security defaults status not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

        try {
            $ap = Invoke-GraphGet '/policies/authorizationPolicy'
            $rows.Add((New-InfoRow 'Authorization policy' 'Who can invite guests' $ap.allowInvitesFrom))
            $rows.Add((New-InfoRow 'Authorization policy' 'Guest user role ID' $ap.guestUserRoleId))
            $rows.Add((New-InfoRow 'Authorization policy' 'Self-service password reset allowed for admins' $ap.allowedToUseSSPR))
            $rows.Add((New-InfoRow 'Authorization policy' 'Email-verified users can join' $ap.allowEmailVerifiedUsersToJoinOrganization))
            $rows.Add((New-InfoRow 'Authorization policy' 'Users can sign up for email-based subscriptions' $ap.allowedToSignUpEmailBasedSubscriptions))
            $rows.Add((New-InfoRow 'Authorization policy' 'Legacy MSOnline PowerShell blocked' $ap.blockMsolPowerShell))
            $def = $ap.defaultUserRolePermissions
            if ($def) {
                $rows.Add((New-InfoRow 'Default user permissions' 'Users can register applications' $def.allowedToCreateApps))
                $rows.Add((New-InfoRow 'Default user permissions' 'Users can create security groups' $def.allowedToCreateSecurityGroups))
                $rows.Add((New-InfoRow 'Default user permissions' 'Users can create tenants' $def.allowedToCreateTenants))
                $rows.Add((New-InfoRow 'Default user permissions' 'Users can read other users' $def.allowedToReadOtherUsers))
                $rows.Add((New-InfoRow 'Default user permissions' 'User consent to apps (policies assigned)' (Join-Values $def.permissionGrantPoliciesAssigned)))
            }
        }
        catch { Write-Log ('Authorization policy not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

        try {
            $am = Invoke-GraphGet '/policies/authenticationMethodsPolicy'
            foreach ($m in @($am.authenticationMethodConfigurations | Where-Object { $_ })) {
                $rows.Add((New-InfoRow 'Sign-in method allowed' $m.id $m.state))
            }
            if ($am.registrationEnforcement -and $am.registrationEnforcement.authenticationMethodsRegistrationCampaign) {
                $rows.Add((New-InfoRow 'MFA registration campaign' 'State' $am.registrationEnforcement.authenticationMethodsRegistrationCampaign.state))
            }
            $rows.Add((New-InfoRow 'Authentication methods policy' 'Migration state' $am.policyMigrationState))
        }
        catch { Write-Log ('Authentication methods policy not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

        Save-Csv $rows 'm365_auth_settings.csv'
    }

    # --- 6. MFA registration per user -------------------------------------------
    Invoke-Section 'MFA registration' {
        $rows = New-Object System.Collections.Generic.List[object]
        $perUserState = @{}

        # Legacy "per-user MFA" state (disabled / enabled / enforced) is exposed on Graph /beta.
        $memberUsers = @($script:Users | Where-Object { $_.userType -ne 'Guest' })
        $failures = 0
        $index = 0
        foreach ($u in $memberUsers) {
            $index++
            if ($failures -ge 3) { break }
            Write-Progress -Activity 'Reading per-user MFA state' -Status $u.userPrincipalName -PercentComplete (100 * $index / [math]::Max(1, $memberUsers.Count))
            try {
                $r = Invoke-GraphGet ('{0}/beta/users/{1}/authentication/requirements' -f $GraphBase, $u.id)
                $perUserState["$($u.id)"] = $r.perUserMfaState
                $failures = 0
            }
            catch { $failures++ }
        }
        Write-Progress -Activity 'Reading per-user MFA state' -Completed
        if ($failures -ge 3) { Write-Log 'Legacy per-user MFA state could not be read; that column is left blank.' 'SKIPPED' }

        $reportWorked = $false
        try {
            # Microsoft's ready-made registration report. May need Entra ID P1 or P2.
            $details = @(Get-GraphAll '/reports/authenticationMethods/userRegistrationDetails')
            foreach ($d in $details) {
                $rows.Add([pscustomobject]@{
                    UserPrincipalName   = $d.userPrincipalName
                    DisplayName         = $d.userDisplayName
                    UserType            = $d.userType
                    IsAdmin             = $d.isAdmin
                    MfaRegistered       = $d.isMfaRegistered
                    MfaCapable          = $d.isMfaCapable
                    PasswordlessCapable = $d.isPasswordlessCapable
                    MethodsRegistered   = (Join-Values $d.methodsRegistered)
                    DefaultMfaMethod    = $d.userPreferredMethodForSecondaryAuthentication
                    SsprRegistered      = $d.isSsprRegistered
                    SsprEnabled         = $d.isSsprEnabled
                    PerUserMfaState     = $perUserState["$($d.id)"]
                    Source              = 'Microsoft registration report'
                })
            }
            $reportWorked = $true
        }
        catch {
            Write-Log ('MFA registration report not available, reading methods one user at a time instead: {0}' -f $_.Exception.Message) 'SKIPPED'
        }

        if (-not $reportWorked) {
            $index = 0
            foreach ($u in $memberUsers) {
                $index++
                Write-Progress -Activity 'Reading MFA methods per user' -Status $u.userPrincipalName -PercentComplete (100 * $index / [math]::Max(1, $memberUsers.Count))
                $methods = @()
                $note = 'Per-user lookup'
                try {
                    $found = @(Get-GraphAll ('/users/{0}/authentication/methods' -f $u.id))
                    $methods = @($found | ForEach-Object { "$($_.'@odata.type')".Replace('#microsoft.graph.', '').Replace('AuthenticationMethod', '') })
                }
                catch { $note = 'Per-user lookup failed: {0}' -f $_.Exception.Message }
                # A password or an email address alone is not a second factor.
                $strong = @($methods | Where-Object { $_ -notin @('password', 'email') })
                $rows.Add([pscustomobject]@{
                    UserPrincipalName   = $u.userPrincipalName
                    DisplayName         = $u.displayName
                    UserType            = $u.userType
                    IsAdmin             = ''
                    MfaRegistered       = $(if ($note -eq 'Per-user lookup') { $strong.Count -gt 0 } else { '' })
                    MfaCapable          = ''
                    PasswordlessCapable = ''
                    MethodsRegistered   = (Join-Values $methods)
                    DefaultMfaMethod    = ''
                    SsprRegistered      = ''
                    SsprEnabled         = ''
                    PerUserMfaState     = $perUserState["$($u.id)"]
                    Source              = $note
                })
            }
            Write-Progress -Activity 'Reading MFA methods per user' -Completed
        }
        Save-Csv $rows 'm365_mfa.csv'
    }

    # --- 7. Legacy-protocol sign-ins --------------------------------------------
    Invoke-Section 'Legacy authentication sign-ins' {
        # Older mail protocols cannot do MFA. This lists recent sign-ins that used them.
        $legacyClients = @(
            'Exchange ActiveSync', 'IMAP4', 'POP3', 'Authenticated SMTP', 'Other clients', 'MAPI Over HTTP',
            'Exchange Web Services', 'Exchange Online PowerShell', 'AutoDiscover', 'Offline Address Book',
            'Outlook Anywhere (RPC over HTTP)', 'Reporting Web Services'
        )
        $since = (Get-Date).ToUniversalTime().AddDays(-1 * $LegacySignInDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $clientFilter = ($legacyClients | ForEach-Object { "clientAppUsed eq '{0}'" -f $_ }) -join ' or '
        $filter = 'createdDateTime ge {0} and ({1})' -f $since, $clientFilter
        $uri = '/auditLogs/signIns?$top=100&$filter={0}' -f [uri]::EscapeDataString($filter)
        $signIns = @(Get-GraphAll $uri -MaxItems 5000)
        $rows = foreach ($s in $signIns) {
            [pscustomobject]@{
                TimeUtc           = (Format-Date $s.createdDateTime)
                UserPrincipalName = $s.userPrincipalName
                ClientApp         = $s.clientAppUsed
                Application       = $s.appDisplayName
                IpAddress         = $s.ipAddress
                Country           = $s.location.countryOrRegion
                ResultCode        = $s.status.errorCode
                Result            = $(if ("$($s.status.errorCode)" -eq '0') { 'Success' } else { $s.status.failureReason })
            }
        }
        Save-Csv $rows 'm365_legacy_auth_signins.csv'
        if ($signIns.Count -eq 0) { Write-Log ('No legacy-protocol sign-ins found in the last {0} days.' -f $LegacySignInDays) }
        if ($signIns.Count -ge 5000) { Write-Log 'Legacy sign-in list was capped at 5000 rows.' }
    }

    # --- 8. Applications and the permissions granted to them --------------------
    Invoke-Section 'Applications and granted permissions' {
        $microsoftTenantIds = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
        $sps = @(Get-ServicePrincipals)
        $spById = @{}
        foreach ($sp in $sps) { $spById["$($sp.id)"] = $sp }

        # Apps that are not Microsoft's own.
        $thirdParty = @($sps | Where-Object { $_.servicePrincipalType -eq 'Application' -and ("$($_.appOwnerOrganizationId)" -notin $microsoftTenantIds) })
        $appRows = foreach ($sp in $thirdParty) {
            [pscustomobject]@{
                DisplayName    = $sp.displayName
                Enabled        = $sp.accountEnabled
                Publisher      = $sp.publisherName
                OwnerTenantId  = $sp.appOwnerOrganizationId
                SignInAudience = $sp.signInAudience
                Tags           = (Join-Values $sp.tags)
                AppId          = $sp.appId
                ObjectId       = $sp.id
            }
        }
        Save-Csv $appRows 'm365_apps.csv'

        $permRows = New-Object System.Collections.Generic.List[object]

        # Delegated permissions (an app acting as a signed-in user).
        try {
            $grants = @(Get-GraphAll '/oauth2PermissionGrants?$top=999')
            foreach ($gr in $grants) {
                $client = $spById["$($gr.clientId)"]
                $resource = $spById["$($gr.resourceId)"]
                $who = 'All users (admin consent)'
                if ($gr.consentType -eq 'Principal') {
                    $p = Resolve-DirectoryObject "$($gr.principalId)"
                    $who = $(if ($p.UserPrincipalName) { $p.UserPrincipalName } else { $p.DisplayName })
                }
                $permRows.Add([pscustomobject]@{
                    Application    = $(if ($client) { $client.displayName } else { "$($gr.clientId)" })
                    PermissionType = 'Delegated'
                    Resource       = $(if ($resource) { $resource.displayName } else { "$($gr.resourceId)" })
                    Permissions    = ("$($gr.scope)".Trim() -replace '\s+', '; ')
                    ConsentedFor   = $who
                    Publisher      = $(if ($client) { $client.publisherName } else { '' })
                })
            }
        }
        catch { Write-Log ('Delegated permission grants not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

        # Application permissions (an app acting on its own, with no user).
        $index = 0
        foreach ($sp in $thirdParty) {
            $index++
            Write-Progress -Activity 'Reading application permissions' -Status $sp.displayName -PercentComplete (100 * $index / [math]::Max(1, $thirdParty.Count))
            try {
                $assigned = @(Get-GraphAll ('/servicePrincipals/{0}/appRoleAssignments' -f $sp.id))
                foreach ($a in $assigned) {
                    $resourceId = "$($a.resourceId)"
                    if (-not $script:ResourceCache.ContainsKey($resourceId)) {
                        try { $script:ResourceCache[$resourceId] = Invoke-GraphGet ('/servicePrincipals/{0}?$select=id,displayName,appRoles' -f $resourceId) }
                        catch { $script:ResourceCache[$resourceId] = $null }
                    }
                    $res = $script:ResourceCache[$resourceId]
                    $roleValue = "$($a.appRoleId)"
                    if ($res) {
                        $match = @($res.appRoles | Where-Object { "$($_.id)" -eq "$($a.appRoleId)" })
                        if ($match.Count -gt 0 -and $match[0].value) { $roleValue = $match[0].value }
                    }
                    $permRows.Add([pscustomobject]@{
                        Application    = $sp.displayName
                        PermissionType = 'Application'
                        Resource       = $a.resourceDisplayName
                        Permissions    = $roleValue
                        ConsentedFor   = 'Tenant-wide (no user)'
                        Publisher      = $sp.publisherName
                    })
                }
            }
            catch { Write-Log ('Application permissions for {0} not read: {1}' -f $sp.displayName, $_.Exception.Message) 'SKIPPED' }
        }
        Write-Progress -Activity 'Reading application permissions' -Completed
        Save-Csv $permRows 'm365_app_permissions.csv'

        # App registrations and when their secrets or certificates expire (dates only, never the secret).
        try {
            $apps = @(Get-GraphAll '/applications?$select=id,appId,displayName,createdDateTime,signInAudience,passwordCredentials,keyCredentials&$top=999')
            $credRows = New-Object System.Collections.Generic.List[object]
            foreach ($app in $apps) {
                $creds = @()
                foreach ($pc in @($app.passwordCredentials)) { if ($pc) { $creds += [pscustomobject]@{ Kind = 'Client secret'; Item = $pc } } }
                foreach ($kc in @($app.keyCredentials)) { if ($kc) { $creds += [pscustomobject]@{ Kind = 'Certificate'; Item = $kc } } }
                if ($creds.Count -eq 0) {
                    $credRows.Add([pscustomobject]@{
                        Application = $app.displayName; CreatedUtc = (Format-Date $app.createdDateTime); SignInAudience = $app.signInAudience
                        CredentialType = '(none)'; CredentialName = ''; StartUtc = ''; EndUtc = ''; DaysUntilExpiry = ''; AppId = $app.appId
                    })
                }
                foreach ($cr in $creds) {
                    $daysLeft = ''
                    if ($cr.Item.endDateTime) {
                        $daysSince = Get-DaysSince $cr.Item.endDateTime
                        if ($daysSince -ne '') { $daysLeft = -1 * $daysSince }
                    }
                    $credRows.Add([pscustomobject]@{
                        Application = $app.displayName; CreatedUtc = (Format-Date $app.createdDateTime); SignInAudience = $app.signInAudience
                        CredentialType = $cr.Kind; CredentialName = $cr.Item.displayName
                        StartUtc = (Format-Date $cr.Item.startDateTime); EndUtc = (Format-Date $cr.Item.endDateTime)
                        DaysUntilExpiry = $daysLeft; AppId = $app.appId
                    })
                }
            }
            Save-Csv $credRows 'm365_app_registrations.csv'
        }
        catch { Write-Log ('App registrations not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
    }

    # --- 9. Secure Score --------------------------------------------------------
    Invoke-Section 'Secure Score' {
        $scores = @(Get-GraphAll '/security/secureScores?$top=1' -MaxItems 1)
        if ($scores.Count -eq 0) { Write-Log 'No Secure Score returned.'; return }
        $score = $scores[0]
        $rows = New-Object System.Collections.Generic.List[object]
        $rows.Add([pscustomobject]@{
            Control = '(OVERALL SCORE)'; Category = ''; Score = $score.currentScore; MaxScoreOrPercent = $score.maxScore
            ImplementationStatus = ''; DateUtc = (Format-Date $score.createdDateTime)
        })
        foreach ($cs in @($score.controlScores | Where-Object { $_ })) {
            $rows.Add([pscustomobject]@{
                Control = $cs.controlName; Category = $cs.controlCategory; Score = $cs.score
                MaxScoreOrPercent = $(if ($null -ne $cs.scoreInPercentage) { '{0}%' -f $cs.scoreInPercentage } else { '' })
                ImplementationStatus = $cs.implementationStatus; DateUtc = (Format-Date $score.createdDateTime)
            })
        }
        Save-Csv $rows 'm365_secure_score.csv'
    }

    # --- 10. Devices ------------------------------------------------------------
    Invoke-Section 'Devices registered in Entra ID' {
        $devices = @(Get-GraphAll '/devices?$select=id,displayName,operatingSystem,operatingSystemVersion,trustType,isCompliant,isManaged,accountEnabled,approximateLastSignInDateTime,registrationDateTime,profileType&$top=999')
        $rows = foreach ($d in $devices) {
            [pscustomobject]@{
                Source = 'Entra ID'; DeviceName = $d.displayName; OperatingSystem = $d.operatingSystem; OsVersion = $d.operatingSystemVersion
                JoinType = $d.trustType; Managed = $d.isManaged; Compliant = $d.isCompliant; Enabled = $d.accountEnabled
                LastActivityUtc = (Format-Date $d.approximateLastSignInDateTime); DaysSinceLastActivity = (Get-DaysSince $d.approximateLastSignInDateTime)
                RegisteredUtc = (Format-Date $d.registrationDateTime)
            }
        }
        Save-Csv $rows 'm365_devices.csv'
    }

    Invoke-Section 'Devices managed by Intune' {
        $managed = @(Get-GraphAll '/deviceManagement/managedDevices?$select=deviceName,userPrincipalName,operatingSystem,osVersion,complianceState,isEncrypted,lastSyncDateTime,managedDeviceOwnerType,manufacturer,model,serialNumber,enrolledDateTime,managementAgent')
        $rows = foreach ($d in $managed) {
            [pscustomobject]@{
                DeviceName = $d.deviceName; UserPrincipalName = $d.userPrincipalName; OperatingSystem = $d.operatingSystem; OsVersion = $d.osVersion
                ComplianceState = $d.complianceState; Encrypted = $d.isEncrypted; Ownership = $d.managedDeviceOwnerType
                LastSyncUtc = (Format-Date $d.lastSyncDateTime); EnrolledUtc = (Format-Date $d.enrolledDateTime)
                Manufacturer = $d.manufacturer; Model = $d.model; SerialNumber = $d.serialNumber; ManagementAgent = $d.managementAgent
            }
        }
        Save-Csv $rows 'm365_intune_devices.csv'
    }

    # --- 11. SharePoint and OneDrive external sharing ---------------------------
    Invoke-Section 'SharePoint and OneDrive sharing settings' {
        $settings = Invoke-GraphGet '/admin/sharepoint/settings'
        $rows = foreach ($p in $settings.PSObject.Properties) {
            if ($p.Name -like '@*') { continue }
            $value = $p.Value
            if ($value -is [array]) { $value = Join-Values $value }
            elseif ($value -is [pscustomobject]) { $value = ($value | ConvertTo-Json -Depth 5 -Compress) }
            New-InfoRow 'SharePoint and OneDrive' $p.Name $value
        }
        Save-Csv $rows 'm365_sharing.csv'
    }

    # --- 12. Usage report: last activity per user -------------------------------
    Invoke-Section 'Usage report (last activity per user)' {
        try {
            $rs = Invoke-GraphGet '/admin/reportSettings'
            if ($rs.displayConcealedNames) {
                Write-Log 'Microsoft 365 usage reports are set to HIDE user names, so m365_usage_activity.csv will show anonymous IDs. To show names: Microsoft 365 admin center > Settings > Org settings > Reports > untick "Display concealed user, group, and site names", then run again.' 'SKIPPED'
            }
        }
        catch { Write-Log ('Report privacy setting not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

        $uri = "{0}/v1.0/reports/getOffice365ActiveUserDetail(period='D90')" -f $GraphBase
        if (-not $uri.StartsWith($GraphBase + '/')) { throw 'Unexpected report address.' }
        Write-Log ('GET {0}' -f $uri) -Quiet
        $target = Join-Path $OutputPath 'm365_usage_activity.csv'

        # Request with AllowAutoRedirect=$false so the Bearer token is never forwarded
        # to the short-lived download URL returned in the Location header.
        $req = [System.Net.HttpWebRequest]::Create($uri)
        $req.Method = 'GET'
        $req.AllowAutoRedirect = $false
        $req.Headers.Add('Authorization', ('Bearer {0}' -f $script:AccessToken))
        $resp = $req.GetResponse()
        $redirectUrl = $null
        try {
            $statusCode = [int]$resp.StatusCode
            if ($statusCode -in @(301, 302, 303, 307, 308)) {
                $redirectUrl = $resp.Headers['Location']
            }
            else {
                $inStream = $resp.GetResponseStream()
                $outStream = [System.IO.File]::Create($target)
                try { $inStream.CopyTo($outStream) }
                finally {
                    $outStream.Dispose()
                    if ($inStream) { $inStream.Dispose() }
                }
            }
        }
        finally {
            $resp.Close()
        }

        if ($redirectUrl) {
            if ($redirectUrl -notmatch '^https://') { throw ('Refusing non-HTTPS report redirect: {0}' -f $redirectUrl) }
            Invoke-WebRequest -Method Get -Uri $redirectUrl -OutFile $target -UseBasicParsing
        }
        Write-Log 'Wrote m365_usage_activity.csv'
    }

    # --- 13. Exchange Online (only with -IncludeExchange) -----------------------
    if ($IncludeExchange) {
        Invoke-Section 'Exchange Online' {
            if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
                $answer = Read-Host "The Exchange Online checks need Microsoft's ExchangeOnlineManagement module, which is not installed. Install it for your user account from the PowerShell Gallery now? (Y/N)"
                if ($answer -notmatch '^[Yy]') { throw 'ExchangeOnlineManagement module not installed, Exchange checks skipped at your request.' }
                # Server 2016 ships without the NuGet provider required by PowerShellGet.
                if (-not (Get-PackageProvider -Name NuGet -ListAvailable -ErrorAction SilentlyContinue)) {
                    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force | Out-Null
                }
                Install-Module -Name ExchangeOnlineManagement -Scope CurrentUser -Force -AllowClobber
            }
            Import-Module ExchangeOnlineManagement
            Write-Host 'Signing in to Exchange Online. A second sign-in window or device code prompt may open.'
            $exoParams = @{ ShowBanner = $false }
            if ($UseDeviceCode) { $exoParams['Device'] = $true }
            elseif ($script:SignedInUpn) { $exoParams['UserPrincipalName'] = $script:SignedInUpn }
            Connect-ExchangeOnline @exoParams

            try {
                # Mailboxes and any forwarding set on them.
                $script:ExoMailboxes = @()
                Invoke-Section 'Exchange: mailboxes and forwarding' {
                    $script:ExoMailboxes = @(Get-EXOMailbox -ResultSize Unlimited -Properties ForwardingAddress, ForwardingSmtpAddress, DeliverToMailboxAndForward, AuditEnabled, WhenCreated, RecipientTypeDetails)
                    $upnEnabled = @{}
                    foreach ($u in $script:Users) { $upnEnabled["$($u.userPrincipalName)".ToLower()] = $u.accountEnabled }
                    $rows = foreach ($m in $script:ExoMailboxes) {
                        [pscustomobject]@{
                            UserPrincipalName      = $m.UserPrincipalName; DisplayName = $m.DisplayName; MailboxType = $m.RecipientTypeDetails
                            SignInEnabled          = $upnEnabled["$($m.UserPrincipalName)".ToLower()]
                            ForwardingSmtpAddress  = $m.ForwardingSmtpAddress; ForwardingAddress = $m.ForwardingAddress
                            KeepCopyWhenForwarding = $m.DeliverToMailboxAndForward; AuditEnabled = $m.AuditEnabled; WhenCreated = $m.WhenCreated
                        }
                    }
                    Save-Csv $rows 'm365_exo_mailboxes.csv'
                }
                $mailboxes = @($script:ExoMailboxes | Where-Object { $null -ne $_ })

                Invoke-Section 'Exchange: inbox rules that forward, redirect or delete' {
                    $rows = New-Object System.Collections.Generic.List[object]
                    $index = 0
                    foreach ($m in $mailboxes) {
                        $index++
                        Write-Progress -Activity 'Reading inbox rules' -Status $m.UserPrincipalName -PercentComplete (100 * $index / [math]::Max(1, $mailboxes.Count))
                        try {
                            $rules = @(Get-InboxRule -Mailbox $m.UserPrincipalName)
                            foreach ($r in $rules) {
                                if (-not ($r.ForwardTo -or $r.ForwardAsAttachmentTo -or $r.RedirectTo -or $r.DeleteMessage)) { continue }
                                $rows.Add([pscustomobject]@{
                                    Mailbox = $m.UserPrincipalName; RuleName = $r.Name; Enabled = $r.Enabled
                                    ForwardTo = (Join-Values $r.ForwardTo); ForwardAsAttachmentTo = (Join-Values $r.ForwardAsAttachmentTo)
                                    RedirectTo = (Join-Values $r.RedirectTo); DeleteMessage = $r.DeleteMessage
                                    MoveToFolder = $r.MoveToFolder; MarkAsRead = $r.MarkAsRead; Description = "$($r.Description)".Trim()
                                })
                            }
                        }
                        catch { Write-Log ('Inbox rules for {0} not read: {1}' -f $m.UserPrincipalName, $_.Exception.Message) 'SKIPPED' }
                    }
                    Write-Progress -Activity 'Reading inbox rules' -Completed
                    Save-Csv $rows 'm365_exo_inbox_rules.csv'
                }

                Invoke-Section 'Exchange: mailbox delegations' {
                    $rows = New-Object System.Collections.Generic.List[object]
                    foreach ($m in $mailboxes) {
                        try {
                            $perms = @(Get-EXOMailboxPermission -Identity $m.UserPrincipalName | Where-Object { $_.User -ne 'NT AUTHORITY\SELF' -and -not $_.IsInherited })
                            foreach ($p in $perms) {
                                $rows.Add([pscustomobject]@{ Mailbox = $m.UserPrincipalName; MailboxType = $m.RecipientTypeDetails; GrantedTo = $p.User; Permission = (Join-Values $p.AccessRights) })
                            }
                        }
                        catch { Write-Log ('Mailbox permissions for {0} not read: {1}' -f $m.UserPrincipalName, $_.Exception.Message) 'SKIPPED' }
                    }
                    try {
                        $sendAs = @(Get-EXORecipientPermission -ResultSize Unlimited | Where-Object { $_.Trustee -ne 'NT AUTHORITY\SELF' })
                        foreach ($p in $sendAs) {
                            $rows.Add([pscustomobject]@{ Mailbox = $p.Identity; MailboxType = ''; GrantedTo = $p.Trustee; Permission = (Join-Values $p.AccessRights) })
                        }
                    }
                    catch { Write-Log ('Send-as permissions not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
                    Save-Csv $rows 'm365_exo_mailbox_permissions.csv'
                }

                Invoke-Section 'Exchange: per-mailbox protocols' {
                    $rows = Get-EXOCasMailbox -ResultSize Unlimited -Properties SmtpClientAuthenticationDisabled | ForEach-Object {
                        [pscustomobject]@{
                            Mailbox = $_.PrimarySmtpAddress; PopEnabled = $_.PopEnabled; ImapEnabled = $_.ImapEnabled; ActiveSyncEnabled = $_.ActiveSyncEnabled
                            OwaEnabled = $_.OWAEnabled; MapiEnabled = $_.MAPIEnabled; EwsEnabled = $_.EwsEnabled
                            SmtpClientAuthDisabled = $_.SmtpClientAuthenticationDisabled
                        }
                    }
                    Save-Csv $rows 'm365_exo_mailbox_protocols.csv'
                }

                Invoke-Section 'Exchange: organization mail settings' {
                    $rows = New-Object System.Collections.Generic.List[object]
                    try { $rows.Add((New-InfoRow 'Audit' 'Unified audit log enabled' (Get-AdminAuditLogConfig).UnifiedAuditLogIngestionEnabled)) }
                    catch { Write-Log ('Audit log setting not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
                    try {
                        $oc = Get-OrganizationConfig
                        $rows.Add((New-InfoRow 'Organization' 'Modern authentication enabled' $oc.OAuth2ClientProfileEnabled))
                        $rows.Add((New-InfoRow 'Organization' 'Mailbox auditing disabled org-wide' $oc.AuditDisabled))
                    }
                    catch { Write-Log ('Organization config not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
                    try { $rows.Add((New-InfoRow 'Organization' 'SMTP AUTH disabled org-wide' (Get-TransportConfig).SmtpClientAuthenticationDisabled)) }
                    catch { Write-Log ('Transport config not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
                    try { foreach ($x in @(Get-HostedOutboundSpamFilterPolicy)) { $rows.Add((New-InfoRow 'Outbound spam policy' $x.Name ('AutoForwardingMode={0}' -f $x.AutoForwardingMode))) } }
                    catch { Write-Log ('Outbound spam policy not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
                    try { foreach ($x in @(Get-RemoteDomain)) { $rows.Add((New-InfoRow 'Remote domain' $x.DomainName ('AutoForwardEnabled={0}' -f $x.AutoForwardEnabled))) } }
                    catch { Write-Log ('Remote domains not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
                    try { foreach ($x in @(Get-DkimSigningConfig)) { $rows.Add((New-InfoRow 'DKIM' $x.Domain ('Enabled={0}; Status={1}' -f $x.Enabled, $x.Status))) } }
                    catch { Write-Log ('DKIM settings not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
                    try { foreach ($x in @(Get-TransportRule)) { $rows.Add((New-InfoRow 'Transport rule' $x.Name ('State={0}; Mode={1}; Priority={2}; Description={3}' -f $x.State, $x.Mode, $x.Priority, ("$($x.Description)" -replace '\s+', ' ')))) } }
                    catch { Write-Log ('Transport rules not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
                    try { foreach ($x in @(Get-AntiPhishPolicy)) { $rows.Add((New-InfoRow 'Anti-phishing policy' $x.Name ('Enabled={0}; SpoofIntelligence={1}; MailboxIntelligence={2}; TargetedUserProtection={3}' -f $x.Enabled, $x.EnableSpoofIntelligence, $x.EnableMailboxIntelligence, $x.EnableTargetedUserProtection))) } }
                    catch { Write-Log ('Anti-phishing policies not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
                    try { foreach ($x in @(Get-MalwareFilterPolicy)) { $rows.Add((New-InfoRow 'Anti-malware policy' $x.Name ('FileFilterEnabled={0}; ZapEnabled={1}' -f $x.EnableFileFilter, $x.ZapEnabled))) } }
                    catch { Write-Log ('Anti-malware policies not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
                    # Safe Links and Safe Attachments exist only with Defender for Office 365.
                    try { foreach ($x in @(Get-SafeLinksPolicy)) { $rows.Add((New-InfoRow 'Safe Links policy' $x.Name ('EnabledForEmail={0}; EnabledForTeams={1}; EnabledForOffice={2}' -f $x.EnableSafeLinksForEmail, $x.EnableSafeLinksForTeams, $x.EnableSafeLinksForOffice))) } }
                    catch { Write-Log ('Safe Links policies not available (needs Defender for Office 365): {0}' -f $_.Exception.Message) 'SKIPPED' }
                    try { foreach ($x in @(Get-SafeAttachmentPolicy)) { $rows.Add((New-InfoRow 'Safe Attachments policy' $x.Name ('Enabled={0}; Action={1}' -f $x.Enable, $x.Action))) } }
                    catch { Write-Log ('Safe Attachments policies not available (needs Defender for Office 365): {0}' -f $_.Exception.Message) 'SKIPPED' }
                    Save-Csv $rows 'm365_exo_settings.csv'
                }
            }
            finally {
                Disconnect-ExchangeOnline -Confirm:$false
            }
        }
    }
    else {
        Write-Log 'Exchange Online checks were not requested (run with -IncludeExchange to add them).'
    }

    Write-Host ''
    Write-Host 'Results folder:' -ForegroundColor Green
    Write-Host ('  {0}' -f $OutputPath)
    Write-Host 'Please review the files in that folder, then send the whole folder to your assessor using the secure link they gave you.'
    Write-Host 'Lines marked SKIPPED in run_log.txt show anything that could not be collected, usually because of licensing.'
    Write-Host 'Optional cleanup: revoke consent in Entra admin center > Enterprise applications > Microsoft Graph Command Line Tools > Permissions.'
}
finally {
    # Always discard the access token, even on Ctrl+C or unexpected errors.
    $script:AccessToken = $null
    Write-Log 'Finished. The sign-in token has been discarded. Nothing has been sent anywhere.'
}
