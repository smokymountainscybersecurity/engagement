<#
.SYNOPSIS
    Read-only Active Directory discovery for a cybersecurity assessment.

.DESCRIPTION
    WHAT THIS SCRIPT DOES
      - Reads configuration and account information from Active Directory.
      - Reads share permissions and the top-level folder permissions of each
        share on the servers you name.
      - Writes the results as CSV, HTML and TXT files into ONE new folder next
        to this script. You review that folder, then send it to the assessor.

    WHAT THIS SCRIPT NEVER DOES
      - It makes no changes to Active Directory, Group Policy, servers or shares.
        Every directory command is a "Get-" command.
      - It does not read password hashes, LAPS passwords, BitLocker recovery
        keys, file contents or file listings.
      - It does not send anything over the network to anyone. No uploads, no
        email, no web requests. The only network traffic is to your own domain
        controllers and the file servers you name.
      - It installs nothing and downloads nothing.

    DATA SOURCES TOUCHED
      1. Active Directory domain and forest settings   (Get-ADDomain, Get-ADForest,
         Get-ADDomainController, Get-ADTrust, Get-ADOptionalFeature, Get-ADRootDSE)
      2. Password policies                             (Get-ADDefaultDomainPasswordPolicy,
         Get-ADFineGrainedPasswordPolicy)
      3. User accounts                                 (Get-ADUser)
      4. Privileged group membership                   (Get-ADGroup, Get-ADObject)
      5. Computer accounts                             (Get-ADComputer)
      6. Entra Connect / Azure AD sync accounts        (Get-ADUser, Get-ADComputer)
      7. Group Policy Objects                          (Get-GPO, Get-GPOReport)
      8. Domain controller audit policy                (auditpol.exe /get)
      9. File shares and top-level folder permissions  (Get-SmbShare, Get-SmbShareAccess, Get-Acl;
         New-CimSession / Remove-CimSession open and close the remote connection
         to a file server and change nothing on it)

    HOW TO RUN
      On a domain controller, in an elevated PowerShell window, as a Domain Admin:

        powershell.exe -ExecutionPolicy Bypass -File .\Invoke-ADDiscovery.ps1 -Servers FS01,FS02

      -Servers is the list of file servers whose shares should be reviewed.
      Leave it out to collect shares from this computer only.

      If the script cannot reach a file server remotely, copy the script to that
      file server and run:

        powershell.exe -ExecutionPolicy Bypass -File .\Invoke-ADDiscovery.ps1 -SharesOnly

.PARAMETER Servers
    File servers whose shares should be collected. Defaults to this computer.

.PARAMETER OutputPath
    Folder to write results to. Defaults to a new timestamped folder next to this script.

.PARAMETER SharesOnly
    Collect only shares from this computer (or -Servers). Skips every Active Directory section.

.PARAMETER SkipGpo
    Skip the Group Policy report.

.NOTES
    Version: 1.0.1
    Requires: Windows PowerShell 5.1 or PowerShell 7. The ActiveDirectory and
    GroupPolicy modules, which are already present on a domain controller.
#>
[CmdletBinding()]
param(
    [string[]]$Servers = @(),
    [string]$OutputPath = '',
    [switch]$SharesOnly,
    [switch]$SkipGpo
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '1.0.1'

# ---------------------------------------------------------------------------
# Output folder and logging helpers
# ---------------------------------------------------------------------------
if (-not $OutputPath) {
    $baseFolder = $PSScriptRoot
    if (-not $baseFolder) { $baseFolder = (Get-Location).Path }
    $folderName = 'AD-Discovery_{0}_{1}' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss')
    $OutputPath = Join-Path $baseFolder $folderName
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$LogFile = Join-Path $OutputPath 'run_log.txt'

function Write-Log {
    # Writes one line to the screen and to run_log.txt in the output folder.
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 's'), $Level, $Message
    Add-Content -Path $LogFile -Value $line -Encoding UTF8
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
    # Runs one collection section. If it fails, the reason is logged and the
    # script carries on with the next section.
    param([string]$Name, [string]$Commands, [scriptblock]$Action)
    Write-Log ('START {0} | commands used: {1}' -f $Name, $Commands)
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
    (@($Values) | Where-Object { $null -ne $_ } | ForEach-Object { "$_" }) -join '; '
}

function Get-DaysSince {
    param($Date)
    if ($Date) { [int]((Get-Date) - [datetime]$Date).TotalDays } else { '' }
}

function New-InfoRow {
    param([string]$Category, [string]$Name, $Value)
    [pscustomobject]@{ Category = $Category; Name = $Name; Value = "$Value" }
}

Write-Log ('Active Directory discovery script version {0} started on {1} as {2}' -f $ScriptVersion, $env:COMPUTERNAME, $env:USERNAME)
Write-Log ('Output folder: {0}' -f $OutputPath)

# Warn (do not stop) if the window is not elevated. Some sections need it.
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Log 'This PowerShell window is not elevated (Run as administrator). The audit policy and share sections may be skipped.' 'SKIPPED'
    }
}
catch {
    Write-Log 'Could not check whether this window is elevated.' 'SKIPPED'
}

# ---------------------------------------------------------------------------
# ACTIVE DIRECTORY SECTIONS (skipped with -SharesOnly)
# ---------------------------------------------------------------------------
$adReady = $false
if (-not $SharesOnly) {
    try {
        Import-Module ActiveDirectory
        $script:Domain = Get-ADDomain
        $script:Forest = Get-ADForest
        $adReady = $true
    }
    catch {
        Write-Log ('The ActiveDirectory module could not be loaded or the domain could not be read: {0}. Run this script on a domain controller. All Active Directory sections are skipped.' -f $_.Exception.Message) 'SKIPPED'
    }
}

if ($adReady) {

    # --- 1. Domain and forest settings --------------------------------------
    Invoke-Section 'Domain and forest settings' 'Get-ADDomain, Get-ADForest, Get-ADDomainController, Get-ADTrust, Get-ADOptionalFeature, Get-ADUser krbtgt, Get-ADObject' {
        $rows = New-Object System.Collections.Generic.List[object]
        $d = $script:Domain
        $f = $script:Forest
        $rows.Add((New-InfoRow 'Domain' 'DNS name' $d.DNSRoot))
        $rows.Add((New-InfoRow 'Domain' 'NetBIOS name' $d.NetBIOSName))
        $rows.Add((New-InfoRow 'Domain' 'Domain functional level' $d.DomainMode))
        $rows.Add((New-InfoRow 'Domain' 'PDC emulator' $d.PDCEmulator))
        $rows.Add((New-InfoRow 'Domain' 'RID master' $d.RIDMaster))
        $rows.Add((New-InfoRow 'Domain' 'Infrastructure master' $d.InfrastructureMaster))
        $rows.Add((New-InfoRow 'Forest' 'Forest name' $f.Name))
        $rows.Add((New-InfoRow 'Forest' 'Forest functional level' $f.ForestMode))
        $rows.Add((New-InfoRow 'Forest' 'Schema master' $f.SchemaMaster))
        $rows.Add((New-InfoRow 'Forest' 'Domain naming master' $f.DomainNamingMaster))
        $rows.Add((New-InfoRow 'Forest' 'Domains in forest' (Join-Values $f.Domains)))

        # Is the AD Recycle Bin turned on?
        try {
            $recycleBin = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'"
            $recycleOn = (@($recycleBin | ForEach-Object { $_.EnabledScopes } | Where-Object { $_ }).Count -gt 0)
            $rows.Add((New-InfoRow 'Forest' 'AD Recycle Bin enabled' $recycleOn))
        }
        catch { Write-Log ('Recycle Bin status not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

        # Age of the krbtgt account password (the date only, never the password).
        try {
            $krbtgt = Get-ADUser -Identity 'krbtgt' -Properties PasswordLastSet
            $rows.Add((New-InfoRow 'Domain' 'krbtgt password last set' $krbtgt.PasswordLastSet))
            $rows.Add((New-InfoRow 'Domain' 'krbtgt password age (days)' (Get-DaysSince $krbtgt.PasswordLastSet)))
        }
        catch { Write-Log ('krbtgt password age not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

        # How many computers an ordinary user may join to the domain.
        try {
            $domainObject = Get-ADObject -Identity $d.DistinguishedName -Properties 'ms-DS-MachineAccountQuota'
            $rows.Add((New-InfoRow 'Domain' 'Machine account quota' $domainObject.'ms-DS-MachineAccountQuota'))
        }
        catch { Write-Log ('Machine account quota not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

        # Domain controllers.
        $dcs = Get-ADDomainController -Filter *
        foreach ($dc in @($dcs)) {
            $detail = 'OS={0} {1}; Site={2}; GlobalCatalog={3}; ReadOnly={4}; IP={5}; Roles={6}' -f `
                $dc.OperatingSystem, $dc.OperatingSystemVersion, $dc.Site, $dc.IsGlobalCatalog, $dc.IsReadOnly, $dc.IPv4Address, (Join-Values $dc.OperationMasterRoles)
            $rows.Add((New-InfoRow 'Domain controller' $dc.HostName $detail))
        }

        # Trusts with other domains.
        try {
            $trusts = Get-ADTrust -Filter *
            foreach ($t in @($trusts)) {
                $detail = 'Direction={0}; Type={1}; ForestTransitive={2}; SelectiveAuthentication={3}; SIDFilteringQuarantined={4}' -f `
                    $t.Direction, $t.TrustType, $t.ForestTransitive, $t.SelectiveAuthentication, $t.SIDFilteringQuarantined
                $rows.Add((New-InfoRow 'Trust' $t.Name $detail))
            }
            if (@($trusts).Count -eq 0) { $rows.Add((New-InfoRow 'Trust' '(none)' '')) }
        }
        catch { Write-Log ('Trusts not read: {0}' -f $_.Exception.Message) 'SKIPPED' }

        Save-Csv $rows 'ad_domain_info.csv'
    }

    # --- 2. Password policies -----------------------------------------------
    Invoke-Section 'Password policies' 'Get-ADDefaultDomainPasswordPolicy, Get-ADFineGrainedPasswordPolicy' {
        $rows = New-Object System.Collections.Generic.List[object]
        $p = Get-ADDefaultDomainPasswordPolicy
        $rows.Add([pscustomobject]@{
            PolicyType                  = 'Default domain policy'
            Name                        = $script:Domain.DNSRoot
            Precedence                  = ''
            MinPasswordLength           = $p.MinPasswordLength
            ComplexityEnabled           = $p.ComplexityEnabled
            PasswordHistoryCount        = $p.PasswordHistoryCount
            MaxPasswordAgeDays          = $p.MaxPasswordAge.TotalDays
            MinPasswordAgeDays          = $p.MinPasswordAge.TotalDays
            LockoutThreshold            = $p.LockoutThreshold
            LockoutDurationMinutes      = $p.LockoutDuration.TotalMinutes
            LockoutObservationMinutes   = $p.LockoutObservationWindow.TotalMinutes
            ReversibleEncryptionEnabled = $p.ReversibleEncryptionEnabled
            AppliesTo                   = 'All accounts without a fine-grained policy'
        })
        try {
            $fine = Get-ADFineGrainedPasswordPolicy -Filter *
            foreach ($fp in @($fine)) {
                $rows.Add([pscustomobject]@{
                    PolicyType                  = 'Fine-grained policy'
                    Name                        = $fp.Name
                    Precedence                  = $fp.Precedence
                    MinPasswordLength           = $fp.MinPasswordLength
                    ComplexityEnabled           = $fp.ComplexityEnabled
                    PasswordHistoryCount        = $fp.PasswordHistoryCount
                    MaxPasswordAgeDays          = $fp.MaxPasswordAge.TotalDays
                    MinPasswordAgeDays          = $fp.MinPasswordAge.TotalDays
                    LockoutThreshold            = $fp.LockoutThreshold
                    LockoutDurationMinutes      = $fp.LockoutDuration.TotalMinutes
                    LockoutObservationMinutes   = $fp.LockoutObservationWindow.TotalMinutes
                    ReversibleEncryptionEnabled = $fp.ReversibleEncryptionEnabled
                    AppliesTo                   = (Join-Values $fp.AppliesTo)
                })
            }
        }
        catch { Write-Log ('Fine-grained password policies not read: {0}' -f $_.Exception.Message) 'SKIPPED' }
        Save-Csv $rows 'ad_password_policy.csv'
    }

    # --- 3. User accounts ---------------------------------------------------
    Invoke-Section 'User accounts' 'Get-ADUser -Filter *' {
        $userProperties = @(
            'DisplayName', 'UserPrincipalName', 'Enabled', 'LastLogonDate', 'PasswordLastSet',
            'PasswordNeverExpires', 'PasswordNotRequired', 'PasswordExpired', 'CannotChangePassword',
            'AllowReversiblePasswordEncryption', 'UseDESKeyOnly', 'DoesNotRequirePreAuth',
            'TrustedForDelegation', 'TrustedToAuthForDelegation', 'adminCount', 'LockedOut',
            'AccountExpirationDate', 'whenCreated', 'Description', 'Title', 'Department', 'mail',
            'ServicePrincipalNames', 'SIDHistory'
        )
        $users = Get-ADUser -Filter * -Properties $userProperties
        $rows = foreach ($u in @($users)) {
            # The OU is the distinguished name without its first part.
            $ou = ($u.DistinguishedName -split '(?<!\\),', 2)[1]
            [pscustomobject]@{
                SamAccountName             = $u.SamAccountName
                UserPrincipalName          = $u.UserPrincipalName
                DisplayName                = $u.DisplayName
                Enabled                    = $u.Enabled
                LastLogonDate              = $u.LastLogonDate
                DaysSinceLastLogon         = (Get-DaysSince $u.LastLogonDate)
                PasswordLastSet            = $u.PasswordLastSet
                PasswordAgeDays            = (Get-DaysSince $u.PasswordLastSet)
                PasswordNeverExpires       = $u.PasswordNeverExpires
                PasswordNotRequired        = $u.PasswordNotRequired
                PasswordExpired            = $u.PasswordExpired
                CannotChangePassword       = $u.CannotChangePassword
                ReversibleEncryption       = $u.AllowReversiblePasswordEncryption
                UseDESKeyOnly              = $u.UseDESKeyOnly
                KerberosPreAuthNotRequired = $u.DoesNotRequirePreAuth
                TrustedForDelegation       = $u.TrustedForDelegation
                TrustedToAuthForDelegation = $u.TrustedToAuthForDelegation
                AdminCount                 = $u.adminCount
                LockedOut                  = $u.LockedOut
                AccountExpirationDate      = $u.AccountExpirationDate
                WhenCreated                = $u.whenCreated
                Description                = $u.Description
                Title                      = $u.Title
                Department                 = $u.Department
                Mail                       = $u.mail
                ServicePrincipalNames      = (Join-Values $u.ServicePrincipalNames)
                HasSidHistory              = (@($u.SIDHistory | Where-Object { $_ }).Count -gt 0)
                OU                         = $ou
                DistinguishedName          = $u.DistinguishedName
            }
        }
        Save-Csv $rows 'ad_users.csv'
    }

    # --- 4. Privileged group membership -------------------------------------
    Invoke-Section 'Privileged groups' 'Get-ADGroup, Get-ADObject (nested and primaryGroupID membership search)' {
        $domainServer = $script:Domain.DNSRoot
        $domainSid = $script:Domain.DomainSID.Value
        $rootServer = $script:Forest.RootDomain
        $rootSid = $domainSid
        if ($rootServer -ne $domainServer) {
            try { $rootSid = (Get-ADDomain -Server $rootServer).DomainSID.Value }
            catch { Write-Log ('Forest root domain not reachable; Enterprise Admins and Schema Admins may be skipped: {0}' -f $_.Exception.Message) 'SKIPPED' }
        }

        # Groups are looked up by their well-known ID so renamed groups are still found.
        $targets = @(
            @{ Label = 'Domain Admins';                Id = "$domainSid-512"; Server = $domainServer },
            @{ Label = 'Enterprise Admins';            Id = "$rootSid-519";   Server = $rootServer },
            @{ Label = 'Schema Admins';                Id = "$rootSid-518";   Server = $rootServer },
            @{ Label = 'Administrators (built-in)';    Id = 'S-1-5-32-544';   Server = $domainServer },
            @{ Label = 'Account Operators';            Id = 'S-1-5-32-548';   Server = $domainServer },
            @{ Label = 'Server Operators';             Id = 'S-1-5-32-549';   Server = $domainServer },
            @{ Label = 'Print Operators';              Id = 'S-1-5-32-550';   Server = $domainServer },
            @{ Label = 'Backup Operators';             Id = 'S-1-5-32-551';   Server = $domainServer },
            @{ Label = 'Group Policy Creator Owners';  Id = "$domainSid-520"; Server = $domainServer },
            @{ Label = 'Protected Users';              Id = "$domainSid-525"; Server = $domainServer },
            @{ Label = 'DnsAdmins';                    Id = 'DnsAdmins';      Server = $domainServer }
        )

        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($t in $targets) {
            try {
                $group = Get-ADGroup -Identity $t.Id -Server $t.Server -Properties primaryGroupToken
            }
            catch {
                Write-Log ('Group {0} not found: {1}' -f $t.Label, $_.Exception.Message) 'SKIPPED'
                continue
            }
            # Escape characters that have a special meaning in an LDAP search.
            $dnForFilter = $group.DistinguishedName.Replace('\', '\5c').Replace('(', '\28').Replace(')', '\29').Replace('*', '\2a')
            # Return direct, nested, and primaryGroupID members (catches primary-group persistence).
            if ($null -ne $group.primaryGroupToken) {
                $ldapFilter = "(|(memberOf:1.2.840.113556.1.4.1941:=$dnForFilter)(primaryGroupID=$($group.primaryGroupToken)))"
            }
            else {
                $ldapFilter = "(memberOf:1.2.840.113556.1.4.1941:=$dnForFilter)"
            }
            $members = Get-ADObject -Server $t.Server -LDAPFilter $ldapFilter `
                -Properties sAMAccountName, displayName, objectClass, userAccountControl, memberOf, primaryGroupID
            if (@($members).Count -eq 0) {
                $rows.Add([pscustomobject]@{
                    Group = $t.Label; GroupActualName = $group.Name; MemberSamAccountName = ''; MemberDisplayName = '(no members)'
                    MemberType = ''; MemberEnabled = ''; DirectMember = ''; ViaPrimaryGroup = ''; MemberDistinguishedName = ''
                })
                continue
            }
            foreach ($m in @($members)) {
                $enabled = ''
                if ($null -ne $m.userAccountControl) { $enabled = -not [bool]($m.userAccountControl -band 2) }
                $isPrimary = ($null -ne $group.primaryGroupToken) -and ($m.primaryGroupID -eq $group.primaryGroupToken)
                $rows.Add([pscustomobject]@{
                    Group                   = $t.Label
                    GroupActualName         = $group.Name
                    MemberSamAccountName    = $m.sAMAccountName
                    MemberDisplayName       = $m.displayName
                    MemberType              = $m.objectClass
                    MemberEnabled           = $enabled
                    DirectMember            = ($isPrimary -or (@($m.memberOf) -contains $group.DistinguishedName))
                    ViaPrimaryGroup         = $isPrimary
                    MemberDistinguishedName = $m.DistinguishedName
                })
            }
        }
        Save-Csv $rows 'ad_privileged_groups.csv'
    }

    # --- 5. Computer accounts -----------------------------------------------
    Invoke-Section 'Computer accounts' 'Get-ADRootDSE, Get-ADObject (schema check), Get-ADComputer -Filter *' {
        # Check whether LAPS attributes exist in this domain before asking for them.
        # Only the password EXPIRY DATE is read. The LAPS password is never requested.
        $schemaNC = (Get-ADRootDSE).schemaNamingContext
        $hasLegacyLaps = [bool](Get-ADObject -SearchBase $schemaNC -LDAPFilter '(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime)')
        $hasWindowsLaps = [bool](Get-ADObject -SearchBase $schemaNC -LDAPFilter '(lDAPDisplayName=msLAPS-PasswordExpirationTime)')

        $computerProperties = @(
            'DNSHostName', 'Enabled', 'OperatingSystem', 'OperatingSystemVersion', 'LastLogonDate',
            'PasswordLastSet', 'whenCreated', 'Description', 'TrustedForDelegation'
        )
        if ($hasLegacyLaps) { $computerProperties += 'ms-Mcs-AdmPwdExpirationTime' }
        if ($hasWindowsLaps) { $computerProperties += 'msLAPS-PasswordExpirationTime' }

        $computers = Get-ADComputer -Filter * -Properties $computerProperties
        $rows = foreach ($c in @($computers)) {
            $lapsType = 'None'
            $lapsExpiry = ''
            $legacyValue = $null
            $windowsValue = $null
            if ($hasLegacyLaps) { $legacyValue = $c.'ms-Mcs-AdmPwdExpirationTime' }
            if ($hasWindowsLaps) { $windowsValue = $c.'msLAPS-PasswordExpirationTime' }
            if ($windowsValue) {
                $lapsType = 'Windows LAPS'
                try { $lapsExpiry = [datetime]::FromFileTimeUtc([int64]$windowsValue) } catch { $lapsExpiry = "$windowsValue" }
            }
            elseif ($legacyValue) {
                $lapsType = 'Legacy LAPS'
                try { $lapsExpiry = [datetime]::FromFileTimeUtc([int64]$legacyValue) } catch { $lapsExpiry = "$legacyValue" }
            }
            [pscustomobject]@{
                Name                   = $c.Name
                DNSHostName            = $c.DNSHostName
                Enabled                = $c.Enabled
                OperatingSystem        = $c.OperatingSystem
                OperatingSystemVersion = $c.OperatingSystemVersion
                LastLogonDate          = $c.LastLogonDate
                DaysSinceLastLogon     = (Get-DaysSince $c.LastLogonDate)
                PasswordLastSet        = $c.PasswordLastSet
                WhenCreated            = $c.whenCreated
                Description            = $c.Description
                TrustedForDelegation   = $c.TrustedForDelegation
                LapsType               = $lapsType
                LapsPasswordExpiryUtc  = $lapsExpiry
                OU                     = (($c.DistinguishedName -split '(?<!\\),', 2)[1])
            }
        }
        Save-Csv $rows 'ad_computers.csv'
        Write-Log ('LAPS schema present: legacy={0}, Windows LAPS={1}' -f $hasLegacyLaps, $hasWindowsLaps)
    }

    # --- 6. Entra Connect (Azure AD sync) accounts --------------------------
    Invoke-Section 'Directory sync accounts' 'Get-ADUser, Get-ADComputer' {
        $rows = New-Object System.Collections.Generic.List[object]
        $syncUsers = Get-ADUser -Filter "SamAccountName -like 'MSOL_*' -or SamAccountName -like 'AAD_*' -or SamAccountName -like 'ADSync*' -or SamAccountName -like 'provAgentgMSA*'" `
            -Properties PasswordLastSet, LastLogonDate, Description, whenCreated, Enabled
        foreach ($s in @($syncUsers)) {
            $rows.Add([pscustomobject]@{
                AccountType = 'Sync service account'; Name = $s.SamAccountName; Enabled = $s.Enabled
                PasswordLastSet = $s.PasswordLastSet; PasswordAgeDays = (Get-DaysSince $s.PasswordLastSet)
                LastLogonDate = $s.LastLogonDate; WhenCreated = $s.whenCreated; Description = $s.Description
            })
        }
        # The Seamless Single Sign-On computer account. Microsoft recommends rolling its key every 30 days.
        $sso = Get-ADComputer -Filter "Name -eq 'AZUREADSSOACC'" -Properties PasswordLastSet, LastLogonDate, Description, whenCreated, Enabled
        foreach ($s in @($sso)) {
            $rows.Add([pscustomobject]@{
                AccountType = 'Seamless SSO computer account'; Name = $s.Name; Enabled = $s.Enabled
                PasswordLastSet = $s.PasswordLastSet; PasswordAgeDays = (Get-DaysSince $s.PasswordLastSet)
                LastLogonDate = $s.LastLogonDate; WhenCreated = $s.whenCreated; Description = $s.Description
            })
        }
        if ($rows.Count -eq 0) {
            $rows.Add([pscustomobject]@{
                AccountType = '(no directory sync accounts found)'; Name = ''; Enabled = ''
                PasswordLastSet = ''; PasswordAgeDays = ''; LastLogonDate = ''; WhenCreated = ''; Description = ''
            })
        }
        Save-Csv $rows 'ad_sync_accounts.csv'
    }

    # --- 7. Group Policy ----------------------------------------------------
    if ($SkipGpo) {
        Write-Log 'Group Policy report skipped because -SkipGpo was used.' 'SKIPPED'
    }
    else {
        Invoke-Section 'Group Policy' 'Get-GPO -All, Get-GPOReport' {
            Import-Module GroupPolicy
            $gpos = Get-GPO -All
            # One HTML report with the settings of every GPO.
            $htmlPath = Join-Path $OutputPath 'ad_gpo_report.html'
            Get-GPOReport -All -ReportType Html -Path $htmlPath
            Write-Log 'Wrote ad_gpo_report.html'

            # Where each GPO is linked.
            $rows = New-Object System.Collections.Generic.List[object]
            foreach ($g in @($gpos)) {
                $links = @()
                try {
                    [xml]$report = Get-GPOReport -Guid $g.Id -ReportType Xml
                    $links = @($report.GPO.LinksTo | Where-Object { $_ })
                }
                catch { Write-Log ('Links for GPO {0} not read: {1}' -f $g.DisplayName, $_.Exception.Message) 'SKIPPED' }
                if ($links.Count -eq 0) {
                    $rows.Add([pscustomobject]@{
                        GpoName = $g.DisplayName; GpoId = $g.Id; GpoStatus = $g.GpoStatus; Created = $g.CreationTime
                        Modified = $g.ModificationTime; LinkedTo = '(not linked)'; LinkEnabled = ''; Enforced = ''
                    })
                }
                foreach ($l in $links) {
                    $rows.Add([pscustomobject]@{
                        GpoName = $g.DisplayName; GpoId = $g.Id; GpoStatus = $g.GpoStatus; Created = $g.CreationTime
                        Modified = $g.ModificationTime; LinkedTo = $l.SOMPath; LinkEnabled = $l.Enabled; Enforced = $l.NoOverride
                    })
                }
            }
            Save-Csv $rows 'ad_gpo_links.csv'
        }
    }

    # --- 8. Domain controller audit policy ----------------------------------
    Invoke-Section 'Audit policy' 'auditpol.exe /get /category:*' {
        $auditPath = Join-Path $OutputPath 'ad_dc_audit_policy.txt'
        $auditpol = Join-Path $env:SystemRoot 'System32\auditpol.exe'
        $auditOutput = & $auditpol /get /category:* 2>&1
        if ($LASTEXITCODE -ne 0) { throw ('auditpol.exe returned exit code {0}. It needs an elevated window. Output: {1}' -f $LASTEXITCODE, ($auditOutput -join ' ')) }
        $auditOutput | Out-File -FilePath $auditPath -Encoding UTF8
        Write-Log 'Wrote ad_dc_audit_policy.txt'
    }
}

# ---------------------------------------------------------------------------
# 9. FILE SHARES (share permissions and top-level folder permissions only)
# ---------------------------------------------------------------------------
$shareServers = @($Servers | Where-Object { $_ })
if ($shareServers.Count -eq 0) {
    $shareServers = @($env:COMPUTERNAME)
    Write-Log 'No -Servers given, so shares are collected from this computer only.'
}

$localNames = @($env:COMPUTERNAME, 'localhost', '.')
try {
    $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
    if ($fqdn) { $localNames += $fqdn }
}
catch { }

# Windows sometimes stores "generic" permissions as numbers. These are their meanings.
$genericRights = @{
    '268435456'   = 'FullControl (GenericAll)'
    '-536805376'  = 'Modify, Synchronize (GenericRead+Write+Execute+Delete)'
    '-1610612736' = 'ReadAndExecute, Synchronize (GenericRead+Execute)'
    '-2147483648' = 'Read (GenericRead)'
    '1073741824'  = 'Write (GenericWrite)'
    '536870912'   = 'Execute (GenericExecute)'
}

$shareRows = New-Object System.Collections.Generic.List[object]
$ntfsRows = New-Object System.Collections.Generic.List[object]

foreach ($server in $shareServers) {
    Invoke-Section ('Shares on {0}' -f $server) 'Get-SmbShare, Get-SmbShareAccess, Get-Acl (top-level folder only)' {
        $isLocal = ($localNames -contains $server)
        $session = $null
        try {
            if ($isLocal) {
                $shares = Get-SmbShare
            }
            else {
                # A remote management session to the file server. Read-only use.
                try { $session = New-CimSession -ComputerName $server }
                catch { throw ('could not connect to {0} remotely ({1}). Copy this script to {0} and run it there with -SharesOnly.' -f $server, $_.Exception.Message) }
                $shares = Get-SmbShare -CimSession $session
            }

            foreach ($s in @($shares)) {
                # Share-level permissions.
                $access = @()
                try {
                    if ($isLocal) { $access = @(Get-SmbShareAccess -Name $s.Name) }
                    else { $access = @(Get-SmbShareAccess -Name $s.Name -CimSession $session) }
                }
                catch { Write-Log ('Share permissions for \\{0}\{1} not read: {2}' -f $server, $s.Name, $_.Exception.Message) 'SKIPPED' }

                if ($access.Count -eq 0) {
                    $shareRows.Add([pscustomobject]@{
                        Server = $server; Share = $s.Name; Path = $s.Path; Description = $s.Description
                        ShareType = "$($s.ShareType)"; AdminShare = $s.Special
                        Account = ''; AccessType = ''; AccessRight = ''
                    })
                }
                foreach ($a in $access) {
                    $shareRows.Add([pscustomobject]@{
                        Server = $server; Share = $s.Name; Path = $s.Path; Description = $s.Description
                        ShareType = "$($s.ShareType)"; AdminShare = $s.Special
                        Account = $a.AccountName; AccessType = "$($a.AccessControlType)"; AccessRight = "$($a.AccessRight)"
                    })
                }

                # NTFS permissions on the top-level folder of the share only.
                # Admin shares (C$, ADMIN$, IPC$) and printers are not examined.
                if ($s.Special -or ("$($s.ShareType)" -ne 'FileSystemDirectory')) { continue }
                $unc = '\\{0}\{1}' -f $server, $s.Name
                $aclTarget = $(if ($isLocal -and $s.Path) { $s.Path } else { $unc })
                try {
                    $acl = Get-Acl -LiteralPath $aclTarget
                    foreach ($ace in @($acl.Access)) {
                        $rights = "$($ace.FileSystemRights)"
                        if ($genericRights.ContainsKey($rights)) { $rights = $genericRights[$rights] }
                        $ntfsRows.Add([pscustomobject]@{
                            Server     = $server
                            Share      = $s.Name
                            UncPath    = $unc
                            Owner      = $acl.Owner
                            Identity   = "$($ace.IdentityReference)"
                            Rights     = $rights
                            AccessType = "$($ace.AccessControlType)"
                            Inherited  = $ace.IsInherited
                            AppliesTo  = ('Inheritance={0}; Propagation={1}' -f $ace.InheritanceFlags, $ace.PropagationFlags)
                        })
                    }
                }
                catch { Write-Log ('Folder permissions for {0} not read: {1}' -f $aclTarget, $_.Exception.Message) 'SKIPPED' }
            }
        }
        finally {
            if ($session) { Remove-CimSession -CimSession $session }
        }
    }
}
Save-Csv $shareRows 'ad_shares.csv'
Save-Csv $ntfsRows 'ad_share_ntfs.csv'

# ---------------------------------------------------------------------------
# Finish
# ---------------------------------------------------------------------------
Write-Log 'Finished. Nothing has been sent anywhere.'
Write-Host ''
Write-Host 'Results folder:' -ForegroundColor Green
Write-Host ('  {0}' -f $OutputPath)
Write-Host 'Please review the files in that folder, then send the whole folder to your assessor using the secure link they gave you.'
Write-Host 'Lines marked SKIPPED in run_log.txt show anything that could not be collected.'
