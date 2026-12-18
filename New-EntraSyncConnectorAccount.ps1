# -----------------------------------------------------------------------------
# HELP AND USAGE
# .SYNOPSIS
#     Creates a Microsoft Entra Connect Sync AD DS connector account in the current domain
#     and grants the permissions needed for the selected sync features.
#
# .DESCRIPTION
#     Run once in each domain that Entra Connect Sync will read from, signed in as an
#     administrator of THAT domain, on a domain-joined machine in THAT domain with RSAT AD DS
#     tools installed. Enterprise Admin is not required.
#
#     The script:
#       1. Creates a standard (non-privileged) user account in the OU you choose.
#       2. Asks which Entra Connect features the account needs permissions for.
#       3. Applies those permissions to this domain only, using Microsoft's ADSyncConfig module
#          (scoped to this domain's root with -ADobjectDN, so other domains in the forest are not touched).
#          Password hash sync permissions are granted on this domain's root with dsacls.
#       4. Optionally locks down the account's own ACL (Set-ADSyncRestrictedPermissions).
#       5. Writes a log file (no passwords) next to the script.
#
#     Basic read permissions are always applied. They also cover directory extension attribute
#     sync, which has no cmdlet of its own because sync only reads those attributes.
#
#     Reference:
#     https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-configure-ad-ds-connector-account
#
# .PARAMETER AccountName
#     sAMAccountName for the connector account (max 20 characters). Prompted if not supplied.
#
# .PARAMETER TargetOU
#     Distinguished name of the OU or container where the account is created. Prompted if not supplied.
#
# .PARAMETER Features
#     Features to grant permissions for. Prompted with a menu if not supplied.
#     Valid values: ConsistencyGuid, PasswordHashSync, PasswordWriteback, GroupWriteback,
#                   ExchangeHybrid, ExchangeMailPublicFolders
#
# .PARAMETER ModulePath
#     Path to ADSyncConfig.psm1. Defaults to the same folder as this script. Copy it from the
#     Entra Connect server: C:\Program Files\Microsoft Azure Active Directory Connect\AdSyncConfig\ADSyncConfig.psm1
#
# .EXAMPLE
#     .\New-EntraSyncConnectorAccount.ps1
#     Fully interactive.
#
# .EXAMPLE
#     .\New-EntraSyncConnectorAccount.ps1 -AccountName svc-EntraSync -TargetOU "OU=Service Accounts,DC=contoso,DC=com" -Features ConsistencyGuid,PasswordHashSync,PasswordWriteback -WhatIf
#     Shows what would happen without changing anything.

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$AccountName,

    [string]$TargetOU,

    [string[]]$Features,

    [string]$ModulePath = (Join-Path -Path $PSScriptRoot -ChildPath 'ADSyncConfig.psm1')
)

#Requires -Version 5.1
#Requires -Modules ActiveDirectory
# New-EntraSyncConnectorAccount.ps1 - version 1.7 (log also written with -WhatIf; domain\user credential prompt; fix blank-name error; name confirmation; OU search by name; param block first; help notes at the end of the file)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
$script:LogLines = New-Object System.Collections.Generic.List[string]

function Write-Step {
    param([string]$Message, [ValidateSet('Info', 'OK', 'Warn', 'Error')][string]$Level = 'Info')
    $colour = @{ Info = 'Cyan'; OK = 'Green'; Warn = 'Yellow'; Error = 'Red' }[$Level]
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level.ToUpper(), $Message
    $script:LogLines.Add($line)
    Write-Host $line -ForegroundColor $colour
}

function Read-YesNo {
    param([string]$Prompt, [bool]$Default = $true)
    $suffix = if ($Default) { '[Y/n]' } else { '[y/N]' }
    while ($true) {
        $answer = (Read-Host "$Prompt $suffix").Trim()
        if ($answer -eq '') { return $Default }
        if ($answer -match '^(y|yes)$') { return $true }
        if ($answer -match '^(n|no)$') { return $false }
        Write-Host 'Please answer Y or N.' -ForegroundColor Yellow
    }
}

function New-RandomPassword {
    param([int]$Length = 24)
    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'.ToCharArray()
    $lower = 'abcdefghijkmnopqrstuvwxyz'.ToCharArray()
    $digit = '23456789'.ToCharArray()
    $symbol = '!#$%&*+-=?@^_'.ToCharArray()
    $all = $upper + $lower + $digit + $symbol
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $pick = {
        param($set)
        $bytes = New-Object byte[] 4
        $rng.GetBytes($bytes)
        $set[[BitConverter]::ToUInt32($bytes, 0) % $set.Length]
    }
    # Guarantee one of each character class, then fill and shuffle.
    $chars = New-Object System.Collections.Generic.List[char]
    $chars.Add((& $pick $upper)); $chars.Add((& $pick $lower)); $chars.Add((& $pick $digit)); $chars.Add((& $pick $symbol))
    while ($chars.Count -lt $Length) { $chars.Add((& $pick $all)) }
    $shuffled = $chars | Sort-Object { $b = New-Object byte[] 4; $rng.GetBytes($b); [BitConverter]::ToUInt32($b, 0) }
    $rng.Dispose()
    -join $shuffled
}

$FeatureCatalogue = [ordered]@{
    '1' = @{ Key = 'ConsistencyGuid';           Label = 'ms-DS-ConsistencyGuid as source anchor';            Cmdlet = 'Set-ADSyncMsDsConsistencyGuidPermissions' }
    '2' = @{ Key = 'PasswordHashSync';          Label = 'Password hash synchronisation';                     Cmdlet = $null }  # dsacls on this domain root
    '3' = @{ Key = 'PasswordWriteback';         Label = 'Password writeback';                                Cmdlet = 'Set-ADSyncPasswordWritebackPermissions' }
    '4' = @{ Key = 'GroupWriteback';            Label = 'Group writeback (Microsoft 365 groups)';            Cmdlet = 'Set-ADSyncUnifiedGroupWritebackPermissions' }
    '5' = @{ Key = 'ExchangeHybrid';            Label = 'Exchange hybrid deployment';                        Cmdlet = 'Set-ADSyncExchangeHybridPermissions' }
    '6' = @{ Key = 'ExchangeMailPublicFolders'; Label = 'Exchange mail public folders';                      Cmdlet = 'Set-ADSyncExchangeMailPublicFolderPermissions' }
}

# Validate -Features here rather than with a parameter attribute, because the script reassigns
# $Features (and $AccountName) from the prompts and attributes would re-validate every assignment.
$validFeatureKeys = @($FeatureCatalogue.Values | ForEach-Object { $_.Key })
if ($Features) {
    $badFeatures = @($Features | Where-Object { $_ -notin $validFeatureKeys })
    if ($badFeatures.Count -gt 0) {
        Write-Host "Unknown feature(s): $($badFeatures -join ', '). Valid values: $($validFeatureKeys -join ', ')" -ForegroundColor Red
        return
    }
}

$results = [ordered]@{}
$generatedPassword = $null

try {
    Write-Host ''
    Write-Host '=== Microsoft Entra Connect Sync: AD DS connector account setup ===' -ForegroundColor White
    if ($WhatIfPreference) { Write-Step 'Running with -WhatIf: no changes will be made.' 'Warn' }

    # -----------------------------------------------------------------------
    # 1. Prerequisites and domain context
    # -----------------------------------------------------------------------
    Import-Module ActiveDirectory -ErrorAction Stop

    if (-not (Test-Path -LiteralPath $ModulePath)) {
        throw "ADSyncConfig.psm1 not found at '$ModulePath'. Copy it from the Entra Connect server (C:\Program Files\Microsoft Azure Active Directory Connect\AdSyncConfig\ADSyncConfig.psm1) into the script folder, or pass -ModulePath."
    }
    Import-Module -Name $ModulePath -Force -ErrorAction Stop -WarningAction SilentlyContinue
    Write-Step "Loaded ADSyncConfig module from $ModulePath" 'OK'

    if (-not (Get-Command dsacls.exe -ErrorAction SilentlyContinue)) {
        throw 'dsacls.exe was not found. Install RSAT AD DS tools (Install-WindowsFeature RSAT-AD-Tools, or the RSAT optional feature on Windows clients).'
    }

    $domain = Get-ADDomain -Current LoggedOnUser
    $computerDomain = (Get-CimInstance -ClassName Win32_ComputerSystem).Domain
    if ($computerDomain -ne $domain.DNSRoot) {
        throw "This computer is in '$computerDomain' but you are signed in to '$($domain.DNSRoot)'. Run the script on a machine joined to the domain you are configuring."
    }
    $dc = [string](Get-ADDomainController -Discover -DomainName $domain.DNSRoot -Writable -ErrorAction Stop).HostName
    $domainDN = $domain.DistinguishedName

    Write-Step "Domain: $($domain.DNSRoot) ($($domain.NetBIOSName)), forest: $($domain.Forest)"
    Write-Step "Using writable DC: $dc"
    if (-not (Read-YesNo "Configure the connector account in domain '$($domain.DNSRoot)'?")) { throw 'Cancelled by user.' }

    # -----------------------------------------------------------------------
    # 2. Account name
    # -----------------------------------------------------------------------
    $samPattern = '^[^"/\\\[\]:;|=,+*?<>@\s]{3,20}$'
    $nameConfirmed = $false
    while (-not $nameConfirmed) {
        if ($AccountName -and $AccountName -match $samPattern -and $AccountName -notmatch '^(y|yes|n|no)$') {
            $nameConfirmed = Read-YesNo "Use '$AccountName' as the connector account name?"
            if ($nameConfirmed) { break }
            $AccountName = $null
        }
        elseif ($AccountName) {
            Write-Host "'$AccountName' isn't a valid name: use 3 to 20 characters, no spaces or "" / \ [ ] : ; | = , + * ? < > @" -ForegroundColor Yellow
            $AccountName = $null
        }
        $AccountName = (Read-Host 'Type a name for the connector account, or press Enter to use svc-EntraSync').Trim()
        if ($AccountName -eq '') { $AccountName = 'svc-EntraSync' }
    }
    Write-Step "Connector account name: $AccountName"

    $existing = Get-ADUser -Filter "sAMAccountName -eq '$AccountName'" -Server $dc -Properties MemberOf, AdminCount
    $createAccount = $true
    if ($existing) {
        Write-Step "An account named '$AccountName' already exists: $($existing.DistinguishedName)" 'Warn'
        if ($existing.AdminCount -eq 1 -or $existing.MemberOf.Count -gt 0) {
            Write-Step 'The existing account is a member of groups or is protected (adminCount=1). Check it is not privileged before continuing.' 'Warn'
        }
        if (-not (Read-YesNo 'Use the existing account and only (re)apply permissions?' $false)) { throw 'Cancelled: choose a different account name.' }
        $createAccount = $false
        $userDN = $existing.DistinguishedName
    }

    # -----------------------------------------------------------------------
    # 3. Target OU
    # -----------------------------------------------------------------------
    if ($createAccount) {
        while ($true) {
            if (-not $TargetOU) {
                $TargetOU = (Read-Host "OU for the account: type part of its name to search (e.g. Service), or its full DN (e.g. OU=Service Accounts,$domainDN)").Trim()
            }
            if ($TargetOU -eq '') { continue }

            if ($TargetOU -notmatch '=') {
                # A name, not a DN: search OUs and containers in this domain and let the user pick one.
                $escaped = $TargetOU -replace '\\', '\5c' -replace '\(', '\28' -replace '\)', '\29' -replace '\*', '\2a'
                $found = @(Get-ADObject -Server $dc -SearchBase $domainDN -SearchScope Subtree `
                        -LDAPFilter "(&(|(objectClass=organizationalUnit)(objectClass=container))(name=*$escaped*))" |
                    Where-Object { $_.DistinguishedName -notmatch '(^|,)CN=(System|Program Data|Microsoft Exchange System Objects|ForeignSecurityPrincipals|Builtin)(,|$)' } |
                    Sort-Object DistinguishedName | Select-Object -First 30)
                if ($found.Count -eq 0) {
                    Write-Host "No OU or container in $($domain.DNSRoot) has a name containing '$TargetOU'. Try again." -ForegroundColor Yellow
                    $TargetOU = $null
                    continue
                }
                for ($n = 0; $n -lt $found.Count; $n++) { Write-Host ("  {0,2}. {1}" -f ($n + 1), $found[$n].DistinguishedName) }
                if ($found.Count -eq 30) { Write-Host '  (first 30 matches shown; type more of the name to narrow it down)' -ForegroundColor Yellow }
                $pick = (Read-Host 'Enter the number of the OU to use, or press Enter to search again').Trim()
                if ($pick -match '^\d+$' -and [int]$pick -ge 1 -and [int]$pick -le $found.Count) {
                    $TargetOU = $found[[int]$pick - 1].DistinguishedName
                }
                else {
                    $TargetOU = $null
                    continue
                }
            }

            try {
                $ouObject = Get-ADObject -Identity $TargetOU -Server $dc -ErrorAction Stop
                if ($ouObject.ObjectClass -notin @('organizationalUnit', 'container')) { throw "'$TargetOU' is a $($ouObject.ObjectClass), not an OU or container." }
                if ($ouObject.DistinguishedName -notlike "*$domainDN") { throw "'$TargetOU' is not in domain $($domain.DNSRoot)." }
                $TargetOU = $ouObject.DistinguishedName
                break
            }
            catch {
                $hint = if ($TargetOU -match '^OU=Users,') { " The built-in Users folder is a container, so its DN is CN=Users,$domainDN." } else { '' }
                Write-Host "OU not valid: $($_.Exception.Message)$hint" -ForegroundColor Yellow
                $TargetOU = $null
            }
        }
        Write-Step "Account will be created in: $TargetOU"

        # -------------------------------------------------------------------
        # 4. Password and account options
        # -------------------------------------------------------------------
        $secure = Read-Host 'Password for the account (press Enter to generate a random 24-character password)' -AsSecureString
        if ($secure.Length -eq 0) {
            $generatedPassword = New-RandomPassword -Length 24
            $secure = ConvertTo-SecureString -String $generatedPassword -AsPlainText -Force
            Write-Step 'A random password was generated. It is shown once at the end and is not written to the log.'
        }
        $neverExpires = Read-YesNo 'Set the password to never expire (per your service account policy)?' $true

        # -------------------------------------------------------------------
        # 5. Create the account
        # -------------------------------------------------------------------
        $userDN = "CN=$AccountName,$TargetOU"
        $newUser = @{
            Name                  = $AccountName
            SamAccountName        = $AccountName
            UserPrincipalName     = "$AccountName@$($domain.DNSRoot)"
            DisplayName           = "Entra Connect Sync connector ($($domain.NetBIOSName))"
            Description           = "Microsoft Entra Connect Sync AD DS connector account. Created $(Get-Date -Format 'yyyy-MM-dd') by $env:USERDOMAIN\$env:USERNAME. Do not add to privileged groups."
            Path                  = $TargetOU
            AccountPassword       = $secure
            Enabled               = $true
            PasswordNeverExpires  = $neverExpires
            CannotChangePassword  = $true
            AccountNotDelegated   = $true
            Server                = $dc
        }
        $results['Create account'] = 'Not created'
        if ($PSCmdlet.ShouldProcess($userDN, 'Create connector account')) {
            New-ADUser @newUser
            Write-Step "Created account $userDN" 'OK'
            $results['Create account'] = 'OK'

            # The ADSyncConfig cmdlets query the default DC, so wait for the new account to be visible there.
            $visible = $false
            for ($i = 0; $i -lt 24 -and -not $visible; $i++) {
                try { $null = Get-ADUser -Identity $userDN -ErrorAction Stop; $visible = $true }
                catch { Start-Sleep -Seconds 5 }
            }
            if (-not $visible) {
                throw "The account was created on $dc but has not replicated to the default DC after 2 minutes. Wait for replication, then rerun the script with the same account name and choose to use the existing account."
            }
        }
        else {
            $results['Create account'] = 'Skipped (WhatIf)'
        }
    }

    # -----------------------------------------------------------------------
    # 6. Choose features
    # -----------------------------------------------------------------------
    if (-not $Features) {
        Write-Host ''
        Write-Host 'Basic read permissions are always applied (this also covers directory extension attribute sync).' -ForegroundColor White
        Write-Host 'Select the additional features this account needs permissions for:' -ForegroundColor White
        foreach ($k in $FeatureCatalogue.Keys) { Write-Host ("  {0}. {1}" -f $k, $FeatureCatalogue[$k].Label) }
        while (-not $Features) {
            $choice = (Read-Host 'Enter numbers separated by commas (e.g. 1,2,3), or press Enter for none').Trim()
            if ($choice -eq '') { $Features = @(); break }
            $picked = $choice -split '[,\s]+' | Where-Object { $_ }
            $invalid = $picked | Where-Object { -not $FeatureCatalogue.Contains($_) }
            if ($invalid) { Write-Host "Not valid: $($invalid -join ', ')" -ForegroundColor Yellow; continue }
            $Features = $picked | Select-Object -Unique | ForEach-Object { $FeatureCatalogue[$_].Key }
        }
    }
    $featureLabels = @('Basic read (incl. directory extension attributes)') + @($Features | ForEach-Object { $f = $_; ($FeatureCatalogue.Values | Where-Object { $_.Key -eq $f }).Label })
    Write-Host ''
    Write-Step "Account: $userDN"
    Write-Step "Permissions to apply on $domainDN : $($featureLabels -join '; ')"
    if (-not (Read-YesNo 'Apply these permissions now?')) { throw 'Cancelled by user before permissions were applied.' }

    # -----------------------------------------------------------------------
    # 7. Apply permissions (scoped to this domain only)
    # -----------------------------------------------------------------------
    $common = @{
        ADConnectorAccountDN = $userDN
        ADobjectDN           = $domainDN   # this domain's root only; also skips AdminSDHolder
        Confirm              = $false
        WhatIf               = [bool]$WhatIfPreference
    }

    try {
        Set-ADSyncBasicReadPermissions @common
        Write-Step 'Basic read permissions applied' 'OK'
        $results['Basic read'] = 'OK'
    }
    catch { Write-Step "Basic read permissions failed: $($_.Exception.Message)" 'Error'; $results['Basic read'] = "FAILED: $($_.Exception.Message)" }

    foreach ($feature in $Features) {
        $entry = $FeatureCatalogue.Values | Where-Object { $_.Key -eq $feature }
        try {
            if ($feature -eq 'PasswordHashSync') {
                # Set-ADSyncPasswordHashSyncPermissions always targets every domain in the forest,
                # so grant the same two rights on this domain's root directly.
                $trustee = "$($domain.NetBIOSName)\$AccountName"
                foreach ($right in 'Replicating Directory Changes', 'Replicating Directory Changes All') {
                    if ($PSCmdlet.ShouldProcess($domainDN, "Grant '$right' to $trustee")) {
                        $out = & dsacls.exe "\\$dc\$domainDN" /G "${trustee}:CA;$right" 2>&1
                        if ($LASTEXITCODE -ne 0) { throw "dsacls failed for '$right': $($out -join ' ')" }
                    }
                }
            }
            else {
                & $entry.Cmdlet @common
            }
            Write-Step "$($entry.Label) permissions applied" 'OK'
            $results[$entry.Label] = 'OK'
        }
        catch {
            Write-Step "$($entry.Label) permissions failed: $($_.Exception.Message)" 'Error'
            $results[$entry.Label] = "FAILED: $($_.Exception.Message)"
        }
    }

    # -----------------------------------------------------------------------
    # 8. Lock down the connector account's own ACL
    # -----------------------------------------------------------------------
    Write-Host ''
    if (Read-YesNo 'Restrict permissions on the connector account object itself (Microsoft recommended, uses Set-ADSyncRestrictedPermissions)?' $true) {
        Write-Host "Enter an administrator account for $($domain.DNSRoot), including the domain: $($domain.NetBIOSName)\username or username@$($domain.DNSRoot). Do not use the connector account." -ForegroundColor White
        $adminCred = Get-Credential -UserName "$($domain.NetBIOSName)\$env:USERNAME" -Message "Administrator for $($domain.NetBIOSName). Enter as $($domain.NetBIOSName)\username (not the connector account)."
        if (-not $adminCred) {
            Write-Step 'No credentials entered; restricted permissions not applied.' 'Warn'
            $results['Restrict account ACL'] = 'Not run (no credentials entered)'
        }
        else {
            if ($adminCred.UserName -notmatch '[\\@]') {
                # No domain given: assume this domain.
                $adminCred = New-Object System.Management.Automation.PSCredential("$($domain.NetBIOSName)\$($adminCred.UserName)", $adminCred.Password)
                Write-Step "No domain entered with the user name; using $($adminCred.UserName)" 'Warn'
            }
            try {
                Set-ADSyncRestrictedPermissions -ADConnectorAccountDN $userDN -Credential $adminCred -Confirm:$false -WhatIf:([bool]$WhatIfPreference)
                Write-Step 'Connector account ACL restricted' 'OK'
                $results['Restrict account ACL'] = 'OK'
            }
            catch { Write-Step "Restricting account ACL failed: $($_.Exception.Message)" 'Error'; $results['Restrict account ACL'] = "FAILED: $($_.Exception.Message)" }
        }
    }
    else { $results['Restrict account ACL'] = 'Not run' }

    # -----------------------------------------------------------------------
    # 9. Verify
    # -----------------------------------------------------------------------
    if (-not $WhatIfPreference) {
        $sid = (Get-ADUser -Identity $userDN -Server $dc).SID
        $aces = (Get-Acl -Path "AD:\$domainDN").Access | Where-Object {
            try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid } catch { $false }
        }
        Write-Step "Permission entries for the account on the domain root: $(@($aces).Count)" $(if (@($aces).Count -gt 0) { 'OK' } else { 'Warn' })
        Write-Step "Full view: Show-ADSyncADObjectPermissions -ADobjectDN '$domainDN'"
    }
}
catch {
    Write-Step $_.Exception.Message 'Error'
    $results['Script'] = "STOPPED: $($_.Exception.Message)"
}
finally {
    # -----------------------------------------------------------------------
    # 10. Summary and log (no passwords)
    # -----------------------------------------------------------------------
    Write-Host ''
    Write-Host '=== Summary ===' -ForegroundColor White
    $summary = [ordered]@{
        Domain          = if (Get-Variable domain -ErrorAction SilentlyContinue) { $domain.DNSRoot } else { '' }
        Account         = if ($AccountName -and (Get-Variable domain -ErrorAction SilentlyContinue)) { "$($domain.NetBIOSName)\$AccountName" } else { '' }
        UPN             = if ($AccountName -and (Get-Variable domain -ErrorAction SilentlyContinue)) { "$AccountName@$($domain.DNSRoot)" } else { '' }
        PlannedDN       = if (Get-Variable userDN -ErrorAction SilentlyContinue) { $userDN } else { '' }
    }
    $summary.GetEnumerator() | ForEach-Object { Write-Step ('{0,-18}: {1}' -f $_.Key, $_.Value) }
    $results.GetEnumerator() | ForEach-Object { Write-Step ('{0,-18}: {1}' -f $_.Key, $_.Value) $(if ($_.Value -like 'FAILED*' -or $_.Value -like 'STOPPED*') { 'Error' } else { 'Info' }) }

    $logName = 'EntraSyncConnector-{0}-{1}.log' -f $(if ($summary.Domain) { $summary.Domain } else { 'unknown' }), (Get-Date -Format 'yyyyMMdd-HHmmss')
    $logPath = Join-Path -Path $PSScriptRoot -ChildPath $logName
    try { $script:LogLines | Set-Content -LiteralPath $logPath -Encoding UTF8 -WhatIf:$false; Write-Host "Log written to $logPath" -ForegroundColor Cyan } catch { Write-Host "Could not write log: $($_.Exception.Message)" -ForegroundColor Yellow }

    if ($generatedPassword) {
        Write-Host ''
        Write-Host 'Generated password (shown once, not logged). Send it to the Entra Connect team by an approved secure method:' -ForegroundColor Yellow
        Write-Host "    $generatedPassword" -ForegroundColor White
        Write-Host 'Clear the console after copying it (Clear-Host).' -ForegroundColor Yellow
        $generatedPassword = $null
    }
}