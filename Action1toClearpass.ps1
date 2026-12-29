#requires -Version 5.1
<#
.SYNOPSIS
    Action1 to ClearPass v14. Keep one managed Known endpoint per verified serial.
.DESCRIPTION
    Dry run by default. -WhatIfMode overrides -Apply. -CreateMissing includes new
    primary addresses. Each device stores all reported MACs as attributes.
    Skip rows without a usable serial in the initial Action1 list. Keep
    their IDs and MACs in the inventory so they cannot appear removed.
    The skip applies to all data levels and does not revoke existing access.
    Use -DataLevel Selective to start with the paginated list. Fetch details
    for missing MACs, previously recorded MACs missing from the list
    and potential adapter retirements. Check missing devices separately by ID.
    Missing optional attributes never trigger individual reads by themselves.
    Full and Expanded still read each eligible device. Core uses only the initial list.
    Both full-detail modes report the first
    result, every 10, long waits between results, and the end of each pass.
    Use -FullLog to show each detail request and its elapsed time. The ETA
    covers the Action1 detail pass only. Filters suppress the ETA.
    The primary address becomes Known even without -MarkKnown. Verified extra
    rows for this same device become Unknown, with their attributes retained.
    -PerAdapter selects the prior v8 behavior. Never run both modes as scheduled jobs.
    A complete unfiltered inventory with verified adapters is required for consolidation.
    Existing unmanaged rows, co-managed records, and conflicts need review.
    -MarkKnown and -VerifyEveryWrite remain accepted for old scheduled commands.
    -MaxPatches caps ALL writes (default 10, 0 for unlimited). Use -FullLog for
    unchanged devices. -ExportCsv requests a separate seven-day report.
    Promotes only confirmed, unique MACs. Does not move or delete an endpoint.
    A withdrawn adapter becomes Unknown only after a replacement is verified.
    A missing computer must have been verified by an earlier complete v8 or newer apply,
    be missing by ID, serial and MAC, and return HTTP 404 from Action1 by ID.
    Missing under this organization's managed list does not prove physical disposal.
    Retirements require Selective, Full or Expanded, a complete inventory with
    matching total_items, at least one eligible serial and the existing
    ownership checks. An unrelated skipped serial does not block retirement.
    Optional fields with no mapped value are left alone in ClearPass.
    Core uses list data only. Device filters suppress retirement.
    Disabled records and conflicting identities are protected. Inventory is not
    a compliance check. Keep the per-organization .state file beside this script.
    If missing, the next full apply rebuilds it. No credentials are stored there.
    Use Action1MacAddresses for the sorted list of all reported, valid MACs.
    Existing Action1MacsMatched values are never updated or removed. They are
    read only to check prior ownership when Action1MacAddresses is blank.
    No agent, software or policy changes.
    Use -InventoryReports to attempt to fill optional fields from the built-in
    hardware, OS, AD domain, and adapter reports. Alternatively set
    -InventoryReportId to the ID of your simple ClearPass inventory report.
    This implies -InventoryReports and replaces built-in report discovery.
    Report mode preserves the full Action1OsName and also extracts a Windows
    feature release from it when no separate version was supplied. It sets
    Action1IsDeleted=false for verified current devices, true for a confirmed
    device removal only. A retired adapter does not mean a deleted computer.
    Records that already carry the deletion flag keep it current on later runs.
    Report-only MACs are descriptive, never added to the primary candidate set.
    Only serial or explicit endpoint ID matches can supply inventory fields.
    A custom report must include the serial number. Report rows never authorize
    an endpoint. Missing values leave existing fields untouched, so cached
    inventory may remain out of date. Use -FullLog to check coverage and values.
    Report retrieval is best effort. If reports are missing or incomplete, the
    normal managed-endpoint sync can still proceed. Inspect warnings in preview.
    Store these eight connection settings in the Action1 section of secrets.psd1
    beside this script. Explicit parameters override environment variables, which
    override the file. A ClearPass access token takes precedence over OAuth.
    Alternatively, use -Setup under the Windows account running the task.
    For a fixed ClearPass bearer token use -Setup -UseAccessToken.
.EXAMPLE
    .\Action1toClearpass.ps1 -InventoryReports -DataLevel Selective -CreateMissing -FullLog
.EXAMPLE
    .\Action1toClearpass.ps1 -InventoryReportId 'ClearPass_Inventory_12345' -DataLevel Selective -CreateMissing
.EXAMPLE
    .\Action1toClearpass-v14.ps1 -CreateMissing -OnlyDeviceName PC01 -Apply -MaxPatches 2
.EXAMPLE
    .\Action1toClearpass-v14.ps1 -CreateMissing -Apply -MaxPatches 100000
#>

[CmdletBinding()]
param(
    [string]$Action1BaseUrl = $env:ACTION1_BASE_URL,
    [string]$Action1ClientId = $env:ACTION1_CLIENT_ID,
    [string]$Action1ClientSecret = $env:ACTION1_CLIENT_SECRET,
    [string]$Action1OrgId = $env:ACTION1_ORG_ID,
    [string]$ClearPassBaseUrl = $env:CLEARPASS_BASE_URL,
    [string]$ClearPassClientId = $env:CLEARPASS_CLIENT_ID,
    [string]$ClearPassAccessToken = $env:CLEARPASS_ACCESS_TOKEN,
    [string]$ClearPassClientSecret = $env:CLEARPASS_CLIENT_SECRET,
    [ValidateSet("Core", "Expanded", "Full", "Selective")]
    [string]$DataLevel = "Full",
    [ValidateRange(1,10000)]
    [int]$Action1PageSize = 100,
    [int]$MaxAction1PagesPerQuery = 1000,
    [string]$OnlyDeviceName = "",
    [ValidateRange(0,2147483647)][int]$MaxDevices = 0,
    [int]$Action1RequestDelayMs = 2200,
    [int]$ClearPassRequestDelayMs = 250,
    [ValidateRange(20, 65536)]
    [int]$MaxAttributeLength = 1000,
    [ValidateRange(54,64)]
    [int]$MaxAttributeNameLength = 64,
    [switch]$CreateMissing,
    [switch]$MarkKnown,
    [switch]$Setup,
    [switch]$UseAccessToken,
    [string]$SettingsPath,
    [switch]$Apply,
    [switch]$VerifyEveryWrite,
    [ValidateRange(0, 2147483647)]
    [int]$MaxPatches = 10,
    [switch]$WhatIfMode,

    [switch]$PerAdapter,
    [switch]$FullLog,
    [switch]$ExportCsv,
    [string]$Serial,
    [string]$LogDirectory = "C:\bats\logs",
    [switch]$InventoryReports,
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,249}\z')][string]$InventoryReportId
)

$ErrorActionPreference = "Stop"

$secretsPath = Join-Path $PSScriptRoot 'secrets.psd1'
if (Test-Path -LiteralPath $secretsPath -PathType Leaf) {
    try {
        $action1Settings = (Import-PowerShellDataFile -LiteralPath $secretsPath -ErrorAction Stop).Action1
    } catch {
        throw 'Could not load secrets.psd1. Check its syntax and file permissions.'
    }

    # Only use this integration's settings. An explicit empty token selects OAuth.
    if ($action1Settings) {
        $settingNames = @(
            'Action1BaseUrl', 'Action1ClientId', 'Action1ClientSecret', 'Action1OrgId',
            'ClearPassBaseUrl', 'ClearPassClientId', 'ClearPassAccessToken', 'ClearPassClientSecret'
        )
        foreach ($name in $settingNames) {
            if (!$PSBoundParameters.ContainsKey($name) -and !(Get-Variable -Name $name -ValueOnly)) {
                Set-Variable -Name $name -Value $action1Settings[$name]
            }
        }
    }
}

# Keep the original URL defaults for environment-only and Windows setup runs.
if (!$Action1BaseUrl) { $Action1BaseUrl = 'https://app.action1.com/api/3.0' }
if (!$ClearPassBaseUrl) { $ClearPassBaseUrl = 'https://clearpass.dcchoctaws.net/api' }

# Windows-only optional persistence. Credentials supplied to the job bypass the saved file.
if ($UseAccessToken -and !$Setup) { throw 'Use -UseAccessToken only with -Setup.' }
if (!$SettingsPath -and $env:LOCALAPPDATA) {
    $SettingsPath = Join-Path $env:LOCALAPPDATA 'Action1ClearPass\settings.xml'
}
foreach ($base in @($Action1BaseUrl, $ClearPassBaseUrl)) {
    $url = [uri]$base
    if (!$url.IsAbsoluteUri -or $url.Scheme -ne 'https' -or $url.UserInfo -or $url.Query -or $url.Fragment) {
        throw 'Both API base URLs must be absolute HTTPS URLs with no embedded credentials, query or fragment.'
    }
}
$Action1BaseUrl = $Action1BaseUrl.TrimEnd('/')
$ClearPassBaseUrl = $ClearPassBaseUrl.TrimEnd('/')
if ($Setup) {
    if ($env:OS -ne 'Windows_NT' -or !$SettingsPath) { throw 'Use -Setup only on Windows with a user profile.' }
    $cid = (Read-Host 'Action1 client ID').Trim()
    $org = (Read-Host 'Action1 organization ID').Trim()
    $aSecret = Read-Host 'Action1 client secret' -AsSecureString
    $ccid = (Read-Host "ClearPass client ID (Enter for $ClearPassClientId)").Trim()
    if (!$ccid) { $ccid = $ClearPassClientId }
    if (!$ccid -and $UseAccessToken) { $ccid = 'token' }
    $prompt = if ($UseAccessToken) { 'ClearPass access token' } else { 'ClearPass client secret' }
    $cpSecret = Read-Host $prompt -AsSecureString
    if (!$cid -or !$org -or (!$ccid -and !$UseAccessToken) -or !$aSecret.Length -or !$cpSecret.Length) {
        throw 'Incomplete setup. No credentials saved.'
    }
    $folder = Split-Path -Parent $SettingsPath
    if ($folder) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
    [pscustomobject]@{
        Action1Url = $Action1BaseUrl
        ClearPassUrl = $ClearPassBaseUrl
        Action1 = [pscredential]::new($cid, $aSecret)
        Org = $org
        ClearPass = [pscredential]::new($ccid, $cpSecret)
        TokenMode = [bool]$UseAccessToken
    } | Export-Clixml -LiteralPath $SettingsPath -Depth 4 -Force
    Write-Host "Saved settings for this Windows account at $SettingsPath. No API calls made."
    return
}
if (!$Action1ClientSecret -and !$ClearPassClientSecret -and !$ClearPassAccessToken -and
    $SettingsPath -and (Test-Path -LiteralPath $SettingsPath -PathType Leaf)) {
    if ($env:OS -ne 'Windows_NT') { throw 'Windows credentials cannot be used here.' }
    $saved = Import-Clixml -LiteralPath $SettingsPath
    if ($saved.Action1Url -cne $Action1BaseUrl -or $saved.ClearPassUrl -cne $ClearPassBaseUrl) {
        throw 'The API URLs do not match the saved credentials. Check the URLs or run -Setup again.'
    }
    $Action1ClientId = $saved.Action1.UserName
    $Action1OrgId = $saved.Org
    $Action1ClientSecret = $saved.Action1.GetNetworkCredential().Password
    $ClearPassClientId = $saved.ClearPass.UserName
    if ($saved.TokenMode) { $ClearPassAccessToken = $saved.ClearPass.GetNetworkCredential().Password }
    else { $ClearPassClientSecret = $saved.ClearPass.GetNetworkCredential().Password }
}
$PreviewOnly = $WhatIfMode -or !$Apply
$useInventory=[bool]($InventoryReports -or $InventoryReportId)
$AttributePrefix = 'Action1'
$Allowed = 'EndpointId EndpointName Hostname Domain Groups Tags Platform OsName OsVersion OsBuild Architecture Manufacturer Model SerialNumber MacAddresses AgentVersion AgentInstalled DeviceType WiFiMacAddress EthernetMacAddress AssetTag IsDeleted'.Split(' ') | ForEach-Object { "Action1$_" }
$Stats = [ordered]@{Devices=0;Checked=0;Unchanged=0;WouldCreate=0;WouldUpdate=0;WouldMarkUnknown=0;Created=0;Updated=0;MarkedUnknown=0;AlreadyUnknown=0;Skipped=0;Review=0;Limited=0;Retries=0;Attempts=0}
$rows = [Collections.Generic.List[object]]::new()
$filtered = [bool]($OnlyDeviceName.Trim() -or $Serial.Trim() -or $MaxDevices -gt 0)
$allowRemoval = !$filtered -and $DataLevel -ne 'Core'
$state = @{}
$sourceIds = @{}
$selective = $DataLevel -eq 'Selective'
$sourceReads = [ordered]@{Pages=0;Identity=0;Adapters=0;MissingDevice=0;FullDetails=0;Reports=0}
# Reserve identities for rows skipped because the source serial is empty.
# Never infer a source serial from an existing ClearPass record.
$skippedIds = @{}
$skippedMacs = @{}
$heldSerials = @{}
$heldOwners = @{}
$heldMacs = @{}
$serialOwners = @{}
$macOwners = @{}
$cpByMac = @{}
$cpByOwner = @{}
$cpBySerial = @{}
$logReady = $false
$context = ''
$stage = 'starting'
$lock = $null
$runFailed = $false
$runComplete = $false

function Safe-Label($Value) {
    $v = ([string]$Value -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}|]+',' ').Trim()
    if (!$v) { return '-' }
    if ($v.Length -gt 150) { return $v.Substring(0,150)+'...' }
    return $v
}
function Initialize-OutputFiles {
    $null = New-Item -ItemType Directory -Path $LogDirectory -Force
    $script:started = Get-Date
    $day = $started.ToString('yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture)
    $script:LogPath = Join-Path $LogDirectory ("Action1-to-Clearpass-"+$started.DayOfWeek.ToString()+".log")
    $append = $false
    if (Test-Path -LiteralPath $LogPath) {
        $f = Get-Item -LiteralPath $LogPath -Force
        if ($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid log path.' }
        $first = [string](Get-Content -LiteralPath $LogPath -TotalCount 1 -Encoding UTF8)
        $append = $first.StartsWith($day+' ',[StringComparison]::Ordinal)
    }
    $mode = if ($PreviewOnly) { 'DRY RUN' } else { 'APPLY' }
    $line = $started.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture) +
        " [INFO] Action1 v14 | Starting $mode. PerAdapter=$PerAdapter CreateMissing=$CreateMissing FullLog=$FullLog MaxPatches=$MaxPatches DataLevel=$DataLevel InventoryReports=$useInventory"
    if ($append) { Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8 }
    else { Set-Content -LiteralPath $LogPath -Value $line -Encoding UTF8 }
    Write-Host $line
    $script:logReady = $true
    foreach ($old in (Get-ChildItem -LiteralPath $LogDirectory -Filter 'Action1-to-Clearpass-*.csv' -File)) {
        if ($old.Name -match '^Action1-to-Clearpass-\d{8}-\d{6}-\d{3}\.csv$' -and
            $old.LastWriteTimeUtc -lt [datetime]::UtcNow.AddDays(-7) -and !($old.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            try { Remove-Item -LiteralPath $old.FullName -ErrorAction Stop } catch { Write-Log 'Unable to remove an expired Action1 report.' 'WARN' }
        }
    }
}
function Write-Log([string]$Message,[string]$Level='INFO') {
    $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
    $line = "$stamp [$Level] " + ($Message -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+',' ')
    if ($logReady) { Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8 }
    Write-Host $line
}
function Device-Label($Device,$Endpoint,$Address) {
    return "Serial=$(Safe-Label $Device.Serial) | Name=$(Safe-Label $Device.Name) | EndpointID=$(Safe-Label $Endpoint.id) | MAC=$(Safe-Label $Address) | Action1ID=$(Safe-Label $Device.SourceId)"
}
function Report-Device($Device,$Endpoint,$Address,[string]$Action,[string]$Reason='',[string]$Fields='',[string]$Target='',[string]$MatchSource='') {
    $Stats[$Action]++
    $from = [string]$Endpoint.status
    $label = switch ($Action) {
        'Created'          { 'CREATED' }
        'Updated'          { 'UPDATED' }
        'MarkedUnknown'    { 'MARKED UNKNOWN' }
        'WouldCreate'      { 'DRY RUN | WOULD CREATE' }
        'WouldUpdate'      { 'DRY RUN | WOULD UPDATE' }
        'WouldMarkUnknown' { 'DRY RUN | WOULD MARK UNKNOWN' }
        'AlreadyUnknown'   { 'ALREADY UNKNOWN' }
        default            { $Action.ToUpperInvariant() }
    }
    $level = if ($Action -in 'Review','Limited') { 'WARN' } else { 'INFO' }
    if ($ExportCsv) {
        $rows.Add([pscustomobject]@{
            Serial=$Device.Serial; Name=$Device.Name; MAC=$Address; EndpointID=$Endpoint.id
            Action1EndpointID=$Device.SourceId; Action=$Action; Fields=$Fields; CurrentStatus=$from
            ProposedStatus=$Target; Reason=$Reason; MatchSource=$MatchSource
        })
    }
    if (!$FullLog -and !$Serial -and !$OnlyDeviceName -and $Action -in 'Unchanged','AlreadyUnknown') { return }
    $msg = "$label | " + (Device-Label $Device $Endpoint $Address)
    if ($from -and $Target -and $from -ne $Target) { $msg += " | Status=$(Safe-Label $from) -> $Target" }
    elseif ($from) { $msg += " | Status=$(Safe-Label $from)" }
    elseif ($Target) { $msg += " | Status=$Target" }
    if ($Fields) { $msg += " | Fields=$Fields" }
    if ($Fields -match '(^|, )Action1OsVersion(,|$)' -and $Device.Attrs.Action1OsVersion) {
        $msg += " | OSVersion=$(Safe-Label $Endpoint.attributes.Action1OsVersion) -> $(Safe-Label $Device.Attrs.Action1OsVersion)"
    }
    if ($useInventory -and ($FullLog -or $Serial -or $OnlyDeviceName) -and $Device.Attrs.Count) {
        foreach ($field in 'OsVersion','OsBuild','Model','DeviceType','WiFiMacAddress','EthernetMacAddress') {
            $shown=$Device.Attrs["Action1$field"]
            if ($shown -and !($field -eq 'OsVersion' -and $msg -match ' [|] OSVersion=')) { $msg+=" | $field=$(Safe-Label $shown)" }
        }
    }
    if ($Reason) { $msg += " | Reason=$Reason" }
    if ($MatchSource) { $msg += " | Match=$MatchSource" }
    Write-Log $msg $level
}

function Assert-RequiredSetting {
    param(
        [Parameter(Mandatory)] [string]$Name,
        [Parameter(Mandatory)] [string]$EnvironmentVariable,
        [AllowNull()] [string]$Value
    )

    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "Missing required setting: $Name. Set Action1.$Name in secrets.psd1, pass -$Name or set environment variable $EnvironmentVariable."
    }
}

function Assert-Configuration {
    Assert-RequiredSetting -Name "Action1ClientId" -EnvironmentVariable "ACTION1_CLIENT_ID" -Value $Action1ClientId
    Assert-RequiredSetting -Name "Action1ClientSecret" -EnvironmentVariable "ACTION1_CLIENT_SECRET" -Value $Action1ClientSecret
    Assert-RequiredSetting -Name "Action1OrgId" -EnvironmentVariable "ACTION1_ORG_ID" -Value $Action1OrgId


    if ([string]::IsNullOrWhiteSpace($ClearPassAccessToken)) {
        Assert-RequiredSetting -Name "ClearPassClientId" -EnvironmentVariable "CLEARPASS_CLIENT_ID" -Value $ClearPassClientId
        Assert-RequiredSetting -Name "ClearPassClientSecret" -EnvironmentVariable "CLEARPASS_CLIENT_SECRET" -Value $ClearPassClientSecret
    }
}

# =========================
# REST HELPERS
# =========================

function Invoke-RestWithRetry {
    param(
        [Parameter(Mandatory)] [string]$Method,
        [Parameter(Mandatory)] [string]$Uri,
        [hashtable]$Headers = @{},
        $Body = $null,
        [string]$ContentType = "application/json",
        [string]$Operation = "API"
    )

    # Keep console and weekday file messages consistent during REST calls.
    $ProgressPreference = 'SilentlyContinue'
    $target = [uri]$Uri
    $route = "$Operation ($Method $($target.Host)$($target.AbsolutePath))"
    $delays = @(5,15,30)
    $attempt = 0
    while ($true) {
        try {
            $params = @{
                Method      = $Method
                Uri         = $Uri
                Headers     = $Headers
                ErrorAction = "Stop"
                TimeoutSec = 90
                MaximumRedirection = 0
            }

            if ($null -ne $Body) {
                if ($ContentType -eq "application/json") {
                    $params.Body = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 50 -Compress))
                    $params.ContentType = "application/json"
                }
                else {
                    $params.Body = $Body
                    $params.ContentType = $ContentType
                }
            }

            $result = Invoke-RestMethod @params
            return ,$result
        }
        catch {
            $attempt++

            $statusCode = $null
            if ($_.Exception.Response) {
                $statusCode = [int]$_.Exception.Response.StatusCode
            }

            $delay = $null
            if ($Method -eq 'GET' -and $statusCode -in @(500,502,503,504) -and $attempt -le $delays.Count) {
                $delay = $delays[$attempt - 1]
            }
            elseif ($Method -eq 'GET' -and $statusCode -eq 429 -and $attempt -lt 3) {
                $delay = 60
            }
            if ($null -ne $delay) {
                $Stats.Retries++
                Write-Log "$route HTTP $statusCode on attempt $attempt. Retrying in $delay seconds." "WARN"
                Start-Sleep -Seconds $delay
                continue
            }
            if ($statusCode -ne 404 -or $Operation -ne 'API') {
                $reason = if ($statusCode) { "HTTP $statusCode" } else { "No HTTP response" }
                Write-Log "$route failed on attempt $attempt. $reason." "WARN"
            }
            throw
        }
    }
}

function Join-QueryString {
    param(
        [Parameter(Mandatory)] [string]$BaseUri,
        [hashtable]$Query = @{}
    )

    if ($Query.Count -eq 0) {
        return $BaseUri
    }

    $pairs = @()
    foreach ($key in $Query.Keys) {
        if ($null -eq $Query[$key]) {
            continue
        }

        $pairs += "$([uri]::EscapeDataString("$key"))=$([uri]::EscapeDataString("$($Query[$key])"))"
    }

    if ($pairs.Count -eq 0) {
        return $BaseUri
    }

    $separator = "?"
    if ($BaseUri -match "\?") {
        $separator = "&"
    }

    return "$BaseUri$separator$($pairs -join '&')"
}

function Get-Action1Token {
    Write-Log "Getting Action1 token"

    $body = "client_id=$([uri]::EscapeDataString($Action1ClientId))&client_secret=$([uri]::EscapeDataString($Action1ClientSecret))"

    $response = Invoke-RestWithRetry `
        -Method "POST" `
        -Uri "$Action1BaseUrl/oauth2/token" `
        -Headers @{} `
        -Body $body `
        -ContentType "application/x-www-form-urlencoded"

    if ([string]::IsNullOrWhiteSpace($response.access_token)) {
        throw "Action1 token response did not include access_token."
    }

    return $response.access_token
}

function Get-ClearPassToken {
    Write-Log "Getting ClearPass token"

    if (![string]::IsNullOrWhiteSpace($ClearPassAccessToken)) {
        Write-Log "Using provided ClearPass access token"
        return ($ClearPassAccessToken -replace '^Bearer\s+', '').Trim()
    }

    $body = "grant_type=client_credentials&client_id=$([uri]::EscapeDataString($ClearPassClientId))&client_secret=$([uri]::EscapeDataString($ClearPassClientSecret))"

    $response = Invoke-RestWithRetry `
        -Method "POST" `
        -Uri "$ClearPassBaseUrl/oauth" `
        -Headers @{} `
        -Body $body `
        -ContentType "application/x-www-form-urlencoded"

    if ([string]::IsNullOrWhiteSpace($response.access_token)) {
        throw "ClearPass token response did not include access_token."
    }

    return $response.access_token
}
function Get-ObjectPropertyValue {
    param(
        $Object,
        [string[]]$Names
    )

    if ($null -eq $Object) {
        return $null
    }

    foreach ($name in $Names) {
        if ($Object -is [System.Collections.IDictionary]) {
            foreach ($key in $Object.Keys) {
                if ("$key" -ieq $name) {
                    return $Object[$key]
                }
            }
        }
        else {
            foreach ($property in $Object.PSObject.Properties) {
                if ($property.Name -ieq $name) {
                    return $property.Value
                }
            }
        }
    }

    return $null
}

function Get-FirstStringValue {
    param(
        $Object,
        [string[]]$Names
    )

    $value = $null
    foreach ($aliasName in $Names) {
        $value = Get-ObjectPropertyValue -Object $Object -Names @($aliasName)
        if (![string]::IsNullOrWhiteSpace([string]$value)) { break }
    }

    if ($null -eq $value) {
        return ""
    }

    if ($value -is [array]) {
        $parts = @()
        foreach ($item in $value) {
            if (![string]::IsNullOrWhiteSpace("$item")) {
                $parts += "$item"
            }
        }

        return ($parts -join "; ")
    }

    return "$value"
}

function Get-StableShortHash {
    param([string]$Text)

    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $hashBytes = $sha1.ComputeHash($bytes)
    $hex = @()

    for ($i = 0; $i -lt 4; $i++) {
        $hex += $hashBytes[$i].ToString("x2")
    }

    return ($hex -join "")
}

function ConvertTo-AttributeSafeName {
    param([string]$Name)

    $safe = $Name -replace '[^A-Za-z0-9_]', '_'
    $safe = $safe -replace '_+', '_'
    $safe = $safe.Trim('_')

    if ([string]::IsNullOrWhiteSpace($safe)) {
        $safe = "${AttributePrefix}Field"
    }

    if ($safe.Length -gt $MaxAttributeNameLength) {
        $hash = Get-StableShortHash -Text $safe
        $prefixLength = $MaxAttributeNameLength - $hash.Length - 1
        if ($prefixLength -lt 1) {
            $prefixLength = 1
        }

        $safe = "$($safe.Substring(0, $prefixLength))_$hash"
    }

    return $safe
}

function Test-SimpleValue {
    param($Value)

    if ($null -eq $Value) {
        return $true
    }

    return (
        $Value -is [string] -or
        $Value -is [char] -or
        $Value -is [bool] -or
        $Value -is [byte] -or
        $Value -is [int16] -or
        $Value -is [int] -or
        $Value -is [int64] -or
        $Value -is [decimal] -or
        $Value -is [double] -or
        $Value -is [single] -or
        $Value -is [datetime] -or
        $Value -is [guid]
    )
}

function ConvertTo-AttributeValue {
    param($Value)

    if ($null -eq $Value) {
        return ""
    }

    if ($Value -is [datetime]) {
        return $Value.ToString("yyyy-MM-dd HH:mm:ss")
    }

    if ($Value -is [bool]) {
        return "$Value"
    }

    if ($Value -is [array]) {
        $parts = @()
        foreach ($item in $Value) {
            if (Test-SimpleValue -Value $item) {
                if (![string]::IsNullOrWhiteSpace("$item")) {
                    $parts += "$item"
                }
            }
            else {
                $parts += ($item | ConvertTo-Json -Depth 20 -Compress)
            }
        }

        return ($parts -join "; ")
    }

    if (Test-SimpleValue -Value $Value) {
        return "$Value"
    }

    return ($Value | ConvertTo-Json -Depth 20 -Compress)
}

function Limit-AttributeValue {
    param([string]$Value)

    if ($null -eq $Value) {
        return ""
    }

    $text = $Value -replace "`r", " " -replace "`n", " " -replace "\s+", " "
    $text = $text.Trim()

    if ($text.Length -le $MaxAttributeLength) {
        return $text
    }

    $suffix = "...[truncated]"
    $keep = $MaxAttributeLength - $suffix.Length
    if ($keep -lt 1) {
        $keep = $MaxAttributeLength
        $suffix = ""
    }

    return "$($text.Substring(0, $keep))$suffix"
}

function Add-Action1Attribute {
    param(
        [hashtable]$Attributes,
        [string]$Name,
        $Value,
        [switch]$AllowEmpty
    )

    if ($null -eq $Value -and !$AllowEmpty) {
        return
    }

    $safeName = ConvertTo-AttributeSafeName -Name $Name
    $safeValue = Limit-AttributeValue -Value (ConvertTo-AttributeValue -Value $Value)

    if ([string]::IsNullOrWhiteSpace($safeValue) -and !$AllowEmpty) {
        return
    }

    if (!$Attributes.ContainsKey($safeName)) {
        $Attributes[$safeName] = $safeValue
    }
}

function Add-FieldMapAttributes {
    param(
        [hashtable]$Attributes,
        $Device
    )

    $fieldMap = @(
        @{ Name = "EndpointId"; Fields = @("id", "endpoint_id", "endpointId") },
        @{ Name = "EndpointName"; Fields = @("name", "endpoint_name", "endpointName", "display_name") },
        @{ Name = "Hostname"; Fields = @("hostname", "host_name", "computer_name", "computerName", "dns_hostname", "netbios_name") },
        @{ Name = "Domain"; Fields = @("domain", "domain_name", "dns_domain", "workgroup") },
        @{ Name = "Platform"; Fields = @("platform", "os_platform", "operating_system_platform") },
        @{ Name = "OsName"; Fields = @("os_name", "osName", "operating_system", "operatingSystem", "os") },
        @{ Name = "OsVersion"; Fields = @("os_version", "osVersion", "operating_system_version") },
        @{ Name = "OsBuild"; Fields = @("os_build", "build", "build_number", "osBuild") },
        @{ Name = "Architecture"; Fields = @("architecture", "os_architecture") },
        @{ Name = "Manufacturer"; Fields = @("manufacturer", "system_manufacturer") },
        @{ Name = "Model"; Fields = @("model", "system_model") },
        @{ Name = "SerialNumber"; Fields = @("serial", "serial_number", "serialNumber", "bios_serial_number") },
        @{ Name = "AgentVersion"; Fields = @("agent_version", "agentVersion", "version") },
        @{ Name = "AgentInstalled"; Fields = @("agent_installed_at", "agent_install_date", "agent_installed", "agent_installation_date") },
        @{ Name = "Groups"; Fields = @("groups", "group_names", "groupNames", "group_membership") },
        @{ Name = "Tags"; Fields = @("tags", "tag_names", "tagNames") }
    )

    foreach ($entry in $fieldMap) {
        foreach ($sourceName in $entry.Fields) {
            $value = Get-ObjectPropertyValue -Object $Device -Names @($sourceName)
            if (![string]::IsNullOrWhiteSpace([string]$value)) { break }
        }
        Add-Action1Attribute -Attributes $Attributes -Name "$AttributePrefix$($entry.Name)" -Value $value
    }
}

function Normalize-Mac {
    param([string]$Mac)

    if ([string]::IsNullOrWhiteSpace($Mac)) {
        return $null
    }

    $clean = $Mac.Trim().ToUpperInvariant() -replace '[:. -]', ''
    if ($clean -notmatch '^[0-9A-F]{12}$' -or $clean -in '000000000000','020000000000' -or ([Convert]::ToInt32($clean.Substring(0,2),16) -band 1)) { return $null }

    if ($clean.Length -ne 12) {
        return $null
    }

    return ($clean -replace '(.{2})(?!$)', '$1:')
}

function Add-MacIfValid {
    param(
        [System.Collections.Generic.List[string]]$MacList,
        $Value
    )

    if ($null -eq $Value) {
        return
    }

    if ($Value -is [array]) {
        foreach ($item in $Value) {
            Add-MacIfValid -MacList $MacList -Value $item
        }
        return
    }

    if ($Value -is [string] -and $Value -match '[,;]') {
        foreach ($one in ($Value -split '[,;]')) { Add-MacIfValid -MacList $MacList -Value $one }
        return
    }
    $normalized = Normalize-Mac "$Value" 

    if ($normalized -and !$MacList.Contains($normalized)) {
        $MacList.Add($normalized)
    }
}

function Add-MacsFromObject {
    param(
        [System.Collections.Generic.List[string]]$MacList,
        $Object,
        [string]$Path = "",
        [int]$Depth = 0
    )

    # Inventory comes from Action1, never from an observed RADIUS address.
    # Do not use explicitly labeled random/private addresses as device keys.
    if ($Path -match '(?i)private[_ .-]?mac|randomi[sz]ed[_ .-]?mac|random[_ .-]?mac|mac[_ .-]?(random|private)') { return }
    if ($null -eq $Object -or $Depth -gt 6) {
        return
    }

    if (Test-SimpleValue -Value $Object) {
        if ($Path -match '(?i)(^|_|\.)mac($|_|\.|address)|physical(_|\.|-)?address') {
            Add-MacIfValid -MacList $MacList -Value $Object
        }

        return
    }

    if ($Object -is [array]) {
        foreach ($item in $Object) {
            Add-MacsFromObject -MacList $MacList -Object $item -Path $Path -Depth ($Depth + 1)
        }

        return
    }

    if ($Object -is [System.Collections.IDictionary]) {
        foreach ($key in $Object.Keys) {
            $childPath = "$key"
            if (![string]::IsNullOrWhiteSpace($Path)) {
                $childPath = "$Path.$key"
            }

            Add-MacsFromObject -MacList $MacList -Object $Object[$key] -Path $childPath -Depth ($Depth + 1)
        }
    }
    else {
        foreach ($property in $Object.PSObject.Properties) {
            $childPath = $property.Name
            if (![string]::IsNullOrWhiteSpace($Path)) {
                $childPath = "$Path.$($property.Name)"
            }

            Add-MacsFromObject -MacList $MacList -Object $property.Value -Path $childPath -Depth ($Depth + 1)
        }
    }
}

function Get-DeviceMacs {
    param(
        $Device,
        $EndpointDetails = $null
    )

    $macs = New-Object System.Collections.Generic.List[string]

    Add-MacsFromObject -MacList $macs -Object $Device
    Add-MacsFromObject -MacList $macs -Object $EndpointDetails

    return $macs.ToArray()
}

# =========================
# ACTION1 DATA
# =========================

function Get-Action1EndpointId {
    param($Device)

    return Get-FirstStringValue -Object $Device -Names @("id", "endpoint_id", "endpointId")
}

function Get-Action1EndpointDetails {
    param(
        [string]$Token,
        [string]$EndpointId
    )

    if ([string]::IsNullOrWhiteSpace($EndpointId)) {
        return $null
    }

    $encodedId = [uri]::EscapeDataString($EndpointId)
    $uri = Join-QueryString -BaseUri "$Action1BaseUrl/endpoints/managed/$Action1OrgId/$encodedId" -Query @{ fields = "*" }

    return Invoke-Action1Get -Token $Token -Uri $uri -Label "Action1 endpoint detail $EndpointId"
}

function ConvertTo-ShallowHashtable {
    param($Object)

    $result = @{}

    if ($null -eq $Object) {
        return $result
    }

    if ($Object -is [System.Collections.IDictionary]) {
        foreach ($key in $Object.Keys) {
            $result["$key"] = $Object[$key]
        }

        return $result
    }

    foreach ($property in $Object.PSObject.Properties) {
        $result[$property.Name] = $property.Value
    }

    return $result
}

function Test-Action1AttributeEqual {
    param([string]$Name, $Current, [string]$Proposed)
    if ($null -eq $Current) { return $false }
    $old = ConvertTo-AttributeValue -Value $Current
    if ([string]::Equals($old, $Proposed, [StringComparison]::Ordinal)) { return $true }
    # Missing patch data must not replace a previously observed revision
    # with just the same base build. A change of base is still significant.
    if ($Name -eq 'Action1OsBuild' -and $Proposed -match '^\d{4,6}$' -and
        $old -match '^\d{4,6}\.\d+$' -and $old.StartsWith($Proposed+'.')) { return $true }
    # Compare Boolean values without case differences, keeping false distinct from missing.
    if ($old -match '^(true|false)$' -and $Proposed -match '^(true|false)$') {
        return ($old -ieq $Proposed)
    }
    # Ordering of network interfaces does not affect a device's MAC set.
    if ($Name -in 'Action1MacAddresses','Action1WiFiMacAddress','Action1EthernetMacAddress') {
        $before = @($old -split ';' | ForEach-Object { $_.Trim() } | Sort-Object)
        $after = @($Proposed -split ';' | ForEach-Object { $_.Trim() } | Sort-Object)
        return (($before -join ';') -ieq ($after -join ';'))
    }
    if ($Name -in 'Action1Groups','Action1Tags' -and $old -notmatch '[{}\[\]]' -and $Proposed -notmatch '[{}\[\]]') {
        $before = @($old -split ';' | ForEach-Object { $_.Trim() } | Sort-Object -CaseSensitive)
        $after = @($Proposed -split ';' | ForEach-Object { $_.Trim() } | Sort-Object -CaseSensitive)
        return (($before -join ';') -ceq ($after -join ';'))
    }
    return $false
}

function Get-SerialKey($Value) {
    $v=([string]$Value).Trim().ToUpperInvariant()
    if ($v -in '','NONE','UNKNOWN','NULL','N/A','NA','NOT AVAILABLE','NOT SPECIFIED','DEFAULT STRING','SYSTEM SERIAL NUMBER','TO BE FILLED BY O.E.M.','TO BE FILLED BY OEM','OEM','NO ASSET TAG' -or
        $v -match '^(0+|F+|-+)$|[\p{Cc}|]|\.\.\.\[TRUNCATED\]$') { return '' }
    return $v
}
function Get-SourceId($Device) {
    $v=(Get-FirstStringValue $Device @('id','endpoint_id','endpointId')).Trim()
    if (!$v -or $v -match '[\s/\\|?#]|^\.{1,2}$' -or $v.Length -gt $MaxAttributeLength) { throw 'Missing or invalid Action1 ID.' }
    return $v
}
function Get-SourceSerial($Device) {
    return Get-SerialKey (Get-FirstStringValue $Device @('serial','serial_number','serialNumber','bios_serial_number'))
}
function Get-SourceData([string]$Id='', [int]$Offset=0) {
    $uri="$Action1BaseUrl/endpoints/managed/$([uri]::EscapeDataString($Action1OrgId))"
    $query=@{fields='*'}
    if ($Id) { $uri += '/'+[uri]::EscapeDataString($Id) }
    else { $query['from']=$Offset; $query.limit=$Action1PageSize }
    $uri=Join-QueryString $uri $query
    try {
        if ([datetime]::UtcNow -ge $sourceRenew) {
            $script:action1Token=Get-Action1Token
            $script:sourceRenew=[datetime]::UtcNow.AddMinutes(50)
        }
        $headers=@{Authorization="Bearer $action1Token"}
        $response=Invoke-RestWithRetry -Method GET -Uri $uri -Headers $headers -Operation 'Action1'
        return ,$response
    } finally { if ($Action1RequestDelayMs -gt 0) { Start-Sleep -Milliseconds $Action1RequestDelayMs } }
}
function Get-SourceList {
    $result=[Collections.Generic.List[object]]::new()
    $total=$null
    for ($page=1; $page -le $MaxAction1PagesPerQuery; $page++) {
        Write-Log "Requesting Action1 list page $page (offset=$($result.Count))."
        $sourceReads.Pages++
        $response=Get-SourceData -Offset $result.Count
        if ($null -eq $response -or $response.error -or $response.errors) { throw 'Invalid Action1 page.' }
        if ($response -is [array]) { $batch=$response; $script:allowRemoval=$false }
        elseif ($response.items -is [array]) { $batch=$response.items }
        else { throw 'Unrecognized Action1 list format.' }
        if ($null -ne $response.total_items) {
            if ("$($response.total_items)" -notmatch '^\d+$') { throw 'Invalid Action1 total.' }
            $reported=[int]$response.total_items
            if ($null -ne $total -and $total -ne $reported) { throw 'Action1 total changed.' }
            $total=$reported
        } else { $script:allowRemoval=$false }
        foreach ($item in $batch) {
            $id=Get-SourceId $item
            if ($sourceIds.ContainsKey($id)) { throw 'Repeated Action1 ID.' }
            $sourceIds[$id]=$true
            $result.Add($item)
        }
        Write-Log "Action1 page $page returned $($batch.Count) devices. Total read=$($result.Count)."
        if ($batch.Count -gt $Action1PageSize) { throw 'Unexpected page size.' }
        if ($null -ne $total -and $result.Count -gt $total) { throw 'Excess Action1 records.' }
        if ($batch.Count -lt $Action1PageSize -or $result.Count -eq $total) {
            if (!$result.Count -or ($null -ne $total -and $result.Count -ne $total)) { throw 'Empty or incomplete Action1 inventory.' }
            return $result.ToArray()
        }
    }
    throw 'Action1 page limit reached.'
}
function Index-Owner($Table,$Key,$Id) {
    if (!$Key) { return }
    if (!$Table.ContainsKey($Key)) { $Table[$Key]=$Id }
    elseif ($Table[$Key] -ne $Id) { $Table[$Key]='' }
}
# Reports supply optional inventory only. They never add a device, replace an
# identity, select a primary MAC or prove that a device has been removed.
function Get-ReportPageSet([string]$Label,[string]$ReportId='',[string]$Subtree='') {
    $allRows=[Collections.Generic.List[object]]::new()
    $total=$null
    $seen=@{}
    $path="$Action1BaseUrl/reports/all"
    if ($ReportId) {
        if ($ReportId -notmatch '^[a-z0-9][a-z0-9_.-]{0,249}\z') { throw 'Invalid report ID.' }
        $path="$Action1BaseUrl/reportdata/$([uri]::EscapeDataString($Action1OrgId))/$([uri]::EscapeDataString($ReportId))/data"
    }
    $offset=0
    for ($page=1; $page -le [math]::Min(200,$MaxAction1PagesPerQuery); $page++) {
        $query=@{from=$offset;limit=[math]::Min(100,$Action1PageSize)}
        if ($Subtree) { $query.subtree=$Subtree }
        $route=Join-QueryString $path $query
        if ([datetime]::UtcNow -ge $sourceRenew) {
            $script:action1Token=Get-Action1Token
            $script:sourceRenew=[datetime]::UtcNow.AddMinutes(50)
        }
        Write-Log "Reading Action1 $Label page $page (offset=$offset)."
        try {
            $sourceReads.Reports++
            $res=Invoke-RestWithRetry -Method GET -Uri $route -Headers @{Authorization="Bearer $action1Token"} -Operation 'Action1 inventory report'
        } finally { if ($Action1RequestDelayMs -gt 0) { Start-Sleep -Milliseconds $Action1RequestDelayMs } }
        if ($null -eq $res -or $res.error -or $res.errors) { throw 'Invalid report response.' }
        if ($res -is [array]) { $batch=$res }
        elseif ($res.items -is [array]) { $batch=$res.items }
        elseif (!$ReportId -and $res.reports -is [array]) { $batch=$res.reports }
        else { throw 'Invalid report envelope.' }
        if ($null -ne $res.from -and "$($res.from)" -ne "$offset") { throw 'Unexpected report offset.' }
        if ("$($res.total_items)" -match '^\d+$') {
            if ($null -ne $total -and $total -ne [int]$res.total_items) { throw 'Changing report total.' }
            $total=[int]$res.total_items
        }
        if ($batch.Count) {
            $signature=Get-StateHash (ConvertTo-Json -InputObject $batch -Compress -Depth 15)
            if ($seen.ContainsKey($signature)) { throw 'Repeated report page.' }
            $seen[$signature]=$true
        }
        foreach ($record in $batch) { $allRows.Add($record) }
        $offset=$allRows.Count
        if ($null -ne $total) {
            if ($offset -eq $total) { return $allRows.ToArray() }
            if ($offset -gt $total -or !$batch.Count) { throw 'Partial report.' }
        } elseif (!$res.next_page) { return $allRows.ToArray() }
        elseif (!$batch.Count) { throw 'Empty continuation.' }
        # Build every next request from our configured base, never a supplied URL.
    }
    throw 'Report page limit.'
}
function Find-InventoryReports($Nodes,[hashtable]$Map,[int]$Depth=0) {
    if ($Depth -gt 10) { return }
    foreach ($node in $Nodes) {
        if (!$node) { continue }
        $name=(Get-FirstStringValue $node @('name','report_name','title')).Trim()
        $rid=(Get-FirstStringValue $node @('id','report_id')).Trim()
        if ($name -in 'Hardware Summary','OS Information','Computer AD Domains','Network Adapters' -and
            $node.type -notmatch 'Category' -and "$($node.builtin)" -notin 'false','no','0' -and
            "$($node.custom)" -notin 'true','yes','1' -and "$($node.category)" -ne 'custom' -and
            $rid -match '^[a-z0-9][a-z0-9_.-]{0,249}\z') {
            Index-Owner $Map $name $rid
        }
        foreach ($member in 'items','reports','children','categories') {
            $child=$node.$member
            if ($child -and $child -isnot [string]) { Find-InventoryReports $child $Map ($Depth+1) }
        }
    }
}
function Get-ReportText($Fields,[string[]]$Aliases) {
    foreach ($alias in $Aliases) {
        $v=$Fields[$alias]
        if ($null -eq $v -or $v -is [array] -or $v -is [System.Collections.IDictionary] -or
            $v -is [System.Management.Automation.PSCustomObject]) { continue }
        $s=([string]$v).Trim()
        if ($s -and $s.Length -le $MaxAttributeLength -and $s -notmatch '[\p{Cc}\p{Cf}]|--For-Delete--|\.\.\.\[truncated\]$' -and
            $s -notin '-','--','none','null','n/a','unknown','not available','not specified','default string','to be filled by o.e.m.','no asset tag','error') {
            return $s
        }
    }
    return ''
}
function Convert-ReportFields($Record) {
    $result=@{}
    $bag=$Record.fields
    if ($null -eq $bag) { $bag=$Record }
    $props=ConvertTo-ShallowHashtable $bag
    foreach ($col in $props.Keys) {
        $key=$col -replace '[^a-zA-Z0-9]',''
        if (!$key) { continue }
        if ($result.ContainsKey($key) -and [string]$result[$key] -ine [string]$props[$col]) { return @{} }
        $result[$key]=$props[$col]
    }
    # A report row's generic id can be a group label. Only endpoint-specific
    # identifiers and an explicit, usable device serial are admissible keys.
    $outer=Get-FirstStringValue $Record @('endpoint_id','endpointId')
    if ($outer) {
        if ($result.endpointid -and $result.endpointid -ne $outer) { return @{} }
        $result.endpointid=$outer
    }
    return $result
}
function Get-ReportDevice($Fields,$ById,[bool]$Custom) {
    $rid=Get-ReportText $Fields @('endpointid','action1endpointid','managedendpointid')
    $sn=Get-SerialKey (Get-ReportText $Fields @('serialnumber','biosserialnumber','systemserialnumber','biosserial','deviceserialnumber','action1serialnumber','serial'))
    if (!$sn -and ($Custom -or !$rid)) { return }
    if ($sn) {
        if (!$serialOwners[$sn]) { return }
        if ($rid -and $rid -ne $serialOwners[$sn]) { return }
        $rid=$serialOwners[$sn]
    }
    $dev=$ById[$rid]
    if (!$dev -or !$dev.Serial -or $serialOwners[$dev.Serial] -ne $rid) { return }
    foreach ($key in 'serialnumber','biosserialnumber','systemserialnumber','biosserial','deviceserialnumber','action1serialnumber','serial') {
        $other=Get-SerialKey $Fields[$key]
        if ($other -and $other -ne $dev.Serial) { return }
    }
    foreach ($key in 'endpointid','action1endpointid','managedendpointid') {
        if ($Fields[$key] -and ([string]$Fields[$key]).Trim() -ne $rid) { return }
    }
    return $dev
}
function Add-InventoryValue($Data,[string]$Field,[string]$Value) {
    if (!$Value -or $Value.Length -gt $MaxAttributeLength -or $Value -match '--For-Delete--') { return }
    # Conflicting values in different report rows must not depend on row order.
    if ($Data.ContainsKey($Field) -and $Data[$Field] -ine $Value) { $Data[$Field]='' }
    else { $Data[$Field]=$Value }
}
function Add-InventoryMac($Data,$Device,[string]$Class,[string]$Text) {
    foreach ($str in ($Text -split '[;,]')) {
        $addr=Normalize-Mac $str
        if (!$addr -or ([Convert]::ToInt32($addr.Substring(0,2),16) -band 2)) { continue }
        # Ignore any reported address also claimed by another managed machine.
        if ($macOwners.ContainsKey($addr) -and $macOwners[$addr] -ne $Device.SourceId) { continue }
        Index-Owner $Data.Media $addr $Class
    }
}
function Add-ReportRow($Fields,$Device,$Data,[string]$Label) {
    $custom=$Label -eq 'ClearPass inventory'
    if ($custom -or $Label -eq 'Hardware Summary') {
        Add-InventoryValue $Data Action1Model (Get-ReportText $Fields @('model','systemmodel','computermodel','devicemodel','productmodel','modelname'))
        Add-InventoryValue $Data Action1Manufacturer (Get-ReportText $Fields @('manufacturer','systemmanufacturer','computermanufacturer'))
        Add-InventoryValue $Data Action1DeviceType (Get-ReportText $Fields @('devicetype','computertype','chassistype','formfactor'))
        $asset=Get-ReportText $Fields @('assettag','smbiosassettag')
        if ($asset -and (Get-SerialKey $asset)) { Add-InventoryValue $Data Action1AssetTag $asset }
    }
    if ($custom -or $Label -in 'Hardware Summary','OS Information') {
        $release=Get-ReportText $Fields @('displayversion','windowsrelease','osrelease','osversion','operatingsystemversion','windowsversion')
        $build=Get-ReportText $Fields @('osbuild','buildnumber','osbuildnumber','windowsbuild','build','operatingsystembuild')
        $ntVersion=Get-ReportText $Fields @('osversion','operatingsystemversion','windowsversion','version')
        if ($ntVersion -match '^(?:10|6)\.\d+\.(\d{4,6}(?:\.\d{1,8})?)$') {
            $reportedBuild=$Matches[1]
            if (!$build -or $reportedBuild.StartsWith($build+'.')) { $build=$reportedBuild }
        }
        if ($release -match '^\d{2}H[12]$|^\d{4}$') { Add-InventoryValue $Data Action1OsVersion $release.ToUpperInvariant() }
        if ($build -match '^(?:(?:10|6)\.\d+\.)?([1-9]\d{3,5}(?:\.\d{1,8})?)$') {
            $build=$Matches[1]
            $ubr=Get-ReportText $Fields @('ubr','updatebuildrevision')
            if ($build -notmatch '\.' -and $ubr -match '^\d{1,8}$') { $build="$build.$ubr" }
            Add-InventoryValue $Data Action1OsBuild $build
        }
    }
    if ($custom -or $Label -in 'Hardware Summary','Computer AD Domains') {
        Add-InventoryValue $Data Action1Domain (Get-ReportText $Fields @('domain','domainname','addomain','dnsdomain','activedirectorydomain'))
    }
    if ($custom) {
        Add-InventoryMac $Data $Device WiFi (Get-ReportText $Fields @('wifimacaddress','wirelessmacaddress'))
        Add-InventoryMac $Data $Device Ethernet (Get-ReportText $Fields @('ethernetmacaddress','wiredmacaddress'))
    } elseif ($Label -eq 'Network Adapters') {
        $medium=Get-ReportText $Fields @('physicalmedium','ndisphysicalmedium','adaptertype','physicalmediatype','interfacetype')
        $perm=Get-ReportText $Fields @('permanentaddress','permanentmacaddress','permanentmac')
        $virtual=Get-ReportText $Fields @('virtual','isvirtual')
        if ($virtual -in 'yes','true','1') { return }
        if ($medium -match '^(Wi-?Fi|Wireless LAN|(?:Native )?802\.11|Wireless80211|Native80211)$') { Add-InventoryMac $Data $Device WiFi $perm }
        elseif ($medium -match '^(Ethernet|Ethernet 802\.3|802\.3|Ethernet8023)$') { Add-InventoryMac $Data $Device Ethernet $perm }
    }
}
function Read-InventoryReports($Inventory) {
    $byId=@{}
    $supplements=@{}
    foreach ($device in $Inventory) { $byId[$device.SourceId]=$device }
    if (!$byId.Count) { Write-Log 'No eligible devices for supplemental inventory.'; return }
    $plan=@{}
    $script:stage='reading optional Action1 reports'
    if ($InventoryReportId) {
        $plan['ClearPass inventory']=$InventoryReportId
    } else {
        try {
            try { $catalog=@(Get-ReportPageSet 'report catalog' '' 'yes') }
            catch {
                if ([int]$_.Exception.Response.StatusCode -notin 400,422) { throw }
                $catalog=@(Get-ReportPageSet 'report catalog')
            }
            Find-InventoryReports $catalog $plan
        } catch { Write-Log 'Action1 report discovery unavailable. Check View Reports or use -InventoryReportId. Managed endpoint data is still available.' WARN }
    }
    if (!$plan.Count) { Write-Log 'No matching built-in reports discovered. Use -InventoryReportId for a simple inventory report.' WARN }
    foreach ($label in ($plan.Keys | Sort-Object)) {
        if (!$plan[$label]) { Write-Log "Ambiguous report name. Skipping $label." WARN; continue }
        try { $reportRows=@(Get-ReportPageSet $label $plan[$label]) }
        catch {
            $code=[int]$_.Exception.Response.StatusCode
            $why=if ($code) { "HTTP $code" } else { 'Incomplete or unreadable data' }
            Write-Log "Skipping $label. $why. Verify the report ID, scope and View Reports permission." WARN
            continue
        }
        $matched=0
        $issues=0
        $distinct=@{}
        $columns=@{}
        foreach ($record in $reportRows) {
            $fields=Convert-ReportFields $record
            foreach ($col in $fields.Keys) { $columns[$col]=$true }
            $device=Get-ReportDevice $fields $byId ($label -eq 'ClearPass inventory')
            if (!$device) { continue }
            $key=$device.SourceId
            if (!$supplements.ContainsKey($key)) { $supplements[$key]=@{Media=@{}} }
            $distinct[$key]=$true
            $matched++
            if ($fields.errormessage) { $issues++ }
            Add-ReportRow $fields $device $supplements[$key] $label
        }
        Write-Log "Report $label | Rows=$($reportRows.Count) | MatchedRows=$matched | Devices=$($distinct.Count) | CollectionWarnings=$issues"
        if ($FullLog -or !$matched) {
            $header=(($columns.Keys | Sort-Object | Select-Object -First 50) -join ', ')
            Write-Log "Report $label columns (normalized) | $header"
        }
        if (!$matched) { Write-Log 'No usable matches in scope. Use a simple report containing SerialNumber or an explicit endpoint ID. No hostname-only matches.' WARN }
    }
    foreach ($dev in $Inventory) {
        $data=$supplements[$dev.SourceId]
        if (!$data) { continue }
        $attrs=$dev.Attrs
        foreach ($field in 'Action1Model','Action1Manufacturer','Action1AssetTag','Action1DeviceType','Action1Domain','Action1OsVersion','Action1OsBuild') {
            if (!$data[$field]) { continue }
            if ($field -eq 'Action1OsBuild' -and $attrs.Action1OsVersion -match '^\d{2}H[12]$' -and
                $data.Action1OsVersion -and $attrs.Action1OsVersion -ne $data.Action1OsVersion) {
                Write-Log "Skipping build. Windows release differs between managed inventory and report | Serial=$(Safe-Label $dev.Serial)" WARN
                continue
            }
            if (!$attrs[$field] -or ($field -eq 'Action1OsBuild' -and $attrs[$field] -match '^\d{4,6}$' -and
                $data[$field].StartsWith($attrs[$field]+'.'))) {
                if ($field -eq 'Action1OsBuild') { $attrs[$field]=$data[$field] }
                else { Add-Action1Attribute -Attributes $attrs -Name $field -Value $data[$field] }
            }
        }
        foreach ($media in 'WiFi','Ethernet') {
            $addresses=@($data.Media.Keys | Where-Object { $data.Media[$_] -eq $media } | Sort-Object -Unique)
            $joined=$addresses -join '; '
            if ($joined -and $joined.Length -le $MaxAttributeLength) {
                Add-Action1Attribute -Attributes $attrs -Name "Action1$($media)MacAddress" -Value $joined
            }
        }
    }
    foreach ($field in 'OsVersion','OsBuild','Manufacturer','Model','DeviceType','AssetTag','Domain','WiFiMacAddress','EthernetMacAddress','Groups','Tags') {
        $count=0
        foreach ($dev in $Inventory) { if ($dev.Attrs["Action1$field"]) { $count++ } }
        Write-Log "Inventory coverage | Action1$field=$count/$($byId.Count)"
    }
    if ($InventoryReportId -and !$supplements.Count) {
        Write-Log 'The selected report supplied no matched rows. Existing optional values are retained. Managed endpoint reconciliation continues.' WARN
    }
}

function Read-Devices {
    $all=@(Get-SourceList)
    # Index every source ID and address before applying any scope filters.
    # Work out the eligible total so full-detail progress stays accurate.
    foreach ($row in $all) {
        if (!(Get-SourceSerial $row)) { $skippedIds[(Get-SourceId $row)]=$true }
    }
    $eligibleCount=$all.Count-$skippedIds.Count
    if ($skippedIds.Count) {
        Write-Log "Action1 list: $($all.Count) devices, $eligibleCount with a usable serial, $($skippedIds.Count) skipped (NoUsableSerial)."
    }
    if (!$eligibleCount) {
        $script:allowRemoval=$false
        Write-Log 'No usable serials in the entire Action1 list. Automatic retirement suspended.' WARN
    }
    $selected=[Collections.Generic.List[object]]::new()
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $lastNotice=0.0
    $detailCount=0
    if ($selective) {
        Write-Log "Action1 list complete. $($all.Count) devices. Selective checks for missing MACs, then possible adapter changes and removals."
    } elseif ($DataLevel -ne 'Core') {
        $scopeText = if ($filtered) { 'Checking the devices in scope.' } else { "Reading details for $eligibleCount eligible devices, one at a time." }
        Write-Log "Action1 list complete. $($all.Count) devices. $scopeText Delay per request=$Action1RequestDelayMs ms. Detail progress after the first result and every 10 devices."
    } else {
        Write-Log "Action1 list complete. $($all.Count) devices. Core mode uses the list only."
    }
    $pos=0
    foreach ($item in $all) {
        $pos++
        $id=Get-SourceId $item
        $name=Get-FirstStringValue $item @('name','hostname','fqdn','computer_name','computerName','endpoint_name','display_name')
        $script:context="List position=$pos/$($all.Count) | Name=$(Safe-Label $name) | Action1ID=$(Safe-Label $id)"
        $sn=Get-SourceSerial $item
        $listed=@(Get-DeviceMacs $item | Sort-Object -Unique)
        Index-Owner $serialOwners $sn $id
        foreach ($addr in $listed) { Index-Owner $macOwners $addr $id }
        if ($skippedIds.ContainsKey($id)) {
            foreach ($addr in $listed) { $skippedMacs[$addr]=$true }
            if (!$Serial -and (!$OnlyDeviceName -or $name -like $OnlyDeviceName) -and
                (!$MaxDevices -or $selected.Count -lt $MaxDevices)) {
                $ignored=[pscustomobject]@{SourceId=$id;Name=$name;Serial='';Attrs=@{}}
                Report-Device $ignored $null ($listed -join ', ') Skipped 'NoUsableSerial'
            }
            continue
        }
        if ($OnlyDeviceName -and $name -notlike $OnlyDeviceName) { continue }
        if ($MaxDevices -gt 0 -and $selected.Count -ge $MaxDevices) { continue }
        if ($Serial -and $sn -and $sn -ne (Get-SerialKey $Serial)) { continue }
        $script:context="Name=$(Safe-Label $name) | Action1ID=$(Safe-Label $id)"
        $detail=$null
        $extra=@()
        $ds=''
        if ($DataLevel -in 'Full','Expanded' -or ($selective -and !$listed.Count)) {
            $nextDetail=$detailCount+1
            if ($selective) { $sourceReads.Identity++ } else { $sourceReads.FullDetails++ }
            $label=if ($selective) { "identity check $nextDetail (list position $pos/$($all.Count))" } elseif ($filtered) { "$nextDetail (list position $pos/$($all.Count))" } else { "$nextDetail/$eligibleCount" }
            $showRequest=$selective -or $FullLog -or $nextDetail -eq 1 -or $detailCount % 10 -eq 0 -or ($clock.Elapsed.TotalSeconds - $lastNotice) -ge 30
            $script:stage="Action1 detail $label"
            if ($showRequest) { Write-Log "Requesting Action1 detail $label | $context" }
            $detailStart=$clock.Elapsed.TotalSeconds
            $detail=Get-SourceData -Id $id
            $detailElapsed=$clock.Elapsed.TotalSeconds-$detailStart
            if (!$detail -or $detail.error -or $detail.errors -or $detail -is [array] -or (Get-SourceId $detail) -ne $id) { throw 'Missing or inconsistent device detail.' }
            $ds=Get-SourceSerial $detail
            if ($sn -and $ds -and $sn -ne $ds) { throw 'Inconsistent serial in device detail.' }
            $extra=@(Get-DeviceMacs $detail | Sort-Object -Unique)
            foreach ($addr in $extra) { Index-Owner $macOwners $addr $id }
            Index-Owner $serialOwners $sn $id
            $detailCount++
            $elapsed=$clock.Elapsed.TotalSeconds
            if ($selective -or $FullLog -or $detailCount -eq 1 -or $detailCount % 10 -eq 0 -or $detailCount -eq $eligibleCount -or
                ($elapsed - $lastNotice) -ge 30 -or $detailElapsed -ge 15) {
                $remaining=''
                if (!$selective -and !$filtered -and $detailCount -lt $eligibleCount -and $detailCount -ge 2) {
                    $leftSeconds=[Math]::Ceiling(($elapsed/$detailCount)*($eligibleCount-$detailCount))
                    $remaining=" | Est. time left for Action1 details: $([TimeSpan]::FromSeconds($leftSeconds).ToString('c'))"
                }
                $timing="Last request including delay=$([Math]::Round($detailElapsed,1))s"
                $lastDevice=if ($FullLog -or $detailElapsed -ge 15) { " | $context" } else { '' }
                Write-Log "Action1 detail $label complete | $timing$remaining$lastDevice"
                $lastNotice=$elapsed
            }
        }
        if ($Serial -and $sn -ne (Get-SerialKey $Serial)) { continue }
        $addresses=@(($listed+$extra) | Sort-Object -Unique)
        if (!$listed.Count) {
            $script:allowRemoval=$false
            $why='NoListedMAC'
            Write-Log "Identity unresolved. $why | $context | MAC=$($addresses -join ', ') | Automatic retirement paused for this run." WARN
        }
        $attrs=@{}
        Add-FieldMapAttributes $attrs $item
        if ($detail) { Add-FieldMapAttributes $attrs $detail }
        $hostValue=Get-FirstStringValue $item @('name','fqdn')
        if (!$hostValue) { $hostValue=Get-FirstStringValue $detail @('name','fqdn') }
        Add-Action1Attribute $attrs 'Action1Hostname' $hostValue
        # One normalized inventory list in both sync modes. Leave any legacy
        # duplicate alone so its presence alone never triggers a PATCH.
        if ($addresses.Count) {
            $attrs['Action1MacAddresses']=Limit-AttributeValue ($addresses -join '; ')
        }
        if ($sn) { $attrs['Action1SerialNumber']=$sn } else { $attrs.Remove('Action1SerialNumber') }
        if ($useInventory) {
            $attrs['Action1IsDeleted']='false'
            if (!$attrs.Action1OsVersion -and $attrs.Action1OsName -match '(?i)\bWindows\b.*\(\s*(\d{2}H[12])\s*\)\s*$') {
                $attrs['Action1OsVersion']=$Matches[1].ToUpperInvariant()
            }
            foreach ($src in @($item,$detail)) {
                if (!$src) { continue }
                $optional=@{
                    Action1AssetTag=@('asset_tag','assetTag','smbios_asset_tag')
                    Action1DeviceType=@('device_type','deviceType','chassis_type','form_factor')
                    Action1Model=@('model_name','modelName','systemModel','computer_model','device_model')
                    Action1OsBuild=@('os_build_number','osBuildNumber','buildNumber')
                    Action1OsVersion=@('display_version','displayVersion','windows_release')
                }
                foreach ($key in $optional.Keys) {
                    if ($attrs[$key]) { continue }
                    $val=Get-FirstStringValue $src $optional[$key]
                    if (!$val -or $val -match '--For-Delete--|[\p{Cc}]' -or !(Get-SerialKey $val)) { continue }
                    if ($key -eq 'Action1OsBuild' -and $val -notmatch '^\d{4,6}(?:\.\d+)?$') { continue }
                    Add-Action1Attribute $attrs $key $val
                }
            }
        }
        foreach ($field in $attrs.Keys) {
            if ($field -cnotin $Allowed -or !([string]$attrs[$field]).Trim() -or $attrs[$field] -ieq '--For-Delete--') { throw 'Invalid attribute in inventory.' }
        }
        $selected.Add([pscustomobject]@{SourceId=$id;Name=$name;Serial=$sn;Attrs=$attrs;Addresses=$addresses;Listed=$listed;Details=$extra;DetailChecked=($null -ne $detail);DetailSerial=$ds;HoldReason=''})
        if ($DataLevel -eq 'Core' -and $pos % 100 -eq 0) { Write-Log "Read $pos of $($all.Count) Action1 device records." }
    }
    $script:context=''
    $clock.Stop()
    if ($selective) {
        Write-Log "Selective inventory: $($all.Count) listed, $detailCount identity checks. Adapter checks follow the ClearPass scan."
    } elseif ($DataLevel -ne 'Core') {
        Write-Log "Action1 detail pass complete. $detailCount responses validated in $([Math]::Round($clock.Elapsed.TotalSeconds,1))s."
    }
    $Stats.Devices=$selected.Count
    if ($serialOwners.Values -contains '') { $script:allowRemoval=$false }
    Write-Log "Action1 devices in scope=$($selected.Count) of $($all.Count). SkippedNoSerial=$($skippedIds.Count)."
    return $selected.ToArray()
}

function Get-CPRecord([string]$Id,[string]$Address) {
    if ($Id) {
        if ($Id -notmatch '^[1-9][0-9]*$') { throw 'Invalid ClearPass endpoint ID.' }
        $path="endpoint/$Id"
    } else { $path="endpoint/mac-address/$([uri]::EscapeDataString($Address))" }
    $ep=Invoke-RestWithRetry GET "$ClearPassBaseUrl/$path" $cpHeaders
    if (!$ep -or $ep -is [array] -or "$($ep.id)" -notmatch '^[1-9][0-9]*$' -or ($Id -and $Id -ne "$($ep.id)") -or
        (Normalize-Mac $ep.mac_address) -ne $Address -or $ep.status -notin 'Known','Unknown','Disabled') { throw 'Invalid ClearPass identity.' }
    if ($null -ne $ep.attributes -and $ep.attributes -isnot [pscustomobject] -and $ep.attributes -isnot [Collections.IDictionary]) {
        throw 'Invalid endpoint attributes.'
    }
    return $ep
}
function Test-AddressFree($Address) {
    try { $null=Get-CPRecord '' $Address; return $false }
    catch {
        if ([int]$_.Exception.Response.StatusCode -eq 404) { return $true }
        throw
    }
}
# Link a serial-less source to its existing records without trusting its
# previous serial for authorization. Old adapters and changed source IDs can
# link via the current inventory MAC list. Legacy data is a fallback only.
function Get-RecordAddresses($Endpoint) {
    $address=Normalize-Mac $Endpoint.mac_address
    if ($address) { $address }
    $raw=[string]$Endpoint.attributes.Action1MacAddresses
    if ([string]::IsNullOrWhiteSpace($raw)) { $raw=[string]$Endpoint.attributes.Action1MacsMatched }
    if ($raw) {
        foreach ($token in ($raw -split '[;,]')) {
            $address=Normalize-Mac $token
            if ($address) { $address }
        }
    }
}
function Protect-SkippedRecord($Endpoint) {
    $a=$Endpoint.attributes
    $owner=([string]$a.Action1EndpointId).Trim()
    $addresses=@(Get-RecordAddresses $Endpoint)
    $linked=$skippedIds.ContainsKey($owner)
    if (!$linked) {
        foreach ($mac in $addresses) {
            if ($skippedMacs.ContainsKey($mac)) { $linked=$true; break }
        }
    }
    if (!$linked) { return }
    if ($owner) { $heldOwners[$owner]=$true }
    foreach ($mac in $addresses) { $heldMacs[$mac]=$true }
    foreach ($field in 'Action1SerialNumber','Serial Number') {
        $prior=Get-SerialKey $a.$field
        if ($prior) { $heldSerials[$prior]=$true }
    }
}
function Test-SkippedRecord($Endpoint) {
    if (!$skippedIds.Count -or !$Endpoint) { return $false }
    $a=$Endpoint.attributes
    $owner=([string]$a.Action1EndpointId).Trim()
    if ($skippedIds.ContainsKey($owner) -or $heldOwners.ContainsKey($owner)) { return $true }
    foreach ($field in 'Action1SerialNumber','Serial Number') {
        $sn=Get-SerialKey $a.$field
        if ($sn -and $heldSerials.ContainsKey($sn)) { return $true }
    }
    foreach ($addr in (Get-RecordAddresses $Endpoint)) {
        if ($skippedMacs.ContainsKey($addr) -or $heldMacs.ContainsKey($addr)) { return $true }
    }
    return $false
}
function Test-SkippedLink($Device) {
    if (!$skippedIds.Count) { return $false }
    if ($skippedIds.ContainsKey($Device.SourceId) -or $heldOwners.ContainsKey($Device.SourceId) -or
        $heldSerials.ContainsKey($Device.Serial)) { return $true }
    foreach ($addr in $Device.Addresses) {
        if ($skippedMacs.ContainsKey($addr) -or $heldMacs.ContainsKey($addr)) { return $true }
    }
    return $false
}
function Read-CPInventory {
    $offset=0
    $limit=100
    $knownIds=@{}
    Write-Log "Starting ClearPass endpoint inventory. Page size=$limit."
    $lastPageLog=[Diagnostics.Stopwatch]::StartNew()
    $withAttributes=0
    $expected=$null
    do {
        $url="$ClearPassBaseUrl/endpoint?filter=%7B%7D&sort=%2Bid&offset=$offset&limit=$limit&calculate_count=false"
        $script:stage="ClearPass inventory offset=$offset limit=$limit"
        if ($FullLog) { Write-Log "Requesting ClearPass endpoints offset=$offset limit=$limit." }
        $root=Invoke-RestWithRetry GET $url $cpHeaders
        if ($null -eq $root -or $root.error -or $root.errors) { throw 'Invalid ClearPass page.' }
        $next=[bool]$root._links.next.href
        if ($root -is [array]) { $page=$root }
        elseif ($root._embedded.items -is [array]) { $page=$root._embedded.items }
        elseif ($root.items -is [array]) { $page=$root.items }
        elseif ($root._embedded.endpoints -is [array]) { $page=$root._embedded.endpoints }
        else { throw 'Unrecognized ClearPass page format.' }
        if ($next -and !$page.Count) { throw 'ClearPass paging stalled.' }
        if ("$($root.total)" -match '^[1-9]\d*$') {
            if ($null -ne $expected -and $expected -ne [int]$root.total) { throw 'ClearPass total changed.' }
            $expected=[int]$root.total
        }
        foreach ($ep in $page) {
            $key=[string]$ep.id
            if ($key -notmatch '^[1-9]\d*$' -or $knownIds.ContainsKey($key)) { throw 'Invalid or repeated ClearPass ID.' }
            $knownIds[$key]=$true
            $addr=Normalize-Mac $ep.mac_address
            if (!$addr) { continue }
            $record=$ep
            if ($macOwners.ContainsKey($addr) -and (!$ep.PSObject.Properties['attributes'] -or !$ep.status)) {
                $record=Get-CPRecord $key $addr
            }
            $a=$record.attributes
            $sid=([string]$a.Action1EndpointId).Trim()
            $stored=Get-SerialKey $a.Action1SerialNumber
            $native=Get-SerialKey $a.'Serial Number'
            if ($sid -or $stored -or $native) { $withAttributes++ }
            if ($skippedIds.Count -and ($sid -or $stored -or $skippedMacs.ContainsKey($addr))) {
                Protect-SkippedRecord $record
            }
            if (!$sid -and !$stored -and !$macOwners.ContainsKey($addr) -and !$serialOwners.ContainsKey($native)) { continue }
            if ($cpByMac.ContainsKey($addr)) { throw 'Repeated ClearPass MAC.' }
            $cpByMac[$addr]=$record
            if ($sid) { if (!$cpByOwner.ContainsKey($sid)) { $cpByOwner[$sid]=@() }; $cpByOwner[$sid] += $record }
            foreach ($sn in @($stored,$native)) {
                if (!$sn -or !$serialOwners.ContainsKey($sn)) { continue }
                if (!$cpBySerial.ContainsKey($sn)) { $cpBySerial[$sn]=@{} }
                $cpBySerial[$sn][$key]=$record
            }
        }
        $offset += $page.Count
        if ($offset -gt 2000000) { throw 'ClearPass page limit exceeded.' }
        if ($offset -and ($offset -eq $page.Count -or $offset % 500 -eq 0 -or $lastPageLog.Elapsed.TotalSeconds -ge 30)) {
            Write-Log "Read $offset ClearPass endpoints so far."
            $lastPageLog.Restart()
        }
        if ($expected -and $offset -eq $expected -and !$next) { break }
    } while ($next -or $page.Count -ge $limit)
    if (!$offset -or ($expected -and $offset -ne $expected)) { throw 'Empty or incomplete ClearPass inventory.' }
    if (!$withAttributes) {
        $script:allowRemoval=$false
        $script:canCreate=$false
        Write-Log 'No ClearPass identity attributes visible. Creation and retirement suspended.' 'WARN'
    }
    Write-Log "Read $offset ClearPass endpoints."
}
# A list-only view cannot establish that a previous adapter went away.
# Preflight every affected device before starting the write loop. This also
# lets all observed addresses take part in the normal shared-MAC checks.
function Get-AdapterCheckReason($Device) {
    $known=0
    if ($cpByOwner.ContainsKey($Device.SourceId)) {
        foreach ($prior in $cpByOwner[$Device.SourceId]) {
            if ($prior.status -ne 'Known') { continue }
            $known++
            $addr=Normalize-Mac $prior.mac_address
            if ($addr -notin $Device.Listed) { return 'Previous adapter missing from list' }
        }
    }
    if (!$PerAdapter -and $known -gt 1) { return 'Multiple Known endpoints' }
    foreach ($addr in $Device.Listed) {
        $prior=$cpByMac[$addr]
        if (!$prior -or $prior.status -eq 'Disabled') { continue }
        $a=$prior.attributes
        if ($a.Action1EndpointId -and $a.Action1EndpointId -ne $Device.SourceId) { continue }
        if (!$PerAdapter -and $prior.status -eq 'Unknown' -and $known -gt 0) { continue }
        $saved=[string]$a.Action1MacAddresses
        if ([string]::IsNullOrWhiteSpace($saved)) { $saved=[string]$a.Action1MacsMatched }
        if ($saved -match '\.\.\.\[truncated\]$') { return 'Incomplete previous MAC list' }
        foreach ($raw in ($saved -split '[;,]')) {
            $previous=Normalize-Mac $raw
            if ($previous -and $previous -notin $Device.Listed) { return 'Stored MAC missing from list' }
        }
    }
    return ''
}
function Confirm-SelectiveInterfaces($Inventory) {
    foreach ($dev in $Inventory) {
        if (!$dev.Serial -or !$dev.Listed.Count -or (Test-SkippedLink $dev)) { continue }
        $why=Get-AdapterCheckReason $dev
        # If an identity needed a detail lookup, verify the MAC set even when
        # no earlier ClearPass row is available to signal an adapter change.
        if (!$why -and !$dev.DetailChecked) { continue }
        $id=$dev.SourceId
        $script:context="Name=$(Safe-Label $dev.Name) | Action1ID=$(Safe-Label $id)"
        $script:stage='checking Action1 adapters before comparison'
        if (!$dev.DetailChecked) {
            Write-Log "Checking Action1 adapters. $why | $context"
            $sourceReads.Adapters++
            $detail=Get-SourceData -Id $id
            if (!$detail -or $detail.error -or $detail.errors -or $detail -is [array] -or (Get-SourceId $detail) -ne $id) {
                throw 'Missing or inconsistent device detail.'
            }
            $dev.DetailSerial=Get-SourceSerial $detail
            if ($dev.DetailSerial -and $dev.DetailSerial -ne $dev.Serial) { throw 'Inconsistent serial in device detail.' }
            $dev.Details=@(Get-DeviceMacs $detail | Sort-Object -Unique)
            $dev.DetailChecked=$true
            foreach ($mac in $dev.Details) { Index-Owner $macOwners $mac $id }
        }
        if (!$dev.DetailSerial -or $dev.DetailSerial -ne $dev.Serial -or
            ($dev.Listed -join ',') -ne ($dev.Details -join ',')) {
            $dev.HoldReason='AdapterListUnconfirmed'
            Write-Log "Holding this device. Serial or adapters not confirmed by detail response. $context" WARN
            continue
        }
    }
    $script:context=''
    Write-Log "Selective adapter preflight complete. Additional device requests=$($sourceReads.Adapters)."
}
function Test-Identity($Device,$Endpoint) {
    if (Test-SkippedRecord $Endpoint) { return 'ProtectedNoSerial' }
    if ($Endpoint.status -eq 'Disabled') { return 'Disabled' }
    if ($Endpoint.status -notin 'Unknown','Known') { return 'InvalidStatus' }
    $a=$Endpoint.attributes
    if ($a.Action1EndpointId -and ([string]$a.Action1EndpointId).Trim() -ne $Device.SourceId) { return 'Action1IDConflict' }
    foreach ($field in 'Action1SerialNumber','Serial Number','Google Serial Number','GoogleSerialNumber','Mosyle serial_number') {
        $v=Get-SerialKey $a.$field
        if ($v -and $v -ne $Device.Serial) { return 'SerialConflict' }
    }
    if (!$Device.Serial -and $a.Action1EndpointId -ne $Device.SourceId) { return 'MissingSerial' }
    return ''
}
function Test-OtherSource($A) {
    $allAttrs=ConvertTo-ShallowHashtable $A
    foreach ($key in $allAttrs.Keys) {
        if ($key -match '^(Mosyle |Google|ChromeOS)' -and $null -ne $allAttrs[$key]) { return $true }
    }
    return $false
}
function Get-AttributeDelta($Device,$Endpoint) {
    $existing=ConvertTo-ShallowHashtable $Endpoint.attributes
    $delta=@{}
    if ($existing.ContainsKey('Action1IsDeleted') -and !(Test-Action1AttributeEqual 'Action1IsDeleted' $existing.Action1IsDeleted 'false')) {
        $delta['Action1IsDeleted']='false'
    }
    foreach ($field in $Device.Attrs.Keys) {
        $value=$Device.Attrs[$field]
        if (!(Test-Action1AttributeEqual $field $existing[$field] $value)) { $delta[$field]=$value }
    }
    return $delta
}
function Get-StateHash([string]$Text) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-','') }
    finally { $sha.Dispose() }
}
function Get-MemberKey($Device,$Endpoint,$Address) {
    return Get-StateHash "$($Device.SourceId)|$($Device.Serial)|$($Endpoint.id)|$Address"
}
function Read-Membership {
    $scope=Get-StateHash "$Action1BaseUrl|$Action1OrgId|$Action1ClientId|$ClearPassBaseUrl"
    $script:statePath=Join-Path $PSScriptRoot ("Action1-"+$scope.Substring(0,24)+".state")
    if (!(Test-Path -LiteralPath $statePath)) {
        Write-Log 'No verified history for this organization yet. Unseen past devices stay in review.'
        return
    }
    if ((Get-Item -LiteralPath $statePath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Invalid membership file.' }
    foreach ($k in [IO.File]::ReadAllLines($statePath)) {
        if ($k -notmatch '^[0-9A-F]{64}$') { throw 'Invalid membership file.' }
        $state[$k]=$true
    }
}
function Save-Membership {
    $temp=$statePath+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
    try {
        [IO.File]::WriteAllLines($temp,[string[]]@($state.Keys | Sort-Object))
        if ([IO.File]::Exists($statePath)) {
            [IO.File]::Replace($temp,$statePath,[System.Management.Automation.Language.NullString]::Value)
        } else { [IO.File]::Move($temp,$statePath) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}

function Test-AtLimit {
    return (!$PreviewOnly -and $MaxPatches -gt 0 -and $Stats.Attempts -ge $MaxPatches)
}
function Submit-Change($Endpoint,$Body,$Address) {
    $Stats.Attempts++
    if ($null -eq $Endpoint) {
        $null=Invoke-RestWithRetry POST "$ClearPassBaseUrl/endpoint" $cpHeaders $Body
        $after=Get-CPRecord '' $Address
    } else {
        $null=Invoke-RestWithRetry PATCH "$ClearPassBaseUrl/endpoint/$($Endpoint.id)" $cpHeaders $Body
        $after=Get-CPRecord $Endpoint.id $Address
        $beforeKeys=ConvertTo-ShallowHashtable $Endpoint.attributes
        $afterKeys=ConvertTo-ShallowHashtable $after.attributes
        foreach ($k in $beforeKeys.Keys) {
            if (!$afterKeys.ContainsKey($k)) { throw 'Previously present endpoint attribute disappeared.' }
        }
    }
    if ($ClearPassRequestDelayMs -gt 0) { Start-Sleep -Milliseconds $ClearPassRequestDelayMs }
    return $after
}
function Sync-Address($Device,$Address,$Related) {
    $ep=$cpByMac[$Address]
    $script:context=Device-Label $Device $ep $Address
    $Stats.Checked++
    if ($macOwners[$Address] -ne $Device.SourceId -or $Address -notin $Device.Listed) {
        Report-Device $Device $ep $Address Review 'SharedOrDetailOnlyMAC'
        return $false
    }
    $match='Action1 Serial + MAC'
    if ($null -eq $ep) {
        if (!$Device.Serial) { Report-Device $Device $ep $Address Review 'MissingSerial'; return $false }
        if (!$CreateMissing) { Report-Device $Device $ep $Address Skipped 'CreationDisabled'; return $false }
        if (!$canCreate) { Report-Device $Device $ep $Address Review 'IncompleteClearPassInventory'; return $false }
        foreach ($candidate in $Related) {
            if (Test-Identity $Device $candidate) { Report-Device $Device $ep $Address Review 'ConflictingOrDisabledIdentity'; return $false }
        }
        $match='New MAC'
        $verb='Create'
        $delta=$Device.Attrs
    } else {
        $problem=Test-Identity $Device $ep
        if ($problem) { Report-Device $Device $ep $Address Review $problem; return $false }
        if (!(Get-SerialKey $ep.attributes.Action1SerialNumber)) {
            if (Get-SerialKey $ep.attributes.'Serial Number') { $match='Serial Number + MAC' }
            elseif ($ep.attributes.Action1EndpointId) { $match='Action1 ID + MAC' }
            else { $match='Unique MAC (no serial)' }
        }
        $verb='Update'
        $delta=Get-AttributeDelta $Device $ep
        if (($delta.Count -or $ep.status -eq 'Unknown') -and !$PreviewOnly -and !(Test-AtLimit)) {
            $ep=Get-CPRecord $ep.id $Address
            if (Test-Identity $Device $ep) { Report-Device $Device $ep $Address Review 'ChangedDuringSync'; return $false }
            $delta=Get-AttributeDelta $Device $ep
        }
        if (!$delta.Count -and $ep.status -eq 'Known') {
            Report-Device $Device $ep $Address Unchanged '' '' 'Known' $match
            if ($Device.Serial) { $state[(Get-MemberKey $Device $ep $Address)]=$true }
            return $true
        }
    }
    $fields=@($delta.Keys | Sort-Object)
    if ($ep.status -ne 'Known') { $fields=@('status')+$fields }
    $fields=$fields -join ', '
    if (Test-AtLimit) { Report-Device $Device $ep $Address Limited 'WriteLimit' $fields; return $false }
    if (!$ep -and !(Test-AddressFree $Address)) {
        Report-Device $Device $ep $Address Review 'TargetMACInUse'
        return $false
    }
    if ($PreviewOnly) { Report-Device $Device $ep $Address "Would$verb" '' $fields Known $match; return $true }
    $body=@{}
    if (!$ep) { $body.mac_address=$Address }
    if ($ep.status -ne 'Known') { $body.status='Known' }
    if ($delta.Count) { $body.attributes=$delta }
    $script:stage="ClearPass $verb and readback"
    $after=Submit-Change $ep $body $Address
    if ($after.status -ne 'Known' -or (Test-Identity $Device $after) -or (Get-AttributeDelta $Device $after).Count) { throw 'Unverified endpoint write.' }
    $cpByMac[$Address]=$after
    if ($Device.Serial) { $state[(Get-MemberKey $Device $after $Address)]=$true }
    if (!$ep) { $ep=[pscustomobject]@{id=$after.id;status='';attributes=@{}} }
    Report-Device $Device $ep $Address "${verb}d" '' $fields Known $match
    return $true
}
function Test-PriorOwnership($Device,$Endpoint,$Address,$Extra=$false) {
    if (!$Device.Serial -or !$Device.SourceId -or !$Address -or
        $Endpoint.attributes.Action1EndpointId -ne $Device.SourceId -or
        (Get-SerialKey $Endpoint.attributes.Action1SerialNumber) -ne $Device.Serial -or
        (Test-Identity $Device $Endpoint) -or (Test-OtherSource $Endpoint.attributes) -or
        (!$Extra -and $macOwners.ContainsKey($Address))) { return $false }
    if ($Extra) {
        return ($macOwners[$Address] -eq $Device.SourceId -and $Address -in $Device.Listed -and $Address -in $Device.Details)
    }
    # An old duplicate must never override a populated inventory list.
    $history = [string]$Endpoint.attributes.Action1MacAddresses
    if ([string]::IsNullOrWhiteSpace($history)) {
        $history = [string]$Endpoint.attributes.Action1MacsMatched
    }
    if ([string]::IsNullOrWhiteSpace($history) -or $history -match '\.\.\.\[truncated\]$') { return $false }
    $past = @(($history -split '[;,]') | ForEach-Object { Normalize-Mac $_ })
    return ($Address -in $past)
}
function Retire-Address($Device,$Endpoint,[string]$Reason,[bool]$Ready,[string]$Primary='') {
    $isExtra=($Reason -eq 'ExtraAdapter')
    $address=Normalize-Mac $Endpoint.mac_address
    $script:context=Device-Label $Device $Endpoint $address
    $script:stage='checking obsolete MAC'
    $Stats.Checked++
    if ($Endpoint.status -eq 'Disabled') { Report-Device $Device $Endpoint $address Skipped Disabled; return }
    $removed=$Reason -eq 'DeviceRemoved'
    $flagRemoval=$removed -and ($useInventory -or $null -ne $Endpoint.attributes.Action1IsDeleted)
    $needsFlag=$flagRemoval -and !(Test-Action1AttributeEqual 'Action1IsDeleted' $Endpoint.attributes.Action1IsDeleted 'true')
    $alreadyUnknown=$Endpoint.status -eq 'Unknown'
    if ($alreadyUnknown -and (!$needsFlag -or !$state.ContainsKey((Get-MemberKey $Device $Endpoint $address)))) {
        Report-Device $Device $Endpoint $address AlreadyUnknown $Reason; return
    }
    if (Test-SkippedRecord $Endpoint) { Report-Device $Device $Endpoint $address Review 'ProtectedNoSerial'; return }
    if (!$allowRemoval -or !$Ready) { Report-Device $Device $Endpoint $address Review 'RetirementNotConfirmed'; return }
    if (!(Test-PriorOwnership $Device $Endpoint $address $isExtra)) { Report-Device $Device $Endpoint $address Review 'UnconfirmedOwnership'; return }
    $key=Get-MemberKey $Device $Endpoint $address
    if ($Reason -eq 'DeviceRemoved') {
        if (!$state.ContainsKey($key)) { Report-Device $Device $Endpoint $address Review 'NoPriorMembership'; return }
        if ($sourceIds.ContainsKey($Device.SourceId) -or $serialOwners.ContainsKey($Device.Serial)) {
            Report-Device $Device $Endpoint $address Review 'SourceIdentityStillPresent'; return
        }
        if (!$missingChecks.ContainsKey($Device.SourceId)) {
            $missingChecks[$Device.SourceId]=$false
            $sourceReads.MissingDevice++
            Write-Log "Checking missing Action1 device by ID | $context"
            try { $null=Get-SourceData -Id $Device.SourceId }
            catch {
                if ([int]$_.Exception.Response.StatusCode -ne 404) { throw }
                $missingChecks[$Device.SourceId]=$true
            }
        }
        if (!$missingChecks[$Device.SourceId]) { Report-Device $Device $Endpoint $address Review 'Action1StillPresent'; return }
    } else {
        if ($selective -and (!$Device.DetailChecked -or !$Device.DetailSerial -or $Device.DetailSerial -ne $Device.Serial)) {
            Report-Device $Device $Endpoint $address Review 'AdapterIdentityUnconfirmed'
            return
        }
        if (!$Device.Listed.Count -or (($Device.Listed -join ',') -ne ($Device.Details -join ','))) {
            Report-Device $Device $Endpoint $address Review 'AdapterListUnconfirmed'; return
        }
    }
    $changedFields=if ($alreadyUnknown) { 'Action1IsDeleted' } elseif ($needsFlag) { 'status, Action1IsDeleted' } else { 'status' }
    if ($PreviewOnly) {
        $previewVerb=if ($alreadyUnknown) { 'WouldUpdate' } else { 'WouldMarkUnknown' }
        Report-Device $Device $Endpoint $address $previewVerb $Reason $changedFields Unknown; return
    }
    if (Test-AtLimit) { Report-Device $Device $Endpoint $address Limited 'WriteLimit' $changedFields; return }
    if ($Reason -in 'AdapterRemoved','ExtraAdapter') {
        $mustCheck=if ($Primary) { @($Primary) } else { $Device.Listed }
        foreach ($addr in $mustCheck) {
            if ($addr -eq $address -or !$cpByMac[$addr].id) { Report-Device $Device $Endpoint $address Review 'PrimaryUnverified'; return }
            $active=Get-CPRecord $cpByMac[$addr].id $addr
            if ($active.status -ne 'Known' -or $active.attributes.Action1EndpointId -ne $Device.SourceId -or
                (Get-SerialKey $active.attributes.Action1SerialNumber) -ne $Device.Serial -or
                (Test-Identity $Device $active) -or (Get-AttributeDelta $Device $active).Count) {
                Report-Device $Device $Endpoint $address Review 'ReplacementNotVerified'; return
            }
        }
    }
    $fresh=Get-CPRecord $Endpoint.id $address
    if ($fresh.status -ne $Endpoint.status -or $fresh.status -notin 'Known','Unknown' -or
        !(Test-PriorOwnership $Device $fresh $address $isExtra)) {
        Report-Device $Device $fresh $address Review 'ChangedDuringSync'; return
    }
    $script:stage='verifying Unknown status'
    $body=@{}
    if (!$alreadyUnknown) { $body.status='Unknown' }
    if ($removed -and ($flagRemoval -or $null -ne $fresh.attributes.Action1IsDeleted)) {
        $flagRemoval=$true
        if (!(Test-Action1AttributeEqual 'Action1IsDeleted' $fresh.attributes.Action1IsDeleted 'true')) {
            $body.attributes=@{Action1IsDeleted='true'}
        }
    }
    if (!$body.Count) { Report-Device $Device $fresh $address AlreadyUnknown $Reason; return }
    $after=Submit-Change $fresh $body $address
    if ($after.status -ne 'Unknown' -or !(Test-PriorOwnership $Device $after $address $isExtra) -or
        ($flagRemoval -and !(Test-Action1AttributeEqual 'Action1IsDeleted' $after.attributes.Action1IsDeleted 'true'))) {
        throw 'Unverified status change.'
    }
    if ($removed) { $state.Remove($key) }
    $completedVerb=if ($alreadyUnknown) { 'Updated' } else { 'MarkedUnknown' }
    Report-Device $Device $fresh $address $completedVerb $Reason $changedFields Unknown
}
# Select one address for the managed row. Prefer a Known match over an
# unnecessary switch of primary, then use stable MAC ordering to resolve ties.
function Get-PrimaryAddress($Device) {
    $best=''
    $rank=1000
    foreach ($addr in ($Device.Listed | Sort-Object -Unique)) {
        if ($macOwners[$addr] -ne $Device.SourceId) { continue }
        $candidate=$cpByMac[$addr]
        if ($null -eq $candidate) { $score=50 }
        else {
            if (Test-Identity $Device $candidate) { continue }
            $a=$candidate.attributes
            $sid=Get-SerialKey $a.Action1SerialNumber
            $native=Get-SerialKey $a.'Serial Number'
            if ($a.Action1EndpointId -eq $Device.SourceId -and $sid -eq $Device.Serial) { $score=0 }
            elseif ($a.Action1EndpointId -eq $Device.SourceId -or $sid -eq $Device.Serial -or $native -eq $Device.Serial) { $score=1 }
            else { $score=20 }
            if ($candidate.status -ne 'Known') { $score+=5 }
        }
        if ($score -lt $rank) { $rank=$score; $best=$addr }
    }
    return $best
}

function Sync-SingleRecord($Device,$Related) {
    if (!$Device.Serial) {
        Report-Device $Device $null '' Review 'NoUsableSerial'
        return
    }
    $primary=Get-PrimaryAddress $Device
    if (!$primary) {
        foreach ($addr in $Device.Addresses) {
            $row=$cpByMac[$addr]
            $why=if ($row) { Test-Identity $Device $row }
            if (!$why) { $why='SharedOrUnverifiedMAC' }
            Report-Device $Device $row $addr Review $why
        }
        return
    }
    $selected=$cpByMac[$primary]
    foreach ($other in $Related.Values) {
        $why=Test-Identity $Device $other
        if ($why -and ($why -ne 'Disabled' -or !$selected -or $selected.status -ne 'Known')) {
            Report-Device $Device $other (Normalize-Mac $other.mac_address) Review $why
            return
        }
    }
    $script:stage='verifying primary endpoint'
    $ready=Sync-Address $Device $primary @($Related.Values)
    foreach ($prior in ($Related.Values | Sort-Object id)) {
        $addr=Normalize-Mac $prior.mac_address
        if ($addr -eq $primary) { continue }
        if ($prior.attributes.Action1EndpointId -ne $Device.SourceId) {
            Report-Device $Device $prior $addr Review 'DifferentOrMissingAction1ID'
            continue
        }
        $reason=if ($addr -in $Device.Addresses) { 'ExtraAdapter' } else { 'AdapterRemoved' }
        Retire-Address $Device $prior $reason $ready $primary
    }
    foreach ($addr in $Device.Addresses) {
        if ($addr -eq $primary) { continue }
        $ep=$cpByMac[$addr]
        if ($ep -and $Related.ContainsKey([string]$ep.id)) { continue }
        if ($macOwners[$addr] -ne $Device.SourceId -or $addr -notin $Device.Listed) {
            Report-Device $Device $ep $addr Review 'SharedOrDetailOnlyMAC'
        } elseif ($ep -and $ep.status -eq 'Known') {
            Report-Device $Device $ep $addr Review 'ExtraNotOwnedByAction1'
        } elseif ($FullLog) { Report-Device $Device $ep $addr Skipped 'SecondaryInventoryOnly' }
    }
}

function Sync-Device($Device) {
    $script:stage='comparing active interfaces'
    if (!$Device.Serial) { Report-Device $Device $null ($Device.Addresses -join ', ') Skipped 'NoUsableSerial'; return }
    if (Test-SkippedLink $Device) { Report-Device $Device $null ($Device.Addresses -join ', ') Review 'ProtectedNoSerial'; return }
    if ($selective) {
        $reason=$Device.HoldReason
        if (!$Device.Serial) { $reason='NoUsableSerial' }
        elseif (!$Device.Listed.Count) { $reason='NoListedMAC' }
        if ($reason) { Report-Device $Device $null ($Device.Addresses -join ', ') Review $reason; return }
    }
    $related=@{}
    if ($Device.Serial -and $cpBySerial.ContainsKey($Device.Serial)) {
        foreach ($e in $cpBySerial[$Device.Serial].Values) { $related[[string]$e.id]=$e }
    }
    if ($cpByOwner.ContainsKey($Device.SourceId)) {
        foreach ($e in $cpByOwner[$Device.SourceId]) { $related[[string]$e.id]=$e }
    }
    if ($Device.Serial -and $serialOwners[$Device.Serial] -ne $Device.SourceId) {
        Report-Device $Device $null '' Review 'DuplicateSerial'; return
    }
    if (!$Device.Addresses.Count) { Report-Device $Device $null '' Review 'NoValidMAC'; return }
    if (!$PerAdapter) { Sync-SingleRecord $Device $related; return }
    $ready=$true
    foreach ($addr in $Device.Addresses) {
        $script:stage='comparing active MAC'
        if (!(Sync-Address $Device $addr @($related.Values))) { $ready=$false }
    }
    foreach ($prior in ($related.Values | Sort-Object id)) {
        $addr=Normalize-Mac $prior.mac_address
        if ($addr -in $Device.Addresses) { continue }
        if ($prior.attributes.Action1EndpointId -ne $Device.SourceId) {
            Report-Device $Device $prior $addr Review 'SerialMatchDifferentOrMissingAction1ID'
            continue
        }
        Retire-Address $Device $prior 'AdapterRemoved' $ready
    }
}

$oldTls=$null
$canCreate=$true
$missingChecks=@{}
try {
    $stage='acquiring run lock'
    $lock=[IO.File]::Open((Join-Path $PSScriptRoot 'Action1Sync.lock'),'OpenOrCreate','ReadWrite','None')
    Initialize-OutputFiles
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $oldTls=[Net.ServicePointManager]::SecurityProtocol
        [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
    }
    $stage='checking settings'
    Assert-Configuration
    if ($Serial -and !(Get-SerialKey $Serial)) { throw 'Invalid serial filter.' }
    Read-Membership
    $stage='Action1 inventory and detail validation'
    $sourceRenew=[datetime]::MinValue
    $devices=@(Read-Devices)
    if ($useInventory) {
        Read-InventoryReports $devices
        foreach ($dev in $devices) {
            foreach ($field in $dev.Attrs.Keys) {
                if ($field -cnotin $Allowed -or !([string]$dev.Attrs[$field]).Trim() -or $dev.Attrs[$field] -ieq '--For-Delete--') {
                    throw 'Invalid report attribute.'
                }
            }
        }
    }
    if (!$allowRemoval) { Write-Log 'Automatic retirement suspended for this run due to partial scope, unavailable totals or incomplete identities.' WARN }
    $stage='ClearPass inventory'
    $cppmToken=Get-ClearPassToken
    $cpHeaders=@{Authorization="Bearer $cppmToken";Accept='application/json'}
    Read-CPInventory
    if ($selective) { Confirm-SelectiveInterfaces $devices }
    if ($skippedIds.Count) {
        $gate=if ($allowRemoval) { 'enabled for verified, unrelated records' } else { 'suspended for this run' }
        Write-Log "SkippedNoSerial=$($skippedIds.Count). Automatic retirement $gate."
    }
    Write-Log "Starting ClearPass comparison for $($devices.Count) Action1 devices."
    $comparedCount=0
    $compareClock=[Diagnostics.Stopwatch]::StartNew()
    foreach ($device in $devices) {
        Sync-Device $device
        $comparedCount++
        if ($comparedCount % 10 -eq 0 -or $comparedCount -eq $devices.Count -or $compareClock.Elapsed.TotalSeconds -ge 30) {
            Write-Log "ClearPass comparison $comparedCount/$($devices.Count) complete."
            $compareClock.Restart()
        }
    }
    if (!$filtered -and $DataLevel -ne 'Core') {
        Write-Log 'Checking previously managed ClearPass records for devices missing from Action1.'
        foreach ($id in ($cpByOwner.Keys | Sort-Object)) {
            if ($sourceIds.ContainsKey($id)) { continue }
            foreach ($prior in $cpByOwner[$id]) {
                $past=[pscustomobject]@{SourceId=$id;Name=$prior.attributes.Action1EndpointName;Serial=(Get-SerialKey $prior.attributes.Action1SerialNumber);Attrs=@{}}
                Retire-Address $past $prior 'DeviceRemoved' $true
            }
        }
    }
    $context=''
    if (!$PreviewOnly -and $allowRemoval) {
        $stage='saving verified membership'
        Save-Membership
    }
    $runComplete=$true
} catch {
    $runFailed=$true
    $why=if ($_.Exception.Response.StatusCode) { "HTTP $([int]$_.Exception.Response.StatusCode)" }
        elseif ($_.Exception.Message -match '^(Missing required setting:|Unverified |Invalid |Unrecognized |Missing or inconsistent |Inconsistent serial |Empty or incomplete |Repeated |Action1 (total|page limit)|ClearPass (total|page limit)|Previously present |Unexpected page size|Excess Action1 )') {
            $_.Exception.Message
        } else { "$($_.Exception.GetType().Name)" }
    Write-Log "Failed during $stage at line $($_.InvocationInfo.ScriptLineNumber). $why | $context" ERROR
} finally {
    try {
        if ($null -ne $oldTls) { [Net.ServicePointManager]::SecurityProtocol=$oldTls }
        if ($logReady) {
            $summary=($Stats.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' '
            $reads=($sourceReads.GetEnumerator() | Measure-Object -Property Value -Sum).Sum
            Write-Log "Action1 inventory lookups=$reads | Pages=$($sourceReads.Pages) | Identity=$($sourceReads.Identity) | Adapters=$($sourceReads.Adapters) | MissingDevice=$($sourceReads.MissingDevice) | FullDetails=$($sourceReads.FullDetails) | Excludes OAuth and retries."
            if ($useInventory) { Write-Log "Action1 report and catalog pages requested=$($sourceReads.Reports) (included in inventory lookups)." }
            Write-Log "SUMMARY $summary"
            if ($ExportCsv -and $rows.Count) {
                $outPath=Join-Path $LogDirectory ('Action1-to-Clearpass-'+$started.ToString('yyyyMMdd-HHmmss-fff',[Globalization.CultureInfo]::InvariantCulture)+'.csv')
                $rows | Export-Csv -LiteralPath $outPath -NoTypeInformation -Encoding UTF8 -NoClobber
                Write-Log "CSV report $outPath"
            }
            if ($runComplete) { Write-Log 'Sync completed.' }
            else { Write-Log 'Incomplete run. Review the error before continuing.' ERROR }
        }
    } finally { if ($null -ne $lock) { $lock.Dispose() } }
}
if ($runFailed) { exit 1 }
