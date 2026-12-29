# ChromeOS inventory uses GAM 7. Configure ClearPass in the ChromeOS section of secrets.psd1.
[CmdletBinding()]
param(
    [string]$ClearPassBaseUrl = "https://clearpass.dcchoctaws.net",
    [string]$ClearPassClientId = "",
    [string]$ClearPassClientSecret = $env:CLEARPASS_CLIENT_SECRET,
    [string]$ClearPassToken = "",
    [string]$GamPath = "gam",
    [switch]$Apply,
    # With -Apply, create missing ACTIVE device interfaces as Unknown by default. Without it, preview only.
    [switch]$CreateMissing,
    # Opt in to Known on active, unique MAC matches and new devices.
    [switch]$MarkKnown,
    # Only verified Known matches become Unknown. Never create inactive devices.
    [switch]$MarkUnknownInactive,
    [switch]$WhatIfMode,
    [switch]$Setup,
    [ValidateRange(0,2147483647)][int]$MaxDevices = 0,
    [ValidateRange(0,2147483647)][int]$MaxPatches = 0,

    [string]$CredentialPath = "$env:LOCALAPPDATA\GoogleClearPass\credential.xml",
    [int]$ClearPassPageSize = 100,

    [int]$MaxValueLength = 1000,
    [string]$LogDirectory = "C:\bats\logs\GoogleClearPassLogs",
    # If specified, only process this one serial number.
    [string]$TestSerial = ""
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$DryRun = -not $Apply -or $WhatIfMode
if ($Apply -and $WhatIfMode) { throw "Choose Apply or WhatIfMode, not both." }

# Use only the ChromeOS section. Explicit parameters and CLEARPASS_CLIENT_SECRET take priority.
$secretsPath = Join-Path $PSScriptRoot 'secrets.psd1'
if (Test-Path -LiteralPath $secretsPath -PathType Leaf) {
    try {
        $chromeSettings = (Import-PowerShellDataFile -LiteralPath $secretsPath -ErrorAction Stop)['ChromeOS']
    } catch {
        throw 'Could not load secrets.psd1. Check its syntax and file permissions.'
    }
    if ($chromeSettings) {
        if (-not $PSBoundParameters.ContainsKey('ClearPassBaseUrl') -and $chromeSettings['ClearPassBaseUrl']) {
            $ClearPassBaseUrl = $chromeSettings['ClearPassBaseUrl']
        }
        if (-not $PSBoundParameters.ContainsKey('ClearPassClientId')) {
            $ClearPassClientId = $chromeSettings['ClearPassClientId']
        }
        if (-not $PSBoundParameters.ContainsKey('ClearPassClientSecret') -and -not $ClearPassClientSecret) {
            $ClearPassClientSecret = $chromeSettings['ClearPassClientSecret']
        }
        # An explicit empty token lets the caller select OAuth.
        if (-not $PSBoundParameters.ContainsKey('ClearPassToken')) {
            $ClearPassToken = $chromeSettings['ClearPassToken']
        }
    }
}

if ($Setup) {
    $credential = Get-Credential -UserName $ClearPassClientId -Message "Enter ClearPass OAuth client secret as password"
    if ($null -eq $credential) { throw "Setup cancelled" }
    New-Item -ItemType Directory -Force -Path (Split-Path $CredentialPath) | Out-Null
    $credential | Export-Clixml -Path $CredentialPath
    Write-Host "Credential saved for this Windows account and computer."
    return
}
if (-not $ClearPassToken -and -not $ClearPassClientSecret -and (Test-Path $CredentialPath)) {
    $credential = Import-Clixml $CredentialPath
    $ClearPassClientId = $credential.UserName
    $ClearPassClientSecret = $credential.GetNetworkCredential().Password
}
# -----------------------------------------------------------------------------
# TLS / certificate handling
# -----------------------------------------------------------------------------
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
# ClearPass deployments commonly use an internal/private PKI.
# Certificate validation remains enabled.

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------
if (-not (Test-Path $LogDirectory)) {
    New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
}
$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$LogFile = Join-Path $LogDirectory "GoogleClearPassSync-v10-$Timestamp.log"
$CsvReport = Join-Path $LogDirectory "GoogleClearPassSync-v10-$Timestamp.csv"
function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO","WARN","ERROR","DEBUG")]
        [string]$Level = "INFO"
    )
    $line = "{0} [{1}] {2}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Level, $Message
    Write-Host $line
    Add-Content -Path $LogFile -Value $line
}
# -----------------------------------------------------------------------------
# Utility functions
# -----------------------------------------------------------------------------
function Normalize-Serial {
    param([object]$Value)
    if ($null -eq $Value) { return "" }
    return ([string]$Value).Trim().ToUpperInvariant()
}
function Convert-ToClearPassString {
    param(
        [object]$Value,
        [int]$MaxLength
    )
    if ($null -eq $Value) { return $null }
    # GAM CSV output is already mostly scalar. This also handles an object/array
    # safely if a future GAM version returns something richer.
    if (($Value -is [System.Collections.IEnumerable]) -and
        -not ($Value -is [string])) {
        try {
            $Value = $Value | ConvertTo-Json -Compress -Depth 10
        }
        catch {
            $Value = [string]$Value
        }
    }
    $s = ([string]$Value).Trim()
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    # Remove NUL/control characters that can make an API payload unhappy.
    $s = $s -replace "`0", ""
    $s = $s -replace "[\x00-\x08\x0B\x0C\x0E-\x1F]", " "
    if ($s.Length -gt $MaxLength) {
        $s = $s.Substring(0, $MaxLength)
    }
    return $s
}
function Get-PropertyValue {
    param(
        [object]$Object,
        [string[]]$Names
    )
    foreach ($name in $Names) {
        $p = $Object.PSObject.Properties[$name]
        if ($null -ne $p) {
            return $p.Value
        }
    }
    return $null
}
# -----------------------------------------------------------------------------
# ClearPass OAuth
# -----------------------------------------------------------------------------
function Invoke-CurlJson {
    param(
        [ValidateSet("GET","PATCH","POST")]
        [string]$Method,
        [string]$Uri,
        [hashtable]$Headers = @{},
        [object]$Body = $null
    )
    $bodyFile = $null
    try {
        # IMPORTANT:
        # Do not use Start-Process -ArgumentList here. Windows PowerShell 5.1
        # can re-split argument values containing spaces, which breaks headers
        # such as:
        #   Authorization: Bearer \<token>
        #
        # The call operator (&) with an argument array preserves each header as
        # one argument to curl.exe.
        $curlArgs = @("-sS", "--fail", "--connect-timeout", "30", "--max-time", "180", "-X", $Method)
        foreach ($key in $Headers.Keys) {
            $curlArgs += "-H"
            $curlArgs += ("{0}: {1}" -f $key, $Headers[$key])
        }
        if ($null -ne $Body) {
            $bodyFile = Join-Path $env:TEMP ("clearpass-curl-body-" + [guid]::NewGuid().ToString("N") + ".json")
            # Write UTF-8 without BOM for curl JSON payloads.
            $json = $Body | ConvertTo-Json -Depth 20 -Compress
            [System.IO.File]::WriteAllText(
                $bodyFile,
                $json,
                (New-Object System.Text.UTF8Encoding($false))
            )
            $curlArgs += "-H"
            $curlArgs += "Content-Type: application/json"
            $curlArgs += "--data-binary"
            $curlArgs += ("@" + $bodyFile)
        }
        $lookup = $Method -eq 'GET' -and $Uri -like '*/api/endpoint/mac-address/*'
        if ($lookup) {
            $curlArgs = @($curlArgs | Where-Object { $_ -ne '--fail' })
            $curlArgs += @('--write-out', 'HTTPSTATUS%{http_code}')
        }
        $curlArgs += $Uri
        # Capture stdout. curl -sS keeps the progress meter suppressed but
        # still emits genuine errors to stderr.
        $rawLines = @(& curl.exe @curlArgs)
        $exitCode = $LASTEXITCODE
        $raw = ($rawLines -join [Environment]::NewLine)
        if ($exitCode -ne 0) {
            throw "curl.exe failed with exit code $exitCode. $raw"
        }
        if ($lookup) {
            if ($raw -notmatch 'HTTPSTATUS([0-9]{3})$') { throw 'Missing lookup HTTP status.' }
            $http = $Matches[1]
            if ($http -eq '404') { return [pscustomobject]@{LookupMissing=$true} }
            if ($http -ne '200') { throw "MAC lookup failed HTTP $http" }
            $raw = $raw -replace 'HTTPSTATUS[0-9]{3}$',''
            if (!$raw.Trim()) { throw 'Empty MAC lookup response.' }
        }
        if ([string]::IsNullOrWhiteSpace($raw)) {
            return $null
        }
        try {
            return $raw | ConvertFrom-Json
        }
        catch {
            throw "ClearPass returned non-JSON data. First 500 characters: $($raw.Substring(0, [Math]::Min(500, $raw.Length)))"
        }
    }
    finally {
        if ($bodyFile) {
            Remove-Item $bodyFile -Force -ErrorAction SilentlyContinue
        }
    }
}
function Get-ClearPassAccessToken {
    if (-not [string]::IsNullOrWhiteSpace($ClearPassToken)) {
        Write-Log "Using ClearPass access token supplied to script."
        return $ClearPassToken.Trim()
    }
    if ([string]::IsNullOrWhiteSpace($ClearPassClientId) -or [string]::IsNullOrWhiteSpace($ClearPassClientSecret)) {
        throw 'Provide ClearPassToken or both ClearPassClientId and ClearPassClientSecret in the ChromeOS section of secrets.psd1, or use -Setup.'
    }
    Write-Log "Requesting ClearPass OAuth token using curl.exe."
    $body = @{
        grant_type    = "client_credentials"
        client_id     = $ClearPassClientId
        client_secret = $ClearPassClientSecret
    }
    $response = Invoke-CurlJson `
        -Method POST `
        -Uri "$ClearPassBaseUrl/api/oauth" `
        -Headers @{ Accept = "application/json" } `
        -Body $body
    if ($null -eq $response -or -not $response.access_token) {
        throw "ClearPass did not return access_token."
    }
    Write-Log "ClearPass OAuth token obtained."
    return [string]$response.access_token
}
function Invoke-ClearPassRest {
    param(
        [ValidateSet("GET","PATCH","POST")]
        [string]$Method,
        [string]$Uri,
        [string]$Token,
        [object]$Body = $null
    )
    $headers = @{
        Authorization = "Bearer $Token"
        Accept        = "application/json"
    }
    return Invoke-CurlJson `
        -Method $Method `
        -Uri $Uri `
        -Headers $headers `
        -Body $Body
}
# -----------------------------------------------------------------------------
# GAM
# -----------------------------------------------------------------------------
function Get-GamStatusRows {
    param([ValidateSet("provisioned","disabled","deprovisioned")][string]$QueryStatus)
    Write-Log "Running GAM for $QueryStatus ChromeOS inventory."
    $gamStdout = Join-Path $env:TEMP "gam-cros-$QueryStatus-$Timestamp.csv"
    $gamStderr = Join-Path $env:TEMP "gam-cros-$QueryStatus-$Timestamp.err"
    $fields = ($ChromeMap.Keys | ForEach-Object { ($_ -split '[.]')[0] } | Select-Object -Unique) -join ','
    $gamArgs = @('print','cros','query',"status:$QueryStatus")
    $gamArgs += @('fields',$fields,'nolists')
    Write-Log ("GAM command: {0} {1}" -f $GamPath, ($gamArgs -join " "))
    try {
        $proc = Start-Process `
            -FilePath $GamPath `
            -ArgumentList $gamArgs `
            -Wait `
            -PassThru `
            -NoNewWindow `
            -RedirectStandardOutput $gamStdout `
            -RedirectStandardError $gamStderr
    }
    catch {
        throw "Unable to start GAM at '$GamPath'. $($_.Exception.Message)"
    }
    if (Test-Path $gamStderr) {
        $errText = ([string]::Concat("", (Get-Content $gamStderr -Raw))).Trim()
        if ($errText) {
            Write-Log "GAM status/output: $errText" "DEBUG"
        }
    }
    if ($proc.ExitCode -ne 0) {
        $errText = ""
        if (Test-Path $gamStderr) {
            $errText = Get-Content $gamStderr -Raw
        }
        throw "GAM exited with code $($proc.ExitCode). $errText"
    }
    if (-not (Test-Path $gamStdout)) {
        throw "GAM did not produce an output file."
    }
    $devices = @(Import-Csv -Path $gamStdout -Encoding UTF8)
    Remove-Item $gamStdout -Force -ErrorAction SilentlyContinue
    Remove-Item $gamStderr -Force -ErrorAction SilentlyContinue
    Write-Log "GAM returned $($devices.Count) ChromeOS device(s)."
    if (!$devices.Count) { return }
    foreach ($column in 'status','serialNumber','deviceId') {
        if (!$devices[0].PSObject.Properties[$column]) { throw "Missing $column in GAM results." }
    }
    return $devices
}
# -----------------------------------------------------------------------------
# ClearPass endpoint retrieval
# -----------------------------------------------------------------------------
function Get-ClearPassEndpoints {
    param([string]$Token)
    Write-Log "Downloading ClearPass endpoints."
    $all = New-Object System.Collections.Generic.List[object]
    $offset = 0
    while ($true) {
        $filter = [uri]::EscapeDataString("{}")
        $sort = [uri]::EscapeDataString("+id")
        $uri = "$ClearPassBaseUrl/api/endpoint?filter=$filter&sort=$sort&offset=$offset&limit=$ClearPassPageSize&calculate_count=false"
        Write-Log "ClearPass endpoint page: offset=$offset limit=$ClearPassPageSize" "DEBUG"
        $response = Invoke-ClearPassRest -Method GET -Uri $uri -Token $Token
        # ClearPass API versions can wrap collection results differently.
        # Use PSObject.Properties rather than direct property access because
        # Set-StrictMode makes missing JSON properties throw an exception.
        $items = @()
        if ($null -eq $response) {
            throw "ClearPass returned an empty response for endpoint page offset=$offset."
        }
        # If ClearPass returned an RFC/problem-style error JSON object, surface it.
        $statusProp = $response.PSObject.Properties["status"]
        $titleProp  = $response.PSObject.Properties["title"]
        $detailProp = $response.PSObject.Properties["detail"]
        if (($null -ne $statusProp) -and ([int]$statusProp.Value -ge 400)) {
            $title = if ($null -ne $titleProp) { [string]$titleProp.Value } else { "API Error" }
            $detail = if ($null -ne $detailProp) { [string]$detailProp.Value } else { "" }
            throw "ClearPass API returned HTTP/problem status $($statusProp.Value): $title $detail"
        }
        $embeddedProp = $response.PSObject.Properties["_embedded"]
        if ($null -ne $embeddedProp) {
            $embedded = $embeddedProp.Value
            $embeddedItems = $embedded.PSObject.Properties["items"]
            if ($null -ne $embeddedItems) {
                $items = @($embeddedItems.Value)
            }
            else {
                # Fallback: take the first enumerable property under _embedded.
                foreach ($prop in $embedded.PSObject.Properties) {
                    if (($prop.Value -is [System.Collections.IEnumerable]) -and
                        -not ($prop.Value -is [string])) {
                        $items = @($prop.Value)
                        break
                    }
                }
            }
        }
        else {
            $itemsProp = $response.PSObject.Properties["items"]
            if ($null -ne $itemsProp) {
                $items = @($itemsProp.Value)
            }
            elseif (($response -is [System.Collections.IEnumerable]) -and
                    -not ($response -is [string])) {
                $items = @($response)
            }
            else {
                $propertyNames = @($response.PSObject.Properties.Name) -join ", "
                throw "Unexpected ClearPass endpoint response at offset=$offset. Properties returned: $propertyNames"
            }
        }
        foreach ($item in $items) {
            $all.Add($item)
        }
        Write-Log "Retrieved $($items.Count) endpoint(s) in this page; running total $($all.Count)." "DEBUG"
        if ($items.Count -lt $ClearPassPageSize) {
            break
        }
        $offset += $ClearPassPageSize
    }
    Write-Log "Downloaded $($all.Count) ClearPass endpoint(s)."
    return $all.ToArray()
}
function Build-ClearPassSerialIndex {
    param([object[]]$Endpoints)
    # Map each serial number to a LIST of ClearPass endpoints.
    # The same physical Chromebook can legitimately appear under multiple MACs.
    $index = @{}
    $serialsWithMultipleEndpoints = 0
    $additionalDuplicateEndpoints = 0
    foreach ($endpoint in $Endpoints) {
        $attributesProp = $endpoint.PSObject.Properties["attributes"]
        if ($null -eq $attributesProp -or $null -eq $attributesProp.Value) { continue }
        $attributes = $attributesProp.Value
        $serialProp = $attributes.PSObject.Properties["Serial Number"]
        if (!$serialProp -or !([string]$serialProp.Value).Trim()) { $serialProp = $attributes.PSObject.Properties["Google Serial Number"] }
        if ($null -eq $serialProp) { continue }
        $serial = Normalize-Serial $serialProp.Value
        if ([string]::IsNullOrWhiteSpace($serial)) { continue }
        if (-not $index.ContainsKey($serial)) {
            $index[$serial] = New-Object System.Collections.Generic.List[object]
        }
        $index[$serial].Add($endpoint)
    }
    foreach ($serial in $index.Keys) {
        $count = $index[$serial].Count
        if ($count -gt 1) {
            $serialsWithMultipleEndpoints++
            $additionalDuplicateEndpoints += ($count - 1)
        }
    }
    Write-Log "Indexed $($index.Count) unique ClearPass serial number(s)."
    Write-Log "Serials with multiple ClearPass endpoints: $serialsWithMultipleEndpoints"
    Write-Log "Additional same-serial ClearPass endpoints: $additionalDuplicateEndpoints"
    return $index
}
# -----------------------------------------------------------------------------
# Build supplemental Google attributes
# -----------------------------------------------------------------------------
# Exclude volatile performance data before applying the attribute limit.
# Existing stored attributes are not explicitly deleted.
# Single allowlist for GAM selection and ClearPass writes.
$ChromeMap = [ordered]@{
    'deviceId' = 'Google Device ID'
    'serialNumber' = 'Google Serial Number'
    'model' = 'Google Model'
    'status' = 'Google Status'
    'orgUnitPath' = 'Google OU'
    'annotatedAssetId' = 'Google Asset ID'
    'annotatedLocation' = 'Google Location'
    'chromeOsType' = 'Google chromeOsType'
    'osVersion' = 'Google OS Version'
    'platformVersion' = 'Google Platform Version'
    'firmwareVersion' = 'Google Firmware Version'
    'macAddress' = 'Google MAC'
    'ethernetMacAddress' = 'Google ethernetMacAddress'
    'ethernetMacAddress0' = 'Google ethernetMacAddress0'
}
function Get-GoogleAttributesForDevice {
    param([object]$GoogleDevice)
    $attrs = [ordered]@{}
    foreach ($k in $ChromeMap.Keys) {
        $v = Convert-ToClearPassString -Value (Get-PropertyValue $GoogleDevice @($k)) -MaxLength $MaxValueLength
        if ([string]::IsNullOrWhiteSpace($v)) { continue }
        if ($v -ieq '--For-Delete--') { throw "Unexpected deletion marker for $k." }
        $attrs[$ChromeMap[$k]] = $v
    }
    return $attrs
}
function Get-ChangedAttributes {
    param(
        [object]$ClearPassEndpoint,
        [System.Collections.IDictionary]$DesiredAttributes
    )
    $changed = [ordered]@{}
    foreach ($kv in $DesiredAttributes.GetEnumerator()) {
        $existing = $null
        if ($null -ne $ClearPassEndpoint.attributes) {
            $p = $ClearPassEndpoint.attributes.PSObject.Properties[$kv.Key]
            if ($null -ne $p) {
                $existing = Convert-ToClearPassString -Value $p.Value -MaxLength $MaxValueLength
            }
        }
        $desired = [string]$kv.Value
        if ($existing -cne $desired) {
            $changed[$kv.Key] = $desired
        }
    }
    return $changed
}
# -----------------------------------------------------------------------------
# MAIN
# -----------------------------------------------------------------------------
$results = New-Object System.Collections.Generic.List[object]
function Format-ChromeMac($Value) {
    $m = ([string]$Value).Trim().ToUpperInvariant() -replace '[:.-]',''
    if ($m -match '^[0-9A-F]{12}$' -and $m -ne '000000000000' -and !([Convert]::ToInt32($m.Substring(0,2),16) -band 1)) {
        return ($m -replace '(.{2})(?!$)', '$1:')
    }
}
function Get-ChromeMacs($Device) {
    foreach ($key in 'macAddress','ethernetMacAddress','ethernetMacAddress0') {
        Format-ChromeMac (Get-PropertyValue $Device @($key))
    }
}
function Record-Decision($Serial,$Result,$Detail,$Id='',$Count=0) {
    $results.Add([pscustomobject]@{Serial=$Serial;ClearPassEndpointId=$Id;Result=$Result;ChangedAttributes=$Count;Detail=$Detail})
    Write-Log "$Result $Serial $Detail"
}
$review = New-Object System.Collections.Generic.List[object]
$reviewPath = Join-Path $LogDirectory "ChromeOS-IdentityReview-$Timestamp.csv"
function Check-ChromeIdentity($Endpoint,$Row,$Serial,$Multiple) {
    $mac = Format-ChromeMac (Get-PropertyValue $Endpoint @('mac_address'))
    $expected = @(Get-ChromeMacs $Row | Sort-Object -Unique)
    $attrs = $Endpoint.attributes
    $native = Normalize-Serial (Get-PropertyValue $attrs @('Serial Number'))
    $stored = Normalize-Serial (Get-PropertyValue $attrs @('Google Serial Number'))
    $old = [string](Get-PropertyValue $attrs @('Google Device ID'))
    $id = ([string]$Row.deviceId).Trim()
    $reason = if (!$mac -or $mac -notin $expected) {'MAC_NOT_IN_GOOGLE_RECORD'}
        elseif ($owners[$mac] -ne 1) {'SHARED_MAC'}
        elseif ((!$native -and !$stored) -or ($native -and $native -ne $Serial) -or ($stored -and $stored -ne $Serial)) {'SERIAL_CONFLICT'}
        elseif (!$id -or ($old -and $old -cne $id)) {'DEVICE_ID_CONFLICT'}
        else {'MATCH'}
    if ($Multiple -or $reason -ne 'MATCH') {
        $review.Add([pscustomobject]@{Serial=$Serial;EndpointId=$Endpoint.id;MAC=$mac;GoogleMACs=($expected -join ', ');GoogleStatus=$Row.status;ClearPassSerial=$native;StoredGoogleSerial=$stored;StoredGoogleID=$old;GoogleID=$id;Finding=$reason})
    }
    return $reason
}
$patchAttempts = 0
$stats = [ordered]@{
    GoogleDevices       = 0
    ClearPassEndpoints  = 0
    SerialMatches       = 0
    Updated             = 0

    Limited             = 0
    WouldUpdate         = 0
    WouldMarkUnknown = 0
    MarkedUnknown = 0
    WouldMarkKnown = 0
    MarkedKnown = 0
    DisabledPreserved = 0
    WouldCreate = 0
    Created = 0
    AlreadyCurrent      = 0
    MissingSerial       = 0
    NotFoundInClearPass = 0
    DuplicateGoogleSerial = 0
    ClearPassMultiSerials = 0
    AdditionalClearPassEndpoints = 0
    Errors              = 0
}
try {
    Write-Log "============================================================"
    Write-Log "Google ChromeOS -> ClearPass supplemental attribute sync"
    $newStatus = if ($MarkKnown) { 'Known' } else { 'Unknown' }
    Write-Log "DryRun=$DryRun MarkKnown=$MarkKnown CreateMissing=$CreateMissing"
    Write-Log "Match key: Serial Number"
    Write-Log "ClearPass HTTP client: curl.exe (native argument array)"
    Write-Log "============================================================"
    $token = Get-ClearPassAccessToken
    $seenIds = @{}
    $queries = @('provisioned','disabled')
    if ($MarkUnknownInactive) { $queries += 'deprovisioned' }
    $googleDevices = @(
        foreach ($query in $queries) {
            foreach ($row in @(Get-GamStatusRows -QueryStatus $query)) {
                $state = ([string]$row.status).Trim()
                if (!$state -or ($state -ieq 'DEPROVISIONED' -and !$MarkUnknownInactive)) { continue }
                $idKey = ([string]$row.deviceId).Trim()
                if ($idKey) {
                    if ($seenIds.ContainsKey($idKey)) {
                        if ($seenIds[$idKey] -ne $state) { throw "Google device status changed during inventory. Retry sync." }
                        continue
                    }
                    $seenIds[$idKey] = $state
                }
                $row
            }
        }
    )
    if (!$googleDevices.Count) { Write-Log 'No eligible devices. No ClearPass writes.'; return }
    $stats.GoogleDevices = $googleDevices.Count
    $cpEndpoints = @(Get-ClearPassEndpoints -Token $token)
    $stats.ClearPassEndpoints = $cpEndpoints.Count
    Write-Log "ClearPass endpoint collection loaded into PowerShell: $($cpEndpoints.Count) object(s)."
    $cpBySerial = Build-ClearPassSerialIndex -Endpoints $cpEndpoints
    # Detect duplicate serial numbers in GAM before touching ClearPass.
    $googleBySerial = @{}
    $duplicateGoogleSerials = @{}
    foreach ($g in $googleDevices) {
        $serial = Normalize-Serial (Get-PropertyValue $g @("serialNumber"))
        if ([string]::IsNullOrWhiteSpace($serial)) {
            $stats.MissingSerial++
            $results.Add([pscustomobject]@{
                Serial = ""
                ClearPassEndpointId = ""
                Result = "SKIPPED_NO_SERIAL"
                ChangedAttributes = 0
                Detail = "Google device has no serialNumber"
            })
            continue
        }
        if ($googleBySerial.ContainsKey($serial)) {
            $duplicateGoogleSerials[$serial] = $true
        }
        else {
            $googleBySerial[$serial] = $g
        }
    }
    foreach ($dupSerial in $duplicateGoogleSerials.Keys) {
        $stats.DuplicateGoogleSerial++
        Write-Log "Duplicate Google serial '$dupSerial'; skipping it." "WARN"
        $googleBySerial.Remove($dupSerial)
    }
    $serials = @($googleBySerial.Keys | Sort-Object)
    if ($googleDevices.Count) {
        # Check ownership across the entire GAM export even in a limited pilot.
        $owners = @{}
        foreach ($row in $googleDevices) {
            foreach ($mac in @(Get-ChromeMacs $row | Sort-Object -Unique)) { $owners[$mac] = 1 + [int]$owners[$mac] }
        }
    }
    $serials = @($serials | Where-Object { $googleBySerial[$_].status -ne 'DEPROVISIONED' -or $cpBySerial.ContainsKey($_) })
    if ($TestSerial) { $serials = @($serials | Where-Object { $_ -eq (Normalize-Serial $TestSerial) }) }
    if ($MaxDevices -gt 0) { $serials = @($serials | Select-Object -First $MaxDevices) }
    $position = 0
    Write-Log "Processing $($serials.Count) unique ChromeOS serials after filtering."
    foreach ($serial in $serials) {
        $position++
        Write-Log "[$position/$($serials.Count)] Processing ChromeOS serial '$serial'"
        $g = $googleBySerial[$serial]
        if (-not $cpBySerial.ContainsKey($serial)) {
            $stats.NotFoundInClearPass++
            if (!$CreateMissing) { Record-Decision $serial 'NOT_FOUND_IN_CLEARPASS' 'Creation disabled'; continue }
            $state = [string](Get-PropertyValue $g @('status'))
            if ($state.Trim() -ne 'ACTIVE') { Record-Decision $serial 'SKIPPED_STATUS' $state; continue }
            $macs = @(Get-ChromeMacs $g | Sort-Object -Unique)
            if (!$macs.Count) { Record-Decision $serial 'SKIPPED_NO_MAC' 'No valid MAC'; continue }
            $desired = Get-GoogleAttributesForDevice -GoogleDevice $g
            if (!$desired['Google Device ID'] -or (Normalize-Serial $desired['Google Serial Number']) -ne $serial) {
                Record-Decision $serial 'SKIPPED_ID' 'Missing device ID or inconsistent serial'; continue
            }
            foreach ($mac in $macs) {
                if ($owners[$mac] -ne 1) { Record-Decision $serial 'SHARED_MAC' $mac; continue }
                if ($MaxPatches -gt 0 -and ($patchAttempts + $stats.WouldUpdate + $stats.WouldCreate) -ge $MaxPatches) {
                    $stats.Limited++; Record-Decision $serial 'LIMIT' $mac; continue
                }
                $lookupUri = "$ClearPassBaseUrl/api/endpoint/mac-address/$([uri]::EscapeDataString($mac))"
                $found = Invoke-ClearPassRest -Method GET -Uri $lookupUri -Token $token
                if (!$found -or !$found.PSObject.Properties['LookupMissing'] -or $found.LookupMissing -ne $true) {
                    Record-Decision $serial 'SKIPPED_EXISTING_MAC' $mac; continue
                }
                if ($DryRun) {
                    $stats.WouldCreate++
                    if ($MarkKnown) { $stats.WouldMarkKnown++ }
                    Record-Decision $serial 'WOULD_CREATE' "$mac status=$newStatus"  '' $desired.Count
                    continue
                }
                $patchAttempts++
                $body = @{mac_address=$mac;status=$newStatus;attributes=$desired}
                $null = Invoke-ClearPassRest -Method POST -Uri "$ClearPassBaseUrl/api/endpoint" -Token $token -Body $body
                $check = Invoke-ClearPassRest -Method GET -Uri $lookupUri -Token $token
                if ((Format-ChromeMac $check.mac_address) -ne $mac -or $check.status -ne $newStatus) { throw "Verify new endpoint $mac before proceeding." }
                foreach ($key in $desired.Keys) {
                    if ((Get-PropertyValue $check.attributes @($key)) -cne $desired[$key]) { throw "Verification failed on $mac for $key." }
                }
                $stats.Created++
                if ($MarkKnown) { $stats.MarkedKnown++ }
                Record-Decision $serial 'CREATED' "$mac status=$newStatus"  $check.id $desired.Count
            }
            continue
        }
        $stats.SerialMatches++
        # Convert the generic List[object] to a real object[] explicitly.
        # Windows PowerShell 5.1 can throw "Argument types do not match"
        # when @() is used directly around a generic List.
        $matchingEndpoints = $cpBySerial[$serial].ToArray()
        if ($matchingEndpoints.Count -gt 1) {
            $stats.ClearPassMultiSerials++
            $stats.AdditionalClearPassEndpoints += ($matchingEndpoints.Count - 1)
        }
        # Build desired Google data once, then apply it to every ClearPass
        # endpoint sharing this serial number.
        $desired = Get-GoogleAttributesForDevice -GoogleDevice $g
        if ($g.status -eq 'DEPROVISIONED') { $desired = [ordered]@{'Google Status'='DEPROVISIONED'} }
        foreach ($cp in $matchingEndpoints) {
            try {
                $target = ''
                $uri = "$ClearPassBaseUrl/api/endpoint/$($cp.id)"
                $state = ([string]$g.status).Trim()
                $inactive = $state -in @('DISABLED','DEPROVISIONED')
                $wantsStatus = ($MarkKnown -and $state -eq 'ACTIVE') -or ($MarkUnknownInactive -and $inactive)
                $current = [string](Get-PropertyValue $cp @('status'))
                $goal = if ($inactive) { 'Unknown' } else { 'Known' }
                $candidate = Get-ChangedAttributes -ClearPassEndpoint $cp -DesiredAttributes $desired
                if ($candidate.Count -or ($wantsStatus -and $current -notin @('Disabled',$goal))) {
                    $fresh = Invoke-ClearPassRest -Method GET -Uri $uri -Token $token
                    if (!$fresh -or $fresh.id -ne $cp.id -or !$fresh.attributes) { throw "Invalid endpoint for $serial." }
                    $cp = $fresh
                    $current = [string]$cp.status
                }
                $reason = Check-ChromeIdentity $cp $g $serial ($matchingEndpoints.Count -gt 1)
                if ($reason -ne 'MATCH') { Record-Decision $serial 'SKIPPED_IDENTITY' $reason $cp.id; continue }
                $mac = Format-ChromeMac $cp.mac_address
                if ($current -eq 'Disabled') { $stats.DisabledPreserved++ }
                elseif ($wantsStatus) {
                    if ($current -notin @('Known','Unknown')) { throw "Unexpected status for $serial." }
                    if ($current -ne $goal) { $target = $goal }
                }
                $changed = Get-ChangedAttributes -ClearPassEndpoint $cp -DesiredAttributes $desired
                if (!$target -and $changed.Count -eq 0) {
                    $stats.AlreadyCurrent++
                    $results.Add([pscustomobject]@{
                        Serial = $serial
                        ClearPassEndpointId = $cp.id
                        Result = "CURRENT"
                        ChangedAttributes = 0
                        Detail = Get-PropertyValue $g @("model")
                    })
                    continue
                }
                $details = @($changed.Keys)
                if ($target) { $details += "status=$target" }
                Write-Log "Changed fields: $($details -join ', ')"
                if ($MaxPatches -gt 0 -and ($patchAttempts + $stats.WouldUpdate + $stats.WouldCreate) -ge $MaxPatches) {
                    $stats.Limited++
                    continue
                }
                if ($DryRun) {
                    $stats.WouldUpdate++
                    if ($target -eq 'Known') { $stats.WouldMarkKnown++ } elseif ($target -eq 'Unknown') { $stats.WouldMarkUnknown++ }
                    Write-Log "DRY RUN: endpoint $($cp.id), serial '$serial' would update $($changed.Count) Google attribute(s)."
                    $results.Add([pscustomobject]@{
                        Serial = $serial
                        ClearPassEndpointId = $cp.id
                        Result = "WOULD_UPDATE"
                        ChangedAttributes = $changed.Count
                        Detail = ($details -join "; ")
                    })
                    continue
                }
                $patchBody = @{}
                if ($changed.Count) { $patchBody.attributes = $changed }
                if ($target) { $patchBody.status = $target }
                $patchAttempts++
                $null = Invoke-ClearPassRest -Method PATCH -Uri $uri -Token $token -Body $patchBody
                # Read back to verify changed values and preserve other integrations.
                $verified = Invoke-ClearPassRest -Method GET -Uri $uri -Token $token
                if ($target -and ($verified.status -ne $target -or (Format-ChromeMac $verified.mac_address) -ne $mac)) {
                    throw "Endpoint status verification failed for $serial."
                }
                foreach ($key in $changed.Keys) {
                    $p = $verified.attributes.PSObject.Properties[$key]
                    if ($null -eq $p -or [string]$p.Value -cne [string]$changed[$key]) {
                        throw "PATCH verification failed for '$key' on endpoint $($cp.id)."
                    }
                }
                foreach ($p in $cp.attributes.PSObject.Properties) {
                    if ($null -eq $verified.attributes.PSObject.Properties[$p.Name]) {
                        throw "Existing attribute '$($p.Name)' disappeared; stop and investigate."
                    }
                }
                if ($target -eq 'Known') { $stats.MarkedKnown++ } elseif ($target -eq 'Unknown') { $stats.MarkedUnknown++ }
                $stats.Updated++
                Write-Log "UPDATED endpoint $($cp.id), serial '$serial': $($changed.Count) Google attribute(s)."
                $results.Add([pscustomobject]@{
                    Serial = $serial
                    ClearPassEndpointId = $cp.id
                    Result = "UPDATED"
                    ChangedAttributes = $changed.Count
                    Detail = ($details -join "; ")
                })
            }
            catch {
                $stats.Errors++
                Write-Log "ERROR serial '$serial', endpoint $($cp.id): $($_.Exception.Message)" "ERROR"
                $results.Add([pscustomobject]@{
                    Serial = $serial
                    ClearPassEndpointId = $cp.id
                    Result = "ERROR"
                    ChangedAttributes = 0
                    Detail = $_.Exception.Message
                })
                if (-not $DryRun) { throw }
            }
        }
    }
}
catch {
    Write-Log $_.Exception.Message "ERROR"
    throw
}
finally {
    if ($results.Count -gt 0) {
        $results | Export-Csv -Path $CsvReport -NoTypeInformation
    }
    Write-Log "============================================================"
    if ($review.Count) {
        $review | Export-Csv -LiteralPath $reviewPath -Encoding UTF8 -NoTypeInformation
        Write-Log "Identity review: $reviewPath"
    }
    Write-Log "SYNC SUMMARY"
    Write-Log "WouldMarkUnknown=$($stats.WouldMarkUnknown) MarkedUnknown=$($stats.MarkedUnknown)"
    Write-Log "WouldMarkKnown=$($stats.WouldMarkKnown) MarkedKnown=$($stats.MarkedKnown) DisabledPreserved=$($stats.DisabledPreserved)"

    Write-Log "Created=$($stats.Created) WouldCreate=$($stats.WouldCreate)"
    Write-Log "Limited: $($stats.Limited)"
    Write-Log "Google devices:             $($stats.GoogleDevices)"
    Write-Log "ClearPass endpoints:        $($stats.ClearPassEndpoints)"
    Write-Log "Serial matches:             $($stats.SerialMatches)"
    Write-Log "Updated:                    $($stats.Updated)"
    Write-Log "Would update (dry run):     $($stats.WouldUpdate)"
    Write-Log "Already current:            $($stats.AlreadyCurrent)"
    Write-Log "Google devices no serial:   $($stats.MissingSerial)"
    Write-Log "Not found in ClearPass:     $($stats.NotFoundInClearPass)"
    Write-Log "Duplicate Google serials:   $($stats.DuplicateGoogleSerial)"
    Write-Log "Serials with multiple CP endpoints processed: $($stats.ClearPassMultiSerials)"
    Write-Log "Additional CP endpoints processed:             $($stats.AdditionalClearPassEndpoints)"
    Write-Log "Errors:                     $($stats.Errors)"
    Write-Log "Log:                        $LogFile"
    Write-Log "CSV report:                 $CsvReport"
    Write-Log "============================================================"
}
