#requires -Version 5.1
foreach ($dependency in 'Device','Logging','Transport') {
    Import-Module (Join-Path $PSScriptRoot "$dependency.psm1") -Scope Local
}

# Only this GovCloud host receives the OAuth pair and the bearer token.
$baseUrl='https://api.laggar.gcw.crowdstrike.com'
$fields=(Get-SyncAttributeSchema).CrowdStrikeFields

function Get-FalconToken($Run,$Config) {
    $client=$Config.CrowdStrikeClientId
    $secret=$Config.CrowdStrikeClientSecret
    if ([string]::IsNullOrWhiteSpace($client) -or [string]::IsNullOrWhiteSpace($secret)) {
        throw 'Missing CrowdStrike credentials.'
    }
    $form='client_id='+[uri]::EscapeDataString($client)+'&client_secret='+[uri]::EscapeDataString($secret)
    $auth=Invoke-SyncRequest $Run "$baseUrl/oauth2/token" POST @{Accept='application/json'} $form 'application/x-www-form-urlencoded'
    if ($auth.error -or $auth.errors -or [string]::IsNullOrWhiteSpace($auth.access_token)) {
        throw 'Invalid CrowdStrike token response.'
    }
    $ttl=if ([string]$auth.expires_in -match '^[1-9]\d{0,6}$') { [int]$auth.expires_in } else { 1200 }
    return @{Headers=@{Authorization="Bearer $($auth.access_token)";Accept='application/json'}
        Renew=[datetime]::UtcNow.AddSeconds([Math]::Max(1,$ttl-60))}
}

function Get-FalconPolicySummary($Policies) {
    # Device policies are keyed by type. Ignore volatile timestamps and settings.
    $pairs=foreach ($entry in $Policies.PSObject.Properties) {
        foreach ($policy in $entry.Value) {
            $id=([string]$policy.policy_id).Trim()
            if (!$id) {continue}
            $kind=([string]$policy.policy_type).Trim()
            if (!$kind) { $kind=$entry.Name }
            "$kind=$id"
        }
    }
    return ($pairs | Sort-Object -Unique) -join '; '
}

function ConvertFrom-FalconHost($Device,$Omitted) {
    $attrs=@{}
    $mac=ConvertTo-SyncMac $Device.mac_address
    foreach ($key in $fields.Keys) {
        $value=$Device.$key
        if ($null -eq $value) {continue}
        switch ($key) {
            'serial_number' { $value=Get-SerialKey $value }
            'mac_address' { $value=$mac }
            'tags' {
                $value=($value | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ } | Sort-Object -Unique) -join ', '
            }
            'device_policies' { $value=Get-FalconPolicySummary $value }
            'first_seen' {
                # ConvertFrom-Json can produce either a string or a DateTime.
                $stamp=[datetimeoffset]::MinValue
                if ($value -is [datetime]) { $stamp=[datetimeoffset]$value }
                elseif (![datetimeoffset]::TryParse([string]$value,[Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::AssumeUniversal,[ref]$stamp)) { $value=$null }
                if ($null -ne $value) { $value=$stamp.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'",[Globalization.CultureInfo]::InvariantCulture) }
            }
        }
        if ($null -eq $value) {continue}
        if ($value -is [bool]) { $value=$value.ToString().ToLowerInvariant() }
        $text=([string]$value).Trim()
        if (!$text) { continue }
        if ($key -in 'tags','device_policies' -and $text.Length -gt 1000) {
            $Omitted[$key]++
            continue
        }
        $attrs[$fields[$key]]=$text
    }
    # Even a valid Falcon MAC is an attribute only. Never register an adapter claim.
    New-InventoryDevice CrowdStrike $Device.serial_number $Device.device_id Supplemental $attrs @() $Device.hostname `
        $Device.system_product_name $Device.platform_name $Device.os_version $null
}

function Get-CrowdStrikeInventory($Run,$Config) {
    $session=$null
    $rows=[Collections.Generic.List[object]]::new()
    $ids=@{}
    $cursors=@{}
    $omitted=@{tags=0;device_policies=0}
    $coverage=@{}
    foreach ($attribute in $fields.Values) { $coverage[$attribute]=0 }
    $expected=$null
    $next=''
    $pageNumber=0
    $query="$baseUrl/devices/combined/devices/v1?limit=500&sort=device_id.asc&fields=$($fields.Keys -join ',')"
    do {
        if (!$session -or [datetime]::UtcNow -ge $session.Renew) { $session=Get-FalconToken $Run $Config }
        $uri=$query
        if ($next) { $uri+='&offset='+[uri]::EscapeDataString($next) }
        $page=Invoke-SyncRequest $Run $uri GET $session.Headers
        $pageNumber++
        $pagination=$page.meta.pagination
        if ($page.error -or $page.errors -or $page.resources -isnot [array] -or
            $pagination -isnot [pscustomobject] -or
            ($null -eq $pagination.total -and $null -eq $pagination.count -and !$pagination.next)) {
            throw 'Invalid CrowdStrike host response.'
        }
        if ($null -ne $pagination.count -and ([string]$pagination.count -notmatch '^\d+$' -or
            [long]$pagination.count -ne $page.resources.Count)) { throw 'Unexpected CrowdStrike page size.' }
        if ($null -ne $pagination.total) {
            if ([string]$pagination.total -notmatch '^\d+$' -or
                ($null -ne $expected -and $expected -ne [long]$pagination.total)) { throw 'CrowdStrike host count changed.' }
            $expected=[long]$pagination.total
        }
        foreach ($device in $page.resources) {
            $id=([string]$device.device_id).Trim()
            if (!$id -or $ids.ContainsKey($id)) { throw 'Missing or repeated CrowdStrike device ID.' }
            $ids[$id]=$true
            $row=ConvertFrom-FalconHost $device $omitted
            $rows.Add($row)
            foreach ($attribute in $row.Attributes.Keys) { $coverage[$attribute]++ }
        }
        Write-SyncLog $Run "CrowdStrike page=$pageNumber | Hosts read=$($rows.Count)"
        $next=[string]$pagination.next
        if ($next) {
            if (!$page.resources.Count -or $cursors.ContainsKey($next)) { throw 'Invalid CrowdStrike continuation.' }
            $cursors[$next]=$true
        }
        if ($null -ne $expected -and $rows.Count -ge $expected) {break}
    } while ($next)
    if (!$rows.Count -or ($null -ne $expected -and $rows.Count -ne $expected)) {
        throw 'Empty or incomplete CrowdStrike inventory.'
    }
    foreach ($key in $omitted.Keys) {
        if ($omitted[$key]) { Write-SyncLog $Run "CrowdStrike omitted oversized $key values=$($omitted[$key])" WARN }
    }
    foreach ($attribute in $fields.Values) {
        Write-SyncLog $Run "Inventory coverage | $attribute=$($coverage[$attribute])/$($rows.Count)"
    }
    return @{Rows=$rows.ToArray();Counts=@{};Complete=$true}
}
Export-ModuleMember -Function Get-CrowdStrikeInventory
