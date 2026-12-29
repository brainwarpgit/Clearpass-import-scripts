#requires -Version 5.1
foreach ($dependency in 'Device','Logging','Transport') {
    Import-Module (Join-Path $PSScriptRoot "$dependency.psm1") -Scope Local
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

function Get-ChromeOSInventory($Run,[string]$GamPath) {
    $MaxValueLength=1000
    $rows=[Collections.Generic.List[object]]::new()
    $seen=@{}
    $fields=$ChromeMap.Keys -join ','
    $count=0
    foreach ($query in 'provisioned','disabled','deprovisioned') {
        $out=[IO.Path]::GetTempFileName()
        $err=[IO.Path]::GetTempFileName()
        try {
            $argsList=@('print','cros','query',"status:$query",'fields',$fields,'nolists')
            $proc=Start-Process -FilePath $GamPath -ArgumentList $argsList -NoNewWindow -PassThru -Wait -RedirectStandardOutput $out -RedirectStandardError $err
            if ($proc.ExitCode -ne 0) { throw "GAM $query failed." }
            $header=[string](Get-Content -LiteralPath $out -TotalCount 1 -Encoding UTF8)
            $names=$header.Replace('"','').Split(',')
            foreach ($key in 'status','serialNumber','deviceId') {
                if ($key -notin $names) { throw 'Incomplete GAM output.' }
            }
            $items=@(Import-Csv -LiteralPath $out -Encoding UTF8)
            Write-SyncLog $Run "GAM 7 $query rows=$($items.Count)"
            foreach ($device in $items) {
                $status=([string]$device.status).Trim().ToUpperInvariant()
                $id=([string]$device.deviceId).Trim()
                $sn=Get-SerialKey $device.serialNumber
                if ($id -and $seen.ContainsKey($id)) {
                    if ($seen[$id] -cne "$sn|$status") {throw 'Inconsistent GAM identity.'}
                    continue
                }
                if ($id) { $seen[$id]="$sn|$status" }
                $state=if ($status -eq 'ACTIVE') {'Active'} elseif ($status -in 'DISABLED','DEPROVISIONED') {'Inactive'} else {'Review'}
                if ($state -eq 'Active') { $count++ }
                $attrs=Get-GoogleAttributesForDevice $device
                $macs=@()
                foreach ($key in 'macAddress','ethernetMacAddress','ethernetMacAddress0') {
                    $mac=ConvertTo-SyncMac $device.$key
                    if ($mac) { $macs+=$mac } else { $attrs.Remove($ChromeMap[$key]) }
                }
                $row=New-InventoryDevice ChromeOS $sn $id $state $attrs $macs $null $device.model 'ChromeOS' $device.osVersion $device.annotatedAssetId
                # Old adapters may have been reassigned. Keep them in ReportedMacs
                # for diagnostics only. Incomplete identities still reserve their MACs.
                if ($row.Serial -and $row.State -eq 'Inactive') { $row.Macs=@() }
                $rows.Add($row)
            }
        } finally {
            Remove-Item -LiteralPath $out,$err -Force -ErrorAction SilentlyContinue
        }
    }
    if (!$count) {throw 'GAM returned no active devices.'}
    return @{Rows=$rows.ToArray();Counts=@{ChromeOS=$count};Complete=$true}
}
Export-ModuleMember -Function Get-ChromeOSInventory
