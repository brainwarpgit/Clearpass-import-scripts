#requires -Version 5.1
function Get-SerialKey($Value) {
    $s="$Value".Trim().ToUpperInvariant()
    if ($s -in '','NONE','UNKNOWN','NULL','N/A','NA','NOT AVAILABLE','NOT SPECIFIED','DEFAULT STRING','SYSTEM SERIAL NUMBER','TO BE FILLED BY O.E.M.','TO BE FILLED BY OEM','OEM','NO ASSET TAG' -or
        $s -match '^(0+|F+|-+)$|[\p{Cc}|]|\.\.\.\[TRUNCATED\]$|--FOR-DELETE--' -or $s.Length -gt 1000) { return '' }
    return $s
}
function ConvertTo-SyncMac($Value) {
    $v="$Value".Trim().ToUpperInvariant() -replace '[:. -]',''
    if ($v -match '^[0-9A-F][02468ACE][0-9A-F]{10}$' -and $v -notin '000000000000','020000000000') {
        return ($v -replace '(..)(?=.)','$1:')
    }
}
function New-InventoryDevice {
    param($Source,$Serial,$SourceId,$State,$Attributes,$Addresses,$Name,$Model,$OS,$Version,$AssetTag)
    $id=([string]$SourceId).Trim()
    if (!$id -or $id.Length -gt 1000 -or $id -match '[\p{Cc}|]') { $State='Review' }
    $valid=[Collections.Generic.List[string]]::new()
    foreach ($value in $Addresses) {
        $addr=ConvertTo-SyncMac $value
        if ($addr -and !$valid.Contains($addr)) { $valid.Add($addr) }
    }
    foreach ($key in @($Attributes.Keys)) {
        $value="$($Attributes[$key])".Trim()
        if (!$value) { $Attributes.Remove($key); continue }
        if ($value -match '--For-Delete--' -or $value.Length -gt 1000) { $State='Review' }
        $Attributes[$key]=$value
    }
    $reported=$valid.ToArray()
    [pscustomobject]@{
        Source=$Source; Serial=(Get-SerialKey $Serial); SourceId=$id; State=$State
        Attributes=$Attributes; Macs=$reported; ReportedMacs=$reported; Name=([string]$Name).Trim()
        Model=$Model; OS=$OS; Version=$Version; AssetTag=$AssetTag
    }
}
Export-ModuleMember -Function Get-SerialKey,ConvertTo-SyncMac,New-InventoryDevice
