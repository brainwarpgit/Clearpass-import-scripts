#requires -Version 5.1
function Write-SyncLog($Run, [string]$Text, [string]$Level='INFO') {
    if ($Level -eq 'WARN') { $Run.Warnings++ }
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),$Level,($Text -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]',' ')
    Add-Content -LiteralPath $Run.LogFile -Value $line -Encoding UTF8 -ErrorAction Stop
    Write-Host $line
}

function Add-SyncResult($Run, $Source, $Serial, $Action, $Reason, $Endpoint, $Fields, $DeviceName, $Mac) {
    $row = [pscustomobject][ordered]@{
        Sources=$Source; Serial=$Serial; Device=$DeviceName; EndpointId=$Endpoint.id
        MAC=$Mac; PreviousStatus=$Endpoint.status; Action=$Action; Reason=$Reason; Fields=$Fields
    }
    $Run.Results.Add($row)
    if ($Run.FullLog -or $Run.Serial -or $Action -ne 'Unchanged') {
        $level = if ($Action -in 'Review','Limit','Skipped','Failed') {'WARN'} else {'INFO'}
        Write-SyncLog $Run "$Action | $Source | Serial=$Serial | Name=$DeviceName | ID=$($row.EndpointId) | MAC=$Mac | $Reason | $Fields" $level
    }
}

function Complete-SyncLog($Run, $ExportCsv) {
    if ($ExportCsv -and $Run.Results.Count) {
        $path = [IO.Path]::ChangeExtension($Run.LogFile, 'csv')
        # Treat device-supplied strings as text in spreadsheets.
        $options=@{}
        if ($PSVersionTable.PSVersion.Major -lt 6) { $options.NoTypeInformation=$true }
        $Run.Results | ForEach-Object {
            $safe = [ordered]@{}
            foreach ($p in $_.PSObject.Properties) {
                $v = [string]$p.Value
                if ($v -match '^\s*[=+@-]') { $v = "'" + $v }
                $safe[$p.Name]=$v
            }
            [pscustomobject]$safe
        } | Export-Csv -LiteralPath $path -Encoding UTF8 -NoClobber @options
        Write-SyncLog $Run "CSV report $path"
    }
    foreach ($group in ($Run.Results | Group-Object Action | Sort-Object Name)) {
        Write-SyncLog $Run "$($group.Name)=$($group.Count)"
    }
    Write-SyncLog $Run "$($Run.Outcome) | Mode=$($Run.Mode) | Failed sources=$($Run.Failed -join ',') | ClearPass endpoints=$($Run.EndpointCount) | Warnings=$($Run.Warnings) | Writes attempted=$($Run.Writes) | Elapsed=$($Run.Clock.Elapsed)"
}
Export-ModuleMember -Function Write-SyncLog,Add-SyncResult,Complete-SyncLog
