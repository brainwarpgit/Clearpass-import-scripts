#requires -Version 5.1
function Write-SyncLog($Run, [string]$Text, [string]$Level='INFO') {
    if ($Level -eq 'WARN') { $Run.Warnings++ }
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),$Level,($Text -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]',' ')
    Add-Content -LiteralPath $Run.LogFile -Value $line -Encoding UTF8 -ErrorAction Stop
    Write-Host $line
}

function Add-SyncResult($Run, $Source, $Serial, $Action, $Reason, $Endpoint, $Fields, $DeviceName, $Mac, $GoogleStatus, $SourceId, [bool]$DuplicateSerial=$false, $AdapterRole, $PrimaryEndpointId) {
    if ($Serial -and !$DuplicateSerial -and !$GoogleStatus) { $GoogleStatus=$Run.GoogleStatus[$Serial] }
    $sourceText=if ($SourceId) { " | SourceId=$SourceId" } else { '' }
    if ($AdapterRole) { $sourceText+=" | AdapterRole=$AdapterRole | PrimaryEndpointId=$PrimaryEndpointId" }
    $shared=$null
    $macReview=$null
    $googleText=''
    if ($GoogleStatus) {
        $googleText=" | GoogleStatus=$GoogleStatus"
        if ($Serial) {
            $shared=[bool]$Run.SharedReportedMac[$Serial]
            $macReview=$Action -eq 'Review' -and $Run.SharedCurrentMac.ContainsKey($Serial)
            $googleText+=" | SharedReportedMac=$shared | SharedMacReview=$macReview"
        }
    }
    $row = [pscustomobject][ordered]@{
        Sources=$Source; Serial=$Serial; Device=$DeviceName; EndpointId=$Endpoint.id
        MAC=$Mac; PreviousStatus=$Endpoint.status; Action=$Action; Reason=$Reason; Fields=$Fields
        GoogleStatus=$GoogleStatus; SharedReportedMac=$shared; SharedMacReview=$macReview
        SourceId=$SourceId; DuplicateSerial=$DuplicateSerial
        AdapterRole=$AdapterRole; PrimaryEndpointId=$PrimaryEndpointId
    }
    $Run.Results.Add($row)
    if ($Run.FullLog -or $Run.Serial -or $Action -ne 'Unchanged') {
        $expectedSkip=$Reason -in 'Inactive without an existing endpoint','Mac hardware excluded from ChromeOS'
        $level = if ($Action -in 'Review','Limit','Skipped','Failed' -and !$expectedSkip) {'WARN'} else {'INFO'}
        Write-SyncLog $Run "$Action | $Source | Serial=$Serial | Name=$DeviceName | ID=$($row.EndpointId) | MAC=$Mac | $Reason | $Fields$googleText$sourceText" $level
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
    # Keep individual endpoint IDs in the detailed rows, not in the totals.
    $reviews=@{}
    foreach ($row in $Run.Results) {
        if ($row.Action -ne 'Review') { continue }
        $reason=$row.Reason -replace ' on ClearPass ID [0-9]+$','' -replace '^Multiple ClearPass endpoints: .*','Multiple ClearPass endpoints'
        $reviews[$reason]++
    }
    foreach ($entry in ($reviews.GetEnumerator() | Sort-Object Value -Descending)) {
        Write-SyncLog $Run "Review reason | Count=$($entry.Value) | $($entry.Key)"
    }
    $secondaries=@($Run.Results | Where-Object { $_.AdapterRole -eq 'Secondary' })
    if ($secondaries.Count) {
        $planned=@($secondaries | Where-Object { $_.Action -eq 'WouldMarkUnknown' }).Count
        $verified=@($secondaries | Where-Object { $_.Action -eq 'VerifiedMarkUnknown' }).Count
        $already=@($secondaries | Where-Object { $_.Action -eq 'Unchanged' }).Count
        Write-SyncLog $Run "Secondary adapters=$($secondaries.Count) | WouldMarkUnknown=$planned | VerifiedMarkUnknown=$verified | AlreadyUnknown=$already"
    }
    foreach ($group in ($Run.Results | Where-Object GoogleStatus | Group-Object GoogleStatus | Sort-Object Name)) {
        $shared=@{}; $blocked=@{}; $planned=0; $verified=0; $absent=0
        foreach ($row in $group.Group) {
            if ($row.SharedReportedMac) { $shared[$row.Serial]=$true }
            if ($row.SharedMacReview) { $blocked[$row.Serial]=$true }
            if ($row.Action -eq 'WouldMarkUnknown') { $planned++ }
            if ($row.Action -eq 'VerifiedMarkUnknown') { $verified++ }
            if ($row.Reason -eq 'Inactive without an existing endpoint') { $absent++ }
        }
        Write-SyncLog $Run "ChromeOS $($group.Name) | Rows=$($group.Count) | SharedReportedMac=$($shared.Count) | SharedMacReview=$($blocked.Count) | WouldMarkUnknown=$planned | VerifiedMarkUnknown=$verified | InactiveWithoutEndpoint=$absent"
    }
    Write-SyncLog $Run "$($Run.Outcome) | Mode=$($Run.Mode) | Failed sources=$($Run.Failed -join ',') | ClearPass endpoints=$($Run.EndpointCount) | Warnings=$($Run.Warnings) | Writes attempted=$($Run.Writes) | Elapsed=$($Run.Clock.Elapsed)"
}
Export-ModuleMember -Function Write-SyncLog,Add-SyncResult,Complete-SyncLog
