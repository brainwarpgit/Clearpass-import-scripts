#requires -Version 5.1
foreach ($dependency in 'Device','Logging','Action1') {
    Import-Module (Join-Path $PSScriptRoot "$dependency.psm1") -Scope Local
}

$schema=Get-SyncAttributeSchema
$serialFields=$schema.SerialFields
# Only these inventories can establish identity, ownership or status.
$sourceOrder=@('Mosyle','ChromeOS','Action1')

function Test-GoogleMacModel([string]$Model) {
    # GAM can return either a product name or an Apple hardware identifier.
    if (!$Model) { return $false }
    $modelName=$Model.Trim() -replace '^Apple(?:\s+Computer)?(?:,?\s+Inc\.?)?\s+', ''
    return $modelName -match '^(?:MacBook(?:\s*(?:Air|Pro))?|iMac(?:\s*Pro)?|Mac\s*(?:mini|Pro|Studio)|Macintosh|Mac(?=\d|$))(?=\d|\b)'
}

function Get-StoredOwners($Attributes) {
    $sources=@{}
    foreach ($k in $Attributes.Keys) {
        if (![string]$Attributes[$k]) {continue}
        if ($k -match '^Mosyle[ _]') {$sources.Mosyle=$true}
        if ($k -match '^Action1') {$sources.Action1=$true}
        if ($k -match '^(Google|ChromeOS|Chrome_)') {$sources.ChromeOS=$true}
    }
    $label="$($Attributes.Source) $($Attributes['Inventory Source'])"
    if ($label -match 'Mosyle') {$sources.Mosyle=$true}
    if ($label -match 'Action1') {$sources.Action1=$true}
    if ($label -match 'Google|ChromeOS') {$sources.ChromeOS=$true}
    return $sources.Keys
}

function Add-Claim($Table,$Key,$Serial,$Conflicts,$Reason) {
    if (!$Key) {return}
    if ($Table.ContainsKey($Key) -and (!$Serial -or $Table[$Key] -ne $Serial)) {
        if ($Table[$Key]) {$Conflicts[$Table[$Key]]=$Reason}
        if ($Serial) {$Conflicts[$Serial]=$Reason}
        $Table[$Key]=''
    } else { $Table[$Key]=$Serial }
}

function Get-InventoryIndex($Run,$Collected,$Endpoints) {
    $groups=@{}
    $repeats=@{}
    $bad=@{}
    $macs=@{}
    $reserved=@{}
    $excludedMacSerials=@{}
    $excludedMacIds=@{}
    # Keep the reporting index independent from the addresses used for matching.
    $reported=@{}
    $Run.SharedReportedMac=@{}
    $Run.SharedCurrentMac=@{}
    $Run.GoogleStatus=@{}
    $ids=@{}
    $bySerial=@{}
    $byMac=@{}
    $byId=@{}
    foreach ($source in $sourceOrder) {
        if (!$Collected.ContainsKey($source)) {continue}
        $usable=0
        foreach ($row in $Collected[$source].Rows) {
            $sn=$row.Serial
            # Keep excluded Google records out of ownership, duplicate and MAC
            # indexes. Their presence only protects against false absence.
            if ($source -eq 'ChromeOS' -and (Test-GoogleMacModel $row.Model)) {
                if ($sn) { $excludedMacSerials[$sn]=$true }
                if ($row.SourceId) { $excludedMacIds[$row.SourceId]=$true }
                if (!$Run.Serial -or $Run.Serial -eq $sn) {
                    Add-SyncResult -Run $Run -Source ChromeOS -Serial $sn -Action Skipped -Reason 'Mac hardware excluded from ChromeOS' `
                        -DeviceName $row.Model -GoogleStatus $row.Attributes['Google Status'] -SourceId $row.SourceId
                }
                continue
            }
            if ($row.SourceId) { Add-Claim $ids "$source|$($row.SourceId)" $sn $bad 'Source ID conflict' }
            foreach ($address in $row.Macs) {
                Add-Claim $macs $address $sn $Run.SharedCurrentMac 'MAC claimed by multiple devices'
                if (!$sn -or $row.State -eq 'Review') { $reserved[$address]=$true }
            }
            if ($Collected.ContainsKey('ChromeOS')) {
                foreach ($address in $row.ReportedMacs) { Add-Claim $reported $address $sn $Run.SharedReportedMac $true }
            }
            if ($source -eq 'ChromeOS' -and $sn) {
                $status=$row.Attributes['Google Status']
                if ($Run.GoogleStatus.ContainsKey($sn) -and $Run.GoogleStatus[$sn] -ne $status) { $status='MULTIPLE' }
                $Run.GoogleStatus[$sn]=$status
            }
            if (!$sn) {
                Add-SyncResult $Run $source '' Skipped "No usable serial. Source ID=$($row.SourceId)" $null '' $row.Name ($row.Macs -join ',') $row.Attributes['Google Status']
                # A stable ID protects the matching old row even without a serial.
                if (!$row.SourceId) { $Run.AllowAbsence=$false }
                continue
            }
            if ($row.State -ne 'Review') { $usable++ }
            if (!$groups[$sn]) { $groups[$sn]=@{} }
            if ($row.State -eq 'Review') { $bad[$sn]="Incomplete $source identity or state"; $Run.AllowAbsence=$false }
            # Retain every claimant. No record in a repeated group can be selected
            # by its position, and all MAC and ID reservations above still apply.
            if ($groups[$sn].ContainsKey($source)) {
                if (!$repeats.ContainsKey($sn)) { $repeats[$sn]=[Collections.Generic.List[object]]::new() }
                $repeats[$sn].Add($row)
            } else { $groups[$sn][$source]=$row }
        }
        if (!$usable) {
            $Run.AllowAbsence=$false
            $Run.AllowDeactivation=$false
            Write-SyncLog $Run "$source returned no usable identities. Deactivation suspended." WARN
        }
    }

    # A dock shared by identified devices is not an identity. Incomplete
    # inventory still reserves its adapters and blocks overlapping claims.
    foreach ($sn in $Run.SharedCurrentMac.Keys) {
        foreach ($row in $groups[$sn].Values) {
            foreach ($address in $row.Macs) {
                if ($reserved[$address]) { $bad[$sn]='MAC reserved by incomplete identity' }
            }
        }
    }
    foreach ($ep in $Endpoints) {
        $attrs=$ep.Attributes
        $serials=@{}
        foreach ($field in $serialFields) {
            $sn=Get-SerialKey $attrs[$field]
            if ($sn) { $serials[$sn]=$true }
        }
        # A Google-only Mac may have lost its serial in GAM or disappeared
        # from that inventory entirely. Never age it out on that evidence.
        if ($excludedMacIds[$ep.Identity.Ids.ChromeOS] -or (Test-GoogleMacModel $attrs['Google Model']) -or
            (Test-GoogleMacModel $attrs.Chrome_Model)) {
            foreach ($sn in $serials.Keys) { $excludedMacSerials[$sn]=$true }
        }
        if ($ep.Mac) {
            if ($byMac.ContainsKey($ep.Mac)) {throw 'Duplicate ClearPass MAC.'}
            $byMac[$ep.Mac]=$ep
        }
        $claims=@{}
        foreach ($sn in $serials.Keys) {
            if (!$bySerial.ContainsKey($sn)) { $bySerial[$sn]=[Collections.Generic.List[object]]::new() }
            $bySerial[$sn].Add($ep)
            $claims[$sn]=$true
        }
        if ($ep.Mac -and $macs.ContainsKey($ep.Mac)) {
            if ($macs[$ep.Mac]) { $claims[$macs[$ep.Mac]]=$true }
            elseif ($reserved[$ep.Mac]) { foreach ($sn in $serials.Keys) {$bad[$sn]='MAC reserved by incomplete identity'} }
        }
        foreach ($source in $sourceOrder) {
            $id=$ep.Identity.Ids[$source]
            if (!$id) {continue}
            # Index both claims when old and new IDs disagree. Neither ID
            # can authorize a creation or a change to a different endpoint.
            $storedIds=@($id)
            $oldId=([string]$attrs[$schema.Ids[$source]]).Trim()
            if ($oldId -and $oldId -cne $id) { $storedIds+=$oldId }
            foreach ($storedId in $storedIds) {
                $key="$source|$storedId"
                if ($ids.ContainsKey($key)) {
                    if ($ids[$key]) { $claims[$ids[$key]]=$true }
                    else { foreach ($sn in $serials.Keys) { $bad[$sn]='Protected source ID without serial' } }
                }
                if (!$byId[$key]) { $byId[$key]=[Collections.Generic.List[object]]::new() }
                $byId[$key].Add($ep)
            }
        }
        if ($claims.Count -gt 1 -or $ep.Identity.ConflictingIds) {
            foreach ($sn in $claims.Keys) { $bad[$sn]="Conflicting serial, source ID or MAC on ClearPass ID $($ep.Id)" }
        }
    }
    return @{Devices=$groups;Repeats=$repeats;Conflicts=$bad;BySerial=$bySerial;ByMac=$byMac;ById=$byId;Macs=$macs;Ids=$ids;Reserved=$reserved
        ExcludedMacSerials=$excludedMacSerials}
}

function Test-ConfirmedCoManagement($Group,$Endpoint,$Index) {
    # Every pair must share a current adapter or have both provider IDs
    # verified on the same unambiguous, serial-matched ClearPass record.
    $rows=@($Group.Values)
    for ($i=0; $i -lt $rows.Count; $i++) {
        $left=$rows[$i]
        for ($j=$i+1; $j -lt $rows.Count; $j++) {
            $right=$rows[$j]
            if ($Endpoint -and $left.SourceId -and $right.SourceId -and
                $Endpoint.Identity.Ids[$left.Source] -ceq $left.SourceId -and
                $Endpoint.Identity.Ids[$right.Source] -ceq $right.SourceId) { continue }
            $shared=$false
            if ($left.State -eq 'Active' -and $right.State -eq 'Active') {
                foreach ($mac in $left.Macs) {
                    if ($mac -in $right.Macs -and $Index.Macs[$mac] -eq $left.Serial) { $shared=$true; break }
                }
            }
            if (!$shared) { return $false }
        }
    }
    return $true
}

function Write-DuplicateSerial($Run,$Serial,$Group,$ExtraRows,$SerialRows,$Reason,$History) {
    $rows=@($Group.Values)
    if ($ExtraRows) { $rows+=$ExtraRows.ToArray() }
    $cpIds=@($SerialRows | ForEach-Object { $_.Id } | Sort-Object)
    $Run.DuplicateSerials++
    $Run.DuplicateRows+=$rows.Count
    Write-SyncLog $Run "Duplicate serial $Serial | Inventory rows=$($rows.Count) | ClearPass IDs=$($cpIds -join ', ') | $Reason" WARN
    foreach ($row in $rows) {
        Add-SyncResult -Run $Run -Source $row.Source -Serial $Serial -Action Skipped -Reason $Reason `
            -DeviceName $row.Name -Mac ($row.Macs -join ', ') -SourceId $row.SourceId `
            -GoogleStatus $row.Attributes['Google Status'] -DuplicateSerial $true
    }
    foreach ($ep in $SerialRows) {
        if (!$rows.Count) {
            Add-SyncResult -Run $Run -Source ClearPass -Serial $Serial -Action Skipped -Reason $Reason `
                -Endpoint $ep -Mac $ep.Mac -DuplicateSerial $true
        } elseif ($History.Entries[$ep.Id]) {
            # A duplicate is evidence of presence, never a confirmation of absence.
            $History.Entries[$ep.Id].Since=''
        }
    }
}

function Add-InactiveAttributes($Wanted,$Source,$Row,$Endpoint,$Serial) {
    # Preserve the verified source identity across a rename, including when
    # an absence was confirmed from history rather than a live provider row.
    $Wanted[$schema.Ids[$Source]]=$Endpoint.Identity.Ids[$Source]
    $Wanted[$schema.Serials[$Source]]=$Serial
    if ($Source -eq 'Mosyle') {
        $Wanted['Mosyle is_deleted']='true'
        if ($Endpoint.Identity.MosyleOS) { $Wanted['Mosyle os']=$Endpoint.Identity.MosyleOS }
    }
    if ($Source -eq 'Action1') { $Wanted.Action1IsDeleted='true' }
    if ($Source -eq 'ChromeOS' -and $Row) { $Wanted['Google Status']=$Row.Attributes['Google Status'] }
}

function Get-InventoryAttributes($Group,$Endpoint) {
    $wanted=@{}
    foreach ($source in $sourceOrder) {
        $row=$Group[$source]
        if (!$row) {continue}
        if ($row.State -eq 'Inactive') {
            # Do not attach a previously unrelated inactive identity to this endpoint.
            if ($Endpoint -and $Endpoint.Identity.Ids[$source] -ceq $row.SourceId) {
                Add-InactiveAttributes $wanted $source $row $Endpoint $row.Serial
            }
            continue
        }
        foreach ($key in $row.Attributes.Keys) { $wanted[$key]=$row.Attributes[$key] }
    }
    return $wanted
}

function Set-ProviderAttributes($Run,$Job) {
    if ($Run.LegacyOnly -or $Job.Role -eq 'Secondary') { return }
    $wanted=@{}
    $old=@{}
    if ($Job.Endpoint) { $old=$Job.Endpoint.Attributes }
    $owners=@(Get-StoredOwners $old)
    $cleanup=$Run.RemoveLegacy -and !$Run.Failed.Count
    $removeCommon=$cleanup -and $Run.AllSources
    foreach ($source in $sourceOrder) {
        $map=$schema.Fields[$source]
        $id=$schema.Ids[$source]
        $sn=$schema.Serials[$source]
        if (!$Job.Wanted[$id]) {
            if ($source -in $owners) { $removeCommon=$false }
            continue
        }
        $verified=($Job.Endpoint -and $Job.Endpoint.Identity.Ids[$source] -ceq $Job.Wanted[$id] -and
            (Get-SerialKey $Job.Endpoint.Identity.Serials[$source]) -eq $Job.Serial)
        # Cleanup requires an earlier write of the provider identity. Never
        # authorize removal using the values about to be sent in this PATCH.
        $migrated=($verified -and $old[$map[$id]] -ceq $Job.Wanted[$id] -and
            (Get-SerialKey $old[$map[$sn]]) -eq $Job.Serial)
        if (!$migrated) { $removeCommon=$false }
        foreach ($key in $map.Keys) {
            $target=$map[$key]
            $value=$Job.Wanted[$key]
            $hasTarget=![string]::IsNullOrWhiteSpace([string]$old[$target])
            if ($verified -and !$hasTarget -and $old.ContainsKey($key)) {
                # Keep historical optional values (including missing adapters)
                # and a more precise Windows build when renaming verified data.
                $prior=([string]$old[$key]).Trim()
                if ($prior -and $prior.Length -le 1000 -and $prior -notmatch '--For-Delete--' -and
                    (!$value -or ($key -eq 'Action1OsBuild' -and $value -match '^\d{4,6}$' -and $prior.StartsWith("$value.")))) {
                    $value=$prior
                }
            }
            if ($value) { $wanted[$target]=$value }
            if ($cleanup -and $migrated -and $old.ContainsKey($key) -and $hasTarget) {
                $Job.Remove+=$key
            }
        }
    }
    if ($removeCommon) {
        foreach ($key in $schema.Common) {
            if ($old.ContainsKey($key)) { $Job.Remove+=$key }
        }
    }
    $Job.Wanted=$wanted
}

function Get-EndpointConflict($Index,$Group,$Serial,$Endpoint,[switch]$SingleActiveSerial) {
    if ($Endpoint.Status -notin 'Known','Unknown') { return "Protected status $($Endpoint.Status)" }
    if ($Endpoint.Mac -and $Index.Macs.ContainsKey($Endpoint.Mac) -and $Index.Macs[$Endpoint.Mac] -ne $Serial) {
        $shared=$false
        if ($SingleActiveSerial -and !$Index.Macs[$Endpoint.Mac] -and !$Index.Reserved[$Endpoint.Mac]) {
            foreach ($row in $Group.Values) {
                if ($row.State -eq 'Active' -and $Endpoint.Mac -in $row.Macs) { $shared=$true; break }
            }
        }
        if (!$shared) { return 'Endpoint MAC conflict' }
    }
    foreach ($source in $sourceOrder) {
        $id=$Endpoint.Identity.Ids[$source]
        if (!$id) {continue}
        $key="$source|$id"
        if (($Group[$source] -and $Group[$source].SourceId -cne $id) -or
            ($Index.Ids.ContainsKey($key) -and $Index.Ids[$key] -ne $Serial)) { return "$source ID conflict" }
    }
    return ''
}

function Get-EndpointFingerprint($Endpoint,$Serial) {
    $ids=$Endpoint.Identity.Ids
    return "$Serial|$($Endpoint.RawMac)|$($ids.Mosyle)|$($ids.Action1)|$($ids.ChromeOS)"
}

function Resolve-AdapterGroup($Run,$Index,$Group,$Serial,$Records) {
    # The serial locates candidates. Verify every record independently before
    # selecting a primary. Never infer ownership from the serial alone.
    if (!$Group.Count) { return @{Reason='No current inventory identity'} }
    if (!$Run.AllowDeactivation -or !$Run.AllowAbsence) { return @{Reason='Full healthy inventory required for adapter cleanup'} }
    if ($Index.Conflicts[$Serial]) { return @{Reason=$Index.Conflicts[$Serial]} }
    $ids=@{}
    $current=@{}
    $wifi=@{}
    $active=$false
    foreach ($row in $Group.Values) {
        if ($row.State -ne 'Active') {continue}
        $active=$true
        $addresses=if ($row.Source -eq 'Action1') { $row.CreateMacs } else { $row.Macs }
        foreach ($m in $addresses) {
            if ($Index.Macs[$m] -eq $Serial) { $current[$m]=$true }
        }
        foreach ($key in 'Mosyle wifi_mac_address','Google MAC','Action1WiFiMacAddress') {
            $m=ConvertTo-SyncMac $row.Attributes[$key]
            if ($m -and $m -in $addresses) { $wifi[$m]=$true }
        }
    }
    $best=$null
    $bestRank=100
    $tie=$false
    foreach ($ep in $Records) {
        $ids[$ep.Id]=$true
        $a=$ep.Attributes
        $conflict=Get-EndpointConflict $Index $Group $Serial $ep
        if ($conflict) { return @{Reason="ID $($ep.Id) - $conflict"} }
        if (!$ep.Mac) { return @{Reason="Invalid MAC on ID $($ep.Id)"} }
        foreach ($field in $serialFields) {
            if (([string]$a[$field]).Trim() -and (Get-SerialKey $a[$field]) -ne $Serial) {
                return @{Reason="Unverified serial on ID $($ep.Id)"}
            }
        }
        $owners=@(Get-StoredOwners $a)
        if (!$owners.Count -and ([string]$a.Source).Trim()) {
            return @{Reason="Unrecognized owner on ID $($ep.Id)"}
        }
        $verifiedId=$false
        foreach ($owner in $owners) {
            $sourceRow=$Group[$owner]
            if (!$sourceRow) {return @{Reason="Unverified $owner ownership on ID $($ep.Id)"}}
            $id=$ep.Identity.Ids[$owner]
            if ($id -and $id -ceq $sourceRow.SourceId) { $verifiedId=$true }
            if (!$active -and (!$id -or (Get-SerialKey $ep.Identity.Serials[$owner]) -ne $Serial -or
                ($owner -eq 'Mosyle' -and $ep.Identity.MosyleOS -ne $sourceRow.Attributes['Mosyle os']))) {
                return @{Reason="Incomplete inactive identity on ID $($ep.Id)"}
            }
        }
        if (!$verifiedId -and !$current[$ep.Mac]) { return @{Reason="No verified device ID or current adapter on ID $($ep.Id)"} }
        if (!$active -and $Group.Count -gt 1 -and !(Test-ConfirmedCoManagement $Group $ep $Index)) {
            return @{Reason="Unconfirmed inactive co-management on ID $($ep.Id)"}
        }
        if (!$active -or $a['Mosyle MAC retired'] -in 'true','1') {continue}
        # Prefer a current adapter, then an established Known endpoint, then
        # explicitly identified Wi-Fi. Equal evidence is a manual decision.
        $rank=0
        if (!$current[$ep.Mac]) { $rank+=4 }
        if ($ep.Status -ne 'Known') { $rank+=2 }
        if (!$wifi[$ep.Mac]) { $rank++ }
        if ($rank -lt $bestRank) { $best=$ep; $bestRank=$rank; $tie=$false }
        elseif ($rank -eq $bestRank) { $tie=$true }
    }
    foreach ($row in $Group.Values) {
        foreach ($linked in $Index.ById["$($row.Source)|$($row.SourceId)"]) {
            if (!$ids[$linked.Id]) { return @{Reason="Provider ID also linked to ID $($linked.Id)"} }
        }
    }
    if (!$active) { return @{Inactive=$true;Ids=$ids} }
    if (!$best -or $tie) { return @{Reason='No unique primary adapter'} }
    return @{Primary=$best;Ids=$ids}
}

function New-InventoryJob($Endpoint,$Serial,$Source,$Mac,$Goal,$Wanted,$Reason,$Name,$Priority) {
    [pscustomobject]@{Endpoint=$Endpoint;Serial=$Serial;Source=$Source;Mac=$Mac;Goal=$Goal;Wanted=$Wanted;Remove=@()
        Reason=$Reason;Name=$Name;Priority=$Priority;Verified=$null;PrimaryJob=$null;Step=0;Role='';PrimaryId=''}
}

function Get-InactiveJob($Run,$Index,$Group,$Serial,$Endpoint,$History,$Collected,$Config) {
    $a=$Endpoint.Attributes
    $owners=@(Get-StoredOwners $a)
    if (!$Group.ChromeOS -and $Index.ExcludedMacSerials[$Serial] -and 'ChromeOS' -in $owners) { return }
    if ($Group.ChromeOS -and 'ChromeOS' -notin $owners) {
        Add-SyncResult $Run ChromeOS $Serial Review 'Unverified ChromeOS ownership' $Endpoint '' '' $Endpoint.Mac
        return
    }
    if (!$owners.Count) {return}
    $label=($owners | Sort-Object) -join ', '
    $reason=''
    $absent=@()
    $wanted=@{}
    foreach ($src in $owners) {
        $id=$Endpoint.Identity.Ids[$src]
        if (!$id -or (Get-SerialKey $Endpoint.Identity.Serials[$src]) -ne $Serial -or
            ($src -eq 'Mosyle' -and $Endpoint.Identity.MosyleOS -notin 'ios','mac')) {
            $reason='Unverified source ownership'
            break
        }
        $row=$Group[$src]
        if (!$row -and $Index.Ids.ContainsKey("$src|$id")) {
            $reason='Present source ID cannot be reconciled'
            break
        }
        if (!$row) { $absent+=$src }
        elseif ($row.State -ne 'Inactive' -or $id -cne $row.SourceId -or
            ($src -eq 'Mosyle' -and $row.Attributes['Mosyle os'] -ne $Endpoint.Identity.MosyleOS)) {
            $reason='Unverified inactive identity'
            break
        }
        Add-InactiveAttributes $wanted $src $row $Endpoint $Serial
    }
    if (!$Run.AllowDeactivation) { $reason='Inactive changes suspended for partial or filtered run' }
    if (!$reason -and $absent.Count) {
        $previous=$History.Entries[$Endpoint.Id]
        if (!$Run.AllowAbsence) { $reason='Missing-device processing suspended' }
        elseif (!$previous -or $previous.Key -cne (Get-EndpointFingerprint $Endpoint $Serial)) { $reason='No verified prior membership' }
        else {
            if (!$previous.Since) {
                $previous.Since=$Run.Now.ToString('o')
                $reason='First missing observation'
            } elseif (($Run.Now - [datetime]::ParseExact($previous.Since,'o',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind)).TotalDays -lt $Run.GraceDays) {
                $reason='Within missing-device grace period'
            } elseif ('Action1' -in $absent) {
                try {
                    if (!(Test-Action1Removal $Run $Config $Collected.Action1.Session $Endpoint.Identity.Ids.Action1 $Run.Action1Delay)) {
                        $reason='Action1 still returns this endpoint ID'
                        $previous.Since=''
                    }
                } catch {
                    $Run.Failed+='Action1 removal check'
                    $Run.AllowAbsence=$false
                    $Run.AllowDeactivation=$false
                    $reason='Action1 removal check failed'
                    Write-SyncLog $Run 'Action1 ID lookup failed. Suspending all deactivations.' WARN
                }
            }
        }
    }
    if ($reason) {
        if ($Endpoint.Status -ne 'Unknown' -or $Group.Count) { Add-SyncResult $Run $label $Serial Review $reason $Endpoint '' '' $Endpoint.Mac }
        return
    }
    $reason=if ($absent.Count) {'Confirmed missing after grace period'} else {'Explicitly inactive'}
    if ($Group.ChromeOS) { $reason+=" (Google $($Group.ChromeOS.Attributes['Google Status']))" }
    New-InventoryJob $Endpoint $Serial $label $Endpoint.Mac Unknown $wanted $reason '' 0
}

function Test-StoredActiveOwner($Endpoint,$Serial) {
    # A CrowdStrike-only run has no live owner rows. Require a provider's
    # serial, ID and active state on the Known endpoint itself.
    $a=$Endpoint.Attributes
    foreach ($source in $sourceOrder) {
        if (!$Endpoint.Identity.Ids[$source] -or (Get-SerialKey $Endpoint.Identity.Serials[$source]) -ne $Serial) {continue}
        if ($source -eq 'ChromeOS') {
            if ((Test-GoogleMacModel $a.Chrome_Model) -or (Test-GoogleMacModel $a['Google Model'])) {continue}
            $status=if ($a.Chrome_Status) { $a.Chrome_Status } else { $a['Google Status'] }
            if ($status -eq 'ACTIVE') {return $true}
        } else {
            $old=if ($source -eq 'Action1') {'Action1IsDeleted'} else {'Mosyle is_deleted'}
            $current=$schema.Fields[$source][$old]
            $deleted=if ($a.ContainsKey($current)) { $a[$current] } else { $a[$old] }
            if ([string]$deleted -in 'false','0') {return $true}
        }
    }
    return $false
}

function Add-CrowdStrikeSupplement($Run,$Rows,$Index,$Plan) {
    # Join on the owner's planned serial and final status. A create has no
    # endpoint yet, and a promotion can still be Unknown in the snapshot.
    $targets=@{}
    foreach ($job in $Plan) {
        if ($job.Goal -eq 'Known' -and $job.Role -ne 'Secondary') {
            $targets[$job.Serial]=$job
        }
    }
    $counts=@{}
    foreach ($row in $Rows) {
        if ($row.Serial) { $counts[$row.Serial]++ }
    }
    $matched=0
    $skipped=0
    $disputed=0
    foreach ($row in $Rows) {
        $sn=$row.Serial
        if ($Run.Serial -and $Run.Serial -ne $sn) {continue}
        $job=$targets[$sn]
        $ep=$job.Endpoint
        $reason=''
        $action='Skipped'
        if (!$sn) { $reason='No usable serial' }
        elseif ($counts[$sn] -gt 1) { $reason='Duplicate serial in CrowdStrike. Supplement skipped' }
        elseif ($row.State -ne 'Supplemental') { $action='Review'; $reason='Invalid CrowdStrike attributes' }
        elseif ($Run.SupplementOnly) {
            $records=$Index.BySerial[$sn]
            if ($records.Count -eq 1 -and !$Index.Conflicts[$sn]) {
                $candidate=$records[0]
                if ($candidate.Status -eq 'Known' -and $candidate.Attributes['Mosyle MAC retired'] -notin 'true','1' -and
                    (Test-StoredActiveOwner $candidate $sn)) { $ep=$candidate }
            }
        }
        if (!$reason) {
            if (!$job -and !$ep) { $reason='No verified Known inventory endpoint for CrowdStrike' }
            elseif ($ep -and (($ep.Attributes.CrowdStrike_Serial_Number -and (Get-SerialKey $ep.Attributes.CrowdStrike_Serial_Number) -ne $sn) -or
                ($ep.Attributes.CrowdStrike_Device_ID -and $ep.Attributes.CrowdStrike_Device_ID -cne $row.SourceId))) {
                $action='Review'
                $reason='Conflicting stored CrowdStrike identity. Supplement held'
            }
        }
        if ($reason) {
            if ($action -eq 'Review') { $disputed++ } else { $skipped++ }
            Add-SyncResult -Run $Run -Source CrowdStrike -Serial $sn -Action $action -Reason $reason -Endpoint $ep `
                -DeviceName $row.Name -SourceId $row.SourceId -DuplicateSerial:($sn -and $counts[$sn] -gt 1)
            continue
        }
        if ($Run.SupplementOnly) {
            $job=New-InventoryJob $ep $sn CrowdStrike $ep.Mac $ep.Status @{} 'CrowdStrike supplement by serial' $row.Name 3
            $Plan.Add($job)
        } else { $job.Source+=', CrowdStrike' }
        foreach ($field in $schema.CrowdStrikeFields.Values) {
            if ($row.Attributes.ContainsKey($field)) { $job.Wanted[$field]=$row.Attributes[$field] }
        }
        $matched++
    }
    Write-SyncLog $Run "CrowdStrike supplement | Matched=$matched | Skipped=$skipped | Review=$disputed"
}

function New-SyncPlan($Run,$Collected,$Endpoints,$History,$Config) {
    $idx=Get-InventoryIndex $Run $Collected $Endpoints
    $plan=[Collections.Generic.List[object]]::new()
    $Run.DuplicateSerials=0
    $Run.DuplicateRows=0
    $keys=@{}
    foreach ($s in $idx.Devices.Keys) { $keys[$s]=$true }
    if (!$Run.SupplementOnly) {
        foreach ($s in $idx.BySerial.Keys) { $keys[$s]=$true }
    }
    foreach ($sn in $keys.Keys) {
        if ($Run.Serial -and $sn -ne $Run.Serial) {continue}
        $group=$idx.Devices[$sn]
        if (!$group) { $group=@{} }
        $sources=($group.Keys | Sort-Object) -join ', '
        $active=@()
        $possible=@{}
        $createMacs=@()
        $serialRows=$idx.BySerial[$sn]
        if ($idx.ExcludedMacSerials[$sn] -and !$group.ChromeOS) {
            # A skipped Google record cannot establish presence or absence
            # for an endpoint managed solely by Mosyle or Action1.
            $hasGoogleOwner=$false
            foreach ($ep in $serialRows) {
                if ('ChromeOS' -notin (Get-StoredOwners $ep.Attributes)) {continue}
                $hasGoogleOwner=$true
                if ($History.Entries[$ep.Id]) { $History.Entries[$ep.Id].Since='' }
            }
            if ($hasGoogleOwner -and !$group.Count) { continue }
        }
        $extra=$idx.Repeats[$sn]
        if ($extra) {
            $issues=@()
            $repeatedSources=($extra | Select-Object -ExpandProperty Source -Unique | Sort-Object) -join ', '
            $issues+="Duplicate serial in $repeatedSources"
            if ($serialRows.Count -gt 1) { $issues+='Multiple ClearPass endpoints with this serial' }
            Write-DuplicateSerial $Run $sn $group $extra $serialRows ($issues -join '. ') $History
            continue
        }
        $adapters=$null
        if ($serialRows.Count -gt 1) {
            $adapters=Resolve-AdapterGroup $Run $idx $group $sn $serialRows
            if ($adapters.Reason) {
                Write-DuplicateSerial $Run $sn $group $null $serialRows "Multiple ClearPass endpoints with this serial. $($adapters.Reason)" $History
                continue
            }
            if ($adapters.Inactive) {
                # Each owner must independently prove explicit inactivity.
                foreach ($record in $serialRows) {
                    $inactive=Get-InactiveJob $Run $idx $group $sn $record $History $Collected $Config
                    if ($inactive) { $plan.Add($inactive) }
                }
                continue
            }
        }
        $retired=$false
        foreach ($ep in $serialRows) {
            if ($adapters -and $ep.Id -ne $adapters.Primary.Id) {continue}
            if ($ep.Attributes['Mosyle MAC retired'] -in 'true','1') { $retired=$true; continue }
            $possible[$ep.Id]=$ep
        }
        $reason=$idx.Conflicts[$sn]
        foreach ($src in $sourceOrder) {
            $row=$group[$src]
            if (!$row) {continue}
            if ($row.State -eq 'Active') {
                $active+=$row
                $addresses=if ($src -eq 'Action1') { $row.CreateMacs } else { $row.Macs }
                foreach ($address in $addresses) {
                    if ($idx.Macs[$address] -eq $sn) { $createMacs+=$address }
                }
            }
            foreach ($m in $row.Macs) {
                # Shared adapters are reporting data only. An existing serial
                # match always takes precedence over a MAC-only candidate.
                if ($idx.Macs[$m] -ne $sn) { continue }
                $ep=$idx.ByMac[$m]
                if (!$ep) {continue}
                if ($serialRows.Count) {
                    if (!$possible[$ep.Id] -and !($adapters -and $adapters.Ids[$ep.Id]) -and !$reason) {
                        Add-SyncResult $Run $sources $sn Review 'Additional MAC match without verified serial. Left unchanged' $ep '' $row.Name $m
                    }
                    continue
                }
                # An inactive adapter cannot establish a new link to an unrelated row.
                if ($row.State -ne 'Active' -and !$possible[$ep.Id]) {
                    if ($active.Count -or $group.Count -gt 1) { $reason='Inactive adapter points to another endpoint' }
                    continue
                }
                if ($ep.Attributes['Mosyle MAC retired'] -in 'true','1') { $retired=$true; continue }
                $possible[$ep.Id]=$ep
            }
            foreach ($ep in $idx.ById["$src|$($row.SourceId)"]) {
                if ($adapters -and $adapters.Ids[$ep.Id]) {continue}
                if (!$possible[$ep.Id] -and $ep.Attributes['Mosyle MAC retired'] -notin 'true','1') { $reason="Unresolved $src ID match" }
            }
        }
        if (!$serialRows.Count -and !$possible.Count -and !$createMacs.Count -and $Run.SharedCurrentMac[$sn] -and !$reason) {
            $reason='No serial match or uncontested adapter'
        }
        if (!$group.Count -and !$possible.Count) {continue}
        if ($possible.Count -gt 1) { $reason="Multiple ClearPass endpoints: $(($possible.Keys | Sort-Object) -join ', ')" }
        if (!$possible.Count -and $retired) { $reason='Only retired matches' }
        $ep=$null
        if ($possible.Count -eq 1) {
            $ep=@($possible.Values)[0]
            if (!$reason) { $reason=Get-EndpointConflict $idx $group $sn $ep -SingleActiveSerial:($serialRows.Count -eq 1 -and $active.Count -gt 0) }
        }
        if ($group.Count -gt 1) {
            $anchor=if ($ep -and $serialRows.Count) { $ep }
            if (!(Test-ConfirmedCoManagement $group $anchor $idx)) {
                $why="Duplicate serial across $sources without confirmed co-management"
                if ($reason) { $why+=". $reason" }
                Write-DuplicateSerial $Run $sn $group $null $serialRows $why $History
                continue
            }
        }
        if (!$group.Count -and !$idx.Conflicts[$sn]) {
            if (!$ep -or !(Get-StoredOwners $ep.Attributes)) {continue}
        }
        $name=($active | Where-Object Name | Select-Object -First 1).Name
        if ($reason) {
            Add-SyncResult $Run $sources $sn Review $reason $ep '' $name $ep.Mac
            continue
        }
        if ($active.Count -and $ep -and $History.Entries[$ep.Id]) {
            # Reset pending absence even if this update later reaches the write cap.
            $History.Entries[$ep.Id].Since=''
        }
        if (!$active.Count) {
            if ($ep) {
                $inactive=Get-InactiveJob $Run $idx $group $sn $ep $History $Collected $Config
                if ($inactive) { $plan.Add($inactive) }
            } elseif ($group.Count) { Add-SyncResult $Run $sources $sn Skipped 'Inactive without an existing endpoint' $null '' '' '' }
            continue
        }
        $mac=$ep.Mac
        $match='Serial'
        $priority=3
        if (!$ep) {
            $mac=$createMacs | Where-Object {$_} | Select-Object -First 1
            if (!$mac -or !$Run.CreateMissing -or !$Run.CanCreate) {
                $why=if (!$mac) {'No serial match or usable creation MAC'} elseif (!$Run.CanCreate) {'Cannot verify serial visibility'} else {'Creation disabled'}
                Add-SyncResult $Run $sources $sn Skipped $why $null '' $name $mac
                continue
            }
            $priority=2
            $match='New serial'
        } else {
            if (!$serialRows) { $match='Unique MAC without serial' }
            elseif (!$createMacs.Count -or $mac -notin $createMacs) { $match='Serial, preserving ClearPass MAC' }
            if ($ep.Status -eq 'Unknown') { $priority=1 }
        }
        $wanted=Get-InventoryAttributes $group $ep
        $primary=New-InventoryJob $ep $sn $sources $mac Known $wanted $match $name $priority
        $plan.Add($primary)
        if ($adapters) {
            $primary.Priority=1
            $primary.Role='Primary'
            $primary.PrimaryId=$ep.Id
            $primary.Reason='Verified primary for multiple adapters'
            foreach ($other in $serialRows) {
                if ($other.Id -eq $ep.Id) {continue}
                $secondary=New-InventoryJob $other $sn $sources $other.Mac Unknown @{} "Verified secondary adapter for primary ID $($ep.Id)" $name 1
                $secondary.Role='Secondary'
                $secondary.PrimaryId=$ep.Id
                $secondary.PrimaryJob=$primary
                $secondary.Step=1
                $plan.Add($secondary)
            }
        }
    }
    if (!$Run.AllowDeactivation) {
        # A late per-device lookup can fail after other groups were planned.
        foreach ($job in $plan.ToArray()) {
            if ($job.Goal -ne 'Unknown' -and !$job.Role) {continue}
            Add-SyncResult $Run $job.Source $job.Serial Review 'Inactive changes and adapter cleanup suspended' $job.Endpoint '' '' $job.Mac `
                -AdapterRole $job.Role -PrimaryEndpointId $job.PrimaryId
            $null=$plan.Remove($job)
        }
    }
    foreach ($job in $plan) { Set-ProviderAttributes $Run $job }
    if ($Collected.CrowdStrike) { Add-CrowdStrikeSupplement $Run $Collected.CrowdStrike.Rows $idx $plan }
    Write-SyncLog $Run "Duplicate serial groups=$($Run.DuplicateSerials) | Inventory rows skipped for duplicate serials=$($Run.DuplicateRows)"
    return ,$plan.ToArray()
}
Export-ModuleMember -Function New-SyncPlan,Get-EndpointFingerprint
