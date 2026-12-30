#requires -Version 5.1
foreach ($dependency in 'Device','Logging','Transport') {
    Import-Module (Join-Path $PSScriptRoot "$dependency.psm1") -Scope Local
}
$schema=Get-SyncAttributeSchema
# Use the same MAC comparison for the original keys and their mapped names.
$macFields=@{CrowdStrike_MAC_Address=$true}
foreach ($provider in $schema.Fields.Values) {
    foreach ($key in $provider.Keys) {
        if ($key -in 'Mosyle wifi_mac_address','Mosyle ethernet_mac_address','Google MAC','Google ethernetMacAddress',
            'Google ethernetMacAddress0','Action1WiFiMacAddress','Action1EthernetMacAddress') {
            $macFields[$key]=$true
            $macFields[$provider[$key]]=$true
        }
    }
}

function Connect-SyncClearPass($Run,$Config) {
    $base=Get-SyncBaseUrl $Config.ClearPassBaseUrl
    if ($base -notmatch '/api$') { $base+='/api' }
    $token=([string]$Config.ClearPassAccessToken -replace '^Bearer\s+','').Trim()
    if (!$token) {
        if (!$Config.ClearPassClientId -or !$Config.ClearPassClientSecret) {throw 'Missing ClearPass credentials.'}
        $body=@{grant_type='client_credentials';client_id=$Config.ClearPassClientId;client_secret=$Config.ClearPassClientSecret}
        $auth=Invoke-SyncRequest $Run "$base/oauth" POST @{Accept='application/json'} $body
        $token=$auth.access_token
        if (!$token) {throw 'Missing ClearPass access token.'}
    }
    return @{Base=$base;Headers=@{Authorization="Bearer $token";Accept='application/json'}}
}

function ConvertFrom-ClearPassRow($Row) {
    if ("$($Row.id)" -notmatch '^[1-9][0-9]*$' -or !$Row.PSObject.Properties['mac_address'] -or
        !$Row.status -or !$Row.PSObject.Properties['attributes'] -or $Row.error -or $Row.errors) {
        throw 'Incomplete ClearPass endpoint.'
    }
    $attrs=@{}
    if ($null -ne $Row.attributes -and !($Row.attributes -is [array] -and !$Row.attributes.Count)) {
        if ($Row.attributes -isnot [pscustomobject]) {throw 'Invalid endpoint attribute format.'}
        foreach ($p in $Row.attributes.PSObject.Properties) { $attrs[$p.Name]=$p.Value }
        # Some PowerShell versions deserialize ISO timestamps as DateTime.
        # Match the UTC string sent to ClearPass for snapshots and readback.
        if ($attrs.CrowdStrike_First_Seen -is [datetime]) {
            $attrs.CrowdStrike_First_Seen=$attrs.CrowdStrike_First_Seen.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'",[Globalization.CultureInfo]::InvariantCulture)
        }
    }
    [pscustomobject]@{
        Id=[string]$Row.id; Status=[string]$Row.status; Mac=(ConvertTo-SyncMac $Row.mac_address)
        RawMac=[string]$Row.mac_address; Attributes=$attrs; Identity=(Get-SyncIdentity $attrs)
    }
}

function Get-ClearPassRecord($Run,$Connection,$Id) {
    $value=Invoke-SyncRequest $Run "$($Connection.Base)/endpoint/$Id" GET $Connection.Headers
    $record=ConvertFrom-ClearPassRow $value
    if ($record.Id -ne "$Id") {throw 'ClearPass endpoint ID changed.'}
    return $record
}

function Get-ClearPassInventory($Run,$Connection,[switch]$AllowEmpty) {
    $data=[Collections.Generic.List[object]]::new()
    $seen=@{}
    $offset=0
    $limit=100
    $expected=$null
    do {
        $uri="$($Connection.Base)/endpoint?filter=%7B%7D&sort=%2Bid&offset=$offset&limit=$limit&calculate_count=false"
        $page=Invoke-SyncRequest $Run $uri GET $Connection.Headers
        $next=$false
        if ($page -is [array]) { $items=$page }
        else {
            if (!$page -or $page.error -or $page.errors -or "$($page.status)" -match '^[45]\d\d$') {throw 'ClearPass list failed.'}
            $next=[bool]$page._links.next.href
            if ("$($page.total)" -match '^[1-9]\d*$') {
                if ($null -ne $expected -and $expected -ne [int]$page.total) {throw 'ClearPass total changed.'}
                $expected=[int]$page.total
            }
            if ($page._embedded.items -is [array]) { $items=$page._embedded.items }
            elseif ($page.items -is [array]) { $items=$page.items }
            elseif ($page._embedded.endpoints -is [array]) { $items=$page._embedded.endpoints }
            else { throw 'Invalid ClearPass inventory envelope.' }
        }
        if ($next -and !$items.Count) { throw 'Empty ClearPass continuation.' }
        foreach ($item in $items) {
            $id=[string]$item.id
            if ($id -notmatch '^[1-9][0-9]*$' -or $seen.ContainsKey($id)) {throw 'Missing or repeated ClearPass ID.'}
            $seen[$id]=$true
            if (!$item.PSObject.Properties['attributes'] -or !$item.PSObject.Properties['mac_address'] -or !$item.status) {
                $record=Get-ClearPassRecord $Run $Connection $id
            } else { $record=ConvertFrom-ClearPassRow $item }
            $data.Add($record)
        }
        $offset=$data.Count
        if ($offset -gt 2000000) {throw 'ClearPass scan limit exceeded.'}
        if ($expected -and $expected -eq $offset -and !$next) {break}
        if ($offset -and $offset % 2000 -eq 0) {Write-SyncLog $Run "ClearPass endpoints read=$offset"}
    } while ($next -or $items.Count -ge $limit)
    if ($expected -and $expected -ne $offset) {throw 'Incomplete ClearPass inventory.'}
    # Initial imports may accept a valid empty list only after all page checks.
    if (!$data.Count -and !$AllowEmpty) {throw 'Empty ClearPass inventory. Verify API visibility.'}
    $Run.EndpointCount=$data.Count
    Write-SyncLog $Run "Completed shared ClearPass scan. Endpoints=$($data.Count)"
    return ,$data.ToArray()
}

function Get-ClearPassDelta($Existing,$Wanted) {
    $delta=@{}
    foreach ($name in $Wanted.Keys) {
        $old=([string]$Existing[$name]).Trim()
        $new=([string]$Wanted[$name]).Trim()
        if (!$new -or $new -match '--For-Delete--' -or $new.Length -gt 1000) { throw 'Invalid proposed endpoint attribute.' }
        if ($old -ceq $new) { continue }
        if ($name -in 'Action1OsBuild',$schema.Fields.Action1.Action1OsBuild -and $new -match '^\d{4,6}$' -and $old.StartsWith("$new.")) {continue}
        if ($new -in 'true','false' -and $old -eq $new) {continue}
        if ($macFields[$name]) {
            if ((ConvertTo-SyncMac $new) -and (ConvertTo-SyncMac $new) -eq (ConvertTo-SyncMac $old)) {continue}
        }
        $delta[$name]=$new
    }
    return $delta
}

function Test-ProviderReadback($After,$Job) {
    if ($After.Identity.ConflictingIds) { return $false }
    foreach ($field in $schema.SerialFields) {
        $actual=Get-SerialKey $After.Attributes[$field]
        if ($actual -and $actual -ne $Job.Serial) { return $false }
    }
    foreach ($key in $Job.Remove) {
        if ($After.Attributes.ContainsKey($key)) { return $false }
    }
    return ($After.Status -eq $Job.Goal -and !(Get-ClearPassDelta $After.Attributes $Job.Wanted).Count)
}

function Test-SameSnapshot($Old,$Fresh) {
    if ($Fresh.Status -ne $Old.Status -or $Fresh.RawMac -ne $Old.RawMac -or $Fresh.Attributes.Count -ne $Old.Attributes.Count) { return $false }
    foreach ($k in $Old.Attributes.Keys) {
        if (!$Fresh.Attributes.ContainsKey($k) -or [string]$Old.Attributes[$k] -cne [string]$Fresh.Attributes[$k]) {return $false}
    }
    return $true
}

function Test-CrowdStrikeTarget($Run,$Job) {
    if ($Job.Goal -ne 'Known' -or $Job.Role -eq 'Secondary' -or !$Job.Serial -or
        (Get-SerialKey $Job.Wanted.CrowdStrike_Serial_Number) -ne $Job.Serial) { return $false }

    if ($Run.SupplementOnly) {
        # No live owner scan. Only the previously verified endpoint can be patched.
        if (!$Job.Endpoint -or $Job.Endpoint.Status -ne 'Known' -or $Job.Remove.Count -or
            ($Job.Wanted.Keys -notlike 'CrowdStrike_*')) { return $false }
        $owner=$Job.Endpoint.Identity
    } else {
        # A combined write must carry an owner identity independently of Falcon.
        if ($Job.Endpoint) {
            if ($Job.Endpoint.Status -notin 'Known','Unknown') { return $false }
        } elseif (!$Run.CreateMissing -or !$Run.CanCreate -or !$Job.Mac) { return $false }
        $owner=Get-SyncIdentity $Job.Wanted
    }
    foreach ($source in $schema.Ids.Keys) {
        if ($owner.Ids[$source] -and (Get-SerialKey $owner.Serials[$source]) -eq $Job.Serial) { return $true }
    }
    return $false
}

function Invoke-ClearPassPlan($Run,$Connection,$Plan,$DelayMs) {
    $seen=@{}
    foreach ($job in ($Plan | Sort-Object Priority,Serial,Step)) {
        $endpoint=$job.Endpoint
        $old=@{}
        if ($endpoint) {
            if ($seen[$endpoint.Id]) {throw 'Duplicate update target in plan.'}
            $seen[$endpoint.Id]=$true
            $old=$endpoint.Attributes
        }
        if (($Run.SupplementOnly -or $job.Wanted.ContainsKey('CrowdStrike_Serial_Number')) -and
            !(Test-CrowdStrikeTarget $Run $job)) { throw 'Invalid CrowdStrike supplement target.' }
        $delta=Get-ClearPassDelta $old $job.Wanted
        $keys=@($delta.Keys | Sort-Object)
        # Only the planner's explicit allowlist can issue a ClearPass deletion
        # marker. Values from collectors still pass normal delta validation.
        foreach ($key in ($job.Remove | Sort-Object)) {
            if (!$endpoint -or !$Run.RemoveLegacy -or !$old.ContainsKey($key) -or $job.Wanted.ContainsKey($key)) {
                throw 'Invalid legacy attribute removal.'
            }
            $delta[$key]='--For-Delete--'
            $keys+="Remove $key"
        }
        $body=@{}
        if ($delta.Count) { $body.attributes=$delta }
        if ($job.Goal -ne $endpoint.Status) { $body.status=$job.Goal }
        $operation=if (!$endpoint) {'Create'} elseif ($job.Goal -eq 'Unknown' -and $body.status) {'MarkUnknown'} else {'Update'}
        if ($body.status) { $keys+="status=$($job.Goal)" }
        $report=@{Run=$Run;Source=$job.Source;Serial=$job.Serial;Reason=$job.Reason;Endpoint=$endpoint;Mac=$job.Mac;DeviceName=$job.Name;Fields=($keys -join ', ')
            AdapterRole=$job.Role;PrimaryEndpointId=$job.PrimaryId}
        if (!$body.Count) {
            Add-SyncResult @report -Action Unchanged
            $job.Verified=$endpoint
            continue
        }
        if ($Run.Apply -and $Run.Writes -ge $Run.MaxPatches) {
            $Run.Limited=$true
            Add-SyncResult @report -Action Limit
            continue
        }
        $base="$($Connection.Base)/endpoint"
        try {
            if (!$endpoint) {
                $byMac="$base/mac-address/$([uri]::EscapeDataString($job.Mac))"
                $available=$false
                try { $null=Invoke-SyncRequest $Run $byMac GET $Connection.Headers }
                catch { if ([int]$_.Exception.Response.StatusCode -ne 404) {throw}; $available=$true }
                if (!$available) {
                    $report.Reason='MAC appeared during scan'
                    Add-SyncResult @report -Action Review
                    continue
                }
                $body.mac_address=$job.Mac
            }
            if (!$Run.Apply) { Add-SyncResult @report -Action "Would$operation"; continue }
            if ($endpoint) {
                $fresh=Get-ClearPassRecord $Run $Connection $endpoint.Id
                if (!(Test-SameSnapshot $endpoint $fresh)) {
                    $report.Reason='Endpoint changed during sync'
                    Add-SyncResult @report -Action Review
                    continue
                }
            }
            if ($job.Role -eq 'Secondary') {
                # Even an unchanged primary must still be Known just before
                # the secondary PATCH. A skipped or raced primary cannot authorize it.
                $verified=$job.PrimaryJob.Verified
                if (!$Run.AllowDeactivation -or !$Run.AllowAbsence -or !$verified -or
                    $verified.Id -ne $job.PrimaryId -or $verified.Status -ne 'Known' -or
                    !(Test-SameSnapshot $verified (Get-ClearPassRecord $Run $Connection $verified.Id))) {
                    $report.Reason='Secondary held because the primary could not be verified as Known'
                    Add-SyncResult @report -Action Review
                    continue
                }
            }
            $Run.Writes++
            if ($endpoint) {
                $null=Invoke-SyncRequest $Run "$base/$($endpoint.Id)" PATCH $Connection.Headers $body -Raw
                $after=Get-ClearPassRecord $Run $Connection $endpoint.Id
                if ($after.RawMac -ne $endpoint.RawMac) {throw 'Endpoint MAC changed.'}
                foreach ($k in $old.Keys) {
                    if ($k -in $job.Remove) {continue}
                    if (!$after.Attributes.ContainsKey($k) -or (!$delta.ContainsKey($k) -and [string]$after.Attributes[$k] -cne [string]$old[$k])) {
                        throw 'An unrelated attribute changed during the write.'
                    }
                }
            } else {
                $null=Invoke-SyncRequest $Run $base POST $Connection.Headers $body -Raw
                $after=ConvertFrom-ClearPassRow (Invoke-SyncRequest $Run $byMac GET $Connection.Headers)
                if ($after.Mac -ne $job.Mac) {throw 'New endpoint MAC mismatch.'}
            }
            if (!(Test-ProviderReadback $after $job)) {
                throw 'ClearPass verification mismatch.'
            }
            $job.Verified=$after
            if (!$endpoint) { $report.Endpoint=[pscustomobject]@{Id=$after.Id;Status=''} }
            Add-SyncResult @report -Action "Verified$operation"
            if ($DelayMs) {Start-Sleep -Milliseconds $DelayMs}
        } catch {
            $report.Reason="Check $operation and readback before retrying"
            Add-SyncResult @report -Action Failed
            throw
        }
    }
}
Export-ModuleMember -Function Connect-SyncClearPass,Get-ClearPassInventory,Invoke-ClearPassPlan
