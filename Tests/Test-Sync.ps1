#requires -Version 5.1
# Re-run in a clean process. All service calls are replaced inside that child.
[CmdletBinding()]
param([switch]$Isolated)
$ErrorActionPreference='Stop'
if (!$Isolated) {
    & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -File $PSCommandPath -Isolated
    if ($LASTEXITCODE) {throw 'Mock sync tests failed.'}
    return
}
$root=Split-Path -Parent $PSScriptRoot
$tmp=Join-Path ([IO.Path]::GetTempPath()) ("clearpass-test-"+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $tmp
$subject=Join-Path $tmp 'Sync-ClearPass.ps1'
$logs=Join-Path $tmp 'logs'
$stateDir=Join-Path $tmp 'state'
function Assert-Test($Condition,$Message) {
    if (!$Condition) { Write-Host $global:TestOutput; throw $Message }
}
function New-TestEndpoint($Id,$Mac,$Serial,$Status='Unknown') {
    @{id=$Id;mac_address=$Mac;status=$Status;attributes=@{'Serial Number'=$Serial;Original='preserved'}}
}
function Add-TestChromebook($Id,$Serial,$Status,$ReportedMac) {
    $SyncLab.google+=[pscustomobject]@{deviceId="g-$Id";serialNumber=$Serial;status=$Status;macAddress=$ReportedMac}
    $cp=New-TestEndpoint $Id ("00:11:22:33:55:{0:X2}" -f $Id) $Serial Known
    $cp.attributes['Google Device ID']="g-$Id"
    $cp.attributes['Google Serial Number']=$Serial
    $cp.attributes['Google Status']='ACTIVE'
    $SyncLab.cp["$Id"]=$cp
}
function Reset-Lab {
    $global:SyncLab=@{
        ios=@(@{os='ios';deviceudid='uid-a';serial_number=' a100 ';wifi_mac_address='00-11-22-33-44-01';ethernet_mac_address='00:11:22:33:44:02';device_name='Tablet';device_type='tablet';model_name='iPad';device_model='iPad13,4';osversion='26.1';BuildVersion='ABC';ManagementStatus='Managed';status='Enrolled';tags=@('B','A');is_supervised=$true;is_deleted=$false;asset_tag='0012'})
        mac=@(@{os='mac';deviceudid='uid-b';serial_number='B200';device_name='Laptop';is_deleted=$false;wifi_mac_address='00:11:22:33:44:03'})
        action=@([pscustomobject]@{id='a1-b';name='Laptop';serial='B200';mac_addresses=@('00:11:22:33:44:03');os_name='macOS';model='A1 model'})
        google=@([pscustomobject]@{deviceId='g-c';serialNumber='C300';status='ACTIVE';macAddress='001122334404';model='Chromebook';annotatedAssetId='C-tag';osVersion='130'})
        cp=@{'1'=(New-TestEndpoint 1 '00:11:22:33:44:01' 'A100');'2'=(New-TestEndpoint 2 '00:11:22:33:44:03' 'B200');'3'=(New-TestEndpoint 3 '00:11:22:33:44:04' 'C300');'4'=(New-TestEndpoint 4 '00:11:22:33:44:05' 'UNMANAGED' Known)}
        calls=[Collections.Generic.List[string]]::new();writes=[Collections.Generic.List[object]]::new()
    }
    if (Test-Path -LiteralPath $stateDir) {Remove-Item -LiteralPath $stateDir -Recurse -Force}
}
function global:Start-Process {
    param($FilePath,$ArgumentList,[switch]$NoNewWindow,[switch]$PassThru,[switch]$Wait,$RedirectStandardOutput,$RedirectStandardError)
    if ($FilePath -ne 'mock-gam' -or ($ArgumentList -join ' ') -notmatch '^print cros query status:(\w+) fields .* nolists$') {throw 'Unexpected GAM command'}
    $query=$Matches[1]
    $SyncLab.calls.Add("GAM $query")
    if ($SyncLab.FailGam) {return @{ExitCode=1}}
    $rows=@($SyncLab.google | Where-Object {($query -eq 'provisioned' -and $_.status -eq 'ACTIVE') -or $_.status -eq $query})
    $options=@{}
    if ($PSVersionTable.PSVersion.Major -lt 6) { $options.NoTypeInformation=$true }
    if ($rows.Count) { $rows | Export-Csv -LiteralPath $RedirectStandardOutput -Encoding UTF8 @options }
    else { Set-Content -LiteralPath $RedirectStandardOutput -Value 'deviceId,serialNumber,status' -Encoding UTF8 }
    return @{ExitCode=0}
}
function global:Invoke-WebRequest {
    param([switch]$UseBasicParsing,[uri]$Uri,$Method,$Headers,$TimeoutSec,$MaximumRedirection,$ContentType,$Body,$ErrorAction)
    $lab=$global:SyncLab
    $route="$Method $($Uri.AbsolutePath)"
    $lab.calls.Add($route)
    if ($Body -is [byte[]]) { $payload=[Text.Encoding]::UTF8.GetString($Body) | ConvertFrom-Json }
    $headersOut=@{}
    switch -Regex ($route) {
        '^POST /v2/login$' { if ($lab.FailMosyle) {throw 'Simulated failure'}; $headersOut.Authorization='Bearer jwt';$result=@{} }
        '^POST /v2/listdevices$' {
            $items=$lab[$payload.options.os]
            $result=@{status='OK';response=@{devices=$items;total_devices=$items.Count;page=0}}
        }
        '^POST /api/3.0/oauth2/token$' {$result=@{access_token='action-token'}}
        '^GET /api/3.0/endpoints/managed/org$' {
            $result=@{items=$lab.action;total_items=$lab.action.Count;from=0}
            if ($lab.BadTotal) { $result.total_items++ }
        }
        '^GET /api/3.0/endpoints/managed/org/(.+)$' {
            $id=$Matches[1]
            if ($lab.DetailFail) {throw 'Simulated Action1 outage'}
            $result=$lab.action | Where-Object { $_.id -eq $id }
            if (!$result) { $error404=New-Object Exception 'Mock missing'; $error404 | Add-Member NoteProperty Response @{StatusCode=404};throw $error404 }
        }
        '^GET /api/3.0/reportdata/org/custom/data$' { $result=@{items=@(@{fields=@{SerialNumber='B200';AssetTag='report-tag'}});total_items=1} }
        '^POST /api/oauth$' { $result=@{access_token='cp-token'} }
        '^GET /api/endpoint$' {
            if ($lab.InvalidCP) { $result=@{error='failure'} }
            elseif ($lab.Paged -and $Uri.Query -match 'offset=0&') {
                $result=@{items=@($lab.cp['1'],$lab.cp['2']);_links=@{next=@{href='next'}};total=4}
            } elseif ($lab.Paged) {
                $result=@{items=@($lab.cp['3'],$lab.cp['4']);total=4}
                if ($lab.WrongTotal) { $result.total=5 }
            }
            else { $result=@{_embedded=@{items=@($lab.cp.Values)}} }
        }
        '^GET /api/endpoint/([0-9]+)$' {
            $result=$lab.cp[$Matches[1]]
            if ($lab.Race -and $result.id -eq 1) {$result.status='Disabled'}
        }
        '^GET /api/endpoint/mac-address/(.*)$' {
            $address=[Uri]::UnescapeDataString($Matches[1])
            $result=$lab.cp.Values | Where-Object { $_.mac_address -eq $address }
            if (!$result) {
                $exception=New-Object Exception 'Mock lookup'
                $code=if ($lab.DenyLookup) {403} else {404}
                $exception | Add-Member NoteProperty Response @{StatusCode=$code}
                throw $exception
            }
        }
        '^POST /api/endpoint$' {
            $result=@{id=99;status=$payload.status;mac_address=$payload.mac_address;attributes=@{}}
            $lab.cp['99']=$result
        }
        '^PATCH /api/endpoint/([0-9]+)$' {
            $result=$lab.cp[$Matches[1]]
            if ($payload.status) { $result.status=$payload.status }
        }
        default { throw "Unexpected route $route" }
    }
    if ($route -match '^(PATCH /api/endpoint/\d+|POST /api/endpoint)$') {
        $lab.writes.Add($payload)
        if ($payload.attributes) {
            foreach ($p in $payload.attributes.PSObject.Properties) { $result.attributes[$p.Name]=$p.Value }
        }
        if ($lab.BadWrite) { $result.status='Disabled' }
    }
    return @{StatusCode=200;Headers=$headersOut;Content=(ConvertTo-Json -InputObject $result -Depth 20 -Compress)}
}
function Invoke-Lab($Options=@{},$Expected='') {
    $global:SyncLab.writes.Clear()
    $global:SyncLab.calls.Clear()
    $argsMap=@{GamPath='mock-gam';LogDirectory=$logs;StateDirectory=$stateDir;Action1RequestDelayMs=0;ClearPassRequestDelayMs=0;FullLog=$true}
    $failure=''
    $messages=[Collections.Generic.List[string]]::new()
    try { & $subject @argsMap @Options 6>&1 | ForEach-Object { $messages.Add([string]$_) } }
    catch { $failure=$_.Exception.Message }
    $global:TestOutput=$messages -join [Environment]::NewLine
    if (($Expected -and $failure -notmatch $Expected) -or (!$Expected -and $failure)) {
        Write-Host $global:TestOutput
        throw "Unexpected completion '$failure' (expected '$Expected')"
    }
}
try {
    # Copy only source code and use synthetic credentials. Never copy user settings or history.
    Copy-Item -LiteralPath (Join-Path $root 'Sync-ClearPass.ps1') -Destination $subject
    Copy-Item -LiteralPath (Join-Path $root 'Modules') -Destination $tmp -Recurse
    foreach ($key in 'MOSYLE_EMAIL','MOSYLE_PASSWORD','MOSYLE_ACCESS_TOKEN','ACTION1_CLIENT_ID','ACTION1_CLIENT_SECRET','ACTION1_ORG_ID','ACTION1_BASE_URL','CLEARPASS_CLIENT_ID','CLEARPASS_CLIENT_SECRET','CLEARPASS_BASE_URL','CLEARPASS_ACCESS_TOKEN') {
        [Environment]::SetEnvironmentVariable($key,$null,'Process')
    }
    @'
@{
    ClearPassClientId='test-client'
    ClearPassClientSecret='test-secret'
    MosyleEmail='mock@example.invalid'
    MosylePassword='test-password'
    MosyleAccessToken='test-token'
    Action1=@{Action1ClientId='test-action';Action1ClientSecret='mock-secret';Action1OrgId='org'}
}
'@ | Set-Content -LiteralPath (Join-Path $tmp 'secrets.psd1') -Encoding UTF8
    Reset-Lab
    Invoke-Lab @{ExportCsv=$true}
    Assert-Test ($SyncLab.writes.Count -eq 0 -and $TestOutput -match 'WouldUpdate=3') 'Dry run should propose exactly three updates.'
    Assert-Test (@($SyncLab.calls | Where-Object {$_ -eq 'GET /api/endpoint'}).Count -eq 1 -and @($SyncLab.calls | Where-Object {$_ -eq 'POST /api/oauth'}).Count -eq 1) 'Expected one list and one ClearPass login.'
    Assert-Test (!(Get-ChildItem $stateDir -Filter '*.xml') -and (Get-ChildItem $logs -Filter '*.csv')) 'Dry run history or report mismatch.'
    Invoke-Lab @{Apply=$true;DataLevel='Full';InventoryReportId='custom'}
    Assert-Test ($SyncLab.writes.Count -eq 3 -and $SyncLab.cp['2'].attributes['Inventory Source'] -eq 'Mosyle, Action1' -and $SyncLab.cp['2'].attributes.Action1AssetTag -eq 'report-tag') 'Co-management and reports'
    Assert-Test ($SyncLab.cp['3'].attributes['Google Device ID'] -eq 'g-c' -and $SyncLab.cp['3'].status -eq 'Known') 'ChromeOS attributes'
    Assert-Test (@($SyncLab.cp['1'].attributes.Keys | Where-Object {$_ -like 'Mosyle *'}).Count -eq 17) 'Mosyle schema'
    Invoke-Lab @{Apply=$true;InventoryReportId='custom'}
    Assert-Test ($SyncLab.writes.Count -eq 0) 'Idempotent rerun'
    Write-Host 'PASS shared scan, preview, merged providers, Action1 reports, readback and idempotence'
    Reset-Lab
    $SyncLab.ios[0].wifi_mac_address='00:11:22:33:44:77'
    Invoke-Lab @{Apply=$true;CreateMissing=$true;Serial=' a100 '}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $SyncLab.cp['1'].mac_address -eq '00:11:22:33:44:01' -and $SyncLab.cp['1'].attributes.'Mosyle wifi_mac_address' -eq '00:11:22:33:44:77' -and !$SyncLab.cp['99']) 'Moving Wi-Fi MAC should update the same endpoint.'
    $SyncLab.ios[0].wifi_mac_address='broken'
    $SyncLab.ios[0].Remove('ethernet_mac_address')
    $SyncLab.ios[0].device_name='Changed'
    Invoke-Lab @{Apply=$true;Source='Mosyle';CreateMissing=$true;Serial='A100'}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $SyncLab.cp['1'].attributes.'Mosyle device_name' -eq 'Changed' -and !$SyncLab.writes[0].attributes.'Mosyle wifi_mac_address' -and !($SyncLab.calls -match 'GAM|api/3.0')) 'Serial-only update and scope'
    Reset-Lab
    $SyncLab.cp['1'].attributes.Remove('Serial Number')
    Invoke-Lab @{Apply=$true;Source=@('Mosyle','Action1');Serial='A100';LegacyAttributesOnly=$true}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $SyncLab.cp['1'].attributes.'Mosyle serial_number' -and !$SyncLab.cp['1'].attributes.'Inventory Active') 'Blank ClearPass serial should be populated on a verified MAC'
    Reset-Lab
    $SyncLab.cp.Remove('1')
    Invoke-Lab @{Apply=$true;Serial='A100';CreateMissing=$true}
    Assert-Test ($SyncLab.cp['99'].status -eq 'Known' -and $SyncLab.writes.Count -eq 1 -and $SyncLab.cp['99'].mac_address -eq '00:11:22:33:44:01') 'Verified 404 should permit one creation'
    Reset-Lab
    $SyncLab.cp.Remove('1')
    $SyncLab.DenyLookup=$true
    Invoke-Lab @{Apply=$true;Serial='A100';CreateMissing=$true} 'Failed during ClearPass execution'
    Assert-Test (!$SyncLab.writes.Count) '403 must not create'
    Write-Host 'PASS serial first, MAC fallback, scoped run, legacy attributes, 404 and 403'
    foreach ($serialKey in 'Action1SerialNumber','Google Serial Number','Mosyle serial_number','Inventory Serial Number') {
        Reset-Lab
        $SyncLab.cp['1'].attributes[$serialKey]='OTHER'
        Invoke-Lab @{Apply=$true;Serial='A100';CreateMissing=$true}
        Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Conflicting serial') "Ignored conflicting $serialKey"
    }
    Reset-Lab
    $SyncLab.google[0].macAddress='001122334401'
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $SyncLab.cp['1'].status -eq 'Unknown' -and $SyncLab.cp['3'].status -eq 'Unknown') 'Cross-source shared MAC'
    Reset-Lab
    $SyncLab.cp['1'].status='Disabled'
    $SyncLab.cp['2'].attributes['Mosyle deviceudid']='changed'
    $SyncLab.cp['5']=New-TestEndpoint 5 '00:11:22:33:44:55' 'C300'
    Invoke-Lab @{Apply=$true}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Multiple ClearPass endpoints') 'Disabled, changed source identity and duplicate primary must be protected'
    Reset-Lab
    $SyncLab.ios[0].serial_number=''
    $SyncLab.mac[0].serial_number='C300'
    $SyncLab.action[0].serial='C300'
    Invoke-Lab @{Apply=$true}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'No usable serial') 'Skipped identities cannot authorize other matches'
    Reset-Lab
    $SyncLab.Race=$true
    Invoke-Lab @{Apply=$true;Serial='A100'}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'changed during sync') 'Concurrent endpoint modification'
    Reset-Lab
    $SyncLab.BadWrite=$true
    Invoke-Lab @{Apply=$true} 'Failed during ClearPass execution'
    Assert-Test ($SyncLab.writes.Count -eq 1) 'Failed readback should halt immediately'
    Write-Host 'PASS conflicts, disabled endpoints, incomplete identity, duplicates, concurrency and failed readback'
    Reset-Lab
    # The active device still owns the adapter. Historical claims are diagnostic only.
    Add-TestChromebook 5 D500 DISABLED '001122334404'
    Add-TestChromebook 6 D600 DEPROVISIONED '001122334404'
    Add-TestChromebook 7 D700 DEPROVISIONED ''
    $SyncLab.cp.Remove('7')
    Invoke-Lab @{ExportCsv=$true;CreateMissing=$true}
    $csv=Get-ChildItem $logs -Filter '*.csv' | Sort-Object Name -Descending | Select-Object -First 1
    $report=@(Import-Csv -LiteralPath $csv.FullName)
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'WouldMarkUnknown=2' -and $TestOutput -match 'ChromeOS ACTIVE .+SharedReportedMac=1 .+SharedMacReview=0') 'Preview should distinguish current and old MAC claims'
    Assert-Test ($TestOutput -match 'ChromeOS DISABLED .+SharedReportedMac=1 .+WouldMarkUnknown=1' -and $TestOutput -match 'ChromeOS DEPROVISIONED .+SharedReportedMac=1 .+WouldMarkUnknown=1 .+InactiveWithoutEndpoint=1') 'Google status totals'
    Assert-Test (@($report | Where-Object {$_.GoogleStatus -in 'DISABLED','DEPROVISIONED' -and $_.SharedReportedMac -eq 'True' -and $_.Action -eq 'WouldMarkUnknown'}).Count -eq 2) 'CSV must distinguish Google status from ClearPass status'
    Invoke-Lab @{Apply=$true;Source='ChromeOS'}
    Assert-Test ($SyncLab.cp['5'].status -eq 'Known' -and $SyncLab.cp['6'].status -eq 'Known') 'No cleanup on a source-only run'
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    Assert-Test ($SyncLab.cp['3'].status -eq 'Known' -and $SyncLab.cp['5'].status -eq 'Unknown' -and $SyncLab.cp['6'].status -eq 'Unknown' -and !$SyncLab.cp['99']) 'Retire verified inactive devices without affecting the active owner or creating absent records'
    Assert-Test ($SyncLab.cp['5'].attributes.'Google Status' -eq 'DISABLED' -and $SyncLab.cp['6'].attributes.'Google Status' -eq 'DEPROVISIONED' -and $SyncLab.cp['6'].attributes.'Inventory Active' -eq 'false' -and $TestOutput -match 'VerifiedMarkUnknown=2') 'Verify both Google retirement statuses'
    Invoke-Lab @{Apply=$true}
    Assert-Test (!$SyncLab.writes.Count) 'Already cleaned-up devices are idempotent'
    Reset-Lab
    Add-TestChromebook 5 D500 DISABLED '001122334404'
    Add-TestChromebook 6 D600 DEPROVISIONED '001122334404'
    Add-TestChromebook 7 D700 DEPROVISIONED ''
    Add-TestChromebook 8 D800 DISABLED ''
    Add-TestChromebook 9 D900 DEPROVISIONED ''
    $SyncLab.cp['5'].attributes['Google Device ID']='different'
    $SyncLab.cp['6'].attributes=@{'Serial Number'='D600'}
    $SyncLab.cp['7'].status='Disabled'
    $SyncLab.cp['8'].attributes['Action1SerialNumber']='OTHER'
    $SyncLab.action+=[pscustomobject]@{id='a1-9';name='Managed';serial='D900';mac_addresses=@('00:11:22:33:55:09')}
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['5'].status -eq 'Known' -and $SyncLab.cp['6'].status -eq 'Known' -and $SyncLab.cp['7'].status -eq 'Disabled' -and $SyncLab.cp['8'].status -eq 'Known' -and $SyncLab.cp['9'].status -eq 'Known' -and $TestOutput -match 'Unverified ChromeOS ownership') 'Protect other owners, mismatches, manual disables and active co-management'
    Reset-Lab
    Add-TestChromebook 5 D500 ACTIVE '001122334404'
    Add-TestChromebook 6 D600 DISABLED '001122334404'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['3'].status -eq 'Unknown' -and $SyncLab.cp['6'].status -eq 'Unknown' -and $TestOutput -match 'ChromeOS ACTIVE .+SharedReportedMac=2 .+SharedMacReview=2') 'Shared current MACs still require review without blocking verified cleanup'
    Reset-Lab
    Add-TestChromebook 5 '' DEPROVISIONED '001122334404'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['3'].status -eq 'Unknown' -and $SyncLab.cp['5'].status -eq 'Known' -and $TestOutput -match 'No usable serial.+GoogleStatus=DEPROVISIONED') 'An incomplete Google identity still reserves its MAC and reports its status'
    Reset-Lab
    Add-TestChromebook 5 D500 DISABLED '001122334404'
    $SyncLab.google[0].macAddress='001122335505'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['3'].status -eq 'Unknown' -and $SyncLab.cp['5'].status -eq 'Known' -and $TestOutput -match 'Conflicting serial') 'A current claim on another ClearPass primary MAC must block cleanup of that endpoint'
    Write-Host 'PASS ChromeOS status reporting, historical MACs, verified retirement and active identity protections'
    Reset-Lab
    $SyncLab.FailMosyle=$true
    Invoke-Lab @{Apply=$true} 'Partial sync'
    Assert-Test ($SyncLab.cp['1'].status -eq 'Unknown' -and $SyncLab.writes.Count -eq 2 -and !(Get-ChildItem $stateDir -Filter '*.xml')) 'Mosyle failure isolation'
    Reset-Lab
    $SyncLab.BadTotal=$true
    $SyncLab.FailGam=$true
    Invoke-Lab @{Apply=$true} 'Partial sync'
    Assert-Test ($SyncLab.writes.Count -eq 2 -and $TestOutput -match 'Failed sources=Action1,ChromeOS') 'Partial Action1 or GAM results must not be used'
    Reset-Lab
    $SyncLab.InvalidCP=$true
    Invoke-Lab @{Apply=$true} 'Failed during shared ClearPass inventory'
    Assert-Test (!$SyncLab.writes.Count) 'Unsafe ClearPass response'
    Reset-Lab
    Invoke-Lab @{Apply=$true;MaxPatches=1} 'Partial sync'
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $TestOutput -match 'Limit=2') 'Global write limit'
    Write-Host 'PASS failed sources, malformed inventory and write budget'
    Reset-Lab
    Invoke-Lab @{Apply=$true}
    $SyncLab.ios[0].is_deleted=$true
    $SyncLab.mac[0].is_deleted=$true
    $SyncLab.google[0].status='DISABLED'
    $SyncLab.google+=([pscustomobject]@{deviceId='extra';serialNumber='D400';status='ACTIVE';macAddress='0011223344aa'})
    Invoke-Lab @{Apply=$true;Source='Mosyle'}
    Assert-Test (!$SyncLab.writes.Count) 'Filtered sources must not demote'
    Invoke-Lab @{Apply=$true;MaxPatches=1} 'Partial sync'
    Assert-Test ($SyncLab.cp['1'].status -eq 'Unknown' -and $SyncLab.cp['1'].attributes.'Mosyle is_deleted' -eq 'true' -and $SyncLab.cp['2'].status -eq 'Known') 'Prioritize explicit deletions and protect co-owned serials'
    Reset-Lab
    Invoke-Lab @{Apply=$true}
    $SyncLab.ios[0].serial_number='REPLACEMENT'
    $SyncLab.ios[0].deviceudid='another'
    $SyncLab.ios[0].wifi_mac_address='00:11:22:33:44:12'
    $SyncLab.FailGam=$true
    Invoke-Lab @{Apply=$true} 'Partial sync'
    Assert-Test ($SyncLab.cp['1'].status -eq 'Known') 'Missing device during failure'
    $SyncLab.FailGam=$false
    Invoke-Lab @{Apply=$true;MissingGraceDays=0}
    Assert-Test ($SyncLab.cp['1'].status -eq 'Known' -and $TestOutput -match 'First missing observation') 'First absence should never demote'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['1'].status -eq 'Known' -and $TestOutput -match 'Within missing-device grace period') 'Three-day grace period'
    Invoke-Lab @{Apply=$true;MissingGraceDays=0}
    Assert-Test ($SyncLab.cp['1'].status -eq 'Unknown' -and $SyncLab.cp['4'].status -eq 'Known') 'Confirmed absence and unmanaged protection'
    Write-Host 'PASS monitored absence, grace, unrelated endpoints, explicit deletion and co-management'
    Reset-Lab
    $SyncLab.Paged=$true
    Invoke-Lab
    Assert-Test (@($SyncLab.calls | Where-Object {$_ -eq 'GET /api/endpoint'}).Count -eq 2 -and $TestOutput -match 'WouldUpdate=3') 'Multiple pages should form one shared inventory.'
    $SyncLab.WrongTotal=$true
    Invoke-Lab @{Apply=$true} 'Failed during shared ClearPass inventory'
    Assert-Test (!$SyncLab.writes.Count) 'Inconsistent ClearPass totals accepted'
    Reset-Lab
    $SyncLab.ios+=@{os='ios';serial_number='D400';deviceudid='uid-d';is_deleted=$false;wifi_mac_address='00:11:22:33:44:11'}
    Invoke-Lab @{Apply=$true}
    $SyncLab.ios=@($SyncLab.ios[1])
    Invoke-Lab @{Apply=$true;MissingGraceDays=0}
    Invoke-Lab @{Apply=$true;MissingGraceDays=0}
    Assert-Test ($TestOutput -match 'inventory fell' -and $SyncLab.cp['1'].status -eq 'Known') 'A sharp inventory drop must not roll the baseline forward'
    Write-Host 'PASS pagination, changing totals and inventory drop safeguard'
    foreach ($failure in $false,$true) {
        Reset-Lab
        $SyncLab.action[0].serial='D400'
        $SyncLab.action[0].mac_addresses=@('00:11:22:33:44:11')
        $SyncLab.cp['5']=New-TestEndpoint 5 '00:11:22:33:44:11' 'D400'
        Invoke-Lab @{Apply=$true}
        $SyncLab.action[0].id='new'
        $SyncLab.action[0].serial='D401'
        $SyncLab.action[0].mac_addresses=@('00:11:22:33:44:12')
        Invoke-Lab @{Apply=$true;MissingGraceDays=0}
        $SyncLab.DetailFail=$failure
        $SyncLab.ios[0].is_deleted=$true
        if ($failure) {
            Invoke-Lab @{Apply=$true;MissingGraceDays=0} 'Partial sync'
            Assert-Test ($SyncLab.cp['5'].status -eq 'Known' -and $SyncLab.cp['1'].status -eq 'Known') 'Late Action1 failure must hold all deactivations'
        } else {
            Invoke-Lab @{Apply=$true;MissingGraceDays=0}
            Assert-Test ($SyncLab.cp['5'].status -eq 'Unknown' -and $SyncLab.cp['5'].attributes.Action1IsDeleted -eq 'true' -and $SyncLab.calls -contains 'GET /api/3.0/endpoints/managed/org/a1-b') 'Action1 needs explicit old ID 404'
        }
    }
    Write-Host 'PASS Action1 missing-ID confirmation and late provider outage'
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
