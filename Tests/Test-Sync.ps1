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
function Set-TestAdapters {
    $SyncLab.cp['1'].status='Known'
    $SyncLab.cp['5']=New-TestEndpoint 5 '00:11:22:33:44:02' 'A100' Known
}
function Reset-Lab {
    $global:SyncLab=@{
        ios=@(@{os='ios';deviceudid='uid-a';serial_number=' a100 ';wifi_mac_address='00-11-22-33-44-01';ethernet_mac_address='00:11:22:33:44:02';device_name='Tablet';device_type='tablet';model_name='iPad';device_model='iPad13,4';osversion='26.1';BuildVersion='ABC';ManagementStatus='Managed';status='Enrolled';tags=@('B','A');is_supervised=$true;is_deleted=$false;asset_tag='0012'})
        mac=@(@{os='mac';deviceudid='uid-b';serial_number='B200';device_name='Laptop';is_deleted=$false;wifi_mac_address='00:11:22:33:44:03'})
        action=@([pscustomobject]@{id='a1-b';name='Laptop';serial='B200';mac_addresses=@('00:11:22:33:44:03');os_name='macOS';model='A1 model'})
        google=@([pscustomobject]@{deviceId='g-c';serialNumber='C300';status='ACTIVE';macAddress='001122334404';model='Chromebook';annotatedAssetId='C-tag';osVersion='130'})
        falcon=@(
            @{device_id='falcon-b';serial_number='B200';hostname='Laptop';mac_address='001122334403';status='normal'},
            @{device_id='falcon-d';serial_number='D400';hostname='InventoryPC';mac_address='00-11-22-33-44-06'
              system_manufacturer='Example';system_product_name='Desktop';machine_domain='test.invalid';platform_name='Windows'
              os_version='Windows 11';os_build='26100';product_type_desc='Workstation';tags=@('Z','A','A')
              agent_version='7.1';first_seen='2021-02-03T04:05:06Z';status='contained';provision_status='Provisioned'
              reduced_functionality_mode='yes';safe_mode=$false
              device_policies=@{prevention=@{policy_id='p1';applied=$true};update=@{policy_type='sensor_update';policy_id='s2'}}}
        )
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
        '^POST /oauth2/token$' {
            if ($Uri.GetLeftPart([UriPartial]::Authority) -ne 'https://api.laggar.gcw.crowdstrike.com' -or
                $ContentType -ne 'application/x-www-form-urlencoded' -or $Body -cne 'client_id=mock%2Bclient&client_secret=mock%26falcon%3Dsecret' -or
                $Headers.Authorization) { throw 'Unexpected Falcon token request' }
            $result=@{access_token='mock-falcon-token';expires_in=1800}
        }
        '^GET /devices/combined/devices/v1$' {
            if ($Uri.GetLeftPart([UriPartial]::Authority) -ne 'https://api.laggar.gcw.crowdstrike.com' -or
                $Headers.Authorization -cne 'Bearer mock-falcon-token' -or $Uri.Query -notmatch 'sort=device_id.asc' -or
                $Uri.Query -notmatch 'fields=([^&]+)') {throw 'Unexpected Falcon host request'}
            $lab.FalconFields=$Matches[1].Split(',')
            $page=@{total=$lab.falcon.Count}
            if ($Uri.Query -match '&offset=') {
                if (!$Uri.Query.EndsWith('&offset=page%2Btwo%2F%3D')) { throw 'Cursor must be escaped' }
                $batch=@($lab.falcon | Select-Object -Skip 1)
                if ($lab.FalconFailure -eq 'repeated') { $page.next='page+two/=' }
                if ($lab.FalconFailure -eq 'changed') { $page.total++ }
            } else {
                $batch=@($lab.falcon | Select-Object -First 1)
                if ($lab.falcon.Count -gt 1 -and $lab.FalconFailure -ne 'truncated') { $page.next='page+two/=' }
            }
            $result=@{resources=$batch;meta=@{pagination=$page};errors=@()}
            $page.count=$batch.Count
            if ($lab.FalconFailure -eq 'bad-count') { $page.count++ }
            if ($lab.FalconFailure -eq 'error') { $result.errors=@(@{message='mock-private-error'}) }
            if ($lab.FalconFailure -eq 'malformed') { $result.Remove('meta') }
        }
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
            elseif ($lab.TruncatedCP) { $result=@{items=@();total=1} }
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
            if ($lab.PrimaryRace -and $result.id -eq 1 -and $lab.calls.Contains('GET /api/endpoint/5')) { $result.status='Unknown' }
            if ($lab.SecondaryRace -and $result.id -eq 5) { $result.attributes['Serial Number']='OTHER' }
        }
        '^GET /api/endpoint/mac-address/(.*)$' {
            $address=[Uri]::UnescapeDataString($Matches[1])
            $result=$lab.cp.Values | Where-Object { $_.mac_address -eq $address }
            if ($lab.OccupiedMac) { $result=New-TestEndpoint 88 $address 'OTHER' Known }
            if (!$result) {
                $exception=New-Object Exception 'Mock lookup'
                $code=if ($lab.DenyLookup) {403} else {404}
                $exception | Add-Member NoteProperty Response @{StatusCode=$code}
                throw $exception
            }
        }
        '^POST /api/endpoint$' {
            $id=99
            while ($lab.cp.ContainsKey([string]$id)) { $id++ }
            $result=@{id=$id;status=$payload.status;mac_address=$payload.mac_address;attributes=@{}}
            $lab.cp[[string]$id]=$result
        }
        '^PATCH /api/endpoint/([0-9]+)$' {
            $result=$lab.cp[$Matches[1]]
            if ($payload.status) { $result.status=$payload.status }
        }
        default { throw "Unexpected route $route" }
    }
    if ($route -match '^(PATCH /api/endpoint/\d+|POST /api/endpoint)$') {
        $lab.writes.Add($payload)
        if ($payload.attributes.CrowdStrike_First_Seen) {
            $lab.FalconWireTime=([Text.Encoding]::UTF8.GetString($Body) -cmatch '"CrowdStrike_First_Seen"\s*:\s*"2021-02-03T04:05:06Z"')
        }
        if ($payload.attributes) {
            foreach ($p in $payload.attributes.PSObject.Properties) {
                if ($p.Value -eq '--For-Delete--') {
                    if (!$lab.IgnoreRemoval) { $result.attributes.Remove($p.Name) }
                } else { $result.attributes[$p.Name]=$p.Value }
            }
            if ($lab.AddSerial) { $result.attributes.Chrome_Serial_Number='CONFLICT' }
            if ($lab.LoseCustom) { $result.attributes.Remove('Original') }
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
    Reset-Lab
    $moduleCheck=@(& $subject -CheckModules -LogDirectory $logs -StateDirectory $stateDir)
    Assert-Test ($moduleCheck[0] -match 'AdapterPlanner=True .+AdapterReport=True .+LogRetention=True .+ProviderAttributes=True .+CrowdStrike=True .+InitialImport=True' -and $moduleCheck -match 'CrowdStrike\.psm1$' -and
        !$SyncLab.calls.Count -and !(Test-Path $logs) -and !(Test-Path $stateDir)) 'Module checks must finish before settings, logging and network access'
    # Replace the files after a successful import. A cached module would mask the
    # incompatible deployment, and a second cached import would hide the repair.
    foreach ($component in 'Inventory','Logging','CrowdStrike','ClearPass') {
        $path=Join-Path $tmp "Modules/$component.psm1"
        $stub=if ($component -eq 'Inventory') { 'function New-SyncPlan {}' } else { 'function Add-SyncResult($Run) {}' }
        Set-Content -LiteralPath $path -Value $stub -Encoding UTF8
        Invoke-Lab @{Apply=$true} 'Incompatible matching or reporting modules'
        Assert-Test (!$SyncLab.calls.Count -and !(Test-Path $stateDir)) 'Mismatched modules must stop before any service calls'
        Copy-Item -LiteralPath (Join-Path $root "Modules/$component.psm1") -Destination $path -Force
        $null=& $subject -CheckModules
    }
    Write-Host 'PASS offline module check, same-session reload and mismatched deployment protection'
    $deviceModule=Import-Module (Join-Path $tmp 'Modules/Device.psm1') -PassThru -Force
    $fields=(& $deviceModule { Get-SyncAttributeSchema }).Fields
    $sizes=@{Action1=22;Mosyle=17;ChromeOS=14}
    foreach ($source in $sizes.Keys) {
        $map=$fields[$source]
        Assert-Test ($map.Count -eq $sizes[$source]) "Unexpected $source attribute count"
        foreach ($legacy in $map.Keys) {
            $expected=($legacy -creplace '^Google ', 'Chrome_') -creplace '^Action1', 'Action1_'
            Assert-Test ($map[$legacy] -ceq $expected.Replace(' ','_')) "Changed suffix or capitalization for $legacy"
        }
    }
    Write-Host 'PASS exact source suffixes and capitalization for all 53 migrated attributes'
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
    Assert-Test ($SyncLab.writes.Count -eq 3 -and $SyncLab.cp['2'].attributes.Mosyle_serial_number -eq 'B200' -and $SyncLab.cp['2'].attributes.Action1_SerialNumber -eq 'B200' -and $SyncLab.cp['2'].attributes.Action1_AssetTag -eq 'report-tag') 'Co-management and reports'
    Assert-Test ($SyncLab.cp['3'].attributes.Chrome_Device_ID -eq 'g-c' -and $SyncLab.cp['3'].status -eq 'Known') 'ChromeOS attributes'
    Assert-Test (@($SyncLab.cp['1'].attributes.Keys | Where-Object {$_ -like 'Mosyle_*'}).Count -eq 17) 'Mosyle schema'
    foreach ($write in $SyncLab.writes) {
        Assert-Test (!($write.attributes.PSObject.Properties.Name -notmatch '^(Action1|Mosyle|Chrome)_')) 'Only source-prefixed keys belong in a new write'
    }
    Assert-Test ($SyncLab.cp['1'].attributes.Keys -ccontains 'Mosyle_serial_number' -and
        $SyncLab.cp['2'].attributes.Keys -ccontains 'Action1_SerialNumber' -and
        $SyncLab.cp['3'].attributes.Keys -ccontains 'Chrome_Serial_Number') 'Write the exact role lookup keys'
    $SyncLab.cp['3'].attributes.Chrome_MAC='00:11:22:33:44:04'
    $SyncLab.cp['1'].attributes.Mosyle_wifi_mac_address='001122334401'
    Invoke-Lab @{Apply=$true;InventoryReportId='custom'}
    Assert-Test ($SyncLab.writes.Count -eq 0) 'A rerun with equivalent MAC formatting must not write again'
    Write-Host 'PASS shared scan, preview, merged providers, Action1 reports, readback and idempotence'
    Reset-Lab
    Invoke-Lab @{Apply=$true;LegacyAttributesOnly=$true;RemoveLegacyAttributes=$true} 'Choose either'
    Assert-Test (!$SyncLab.calls.Count) 'Incompatible switches must stop before service access'
    # Simulate a mixed deployment, including a co-managed endpoint and the
    # old Google-only record layout with no generic serial or current MAC.
    Invoke-Lab @{Apply=$true;LegacyAttributesOnly=$true}
    $tablet=$SyncLab.cp['1'].attributes
    $shared=$SyncLab.cp['2'].attributes
    $chrome=$SyncLab.cp['3'].attributes
    $chrome.Remove('Serial Number')
    $chrome['Inventory Serial Number']='C300'
    $chrome['Inventory Active']='true'
    $chrome['Inventory Device Model']='Chromebook'
    $chrome['Inventory Source']='ChromeOS'
    $chrome['Inventory OS']='ChromeOS'
    $chrome['Inventory OS Version']='130'
    $chrome['Inventory Device Name']='old'
    $chrome['Inventory Asset Tag']='C-tag'
    $chrome['Inventory Custom']='preserve'
    $chrome['Google Custom']='preserve'
    $chrome['Chrome_Custom']='preserve'
    $shared['Inventory Source']='Mosyle, Action1'
    $shared['Action1OsBuild']='26100.4000'
    $SyncLab.action[0] | Add-Member NoteProperty os_build '26100'
    $SyncLab.google[0].macAddress=''
    Invoke-Lab @{RemoveLegacyAttributes=$true}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -notmatch 'Remove (Google|Inventory|Mosyle|Action1)' -and
        $TestOutput -match 'Chrome_Serial_Number') 'Never remove legacy fields before the new identities are present'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.writes.Count -eq 3 -and $shared.Action1_OsBuild -eq '26100.4000' -and
        $chrome.Chrome_MAC -eq '001122334404' -and $chrome.Chrome_Serial_Number -eq 'C300' -and
        $chrome['Google Serial Number'] -and $chrome['Inventory Active']) 'Stage new keys alongside old values and retain historical adapters and precise builds'
    Invoke-Lab @{Apply=$true}
    Assert-Test (!$SyncLab.writes.Count) 'An unchanged staging run must not write again'
    $SyncLab.FailGam=$true
    Invoke-Lab @{Apply=$true;RemoveLegacyAttributes=$true} 'Partial sync'
    Assert-Test (!$SyncLab.writes.Count -and $shared.Action1SerialNumber -and $tablet['Mosyle serial_number']) 'A failed source must suspend removals'
    $SyncLab.FailGam=$false
    Invoke-Lab @{RemoveLegacyAttributes=$true;ExportCsv=$true}
    $csv=Get-ChildItem $logs -Filter '*.csv' | Sort-Object Name -Descending | Select-Object -First 1
    $cleanupRow=Import-Csv -LiteralPath $csv.FullName | Where-Object Serial -eq 'C300'
    Assert-Test (!$SyncLab.writes.Count -and $cleanupRow.Fields -match 'Remove Google Serial Number' -and
        $cleanupRow.Fields -match 'Remove Inventory Source' -and $cleanupRow.Fields -notmatch 'Custom') 'Preview and CSV should name only planned removals'
    Invoke-Lab @{Apply=$true;RemoveLegacyAttributes=$true;Source='Mosyle';Serial='B200'}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and !$shared['Mosyle serial_number'] -and $shared.Action1SerialNumber -and
        $shared['Inventory Source'] -and $tablet['Mosyle serial_number']) 'A scoped cleanup must preserve other owners, shared fields and unrelated devices'
    $SyncLab.google[0].osVersion='131'
    Invoke-Lab @{Apply=$true;RemoveLegacyAttributes=$true}
    Assert-Test ($SyncLab.writes.Count -eq 3 -and $chrome.Chrome_OS_Version -eq '131' -and
        !($chrome.Keys -match '^(Google|Inventory) (?!Custom)') -and $chrome['Inventory Custom'] -and
        $chrome['Google Custom'] -and $chrome.Chrome_Custom -and $chrome.Original -and
        $tablet['Serial Number'] -eq 'A100' -and !$tablet['Mosyle deviceudid'] -and
        !$shared['Inventory Source'] -and !$shared.Action1SerialNumber -and $shared.Mosyle_serial_number -and
        $shared.Action1_SerialNumber) 'Combine current updates and allowlisted removals in one verified PATCH per endpoint'
    Invoke-Lab @{Apply=$true;RemoveLegacyAttributes=$true}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Unchanged=3') 'Prefixed-only serial matches should converge without duplicate writes'
    $SyncLab.google[0].status='DISABLED'
    $SyncLab.google+=[pscustomobject]@{deviceId='g-new';serialNumber='NEW';status='ACTIVE';macAddress='001122334455'}
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['3'].status -eq 'Unknown' -and $chrome.Chrome_Status -eq 'DISABLED' -and
        !$chrome['Google Status']) 'Ownership and retirement must still work with only prefixed keys'
    Write-Host 'PASS staged provider migration, scoped cleanup, optional values, CSV, convergence and prefixed-only retirement'
    Reset-Lab
    $SyncLab.ios[0].device_name='--For-Delete--'
    Invoke-Lab @{Apply=$true;RemoveLegacyAttributes=$true;Serial='A100'}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Review') 'A provider value cannot issue an attribute deletion'
    Reset-Lab
    $SyncLab.cp['1'].attributes['Mosyle deviceudid']='old-uid'
    $SyncLab.cp['1'].attributes.Mosyle_deviceudid='uid-a'
    Invoke-Lab @{Apply=$true;RemoveLegacyAttributes=$true;Serial='A100'}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Conflicting serial, source ID or MAC') 'A new ID cannot mask a different legacy ID'
    foreach ($failure in 'IgnoreRemoval','AddSerial','LoseCustom') {
        Reset-Lab
        Invoke-Lab @{Apply=$true;Serial='A100'}
        $SyncLab.cp['1'].attributes['Inventory Active']='true'
        $SyncLab[$failure]=$true
        Invoke-Lab @{Apply=$true;RemoveLegacyAttributes=$true;Serial='A100'} 'Failed during ClearPass execution'
        Assert-Test ($SyncLab.writes.Count -eq 1 -and $TestOutput -match 'Failed=1') "Failed migration readback must stop without retry for $failure"
    }
    Write-Host 'PASS mixed ID conflicts, ignored deletions, conflicting readback and unrelated attribute protection'
    Reset-Lab
    $SyncLab.ios[0].wifi_mac_address='00:11:22:33:44:77'
    Invoke-Lab @{Apply=$true;CreateMissing=$true;Serial=' a100 '}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $SyncLab.cp['1'].mac_address -eq '00:11:22:33:44:01' -and $SyncLab.cp['1'].attributes.Mosyle_wifi_mac_address -eq '00:11:22:33:44:77' -and !$SyncLab.cp['99']) 'Moving Wi-Fi MAC should update the same endpoint.'
    $SyncLab.ios[0].wifi_mac_address='broken'
    $SyncLab.ios[0].Remove('ethernet_mac_address')
    $SyncLab.ios[0].device_name='Changed'
    Invoke-Lab @{Apply=$true;Source='Mosyle';CreateMissing=$true;Serial='A100'}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $SyncLab.cp['1'].attributes.Mosyle_device_name -eq 'Changed' -and !$SyncLab.writes[0].attributes.Mosyle_wifi_mac_address -and !($SyncLab.calls -match 'GAM|api/3.0')) 'Serial-only update and scope'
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
    foreach ($serialKey in 'Action1SerialNumber','Google Serial Number','Mosyle serial_number','Inventory Serial Number','Mosyle_serial_number','Chrome_Serial_Number','Action1_SerialNumber') {
        Reset-Lab
        $SyncLab.cp['1'].attributes[$serialKey]='OTHER'
        Invoke-Lab @{Apply=$true;Serial='A100';CreateMissing=$true}
        Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Conflicting serial') "Ignored conflicting $serialKey"
    }
    Reset-Lab
    $SyncLab.cp['1'].mac_address='00:11:22:33:44:04'
    $SyncLab.cp['3'].mac_address='00:11:22:33:44:01'
    Invoke-Lab
    Assert-Test ($TestOutput -match 'Review reason \| Count=2 \| Conflicting serial, source ID or MAC' -and
        $TestOutput -notmatch 'Review reason [^\r\n]*ClearPass ID') 'Aggregate review reasons without embedding individual endpoint IDs'
    Reset-Lab
    $SyncLab.google[0].macAddress='001122334401'
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    Assert-Test ($SyncLab.writes.Count -eq 3 -and $SyncLab.cp['1'].status -eq 'Known' -and $SyncLab.cp['3'].status -eq 'Known' -and $SyncLab.cp['3'].mac_address -eq '00:11:22:33:44:04') 'A shared adapter cannot override distinct, unique serial matches'
    Reset-Lab
    $SyncLab.google[0].macAddress='001122334401'
    $SyncLab.cp.Remove('3')
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    Assert-Test (!$SyncLab.cp['99'] -and $SyncLab.cp['1'].attributes.Mosyle_serial_number -eq 'A100' -and $TestOutput -match 'No serial match or uncontested adapter') 'A shared adapter must never authorize creation or a MAC fallback'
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
    # Mirrors a lab of separate Windows systems with the same firmware serial.
    for ($n=1; $n -le 32; $n++) {
        $mac='00:11:22:77:00:{0:X2}' -f $n
        $sn=if ($n % 2) { ' factory-copy ' } else { 'FACTORY-COPY' }
        $SyncLab.action+=[pscustomobject]@{id="pc-$n";name="ESPORTS-$n";serial=$sn;mac_addresses=@($mac)}
        $id=$n+100
        $cp=New-TestEndpoint $id $mac 'FACTORY-COPY' Known
        $cp.attributes.Action1EndpointId="pc-$n"
        $cp.attributes.Action1SerialNumber='FACTORY-COPY'
        $SyncLab.cp["$id"]=$cp
    }
    $SyncLab.cp['101'].status='Unknown'
    Invoke-Lab @{Apply=$true;CreateMissing=$true;ExportCsv=$true}
    $csv=Get-ChildItem $logs -Filter '*.csv' | Sort-Object Name -Descending | Select-Object -First 1
    $dupes=@(Import-Csv -LiteralPath $csv.FullName | Where-Object {$_.DuplicateSerial -eq 'True'})
    Assert-Test ($dupes.Count -eq 32 -and @($dupes.SourceId | Sort-Object -Unique).Count -eq 32 -and @($dupes.Device | Sort-Object -Unique).Count -eq 32) 'Every duplicated device must be identifiable in the CSV'
    Assert-Test (@($dupes | Where-Object {$_.Action -ne 'Skipped' -or $_.Serial -ne 'FACTORY-COPY' -or $_.Reason -notmatch 'Duplicate serial in Action1'}).Count -eq 0) 'Every copy of the normalized serial must be skipped'
    Assert-Test ($TestOutput -match 'Duplicate serial groups=1 .+Inventory rows skipped for duplicate serials=32' -and $TestOutput -match 'SourceId=pc-1\b' -and $TestOutput -match 'SourceId=pc-32\b') 'Duplicate logging must show the group and all source IDs'
    Assert-Test ($SyncLab.writes.Count -eq 3 -and $SyncLab.cp['101'].status -eq 'Unknown' -and $SyncLab.cp['132'].status -eq 'Known' -and !($SyncLab.calls -match 'PATCH /api/endpoint/1\d\d')) 'No duplicate changes or impact on unrelated updates'
    $SyncLab.action[1].serial='FIXED-01'
    Invoke-Lab @{Apply=$true;CreateMissing=$true;Serial='FIXED-01'}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Conflicting serial' -and $SyncLab.cp['101'].attributes.Action1SerialNumber -eq 'FACTORY-COPY') 'A hardware correction must not silently overwrite a different stored identity'
    Reset-Lab
    $SyncLab.action=@(
        [pscustomobject]@{id='pc-a';name='ESPORTS-A';serial='factory';mac_addresses=@('00:11:22:44:11:11')}
        [pscustomobject]@{id='pc-b';name='ESPORTS-B';serial='FACTORY';mac_addresses=@('00:11:22:44:11:12')}
    )
    Invoke-Lab @{Apply=$true;CreateMissing=$true;Source='Action1';Serial='FACTORY'}
    Assert-Test (!$SyncLab.writes.Count -and !($SyncLab.calls -match 'endpoint/mac-address/') -and $TestOutput -match 'Skipped=2') 'A duplicate must never create or use MAC fallback even in a scoped run'
    $SyncLab.action[0].serial='NEW-001'
    Invoke-Lab @{Apply=$true;CreateMissing=$true;Source='Action1';Serial='NEW-001'}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $SyncLab.cp['99'].attributes.Action1_SerialNumber -eq 'NEW-001') 'A unique corrected serial with no conflicting record is eligible on the next scan'
    Reset-Lab
    $SyncLab.ios+=@{os='ios';deviceudid='uid-copy';serial_number='B200';is_deleted=$true}
    Invoke-Lab @{Apply=$true;CreateMissing=$true;Serial='B200'}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Duplicate serial in Mosyle' -and $TestOutput -match 'Skipped=3') 'A repeated serial in one source blocks the entire co-managed group'
    Reset-Lab
    Add-TestChromebook 5 D500 DEPROVISIONED '001122335505'
    $SyncLab.google+=[pscustomobject]@{deviceId='g-6';serialNumber='D500';status='DISABLED';macAddress='001122335506'}
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['5'].status -eq 'Known' -and $TestOutput -match 'Duplicate serial in ChromeOS' -and $TestOutput -match 'GoogleStatus=DEPROVISIONED' -and $TestOutput -match 'GoogleStatus=DISABLED') 'Inactive duplicates must never prove removal or hide individual Google statuses'
    Reset-Lab
    $SyncLab.action[0].mac_addresses=@('00:11:22:33:44:33')
    Invoke-Lab @{Apply=$true;CreateMissing=$true;Serial='B200'}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'without confirmed co-management' -and $TestOutput -match 'Skipped=2') 'Cross-source serial agreement alone must not merge devices'
    $SyncLab.cp['2'].attributes.Action1EndpointId='a1-b'
    Invoke-Lab @{Apply=$true;Serial='B200'}
    Assert-Test (!$SyncLab.writes.Count) 'One matching provider ID is insufficient'
    $SyncLab.cp['2'].attributes['Mosyle deviceudid']='uid-b'
    Invoke-Lab @{Apply=$true;Serial='B200'}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $SyncLab.cp['2'].attributes.Mosyle_serial_number -eq 'B200' -and $SyncLab.cp['2'].attributes.Action1_SerialNumber -eq 'B200') 'Two verified IDs on one serial-matched endpoint can confirm co-management'
    Reset-Lab
    $SyncLab.cp['5']=New-TestEndpoint 5 '00:11:22:33:55:77' '' Known
    $SyncLab.cp['5'].attributes['Action1 Serial Number']=' a100 '
    $SyncLab.cp['5'].attributes['Mosyle MAC retired']='true'
    Invoke-Lab @{Apply=$true;Serial='A100'}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Multiple ClearPass endpoints with this serial') 'A second endpoint with a legacy serial must block even a unique MAC match'
    $SyncLab.cp['5'].attributes['Action1 Serial Number']='UNMANAGED'
    Invoke-Lab @{Apply=$true;Serial='UNMANAGED'}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Skipped=2' -and $TestOutput -match 'Inventory rows skipped for duplicate serials=0') 'ClearPass-only duplicates must stay untouched and be reported separately'
    Write-Host 'PASS duplicate serials, per-device reports, corrected serials and confirmed co-management'
    Reset-Lab
    Set-TestAdapters
    Invoke-Lab @{ExportCsv=$true}
    $csv=Get-ChildItem $logs -Filter '*.csv' | Sort-Object Name -Descending | Select-Object -First 1
    $report=@(Import-Csv -LiteralPath $csv.FullName | Where-Object {$_.Serial -eq 'A100'})
    Assert-Test (!$SyncLab.writes.Count -and $report.Count -eq 2 -and $report[0].AdapterRole -eq 'Primary' -and $report[0].EndpointId -eq '1' -and $report[1].AdapterRole -eq 'Secondary' -and $report[1].PrimaryEndpointId -eq '1' -and $report[1].Action -eq 'WouldMarkUnknown') 'Preview should show the retained Wi-Fi primary and the wired cleanup'
    Invoke-Lab @{Apply=$true;MaxPatches=1} 'Partial sync'
    Assert-Test ($SyncLab.cp['1'].attributes.Mosyle_ethernet_mac_address -eq '00:11:22:33:44:02' -and $SyncLab.cp['5'].status -eq 'Known' -and $SyncLab.writes.Count -eq 1) 'Write cap must preserve the secondary when only the primary fits'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['1'].status -eq 'Known' -and $SyncLab.cp['5'].status -eq 'Unknown' -and $SyncLab.cp['5'].attributes.Count -eq 2 -and $SyncLab.writes[0].status -eq 'Unknown' -and !$SyncLab.writes[0].attributes) 'Cleanup changes only secondary status after primary metadata is consolidated'
    Assert-Test ($SyncLab.calls.Contains('GET /api/endpoint/1') -and $TestOutput -match 'VerifiedMarkUnknown.+AdapterRole=Secondary') 'Even an unchanged primary must be refreshed before cleanup'
    Invoke-Lab @{Apply=$true}
    Assert-Test (!$SyncLab.writes.Count) 'Identical adapter groups must be stable while awaiting scheduled cleanup'
    Reset-Lab
    Set-TestAdapters
    $SyncLab.cp['1'].status='Unknown'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['5'].status -eq 'Known' -and $SyncLab.cp['1'].status -eq 'Unknown' -and $SyncLab.cp['5'].attributes.Mosyle_wifi_mac_address) 'An existing Known current adapter takes precedence over Unknown Wi-Fi'
    Reset-Lab
    Set-TestAdapters
    $SyncLab.cp['5'].mac_address='00:11:22:33:55:55'
    $SyncLab.cp['5'].attributes['Mosyle deviceudid']='uid-a'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['5'].status -eq 'Unknown' -and $SyncLab.cp['1'].status -eq 'Known') 'Matching provider ID verifies a previous adapter'
    Reset-Lab
    Set-TestAdapters
    $SyncLab.cp['5'].attributes.Remove('Serial Number')
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['5'].status -eq 'Known' -and !$SyncLab.cp['5'].attributes.Mosyle_deviceudid -and $SyncLab.cp['1'].attributes.Mosyle_deviceudid -eq 'uid-a' -and $TestOutput -match 'Additional MAC match') 'An unverified MAC-only neighbor cannot displace a unique serial or be demoted'
    foreach ($case in 'foreignId','otherSerial','otherOwner','disabled','shared','tie','unverified','partial','filtered','failure') {
        Reset-Lab
        Set-TestAdapters
        $opt=@{Apply=$true;CreateMissing=$true}
        $expected=''
        switch ($case) {
            foreignId { $SyncLab.cp['5'].attributes['Mosyle deviceudid']='different' }
            otherSerial { $SyncLab.cp['5'].attributes.Action1SerialNumber='other' }
            otherOwner { $SyncLab.cp['5'].attributes['Google Device ID']='elsewhere' }
            disabled { $SyncLab.cp['5'].status='Disabled' }
            shared { $SyncLab.google[0].macAddress='001122334402' }
            tie { $SyncLab.ios[0].Remove('wifi_mac_address'); $SyncLab.ios[0].Remove('ethernet_mac_address')
                  foreach ($id in '1','5') { $SyncLab.cp[$id].attributes['Mosyle deviceudid']='uid-a' } }
            unverified { $SyncLab.cp['5'].mac_address='00:11:22:33:55:55' }
            partial { $opt.Source='Mosyle' }
            filtered { $opt.Serial='A100' }
            failure { $SyncLab.FailGam=$true; $expected='Partial sync' }
        }
        Invoke-Lab $opt $expected
        Assert-Test (!($SyncLab.calls -match '^PATCH /api/endpoint/(1|5)$') -and !$SyncLab.cp['99'] -and $TestOutput -match 'Multiple ClearPass endpoints') "Unsafe adapter group was changed for $case"
    }
    foreach ($case in 'Race','PrimaryRace','SecondaryRace','BadWrite') {
        Reset-Lab
        Set-TestAdapters
        $SyncLab[$case]=$true
        $expected=if ($case -eq 'BadWrite') {'Failed during ClearPass execution'} else {''}
        Invoke-Lab @{Apply=$true} $expected
        Assert-Test ($SyncLab.cp['5'].status -eq 'Known' -and !$SyncLab.calls.Contains('PATCH /api/endpoint/5')) "Primary or secondary validation failed to protect the second adapter for $case"
    }
    Write-Host 'PASS serial-first adapter consolidation, primary verification, write limits, conflicts and race protection'
    Reset-Lab
    $SyncLab.google[0] | Add-Member NoteProperty ethernetMacAddress '001122335556'
    $SyncLab.cp['3'].status='Known'
    foreach ($id in '3','5','6') {
        if ($id -ne '3') { $SyncLab.cp[$id]=New-TestEndpoint ([int]$id) "00:11:22:33:55:5$([int]$id+1)" 'C300' Known }
        $SyncLab.cp[$id].attributes['Google Device ID']='g-c'
        $SyncLab.cp[$id].attributes['Google Serial Number']='C300'
    }
    Invoke-Lab @{Apply=$true;LegacyAttributesOnly=$true}
    Assert-Test ($SyncLab.cp['3'].status -eq 'Known' -and $SyncLab.cp['3'].attributes['Google ethernetMacAddress'] -eq '001122335556' -and
        $SyncLab.cp['5'].status -eq 'Unknown' -and $SyncLab.cp['6'].status -eq 'Unknown' -and $TestOutput -match 'Secondary adapters=2 .+VerifiedMarkUnknown=2') 'ChromeOS should retain Wi-Fi and both adapter attributes while demoting confirmed extra endpoints'
    $SyncLab.google[0].status='DEPROVISIONED'
    $SyncLab.google+=[pscustomobject]@{deviceId='g-next';serialNumber='NEXT';status='ACTIVE';macAddress='001122335511'}
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['3'].status -eq 'Unknown' -and $SyncLab.cp['5'].status -eq 'Unknown' -and $SyncLab.cp['6'].status -eq 'Unknown' -and $TestOutput -notmatch 'AdapterRole=Primary') 'Verified explicit deprovisioning must not keep a redundant group active'
    Reset-Lab
    $SyncLab.action[0].serial='WINDOWS1'
    $SyncLab.action[0].mac_addresses=@('00:11:22:33:55:11','00:11:22:33:55:12')
    $SyncLab.cp['5']=New-TestEndpoint 5 '00:11:22:33:55:11' 'WINDOWS1' Unknown
    $SyncLab.cp['6']=New-TestEndpoint 6 '00:11:22:33:55:12' 'WINDOWS1' Known
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    Assert-Test ($SyncLab.cp['5'].status -eq 'Unknown' -and $SyncLab.cp['6'].status -eq 'Known' -and $SyncLab.cp['6'].attributes.Action1_EndpointId -eq 'a1-b' -and $TestOutput -match 'AlreadyUnknown=1') 'Action1 preserves a unique Known adapter when the interface types are unavailable'
    $SyncLab.cp['5'].status='Known'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['5'].status -eq 'Known' -and $SyncLab.cp['6'].status -eq 'Known' -and $TestOutput -match 'No unique primary adapter') 'Two equally qualified Action1 records require review'
    Reset-Lab
    Set-TestAdapters
    $SyncLab.cp['1'].mac_address='00:11:22:33:55:19'
    $SyncLab.cp['1'].attributes['Mosyle deviceudid']='uid-a'
    $SyncLab.cp['5'].status='Unknown'
    Invoke-Lab @{Apply=$true}
    $calls=$SyncLab.calls.ToArray()
    Assert-Test ($SyncLab.cp['1'].status -eq 'Unknown' -and $SyncLab.cp['5'].status -eq 'Known' -and
        [array]::IndexOf($calls,'PATCH /api/endpoint/5') -lt [array]::IndexOf($calls,'PATCH /api/endpoint/1')) 'A current primary must be promoted before a stale Known adapter can be demoted'
    Reset-Lab
    $SyncLab.action[0].mac_addresses=@('00:11:22:33:44:03')
    $SyncLab.google[0].macAddress='001122334403'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['2'].status -eq 'Unknown' -and $TestOutput -match 'without confirmed co-management') 'A MAC shared with a third device cannot prove co-management'
    Write-Host 'PASS ChromeOS and Action1 primary choice, explicit retirement and multi-adapter verification'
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
    Assert-Test ($SyncLab.cp['5'].attributes.Chrome_Status -eq 'DISABLED' -and $SyncLab.cp['6'].attributes.Chrome_Status -eq 'DEPROVISIONED' -and !$SyncLab.cp['6'].attributes.ContainsKey('Inventory Active') -and $TestOutput -match 'VerifiedMarkUnknown=2') 'Verify both Google retirement statuses'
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
    Assert-Test ($SyncLab.cp['3'].status -eq 'Known' -and $SyncLab.cp['5'].status -eq 'Known' -and $SyncLab.cp['6'].status -eq 'Unknown' -and $TestOutput -match 'ChromeOS ACTIVE .+SharedReportedMac=2 .+SharedMacReview=0') 'Shared adapter reporting must not block unique active serial matches or verified cleanup'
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
    # Apple hardware in GAM is outside ChromeOS scope, even when the Google
    # serial or adapter also occurs in a supported inventory.
    $SyncLab.google[0] | Add-Member NoteProperty lastSync '2001-01-01T00:00:00Z'
    $SyncLab.google+=@(
        [pscustomobject]@{deviceId='g-mac1';serialNumber='B200';status='DEPROVISIONED';model='Apple Inc. MacBookAir9,1';macAddress='001122334403'}
        [pscustomobject]@{deviceId='g-mac2';serialNumber='NEW-MAC';status='ACTIVE';model=' Apple Inc. iMac19,2 ';macAddress='001122335579'}
        [pscustomobject]@{deviceId='g-mac3';serialNumber='OTHER-MAC';status='ACTIVE';model='Mac mini';macAddress='001122334404'}
        [pscustomobject]@{deviceId='g-mac4';serialNumber='PC400';status='ACTIVE';model='Mac14,7';macAddress='001122335580'}
    )
    $SyncLab.action+=[pscustomobject]@{id='pc-4';name='Laptop';serial='PC400';mac_addresses=@('00:11:22:33:55:81')}
    $SyncLab.cp['5']=New-TestEndpoint 5 '00:11:22:33:55:81' 'PC400'
    Invoke-Lab @{CreateMissing=$true;ExportCsv=$true}
    $csv=Get-ChildItem $logs -Filter '*.csv' | Sort-Object Name -Descending | Select-Object -First 1
    $report=@(Import-Csv -LiteralPath $csv.FullName)
    $excluded=@($report | Where-Object Reason -eq 'Mac hardware excluded from ChromeOS')
    Assert-Test ($excluded.Count -eq 4 -and @($excluded | Where-Object {$_.Action -ne 'Skipped' -or $_.Sources -ne 'ChromeOS' -or !$_.GoogleStatus -or !$_.SourceId -or $_.DuplicateSerial -ne 'False'}).Count -eq 0) 'Log each Google Mac as an expected skip with its original status and ID'
    Assert-Test ($TestOutput -match 'Warnings=0' -and $TestOutput -match 'WouldUpdate=4' -and $TestOutput -match 'SharedReportedMac=0' -and !($SyncLab.calls -match 'endpoint/mac-address/')) 'No Mac creation, duplicate group, warning or shared adapter claim from GAM'
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    Assert-Test ($SyncLab.cp['2'].status -eq 'Known' -and $SyncLab.cp['2'].attributes.Mosyle_deviceudid -eq 'uid-b' -and $SyncLab.cp['2'].attributes.Action1_EndpointId -eq 'a1-b' -and !$SyncLab.cp['2'].attributes.Chrome_Device_ID) 'Ignore deprovisioned Google Mac when other sources verify the device'
    Assert-Test ($SyncLab.cp['5'].status -eq 'Known' -and $SyncLab.cp['5'].attributes.Action1_EndpointId -eq 'pc-4' -and !$SyncLab.cp['5'].attributes.Chrome_Status) 'An active Google Mac must not block an independent Action1 match'
    Assert-Test ($SyncLab.cp['3'].status -eq 'Known' -and !$SyncLab.cp['99'] -and $SyncLab.writes.Count -eq 4) 'Keep a provisioned Chromebook eligible regardless of last sync time'
    Invoke-Lab @{Apply=$true;Source='ChromeOS';Serial='NEW-MAC';CreateMissing=$true}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Skipped=1' -and $TestOutput -notmatch 'OTHER-MAC') 'Respect the serial filter when logging excluded Macs'
    $SyncLab.cp.Remove('3')
    Invoke-Lab @{Apply=$true;Source='ChromeOS';Serial='C300';CreateMissing=$true}
    Assert-Test ($SyncLab.cp['99'].status -eq 'Known' -and $SyncLab.cp['99'].attributes.Chrome_Serial_Number -eq 'C300') 'An old last sync must not prevent eligible Chromebook creation'
    Reset-Lab
    Add-TestChromebook 5 M500 ACTIVE '001122335505'
    Add-TestChromebook 6 M600 ACTIVE '001122335506'
    Add-TestChromebook 7 M700 ACTIVE '001122335507'
    Invoke-Lab @{Apply=$true}
    $SyncLab.google[1] | Add-Member NoteProperty model 'iMacPro1,1'
    $SyncLab.google[2] | Add-Member NoteProperty model 'Apple MacBook Pro'
    $SyncLab.google[3] | Add-Member NoteProperty model 'MacStudio'
    $SyncLab.google[1].status='DISABLED'
    $SyncLab.google[2].status='DEPROVISIONED'
    $SyncLab.google[3].serialNumber=''
    $SyncLab.cp['4'].attributes=@{'Google Model'='Apple Inc. Macmini8,1';'Google Device ID'='old';'Google Serial Number'='OLD-MAC'}
    foreach ($pass in 1,2) {
        Invoke-Lab @{Apply=$true;MissingGraceDays=0;MaxInventoryDropPercent=100}
        Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Skipped=3' -and $TestOutput -notmatch 'missing observation|No verified prior membership') 'Excluded Macs must never trigger explicit retirement or start absence tracking'
    }
    Reset-Lab
    $SyncLab.action[0].serial='WINDOWS'
    $SyncLab.action[0].mac_addresses=@('00:11:22:33:55:90')
    $SyncLab.google+=[pscustomobject]@{deviceId='g-old';serialNumber='B200';status='ACTIVE';model='MacBookAir8,1';macAddress='001122334403'}
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['2'].attributes.Mosyle_deviceudid -eq 'uid-b' -and !$SyncLab.cp['2'].attributes.Chrome_Device_ID -and $SyncLab.cp['2'].status -eq 'Known') 'A Google Mac must leave sole ownership with Mosyle'
    $SyncLab.mac[0].serial_number='OTHER'
    $SyncLab.mac[0].deviceudid='uid-other'
    $SyncLab.mac[0].wifi_mac_address='00:11:22:33:55:91'
    Invoke-Lab @{Apply=$true;MissingGraceDays=0}
    Assert-Test ($TestOutput -match 'First missing observation' -and $SyncLab.cp['2'].status -eq 'Known') 'An excluded Google Mac must not change the first Mosyle absence decision'
    Invoke-Lab @{Apply=$true;MissingGraceDays=0}
    Assert-Test ($SyncLab.cp['2'].status -eq 'Unknown') 'A skipped GAM row cannot override verified absence from the sole owner'
    Write-Host 'PASS Google Mac exclusions, independent owners, absence protection and provisioned devices of any age'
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
    Assert-Test ($SyncLab.cp['1'].status -eq 'Unknown' -and $SyncLab.cp['1'].attributes.Mosyle_is_deleted -eq 'true' -and $SyncLab.cp['2'].status -eq 'Known') 'Prioritize explicit deletions and protect co-owned serials'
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
    $SyncLab.google[0] | Add-Member NoteProperty ethernetMacAddress '001122335577'
    $SyncLab.cp['6']=New-TestEndpoint 6 '00:11:22:33:55:77' 'C300' Known
    $SyncLab.ios=@($SyncLab.ios[1])
    Invoke-Lab @{Apply=$true;MissingGraceDays=0}
    Invoke-Lab @{Apply=$true;MissingGraceDays=0}
    Assert-Test ($TestOutput -match 'inventory fell' -and $SyncLab.cp['1'].status -eq 'Known') 'A sharp inventory drop must not roll the baseline forward'
    Assert-Test ($SyncLab.cp['6'].status -eq 'Known' -and $TestOutput -match 'Full healthy inventory required') 'Guard against adapter cleanup during an inventory drop'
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
        $SyncLab.google[0] | Add-Member NoteProperty ethernetMacAddress '001122335577'
        $SyncLab.cp['6']=New-TestEndpoint 6 '00:11:22:33:55:77' 'C300' Known
        if ($failure) {
            Invoke-Lab @{Apply=$true;MissingGraceDays=0} 'Partial sync'
            Assert-Test ($SyncLab.cp['5'].status -eq 'Known' -and $SyncLab.cp['1'].status -eq 'Known') 'Late Action1 failure must hold all deactivations'
            Assert-Test ($SyncLab.cp['6'].status -eq 'Known' -and !($SyncLab.calls -match '^PATCH /api/endpoint/(3|6)$')) 'A late provider failure must hold both adapter jobs'
        } else {
            Invoke-Lab @{Apply=$true;MissingGraceDays=0}
            Assert-Test ($SyncLab.cp['5'].status -eq 'Unknown' -and $SyncLab.cp['5'].attributes.Action1_IsDeleted -eq 'true' -and $SyncLab.calls -contains 'GET /api/3.0/endpoints/managed/org/a1-b') 'Action1 needs explicit old ID 404'
            Assert-Test ($SyncLab.cp['6'].status -eq 'Unknown') 'Verified provider removal does not block independent cleanup'
        }
    }
    Write-Host 'PASS Action1 missing-ID confirmation and late provider outage'
    # Only this isolated synthetic file is edited. An unconfigured installation
    # continues its original three-source schedule.
    $testSettings=Join-Path $tmp 'secrets.psd1'
    $originalSettings=[IO.File]::ReadAllText($testSettings)
    $blankSettings=$originalSettings.Insert($originalSettings.LastIndexOf('}'),"CrowdStrike=@{CrowdStrikeClientId='';CrowdStrikeClientSecret=''}`n")
    $fullSettings=$blankSettings.Replace("CrowdStrikeClientId=''","CrowdStrikeClientId='mock+client'").Replace("CrowdStrikeClientSecret=''","CrowdStrikeClientSecret='mock&falcon=secret'")
    [IO.File]::WriteAllText($testSettings,$blankSettings)
    Reset-Lab
    Invoke-Lab
    Assert-Test (!($SyncLab.calls -match '^POST /oauth2/token') -and $TestOutput -match 'Allow inactive changes=True') 'Blank Falcon credentials must preserve existing schedules'
    Invoke-Lab @{Source='CrowdStrike'} 'Failed during collecting CrowdStrike'
    Assert-Test (!$SyncLab.calls.Count) 'Explicit Falcon selection requires its own credentials'
    [IO.File]::WriteAllText($testSettings,$fullSettings)
    Reset-Lab
    $SyncLab.cp.Clear()
    Invoke-Lab @{Apply=$true;AllowInitialImport=$true} 'requires -CreateMissing'
    Assert-Test (!$SyncLab.calls.Count) 'The initial import switch alone must fail before collection'
    Invoke-Lab @{Apply=$true;CreateMissing=$true} 'Failed during shared ClearPass inventory'
    Assert-Test (!$SyncLab.writes.Count) 'Empty inventory must still fail by default'
    Invoke-Lab @{AllowInitialImport=$true;CreateMissing=$true;ExportCsv=$true}
    Assert-Test (!$SyncLab.writes.Count -and !(Get-ChildItem $stateDir -Filter '*.xml') -and
        $TestOutput -match 'AllowInitialImport=True' -and $TestOutput -match 'Initial import enabled' -and
        $TestOutput -match 'WouldCreate=3' -and $TestOutput -notmatch 'Creation suspended' -and
        @($SyncLab.calls -match '^GET /api/endpoint/mac-address/').Count -eq 3) 'Empty preview should check each owner MAC without writing'
    Invoke-Lab @{AllowInitialImport=$true;CreateMissing=$true;Apply=$true;MaxPatches=1} 'Partial sync'
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $TestOutput -match 'VerifiedCreate=1' -and
        $TestOutput -match 'Limit=2' -and $SyncLab.cp['99'].status -eq 'Known') 'Initial import must obey the write cap and verify creation'
    Invoke-Lab @{CreateMissing=$true}
    Assert-Test ($TestOutput -match 'Unchanged=1' -and $TestOutput -match 'WouldCreate=2' -and
        $TestOutput -notmatch 'Initial import enabled') 'The first verified serial should allow a normal subsequent preview'
    Reset-Lab
    $SyncLab.cp.Clear()
    Invoke-Lab @{AllowInitialImport=$true;CreateMissing=$true;Apply=$true}
    Assert-Test ($SyncLab.cp.Count -eq 3 -and $TestOutput -match 'VerifiedCreate=3' -and
        @($SyncLab.calls -match '^POST /api/endpoint$').Count -eq 3 -and !($SyncLab.calls -match '^PATCH ')) 'Each owner device needs one verified POST'
    Invoke-Lab @{CreateMissing=$true;Apply=$true}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Unchanged=3') 'A normal sync after a full rebuild must not repeat writes'
    Reset-Lab
    foreach ($record in $SyncLab.cp.Values) { $record.attributes.Remove('Serial Number') }
    $SyncLab.cp.Remove('2')
    Invoke-Lab @{CreateMissing=$true;Apply=$true;Serial='B200'}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'Cannot verify serial visibility') 'Serial-less inventories still suspend normal creation'
    Invoke-Lab @{AllowInitialImport=$true;CreateMissing=$true}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'WouldUpdate=2' -and
        $TestOutput -match 'WouldCreate=1' -and $TestOutput -match 'Unique MAC without serial') 'Reuse existing MAC matches during the rebuild'
    Invoke-Lab @{AllowInitialImport=$true;CreateMissing=$true;Apply=$true;Serial='B200'}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $TestOutput -match 'VerifiedCreate=1' -and
        $SyncLab.cp['99'].attributes.Action1_SerialNumber -eq 'B200' -and $SyncLab.cp['99'].attributes.CrowdStrike_Device_ID -eq 'falcon-b') 'Include Falcon in the verified owner creation'
    Write-Host 'PASS empty and serial-less initial imports, MAC reuse, preview, owner enrichment and write limit'
    foreach ($failure in 'InvalidCP','TruncatedCP','DenyLookup','OccupiedMac','BadWrite') {
        Reset-Lab
        $SyncLab.cp.Clear()
        $SyncLab[$failure]=$true
        $expectedFailure=switch ($failure) {
            'OccupiedMac' { '' }
            'InvalidCP' { 'Failed during shared ClearPass inventory' }
            'TruncatedCP' { 'Failed during shared ClearPass inventory' }
            default { 'Failed during ClearPass execution' }
        }
        Invoke-Lab @{AllowInitialImport=$true;CreateMissing=$true;Apply=$true} $expectedFailure
        Assert-Test ($SyncLab.writes.Count -eq [int]($failure -eq 'BadWrite') -and
            ($failure -ne 'OccupiedMac' -or $TestOutput -match 'MAC appeared during scan')) "Unsafe initial import for $failure"
    }
    Reset-Lab
    $SyncLab.cp.Clear()
    $SyncLab.action+=[pscustomobject]@{id='copy';name='Copy';serial='B200';mac_addresses=@('00:11:22:33:44:77')}
    $SyncLab.ios[0].Remove('ethernet_mac_address')
    $SyncLab.google[0].macAddress='001122334401'
    $SyncLab.google+=[pscustomobject]@{deviceId='retired';serialNumber='OLD';status='DEPROVISIONED';macAddress='001122334488'}
    Invoke-Lab @{AllowInitialImport=$true;CreateMissing=$true;Apply=$true}
    Assert-Test (!$SyncLab.writes.Count -and !($SyncLab.calls -match 'endpoint/mac-address/') -and
        $TestOutput -match 'Duplicate serial in Action1' -and $TestOutput -match 'No serial match or uncontested adapter' -and
        $TestOutput -match 'Inactive without an existing endpoint') 'Duplicate, shared, inactive and Falcon-only records cannot create endpoints'
    Write-Host 'PASS initial import still enforces scan integrity, fresh MAC lookup, readback and owner eligibility'
    Reset-Lab
    Invoke-Lab @{CreateMissing=$true;ExportCsv=$true}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'CrowdStrike inventory=2' -and
        $TestOutput -match 'CrowdStrike_Serial_Number=2/2' -and $TestOutput -match 'CrowdStrike_Safe_Mode=1/2' -and
        $TestOutput -notmatch 'WouldCreate' -and $TestOutput -match 'WouldUpdate=3' -and
        $TestOutput -match 'CrowdStrike supplement .+Matched=1 .+Skipped=1' -and
        $TestOutput -match 'WouldUpdate .+Serial=B200 .+CrowdStrike_Device_ID.+status=Known' -and
        @($SyncLab.calls -match '^GET /devices/combined/').Count -eq 2 -and
        @($SyncLab.calls -match '^GET /api/endpoint$').Count -eq 1 -and
        $TestOutput -notmatch 'mock-falcon-token|mock&falcon|mock\+client') 'Paginated Falcon preview must reuse the shared ClearPass scan and protect credentials'
    $expected=@{
        Device_ID='falcon-d';Serial_Number='D400';Hostname='InventoryPC';MAC_Address='00:11:22:33:44:06'
        Manufacturer='Example';Model='Desktop';Domain='test.invalid';Platform='Windows';OS_Version='Windows 11'
        OS_Build='26100';Product_Type='Workstation';Tags='A, Z';Agent_Version='7.1';First_Seen='2021-02-03T04:05:06Z'
        Status='contained';Provision_Status='Provisioned';Reduced_Functionality_Mode='yes';Safe_Mode='false'
        Policy_Information='prevention=p1; sensor_update=s2'
    }
    Assert-Test ($SyncLab.FalconFields.Count -eq 19 -and !($SyncLab.falcon[1].Keys | Where-Object {$_ -cnotin $SyncLab.FalconFields})) 'Request all 19 Falcon fields'
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    $promotion=@($SyncLab.writes | Where-Object { $_.attributes.CrowdStrike_Device_ID -eq 'falcon-b' })
    Assert-Test (!$SyncLab.cp['99'] -and $SyncLab.writes.Count -eq 3 -and
        !($SyncLab.calls -match 'endpoint/mac-address/') -and $promotion.Count -eq 1 -and
        $promotion[0].status -eq 'Known' -and $promotion[0].attributes.Action1_EndpointId -eq 'a1-b' -and
        $SyncLab.cp['2'].attributes.CrowdStrike_Device_ID -eq 'falcon-b') 'Promote and supplement in one owner PATCH. Ignore the unowned Falcon record'
    $SyncLab.action+=[pscustomobject]@{id='pc-d';name='Desktop';serial='D400';mac_addresses=@()}
    Invoke-Lab @{Apply=$true;CreateMissing=$true;Serial='D400'}
    Assert-Test (!$SyncLab.writes.Count -and !($SyncLab.calls -match 'endpoint/mac-address/')) 'A Falcon MAC cannot supply the missing creation MAC for an owner'
    $SyncLab.action[1].mac_addresses=@('00:11:22:33:44:88')
    $SyncLab.falcon[1].serial_number=' d400 '
    Invoke-Lab @{Apply=$true;Serial='D400'}
    Assert-Test (!$SyncLab.writes.Count) 'Matching Falcon data cannot bypass the creation switch'
    Invoke-Lab @{CreateMissing=$true;Serial='D400'}
    Assert-Test (!$SyncLab.writes.Count -and $TestOutput -match 'WouldCreate .+Serial=D400 .+Action1_EndpointId.+CrowdStrike_Device_ID.+status=Known') 'Preview must include the full proposed creation'
    Invoke-Lab @{Apply=$true;CreateMissing=$true;MaxPatches=1}
    $new=$SyncLab.cp['99']
    Assert-Test ($new.status -eq 'Known' -and $new.mac_address -eq '00:11:22:33:44:88' -and
        $new.attributes.CrowdStrike_Device_ID -eq 'falcon-d' -and $new.attributes.Action1_EndpointId -eq 'pc-d' -and
        @($new.attributes.Keys -like 'CrowdStrike_*').Count -eq 19 -and $SyncLab.writes.Count -eq 1 -and
        $SyncLab.calls.Contains('POST /api/endpoint') -and !($SyncLab.calls -match '^PATCH ')) 'Create with the owner MAC and all 19 Falcon fields in one POST'
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    Assert-Test (!$SyncLab.writes.Count) 'An immediate rerun should need no follow-up Falcon write'
    $SyncLab.falcon[0].mac_address='00:11:22:33:44:01'
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    Assert-Test ($SyncLab.cp['2'].attributes.CrowdStrike_MAC_Address -eq '00:11:22:33:44:01' -and
        $SyncLab.cp['2'].mac_address -eq '00:11:22:33:44:03' -and $SyncLab.writes.Count -eq 1) 'Another device MAC must not override B200 serial enrichment'
    $SyncLab.action[1].name='Updated'
    $SyncLab.falcon[1].hostname='Renamed'
    $expected.Hostname='Renamed'
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $new.attributes.Action1_EndpointName -eq 'Updated' -and
        $SyncLab.writes[0].attributes.CrowdStrike_Hostname -eq 'Renamed' -and $new.mac_address -eq '00:11:22:33:44:88') 'Combine owner and Falcon changes in one PATCH without changing the primary MAC'
    foreach ($key in $expected.Keys) {
        $attr="CrowdStrike_$key"
        if ($key -eq 'First_Seen') {
            Assert-Test $SyncLab.FalconWireTime 'First seen should be serialized as an ISO UTC timestamp'
            continue
        }
        Assert-Test ($new.attributes.Keys -ccontains $attr -and $new.attributes[$attr] -ceq $expected[$key]) "Incorrect $attr mapping"
    }
    $SyncLab.falcon[1].tags=@('A','Z')
    $SyncLab.falcon[1].device_policies.prevention.applied=$false
    $SyncLab.falcon[1].device_policies.update.applied_date='2099-01-01'
    $new.attributes.CrowdStrike_MAC_Address='001122334406'
    Invoke-Lab @{Apply=$true;CreateMissing=$true;RemoveLegacyAttributes=$true}
    Assert-Test (!$SyncLab.writes.Count -and @($new.attributes.Keys -like 'CrowdStrike_*').Count -eq 19) 'Policy metadata, tag order, MAC format and cleanup should produce no redundant writes'
    $SyncLab.falcon[1].mac_address=''
    $SyncLab.falcon[1].status='containment_pending'
    Invoke-Lab @{Source='CrowdStrike';Apply=$true;CreateMissing=$true;Serial='D400'}
    Assert-Test ($new.status -eq 'Known' -and $new.attributes.CrowdStrike_Status -eq 'containment_pending' -and
        $new.attributes.CrowdStrike_MAC_Address -eq '001122334406' -and $SyncLab.writes.Count -eq 1 -and
        !$SyncLab.writes[0].status -and !($SyncLab.writes[0].attributes.PSObject.Properties.Name -notlike 'CrowdStrike_*') -and
        !($SyncLab.calls -match 'GAM|/v2/login|api/3.0')) 'Falcon-only PATCH requires a verified stored owner, never changing status'
    $SyncLab.falcon[1].status='normal'
    foreach ($status in 'Unknown','Disabled') {
        $new.status=$status
        Invoke-Lab @{Source='CrowdStrike';Apply=$true;CreateMissing=$true;Serial='D400'}
        Assert-Test (!$SyncLab.writes.Count -and $new.status -eq $status) "Falcon must not touch a $status endpoint"
    }
    Write-Host 'PASS Falcon GovCloud OAuth, pagination, all 19 attributes, serial-only supplements, owner creation and idempotence'
    Reset-Lab
    $SyncLab.cp['1'].attributes.Remove('Serial Number')
    $SyncLab.falcon[1].serial_number='A100'
    $SyncLab.falcon[1].mac_address=''
    Invoke-Lab @{Apply=$true;Serial='A100';LegacyAttributesOnly=$true}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $SyncLab.writes[0].status -eq 'Known' -and
        $SyncLab.writes[0].attributes.'Mosyle serial_number' -eq 'A100' -and
        $SyncLab.writes[0].attributes.CrowdStrike_Serial_Number -eq 'A100') 'A verified owner MAC can fill a missing serial and join Falcon by the newly supplied serial in one PATCH'
    Reset-Lab
    $SyncLab.cp['2'].status='Disabled'
    Invoke-Lab @{Apply=$true;CreateMissing=$true;Serial='B200'}
    Assert-Test (!$SyncLab.writes.Count -and $SyncLab.cp['2'].status -eq 'Disabled') 'A matching supplement never overrides a protected owner decision'
    Reset-Lab
    $SyncLab.cp['4'].attributes['Serial Number']='D400'
    $SyncLab.cp['4'].attributes.CrowdStrike_Serial_Number='D400'
    $SyncLab.cp['4'].attributes.CrowdStrike_Device_ID='falcon-d'
    $SyncLab.falcon[1].mac_address=$SyncLab.cp['4'].mac_address
    Invoke-Lab @{Source='CrowdStrike';Apply=$true;CreateMissing=$true}
    Assert-Test (!$SyncLab.writes.Count -and !($SyncLab.calls -match 'endpoint/mac-address/')) 'A generic serial, old Falcon attributes and matching MAC cannot prove ownership'
    $SyncLab.cp['4'].attributes.Action1_EndpointId='pc-d'
    $SyncLab.cp['4'].attributes.Action1_SerialNumber='D400'
    $SyncLab.cp['4'].attributes.Action1_IsDeleted='true'
    Invoke-Lab @{Source='CrowdStrike';Apply=$true;CreateMissing=$true}
    Assert-Test (!$SyncLab.writes.Count) 'An inactive stored owner cannot authorize a supplement'
    $SyncLab.cp['4'].attributes.Action1_IsDeleted='false'
    $SyncLab.falcon[1].serial_number='UNRELATED'
    Invoke-Lab @{Source='CrowdStrike';Apply=$true;CreateMissing=$true}
    Assert-Test (!$SyncLab.writes.Count) 'Never match by Falcon ID or MAC in place of a serial'
    Reset-Lab
    $SyncLab.cp['2'].status='Known'
    $SyncLab.falcon+=@{device_id='copy';serial_number=' b200 ';hostname='Copy';mac_address='001122334477'}
    $SyncLab.falcon+=@{device_id='missing';serial_number='UNKNOWN';hostname='Missing';mac_address='001122334403'}
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    Assert-Test (!$SyncLab.cp['99'] -and $TestOutput -match 'Duplicate serial in CrowdStrike' -and $TestOutput -match 'No usable serial' -and
        $SyncLab.cp['2'].attributes.Action1_EndpointId -and !$SyncLab.cp['2'].attributes.CrowdStrike_Device_ID) 'Ambiguous Falcon rows skip only the supplement, never blocking owner inventory'
    Reset-Lab
    $SyncLab.cp['2'].status='Known'
    $SyncLab.cp['2'].attributes.CrowdStrike_Device_ID='other'
    Invoke-Lab @{Apply=$true;Serial='B200'}
    Assert-Test ($SyncLab.writes.Count -eq 1 -and $TestOutput -match 'Conflicting stored CrowdStrike identity' -and
        $SyncLab.cp['2'].attributes.CrowdStrike_Device_ID -eq 'other') 'Disputed Falcon IDs hold only the extra fields'
    Reset-Lab
    $SyncLab.cp['1'].attributes=@{CrowdStrike_Serial_Number='A100';CrowdStrike_Device_ID='falcon-a'}
    $SyncLab.ios[0].wifi_mac_address=''
    $SyncLab.ios[0].ethernet_mac_address=''
    Invoke-Lab @{Source='Mosyle';Apply=$true;Serial='A100'}
    Assert-Test (!$SyncLab.writes.Count -and $SyncLab.cp['1'].status -eq 'Unknown') 'A stored Falcon serial must not identify an endpoint for Mosyle'
    Write-Host 'PASS unowned, inactive, duplicate, missing and conflicting Falcon identities cannot grant access or block independent matches'
    foreach ($failure in 'error','malformed','repeated','truncated','changed','bad-count','duplicate-id','empty') {
        Reset-Lab
        $SyncLab.FalconFailure=$failure
        if ($failure -eq 'duplicate-id') { $SyncLab.falcon[1].device_id='falcon-b' }
        if ($failure -eq 'empty') { $SyncLab.falcon=@() }
        Invoke-Lab @{Source='CrowdStrike';Apply=$true;CreateMissing=$true} 'Failed during collecting CrowdStrike'
        Assert-Test (!$SyncLab.writes.Count -and !($SyncLab.calls -match '/api/endpoint') -and
            $TestOutput -notmatch 'mock-private-error|mock-falcon-token|mock&falcon') "Reject incomplete Falcon scan before ClearPass access for $failure"
    }
    Reset-Lab
    Invoke-Lab @{Apply=$true;CreateMissing=$true}
    $SyncLab.ios[0].is_deleted=$true
    $SyncLab.FalconFailure='error'
    Invoke-Lab @{Apply=$true} 'Partial sync'
    Assert-Test ($SyncLab.cp['1'].status -eq 'Known' -and !$SyncLab.writes.Count -and $TestOutput -match 'Failed sources=CrowdStrike') 'Falcon failure suspends cleanup even with three healthy sources'
    $SyncLab.FalconFailure=''
    Invoke-Lab @{Apply=$true;Source=@('Mosyle','Action1','ChromeOS')}
    Assert-Test ($SyncLab.cp['1'].status -eq 'Unknown' -and $TestOutput -match 'Allow inactive changes=True') 'All three owners are sufficient for cleanup without Falcon'
    Reset-Lab
    $SyncLab.falcon[0].serial_number='C300'
    $SyncLab.falcon[1].serial_number='A100'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($SyncLab.cp['3'].attributes.CrowdStrike_Device_ID -and $SyncLab.cp['1'].attributes.CrowdStrike_Device_ID) 'ChromeOS and Mosyle promotions receive Falcon attributes immediately'
    $SyncLab.google[0].status='DEPROVISIONED'
    $SyncLab.google+=[pscustomobject]@{deviceId='new';serialNumber='NEW';status='ACTIVE';macAddress='001122334488'}
    $SyncLab.ios[0].serial_number='REPLACEMENT'
    $SyncLab.ios[0].deviceudid='uid-new'
    $SyncLab.ios[0].wifi_mac_address='001122334489'
    $SyncLab.ios[0].ethernet_mac_address=''
    $SyncLab.falcon[0].hostname='Changed'
    Invoke-Lab @{Apply=$true;MissingGraceDays=0}
    Assert-Test ($SyncLab.cp['3'].status -eq 'Unknown' -and $SyncLab.cp['3'].attributes.CrowdStrike_Hostname -ne 'Changed' -and
        $SyncLab.cp['1'].status -eq 'Known' -and $TestOutput -match 'First missing observation') 'Falcon presence cannot prevent ChromeOS deprovisioning or reset Mosyle absence'
    [IO.File]::WriteAllText($testSettings,$blankSettings)
    Invoke-Lab @{Apply=$true;MissingGraceDays=0}
    Assert-Test ($SyncLab.cp['1'].status -eq 'Unknown' -and $SyncLab.cp['3'].status -eq 'Unknown') 'Falcon configuration and attributes cannot affect owner history or cleanup'
    [IO.File]::WriteAllText($testSettings,$originalSettings)
    Write-Host 'PASS Falcon malformed scans, source failures, independent deprovisioning and owner absence history'
    Reset-Lab
    # Age only synthetic files in an isolated log folder.
    $logs=Join-Path $tmp 'retention'
    $subfolder=Join-Path $logs 'archive'
    $null=New-Item -ItemType Directory -Path $subfolder -Force
    $oldLog=Join-Path $logs 'ClearPassSync-20010101-102030-111.log'
    $oldCsv=[IO.Path]::ChangeExtension($oldLog,'csv')
    $recent=Join-Path $logs 'ClearPassSync-20010102-102030-222.log'
    $keep=@(
        (Join-Path $logs 'GAM-ChromeOS-Investigation.csv')
        (Join-Path $logs 'ClearPassSync-notes.log')
        (Join-Path $logs 'ClearPassSync-20010231-102030-333.csv')
        (Join-Path $logs 'ClearPassSync-20010101-102030-111.xml')
        (Join-Path $logs 'ClearPassSync-20010101-102030-111.log.bak')
        (Join-Path $subfolder 'ClearPassSync-20010101-102030-444.log')
    )
    $now=[datetime]::UtcNow
    foreach ($file in @($oldLog,$oldCsv,$recent)+$keep) {
        [IO.File]::WriteAllText($file,'fixture')
        [IO.File]::SetLastWriteTimeUtc($file,$now.AddDays(-31))
    }
    [IO.File]::SetLastWriteTimeUtc($recent,$now.AddDays(-29))
    Invoke-Lab
    Assert-Test ($TestOutput -match 'Log retention \| Days=30 \| Expired=2 \| Removed=0' -and (Test-Path $oldLog) -and (Test-Path $oldCsv)) 'Preview reports expired files without deleting them'
    Invoke-Lab @{Apply=$true;LogRetentionDays=0}
    Assert-Test ($TestOutput -match 'Log retention disabled' -and (Test-Path $oldLog) -and (Test-Path $oldCsv)) 'Zero disables retention'
    Invoke-Lab @{Apply=$true}
    Assert-Test ($TestOutput -match 'Log retention \| Days=30 \| Expired=2 \| Removed=2' -and !(Test-Path $oldLog) -and !(Test-Path $oldCsv) -and (Test-Path $recent) -and !$SyncLab.writes.Count) 'Default retention prunes old logs and CSVs without ClearPass writes'
    Invoke-Lab @{Apply=$true;LogRetentionDays=7;ExportCsv=$true}
    Assert-Test ($TestOutput -match 'Log retention \| Days=7 \| Expired=1 \| Removed=1' -and !(Test-Path $recent)) 'Respect custom retention and last write time'
    foreach ($file in $keep) { Assert-Test (Test-Path -LiteralPath $file) 'Keep unrelated files, invalid timestamps and subfolders' }
    Assert-Test (@(Get-ChildItem -LiteralPath $logs -File | Where-Object LastWriteTimeUtc -ge $now.AddDays(-1)).Count -eq 5) 'Preserve the four new logs and the current CSV'
    Write-Host 'PASS preview, disabled, default and custom log retention and protected files'
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
