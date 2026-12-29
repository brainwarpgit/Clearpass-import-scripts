#requires -Version 5.1
foreach ($dependency in 'Device','Logging','Transport') {
    Import-Module (Join-Path $PSScriptRoot "$dependency.psm1") -Scope Local
}

function Write-RunLog($Text) { Write-SyncLog $Run $Text }

function Get-SafeKeys($Object) {
 if ($null -eq $Object) { return 'null' }
 if ($Object -is [array]) { return "array[$($Object.Count)]" }
 if ($Object -isnot [pscustomobject]) { return $Object.GetType().Name }
 $names = @($Object.PSObject.Properties.Name | Where-Object { $_ -match '^[A-Za-z_][A-Za-z_0-9-]{0,39}$' } | Select-Object -First 12)
 return '{' + ($names -join ',') + '}'
}

function Get-MosylePage {
 param($Root,[string]$Platform,[int]$Requested,[int]$PreviouslyRead)
 # Keep single-item arrays intact. An unknown response is never treated as EOF.
 $context = "Mosyle $Platform requested page $Requested"
 $nested = $Root.response
 # Some Manager responses wrap the inventory or status in a one-item array.
 if ($nested -is [array] -and $nested.Count -eq 1 -and $null -ne $nested[0] -and
     ($nested[0].PSObject.Properties['devices'] -or
      ($nested[0].PSObject.Properties['status'] -and !$nested[0].PSObject.Properties['deviceudid'] -and !$nested[0].PSObject.Properties['serial_number']))) {
  $nested = $nested[0]
 }
 $statusText = ([string]$Root.status).Trim()
 $displayStatus = 'absent'
 if ($statusText) {
  $displayStatus = 'unrecognized'
  if ($statusText -match '^(OK|SUCCESS|TRUE|FALSE|ERROR|FAIL|FAILED|FAILURE|UNAUTHORIZED|[0-9]{1,3})$') {
   $displayStatus = $statusText
  }
 }
 $shape = "status=$displayStatus root=$(Get-SafeKeys $Root) response=$(Get-SafeKeys $nested)"
 $apiFailure = $Root.error -or $Root.errors -or ($Root.PSObject.Properties['status'] -and $statusText -notin 'OK','SUCCESS','TRUE','200','1')
 if ($nested -is [pscustomobject] -and ($nested.error -or $nested.errors)) { $apiFailure = $true }
 if ($apiFailure) {
  # Classify common errors locally. Never put a raw API message in logs.
  $message = "$($Root.message) $($Root.error) $($nested.message) $($nested.error)"
  if ($nested -is [string]) { $message += " $nested" }
  $hint = 'Check Mosyle API access and request options.'
  if ($message -match 'page.{0,30}(invalid|greater|positive|minimum|must|start)|invalid.{0,10}page') {
   if ($Requested -eq 0) { return [pscustomobject]@{RetryPageOne=$true} }
   $hint = 'Mosyle rejected a page parameter.'
  } elseif ($message -match 'rate.limit|too many requests') { $hint = 'Mosyle rate limit reached.' }
  elseif ($message -match 'token|unauthorized|credential|permission|access denied') { $hint = 'Check the Mosyle token and device inventory permissions.' }
  throw "$context failed. $shape. $hint"
 }
 # A full last page can require one more request. Only an explicit Mosyle
 # end marker after a successful page can terminate a nonempty inventory.
 if ($nested -is [pscustomobject] -and !$nested.PSObject.Properties['devices'] -and
     $nested.PSObject.Properties['status'] -and !$Root.PSObject.Properties['devices']) {
  $innerStatus = ([string]$nested.status).Trim()
  if ($PreviouslyRead -gt 0 -and $statusText -eq 'OK' -and $innerStatus -eq 'DEVICES_NOTFOUND') {
   Write-RunLog "$context confirmed end of results after $PreviouslyRead devices (DEVICES_NOTFOUND)."
   return [pscustomobject]@{Items=@();Number=$Requested;RetryPageOne=$false}
  }
  $info = [string]$nested.info
  $hint = 'Unexpected Mosyle inventory status. Inventory stopped.'
  if ($innerStatus -eq 'DEVICES_NOTFOUND') { $hint = 'DEVICES_NOTFOUND before any data. Check inventory access.' }
  if ($info -match 'rate.limit|too many requests') { $hint = 'Mosyle rate limit reached.' }
  elseif ($info -match 'token|unauthorized|credential|permission|access denied') { $hint = 'Check Mosyle credentials and permissions.' }
  throw "$context missing device list. $shape. $hint"
 }
 $meta = $Root
 $layout = 'devices'
 if ($nested -is [pscustomobject] -and $nested.PSObject.Properties['devices']) {
  $rows = $nested.devices
  $meta = $nested
  $layout = 'response.devices'
 } elseif ($Root.PSObject.Properties['devices']) {
  $rows = $Root.devices
 } elseif ($nested -is [array] -and $statusText) {
  $rows = $nested
  $layout = 'response[]'
 } else {
  throw "$context missing device list. $shape"
 }
 if ($rows -isnot [array]) { throw "$context expected a device array. $shape" }
 $number = $Requested
 if ($null -ne $meta.page) {
  if ("$($meta.page)" -notmatch '^[0-9]{1,6}$') { throw "$context invalid page metadata. $shape" }
  $number = [int]$meta.page
  # Some Manager deployments return page 1 when page 0 is requested.
  if ($rows.Count -and $number -ne $Requested -and !($Requested -eq 0 -and $number -eq 1)) {
   throw "$context returned unexpected page $number. Inventory stopped."
  }
 }
 if ($rows.Count -and ($rows[0] -isnot [pscustomobject] -or
     (!$rows[0].PSObject.Properties['deviceudid'] -and !$rows[0].PSObject.Properties['serial_number']))) {
  throw "$context unexpected device format. $shape First row=$(Get-SafeKeys $rows[0])"
 }
 Write-RunLog "$context returned page $number, $layout count=$($rows.Count), status=$displayStatus."
 # rows may be a per-page count. Only explicit totals are used as stop signals.
 $sizeHint = 0
 if ("$($meta.page_size)" -match '^[1-9][0-9]{0,5}$') { $sizeHint = [int]$meta.page_size }
 $totalHint = 0
 foreach ($field in 'total_devices','total_rows','total_records','total') {
  if ("$($meta.$field)" -match '^[1-9][0-9]{0,8}$') { $totalHint = [int]$meta.$field; break }
 }
 return [pscustomobject]@{Items=$rows;Number=$number;RetryPageOne=$false;Size=$sizeHint;Total=$totalHint}
}

function TagSet($value){
 (($value -join ',') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique) -join ','
}
function Flag($value){
 switch("$value"){ 'true' {'true'}; '1' {'true'}; 'false' {'false'}; '0' {'false'} }
}

function ConvertFrom-MosyleDevice($Device,$Platform) {
    $attrs=@{}
    foreach ($field in 'deviceudid','serial_number','asset_tag','os','device_name','device_model','device_type','model_name','osversion','BuildVersion','status','ManagementStatus') {
        $attrs["Mosyle $field"]=([string]$Device.$field).Trim()
    }
    $attrs['Mosyle tags']=TagSet $Device.tags
    $attrs['Mosyle is_supervised']=Flag $Device.is_supervised
    $deleted=Flag $Device.is_deleted
    $attrs['Mosyle is_deleted']=$deleted
    $wifi=ConvertTo-SyncMac $Device.wifi_mac_address
    $wired=ConvertTo-SyncMac $Device.ethernet_mac_address
    if ($wifi) { $attrs['Mosyle wifi_mac_address']=$wifi }
    if ($wired) { $attrs['Mosyle ethernet_mac_address']=$wired.ToLowerInvariant() }
    $state=if ($Device.os -ne $Platform -or !$deleted) {'Review'} elseif ($deleted -eq 'true') {'Inactive'} else {'Active'}
    New-InventoryDevice Mosyle $Device.serial_number $Device.deviceudid $state $attrs @($wifi,$wired) $Device.device_name $Device.device_model $Device.os $Device.osversion $Device.asset_tag
}

function Get-MosyleInventory($Run,$Config) {
    $url='https://managerapi.mosyle.com/v2'
    foreach ($key in 'MosyleEmail','MosylePassword','MosyleAccessToken') {
        if ([string]::IsNullOrWhiteSpace($Config[$key])) { throw "Missing $key" }
    }
    $body=@{email=$Config.MosyleEmail;password=$Config.MosylePassword;accessToken=$Config.MosyleAccessToken}
    $login=Invoke-SyncRequest $Run "$url/login" POST @{} $body -Raw
    $token=($login.Headers['Authorization'] -join '') -replace '^Bearer\s+',''
    if (!$token) {throw 'No Mosyle authorization header.'}
    $rows=[Collections.Generic.List[object]]::new()
    $seen=@{}
    $counts=@{}
    foreach ($os in 'ios','mac') {
        $page=0
        $count=0
        $total=0
        $size=50
        for ($i=0; $i -lt 1000; $i++) {
            # Request full Manager v2 rows. All 17 fields are read from this response.
            $body=@{accessToken=$Config.MosyleAccessToken;options=@{os=$os;page=$page;page_size=50}}
            $response=Invoke-SyncRequest $Run "$url/listdevices" POST @{Authorization="Bearer $token"} $body -ReadOnly
            $batch=Get-MosylePage $response $os $page $count
            if ($batch.RetryPageOne) { $page=1; continue }
            if ($batch.Total) {
                if ($total -and $total -ne $batch.Total) {throw 'Changing Mosyle total.'}
                $total=$batch.Total
            }
            if (!$batch.Items.Count) { break }
            if (!$count -and $batch.Size) { $size=[Math]::Min(50,[int]$batch.Size) }
            foreach ($d in $batch.Items) {
                $row=ConvertFrom-MosyleDevice $d $os
                if ($row.SourceId) {
                    if ($seen[$row.SourceId]) {throw 'Repeated Mosyle ID.'}
                    $seen[$row.SourceId]=$true
                }
                $rows.Add($row)
            }
            $count+=$batch.Items.Count
            if (($total -and $count -ge $total) -or (!$total -and $batch.Items.Count -lt $size)) { break }
            $page=$batch.Number+1
        }
        if (!$count -or $i -ge 1000 -or ($total -and $count -ne $total)) {throw 'Incomplete Mosyle inventory.'}
        $counts["Mosyle-$os"]=$count
    }
    return @{Rows=$rows.ToArray();Counts=$counts;Complete=$true}
}
Export-ModuleMember -Function Get-MosyleInventory
