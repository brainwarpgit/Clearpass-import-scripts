#requires -Version 5.1
<#
Run with Windows PowerShell 5.1 or PowerShell 7. Store credentials in secrets.psd1 beside this script.
Use a dedicated Mosyle Manager account and a ClearPass API client with endpoint
read permission (plus create/update only for deployment). Trust the server CA.
Example: ./MosyletoClearpass.ps1 -Serial LKGJPXG6C6 -CreateMissing
Default is preview. -Apply permits updates. Every run logs to C:\bats\logs.
One log per weekday. Runs append on the same date. The next week starts a fresh file.
Device changes and skips are logged by default. Add -FullLog to include unchanged devices.
Add -ExportCsv for a timestamped device report. These reports and legacy logs expire after 7 days.
-CreateMissing creates Known endpoints. -MaxPatches caps total writes.
With -Apply, missing or explicitly deleted Mosyle devices become Unknown and are flagged deleted.
Review stale/absent records independently before relying on this for access.
#>
[CmdletBinding()]
param([string]$Serial,[switch]$Apply,[switch]$CreateMissing,[switch]$MacAttributesOnly,[switch]$ExportCsv,[switch]$FullLog,[switch]$PerAdapter,
 [ValidateRange(1,100000)][int]$MaxPatches=10,
 [string]$LogDirectory='C:\bats\logs',
 # Optional overrides for the values in secrets.psd1.
 [string]$ClearPassClientId     = '',
 [string]$ClearPassClientSecret = '',
 [string]$MosyleEmail           = '',
 [string]$MosylePassword        = '',
 [string]$MosyleAccessToken     = ''
)
$secretsPath = Join-Path $PSScriptRoot 'secrets.psd1'
if (Test-Path -LiteralPath $secretsPath -PathType Leaf) {
 try {
  $secrets = Import-PowerShellDataFile -LiteralPath $secretsPath -ErrorAction Stop
 } catch {
  throw 'Could not load secrets.psd1. Check its syntax and file permissions.'
 }
 if (!$ClearPassClientId) { $ClearPassClientId = $secrets.ClearPassClientId }
 if (!$ClearPassClientSecret) { $ClearPassClientSecret = $secrets.ClearPassClientSecret }
 if (!$MosyleEmail) { $MosyleEmail = $secrets.MosyleEmail }
 if (!$MosylePassword) { $MosylePassword = $secrets.MosylePassword }
 if (!$MosyleAccessToken) { $MosyleAccessToken = $secrets.MosyleAccessToken }
}
# Blank entries fall back to the process environment.
if (!$ClearPassClientId) { $ClearPassClientId = $env:CLEARPASS_CLIENT_ID }
if (!$ClearPassClientSecret) { $ClearPassClientSecret = $env:CLEARPASS_CLIENT_SECRET }
if (!$MosyleEmail) { $MosyleEmail = $env:MOSYLE_EMAIL }
if (!$MosylePassword) { $MosylePassword = $env:MOSYLE_PASSWORD }
if (!$MosyleAccessToken) { $MosyleAccessToken = $env:MOSYLE_ACCESS_TOKEN }
$ErrorActionPreference='Stop'
# v19: Retry only the read-only ClearPass scan before any changes.
# By default maintain one Known endpoint per Mosyle serial. Keep each
# valid reported interface address as an attribute of the selected endpoint.
# -PerAdapter restores v17 behavior. -MacAttributesOnly remains repair-only.
# A verified extra Known endpoint owned only by Mosyle becomes Unknown and
# receives the MAC retirement marker. Neither device nor endpoint is deleted.
# Reusing it later as primary clears the retirement marker in the same PATCH.
$singleRecord = !$PerAdapter -and !$MacAttributesOnly
# A verified, non-deleted Mosyle inventory record maps to ClearPass Known.
# This includes pending and unenrolled devices, independent of OS or last check-in.
# Preserve Disabled and unresolved identities. MAC-only repair never writes status.
# A unique MAC can populate an endpoint that has no serial, using its existing ID.
# Without a usable Mosyle MAC, update only a unique non-retired serial match.
# Keep all existing MAC fields and never create or retire adapters on that basis.
# -MacAttributesOnly limits a run to the two Mosyle MAC fields on existing
# active, identity-checked endpoints. It cannot create, retire or move an endpoint.
# Normal sync also maintains both fields. Never infer one interface from another.
# Copy Mosyle osversion and device_model for ClearPass role mapping.
# OSMajorCheck previews the proposed major version policy only. It does not grant access.
# A missing source field does not erase an existing endpoint attribute.
# Mark confirmed missing/deleted Mosyle endpoints Unknown without deleting the endpoint.
# Match on Mosyle serial_number or Serial Number. Protect conflicting identities.
# With -PerAdapter, -CreateMissing includes second interfaces. A retired adapter
# keeps its own MAC. Set Mosyle MAC retired=true after verifying active addresses.
# Also set Unknown unless another manager shares the endpoint. A returning
# adapter clears its marker. Do not add the marker to every active device.
# Only a missing/deleted device gets Mosyle is_deleted=true.
$cp='https://clearpass.dcchoctaws.net/api'
$mo='https://managerapi.mosyle.com/v2'
function Write-RunLog {
 param([string]$Text,[string]$Level='INFO',[switch]$Reset,[datetime]$When=(Get-Date))
 $stamp = $When.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
 $line = '{0} [{1}] {2}' -f $stamp,$Level,$Text
 if ($Reset) { Set-Content -LiteralPath $logFile -Value $line -Encoding UTF8 }
 else { Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8 }
 Write-Host $line
}

function Remove-ExpiredMosyleLogs {
 $cutoff = [DateTime]::UtcNow.AddDays(-7)
 $removed = 0
 # Never recurse or use a wildcard deletion in the shared logs directory.
 foreach ($entry in (Get-ChildItem -LiteralPath $LogDirectory -File -Filter 'Mosyle-*')) {
  if ($entry.Name -notmatch '^Mosyle-[0-9]{8}-[0-9]{6}(-[0-9]{3})?\.(log|csv)$') { continue }
  if ($entry.LastWriteTimeUtc -ge $cutoff) { continue }
  if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
  try {
   Remove-Item -LiteralPath $entry.FullName -ErrorAction Stop
   $removed++
  } catch {
   Write-RunLog "Could not remove expired file $($entry.Name)." 'WARN'
  }
 }
 if ($removed) { Write-RunLog "Removed $removed Mosyle log/report file(s) older than 7 days." }
}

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

function RequestJson($Url,$Body,$Headers=@{},$Method='POST'){
 $argsMap=@{Uri=$Url;Method=$Method;Headers=$Headers;TimeoutSec=90;MaximumRedirection=0}
 if($null -ne $Body){
  $argsMap.ContentType='application/json; charset=utf-8'
  $json=ConvertTo-Json -InputObject $Body -Depth 10 -Compress
  $argsMap.Body=[Text.Encoding]::UTF8.GetBytes($json)
 }
 Invoke-WebRequest -UseBasicParsing @argsMap
}
function ReadJson($Url,$Body,$Headers=@{},$Method='POST'){
 $response=RequestJson $Url $Body $Headers $Method
 try {
  $content = $response.Content
  if ($content -is [byte[]]) { $content = [Text.Encoding]::UTF8.GetString($content) }
  $content | ConvertFrom-Json -ErrorAction Stop
 } catch {
  throw 'Unexpected API content. Could not parse JSON.'
 }
}
function MacKey($value){
 $v=("$value".Trim() -replace '[:.-]','').ToUpperInvariant()
 if($v -match '^[0-9A-F][02468ACE][0-9A-F]{10}$' -and $v -notin '000000000000','020000000000'){
  $v -replace '(..)(?=.)','$1:'
 }
}
function TagSet($value){
 (($value -join ',') -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique) -join ','
}
function Flag($value){
 switch("$value"){ 'true' {'true'}; '1' {'true'}; 'false' {'false'}; '0' {'false'} }
}
function SerialKey($value) {
 $v = ([string]$value).Trim().ToUpperInvariant()
 if ($v -in @('','UNKNOWN','NONE','N/A','NA','NULL','NOT AVAILABLE','NOT SPECIFIED','DEFAULT STRING','TO BE FILLED BY O.E.M.') -or $v -match '^0+$') { return '' }
 return $v
}
function Get-OSMajorCheck($Device) {
 if ($null -eq $Device) { return '' }
 $ver = ([string]$Device.osversion).Trim()
 if (!$ver) { return 'MissingVersion' }
 $model = ([string]$Device.device_model).Trim()
 if (!$model) { return 'MissingModel' }
 if ($model -like '*iPad*') {
  if ($ver -match '^(18|26|27)([.][0-9]+){0,2}$') { return 'AllowedMajor' }
 } elseif ($model -like '*Mac*') {
  if ($ver -match '^(15|26|27)([.][0-9]+){0,2}$') { return 'AllowedMajor' }
 } else { return 'OtherModel' }
 return 'OutsideList'
}
function Get-InterfaceFields($Record,$SerialNumber,$Inventory) {
 # Keep the original interface identities separate, even when the same address
 # occurs on both interfaces. Do not grant a shared adapter to another serial.
 $values = @{}
 $review = @()
 foreach ($field in 'wifi_mac_address','ethernet_mac_address') {
  $addr = MacKey $Record.$field
  if (!$addr) {
   if (([string]$Record.$field).Trim()) { $review += "$field invalid" }
   continue
  }
  if ($shared[$addr]) { $review += "$field shared"; continue }
  if ($Inventory.Macs.ContainsKey($addr)) {
   $owner = $Inventory.Macs[$addr]
   $check = Test-SerialIdentity $owner $Record $SerialNumber
   if ($singleRecord -and $check -eq 'ReviewUnverifiedMAC' -and
       !(Test-BlankSerialLink $owner $Record $SerialNumber $addr)) { $check = 'IdentityConflict' }
   if ($check -in 'IdentityConflict','Disabled') {
    $review += "$field conflict"; continue
   }
  }
  # Match the old extension's colon-delimited Wi-Fi and Ethernet formats.
  if ($field -eq 'ethernet_mac_address') { $addr = $addr.ToLowerInvariant() }
  $values["Mosyle $field"] = $addr
 }
 return [pscustomobject]@{Values=$values;Review=($review -join ', ')}
}
function Format-DeviceLogValue($Value) {
 # A device name or serial must not be able to add log entries or delimiters.
 $clean = ([string]$Value -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}|]+',' ').Trim()
 if (!$clean) { return '-' }
 if ($clean.Length -gt 150) { return $clean.Substring(0,150) + '...' }
 return $clean
}

function Write-DeviceLog($Row,$DisplayName,$OldVersion) {
 # Success labels are only used after the existing readback checks pass.
 $action = $Row.Action
 if (!$FullLog -and !$Serial -and !$Row.MACReview -and $action -in 'Unchanged','AlreadyInactive') { return }
 $level = 'INFO'
 $reason = $Row.InactiveReason
 $label = switch ($action) {
  'VerifiedUpdate'      { 'UPDATED' }
  'VerifiedCreate'      { 'CREATED' }
  'VerifiedMarkUnknown' { if ($Row.CurrentStatus -eq 'Unknown') { 'UPDATED' } else { 'MARKED UNKNOWN' } }
  'WouldUpdate'         { 'DRY RUN | WOULD UPDATE' }
  'WouldCreate'         { 'DRY RUN | WOULD CREATE' }
  'WouldMarkUnknown'    { if ($Row.CurrentStatus -eq 'Unknown') { 'DRY RUN | WOULD UPDATE' } else { 'DRY RUN | WOULD MARK UNKNOWN' } }
  'Unchanged'           { 'UNCHANGED' }
  'AlreadyInactive'     { 'ALREADY INACTIVE' }
  default {
   $reason = $action
   if ($action -notin 'Missing','InactiveMissing','Disabled','SkipInactive') { $level = 'WARN' }
   'SKIPPED'
  }
 }
 $parts = @(
  $label
  "Serial=$(Format-DeviceLogValue $Row.Serial)"
  "Name=$(Format-DeviceLogValue $DisplayName)"
  "EndpointID=$(Format-DeviceLogValue $Row.EndpointID)"
 )
 $isChange = $action -match '^(Verified|Would)'
 $address = $Row.MAC
 if (!$address) { $address = $Row.MosyleMACs }
 if ($isChange -and $Row.CurrentMAC -and $Row.ProposedMAC -and $Row.CurrentMAC -ne $Row.ProposedMAC) {
  $address = "$($Row.CurrentMAC) -> $($Row.ProposedMAC)"
 }
 $parts += "MAC=$(Format-DeviceLogValue $address)"
 $statusText = $Row.CurrentStatus
 if ($isChange -and $Row.ProposedStatus) {
  $statusText = $Row.ProposedStatus
  if ($Row.CurrentStatus -and $Row.CurrentStatus -ne $Row.ProposedStatus) {
   $statusText = "$($Row.CurrentStatus) -> $($Row.ProposedStatus)"
  }
 }
 if ($statusText) { $parts += "Status=$(Format-DeviceLogValue $statusText)" }
 if ($Row.Fields) {
  if ($isChange) { $parts += "Fields=$($Row.Fields)" }
  else { $parts += "PendingFields=$($Row.Fields)" }
 }
 if ($isChange -and $Row.Fields -match '(^|, )Mosyle osversion(,|$)' -and $Row.MosyleOSVersion) {
  $versionText = Format-DeviceLogValue $Row.MosyleOSVersion
  if ($OldVersion) { $versionText = "$(Format-DeviceLogValue $OldVersion) -> $versionText" }
  $parts += "OSVersion=$versionText"
 }
 if ($reason) { $parts += "Reason=$reason" }
 if ($Row.MatchSource) { $parts += "Match=$($Row.MatchSource)" }
 if ($Row.MACReview) {
  $level = 'WARN'
  $parts += "MACReview=$($Row.MACReview)"
 }
 Write-RunLog -Text ($parts -join ' | ') -Level $level
}

function Report($Action,$Fields='') {
 $osRecord = $null
 if ($sn -and $devices.ContainsKey($sn) -and !$duplicateSerials[$sn]) {
  $osRecord = $devices[$sn].Device
 }
 $row = [pscustomobject]@{
  Serial = $sn
  MAC = $mac
  Action = $Action
  Fields = $Fields
  EndpointID = $endpointId
  MosyleMACs = ($mosyleMacs -join ', ')
  MosyleWiFiMAC = MacKey $osRecord.wifi_mac_address
  MosyleEthernetMAC = "$(MacKey $osRecord.ethernet_mac_address)".ToLowerInvariant()
  MACReview = $interfaceReview
  MatchSource = $matchSource
  CurrentMAC = $currentMAC
  ProposedMAC = $proposedMAC
  CurrentStatus = $currentStatus
  ProposedStatus = $proposedStatus
  MosyleEnrollmentStatus = ([string]$osRecord.status).Trim()
  InactiveReason = $inactiveReason
  MosyleDeviceModel = ([string]$osRecord.device_model).Trim()
  MosyleOSVersion = ([string]$osRecord.osversion).Trim()
  OSMajorCheck = Get-OSMajorCheck $osRecord
 }
 $report.Add($row)
 Write-DeviceLog $row $logDeviceName $logOldVersion
}
function Invoke-ClearPassInventoryGet {
 param([string]$Uri,[string]$Label,[switch]$Detail)
 # A retry must never advance the offset, skip a row, or repeat a write.
 # Log only the controlled label, not the server response, URL or credentials.
 $delays = @(5,10,20)
 $maxAttempts = $delays.Count + 1
 for ($tryNumber = 1; $tryNumber -le $maxAttempts; $tryNumber++) {
  try {
   if ($Detail) { $result = ReadJson $Uri $null $h GET }
   else { $result = RequestJson $Uri $null $h GET }
  } catch {
   $statusCode = [int]$_.Exception.Response.StatusCode
   if (!$statusCode) {
    Write-RunLog "ClearPass inventory GET failed. $Label attempt=$tryNumber/$maxAttempts." 'WARN'
    throw
   }
   if ($statusCode -notin 500,502,503,504 -or $tryNumber -ge $maxAttempts) {
    throw "ClearPass inventory: GET $Label HTTP $statusCode on attempt $tryNumber/$maxAttempts."
   }
   $delaySeconds = $delays[$tryNumber - 1]
   Write-RunLog "ClearPass inventory GET $Label HTTP $statusCode on attempt $tryNumber/$maxAttempts. Retrying the same request in $delaySeconds seconds." 'WARN'
   Start-Sleep -Seconds $delaySeconds
   continue
  }
  if ($tryNumber -gt 1) { Write-RunLog "ClearPass inventory GET recovered. $Label attempt=$tryNumber/$maxAttempts." }
  return $result
 }
 throw "ClearPass inventory: GET $Label did not complete."
}
function Get-EndpointPage($PageOffset,$Limit) {
 $uri = "$cp/endpoint?filter=%7B%7D&sort=%2Bid&offset=$PageOffset&limit=$Limit&calculate_count=false"
 # Preserve bare arrays including an empty or single-item page on Windows PS 5.1.
 $response = Invoke-ClearPassInventoryGet -Uri $uri -Label "endpoint list offset=$PageOffset limit=$Limit"
 $text = $response.Content
 if ($text -is [byte[]]) { $text = [Text.Encoding]::UTF8.GetString($text) }
 try {
  $container = ConvertFrom-Json -InputObject ('{"data":' + $text + '}') -ErrorAction Stop
 } catch { throw "ClearPass inventory: invalid JSON at offset $PageOffset." }
 $root = $container.data
 $hasNext = $false
 if ($root -is [array]) {
  $entries = $root
 } else {
  if (!$root -or $root.error -or $root.errors -or "$($root.status)" -match '^[45][0-9][0-9]$') {
   throw "ClearPass inventory: failed page at offset $PageOffset."
  }
  $hasNext = [bool]$root._links.next.href
  if ($root._embedded -and $root._embedded.PSObject.Properties['items']) { $entries = $root._embedded.items }
  elseif ($root.PSObject.Properties['items']) { $entries = $root.items }
  elseif ($root._embedded -and $root._embedded.PSObject.Properties['endpoints']) { $entries = $root._embedded.endpoints }
  else { throw "ClearPass inventory: no collection at offset $PageOffset. Keys=$(Get-SafeKeys $root)" }
 }
 if ($entries -isnot [array] -or ($hasNext -and !$entries.Count)) {
  throw "ClearPass inventory: invalid collection at offset $PageOffset."
 }
 return [pscustomobject]@{Entries=$entries;HasNext=$hasNext}
}
function Get-EndpointById($Id,$InventoryOffset=$null) {
 if ("$Id" -notmatch '^[1-9][0-9]*$') { throw 'ClearPass inventory: invalid endpoint ID.' }
 if ($null -ne $InventoryOffset) {
  $result = Invoke-ClearPassInventoryGet -Uri "$cp/endpoint/$Id" -Label "endpoint detail EndpointID=$Id offset=$InventoryOffset" -Detail
 } else {
  $result = ReadJson "$cp/endpoint/$Id" $null $h GET
 }
 if (!$result -or "$($result.id)" -ne "$Id") { throw 'ClearPass inventory: unexpected endpoint ID on recheck.' }
 return $result
}
function Get-SerialIndex {
 # Read the full list first. Store only candidates and potential MAC conflicts.
 $inactive = [Collections.Generic.List[object]]::new()
 $bySerial = @{}
 $byMac = @{}
 $ids = @{}
 $limit = 100
 $offset = 0
 $withAttrs = 0
 $visibleMacRecords = 0
 do {
  $block = Get-EndpointPage $offset $limit
  foreach ($item in $block.Entries) {
   $idKey = [string]$item.id
   if ($idKey -notmatch '^[1-9][0-9]*$' -or $ids.ContainsKey($idKey)) {
    throw "ClearPass inventory: missing or repeated endpoint ID at offset $offset."
   }
   $ids[$idKey] = $true
   $itemMac = MacKey $item.mac_address
   $isRelevantMac = $itemMac -and $macOwners.ContainsKey($itemMac)
   $record = $item
   # A detail lookup by current MAC cannot prove we saw serials for old MACs.
   # Require real serial data in the bulk response before trusting the index.
   if ($item.attributes.'Mosyle serial_number' -or $item.attributes.'Serial Number') { $withAttrs++ }
   if ($isRelevantMac -and $null -eq $item.attributes) {
    $record = Get-EndpointById $idKey $offset
    if ((MacKey $record.mac_address) -ne $itemMac) { throw 'ClearPass inventory: MAC changed during scan.' }
   }
   if ($isRelevantMac) {
    if ($item.PSObject.Properties['attributes']) { $visibleMacRecords++ }
    if ($byMac.ContainsKey($itemMac)) { throw 'ClearPass inventory: duplicate endpoint MAC. Check the repository.' }
    $byMac[$itemMac] = $record
   }
   $stored = SerialKey $record.attributes.'Mosyle serial_number'
   $native = SerialKey $record.attributes.'Serial Number'
   # A generic serial alone does not establish that this endpoint is managed by Mosyle.
   if ($stored -and $record.attributes.'Mosyle os' -in 'ios','mac' -and
       (!$devices.ContainsKey($stored) -or (Flag $devices[$stored].Device.is_deleted) -eq 'true')) {
    $inactive.Add($record)
   }
   foreach ($key in @($stored,$native)) {
    if (!$key -or !$devices.ContainsKey($key)) { continue }
    if (!$bySerial.ContainsKey($key)) { $bySerial[$key] = @{} }
    # Deduplicate cases where both serial attributes agree.
    $bySerial[$key][$idKey] = $record
   }
  }
  $offset += $block.Entries.Count
  if ($offset -and $offset % 2000 -eq 0) { Write-RunLog "Read $offset ClearPass endpoints." }
  if ($offset -gt 2000000) { throw 'ClearPass inventory: page limit exceeded.' }
 } while ($block.HasNext -or $block.Entries.Count -ge $limit)
 if (!$offset -or (!$withAttrs -and !$visibleMacRecords)) { throw 'ClearPass inventory: no visible serial attributes in the endpoint list. No changes made. Check API read permissions.' }
 Write-RunLog "Read $offset ClearPass endpoints. $($bySerial.Count) serials match Mosyle inventory."
 if (!$withAttrs) { Write-RunLog 'No serial values in the list. Only confirmed, existing MAC matches can be filled. Creation disabled.' 'WARN' }
 return [pscustomobject]@{Serials=$bySerial;Macs=$byMac;Inactive=$inactive;CanCreate=($withAttrs -gt 0)}
}
function Get-EndpointAddress($Endpoint) {
 # A serial-only update can preserve even a blank or nonstandard ClearPass MAC.
 # Compare it before and after the PATCH without treating it as a reported adapter.
 $address = MacKey $Endpoint.mac_address
 if ($address) { return $address }
 return [string]$Endpoint.mac_address
}
function Test-OtherSerialConflict($Endpoint,$Expected) {
 foreach ($key in 'Google Serial Number','Action1 Serial Number','Action1SerialNumber') {
  $other = SerialKey $Endpoint.attributes.$key
  if ($other -and $other -ne $Expected) { return $true }
 }
 return $false
}
function Test-SerialIdentity($Endpoint,$Device,$Expected,[switch]$SerialOnly) {
 $attrs = $Endpoint.attributes
 $native = SerialKey $attrs.'Serial Number'
 $stored = SerialKey $attrs.'Mosyle serial_number'
 $oldId = ([string]$attrs.'Mosyle deviceudid').Trim()
 if ($Endpoint.status -eq 'Disabled') { return 'Disabled' }
 if (($native -and $native -ne $Expected) -or ($stored -and $stored -ne $Expected) -or
     ($oldId -and $oldId -ne ([string]$Device.deviceudid).Trim())) { return 'IdentityConflict' }
 if (!$native -and !$stored) { return 'ReviewUnverifiedMAC' }
 if ($SerialOnly) {
  # No current adapter can establish that a retired MAC is back in service.
  if ($null -ne $attrs.'Mosyle MAC retired' -and (Flag $attrs.'Mosyle MAC retired') -ne 'false') { return 'ReviewRetiredMAC' }
  $address = MacKey $Endpoint.mac_address
  if (($address -and $macOwners.ContainsKey($address)) -or (Test-OtherSerialConflict $Endpoint $Expected)) { return 'IdentityConflict' }
 }
 return 'Match'
}
function Test-BlankSerialLink($Endpoint,$Device,$Expected,$Address) {
 # Called both for the comparison and for the fresh pre-write GET.
 if ($MacAttributesOnly -or !$Address -or $shared[$Address] -or $duplicateSerials[$Expected] -or
     $macOwners[$Address] -ne $Expected -or (MacKey $Endpoint.mac_address) -ne $Address -or
     $Endpoint.status -notin 'Known','Unknown' -or
     (Flag $Device.is_deleted) -ne 'false' -or (SerialKey $Device.serial_number) -ne $Expected) { return $false }
 if ((Test-SerialIdentity $Endpoint $Device $Expected) -ne 'ReviewUnverifiedMAC') { return $false }
 # Avoid adopting another system's identified endpoint under a different serial.
 return !(Test-OtherSerialConflict $Endpoint $Expected)
}
function Test-OtherManager($Record) {
 # The same ClearPass endpoint can still be in use by a different integration.
 foreach ($property in $Record.attributes.PSObject.Properties) {
  if ($property.Name -match '^(Action1|Google)' -and ([string]$property.Value).Trim()) { return $true }
 }
 return ([string]$Record.attributes.Source -match '(?i)Action1|Google|ChromeOS')
}
function Select-PrimaryJob($Jobs,$Device,$Expected,$Records) {
 # Preserve a Known, serial-matched current address before considering other
 # addresses. Within each rank Wi-Fi comes first, then Ethernet. Never move a MAC.
 $best = $null
 $rank = 100
 $unsafe = $false
 foreach ($row in $Records) {
  if ((Test-SerialIdentity $row $Device $Expected) -ne 'Match') { $unsafe = $true }
 }
 foreach ($candidate in $Jobs) {
  $addr = $candidate.Address
  if ($shared[$addr] -or $macOwners[$addr] -ne $Expected) { continue }
  $row = $candidate.Record
  if ($null -eq $row) {
   $score = 6
  } else {
   if ($row.status -notin 'Known','Unknown' -or (MacKey $row.mac_address) -ne $addr) { continue }
   $identity = Test-SerialIdentity $row $Device $Expected
   if ($identity -eq 'Match') {
    $retired = (Flag $row.attributes.'Mosyle MAC retired') -eq 'true'
    $inactive = (Flag $row.attributes.'Mosyle is_deleted') -eq 'true'
    $owned = ((SerialKey $row.attributes.'Mosyle serial_number') -eq $Expected -and
              ([string]$row.attributes.'Mosyle deviceudid').Trim() -eq ([string]$Device.deviceudid).Trim())
    if ($row.status -eq 'Known' -and !$retired -and !$inactive) {
     $score = if ($owned) { 0 } else { 1 }
    } elseif (!$retired -and !$inactive) { $score = 2 }
    else { $score = 3 }
   } elseif (Test-BlankSerialLink $row $Device $Expected $addr) {
    $score = if ($row.status -eq 'Known') { 4 } else { 5 }
   } else { continue }
  }
  if ($score -lt $rank) { $rank = $score; $best = $candidate }
 }
 # A serial in conflict or disabled on a different row must not be used to
 # authorize a second interface. Continue maintaining an existing Known match.
 if ($unsafe -and $rank -gt 1) { return $null }
 return $best
}
function Get-AdapterDecision($Record,$Device,$Expected,$Addresses,$Primary='') {
 # Absence of an interface in a partial record does not establish removal.
 if ($MacAttributesOnly) { return 'ReviewMACMismatch' }
 if ($unresolvedIdentity) { return 'ReviewIncompleteInventory' }
 $address = MacKey $Record.mac_address
 if (!$address) { return 'InvalidEndpointMAC' }
 $extra = $singleRecord -and $address -in $Addresses -and $address -ne $Primary
 if (!$extra -and $macOwners.ContainsKey($address)) { return 'OldMACInUse' }
 $check = Test-SerialIdentity $Record $Device $Expected
 if ($check -ne 'Match') { return $check }
 $attrs = $Record.attributes
 if ((SerialKey $attrs.'Mosyle serial_number') -ne $Expected -or
     ([string]$attrs.'Mosyle deviceudid').Trim() -ne ([string]$Device.deviceudid).Trim() -or
     ($attrs.'Mosyle os' -and $attrs.'Mosyle os' -ne $Device.os) -or
     (Flag $Device.is_deleted) -ne 'false' -or $Record.status -notin 'Known','Unknown') { return 'ReviewAdapterIdentity' }
 if ($interfaceReview -or !$Addresses.Count) { return 'ReviewMACMismatch' }
 if ($extra) {
  # For a second current adapter, require the exact same Mosyle device
  # identity and two distinct, uncontested, explicitly reported addresses.
  if (!$Primary -or $Primary -notin $Addresses -or $Addresses.Count -ne 2 -or
      (Flag $attrs.'Mosyle is_deleted') -ne 'false' -or $attrs.'Mosyle os' -ne $Device.os -or
      $Device.wifi_mac_address -isnot [string] -or $Device.ethernet_mac_address -isnot [string]) {
   return 'ReviewAdapterIdentity'
  }
  foreach ($addr in $Addresses) {
   if ($shared[$addr] -or $macOwners[$addr] -ne $Expected) { return 'SharedMAC' }
  }
  if (Test-OtherManager $Record) { return 'OtherManager' }
  return 'ExtraCurrentAdapter'
 }
 $mapped = $false
 $empty = $false
 foreach ($field in 'wifi_mac_address','ethernet_mac_address') {
  $prior = MacKey $attrs."Mosyle $field"
  $value = $Device.$field
  $now = MacKey $value
  if ($null -ne $value -and $value -isnot [string]) { return 'ReviewMACMismatch' }
  if ($now -and ($shared[$now] -or $macOwners[$now] -ne $Expected)) { return 'SharedMAC' }
  if ($prior -ne $address) { continue }
  $mapped = $true
  if (!$Device.PSObject.Properties[$field]) { return 'ReviewMACMismatch' }
  if (!$now) {
   # Only an explicit empty value with another usable adapter qualifies.
   if (([string]$value).Length -ne 0) { return 'ReviewMACMismatch' }
   $empty = $true
  }
 }
 if ($empty) { return 'AdapterRemoved' }
 # A complete pair of distinct addresses can also displace a legacy MAC
 # whose endpoint lacks the two Mosyle interface attributes.
 if ($mapped -or $Addresses.Count -eq 2) { return 'AdapterReplaced' }
 return 'ReviewMACMismatch'
}
function Test-ActiveAdapters($Ready,$Addresses,$Device,$Expected) {
 foreach ($addr in $Addresses) {
  if (!$Ready.ContainsKey($addr)) { return $false }
  if (!$Apply) { continue }
  $active = Get-EndpointById $Ready[$addr]
  if ((MacKey $active.mac_address) -ne $addr -or $active.status -ne 'Known' -or
      (Test-SerialIdentity $active $Device $Expected) -ne 'Match' -or
      (SerialKey $active.attributes.'Mosyle serial_number') -ne $Expected -or
      ([string]$active.attributes.'Mosyle deviceudid').Trim() -ne ([string]$Device.deviceudid).Trim() -or
      (Flag $active.attributes.'Mosyle MAC retired') -eq 'true' -or
      (Flag $active.attributes.'Mosyle is_deleted') -ne 'false') { return $false }
  # Check both physical MAC attributes again before withdrawing a sibling.
  if ($singleRecord -and (Get-Differences $active.attributes $interfaces.Values).Count) { return $false }
 }
 return $true
}
function Get-InactiveDecision($Record) {
 # Only Mosyle-owned records in the two OS families scanned by this script qualify.
 $attr = $Record.attributes
 $stored = SerialKey $attr.'Mosyle serial_number'
 $native = SerialKey $attr.'Serial Number'
 $uid = ([string]$attr.'Mosyle deviceudid').Trim()
 $platform = ([string]$attr.'Mosyle os').Trim()
 $address = MacKey $Record.mac_address
 if ($Record.status -eq 'Disabled') { return 'Disabled' }
 if (!$stored -or !$uid -or !$address -or $platform -notin 'ios','mac' -or
     $Record.status -notin 'Known','Unknown') { return 'ReviewInactiveIdentity' }
 if (($native -and $native -ne $stored) -or $duplicateSerials[$stored] -or $shared[$address]) { return 'IdentityConflict' }
 if ($macOwners.ContainsKey($address) -and $macOwners[$address] -ne $stored) { return 'IdentityConflict' }
 if ($devices.ContainsKey($stored)) {
  $sourceDevice = $devices[$stored].Device
  if ((Flag $sourceDevice.is_deleted) -ne 'true' -or
      ([string]$sourceDevice.deviceudid).Trim() -ne $uid -or
      ([string]$sourceDevice.os).Trim() -ne $platform) { return 'IdentityConflict' }
  return 'DeletedInMosyle'
 }
 # A partial or ambiguous inventory must never be evidence for absence.
 if ($unresolvedIdentity) { return 'ReviewIncompleteInventory' }
 if ($presentSerials[$stored] -or $presentUids[$uid] -or $macOwners.ContainsKey($address)) { return 'IdentityConflict' }
 return 'MissingFromMosyle'
}
function Get-InactivePatch($Record) {
 $delta = @{}
 if ((Flag $Record.attributes.'Mosyle is_deleted') -ne 'true') {
  $delta.attributes = @{'Mosyle is_deleted'='true'}
 }
 if ($Record.status -ne 'Unknown' -and !(Test-OtherManager $Record)) { $delta.status = 'Unknown' }
 return $delta
}
function Get-Differences($Attrs,$Wanted) {
 $changed = @{}
 # Only normal, current MACs get here with the is_deleted field in Wanted.
 # Clearing the marker at reactivation is part of the same verified PATCH.
 if ($Wanted.ContainsKey('Mosyle is_deleted') -and $Wanted['Mosyle is_deleted'] -eq 'false' -and
     $null -ne $Attrs.'Mosyle MAC retired' -and (Flag $Attrs.'Mosyle MAC retired') -ne 'false') {
  $changed['Mosyle MAC retired']='false'
 }
 foreach ($name in $Wanted.Keys) {
  $old = $Attrs.$name
  if ($name -in 'Mosyle wifi_mac_address','Mosyle ethernet_mac_address') {
   if ((MacKey $old) -ne (MacKey $Wanted[$name])) { $changed[$name] = $Wanted[$name] }
   continue
  }
  if ($name -eq 'Mosyle tags') { $old = TagSet $old }
  if ($name -like 'Mosyle is_*') { $old = Flag $old }
  if ($name -eq 'Mosyle serial_number' -and (SerialKey $old) -eq (SerialKey $Wanted[$name])) { continue }
  if ("$old".Trim() -cne $Wanted[$name]) { $changed[$name] = $Wanted[$name] }
 }
 return $changed
}
function Test-MacAvailable($Address) {
 $url = "$cp/endpoint/mac-address/$([uri]::EscapeDataString($Address))"
 try {
  $existing = ReadJson $url $null $h GET
  if (!$existing.id -or (MacKey $existing.mac_address) -ne $Address) { throw 'Unexpected endpoint response for MAC preflight.' }
  return $false
 } catch {
  if ([int]$_.Exception.Response.StatusCode -eq 404) { return $true }
  throw
 }
}
$null = New-Item -Path $LogDirectory -ItemType Directory -Force
$logReady = $false
$logDeviceName = ''
$logOldVersion = ''
$processingEndpoint = $false
$report=[Collections.Generic.List[object]]::new()
$desktopPS = $PSVersionTable.PSEdition -eq 'Desktop'
if ($desktopPS) { $priorTls = [Net.ServicePointManager]::SecurityProtocol }
$mode = if ($Apply) { 'APPLY' } else { 'DRY RUN' }
$stage = 'startup'
$lock = $null
$completed = $false
$writes = 0
try {
 # Claim the lock before touching a shared log. A blocked run cannot reset it.
 $stage = 'obtaining the run lock'
 $lock=[IO.File]::Open("$PSScriptRoot/MosyleSync.lock",'OpenOrCreate','ReadWrite','None')
 $stage = 'opening the weekday log'
 $runStarted = Get-Date
 $runDay = $runStarted.ToString('yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture)
 # DayOfWeek is the English .NET enum even on a non-English server.
 $logFile = Join-Path $LogDirectory ("Mosyle-to-Clearpass-" + $runStarted.DayOfWeek.ToString() + ".log")
 $resetLog = $true
 if (Test-Path -LiteralPath $logFile) {
  $entry = Get-Item -LiteralPath $logFile -Force
  if ($entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
   throw 'The weekday log path must be a regular file.'
  }
  # The first line records the run date even if a late sync finished after midnight.
  $firstLine = [string](Get-Content -LiteralPath $logFile -TotalCount 1 -Encoding UTF8)
  $resetLog = !$firstLine.StartsWith($runDay + ' ',[StringComparison]::Ordinal)
 }
 Write-RunLog -When $runStarted -Reset:$resetLog -Text "Mosyle v19 | Starting $mode. SingleRecord=$singleRecord. FullLog=$([bool]$FullLog) CreateMissing=$([bool]$CreateMissing) MacAttributesOnly=$([bool]$MacAttributesOnly) MaxPatches=$MaxPatches. Script=$PSCommandPath Log=$logFile"
 $logReady = $true
 if ($MacAttributesOnly -and $CreateMissing) { throw 'MacAttributesOnly cannot be combined with CreateMissing.' }
 $stage = 'seven-day log cleanup'
 Remove-ExpiredMosyleLogs
 $stage = 'checking credentials'
 if ($desktopPS) { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 }
 $missing = foreach ($name in 'MosyleEmail','MosylePassword','MosyleAccessToken','ClearPassClientId','ClearPassClientSecret') {
  if ([string]::IsNullOrWhiteSpace((Get-Variable -Name $name -ValueOnly))) { $name }
 }
 if ($missing) { throw "Missing credentials: $($missing -join ', '). Check secrets.psd1 or the environment variables." }
 $stage = 'Mosyle login'
 $login=RequestJson "$mo/login" @{email=$MosyleEmail;password=$MosylePassword;accessToken=$MosyleAccessToken}
 $jwt=($login.Headers['Authorization'] -join '') -replace '^Bearer\s+',''
 if(!$jwt){throw 'No Mosyle authorization header'}
 $devices=@{}
 $presentSerials=@{}
 $presentUids=@{}
 $inactiveReason=''
 $interfaceReview=''
 $unresolvedIdentity=$false
 $macOwners=@{}
 $duplicateSerials=@{}
 $currentStatus=''; $proposedStatus=''
 $currentMAC=''; $proposedMAC=''; $matchSource=''; $endpointId=''
 $mosyleMacs=@()
 $shared=@{}
 $seen=@{}
 foreach($os in 'ios','mac'){
  $count=0
  $page = 0
  $pageSize = 50
  $expectedSize = $pageSize
  $received = 0
  $total = 0
  for ($attempt=0; $attempt -lt 1000; $attempt++) {
   $stage = "Mosyle $os inventory page $page"
   $r=ReadJson "$mo/listdevices" @{accessToken=$MosyleAccessToken;options=@{os=$os;page=$page;page_size=$pageSize}} @{Authorization="Bearer $jwt"}
   $batch = Get-MosylePage -Root $r -Platform $os -Requested $page -PreviouslyRead $received
   if ($batch.RetryPageOne) {
    Write-RunLog "Mosyle rejected page 0 for $os. Trying page 1." 'WARN'
    $page=1
    continue
   }
   if ($batch.Total) {
    if ($total -and $total -ne $batch.Total) { throw "Incomplete $os inventory: total changed during pagination." }
    $total = $batch.Total
   }
   if (!$batch.Items.Count) { break }
   # Infer capacity once per platform. A smaller count on a later page
   # must not redefine the page size. Count raw records before filtering.
   if (!$received -and $batch.Size) { $expectedSize = [Math]::Min($pageSize,[int]$batch.Size) }
   $expectedSize = [Math]::Max($expectedSize,$batch.Items.Count)
   $received += $batch.Items.Count
   foreach ($d in $batch.Items) {
    $sn = SerialKey $d.serial_number
    $rawUid = ([string]$d.deviceudid).Trim()
    if ($sn) { $presentSerials[$sn]=$true }
    if ($rawUid) { $presentUids[$rawUid]=$true }
    if (!$sn -or !$rawUid -or $d.os -ne $os) { $unresolvedIdentity=$true }
    $mac = ''
    $wifi = MacKey $d.wifi_mac_address
    $wired = MacKey $d.ethernet_mac_address
    $mosyleMacs = @()
    if ($wifi) { $mosyleMacs += $wifi }
    if ($wired -and $wired -ne $wifi) { $mosyleMacs += $wired }
    # Build ownership maps for the entire inventory even when -Serial is supplied.
    foreach ($addr in $mosyleMacs) {
     if ($macOwners.ContainsKey($addr)) { $shared[$addr] = $true }
     $macOwners[$addr] = $sn
    }
    if (!$sn -or !([string]$d.deviceudid).Trim()) {
     if ($sn) { $duplicateSerials[$sn] = $true }
     if (!$Serial -or $sn -eq (SerialKey $Serial)) {
      $logDeviceName = $d.device_name
      Report 'MissingIdentity'
     }
     continue
    }
    if ($seen[$d.deviceudid]) { throw "Repeated Mosyle identity on $os page $page. Check pagination." }
    $seen[$d.deviceudid]=$true
    $count++
    if ($devices.ContainsKey($sn)) { $duplicateSerials[$sn]=$true; continue }
    $devices[$sn] = [pscustomobject]@{Device=$d;Addresses=$mosyleMacs}
   }
   if ($total -and $received -ge $total) {
    Write-RunLog "$os reached the reported inventory total of $total."
    break
   }
   if ($batch.Items.Count -lt $expectedSize) {
    Write-RunLog "$os last page $($batch.Number) contained $($batch.Items.Count) of $expectedSize devices. Received $received."
    break
   }
   $page = $batch.Number + 1
  }
  if ($total -and $received -ne $total) { throw "Incomplete $os inventory: expected $total, received $received." }
  if(!$count -or $attempt -ge 1000){throw "Incomplete $os inventory"}
  Write-RunLog "$os inventory: $received received, $count with usable identities."
 }
 if (!$macOwners.Count) {
  $unresolvedIdentity = $true
  Write-RunLog 'No usable MAC addresses in Mosyle inventory. Checking serial matches only. Marking by absence is suspended.' 'WARN'
 } elseif ($unresolvedIdentity) { Write-RunLog 'Identity data incomplete. Automatic marking by absence is suspended for this run.' 'WARN' }
 $stage = 'ClearPass OAuth'
 $auth=ReadJson "$cp/oauth" @{grant_type='client_credentials';client_id=$ClearPassClientId;client_secret=$ClearPassClientSecret} @{Accept="application/json"}
 if(!$auth.access_token){throw 'ClearPass OAuth failed'}
 # Match the ClearPass endpoint media type used by the Chromebook sync.
 $h=@{Authorization="Bearer $($auth.access_token)";Accept="application/json"}
 $stage = 'ClearPass serial inventory'
 Write-RunLog 'Matching Mosyle serials against Mosyle serial_number and Serial Number in ClearPass.'
 $index = Get-SerialIndex
 $matched = 0
 $serialMatches = 0
 $fallbackMatches = 0
 $adapterChanges = 0
 $knownChanges = 0
 foreach ($sn in ($devices.Keys | Sort-Object)) {
  if ($Serial -and $sn -ne (SerialKey $Serial)) { continue }
  $matched++
  $stage = "ClearPass serial comparison $matched"
  $inactiveReason = ''
  $interfaceReview = ''
  $currentStatus = ''; $proposedStatus = ''
  $entry = $devices[$sn]
  $d = $entry.Device
  $mosyleMacs = $entry.Addresses
  $mac = ''
  $currentMAC = ''
  $proposedMAC = ''
  $endpointId = ''
  $matchSource = ''
  $logDeviceName = $d.device_name
  $logOldVersion = ''
  $processingEndpoint = $true
  if ($duplicateSerials[$sn]) { $logDeviceName = ''; Report 'DuplicateMosyleSerial'; continue }
  # Deleted rows are handled in the inactive pass, even without a current MAC.
  if ((Flag $d.is_deleted) -eq 'true') {
   if (!$index.Serials.ContainsKey($sn)) { Report 'InactiveMissing' }
   elseif (!($index.Serials[$sn].Values | Where-Object { (SerialKey $_.attributes.'Mosyle serial_number') -eq $sn -and $_.attributes.'Mosyle os' -in 'ios','mac' })) { Report 'ReviewInactiveIdentity' }
   continue
  }
  $serialOnly = !$mosyleMacs.Count
  if ($serialOnly -and $MacAttributesOnly) { Report 'NoValidMAC'; continue }
  $deleted=Flag $d.is_deleted
  $supervised=Flag $d.is_supervised
  if ($deleted -ne 'false' -or $d.os -notin 'ios','mac') { Report 'IncompleteState'; continue }
  # Enrollment and supervision remain inventory attributes. Neither is a Known gate.
  $want=@{'Mosyle is_deleted'=$deleted}
  if ($supervised) { $want['Mosyle is_supervised']=$supervised }
  # Read scalar fields from the full listdevices response. Blank values leave ClearPass unchanged.
  foreach ($property in @(
   'deviceudid','serial_number','asset_tag','os','device_name','device_model',
   'device_type','model_name','osversion','BuildVersion','status','ManagementStatus'
  )) {
   $value = ([string]$d.$property).Trim()
   if ($value) { $want["Mosyle $property"] = $value }
  }
  if($null -ne $d.tags){$want['Mosyle tags']=TagSet $d.tags}
  $interfaces = Get-InterfaceFields $d $sn $index
  $interfaceReview = $interfaces.Review
  if ($MacAttributesOnly) { $want = @{} }
  foreach ($name in $interfaces.Values.Keys) { $want[$name] = $interfaces.Values[$name] }
  if ($MacAttributesOnly -and !$want.Count) { Report 'ReviewMAC'; continue }
  $candidates = @()
  if ($index.Serials.ContainsKey($sn)) {
   $candidates = @($index.Serials[$sn].Values | Sort-Object id)
   $serialMatches++
  }
  # Only Mosyle-reported addresses can generate creation or retirement work.
  $jobs = @()
  $ready = @{}
  foreach ($addr in $mosyleMacs) {
   $existing = $index.Macs[$addr]
   $byMac = $existing -and (!$candidates.Count -or !$index.Serials[$sn].ContainsKey([string]$existing.id))
   $jobs += [pscustomobject]@{Record=$existing;Address=$addr;ByMac=$byMac}
  }
  $primaryMAC = ''
  $requiredMACs = $mosyleMacs
  if ($serialOnly) {
   if (!$candidates.Count) { Report 'NoMACOrSerialMatch'; continue }
   # Old adapters retain their serial numbers. Never pick a primary by endpoint ID.
   $current = @($candidates | Where-Object { (Flag $_.attributes.'Mosyle MAC retired') -ne 'true' })
   if (!$current.Count) { Report 'ReviewRetiredMAC'; continue }
   if ($current.Count -ne 1) { Report 'AmbiguousSerialMatch'; continue }
   $jobs = @([pscustomobject]@{Record=$current[0];Address=(Get-EndpointAddress $current[0]);ByMac=$false})
  } elseif ($singleRecord) {
   $selected = Select-PrimaryJob $jobs $d $sn $candidates
   if (!$selected) {
    $diagnosis = 'ReviewPrimaryIdentity'
    if ($jobs.Count -eq 1) {
     $only = $jobs[0]
     $mac = $only.Address
     $endpointId = $only.Record.id
     $currentStatus = $only.Record.status
     $currentMAC = MacKey $only.Record.mac_address
     if ($shared[$mac]) { $diagnosis = 'SharedMAC' }
     elseif ($only.Record) {
      $finding = Test-SerialIdentity $only.Record $d $sn
      if ($finding -ne 'Match') { $diagnosis = $finding }
     }
    }
    Report $diagnosis
    continue
   }
   $jobs = @($selected)
   $primaryMAC = $selected.Address
   $requiredMACs = @($primaryMAC)
  }
  foreach ($job in $jobs) {
   $e = $job.Record
   $logDeviceName = $d.device_name
   $logOldVersion = $e.attributes.'Mosyle osversion'
   $currentStatus = [string]$e.status
   $proposedStatus = ''
   $setKnown = $false
   $currentMAC = ''
   $proposedMAC = ''
   $endpointId = ''
   $matchSource = ''
   if ($null -ne $e) {
    $endpointId = $e.id
    $currentMAC = Get-EndpointAddress $e
    $mac = $currentMAC
    $check = Test-SerialIdentity $e $d $sn -SerialOnly:$serialOnly
    if ($job.ByMac) {
     $proposedMAC = $job.Address
     if ($shared[$job.Address]) { Report 'SharedMAC'; continue }
     if ($check -ne 'ReviewUnverifiedMAC') { Report $check; continue }
     if (!(Test-BlankSerialLink $e $d $sn $job.Address)) { Report 'ReviewUnverifiedMAC'; continue }
     $matchSource = 'MAC (no serial)'
     $fallbackMatches++
    } else {
     $matchSource = if ((SerialKey $e.attributes.'Mosyle serial_number') -eq $sn) { 'Mosyle serial_number' } else { 'Serial Number' }
     if ($serialOnly) { $matchSource += ' (no valid Mosyle MAC)' }
     if ($check -ne 'Match') { Report $check; continue }
    }
    if (!$logDeviceName) { $logDeviceName = $e.attributes.'Mosyle device_name' }
    if (!$serialOnly -and !$currentMAC) { Report 'InvalidEndpointMAC'; continue }
    if ($currentMAC -ne $job.Address) { Report 'ChangedDuringSync'; continue }
    $proposedMAC = $currentMAC
    if ($shared[$proposedMAC]) { Report 'SharedMAC'; continue }
    if ($MacAttributesOnly -and (Flag $e.attributes.'Mosyle is_deleted') -eq 'true') { Report 'SkipInactive'; continue }
    if ($currentStatus -notin 'Known','Unknown') { Report 'ReviewEndpointStatus'; continue }
    $setKnown = !$MacAttributesOnly -and $currentStatus -eq 'Unknown'
    $proposedStatus = if ($MacAttributesOnly) { $currentStatus } else { 'Known' }
    $changes = Get-Differences $e.attributes $want
    if (!$changes.Count -and !$setKnown) { $ready[$currentMAC]=$endpointId; Report 'Unchanged'; continue }
    $operation = 'Update'
   } else {
    $mac = $job.Address
    $proposedMAC = $mac
    if ($shared[$mac]) { Report 'SharedMAC'; continue }
    if (!$index.CanCreate) { Report 'ReviewInventory'; continue }
    if ($MacAttributesOnly -or !$CreateMissing) { Report 'Missing'; continue }
    $operation = 'Create'
    $setKnown = $true
    $proposedStatus = 'Known'
    $changes = $want
   }
   $stage = "ClearPass $operation preflight"
   if ($Apply -and $writes -lt $MaxPatches -and $operation -eq 'Update') {
    $fresh = Get-EndpointById $endpointId
    if ((Get-EndpointAddress $fresh) -ne $currentMAC) { Report 'ChangedDuringSync'; continue }
    if ($job.ByMac) {
     if (!(Test-BlankSerialLink $fresh $d $sn $job.Address)) { Report 'ChangedDuringSync'; continue }
    } elseif ((Test-SerialIdentity $fresh $d $sn -SerialOnly:$serialOnly) -ne 'Match') { Report 'ChangedDuringSync'; continue }
    if ($MacAttributesOnly -and (Flag $fresh.attributes.'Mosyle is_deleted') -eq 'true') { Report 'SkipInactive'; continue }
    $currentStatus = [string]$fresh.status
    if ($currentStatus -notin 'Known','Unknown') { $proposedStatus=''; Report 'ChangedDuringSync'; continue }
    $setKnown = !$MacAttributesOnly -and $currentStatus -eq 'Unknown'
    $proposedStatus = if ($MacAttributesOnly) { $currentStatus } else { 'Known' }
    $logOldVersion = $fresh.attributes.'Mosyle osversion'
    $changes = Get-Differences $fresh.attributes $want
    if (!$changes.Count -and !$setKnown) { $ready[$currentMAC]=$endpointId; Report 'Unchanged'; continue }
   }
   $fields = @($changes.Keys | Sort-Object)
   if ($setKnown) { $fields = @('status') + $fields }
   $fields = $fields -join ', '
   if ($operation -eq 'Create') {
    # Only a true 404 permits use of a new MAC. A 406, auth failure, etc. stops the run.
    if (!(Test-MacAvailable $proposedMAC)) { Report 'TargetMACInUse'; continue }
   }
   if ($setKnown) { $knownChanges++ }
   if (!$Apply) { $ready[$proposedMAC]=$endpointId; Report "Would$operation" $fields; continue }
   if ($writes -ge $MaxPatches) { Report 'Limit' $fields; continue }
   if ($MacAttributesOnly) {
    if ($setKnown -or $operation -ne 'Update') { throw 'MacAttributesOnly cannot move or create endpoints.' }
    foreach ($name in $changes.Keys) {
     if ($name -notin 'Mosyle wifi_mac_address','Mosyle ethernet_mac_address') {
      throw 'MacAttributesOnly cannot modify other attributes.'
     }
    }
   }
   if ($job.ByMac -and ($operation -ne 'Update' -or !$changes['Mosyle serial_number'])) {
    throw 'ClearPass inventory: unexpected MAC-only identity update. Stopping.'
   }
   $stage = "ClearPass $operation and verification"
   $writes++
   if ($operation -eq 'Create') {
    $null = RequestJson "$cp/endpoint" @{mac_address=$proposedMAC;status='Known';attributes=$changes} $h
    $after = ReadJson "$cp/endpoint/mac-address/$([uri]::EscapeDataString($proposedMAC))" $null $h GET
    $endpointId = $after.id
   } else {
    $patch = @{}
    if ($setKnown) { $patch.status = 'Known' }
    if ($changes.Count) { $patch.attributes = $changes }
    $null = RequestJson "$cp/endpoint/$endpointId" $patch $h PATCH
    $after = Get-EndpointById $endpointId
   }
   if (!$after.id -or (!$MacAttributesOnly -and $after.status -ne 'Known') -or
       (Get-EndpointAddress $after) -ne $proposedMAC -or
       (Test-SerialIdentity $after $d $sn -SerialOnly:$serialOnly) -ne 'Match' -or
       (Get-Differences $after.attributes $want).Count) {
    throw "Verify ClearPass endpoint $endpointId before continuing. Readback did not match."
   }
   $ready[$proposedMAC] = $endpointId
   Report "Verified$operation" $fields
  }
  if ($serialOnly) { continue }
  # Old entries stay at their original MACs. Never withdraw the former address
  # if the replacement was skipped, conflicted, unverified or over the limit.
  foreach ($old in $candidates) {
   $currentMAC = MacKey $old.mac_address
   if ($currentMAC -in $requiredMACs) { continue }
   $stage = 'ClearPass secondary or obsolete adapter comparison'
   $mac = $currentMAC
   $endpointId = $old.id
   $logOldVersion = ''
   $currentStatus = [string]$old.status
   $proposedStatus = ''
   $proposedMAC = $currentMAC
   $matchSource = if ((SerialKey $old.attributes.'Mosyle serial_number') -eq $sn) { 'Mosyle serial_number' } else { 'Serial Number' }
   $inactiveReason = Get-AdapterDecision $old $d $sn $mosyleMacs $primaryMAC
   if ($inactiveReason -eq 'ExtraCurrentAdapter' -and $currentStatus -eq 'Unknown') { Report 'AlreadyInactive'; continue }
   if ($inactiveReason -notin 'AdapterReplaced','AdapterRemoved','ExtraCurrentAdapter') { Report $inactiveReason; continue }
   $other = Test-OtherManager $old
   $proposedStatus = if ($other) { $currentStatus } else { 'Unknown' }
   $retirePatch = @{}
   $retireFields = @()
   if ($currentStatus -ne $proposedStatus) {
    $retirePatch.status='Unknown'
    $retireFields += 'status'
   }
   if ((Flag $old.attributes.'Mosyle MAC retired') -ne 'true') {
    $retirePatch.attributes=@{'Mosyle MAC retired'='true'}
    $retireFields += 'Mosyle MAC retired'
   }
   if (!$retirePatch.Count) { Report 'AlreadyInactive'; continue }
   $fields = $retireFields -join ', '
   if ($Apply -and $writes -ge $MaxPatches) { Report 'Limit' $fields; continue }
   $stage = "ClearPass verify active interfaces before retiring endpoint $endpointId"
   if (!(Test-ActiveAdapters $ready $requiredMACs $d $sn)) { Report 'ActiveMACNotVerified'; continue }
   $adapterChanges++
   $op = if ($retirePatch.status) { 'MarkUnknown' } else { 'Update' }
   if (!$Apply) { Report "Would$op" $fields; continue }
   $fresh = Get-EndpointById $endpointId
   if ($fresh.status -ne $currentStatus -or (MacKey $fresh.mac_address) -ne $currentMAC -or
       (Test-OtherManager $fresh) -ne $other -or
       $fresh.attributes.'Mosyle MAC retired' -ne $old.attributes.'Mosyle MAC retired' -or
       (Get-AdapterDecision $fresh $d $sn $mosyleMacs $primaryMAC) -ne $inactiveReason) { Report 'ChangedDuringSync'; continue }
   $stage = "ClearPass retire secondary or obsolete adapter and verify endpoint $endpointId"
   $writes++
   $null = RequestJson "$cp/endpoint/$endpointId" $retirePatch $h PATCH
   $after = Get-EndpointById $endpointId
   if ($after.status -ne $proposedStatus -or (MacKey $after.mac_address) -ne $currentMAC -or
       (Flag $after.attributes.'Mosyle MAC retired') -ne 'true' -or
       (Get-AdapterDecision $after $d $sn $mosyleMacs $primaryMAC) -ne $inactiveReason -or
       $after.attributes.'Mosyle is_deleted' -ne $fresh.attributes.'Mosyle is_deleted') {
    throw "Verify ClearPass endpoint $endpointId before continuing. Adapter readback did not match."
   }
   Report "Verified$op" $fields
  }
 }
 $processingEndpoint = $false
 # Restrict -Serial only after comparing against BOTH complete Mosyle inventories.
 $inactiveCount = 0
 $interfaceReview = ''
 if ($MacAttributesOnly) { $index.Inactive = @() }
 $stage = 'ClearPass missing-device comparison'
 foreach ($prior in ($index.Inactive | Sort-Object id)) {
  $sn = SerialKey $prior.attributes.'Mosyle serial_number'
  if (!$sn -or ($Serial -and $sn -ne (SerialKey $Serial))) { continue }
  $inactiveCount++
  $stage = 'ClearPass missing-device comparison'
  $processingEndpoint = $true
  $logDeviceName = $prior.attributes.'Mosyle device_name'
  if (!$logDeviceName -and $devices.ContainsKey($sn)) { $logDeviceName = $devices[$sn].Device.device_name }
  $logOldVersion = ''
  $currentStatus = [string]$prior.status
  $proposedStatus = ''
  $endpointId = $prior.id
  $mac = MacKey $prior.mac_address
  $currentMAC = $mac
  $proposedMAC = $mac
  $mosyleMacs = @()
  if ($devices.ContainsKey($sn)) { $mosyleMacs = $devices[$sn].Addresses }
  $matchSource = 'Mosyle serial_number'
  $inactiveReason = Get-InactiveDecision $prior
  if ($inactiveReason -notin 'MissingFromMosyle','DeletedInMosyle') { Report $inactiveReason; continue }
  $other = Test-OtherManager $prior
  $proposedStatus = if ($other) { $currentStatus } else { 'Unknown' }
  $patch = Get-InactivePatch $prior
  if (!$patch.Count) { Report 'AlreadyInactive'; continue }
  if ($Apply -and $writes -lt $MaxPatches) {
   $stage = "ClearPass recheck before marking endpoint $endpointId Unknown"
   $fresh = Get-EndpointById $endpointId
   if ((MacKey $fresh.mac_address) -ne $currentMAC -or
       (SerialKey $fresh.attributes.'Mosyle serial_number') -ne $sn -or
       $fresh.attributes.'Mosyle deviceudid' -ne $prior.attributes.'Mosyle deviceudid' -or
       $fresh.attributes.'Mosyle os' -ne $prior.attributes.'Mosyle os' -or
       (Test-OtherManager $fresh) -ne $other -or $fresh.status -ne $currentStatus -or
       (Get-InactiveDecision $fresh) -ne $inactiveReason) { Report 'ChangedDuringSync'; continue }
   $currentStatus = [string]$fresh.status
   $patch = Get-InactivePatch $fresh
   if (!$patch.Count) { Report 'AlreadyInactive'; continue }
  }
  $fields = @()
  if ($patch.attributes) { $fields += 'Mosyle is_deleted' }
  if ($patch.status) { $fields += 'status' }
  $fields = $fields -join ', '
  $op = if ($other) { 'Update' } else { 'MarkUnknown' }
  if (!$Apply) { Report "Would$op" $fields; continue }
  if ($writes -ge $MaxPatches) { Report 'Limit' $fields; continue }
  $stage = "ClearPass mark removed device and verify endpoint $endpointId"
  $writes++
  $null = RequestJson "$cp/endpoint/$endpointId" $patch $h PATCH
  $after = Get-EndpointById $endpointId
  if ($after.status -ne $proposedStatus -or (Flag $after.attributes.'Mosyle is_deleted') -ne 'true' -or
      (MacKey $after.mac_address) -ne $currentMAC -or
      (SerialKey $after.attributes.'Mosyle serial_number') -ne $sn -or
      $after.attributes.'Mosyle deviceudid' -ne $prior.attributes.'Mosyle deviceudid') {
   throw "Verify ClearPass endpoint $endpointId before continuing. Readback did not match."
  }
  Report "Verified$op" $fields
 }
 $processingEndpoint = $false
 Write-RunLog "Compared $matched Mosyle serials. Matched $serialMatches in ClearPass. MAC matches without serial=$fallbackMatches. Secondary or obsolete adapter changes identified=$adapterChanges. Known changes identified=$knownChanges."
 if(!$matched -and !$inactiveCount){ Write-RunLog 'No matching Mosyle serial. Check the serial number and inventory counts.' 'WARN' }
 $completed = $true
} catch {
 # Only relay our own controlled messages. HTTP error bodies can contain secrets.
 $reason = "Error type $($_.Exception.GetType().Name) at script line $($_.InvocationInfo.ScriptLineNumber)"
 if ($_.Exception.Response.StatusCode) {
  $reason = "HTTP $([int]$_.Exception.Response.StatusCode)"
 } elseif ($_.Exception.Message -match '^(Mosyle (ios|mac) requested page |Missing credentials:|MacAttributesOnly cannot|No Mosyle authorization header|Repeated Mosyle identity |Incomplete (ios|mac) inventory|ClearPass OAuth failed|ClearPass inventory:|Verify ClearPass endpoint |Unexpected (API content|endpoint response|empty ClearPass)|Verify [0-9A-F:]+ field )') {
  $reason = $_.Exception.Message
 }
 $failure = "Failed during $stage. $reason"
 if ($stage -eq 'ClearPass serial inventory') {
  $failure += " Incomplete scan. ClearPass endpoint writes attempted=$writes."
 }
 if ($processingEndpoint) {
  $failure += " | Serial=$(Format-DeviceLogValue $sn) | Name=$(Format-DeviceLogValue $logDeviceName) | EndpointID=$(Format-DeviceLogValue $endpointId) | MAC=$(Format-DeviceLogValue $mac)"
 }
 if ($logReady) { Write-RunLog $failure 'ERROR' }
 throw $failure
} finally {
 try {
  if ($desktopPS) { [Net.ServicePointManager]::SecurityProtocol = $priorTls }
  if ($report.Count) {
   if ($completed) { Write-RunLog 'SYNC SUMMARY' }
   else { Write-RunLog 'PARTIAL SUMMARY - run failed' 'WARN' }
   foreach ($group in ($report | Group-Object Action)) {
    Write-RunLog "$($group.Name)=$($group.Count)"
   }
   foreach ($bucket in ($report | Where-Object { $_.OSMajorCheck } | Group-Object OSMajorCheck)) {
    Write-RunLog "OS preview (endpoint rows): $($bucket.Name)=$($bucket.Count)"
   }
   $conflicts = @($report | Where-Object { $_.MACReview }).Count
   if ($conflicts) {
    $hint = 'See MACReview on the device lines above.'
    Write-RunLog "$conflicts row(s) with invalid, shared or conflicting addresses. $hint" 'WARN'
   }
   if ($ExportCsv) {
    $stamp = $runStarted.ToString('yyyyMMdd-HHmmss-fff',[Globalization.CultureInfo]::InvariantCulture)
    $file = Join-Path $LogDirectory "Mosyle-$stamp.csv"
    $report | Export-Csv -Encoding UTF8 -LiteralPath $file -NoTypeInformation -NoClobber
    if ($completed) { Write-RunLog "CSV report: $file" }
    else { Write-RunLog "Partial CSV from failed run: $file" 'WARN' }
   }
  }
  if ($completed) { Write-RunLog "Completed $mode. ClearPass writes attempted=$writes." }
 } finally {
  if ($null -ne $lock) { $lock.Dispose() }
 }
}
