#requires -Version 5.1
# Collectors use the original field names internally. This is the complete
# translation table for endpoint writes, and the allowlist for migration.
$providerFields=@{
    Mosyle=@{
        'Mosyle deviceudid'='Mosyle_deviceudid'
        'Mosyle serial_number'='Mosyle_serial_number'
        'Mosyle wifi_mac_address'='Mosyle_wifi_mac_address'
        'Mosyle ethernet_mac_address'='Mosyle_ethernet_mac_address'
        'Mosyle asset_tag'='Mosyle_asset_tag'
        'Mosyle tags'='Mosyle_tags'
        'Mosyle os'='Mosyle_os'
        'Mosyle device_name'='Mosyle_device_name'
        'Mosyle device_model'='Mosyle_device_model'
        'Mosyle device_type'='Mosyle_device_type'
        'Mosyle model_name'='Mosyle_model_name'
        'Mosyle osversion'='Mosyle_osversion'
        'Mosyle BuildVersion'='Mosyle_BuildVersion'
        'Mosyle status'='Mosyle_status'
        'Mosyle ManagementStatus'='Mosyle_ManagementStatus'
        'Mosyle is_supervised'='Mosyle_is_supervised'
        'Mosyle is_deleted'='Mosyle_is_deleted'
    }
    Action1=@{
        Action1EndpointId='Action1_EndpointId'
        Action1SerialNumber='Action1_SerialNumber'
        Action1EndpointName='Action1_EndpointName'
        Action1Hostname='Action1_Hostname'
        Action1Domain='Action1_Domain'
        Action1Platform='Action1_Platform'
        Action1OsName='Action1_OsName'
        Action1OsVersion='Action1_OsVersion'
        Action1OsBuild='Action1_OsBuild'
        Action1Architecture='Action1_Architecture'
        Action1Manufacturer='Action1_Manufacturer'
        Action1Model='Action1_Model'
        Action1AgentVersion='Action1_AgentVersion'
        Action1AgentInstalled='Action1_AgentInstalled'
        Action1Groups='Action1_Groups'
        Action1Tags='Action1_Tags'
        Action1AssetTag='Action1_AssetTag'
        Action1DeviceType='Action1_DeviceType'
        Action1WiFiMacAddress='Action1_WiFiMacAddress'
        Action1EthernetMacAddress='Action1_EthernetMacAddress'
        Action1MacAddresses='Action1_MacAddresses'
        Action1IsDeleted='Action1_IsDeleted'
    }
    ChromeOS=@{
        'Google Device ID'='Chrome_Device_ID'
        'Google Serial Number'='Chrome_Serial_Number'
        'Google Model'='Chrome_Model'
        'Google Status'='Chrome_Status'
        'Google OU'='Chrome_OU'
        'Google Asset ID'='Chrome_Asset_ID'
        'Google Location'='Chrome_Location'
        'Google chromeOsType'='Chrome_chromeOsType'
        'Google OS Version'='Chrome_OS_Version'
        'Google Platform Version'='Chrome_Platform_Version'
        'Google Firmware Version'='Chrome_Firmware_Version'
        'Google MAC'='Chrome_MAC'
        'Google ethernetMacAddress'='Chrome_ethernetMacAddress'
        'Google ethernetMacAddress0'='Chrome_ethernetMacAddress0'
    }
}
# Supplemental attributes stay outside the owner serial, provider ID and
# legacy migration maps. They never supply an identity for an endpoint.
$crowdStrikeFields=[ordered]@{
    device_id='CrowdStrike_Device_ID'
    serial_number='CrowdStrike_Serial_Number'
    hostname='CrowdStrike_Hostname'
    mac_address='CrowdStrike_MAC_Address'
    system_manufacturer='CrowdStrike_Manufacturer'
    system_product_name='CrowdStrike_Model'
    machine_domain='CrowdStrike_Domain'
    platform_name='CrowdStrike_Platform'
    os_version='CrowdStrike_OS_Version'
    os_build='CrowdStrike_OS_Build'
    product_type_desc='CrowdStrike_Product_Type'
    tags='CrowdStrike_Tags'
    agent_version='CrowdStrike_Agent_Version'
    first_seen='CrowdStrike_First_Seen'
    status='CrowdStrike_Status'
    provision_status='CrowdStrike_Provision_Status'
    reduced_functionality_mode='CrowdStrike_Reduced_Functionality_Mode'
    safe_mode='CrowdStrike_Safe_Mode'
    device_policies='CrowdStrike_Policy_Information'
}

$providerIds=@{Mosyle='Mosyle deviceudid';Action1='Action1EndpointId';ChromeOS='Google Device ID'}
$providerSerials=@{Mosyle='Mosyle serial_number';Action1='Action1SerialNumber';ChromeOS='Google Serial Number'}
$serialFields=@('Serial Number','Inventory Serial Number','Action1 Serial Number','GoogleSerialNumber')
foreach ($source in $providerFields.Keys) {
    $serialFields+=$providerSerials[$source]
    $serialFields+=$providerFields[$source][$providerSerials[$source]]
}
function Get-SyncAttributeSchema {
    return @{
        CrowdStrikeFields=$crowdStrikeFields
        Fields=$providerFields; Ids=$providerIds; Serials=$providerSerials; SerialFields=$serialFields
        Common=@('Inventory Serial Number','Inventory Source','Inventory Active','Inventory Device Name',
            'Inventory Device Model','Inventory OS','Inventory OS Version','Inventory Asset Tag')
    }
}

# Project the identity fields used by the planner without changing the raw
# snapshot. Both generations of serials and IDs are checked for conflicts.
function Get-SyncIdentity($Attributes) {
    $identity=@{Ids=@{};Serials=@{};ConflictingIds=$false}
    foreach ($source in $providerIds.Keys) {
        $map=$providerFields[$source]
        $id=$providerIds[$source]
        $sn=$providerSerials[$source]
        $oldId=([string]$Attributes[$id]).Trim()
        $newId=([string]$Attributes[$map[$id]]).Trim()
        if ($newId -and $oldId -and $newId -cne $oldId) { $identity.ConflictingIds=$true }
        $identity.Ids[$source]=if ($newId) { $newId } else { $oldId }
        $identity.Serials[$source]=if ($Attributes[$map[$sn]]) { $Attributes[$map[$sn]] } else { $Attributes[$sn] }
    }
    $identity.MosyleOS=if ($Attributes.Mosyle_os) { $Attributes.Mosyle_os } else { $Attributes['Mosyle os'] }
    return $identity
}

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
Export-ModuleMember -Function Get-SerialKey,ConvertTo-SyncMac,New-InventoryDevice,Get-SyncAttributeSchema,Get-SyncIdentity
