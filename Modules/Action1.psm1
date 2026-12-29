#requires -Version 5.1
foreach ($dependency in 'Device','Logging','Transport') {
    Import-Module (Join-Path $PSScriptRoot "$dependency.psm1") -Scope Local
}


# Reports supply descriptive attributes only. Never use them to authorize endpoints.
function Write-Log($Message,$Level='INFO') { Write-SyncLog $Run $Message $Level }
function Safe-Label($Value) { return ([string]$Value -replace '[\p{Cc}|]',' ').Trim() }
function Invoke-RestWithRetry($Method,$Uri,$Headers,$Body,$ContentType='application/json',$Operation) {
    if (!$Headers) { $Headers=@{} }
    $result=Invoke-SyncRequest $Run $Uri $Method $Headers $Body $ContentType
    return ,$result
}
function Join-QueryString {
    param(
        [Parameter(Mandatory)] [string]$BaseUri,
        [hashtable]$Query = @{}
    )

    if ($Query.Count -eq 0) {
        return $BaseUri
    }

    $pairs = @()
    foreach ($key in $Query.Keys) {
        if ($null -eq $Query[$key]) {
            continue
        }

        $pairs += "$([uri]::EscapeDataString("$key"))=$([uri]::EscapeDataString("$($Query[$key])"))"
    }

    if ($pairs.Count -eq 0) {
        return $BaseUri
    }

    $separator = "?"
    if ($BaseUri -match "\?") {
        $separator = "&"
    }

    return "$BaseUri$separator$($pairs -join '&')"
}

function Get-Action1Token {
    Write-Log "Getting Action1 token"

    $body = "client_id=$([uri]::EscapeDataString($Action1ClientId))&client_secret=$([uri]::EscapeDataString($Action1ClientSecret))"

    $response = Invoke-RestWithRetry `
        -Method "POST" `
        -Uri "$Action1BaseUrl/oauth2/token" `
        -Headers @{} `
        -Body $body `
        -ContentType "application/x-www-form-urlencoded"

    if ([string]::IsNullOrWhiteSpace($response.access_token)) {
        throw "Action1 token response did not include access_token."
    }

    return $response.access_token
}

function Get-ObjectPropertyValue {
    param(
        $Object,
        [string[]]$Names
    )

    if ($null -eq $Object) {
        return $null
    }

    foreach ($name in $Names) {
        if ($Object -is [System.Collections.IDictionary]) {
            foreach ($key in $Object.Keys) {
                if ("$key" -ieq $name) {
                    return $Object[$key]
                }
            }
        }
        else {
            foreach ($property in $Object.PSObject.Properties) {
                if ($property.Name -ieq $name) {
                    return $property.Value
                }
            }
        }
    }

    return $null
}

function Get-FirstStringValue {
    param(
        $Object,
        [string[]]$Names
    )

    $value = $null
    foreach ($aliasName in $Names) {
        $value = Get-ObjectPropertyValue -Object $Object -Names @($aliasName)
        if (![string]::IsNullOrWhiteSpace([string]$value)) { break }
    }

    if ($null -eq $value) {
        return ""
    }

    if ($value -is [array]) {
        $parts = @()
        foreach ($item in $value) {
            if (![string]::IsNullOrWhiteSpace("$item")) {
                $parts += "$item"
            }
        }

        return ($parts -join "; ")
    }

    return "$value"
}

function Test-SimpleValue {
    param($Value)

    if ($null -eq $Value) {
        return $true
    }

    return (
        $Value -is [string] -or
        $Value -is [char] -or
        $Value -is [bool] -or
        $Value -is [byte] -or
        $Value -is [int16] -or
        $Value -is [int] -or
        $Value -is [int64] -or
        $Value -is [decimal] -or
        $Value -is [double] -or
        $Value -is [single] -or
        $Value -is [datetime] -or
        $Value -is [guid]
    )
}

function ConvertTo-AttributeValue {
    param($Value)

    if ($null -eq $Value) {
        return ""
    }

    if ($Value -is [datetime]) {
        return $Value.ToString("yyyy-MM-dd HH:mm:ss")
    }

    if ($Value -is [bool]) {
        return "$Value"
    }

    if ($Value -is [array]) {
        $parts = @()
        foreach ($item in $Value) {
            if (Test-SimpleValue -Value $item) {
                if (![string]::IsNullOrWhiteSpace("$item")) {
                    $parts += "$item"
                }
            }
            else {
                $parts += ($item | ConvertTo-Json -Depth 20 -Compress)
            }
        }

        return ($parts -join "; ")
    }

    if (Test-SimpleValue -Value $Value) {
        return "$Value"
    }

    return ($Value | ConvertTo-Json -Depth 20 -Compress)
}

function Limit-AttributeValue {
    param([string]$Value)

    if ($null -eq $Value) {
        return ""
    }

    $text = $Value -replace "`r", " " -replace "`n", " " -replace "\s+", " "
    $text = $text.Trim()

    if ($text.Length -le $MaxAttributeLength) {
        return $text
    }

    $suffix = "...[truncated]"
    $keep = $MaxAttributeLength - $suffix.Length
    if ($keep -lt 1) {
        $keep = $MaxAttributeLength
        $suffix = ""
    }

    return "$($text.Substring(0, $keep))$suffix"
}

function Add-Action1Attribute {
    param(
        [hashtable]$Attributes,
        [string]$Name,
        $Value,
        [switch]$AllowEmpty
    )

    if ($null -eq $Value -and !$AllowEmpty) {
        return
    }

    $safeName = $Name
    $safeValue = Limit-AttributeValue -Value (ConvertTo-AttributeValue -Value $Value)

    if ([string]::IsNullOrWhiteSpace($safeValue) -and !$AllowEmpty) {
        return
    }

    if (!$Attributes.ContainsKey($safeName)) {
        $Attributes[$safeName] = $safeValue
    }
}

function Add-FieldMapAttributes {
    param(
        [hashtable]$Attributes,
        $Device
    )

    $fieldMap = @(
        @{ Name = "EndpointId"; Fields = @("id", "endpoint_id", "endpointId") },
        @{ Name = "EndpointName"; Fields = @("name", "endpoint_name", "endpointName", "display_name") },
        @{ Name = "Hostname"; Fields = @("hostname", "host_name", "computer_name", "computerName", "dns_hostname", "netbios_name") },
        @{ Name = "Domain"; Fields = @("domain", "domain_name", "dns_domain", "workgroup") },
        @{ Name = "Platform"; Fields = @("platform", "os_platform", "operating_system_platform") },
        @{ Name = "OsName"; Fields = @("os_name", "osName", "operating_system", "operatingSystem", "os") },
        @{ Name = "OsVersion"; Fields = @("os_version", "osVersion", "operating_system_version") },
        @{ Name = "OsBuild"; Fields = @("os_build", "build", "build_number", "osBuild") },
        @{ Name = "Architecture"; Fields = @("architecture", "os_architecture") },
        @{ Name = "Manufacturer"; Fields = @("manufacturer", "system_manufacturer") },
        @{ Name = "Model"; Fields = @("model", "system_model") },
        @{ Name = "SerialNumber"; Fields = @("serial", "serial_number", "serialNumber", "bios_serial_number") },
        @{ Name = "AgentVersion"; Fields = @("agent_version", "agentVersion", "version") },
        @{ Name = "AgentInstalled"; Fields = @("agent_installed_at", "agent_install_date", "agent_installed", "agent_installation_date") },
        @{ Name = "Groups"; Fields = @("groups", "group_names", "groupNames", "group_membership") },
        @{ Name = "Tags"; Fields = @("tags", "tag_names", "tagNames") }
    )

    foreach ($entry in $fieldMap) {
        foreach ($sourceName in $entry.Fields) {
            $value = Get-ObjectPropertyValue -Object $Device -Names @($sourceName)
            if (![string]::IsNullOrWhiteSpace([string]$value)) { break }
        }
        Add-Action1Attribute -Attributes $Attributes -Name "$AttributePrefix$($entry.Name)" -Value $value
    }
}

function Normalize-Mac($Mac) { ConvertTo-SyncMac $Mac }
function Add-MacIfValid {
    param(
        [System.Collections.Generic.List[string]]$MacList,
        $Value
    )

    if ($null -eq $Value) {
        return
    }

    if ($Value -is [array]) {
        foreach ($item in $Value) {
            Add-MacIfValid -MacList $MacList -Value $item
        }
        return
    }

    if ($Value -is [string] -and $Value -match '[,;]') {
        foreach ($one in ($Value -split '[,;]')) { Add-MacIfValid -MacList $MacList -Value $one }
        return
    }
    $normalized = Normalize-Mac "$Value"

    if ($normalized -and !$MacList.Contains($normalized)) {
        $MacList.Add($normalized)
    }
}

function Add-MacsFromObject {
    param(
        [System.Collections.Generic.List[string]]$MacList,
        $Object,
        [string]$Path = "",
        [int]$Depth = 0
    )

    # Inventory comes from Action1, never from an observed RADIUS address.
    # Do not use explicitly labeled random/private addresses as device keys.
    if ($Path -match '(?i)private[_ .-]?mac|randomi[sz]ed[_ .-]?mac|random[_ .-]?mac|mac[_ .-]?(random|private)') { return }
    if ($null -eq $Object -or $Depth -gt 6) {
        return
    }

    if (Test-SimpleValue -Value $Object) {
        if ($Path -match '(?i)(^|_|\.|wifi|ethernet|wireless)mac($|_|\.|address)|physical(_|\.|-)?address') {
            Add-MacIfValid -MacList $MacList -Value $Object
        }

        return
    }

    if ($Object -is [array]) {
        foreach ($item in $Object) {
            Add-MacsFromObject -MacList $MacList -Object $item -Path $Path -Depth ($Depth + 1)
        }

        return
    }

    if ($Object -is [System.Collections.IDictionary]) {
        foreach ($key in $Object.Keys) {
            $childPath = "$key"
            if (![string]::IsNullOrWhiteSpace($Path)) {
                $childPath = "$Path.$key"
            }

            Add-MacsFromObject -MacList $MacList -Object $Object[$key] -Path $childPath -Depth ($Depth + 1)
        }
    }
    else {
        foreach ($property in $Object.PSObject.Properties) {
            $childPath = $property.Name
            if (![string]::IsNullOrWhiteSpace($Path)) {
                $childPath = "$Path.$($property.Name)"
            }

            Add-MacsFromObject -MacList $MacList -Object $property.Value -Path $childPath -Depth ($Depth + 1)
        }
    }
}

function Get-DeviceMacs {
    param(
        $Device,
        $EndpointDetails = $null
    )

    $macs = New-Object System.Collections.Generic.List[string]

    Add-MacsFromObject -MacList $macs -Object $Device
    Add-MacsFromObject -MacList $macs -Object $EndpointDetails

    return $macs.ToArray()
}

# =========================
# ACTION1 DATA
# =========================

function ConvertTo-ShallowHashtable {
    param($Object)

    $result = @{}

    if ($null -eq $Object) {
        return $result
    }

    if ($Object -is [System.Collections.IDictionary]) {
        foreach ($key in $Object.Keys) {
            $result["$key"] = $Object[$key]
        }

        return $result
    }

    foreach ($property in $Object.PSObject.Properties) {
        $result[$property.Name] = $property.Value
    }

    return $result
}

function Get-StateHash([string]$Text) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-','') }
    finally { $sha.Dispose() }
}
function Get-SourceId($Device) {
    $v=(Get-FirstStringValue $Device @('id','endpoint_id','endpointId')).Trim()
    if (!$v -or $v -match '[\s/\\|?#]|^\.{1,2}$' -or $v.Length -gt $MaxAttributeLength) { throw 'Missing or invalid Action1 ID.' }
    return $v
}
function Get-SourceSerial($Device) {
    return Get-SerialKey (Get-FirstStringValue $Device @('serial','serial_number','serialNumber','bios_serial_number'))
}
function Get-SourceData([string]$Id='', [int]$Offset=0) {
    $uri="$Action1BaseUrl/endpoints/managed/$([uri]::EscapeDataString($Action1OrgId))"
    $query=@{fields='*'}
    if ($Id) { $uri += '/'+[uri]::EscapeDataString($Id) }
    else { $query['from']=$Offset; $query.limit=$Action1PageSize }
    $uri=Join-QueryString $uri $query
    try {
        if ([datetime]::UtcNow -ge $session.Renew) {
            $session.Token=Get-Action1Token
            $session.Renew=[datetime]::UtcNow.AddMinutes(50)
        }
        $headers=@{Authorization="Bearer $($session.Token)"}
        $response=Invoke-RestWithRetry -Method GET -Uri $uri -Headers $headers -Operation 'Action1'
        return ,$response
    } finally { if ($Action1RequestDelayMs -gt 0) { Start-Sleep -Milliseconds $Action1RequestDelayMs } }
}
function Get-SourceList {
    $result=[Collections.Generic.List[object]]::new()
    $total=$null
    for ($page=1; $page -le $MaxAction1PagesPerQuery; $page++) {
        Write-Log "Requesting Action1 list page $page (offset=$($result.Count))."
        $sourceReads.Pages++
        $response=Get-SourceData -Offset $result.Count
        if ($null -eq $response -or $response.error -or $response.errors) { throw 'Invalid Action1 page.' }
        if ($response -is [array]) { $batch=$response; $health.Complete=$false }
        elseif ($response.items -is [array]) { $batch=$response.items }
        else { throw 'Unrecognized Action1 list format.' }
        if ($null -ne $response.from -and "$($response.from)" -ne "$($result.Count)") { throw 'Action1 offset changed.' }
        if ($null -ne $response.total_items) {
            if ("$($response.total_items)" -notmatch '^\d+$') { throw 'Invalid Action1 total.' }
            $reported=[int]$response.total_items
            if ($null -ne $total -and $total -ne $reported) { throw 'Action1 total changed.' }
            $total=$reported
        } else { $health.Complete=$false }
        foreach ($item in $batch) {
            $id=Get-SourceId $item
            if ($sourceIds.ContainsKey($id)) { throw 'Repeated Action1 ID.' }
            $sourceIds[$id]=$true
            $result.Add($item)
        }
        Write-Log "Action1 page $page returned $($batch.Count) devices. Total read=$($result.Count)."
        if ($batch.Count -gt $Action1PageSize) { throw 'Unexpected page size.' }
        if ($null -ne $total -and $result.Count -gt $total) { throw 'Excess Action1 records.' }
        if ($batch.Count -lt $Action1PageSize -or $result.Count -eq $total) {
            if (!$result.Count -or ($null -ne $total -and $result.Count -ne $total)) { throw 'Empty or incomplete Action1 inventory.' }
            return $result.ToArray()
        }
    }
    throw 'Action1 page limit reached.'
}
function Index-Owner($Table,$Key,$Id) {
    if (!$Key) { return }
    if (!$Table.ContainsKey($Key)) { $Table[$Key]=$Id }
    elseif ($Table[$Key] -ne $Id) { $Table[$Key]='' }
}
# Reports supply optional inventory only. They never add a device, replace an
# identity, select a primary MAC or prove that a device has been removed.
function Get-ReportPageSet([string]$Label,[string]$ReportId='',[string]$Subtree='') {
    $allRows=[Collections.Generic.List[object]]::new()
    $total=$null
    $seen=@{}
    $path="$Action1BaseUrl/reports/all"
    if ($ReportId) {
        if ($ReportId -notmatch '^[a-z0-9][a-z0-9_.-]{0,249}\z') { throw 'Invalid report ID.' }
        $path="$Action1BaseUrl/reportdata/$([uri]::EscapeDataString($Action1OrgId))/$([uri]::EscapeDataString($ReportId))/data"
    }
    $offset=0
    for ($page=1; $page -le [math]::Min(200,$MaxAction1PagesPerQuery); $page++) {
        $query=@{from=$offset;limit=[math]::Min(100,$Action1PageSize)}
        if ($Subtree) { $query.subtree=$Subtree }
        $route=Join-QueryString $path $query
        if ([datetime]::UtcNow -ge $session.Renew) {
            $session.Token=Get-Action1Token
            $session.Renew=[datetime]::UtcNow.AddMinutes(50)
        }
        Write-Log "Reading Action1 $Label page $page (offset=$offset)."
        try {
            $sourceReads.Reports++
            $res=Invoke-RestWithRetry -Method GET -Uri $route -Headers @{Authorization="Bearer $($session.Token)"} -Operation 'Action1 inventory report'
        } finally { if ($Action1RequestDelayMs -gt 0) { Start-Sleep -Milliseconds $Action1RequestDelayMs } }
        if ($null -eq $res -or $res.error -or $res.errors) { throw 'Invalid report response.' }
        if ($res -is [array]) { $batch=$res }
        elseif ($res.items -is [array]) { $batch=$res.items }
        elseif (!$ReportId -and $res.reports -is [array]) { $batch=$res.reports }
        else { throw 'Invalid report envelope.' }
        if ($null -ne $res.from -and "$($res.from)" -ne "$offset") { throw 'Unexpected report offset.' }
        if ("$($res.total_items)" -match '^\d+$') {
            if ($null -ne $total -and $total -ne [int]$res.total_items) { throw 'Changing report total.' }
            $total=[int]$res.total_items
        }
        if ($batch.Count) {
            $signature=Get-StateHash (ConvertTo-Json -InputObject $batch -Compress -Depth 15)
            if ($seen.ContainsKey($signature)) { throw 'Repeated report page.' }
            $seen[$signature]=$true
        }
        foreach ($record in $batch) { $allRows.Add($record) }
        $offset=$allRows.Count
        if ($null -ne $total) {
            if ($offset -eq $total) { return $allRows.ToArray() }
            if ($offset -gt $total -or !$batch.Count) { throw 'Partial report.' }
        } elseif (!$res.next_page) { return $allRows.ToArray() }
        elseif (!$batch.Count) { throw 'Empty continuation.' }
        # Build every next request from our configured base, never a supplied URL.
    }
    throw 'Report page limit.'
}
function Find-InventoryReports($Nodes,[hashtable]$Map,[int]$Depth=0) {
    if ($Depth -gt 10) { return }
    foreach ($node in $Nodes) {
        if (!$node) { continue }
        $name=(Get-FirstStringValue $node @('name','report_name','title')).Trim()
        $rid=(Get-FirstStringValue $node @('id','report_id')).Trim()
        if ($name -in 'Hardware Summary','OS Information','Computer AD Domains','Network Adapters' -and
            $node.type -notmatch 'Category' -and "$($node.builtin)" -notin 'false','no','0' -and
            "$($node.custom)" -notin 'true','yes','1' -and "$($node.category)" -ne 'custom' -and
            $rid -match '^[a-z0-9][a-z0-9_.-]{0,249}\z') {
            Index-Owner $Map $name $rid
        }
        foreach ($member in 'items','reports','children','categories') {
            $child=$node.$member
            if ($child -and $child -isnot [string]) { Find-InventoryReports $child $Map ($Depth+1) }
        }
    }
}
function Get-ReportText($Fields,[string[]]$Aliases) {
    foreach ($alias in $Aliases) {
        $v=$Fields[$alias]
        if ($null -eq $v -or $v -is [array] -or $v -is [System.Collections.IDictionary] -or
            $v -is [System.Management.Automation.PSCustomObject]) { continue }
        $s=([string]$v).Trim()
        if ($s -and $s.Length -le $MaxAttributeLength -and $s -notmatch '[\p{Cc}\p{Cf}]|--For-Delete--|\.\.\.\[truncated\]$' -and
            $s -notin '-','--','none','null','n/a','unknown','not available','not specified','default string','to be filled by o.e.m.','no asset tag','error') {
            return $s
        }
    }
    return ''
}
function Convert-ReportFields($Record) {
    $result=@{}
    $bag=$Record.fields
    if ($null -eq $bag) { $bag=$Record }
    $props=ConvertTo-ShallowHashtable $bag
    foreach ($col in $props.Keys) {
        $key=$col -replace '[^a-zA-Z0-9]',''
        if (!$key) { continue }
        if ($result.ContainsKey($key) -and [string]$result[$key] -ine [string]$props[$col]) { return @{} }
        $result[$key]=$props[$col]
    }
    # A report row's generic id can be a group label. Only endpoint-specific
    # identifiers and an explicit, usable device serial are admissible keys.
    $outer=Get-FirstStringValue $Record @('endpoint_id','endpointId')
    if ($outer) {
        if ($result.endpointid -and $result.endpointid -ne $outer) { return @{} }
        $result.endpointid=$outer
    }
    return $result
}
function Get-ReportDevice($Fields,$ById,[bool]$Custom) {
    $rid=Get-ReportText $Fields @('endpointid','action1endpointid','managedendpointid')
    $sn=Get-SerialKey (Get-ReportText $Fields @('serialnumber','biosserialnumber','systemserialnumber','biosserial','deviceserialnumber','action1serialnumber','serial'))
    if (!$sn -and ($Custom -or !$rid)) { return }
    if ($sn) {
        if (!$serialOwners[$sn]) { return }
        if ($rid -and $rid -ne $serialOwners[$sn]) { return }
        $rid=$serialOwners[$sn]
    }
    $dev=$ById[$rid]
    if (!$dev -or !$dev.Serial -or $serialOwners[$dev.Serial] -ne $rid) { return }
    foreach ($key in 'serialnumber','biosserialnumber','systemserialnumber','biosserial','deviceserialnumber','action1serialnumber','serial') {
        $other=Get-SerialKey $Fields[$key]
        if ($other -and $other -ne $dev.Serial) { return }
    }
    foreach ($key in 'endpointid','action1endpointid','managedendpointid') {
        if ($Fields[$key] -and ([string]$Fields[$key]).Trim() -ne $rid) { return }
    }
    return $dev
}
function Add-InventoryValue($Data,[string]$Field,[string]$Value) {
    if (!$Value -or $Value.Length -gt $MaxAttributeLength -or $Value -match '--For-Delete--') { return }
    # Conflicting values in different report rows must not depend on row order.
    if ($Data.ContainsKey($Field) -and $Data[$Field] -ine $Value) { $Data[$Field]='' }
    else { $Data[$Field]=$Value }
}
function Add-InventoryMac($Data,$Device,[string]$Class,[string]$Text) {
    foreach ($str in ($Text -split '[;,]')) {
        $addr=Normalize-Mac $str
        if (!$addr -or ([Convert]::ToInt32($addr.Substring(0,2),16) -band 2)) { continue }
        # Ignore any reported address also claimed by another managed machine.
        if ($macOwners.ContainsKey($addr) -and $macOwners[$addr] -ne $Device.SourceId) { continue }
        Index-Owner $Data.Media $addr $Class
    }
}
function Add-ReportRow($Fields,$Device,$Data,[string]$Label) {
    $custom=$Label -eq 'ClearPass inventory'
    if ($custom -or $Label -eq 'Hardware Summary') {
        Add-InventoryValue $Data Action1Model (Get-ReportText $Fields @('model','systemmodel','computermodel','devicemodel','productmodel','modelname'))
        Add-InventoryValue $Data Action1Manufacturer (Get-ReportText $Fields @('manufacturer','systemmanufacturer','computermanufacturer'))
        Add-InventoryValue $Data Action1DeviceType (Get-ReportText $Fields @('devicetype','computertype','chassistype','formfactor'))
        $asset=Get-ReportText $Fields @('assettag','smbiosassettag')
        if ($asset -and (Get-SerialKey $asset)) { Add-InventoryValue $Data Action1AssetTag $asset }
    }
    if ($custom -or $Label -in 'Hardware Summary','OS Information') {
        $release=Get-ReportText $Fields @('displayversion','windowsrelease','osrelease','osversion','operatingsystemversion','windowsversion')
        $build=Get-ReportText $Fields @('osbuild','buildnumber','osbuildnumber','windowsbuild','build','operatingsystembuild')
        $ntVersion=Get-ReportText $Fields @('osversion','operatingsystemversion','windowsversion','version')
        if ($ntVersion -match '^(?:10|6)\.\d+\.(\d{4,6}(?:\.\d{1,8})?)$') {
            $reportedBuild=$Matches[1]
            if (!$build -or $reportedBuild.StartsWith($build+'.')) { $build=$reportedBuild }
        }
        if ($release -match '^\d{2}H[12]$|^\d{4}$') { Add-InventoryValue $Data Action1OsVersion $release.ToUpperInvariant() }
        if ($build -match '^(?:(?:10|6)\.\d+\.)?([1-9]\d{3,5}(?:\.\d{1,8})?)$') {
            $build=$Matches[1]
            $ubr=Get-ReportText $Fields @('ubr','updatebuildrevision')
            if ($build -notmatch '\.' -and $ubr -match '^\d{1,8}$') { $build="$build.$ubr" }
            Add-InventoryValue $Data Action1OsBuild $build
        }
    }
    if ($custom -or $Label -in 'Hardware Summary','Computer AD Domains') {
        Add-InventoryValue $Data Action1Domain (Get-ReportText $Fields @('domain','domainname','addomain','dnsdomain','activedirectorydomain'))
    }
    if ($custom) {
        Add-InventoryMac $Data $Device WiFi (Get-ReportText $Fields @('wifimacaddress','wirelessmacaddress'))
        Add-InventoryMac $Data $Device Ethernet (Get-ReportText $Fields @('ethernetmacaddress','wiredmacaddress'))
    } elseif ($Label -eq 'Network Adapters') {
        $medium=Get-ReportText $Fields @('physicalmedium','ndisphysicalmedium','adaptertype','physicalmediatype','interfacetype')
        $perm=Get-ReportText $Fields @('permanentaddress','permanentmacaddress','permanentmac')
        $virtual=Get-ReportText $Fields @('virtual','isvirtual')
        if ($virtual -in 'yes','true','1') { return }
        if ($medium -match '^(Wi-?Fi|Wireless LAN|(?:Native )?802\.11|Wireless80211|Native80211)$') { Add-InventoryMac $Data $Device WiFi $perm }
        elseif ($medium -match '^(Ethernet|Ethernet 802\.3|802\.3|Ethernet8023)$') { Add-InventoryMac $Data $Device Ethernet $perm }
    }
}
function Read-InventoryReports($Inventory) {
    $byId=@{}
    $supplements=@{}
    foreach ($device in $Inventory) { $byId[$device.SourceId]=$device }
    if (!$byId.Count) { Write-Log 'No eligible devices for supplemental inventory.'; return }
    $plan=@{}

    if ($InventoryReportId) {
        $plan['ClearPass inventory']=$InventoryReportId
    } else {
        try {
            try { $catalog=@(Get-ReportPageSet 'report catalog' '' 'yes') }
            catch {
                if ([int]$_.Exception.Response.StatusCode -notin 400,422) { throw }
                $catalog=@(Get-ReportPageSet 'report catalog')
            }
            Find-InventoryReports $catalog $plan
        } catch { Write-Log 'Action1 report discovery unavailable. Check View Reports or use -InventoryReportId. Managed endpoint data is still available.' WARN }
    }
    if (!$plan.Count) { Write-Log 'No matching built-in reports discovered. Use -InventoryReportId for a simple inventory report.' WARN }
    foreach ($label in ($plan.Keys | Sort-Object)) {
        if (!$plan[$label]) { Write-Log "Ambiguous report name. Skipping $label." WARN; continue }
        try { $reportRows=@(Get-ReportPageSet $label $plan[$label]) }
        catch {
            $code=[int]$_.Exception.Response.StatusCode
            $why=if ($code) { "HTTP $code" } else { 'Incomplete or unreadable data' }
            Write-Log "Skipping $label. $why. Verify the report ID, scope and View Reports permission." WARN
            continue
        }
        $matched=0
        $issues=0
        $distinct=@{}
        $columns=@{}
        foreach ($record in $reportRows) {
            $fields=Convert-ReportFields $record
            foreach ($col in $fields.Keys) { $columns[$col]=$true }
            $device=Get-ReportDevice $fields $byId ($label -eq 'ClearPass inventory')
            if (!$device) { continue }
            $key=$device.SourceId
            if (!$supplements.ContainsKey($key)) { $supplements[$key]=@{Media=@{}} }
            $distinct[$key]=$true
            $matched++
            if ($fields.errormessage) { $issues++ }
            Add-ReportRow $fields $device $supplements[$key] $label
        }
        Write-Log "Report $label | Rows=$($reportRows.Count) | MatchedRows=$matched | Devices=$($distinct.Count) | CollectionWarnings=$issues"
        if ($FullLog -or !$matched) {
            $header=(($columns.Keys | Sort-Object | Select-Object -First 50) -join ', ')
            Write-Log "Report $label columns (normalized) | $header"
        }
        if (!$matched) { Write-Log 'No usable matches in scope. Use a simple report containing SerialNumber or an explicit endpoint ID. No hostname-only matches.' WARN }
    }
    foreach ($dev in $Inventory) {
        $data=$supplements[$dev.SourceId]
        if (!$data) { continue }
        $attrs=$dev.Attrs
        foreach ($field in 'Action1Model','Action1Manufacturer','Action1AssetTag','Action1DeviceType','Action1Domain','Action1OsVersion','Action1OsBuild') {
            if (!$data[$field]) { continue }
            if ($field -eq 'Action1OsBuild' -and $attrs.Action1OsVersion -match '^\d{2}H[12]$' -and
                $data.Action1OsVersion -and $attrs.Action1OsVersion -ne $data.Action1OsVersion) {
                Write-Log "Skipping build. Windows release differs between managed inventory and report | Serial=$(Safe-Label $dev.Serial)" WARN
                continue
            }
            if (!$attrs[$field] -or ($field -eq 'Action1OsBuild' -and $attrs[$field] -match '^\d{4,6}$' -and
                $data[$field].StartsWith($attrs[$field]+'.'))) {
                if ($field -eq 'Action1OsBuild') { $attrs[$field]=$data[$field] }
                else { Add-Action1Attribute -Attributes $attrs -Name $field -Value $data[$field] }
            }
        }
        foreach ($media in 'WiFi','Ethernet') {
            $addresses=@($data.Media.Keys | Where-Object { $data.Media[$_] -eq $media } | Sort-Object -Unique)
            $joined=$addresses -join '; '
            if ($joined -and $joined.Length -le $MaxAttributeLength) {
                Add-Action1Attribute -Attributes $attrs -Name "Action1$($media)MacAddress" -Value $joined
            }
        }
    }
    foreach ($field in 'OsVersion','OsBuild','Manufacturer','Model','DeviceType','AssetTag','Domain','WiFiMacAddress','EthernetMacAddress','Groups','Tags') {
        $count=0
        foreach ($dev in $Inventory) { if ($dev.Attrs["Action1$field"]) { $count++ } }
        Write-Log "Inventory coverage | Action1$field=$count/$($byId.Count)"
    }
    if ($InventoryReportId -and !$supplements.Count) {
        Write-Log 'The selected report supplied no matched rows. Existing optional values are retained. Managed endpoint reconciliation continues.' WARN
    }
}

function Get-Action1Inventory {
    param($Run,$Config,$DataLevel,$Action1RequestDelayMs,$InventoryReports,$InventoryReportId)
    $Action1BaseUrl=Get-SyncBaseUrl $Config.Action1BaseUrl
    $Action1ClientId=$Config.Action1ClientId
    $Action1ClientSecret=$Config.Action1ClientSecret
    $Action1OrgId=$Config.Action1OrgId
    foreach ($key in 'Action1ClientId','Action1ClientSecret','Action1OrgId') {
        if ([string]::IsNullOrWhiteSpace($Config[$key])) {throw "Missing $key"}
    }
    $session=@{Renew=[datetime]::MinValue}
    $health=@{Complete=($DataLevel -ne 'Core')}
    $sourceReads=@{Pages=0;Reports=0}
    $sourceIds=@{}
    $macOwners=@{}
    $serialOwners=@{}
    $Action1PageSize=100
    $MaxAction1PagesPerQuery=1000
    $MaxAttributeLength=1000
    $AttributePrefix='Action1'
    $FullLog=$Run.FullLog
    $all=@(Get-SourceList)
    $inventory=[Collections.Generic.List[object]]::new()
    $optional=@{
        Action1AssetTag=@('asset_tag','assetTag','smbios_asset_tag')
        Action1DeviceType=@('device_type','deviceType','chassis_type','form_factor')
        Action1Model=@('model_name','modelName','systemModel','computer_model','device_model')
        Action1OsBuild=@('os_build_number','osBuildNumber','buildNumber')
        Action1OsVersion=@('display_version','displayVersion','windows_release')
        Action1WiFiMacAddress=@('wifi_mac_address','wifiMacAddress','wireless_mac_address')
        Action1EthernetMacAddress=@('ethernet_mac_address','ethernetMacAddress','wired_mac_address')
    }
    foreach ($item in $all) {
        $id=Get-SourceId $item
        $sn=Get-SourceSerial $item
        $name=Get-FirstStringValue $item @('name','hostname','fqdn','computer_name','computerName','endpoint_name','display_name')
        $listed=@(Get-DeviceMacs $item | Sort-Object -Unique)
        $detail=$null
        if ($sn -and (!$Run.Serial -or $Run.Serial -eq $sn) -and
            ($DataLevel -in 'Full','Expanded' -or ($DataLevel -eq 'Selective' -and !$listed.Count))) {
            $detail=Get-SourceData -Id $id
            if (!$detail -or $detail.error -or $detail.errors -or $detail -is [array] -or (Get-SourceId $detail) -ne $id) { throw 'Invalid Action1 detail.' }
            $ds=Get-SourceSerial $detail
            if ($ds -and $sn -ne $ds) { throw 'Conflicting Action1 detail serial.' }
        }
        $addresses=@(Get-DeviceMacs $item $detail | Sort-Object -Unique)
        Index-Owner $serialOwners $sn $id
        foreach ($addr in $addresses) { Index-Owner $macOwners $addr $id }
        $attrs=@{Action1EndpointId=$id;Action1SerialNumber=$sn;Action1IsDeleted='false'}
        if ($sn) {
            foreach ($obj in @($item,$detail)) {
                if (!$obj) {continue}
                Add-FieldMapAttributes $attrs $obj
                foreach ($key in $optional.Keys) {
                    if (!$attrs[$key]) {
                        $value=Get-FirstStringValue $obj $optional[$key]
                        if ($key -like '*MacAddress') { $value=Normalize-Mac $value }
                        Add-Action1Attribute $attrs $key $value
                    }
                }
            }
            Add-Action1Attribute $attrs Action1Hostname $name
            if (!$attrs.Action1OsVersion -and $attrs.Action1OsName -match '(?i)\bWindows\b.*\(\s*(\d{2}H[12])\s*\)\s*$') {
                $attrs.Action1OsVersion=$Matches[1].ToUpperInvariant()
            }
            if ($addresses.Count) { $attrs.Action1MacAddresses=Limit-AttributeValue ($addresses -join '; ') }
        }
        $inventory.Add([pscustomobject]@{SourceId=$id;Serial=$sn;Name=$name;Attrs=$attrs;Addresses=$addresses;Listed=$listed})
        if ($inventory.Count % 100 -eq 0) { Write-Log "Action1 processed $($inventory.Count)/$($all.Count)" }
    }
    if ($InventoryReports -or $InventoryReportId) { Read-InventoryReports $inventory }
    $rows=foreach ($device in $inventory) {
        $a=$device.Attrs
        $row=New-InventoryDevice Action1 $device.Serial $device.SourceId Active $a $device.Addresses $device.Name $a.Action1Model $a.Action1OsName $a.Action1OsVersion $a.Action1AssetTag
        $row | Add-Member -NotePropertyName CreateMacs -NotePropertyValue $device.Listed
        $row
    }
    return @{Rows=@($rows);Counts=@{Action1=$all.Count};Complete=$health.Complete;Session=$session}
}

function Test-Action1Removal($Run,$Config,$Session,$Id,$Action1RequestDelayMs) {
    if (!$Id -or $Id -match '[\s/\\|?#]|^\.{1,2}$') {return $false}
    $Action1BaseUrl=Get-SyncBaseUrl $Config.Action1BaseUrl
    $Action1ClientId=$Config.Action1ClientId
    $Action1ClientSecret=$Config.Action1ClientSecret
    $Action1OrgId=$Config.Action1OrgId
    if ([datetime]::UtcNow.AddMinutes(1) -ge $Session.Renew) {
        $Session.Token=Get-Action1Token
        $Session.Renew=[datetime]::UtcNow.AddMinutes(50)
    }
    try { $null=Get-SourceData -Id $Id; return $false }
    catch { if ([int]$_.Exception.Response.StatusCode -eq 404) {return $true}; throw }
}
Export-ModuleMember -Function Get-Action1Inventory,Test-Action1Removal
