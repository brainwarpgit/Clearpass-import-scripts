#requires -Version 5.1
<#
.SYNOPSIS
    Reconcile Mosyle, Action1, GAM 7 and CrowdStrike with one ClearPass scan.
.DESCRIPTION
    Default is preview. Use -Apply for writes and -CreateMissing for creation.
    Only a complete, unfiltered all-source apply can record absence or deactivate.
.PARAMETER Source
    Defaults to Mosyle, Action1, ChromeOS and, once configured, CrowdStrike.
    CrowdStrike supplies attributes only. Selecting it alone limits updates
    to existing Known endpoints with a verified stored inventory identity.
.PARAMETER AllowInitialImport
    Use with -CreateMissing for a deliberate rebuild when a successful
    ClearPass scan returns zero endpoints or no usable inventory serials.
    All identity and MAC checks still apply. Omit from scheduled runs.
.PARAMETER RemoveLegacyAttributes
    After migrating ClearPass roles, remove recognized old attribute names
    where the prefixed replacements already exist. Preview without -Apply.
.PARAMETER LegacyAttributesOnly
    Use the original provider names for rollback. Cannot be used with cleanup.
.PARAMETER LogRetentionDays
    Keep combined sync logs and CSV reports for 30 days by default. Preview
    reports the number of expired files. Use -Apply to remove them or 0 to
    disable retention cleanup.
.EXAMPLE
    .\Sync-ClearPass.ps1 -FullLog -ExportCsv
.EXAMPLE
    .\Sync-ClearPass.ps1 -CreateMissing -AllowInitialImport -FullLog -ExportCsv
    Preview an initial import after intentionally clearing ClearPass.
.EXAMPLE
    .\Sync-ClearPass.ps1 -Source Mosyle,Action1 -Serial ABC123
.EXAMPLE
    .\Sync-ClearPass.ps1 -Source CrowdStrike -FullLog -ExportCsv
.EXAMPLE
    .\Sync-ClearPass.ps1 -CheckModules
    Reload local modules and check the planner and reporting features offline.
#>
[CmdletBinding()]
param(
    [ValidateSet('Mosyle','Action1','ChromeOS','CrowdStrike')][string[]]$Source=@('Mosyle','Action1','ChromeOS'),
    [string]$Serial,
    [switch]$Apply,
    [switch]$CreateMissing,
    [switch]$AllowInitialImport,
    [switch]$FullLog,
    [switch]$ExportCsv,
    [switch]$CheckModules,
    [switch]$LegacyAttributesOnly,
    [switch]$RemoveLegacyAttributes,
    [ValidateRange(1,100000)][int]$MaxPatches=10,
    [ValidateRange(0,365)][int]$MissingGraceDays=3,
    [ValidateRange(1,100)][int]$MaxInventoryDropPercent=20,
    [string]$GamPath='gam',
    [ValidateSet('Core','Selective','Full','Expanded')][string]$DataLevel='Selective',
    [switch]$InventoryReports,
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,249}\z')][string]$InventoryReportId,
    [ValidateRange(0,60000)][int]$Action1RequestDelayMs=2200,
    [ValidateRange(0,60000)][int]$ClearPassRequestDelayMs=250,
    [string]$LogDirectory='C:\bats\logs\ClearPassSync',
    [string]$StateDirectory=(Join-Path $PSScriptRoot '.sync-state'),
    [ValidateRange(0,36500)][int]$LogRetentionDays=30
)
$ErrorActionPreference='Stop'
if ($LegacyAttributesOnly -and $RemoveLegacyAttributes) {
    throw 'Choose either -LegacyAttributesOnly or -RemoveLegacyAttributes.'
}
# A reused PowerShell session can keep modules from the previous deployment.
# Reload dependencies before the modules that import them, including Transport.
$loadedModules=[ordered]@{}
foreach ($module in 'Logging','Device','Transport','Mosyle','Action1','ChromeOS','CrowdStrike','Inventory','ClearPass') {
    $loadedModules[$module]=Import-Module (Join-Path $PSScriptRoot "Modules/$module.psm1") -Scope Local -Force -PassThru -ErrorAction Stop
}
$adapterPlanner=& $loadedModules.Inventory { Test-Path -LiteralPath 'Function:\Resolve-AdapterGroup' }
$adapterReport=$loadedModules.Logging.ExportedFunctions['Add-SyncResult'].Parameters.ContainsKey('PrimaryEndpointId')
$logRetention=$loadedModules.Logging.ExportedFunctions.ContainsKey('Invoke-SyncLogRetention')
$providerAttributes=$loadedModules.Device.ExportedFunctions.ContainsKey('Get-SyncAttributeSchema') -and
    (& $loadedModules.Inventory { Test-Path -LiteralPath 'Function:\Set-ProviderAttributes' }) -and
    (& $loadedModules.ClearPass { Test-Path -LiteralPath 'Function:\Test-ProviderReadback' })
$falconSupport=$loadedModules.CrowdStrike.ExportedFunctions.ContainsKey('Get-CrowdStrikeInventory') -and
    $providerAttributes -and (Get-SyncAttributeSchema).CrowdStrikeFields.Count -eq 19 -and
    (& $loadedModules.Inventory { 'CrowdStrike' -notin $sourceOrder -and (Test-Path -LiteralPath 'Function:\Add-CrowdStrikeSupplement') }) -and
    (& $loadedModules.ClearPass { Test-Path -LiteralPath 'Function:\Test-CrowdStrikeTarget' })
$initialImportSupport=$loadedModules.ClearPass.ExportedFunctions.ContainsKey('Get-ClearPassInventory') -and
    $loadedModules.ClearPass.ExportedFunctions['Get-ClearPassInventory'].Parameters.ContainsKey('AllowEmpty')
$moduleSummary="Modules reloaded | PowerShell=$($PSVersionTable.PSVersion) | AdapterPlanner=$adapterPlanner | AdapterReport=$adapterReport | LogRetention=$logRetention | ProviderAttributes=$providerAttributes | CrowdStrike=$falconSupport | InitialImport=$initialImportSupport | Directory=$(Split-Path -Parent $loadedModules.Inventory.Path)"
if ($CheckModules) {
    Write-Output $moduleSummary
    foreach ($loaded in $loadedModules.Values) { Write-Output "$($loaded.Name) | $($loaded.Path)" }
}
if (!$adapterPlanner -or !$adapterReport -or !$logRetention -or !$providerAttributes -or !$falconSupport -or !$initialImportSupport) {
    throw "Incompatible matching or reporting modules. Update the entire Modules folder beside this script. $moduleSummary"
}
if ($CheckModules) { return }
if ($AllowInitialImport -and !$CreateMissing) {
    throw '-AllowInitialImport requires -CreateMissing.'
}

function Read-SyncSettings {
    $path=Join-Path $PSScriptRoot 'secrets.psd1'
    $localData=@{}
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        try { $localData=Import-PowerShellDataFile -LiteralPath $path -ErrorAction Stop }
        catch {throw 'Unable to load local settings.'}
    }
    $config=@{Action1BaseUrl='https://app.action1.com/api/3.0';ClearPassBaseUrl='https://clearpass.dcchoctaws.net/api'}
    $envNames=@{
        MosyleEmail='MOSYLE_EMAIL';MosylePassword='MOSYLE_PASSWORD';MosyleAccessToken='MOSYLE_ACCESS_TOKEN'
        Action1ClientId='ACTION1_CLIENT_ID';Action1ClientSecret='ACTION1_CLIENT_SECRET';Action1OrgId='ACTION1_ORG_ID'
        Action1BaseUrl='ACTION1_BASE_URL';ClearPassBaseUrl='CLEARPASS_BASE_URL';ClearPassClientId='CLEARPASS_CLIENT_ID'
        ClearPassClientSecret='CLEARPASS_CLIENT_SECRET';ClearPassAccessToken='CLEARPASS_ACCESS_TOKEN'
    }
    foreach ($key in $envNames.Keys) {
        # Never pair one integration's client with a different integration's secret.
        $section=$localData
        if ($key -like 'Action1*') { $section=$localData.Action1 }
        if ($key -like 'ClearPass*' -and $localData.ClearPass) { $section=$localData.ClearPass }
        if ($section -and $section[$key]) { $config[$key]=$section[$key] }
        $value=[Environment]::GetEnvironmentVariable($envNames[$key])
        if ($value) { $config[$key]=$value }
    }
    # This pair belongs only to the GovCloud client. Never borrow a different login.
    $config.CrowdStrikeClientId=([string]$localData.CrowdStrike.CrowdStrikeClientId).Trim()
    $config.CrowdStrikeClientSecret=[string]$localData.CrowdStrike.CrowdStrikeClientSecret
    return $config
}

function Get-ScopeKey($Settings) {
    $value="$($Settings.ClearPassBaseUrl)|$($Settings.Action1BaseUrl)|$($Settings.Action1OrgId)|$($Settings.MosyleEmail)|$GamPath"
    $hash=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($value))).Replace('-','') }
    finally { $hash.Dispose() }
}

function Save-SyncHistory($History,$Path) {
    $temp="$Path.$([Guid]::NewGuid().ToString('N')).tmp"
    try {
        $History | Export-Clixml -LiteralPath $temp -Depth 6 -Encoding UTF8
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temp,$Path,[Management.Automation.Language.NullString]::Value) }
        else { [IO.File]::Move($temp,$Path) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}

$filter=Get-SerialKey $Serial
if ($PSBoundParameters.ContainsKey('Serial') -and !$filter) {throw 'Supply a usable serial number.'}
$requested=@('Mosyle','Action1','ChromeOS','CrowdStrike' | Where-Object {$_ -in $Source})
if (!$requested.Count) {throw 'Select at least one inventory source.'}
$lock=$null
$run=$null
$desktop=$PSVersionTable.PSEdition -eq 'Desktop'
if ($desktop) { $oldTls=[Net.ServicePointManager]::SecurityProtocol }
$stage='initialization'
try {
    if ($desktop) { [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12 }
    $null=New-Item -ItemType Directory -Path $LogDirectory -Force
    $null=New-Item -ItemType Directory -Path $StateDirectory -Force
    $StateDirectory=(Get-Item -LiteralPath $StateDirectory).FullName
    $lock=[IO.File]::Open((Join-Path $StateDirectory 'sync.lock'),'OpenOrCreate','ReadWrite','None')
    $stamp=Get-Date -Format 'yyyyMMdd-HHmmss-fff'
    $run=@{
        LogFile=(Join-Path $LogDirectory "ClearPassSync-$stamp.log");Clock=[Diagnostics.Stopwatch]::StartNew()
        Mode=$(if ($Apply) {'APPLY'} else {'PREVIEW'});Apply=[bool]$Apply;CreateMissing=[bool]$CreateMissing
        Outcome='FAILED';Warnings=0;Serial=$filter;FullLog=[bool]$FullLog;MaxPatches=$MaxPatches;Writes=0;Limited=$false
        LegacyOnly=[bool]$LegacyAttributesOnly;RemoveLegacy=[bool]$RemoveLegacyAttributes;GraceDays=$MissingGraceDays;Now=[datetime]::UtcNow
        Failed=@();Results=[Collections.Generic.List[object]]::new();EndpointCount=0;Action1Delay=$Action1RequestDelayMs
        AllSources=$false;AllowDeactivation=$false;AllowAbsence=$false;CanCreate=$false
    }
    $stage='loading settings'
    $config=Read-SyncSettings
    $falconConfigured=[bool]($config.CrowdStrikeClientId -or $config.CrowdStrikeClientSecret)
    if ($falconConfigured -and !$PSBoundParameters.ContainsKey('Source')) { $requested+='CrowdStrike' }
    $run.SupplementOnly=($requested.Count -eq 1 -and $requested[0] -eq 'CrowdStrike')
    Write-SyncLog $run "$($run.Mode) | Sources=$($requested -join ',') | Serial=$filter | MaxPatches=$MaxPatches | CreateMissing=$CreateMissing | AllowInitialImport=$AllowInitialImport"
    Write-SyncLog $run "Run log $($run.LogFile)"
    Write-SyncLog $run $moduleSummary
    Write-SyncLog $run "LegacyAttributesOnly=$LegacyAttributesOnly | RemoveLegacyAttributes=$RemoveLegacyAttributes"
    Invoke-SyncLogRetention $run $LogRetentionDays
    $collected=@{}
    $counts=@{}
    $complete=$true
    foreach ($provider in $requested) {
        $stage="collecting $provider"
        try {
            $result=switch ($provider) {
                'Mosyle' { Get-MosyleInventory $run $config }
                'Action1' { Get-Action1Inventory $run $config $DataLevel $Action1RequestDelayMs $InventoryReports $InventoryReportId }
                'ChromeOS' { Get-ChromeOSInventory $run $GamPath }
                'CrowdStrike' { Get-CrowdStrikeInventory $run $config }
            }
            if (!$result.Rows.Count) {throw 'Empty source inventory.'}
            $collected[$provider]=$result
            if (!$result.Complete) { $complete=$false }
            foreach ($k in $result.Counts.Keys) { $counts[$k]=$result.Counts[$k] }
            Write-SyncLog $run "$provider inventory=$($result.Rows.Count) | Complete=$($result.Complete)"
        } catch {
            $run.Failed+=$provider
            # Only include fixed diagnostic strings. Server messages may contain credentials.
            $hint=switch ($provider) {
                'Mosyle' {'Check Manager API credentials and completeness of both iOS and Mac inventory.'}
                'Action1' {'Check the organization, OAuth credentials and managed endpoint list.'}
                'ChromeOS' {'Check GAM 7, the running account, credentials and CSV column names.'}
                'CrowdStrike' {'Check the GovCloud client credentials, Hosts read scope and host pagination.'}
            }
            Write-SyncLog $run "$provider failed at line $($_.InvocationInfo.ScriptLineNumber) ($($_.Exception.GetType().Name), HTTP $([int]$_.Exception.Response.StatusCode)). No deactivations this run. $hint" ERROR
        }
    }
    if (!$collected.Count) { throw 'No usable inventories.' }
    $run.AllSources=(!$run.Failed.Count -and $collected.Mosyle -and $collected.Action1 -and $collected.ChromeOS)
    $run.AllowDeactivation=($run.AllSources -and !$filter -and $complete)
    $run.AllowAbsence=$run.AllowDeactivation
    $stage='reading prior inventory'
    $path=Join-Path $StateDirectory ("history-$(Get-ScopeKey $config).xml")
    $history=@{Counts=@{};Entries=@{}}
    if ($run.AllowDeactivation -and (Test-Path -LiteralPath $path)) {
        $history=Import-Clixml -LiteralPath $path
        if ($history.Entries -isnot [hashtable] -or $history.Counts -isnot [hashtable]) { throw 'Invalid sync history.' }
        foreach ($key in $counts.Keys) {
            $last=$history.Counts[$key]
            if ($last -and $counts[$key] -lt ($last*(1-$MaxInventoryDropPercent/100.0))) {
                $run.AllowAbsence=$false
                Write-SyncLog $run "$key inventory fell from $last to $($counts[$key]). Missing-device processing suspended." WARN
            }
        }
    }
    $stage='ClearPass authentication'
    $connection=Connect-SyncClearPass $run $config
    $stage='shared ClearPass inventory'
    $endpoints=Get-ClearPassInventory $run $connection -AllowEmpty:$AllowInitialImport
    $serialFields=(Get-SyncAttributeSchema).SerialFields
    foreach ($ep in $endpoints) {
        foreach ($field in $serialFields) {
            if (Get-SerialKey $ep.Attributes[$field]) { $run.CanCreate=$true; break }
        }
        if ($run.CanCreate) { break }
    }
    if (!$run.CanCreate) {
        if ($AllowInitialImport) {
            $run.CanCreate=$true
            Write-SyncLog $run 'Initial import enabled. No usable ClearPass serial attributes visible. Each new endpoint still requires a verified MAC lookup 404.' WARN
        } else {
            Write-SyncLog $run 'No usable ClearPass serial attributes visible. Creation suspended.' WARN
        }
    }
    $stage='identity checks and planning'
    $plan=New-SyncPlan $run $collected $endpoints $history $config
    Write-SyncLog $run "Decisions=$($plan.Count) | Allow inactive changes=$($run.AllowDeactivation) | Allow absence=$($run.AllowAbsence)"
    $stage='ClearPass execution'
    Invoke-ClearPassPlan $run $connection $plan $ClearPassRequestDelayMs
    if ($Apply -and $run.AllowDeactivation) {
        $stage='saving verified membership'
        foreach ($job in $plan) {
            if (!$job.Verified) {continue}
            $id=$job.Verified.Id
            if ($job.Goal -eq 'Known') {
                $history.Entries[$id]=@{Key=(Get-EndpointFingerprint $job.Verified $job.Serial);Since=''}
            } else { $history.Entries.Remove($id) }
        }
        if ($run.AllowAbsence) { $history.Counts=$counts }
        Save-SyncHistory $history $path
    }
    $run.Outcome=if ($run.Failed.Count -or $run.Limited) {'PARTIAL'} elseif ($run.Warnings -or !$run.AllowAbsence) {'COMPLETED WITH WARNINGS'} else {'SUCCESS'}
} catch {
    $why="Failed during $stage ($($_.Exception.GetType().Name), HTTP $([int]$_.Exception.Response.StatusCode), line $($_.InvocationInfo.ScriptLineNumber))."
    if ($run) { Write-SyncLog $run $why ERROR }
    throw $why
} finally {
    try { if ($run) { Complete-SyncLog $run $ExportCsv } }
    finally {
        if ($lock) { $lock.Dispose() }
        if ($desktop) { [Net.ServicePointManager]::SecurityProtocol=$oldTls }
    }
}
if ($run.Outcome -eq 'PARTIAL') { throw 'Partial sync. Review the source failures or write limit in the run log.' }
