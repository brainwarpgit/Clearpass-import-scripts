# ClearPass inventory sync

`Sync-ClearPass.ps1` combines Mosyle Manager, Action1, ChromeOS and
supplemental CrowdStrike Falcon attributes.
It matches devices by serial number for EAP-TLS inventory checks. A single
paginated ClearPass scan serves all selected sources. Individual endpoint
lookups check identities and verify writes.

## Start with a preview

Deploy `Sync-ClearPass.ps1` and the whole `Modules` directory together. The
script reloads all nine modules on each invocation, including when the same
PowerShell session stays open during an update. Check the deployment offline
before starting a full run.

```powershell
.\Sync-ClearPass.ps1 -CheckModules
```

Confirm the displayed folder is your intended deployment and look for
`AdapterPlanner=True`, `AdapterReport=True`, `LogRetention=True`,
`ProviderAttributes=True`, `CrowdStrike=True` and `InitialImport=True`. These
checks confirm the loaded modules support the script's features. This
command exits before reading credentials, starting GAM, contacting services
or accessing logs or state files.

Run from this directory in Windows PowerShell 5.1 under the account configured
for GAM 7. The default run contacts live inventory services and writes local
logs. It leaves ClearPass endpoints and membership history unchanged.

```powershell
.\Sync-ClearPass.ps1 -FullLog -ExportCsv
.\Sync-ClearPass.ps1 -Serial ABC123 -FullLog
.\Sync-ClearPass.ps1 -Source Mosyle
.\Sync-ClearPass.ps1 -Source Action1,ChromeOS -InventoryReports
```

For a controlled pilot, first review the proposed changes and any conflicts.
Verify the API client's read and write permissions, the endpoint attribute
dictionary, and how the ClearPass policy handles `Known` and `Unknown`.
Pause legacy writers before a live apply. These commands change ClearPass.

```powershell
.\Sync-ClearPass.ps1 -Apply -Serial ABC123 -MaxPatches 1
.\Sync-ClearPass.ps1 -Apply -CreateMissing -MaxPatches 10 -ExportCsv
```

### Initial import after clearing ClearPass

By default, an empty endpoint list stops the run. If endpoints exist but
none has a usable inventory serial, the sync suspends creation and can
still update verified MAC matches. This protects against creating duplicates
when the API account cannot see the full repository.

For an intentional rebuild, confirm the target server and API visibility.
Use `-AllowInitialImport` together with `-CreateMissing` for this run only.
Start with the full preview and check the `WouldCreate` and `WouldUpdate` rows.

```powershell
.\Sync-ClearPass.ps1 -CreateMissing -AllowInitialImport -FullLog -ExportCsv
```

The log warns `Initial import enabled` when the scan finds no usable serials
and the override takes effect. Failed or incomplete ClearPass scans still stop
the run. Creation still requires a valid owner serial, an uncontested MAC
and a fresh MAC lookup returning HTTP 404. CrowdStrike can supplement an
owner's creation in the same request and cannot create a device by itself.

To test one proposed creation, replace `ABC123` with a reviewed serial from
the preview. This command **writes to ClearPass** and verifies the result.

```powershell
.\Sync-ClearPass.ps1 -Serial ABC123 -Apply -CreateMissing -AllowInitialImport -MaxPatches 1 -FullLog -ExportCsv
```

After a `VerifiedCreate` or `VerifiedUpdate`, run the next full preview with
`.\Sync-ClearPass.ps1 -CreateMissing -FullLog -ExportCsv`. If the new serial
is still invisible, check the API account's access to endpoint attributes
before proceeding. Keep `-AllowInitialImport` out of scheduled jobs.

### Configuration

Keep the ignored `secrets.psd1` beside the script. Protect it with filesystem
permissions. Use the existing sections and add the CrowdStrike section when ready.

| Connection | Keys in the data file |
| --- | --- |
| Mosyle Manager v2 | Top-level `MosyleEmail`, `MosylePassword`, `MosyleAccessToken` |
| Action1 | `Action1` section with `Action1BaseUrl`, `Action1ClientId`, `Action1ClientSecret`, `Action1OrgId` |
| ChromeOS | GAM 7 uses the running account's configuration. Set `-GamPath` if `gam` is outside PATH. |
| CrowdStrike Falcon | `CrowdStrike` section with `CrowdStrikeClientId` and `CrowdStrikeClientSecret` |
| Shared ClearPass | Top-level `ClearPassClientId` and `ClearPassClientSecret` by default. Optionally add a dedicated `ClearPass` section with `ClearPassBaseUrl` and either `ClearPassAccessToken` or both OAuth keys. |

The shared connection uses the original Mosyle ClearPass server by default.
The URL may include the final `/api`. A dedicated ClearPass section replaces the
top-level pair. A supplied bearer token takes priority over OAuth. The combined
job never borrows the Action1 or Chromebook ClearPass login. It needs visibility
of the **entire endpoint repository** including attributes. Check the account's
permission to read by ID and MAC, update endpoints and create if enabled.

Nonempty process variables override the corresponding settings. Supported
names are `MOSYLE_EMAIL`, `MOSYLE_PASSWORD`, `MOSYLE_ACCESS_TOKEN`,
`ACTION1_BASE_URL`, `ACTION1_CLIENT_ID`, `ACTION1_CLIENT_SECRET`, `ACTION1_ORG_ID`,
`CLEARPASS_BASE_URL`, `CLEARPASS_CLIENT_ID`, `CLEARPASS_CLIENT_SECRET` and
`CLEARPASS_ACCESS_TOKEN`. Verify the target and credential set together when
using an environment override.

### CrowdStrike GovCloud setup

Use a dedicated Falcon API client with [Hosts read access](https://developer.crowdstrike.com/api-reference/collections/hosts/).
The collector uses [the US-GOV region](https://developer.crowdstrike.com/falcon-mcp/getting-started/credentials)
at `https://api.laggar.gcw.crowdstrike.com`. Fill in these two entries
inside the outer hashtable in the local `secrets.psd1` on the sync host.

```powershell
CrowdStrike = @{
    CrowdStrikeClientId = ''
    CrowdStrikeClientSecret = ''
}
```

The default schedule continues with three sources while both entries are
empty. Once populated, the default includes all four. A partially filled
pair fails the CrowdStrike collection. If a scheduled command specifies
`-Source`, add `CrowdStrike` to that list or omit `-Source` for all configured
sources. No environment override is used for this pair.

Preview CrowdStrike alone to check collection and then preview the full
merge to detect conflicts across inventories. Both commands leave ClearPass
unchanged. The second previews creations from the three inventory owners only.

```powershell
.\Sync-ClearPass.ps1 -Source CrowdStrike -FullLog -ExportCsv
.\Sync-ClearPass.ps1 -CreateMissing -FullLog -ExportCsv
```

Look for `Inventory coverage` in the log. Each CrowdStrike field has a count
of hosts with a usable value out of all hosts collected, before matching.
The collector authenticates with OAuth2 and reads the combined Hosts
endpoint in pages. It uses the returned `next` cursor and checks for repeated
IDs, inconsistent totals, API errors and missing pages. As with other selected
sources, a failed scan makes the run partial and suspends cleanup.

**CrowdStrike adds reporting fields only.** Action1, Mosyle and ChromeOS
determine which devices belong in ClearPass. The sync first plans their
changes. It then matches Falcon data to each planned Known primary using
the inventory owner's serial, ignoring case and surrounding spaces.
New endpoints receive the fields in the original POST. Unknown-to-Known
promotions and updates to existing Known endpoints receive them in the
same PATCH. Each combined write counts once toward `-MaxPatches`.

- A Falcon record cannot create an endpoint, change its status or keep an
  inactive or missing device Known, even with `-Apply -CreateMissing`.
  Creation still requires an eligible owner MAC and a fresh 404 lookup.
- A different or missing MAC is fine. Falcon MACs and IDs never select an
  endpoint or authorize creation. Missing or repeated Falcon serials
  skip the supplement. Conflicting stored Falcon identifiers are reported
  for review. These cases leave the owner decisions intact.
- With `-Source CrowdStrike` alone, the stored endpoint must be uniquely
  matched, Known and have an owner's matching serial, ID and active state.
  A generic serial alone is insufficient. This mode only updates
  `CrowdStrike_` fields and never advances membership history.
- A Falcon row without an eligible target is logged as `Skipped`. See
  `CrowdStrike supplement` for matched, skipped and review totals. A match
  only results in a write if a value actually changed. Missing Falcon rows
  leave previously recorded reporting values in place.

| Falcon API field | ClearPass attribute | Priority |
| --- | --- | --- |
| `device_id` | `CrowdStrike_Device_ID` | Essential |
| `serial_number` | `CrowdStrike_Serial_Number` | Essential |
| `hostname` | `CrowdStrike_Hostname` | Essential |
| `mac_address` | `CrowdStrike_MAC_Address` | Recommended |
| `system_manufacturer` | `CrowdStrike_Manufacturer` | Recommended |
| `system_product_name` | `CrowdStrike_Model` | Recommended |
| `machine_domain` | `CrowdStrike_Domain` | Recommended |
| `platform_name` | `CrowdStrike_Platform` | Essential |
| `os_version` | `CrowdStrike_OS_Version` | Essential |
| `os_build` | `CrowdStrike_OS_Build` | Recommended |
| `product_type_desc` | `CrowdStrike_Product_Type` | Recommended |
| `tags` | `CrowdStrike_Tags` | Recommended |
| `agent_version` | `CrowdStrike_Agent_Version` | Essential |
| `first_seen` | `CrowdStrike_First_Seen` | Recommended |
| `status` | `CrowdStrike_Status` | Essential |
| `provision_status` | `CrowdStrike_Provision_Status` | Essential |
| `reduced_functionality_mode` | `CrowdStrike_Reduced_Functionality_Mode` | Essential |
| `safe_mode` | `CrowdStrike_Safe_Mode` | Recommended |
| `device_policies` | `CrowdStrike_Policy_Information` | Optional |

Confirm the names in your ClearPass endpoint dictionary before applying.
Priorities describe reporting needs. A missing descriptive field leaves its
previous value alone. The sync normalizes valid MACs, formats first seen
in UTC and sorts tags and policy type/ID pairs. For example, a policy
summary might contain `prevention=p1; sensor_update=s2`. Changing only a
policy timestamp or list order causes no write. Tag or policy summaries
over 1,000 characters are omitted and counted in the log. CrowdStrike
fields always use their prefix, even in legacy mode, and are excluded
from legacy attribute removal.

### Attributes for ClearPass roles

The combined sync writes each source's fields on the same primary endpoint.
A confirmed co-managed device keeps both sets of fields. New writes omit
the shared `Inventory ...` copies. The CSV still lists the contributing
sources. The script does not create or change ClearPass dictionaries,
authentication sources or role mappings.

| Source | Serial to match | Provider ID | Provider state |
| --- | --- | --- | --- |
| Action1 | `Action1_SerialNumber` | `Action1_EndpointId` | `Action1_IsDeleted` |
| Mosyle | `Mosyle_serial_number` | `Mosyle_deviceudid` | `Mosyle_is_deleted`, `Mosyle_status`, `Mosyle_ManagementStatus` |
| ChromeOS | `Chrome_Serial_Number` | `Chrome_Device_ID` | `Chrome_Status` |

For EAP-TLS, check the endpoint's `Known` status as well as the relevant
source's serial and state. A serial can remain on a retired adapter or an
inactive device. Provider fields reflect the last available inventory.
A co-managed endpoint can remain Known through another active owner.
Exclude `CrowdStrike_Serial_Number` from EAP-TLS inventory lookups.

Each suffix keeps its original spelling and capitalization. Spaces become
underscores. For example, `Google Device ID` becomes `Chrome_Device_ID` and
`Mosyle osversion` becomes `Mosyle_osversion`. The other suffixes are listed
below. See [Modules/Device.psm1](Modules/Device.psm1) for the full mapping.

| Prefix | Additional suffixes |
| --- | --- |
| `Action1_` | `EndpointName`, `Hostname`, `Domain`, `Platform`, `OsName`, `OsVersion`, `OsBuild`, `Architecture`, `Manufacturer`, `Model`, `AgentVersion`, `AgentInstalled`, `Groups`, `Tags`, `AssetTag`, `DeviceType`, `WiFiMacAddress`, `EthernetMacAddress`, `MacAddresses` |
| `Mosyle_` | `wifi_mac_address`, `ethernet_mac_address`, `asset_tag`, `tags`, `os`, `device_name`, `device_model`, `device_type`, `model_name`, `osversion`, `BuildVersion`, `is_supervised` |
| `Chrome_` | `Model`, `OU`, `Asset_ID`, `Location`, `chromeOsType`, `OS_Version`, `Platform_Version`, `Firmware_Version`, `MAC`, `ethernetMacAddress`, `ethernetMacAddress0` |

### Migrating existing endpoints

1. Check the new keys in the ClearPass endpoint dictionary. Preview a known
   serial and pilot the new fields with one write. Substitute an actual serial.

   ```powershell
   .\Sync-ClearPass.ps1 -Serial ABC123 -FullLog -ExportCsv
   .\Sync-ClearPass.ps1 -Serial ABC123 -Apply -MaxPatches 1
   ```

2. Verify the prefixed values in ClearPass. Roll out the normal apply to
   populate the remaining devices. Existing old fields are retained during
   this step and may be stale. New endpoints get only the new names.
   Update and test every role, lookup and report that used the old fields
   before cleanup. Keep legacy jobs paused.
3. Preview cleanup, inspect the `Remove <field>` entries in the CSV's
   `Fields` column and pilot the removal on a migrated endpoint.

   ```powershell
   .\Sync-ClearPass.ps1 -RemoveLegacyAttributes -FullLog -ExportCsv
   .\Sync-ClearPass.ps1 -RemoveLegacyAttributes -Serial ABC123 -Apply -MaxPatches 1
   ```

4. To clean the remaining migrated endpoints, add `-RemoveLegacyAttributes`
   to your normal all-source apply with your chosen write cap. Each phase
   can generate one PATCH per changed endpoint. An unchanged rerun writes
   nothing. The switch can be dropped once cleanup is complete.

Cleanup only retires mapped fields with a stored replacement and matching
prefixed serial and ID from a previous run. Optional values such as a missing
adapter can transfer from a verified old identity. An all-source run also
removes the eight former shared copies when all stored owners are accounted
for. These are `Inventory Serial Number`, `Inventory Source`, `Inventory Active`,
`Inventory Device Name`, `Inventory Device Model`, `Inventory OS`,
`Inventory OS Version` and `Inventory Asset Tag`. A source filter preserves
these shared fields and unselected sources. Failures in inventory collection
suspend attribute removal. Generic `Serial Number`, custom fields, secondary
adapter attributes and skipped or disputed records are preserved.

The sync uses the [ClearPass endpoint PATCH removal marker documented by HPE](https://arubanetworking.hpe.com/techdocs/ClearPass/CP_ReleaseNotes_6.x.x/Content/ReleaseNotes/Resolved/Resolved-6.9.2.htm)
and checks that each removed key is absent on readback. A mismatch stops
the run. All identity checks read both generations of names. For rollback,
`-LegacyAttributesOnly` writes original provider names without shared copies
and cannot be combined with `-RemoveLegacyAttributes`.

### Inventory and matching rules

- Mosyle reads iOS and Mac inventory, retaining the 17 input fields defined
  in [AGENTS.md](AGENTS.md). Pending or unenrolled status alone does not
  deactivate a device. The deletion flag must be explicit.
- Action1 uses `Action1_` attributes. The default `-DataLevel Selective`
  reads details for eligible devices with no listed MAC. `Full` and `Expanded`
  fetch details for every eligible device in scope. `Core` reads only the list
  and disables deactivation. Optional `-InventoryReports` or
  `-InventoryReportId` supplies additional descriptive data. Report-only and
  detail-only addresses never supply a new endpoint's primary MAC.
- GAM 7 queries provisioned, disabled and deprovisioned ChromeOS devices and
  maps GAM fields to `Chrome_` attributes. Mac hardware identified by the
  Google model is logged as `Skipped` with reason `Mac hardware excluded from ChromeOS`
  for every Google status. Those records cannot supply a MAC, block a match
  as a duplicate, or trigger cleanup. Mosyle and Action1 can still manage
  the same Mac under the normal identity checks.
- For supported ChromeOS hardware, only Google `ACTIVE` is active. Eligibility
  is independent of the last sync and enrollment dates. Missing-device grace
  applies only to inventory absence.
  For `DISABLED` and `DEPROVISIONED`, a full run checks the Google serial and
  device ID against a unique ClearPass endpoint. When all owners explicitly
  report inactivity and identity checks pass, it proposes `WouldMarkUnknown`
  immediately. Applying that change marks the endpoint `Unknown` for scheduled
  ClearPass cleanup. A manually disabled ClearPass endpoint stays disabled.
  Inactive records without a matching endpoint are skipped. Historical adapter
  addresses are diagnostic only. Incomplete identities still reserve MACs.
- A unique serial match updates the existing ID even when its MAC changes
  or identified devices share an adapter. The primary MAC stays in place.
  Wi-Fi and Ethernet are inventory attributes. A unique uncontested MAC can
  supply a missing serial on an existing endpoint. New devices need a valid
  source MAC and a confirmed MAC lookup 404. The sync also requires a visible
  ClearPass inventory serial unless you explicitly enable an
  [initial import](#initial-import-after-clearing-clearpass).
  One primary endpoint is created. Shared MACs cannot establish a new
  identity. Incomplete identities and contradictory serials still block changes.
- A verified active owner keeps a device Known. If all owners explicitly
  report inactivity, the full sync can mark the endpoint Unknown immediately.
  Unrelated records remain untouched. The script never deletes endpoints or
  automatically consolidates ambiguous legacy duplicates.

### Duplicate inventory serials

The sync trims serials and compares them without regard to case. If a serial
occurs more than once within any selected owner inventory, the entire group is
skipped, even when MACs and endpoint IDs match. No record in the group is created,
updated or marked Unknown. Existing Known endpoints stay Known. Multiple
serial attributes on the same endpoint count once when they agree.

For a serial reported once by each of several owners, every pair must share
a current MAC exclusive to that serial or have both provider IDs verified on one serial-matched
ClearPass endpoint. All other conflict checks still apply. Use an all-source
preview to check for collisions across all configured inventories.

Filter the CSV for `DuplicateSerial=True`. Each affected inventory row shows
its source, device name when available, `SourceId`, serial and reason. The log
lists the matching ClearPass IDs and totals for duplicate groups and skipped
inventory rows. A corrected serial is reconsidered on the next scan. If its
MAC or provider ID still points to an endpoint with a different stored serial,
the sync holds the conflict for review. Verify that mapping before correcting
the ClearPass record. No device names or serials are permanently excluded.

### Multiple ClearPass endpoints for one device

Run a full preview with `-FullLog -ExportCsv` to see adapter cleanup decisions.
Source or serial filters, incomplete inventories, a failed provider and the
inventory drop safeguard all suspend this cleanup.

1. Every ClearPass record must have the same serial across all populated
   serial fields. Each must also match a provider device ID or an uncontested
   current adapter from that inventory. Action1 report and detail data alone
   cannot prove adapter ownership. Conflicting IDs, a shared endpoint MAC,
   unverified ownership or a manually disabled record hold the whole group.
2. For an active device, select a current adapter before an older one. Among
   equally current records, prefer an existing Known endpoint, then a clearly
   identified Wi-Fi adapter. If there is still a tie, skip the group.
3. Keep the primary endpoint's MAC, apply the device's inventory attributes
   and verify that it is Known. Before each secondary status change, re-read
   both records. A changed record, failed verification or exhausted write
   limit prevents that cleanup. Only the secondary's status changes to
   Unknown. ClearPass handles scheduled deletion. If all owners explicitly
   report inactivity, each verified endpoint follows the normal inactive rules.

Filter the CSV for `AdapterRole=Secondary` and `Action=WouldMarkUnknown`.
`EndpointId` identifies the proposed cleanup target and `PrimaryEndpointId`
identifies the retained endpoint. A separate secondary adapter summary in
the log distinguishes cleanup from inactive devices. An additional MAC-only
record without a confirmed serial is left unchanged.

### Absence and failure handling

Only unfiltered applies with all three complete owner inventories and no
failed scans can advance membership history. Enabling or omitting Falcon
leaves the owner baseline unchanged. The first such apply establishes a baseline for observed
endpoints. Legacy records never verified by the combined job are held for
review if absent. An absence starts a local timer. A subsequent complete scan
must confirm absence after `-MissingGraceDays` (default 3). Even zero requires
another observation. Action1 also needs a 404 for the original managed ID.
An inventory drop exceeding `-MaxInventoryDropPercent` (default 20) in either
Mosyle platform, Action1 or active ChromeOS devices suspends absence processing
and protects the previous baseline. Explicit inactivity is handled separately.

Keep `-StateDirectory` (default `.sync-state` beside the script) private and
persistent. It holds an exclusive run lock and scoped membership history.
Use a separate directory per environment and keep the same GAM account.
Loss of history requires rebuilding membership. A partial source selection or
failed source never proves absence. Other verified active updates may continue.

### Operations

- Preview all proposed changes regardless of the write limit. `-Apply` permits
  updates. Add `-CreateMissing` to include new devices. The shared
  `-MaxPatches` default is 10 write attempts. Inactive decisions run first,
  then Known promotions and adapter groups, creations and routine updates.
  Each primary write and secondary write counts separately.
- The default `-LogDirectory` is `C:\bats\logs\ClearPassSync`. Each run writes
  a timestamped log. `-ExportCsv` adds an endpoint report. `-FullLog` includes
  unchanged records. Keep the directory private.
- `-LogRetentionDays` defaults to **30**. Preview reports expired file counts.
  Each `-Apply` removes expired files at startup, even for filtered runs or
  when no endpoint needs updating. Use `-LogRetentionDays 60` to keep files
  for 60 days or `-LogRetentionDays 0` to disable cleanup.
- Retention uses the last modification time in UTC. It covers only
  `ClearPassSync-yyyyMMdd-HHmmss-fff.log` and the corresponding `.csv` files
  directly in the configured log folder. It skips the current run, links
  and subfolders. The log lists expired and removed counts. Cleanup failures
  produce warnings and the sync continues. This local cleanup leaves the
  ClearPass audit log and sync history untouched.
- The log starts with the loaded module directory and PowerShell version.
  Look for `Review reason` totals at the end. A `Review` entry leaves the
  endpoint unchanged. Only `WouldMarkUnknown` previews a transition to
  Unknown. An apply recalculates the plan from current inventory.
- The log summarizes ChromeOS decisions by `GoogleStatus`. In the log and CSV,
  `SharedReportedMac` includes overlaps with historical adapters, while
  `SharedMacReview` flags current claims that require review. A serial with
  multiple shared adapters counts once. `PreviousStatus` is the prior ClearPass
  status. Look for `WouldMarkUnknown` in previews and `VerifiedMarkUnknown`
  after writes. Use the full all-source preview to see cleanup decisions.
- `-Action1RequestDelayMs` defaults to 2200 and `-ClearPassRequestDelayMs`
  defaults to 250 after writes. Read retries are bounded. A failed write or
  verification stops the run. Earlier verified changes are retained.
- A source failure or exhausted write limit with pending changes produces
  `PARTIAL` and a terminating error. A failed shared scan prevents writes.
  Check the log before retrying. Do not overlap standalone and combined
  scheduled tasks. The original three scripts remain available for rollback.

## Offline tests

```powershell
.\Tests\Test-Sync.ps1
```

The suite starts an isolated PowerShell process, copies only the combined code
to a temporary directory, and uses synthetic settings, simulated HTTP calls and
GAM output. No real inventory services or local secrets are needed.
