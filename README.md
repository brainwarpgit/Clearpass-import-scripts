# ClearPass inventory sync

`Sync-ClearPass.ps1` combines Mosyle Manager, Action1 and ChromeOS inventory.
It matches devices by serial number for EAP-TLS inventory checks. A single
paginated ClearPass scan serves all selected sources. Individual endpoint
lookups check identities and verify writes.

## Start with a preview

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

### Configuration

Keep the ignored `secrets.psd1` beside the script. Protect it with filesystem
permissions. The existing split file works without adding a new section.

| Connection | Keys in the data file |
| --- | --- |
| Mosyle Manager v2 | Top-level `MosyleEmail`, `MosylePassword`, `MosyleAccessToken` |
| Action1 | `Action1` section with `Action1BaseUrl`, `Action1ClientId`, `Action1ClientSecret`, `Action1OrgId` |
| ChromeOS | GAM 7 uses the running account's configuration. Set `-GamPath` if `gam` is outside PATH. |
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

### Inventory and attribute rules

- Mosyle reads iOS and Mac inventory, retaining the 17 `Mosyle ` fields defined
  in [AGENTS.md](AGENTS.md). Pending or unenrolled status alone does not
  deactivate a device. The deletion flag must be explicit.
- Action1 keeps the existing `Action1*` names. The default `-DataLevel Selective`
  reads details for eligible devices with no listed MAC. `Full` and `Expanded`
  fetch details for every eligible device in scope. `Core` reads only the list
  and disables deactivation. Optional `-InventoryReports` or
  `-InventoryReportId` supplies additional descriptive data. Report-only and
  detail-only addresses never supply a new endpoint's primary MAC.
- GAM 7 queries provisioned, disabled and deprovisioned ChromeOS devices and
  preserves the existing `Google ` attributes. Only `ACTIVE` is active.
  For `DISABLED` and `DEPROVISIONED`, a full run checks the Google serial and
  device ID against a unique ClearPass endpoint. When all owners explicitly
  report inactivity and identity checks pass, it proposes `WouldMarkUnknown`
  immediately. Applying that change marks the endpoint `Unknown` for scheduled
  ClearPass cleanup. A manually disabled ClearPass endpoint stays disabled.
  Inactive records without a matching endpoint are skipped. Historical adapter
  addresses are diagnostic only. Incomplete identities still reserve MACs.
- The common fields are `Inventory Serial Number`, `Inventory Source`,
  `Inventory Device Name`, `Inventory Device Model`, `Inventory OS`,
  `Inventory OS Version`, `Inventory Asset Tag` and `Inventory Active`. For
  descriptive fields, the first available value wins in Mosyle, ChromeOS,
  Action1 order. Provider attributes retain their independent values. Use
  `-LegacyAttributesOnly` to omit the common fields if the dictionary is not
  ready. Missing descriptive values do not erase stored attributes.
- A unique serial match updates the existing ID even when its MAC changes.
  Wi-Fi and Ethernet are inventory attributes. A unique uncontested MAC can
  supply a missing serial on an existing endpoint. New devices need a valid
  source MAC, visible ClearPass serial attributes, and a confirmed MAC lookup
  404. One primary endpoint is created. Duplicate primary candidates, disabled
  records, shared MACs and conflicting identities go to review.
- A verified active source keeps a device Known. If all owners explicitly
  report inactivity, the full sync can mark the endpoint Unknown immediately.
  Unrelated records remain untouched. The script never deletes endpoints or
  automatically consolidates ambiguous legacy duplicates.

### Absence and failure handling

Only unfiltered all-source applies with complete inventories can advance
membership history. The first such apply establishes a baseline for observed
endpoints. Legacy records never verified by the combined job are held for
review if absent. An absence starts a local timer. A subsequent complete scan
must confirm absence after `-MissingGraceDays` (default 3). Even zero requires
another observation. Action1 also needs a 404 for the original managed ID.
An inventory drop exceeding `-MaxInventoryDropPercent` (default 20) in either
Mosyle platform, Action1, or active ChromeOS devices suspends absence processing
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
  then Known promotions, creations and routine updates.
- The default `-LogDirectory` is `C:\bats\logs\ClearPassSync`. Each run writes
  a timestamped log. `-ExportCsv` adds an endpoint report. `-FullLog` includes
  unchanged records. Protect reports and apply local retention rules.
- The log summarizes ChromeOS decisions by `GoogleStatus`. In the log and CSV,
  `SharedReportedMac` includes overlaps with historical adapters, while
  `SharedMacReview` flags current claims that require review. A serial with
  multiple shared adapters counts once. `PreviousStatus` is the prior ClearPass
  status. Look for `WouldMarkUnknown` in previews and `VerifiedMarkUnknown`
  after writes. Use the full three-source preview to see cleanup decisions.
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
