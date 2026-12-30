# ClearPass import scripts

These rules apply to the whole repository. Use `Sync-ClearPass.ps1` for combined
work. Preserve the standalone Mosyle, Action1 and Chromebook scripts as rollback
options unless the user requests changes to them. Never call those scripts in
sequence from the combined sync.

## Architecture and operating model

- Devices authenticate with EAP-TLS. ClearPass checks the device serial against
  inventory. MACs describe adapters for reporting. Keep one primary endpoint per
  physical device. Do not change enrollment or authorization policy implicitly.
- Keep Mosyle Manager v2, Action1, GAM 7 and CrowdStrike Falcon collection
  in their own modules.
  Providers must never write to ClearPass. Collect the requested sources before
  opening one shared ClearPass connection and making one paginated endpoint scan.
  Targeted lookups for detail, preflight and verification are still required.
- Keep normalization in `Modules/Device.psm1`, matching and planning in
  `Modules/Inventory.psm1`, endpoint requests in `Modules/ClearPass.psm1` and
  logging in `Modules/Logging.psm1`. Use the explicit attribute map in
  `Modules/Device.psm1` for ClearPass writes. Keep each source's fields
  separate under `Action1_`, `Mosyle_`, `Chrome_` and `CrowdStrike_` on the same endpoint.
  Preserve the original provider-specific ClearPass suffix and capitalization.
  Replace spaces with underscores and change the Google prefix to `Chrome_`.
  Preserve the API field names at collection time. Do not generate shared
  `Inventory ...` copies.
- Default to preview. Only `-Apply` permits writes, and new endpoints also need
  `-CreateMissing`. Respect the global write cap. Partial runs must be visible
  in the log and return a failure to the calling scheduler.
- Normally reject an empty ClearPass scan and suspend creation if no usable
  inventory serial is visible. For a deliberate rebuild, `-AllowInitialImport`
  requires `-CreateMissing` and permits a successful empty or serial-less scan
  for that invocation only. Log when the override takes effect. Preserve scan
  validation, inventory ownership, serial and MAC conflict checks, fresh MAC
  lookup 404, write limits and readback. Never enable it in scheduled commands.
- Reload repository modules in dependency order on each invocation. Keep
  `-CheckModules` offline and independent of credentials, GAM, logs and state.
  Preserve the loaded module path and review reason totals in run logs.
- Run the offline suite with `.\Tests\Test-Sync.ps1` after changes. Extend it for
  new decision paths. Use only synthetic fixtures for tests. A live preview
  also reads the secrets file and is covered by the consent rule below.

## PowerShell compatibility

Keep all scripts compatible with Windows PowerShell 5.1. Use syntax, cmdlets,
parameters, modules, and .NET APIs available in that environment. When testing,
use Windows PowerShell 5.1 where available and report if it could not be tested.

## Device fields

Request the following fields from Mosyle, preserving the spelling and casing
shown. Collect available equivalents from Action1 and ChromeOS using each
provider's own names. Leave unavailable values unset.

```text
deviceudid
wifi_mac_address
ethernet_mac_address
serial_number
asset_tag
tags
os
device_name
device_model
device_type
model_name
osversion
BuildVersion
status
ManagementStatus
is_supervised
is_deleted
```

Only Mosyle, Action1 and ChromeOS are inventory owners. CrowdStrike is
supplemental. Use the US-GOV Falcon API at
`https://api.laggar.gcw.crowdstrike.com` with Hosts read access. Use the
19-field mapping in `Modules/Device.psm1` and document the exact names in
`README.md`. Keep the native `CrowdStrike_` keys in every mode. Sort and
deduplicate tags and policy type/ID pairs. Exclude volatile policy metadata.
Containment (including pending states), provisioning status, reduced
functionality mode and safe mode are reporting data. Do not gate Known,
creation or retirement on these values or on last-seen age.

## ClearPass import rules

1. Normalize serials and reject missing, blank and placeholder values. Log the
   source, an available device ID or name, and why the row was skipped. Reserve
   its source ID and valid MACs to prevent another device claiming them.
2. Compare `Mosyle_serial_number`, `Action1_SerialNumber`, `Chrome_Serial_Number`,
   `Serial Number`, `Mosyle serial_number`, `Action1SerialNumber`, `Google Serial Number`,
   their legacy aliases and `Inventory Serial Number`. Check both generations
   of provider IDs. Conflicting values must block the write. If a normalized
   serial repeats within any selected owner inventory, skip every device in that
   group before matching, creation, updates or cleanup, even if the adapter
   records look valid. Preserve ID and MAC claims and log each source record
   separately with its name and ID.
   Recompute duplicates every run. Never block a device by its name.
   When a serial appears once per owner, require every pair of owners to
   share a current MAC exclusive to that serial or have both provider IDs
   verified on one serial-matched ClearPass endpoint. Send conflicting serials
   and ambiguous primary matches to review. Never choose a winner by row order.
   A corrected hardware serial cannot automatically replace a different serial
   stored in ClearPass.
3. Prefer a single verified serial match, including when a MAC is absent,
   invalid or changed. Update by endpoint ID and preserve `mac_address`. Keep
   the existing adapter attributes when their values are missing. Compare both
   Wi-Fi and Ethernet MACs after normalization and deduplication. A unique MAC
   can fill in a missing serial only after all identity checks pass. A MAC
   shared by identified active devices is reporting data. It cannot override
   a unique serial, establish ownership, select a primary, or authorize a
   creation or retirement. Protect adapters claimed by incomplete identities.
4. Set eligible active endpoints to `Known`. Never move, delete or recreate a
   matching endpoint, reactivate a retired adapter by guesswork, or change a
   manually `Disabled` endpoint. Create only with a valid uncontested source MAC
   and an explicit 404 from a fresh lookup. Re-read before changes, verify
   writes and stop on mismatches. Never automatically retry endpoint writes.
5. One active owner keeps the device `Known`. No deactivation on partial,
   failed, source-limited or serial-filtered runs. Require proven source
   ownership. Explicit inactivity and absence are different. For absence,
   require verified prior membership, the configured grace period, a later
   complete confirming scan, inventory-drop safeguards and an Action1 ID 404
   when applicable. Defaults are three days of grace, a 20% drop threshold
   per inventory and ten writes per apply. Mark eligible devices `Unknown`
   and let ClearPass perform scheduled cleanup. Never write absence history during preview.
6. Skip Mac hardware identified by the GAM model for every Google status.
   Log these as expected ChromeOS skips before indexing MACs, device IDs or
   duplicate serials. Keep their Google records out of matching and cleanup,
   including missing-device cleanup. Continue processing independent Mosyle
   and Action1 records under the usual identity checks. Never use last sync
   or enrollment age to limit eligibility for a provisioned device.
   Treat Google `DISABLED` and `DEPROVISIONED` as explicit inactivity for
   eligible ChromeOS hardware. On a complete, unfiltered run, mark a
   uniquely verified ChromeOS endpoint
   `Unknown` for scheduled cleanup without an absence grace period. Require
   matching Google serial and device ID, no identity conflict and all owners
   explicitly inactive. Missing owners still require the absence checks above.
   Preserve manually `Disabled` ClearPass endpoints. Never create an
   inactive record. Keep historical ChromeOS MACs for reporting only. Retain
   MAC reservations for incomplete identities. Log Google status separately
   from ClearPass status. Include reported overlaps and current MAC conflicts
   in the CSV and summarize both by Google status in the log.
7. Distinguish multiple ClearPass adapters from duplicate inventory serials.
   Require a complete, unfiltered, healthy inventory for adapter cleanup.
   Require agreement of every stored serial and provider ID on every record,
   plus a matching provider ID or a current, uncontested inventory MAC per
   record. Hold the entire group for missing evidence, disputed ownership,
   protected status, shared endpoint MACs or a tie. For an active device,
   prefer a current adapter, then Known status, then confirmed Wi-Fi. Never
   promote a retired adapter. Update the primary with the device attributes.
   Before each status-only secondary PATCH to Unknown, re-read the secondary
   and confirm that the verified primary is unchanged and Known. Respect
   the write cap and log both IDs. If all owners are explicitly inactive,
   apply the normal verified inactivity checks to each record.
8. Protect unrelated endpoints and local history. Treat state files, logs and
   reports as private. Keep credentials, API bodies and bearer headers out of
   logs. Avoid running legacy jobs concurrently with the combined writer.
9. Keep combined sync logs and CSV reports for 30 days by default. Use
   `-LogRetentionDays 0` to disable cleanup. Preview reports expired files
   without removing them. On `-Apply`, remove only expired timestamped sync
   files directly in the configured log folder, using UTC last write time.
   Preserve current outputs, links, subfolders, unrelated files and sync
   history. Log cleanup failures as warnings and continue reconciliation.
10. Stage prefixed attributes first. Only `-RemoveLegacyAttributes` with
    `-Apply` can retire mapped old fields on verified endpoints. Require
    stored prefixed ID and serial matches and a replacement for each old
    provider key. Remove only the eight listed shared keys when all owners
    are covered in an all-source run. Preserve generic `Serial Number`,
    custom fields and secondary adapter attributes. Never accept deletion
    markers from inventory. Preview removals by name and verify their
    absence on readback. Keep `-LegacyAttributesOnly` for rollback.
11. Join CrowdStrike by unique normalized serial after finalizing owner
    decisions. Include matching `CrowdStrike_` fields in the same POST or
    PATCH whenever an active owner plans to create, promote or retain a Known
    primary. The owner must independently supply the serial and authorize the
    action. For a CrowdStrike-only run, require a unique existing Known record
    with a matching stored owner serial, ID and active flag. Falcon must
    never authorize creation, promotion or deactivation, keep a device Known,
    select adapters, claim IDs or MACs, supply a serial for owner matching,
    or affect absence history. Ignore
    Falcon fields in owner conflict checks. Skip duplicate or missing Falcon
    serials and hold conflicting Falcon attributes without blocking owners.
    A failed selected scan still triggers the partial-run safety guard.

## Secrets and agent access

- Store logins, passwords, client IDs, client secrets, API tokens, and other
  credentials in `secrets.psd1` at the repository root. Scripts must load them
  from that file at runtime. Never hard-code credentials or include them in
  logs, examples, or version control.
- Use the shared ClearPass configuration or top-level OAuth pair for the
  combined job. Do not mix credentials from separate provider sections.
- Only read the Falcon client pair from the `CrowdStrike` section using
  `CrowdStrikeClientId` and `CrowdStrikeClientSecret`. Never put it in a URL.
- Keep `/secrets.psd1` in `.gitignore`. Never stage or commit the file.
- **Agents must obtain the user's explicit consent before reading or editing
  the secrets file.** This includes creating or overwriting it, searching its
  contents, and running commands or scripts that load it. Permission to read
  does not grant permission to edit. Use mock credentials for tests.
