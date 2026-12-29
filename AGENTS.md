# ClearPass import scripts

These rules apply to the whole repository. Use `Sync-ClearPass.ps1` for combined
work. Preserve the standalone Mosyle, Action1 and Chromebook scripts as rollback
options unless the user requests changes to them. Never call those scripts in
sequence from the combined sync.

## Architecture and operating model

- Devices authenticate with EAP-TLS. ClearPass checks the device serial against
  inventory. MACs describe adapters for reporting. Keep one primary endpoint per
  physical device. Do not change enrollment or authorization policy implicitly.
- Keep Mosyle Manager v2, Action1 and GAM 7 collection in their own modules.
  Providers must never write to ClearPass. Collect the requested sources before
  opening one shared ClearPass connection and making one paginated endpoint scan.
  Targeted lookups for detail, preflight and verification are still required.
- Keep normalization in `Modules/Device.psm1`, matching and planning in
  `Modules/Inventory.psm1`, endpoint requests in `Modules/ClearPass.psm1` and
  logging in `Modules/Logging.psm1`. Keep existing source-specific attribute
  names and capitalization. Common inventory attributes are additive.
- Default to preview. Only `-Apply` permits writes, and new endpoints also need
  `-CreateMissing`. Respect the global write cap. Partial runs must be visible
  in the log and return a failure to the calling scheduler.
- Run the offline suite with `.\Tests\Test-Sync.ps1` after changes. Extend it for
  new decision paths. Use only synthetic fixtures for tests. A live preview
  also reads the secrets file and is covered by the consent rule below.

## PowerShell compatibility

Keep all scripts compatible with Windows PowerShell 5.1. Use syntax, cmdlets,
parameters, modules, and .NET APIs available in that environment. When testing,
use Windows PowerShell 5.1 where available and report if it could not be tested.

## Device fields

Request the following fields from Mosyle, preserving the spelling and casing
shown. For Action1 and ChromeOS, map each available equivalent to the same field
name. Leave unavailable values unset.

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

## ClearPass import rules

1. Normalize serials and reject missing, blank and placeholder values. Log the
   source, an available device ID or name, and why the row was skipped. Reserve
   its source ID and valid MACs to prevent another device claiming them.
2. Compare `Serial Number`, `Mosyle serial_number`, `Action1SerialNumber`,
   `Google Serial Number`, their legacy aliases and `Inventory Serial Number`.
   Check the provider IDs as well. Merge agreeing rows from different sources.
   Never resolve conflicting serials, shared current MACs or multiple possible primary
   endpoints by choosing the first row. Log them for manual review.
3. Prefer a single verified serial match, including when a MAC is absent,
   invalid or changed. Update by endpoint ID and preserve `mac_address`. Keep
   the existing adapter attributes when their values are missing. Compare both
   Wi-Fi and Ethernet MACs after normalization and deduplication. A unique MAC
   can fill in a missing serial only after all identity checks pass.
4. Set eligible active endpoints to `Known`. Never move, delete or recreate a
   matching endpoint, reactivate a retired adapter by guesswork, or change a
   manually `Disabled` endpoint. Create only with a valid uncontested source MAC
   and an explicit 404 from a fresh lookup. Re-read before changes, verify
   writes and stop on mismatches. Never automatically retry endpoint writes.
5. One active source keeps the device `Known`. No deactivation on partial,
   failed, source-limited or serial-filtered runs. Require proven source
   ownership. Explicit inactivity and absence are different. For absence,
   require verified prior membership, the configured grace period, a later
   complete confirming scan, inventory-drop safeguards and an Action1 ID 404
   when applicable. Defaults are three days of grace, a 20% drop threshold
   per inventory and ten writes per apply. Mark eligible devices `Unknown`
   and let ClearPass perform scheduled cleanup. Never write absence history during preview.
6. Treat Google `DISABLED` and `DEPROVISIONED` as explicit inactivity. On a
   complete, unfiltered run, mark a uniquely verified ChromeOS endpoint
   `Unknown` for scheduled cleanup without an absence grace period. Require
   matching Google serial and device ID, no identity conflict and all owners
   explicitly inactive. Missing owners still require the absence checks above.
   Preserve manually `Disabled` ClearPass endpoints. Never create an
   inactive record. Keep historical ChromeOS MACs for reporting only. Retain
   MAC reservations for incomplete identities. Log Google status separately
   from ClearPass status. Include reported overlaps and current MAC conflicts
   in the CSV and summarize both by Google status in the log.
7. Protect unrelated endpoints and local history. Treat state files, logs and
   reports as private. Keep credentials, API bodies and bearer headers out of
   logs. Avoid running legacy jobs concurrently with the combined writer.

## Secrets and agent access

- Store logins, passwords, client IDs, client secrets, API tokens, and other
  credentials in `secrets.psd1` at the repository root. Scripts must load them
  from that file at runtime. Never hard-code credentials or include them in
  logs, examples, or version control.
- Use the shared ClearPass configuration or top-level OAuth pair for the
  combined job. Do not mix credentials from separate provider sections.
- Keep `/secrets.psd1` in `.gitignore`. Never stage or commit the file.
- **Agents must obtain the user's explicit consent before reading or editing
  the secrets file.** This includes creating or overwriting it, searching its
  contents, and running commands or scripts that load it. Permission to read
  does not grant permission to edit. Use mock credentials for tests.
