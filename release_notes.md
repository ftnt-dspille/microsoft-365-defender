# Release notes

## 3.0.8

Sample playbooks now cover every operation: 17 per-operation playbooks were added beside the existing use-case playbooks. Each one takes its operation's parameters as typed inputs, makes one connector call and returns a summary. The sample collection is renamed to "Sample - Microsoft 365 Defender v2 - 3.0.8".

No connector code changed. Verification: offline tests and compile/validate. The generated per-operation playbooks carry no mock_result, so the mock checks skip them. The new playbooks have not been run against a live box.

## 3.0.7

- The ingestion collection gained a pre-create enrichment pass. After fetching incidents and before creating the alerts, the new "Microsoft 365 Defender v2 > Enrich" playbook joins each incident's alerts[].devices[] entries onto the Defender machines list (List Machines, one lookup per run) by mdatpDeviceId, falling back to the lower-cased deviceDnsName. A match carries the machine's riskScore, healthStatus, exposureLevel, lastSeen and machineTags onto the incident as machineContext (visible in the alert's sourcedata) and the alert description gains an affected-devices line. A window with no incidents skips the lookup; a lookup that fails (per-step ignore_errors) or matches nothing passes the drafts through unenriched, so enrichment never blocks the record write.
- The ingestion generator migrated to the current fsr_playbooks template: fetch_connector/fetch_operation emit the real list_incidents Fetch step and the template owns the window computation natively (the per-repo REST stand-in swap is gone).

## 3.0.6
## 3.0.6

- Fixed: the in-process token cache was keyed on tenant, client id and scope but not on the client secret, so a configuration with a wrong secret silently rode on the valid token another configuration with the same client id had cached. A wrong secret now mints its own token and is refused by the identity platform (AADSTS7000215).

## 3.0.5

- Fixed: a 403 whose body names a missing permission (the marker set: "required scopes are missing", "does not contain valid permissions", "required roles are missing", "missing application roles", "requires the following permissions") now drops the cached token and retries once, like a 401 already did. This covers the token minted before a consent change: the app holds the permission, the cached token does not. A 403 without any marker is a real authorization denial - the app role is absent, so refreshing cannot help - and is not retried.

## 3.0.4

- Fixed: the watermark was never read. The window start was computed in the same set_variable step that sets the last pull time, so every pull fell back to the backfill window. The window is now its own step.

## 3.0.3

- New: Data Ingestion Wizard playbooks for incidents (collection "Sample - Microsoft 365 Defender v2 Ingestion - 3.0.3"). The Fetch step runs List Incidents on incidents updated since the last pull (get-all pages, 60-second lag). Each incident becomes a FortiSOAR alert keyed on its incident id, so a later update of the same incident changes that alert in place. Severity maps Informational to Low, Low, Medium and High; an unmapped value is Medium. Status and state are set when the alert is created and are not reset by later pulls, so triage in FortiSOAR is kept. A window of 500 or more incidents fails the run rather than advance the pull time past records it did not read (Maximum Records Per Run is editable).
- The ingestion schedule is created disabled by the wizard setup; enable it in the Data Ingestion screen.

## 3.0.2

- Known issue: Restrict App Execution can apply on the device while the MDE action status reports Failed (errorHResult 0x802A0001). The device-side SENSE log showed the restriction applied and PowerShell ran in ConstrainedLanguage. After a restrict, run Unrestrict App Execution to verify and clear it, even when the API reports Failed.
- Fixed: Get Machine Action (and Get Investigation Package SAS URI) retries the 404 "Machine Action <id> was not found" that Defender returns for a few seconds after an action is created: up to 5 reads, 3 seconds apart. A release from isolation or an antivirus scan that was read straight after its POST failed with that 404 in live runs, although the POST itself had created the action. A 404 that lasts is still raised.
- Fixed: Submit Indicator with action Audit and Generate Alert off is refused before the request (Defender refuses it with a 400). Generate Alert is on for Audit when left blank.

## 3.0.1

- Dropdowns for the id parameters: Get, Isolate, Release, Antivirus Scan, Investigation Package, App Execution, Stop and Quarantine (machines), Get and Update Alert, and Get and Update Incident now list the Defender objects ("name [id]") from hidden picker operations (Get Machine Options, Get Alert Options, Get Incident Options). Each lists at most 200 (default 100), one page. A bare id still works.
- Defaults from the typed models now show in the form: Isolation Type Full, Scan Type Quick, Severity Medium, Generate Alert on, Method GET.
- Every parameter has a tooltip; the enum and boolean fields are unchanged.

## 3.0.0

- Renamed the connector to `microsoft-365-defender-v2` (label "Microsoft 365 Defender v2"). It was `microsoft-365-defender`. Install `microsoft-365-defender-v2` alongside `microsoft-365-defender`: this is a separate connector, not an upgrade in place, and `microsoft-365-defender` and its configurations are left as they are.
- Sample playbooks moved to the collection "rosoft 365 Defender v2 - 3.0.0", so they do not overwrite the `microsoft-365-defender` playbooks.

## 2.0.2

- Fixed: Submit Indicator with action Audit was refused ("GenerateAlert has to be turned on for Audit action"). The operation now sends Generate Alert, on by default.
- Fixed: some Defender services return the upstream error base64-encoded at the end of the message; errors now show the decoded reason.
- Indicator submit, list and delete and Update Alert are now backed by live captures.

## 2.0.1

- Fixed: numeric ids (FortiSOAR renders "1" as the integer 1) were rejected with "Input should be a valid string". Id inputs now accept numbers. Found in a live playbook run.

## 2.0.0

- Advanced hunting moved from the legacy `/api/advancedhunting/run` endpoint to Microsoft Graph v1.0 `runHuntingQuery` (ThreatHunting.Read.All, app-only). The legacy endpoint stops returning data on 2027-02-01.
- New operations: List Alerts, Get Alert, Update Alert (alerts_v2 via the WindowsDefenderATP surface), Submit Indicator, List Indicators, Delete Indicator, Stop And Quarantine File, Get Investigation Package SAS URI, Cancel Machine Action, Get File Info, Get File Related Machines, Get File Related Alerts, and Execute Defender API Request (any /api/ path with the surface token for its area).
- Every operation validates its parameters before any network call. Errors name the field, never the value.
- Each surface uses its own token scope. Machine, alert, indicator and file operations use WindowsDefenderATP; incidents use Microsoft Threat Protection; hunting uses Graph. Those surfaces are app-only; delegated auth is refused for them.
- Paging links must stay on the Defender or Graph host.
- A 401 refreshes the token once; a 429 is retried up to five times, honouring Retry-After.
- Operation parameters are generated from the typed input models (scripts/gen_info.py); the mocks are sanitised live captures, with the exceptions named in mocks/__init__.py.

## 1.3.0

- Machine (endpoint) operations on the Defender machines API: Get Machines List, Get Machine Details, Isolate Machine, Release Machine From Isolation, Run Antivirus Scan, Collect Investigation Package, Restrict App Execution, Remove App Execution Restriction, Get Machine Action (poll the asynchronous action to completion).
- Machine operations mint their own application token for the WindowsDefenderATP resource (https://api.securitycenter.microsoft.com/.default); the incident operations keep the Microsoft Threat Protection scope. Delegated (on behalf of a user) auth is refused for machine operations.
- Machine action operations return the machine action record (id, status, requestor).

## 1.2.1

#### What's Improved

- Added new parameter `Filter Query` in the action `Get Incidents List`.
- Fixed the error related to API rate limit. 