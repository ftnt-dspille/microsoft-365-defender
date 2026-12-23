# Microsoft 365 Defender v2 - FortiSOAR connector

Microsoft 365 Defender (Defender XDR) and Defender for Endpoint in one connector: advanced hunting,
incidents and alerts, indicators, files, and machine actions (isolate, unisolate, antivirus scan,
investigation package, restrict and unrestrict app execution, stop and quarantine file).

## Setting up a test environment

1. Tenant and licences. Defender for Endpoint needs a licence that puts the devices under the Defender
   plane. The lab used a Microsoft 365 E5 trial. Per-user E5 licences were assigned to the test users,
   and the Defender API then answered after several hours. The lab first ran on Business Premium, which
   puts endpoints in Defender for Business mode. Advanced hunting over device tables and
   `restrict_app_execution` were not usable there, and we expect them to need Defender for Endpoint Plan 2.
2. Onboard one Windows Server 2022 guest. In the Defender portal open Settings > Endpoints > Device
   onboarding, download the onboarding package, run it as an administrator on the guest, and wait for
   the device to show in the inventory. Onboarding took about two minutes in the lab. Lab guests are not
   Intune enrolment targets, so do not treat this device as an Intune device.
3. Entra ID > App registrations > New registration (single tenant). Certificates & secrets > New client
   secret. Use application permissions with admin consent, not delegated ones: machine actions were refused
   with delegated auth.
4. API permissions, application roles with admin consent:
   - Microsoft Graph: `ThreatHunting.Read.All` for advanced hunting.
   - WindowsDefenderATP: `Machine.Read.All`, `Machine.ReadWrite.All`, `Machine.Scan`, `Machine.Isolate`,
     `Machine.CollectForensics`, `Machine.RestrictExecution`, `Machine.StopAndQuarantine`, `Alert.Read.All`,
     `Alert.ReadWrite.All`, `AdvancedQuery.Read.All`, `File.Read.All`, `Ip.Read.All`, `Url.Read.All`,
     `Ti.Read.All`, `Ti.ReadWrite.All`. Add only the ones the operations you run need. A 403 names the
     role it wants.
   - Incident operations use the Microsoft Threat Protection API. Its roles are not listed here; if an
     incident call returns 403, add the role the message names.
5. Configure the connector. Get Access Token: `Without a User - Application Permission`. Verify SSL on.
   Run Health Check.
6. Seed a detection. Copy the standard antivirus test string (EICAR) to a file on the guest. Defender
   prevents it and creates an alert and an incident within a few minutes. In the lab a second EICAR file
   with the same signature produced no new alert, so use a new variant each time you need a fresh incident.
   The hash must be on the device for `stop_and_quarantine_file`, which otherwise returns 404.
7. Offline tests: `python3 -m venv .venv`, `uv pip install --python .venv/bin/python -r requirements-dev.txt`,
   then `.venv/bin/python -m pytest -q`. Models, mocks and the playbook stepper run without network access.
8. Live runs: `tools/capture_m365_defender.py` captures fixtures through the installed connector. The
   harness runs `live.yaml` and records the results in `docs/live-record.json`; `tools/live_sweep.py` runs the
   stateful operations and records them in `docs/live-sweep-record.json`. See "Make targets" below.
9. Known limits. `restrict_app_execution` returned `Failed` (0x802A0001) on the API side while the device
   showed the restriction applied, so check the device and run `unrestrict_app_execution` afterwards.
   `run_av_scan` failed once device-side (0x800710DD). Advanced hunting over device tables returned
   "Failed to resolve table" in the lab; we believe the licence mode is the cause, which is not verified.
   Live response and other Plan 2 actions were not tested in the lab.

If the framework pin in `requirements-dev.txt` cannot be fetched from git (the pinned `fsrpb` line failed in our check), install the other requirements, then the framework package from a local checkout: `uv pip install --python .venv/bin/python <framework-checkout>/packaging/fsr_playbooks`.

## Data ingestion (Data Ingestion Wizard)

`playbooks/ingestion.yaml` is the wizard collection "Sample - Microsoft 365 Defender v2 Ingestion - 3.0.3". It
pulls Defender incidents with the List Incidents operation (`lastUpdateTime` filter, all pages) and writes each one
as a FortiSOAR alert keyed on `incidentId`:

- the watermark (last pull time) advances only after the alerts are written, and a window of 500 or more incidents
  fails the run instead of skipping records;
- an incident updated later changes its alert in place (no duplicate); status and state are set on create and never
  reset by a later pull, so analyst triage is kept;
- severity maps Informational to Low, Low, Medium and High; anything else is Medium;
- the schedule is created disabled.

The collection is generated, not hand-edited: `playbooks/ingestion_spec.py` builds it from
`fsr_playbooks.ingestion_template` in the framework repo, replacing the template's REST stand-in Fetch step with the
List Incidents operation. Regenerate with the framework's interpreter, then `python3 playbooks/build.py`, which
compiles both YAML sources into `playbooks/playbooks.json` and pins the connector's steps to `info.json`'s version
with no box configuration IDs (`pyfsr.connector_live.pin_own_connector` and `strip_box_config_ids`).

Setup on a box (idempotent, schedule left disabled): `make ingestion-setup INSTANCE=<alias> LIVE_ENV=<envrun file>`.
Enable the schedule in the Data Ingestion screen when a poller is wanted. Run it once now: `make ingestion ...`.

## Make targets

- `make test`: offline suite with the coverage gate (`COV_MIN`, default 80). No box or tenant call.
- `make seed INSTANCE=<alias> LIVE_ENV=<envrun file>`: read-only. Resolves the lab device, one incident with the
  device as its first evidence, one incident without device evidence, a Resolved incident and alert, and the test
  file hash into `scratch/seed.json` (gitignored). It creates and deletes nothing on the tenant.
- `make ingestion INSTANCE=<alias> LIVE_ENV=<envrun file>`: live proof of the ingestion playbooks. Runs one first
  pull, a re-pull, an in-place update of an ingested incident (restored afterwards), and the mapping preview, and
  checks each against Defender and the alerts module. Writes `scratch/ingestion-evidence.json` (gitignored).
- `make live INSTANCE=<alias> LIVE_ENV=<envrun file>`: runs `live.yaml` (reads, reversible incident and alert
  updates, expected refusals, and the playbook branches). The harness writes `docs/live-record.json`. The stateful
  operations (indicator create and delete, machine actions that must settle, restrict and release) stay in
  `tools/live_sweep.py`, which writes `docs/live-sweep-record.json`. `live.yaml` lists each of them under
  `not_live_testable`.

The exact permission each operation needs, with the requests it makes: [docs/permissions.md](docs/permissions.md).
