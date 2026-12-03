---
title: 'Field mapping: m365-defender ingestion to SOAR alerts'
category: connectors
status: reference
source: hand-written
topics:
- field-mapping
- ingestion
- data-ingestion
- alerts
- m365-defender
summary: 'What the m365-defender ingestion playbook maps into the FortiSOAR alerts
  module: mapped fields with the approved type/status maps and sourceId prefixes,
  the full unmapped vendor-field inventory preserved in sourcedata, and the mapping
  decisions.'
---

# Field mapping: Microsoft 365 Defender v2 → SOAR alerts

What the data-ingestion playbook maps from M365 Defender incidents
(`list_incidents`) into the FortiSOAR `alerts` module, what it deliberately does
not map, and where everything else lives. Evidence basis: every alert's stored
`sourcedata` on a live 8.0.1 appliance (37 incidents, 65 distinct keys including
the nested `alerts[]` items); the ingestion spec is
`playbooks/ingestion_spec.py`, rendered by
`fsr_playbooks.ingestion_template`.

## Mapped fields

| SOAR field | Vendor source | Notes |
|---|---|---|
| `name` | `incidentName` | truncated to 250 chars; "Untitled incident" when absent |
| `sourceId` | `m365d-` ~ `incidentId` | natural upsert key with an explicit `m365d-` prefix (incident ids are small integers another source could emit too; the same admin-confirm event can appear as both an Entra detection and an M365 incident), via the template's first-class `source_id_prefix` field |
| `source` | connector label | "Microsoft 365 Defender v2" |
| `severity` | `severity` | resolveRange picklist map: `informational→Low, low→Low, medium→Medium, high→High`; unmapped → Medium. The vendor API uses Title case ("Medium"); the mapping lower-cases before lookup |
| `description` | composed | `incidentId`, alert count, vendor `status` |
| `sourcedata` | full incident JSON | includes the nested `alerts[]` with their entities/evidence |
| `state` | (none) | create-only `New` (AlertState); never reset on update. Live-verified: C3's in-place update preserved an analyst-set Re-Opened status |
| `status` | `status` | resolveRange picklist map: `New→Open, InProgress→Investigating, Resolved→Closed`; unmapped values → Open. In `__fieldsToUpdate`, so every re-pull refreshes it |
| `type` | first `alerts[].category` | `type_expr` over the nested alert list: `malware→Malware`; any MITRE stage name → `MITRE ATT&CK` (the map default); an incident with no alerts → "Other / Unknown" |

## Unmapped vendor fields (all preserved in `sourcedata`)

- **Incident lifecycle**: `classification` (Unknown / TruePositive), `determination`, `assignedTo`, `resolvedTime`, `comments[]`, `redirectIncidentId`. `status` is mapped (see above); the rest stay here
- **Nested alerts** (`alerts[]` items): `alertId`, `title`, `category`, `providerAlertId`, `serviceSource`, `detectionSource`, `detectionStatus`, `detectorId`, `firstSeen`/`lastActivity`, `severity`, `status`, `verdict`, `threatFamilyName`, `actorDisplayName`, `mitreTechniques[]`
- **Entities / evidence** (per nested alert): `fileName`, `filePath`, `sha1`, `sha256`, `ipAddress`, `deviceDnsName`, `deviceId`, `aadDeviceId`, `mdatpDeviceId`, `osPlatform`/`osBuild`/`osProcessor`, `healthStatus`, `onboardingStatus`, `rbacGroupName`, `loggedOnUsers[]`, `accountName`, `aadUserId`, `userPrincipalName`, `userSid`, `riskScore`
- **Context / navigation**: `incidentUri`, `incidentId`, `investigationId`, `investigationState`, `tags[]`, `comment`, `createdTime`/`creationTime`, `lastUpdateTime`/`lastUpdatedTime`, `version`

The alerts module on this schema has no columns for any of these; they ride in
`sourcedata` verbatim. Surfacing them (evidence summary, ATT&CK techniques, the
incident URI) into `description` belongs to the enrichment-before-create
direction, not to this mapping.

## Mapping decisions (approved 2026-12-03)

1. **`type`** maps from the first nested alert's `category` (`type_expr`; incidents
   carry no top-level category, and the stored sample has `alerts: []`): `Malware`
   → the `Malware` AlertType item, any MITRE stage name → the generic
   `MITRE ATT&CK` item (the map default), an incident with no alerts →
   `Other / Unknown` (an explicit `none` map entry). In `__fieldsToUpdate`, so
   re-pulls refresh it.
2. **`status`** follows the vendor incident lifecycle (37/37 stored incidents are
   vendor-`Resolved` while their SOAR copies sat `Open`): `New→Open`,
   `InProgress→Investigating`, `Resolved→Closed`, refreshed on every re-pull.
   Analyst `state` stays create-only, so triage is never reset.
3. **`sourceId` prefix**: `m365d-`, via the template's first-class
   `source_id_prefix` spec field. Stored alerts whose sourceId is still the bare
   incident id are migrated in place on the appliance; the next ingest run upserts
   on the prefixed key instead of duplicating them.
