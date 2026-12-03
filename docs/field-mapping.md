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
| `sourceId` | `incidentId` | natural upsert key. **No source prefix**: bare numeric id (the same admin-confirm event can appear as both an Entra detection and an M365 incident; a `source_id_prefix` template field is pending) |
| `source` | connector label | "Microsoft 365 Defender v2" |
| `severity` | `severity` | resolveRange picklist map: `informational→Low, low→Low, medium→Medium, high→High`; unmapped → Medium. The vendor API uses Title case ("Medium"); the mapping lower-cases before lookup |
| `description` | composed | `incidentId`, alert count, vendor `status` |
| `sourcedata` | full incident JSON | includes the nested `alerts[]` with their entities/evidence |
| `state` | (none) | create-only `New` (AlertState); never reset on update. Live-verified: C3's in-place update preserved an analyst-set Re-Opened status |
| `status` | (none) | create-only `Open`. **Vendor `status` is NOT mapped**: see decisions |
| `type` | (none) | **NOT mapped**: lands on the platform default "Other / Unknown". See decisions |

## Unmapped vendor fields (all preserved in `sourcedata`)

- **Incident lifecycle**: `status` (every stored incident reads Resolved), `classification` (Unknown / TruePositive), `determination`, `assignedTo`, `resolvedTime`, `comments[]`, `redirectIncidentId`
- **Nested alerts** (`alerts[]` items): `alertId`, `title`, `category`, `providerAlertId`, `serviceSource`, `detectionSource`, `detectionStatus`, `detectorId`, `firstSeen`/`lastActivity`, `severity`, `status`, `verdict`, `threatFamilyName`, `actorDisplayName`, `mitreTechniques[]`
- **Entities / evidence** (per nested alert): `fileName`, `filePath`, `sha1`, `sha256`, `ipAddress`, `deviceDnsName`, `deviceId`, `aadDeviceId`, `mdatpDeviceId`, `osPlatform`/`osBuild`/`osProcessor`, `healthStatus`, `onboardingStatus`, `rbacGroupName`, `loggedOnUsers[]`, `accountName`, `aadUserId`, `userPrincipalName`, `userSid`, `riskScore`
- **Context / navigation**: `incidentUri`, `incidentId`, `investigationId`, `investigationState`, `tags[]`, `comment`, `createdTime`/`creationTime`, `lastUpdateTime`/`lastUpdatedTime`, `version`

The alerts module on this schema has no columns for any of these; they ride in
`sourcedata` verbatim. Surfacing them (evidence summary, ATT&CK techniques, the
incident URI) into `description` belongs to the enrichment-before-create
direction, not to this mapping.

## Decisions pending

1. **`type`**: incidents carry no top-level `category`: it lives on the nested
   `alerts[]` items. A `type_expr` over the first alert
   (`(vars.item.alerts or [{}])[0].get('category')`) needs no template change;
   the MITRE-stage values then need the same mapping decision as
   graph-api-security (Persistence / CredentialAccess / Malware).
2. **`status`**: 37/37 stored incidents are vendor-Resolved while every SOAR copy
   sits Open. Mapping `status` (Resolved → Resolved/Closed on the AlertStatus
   picklist) would propagate vendor closures; analyst `state` stays create-only.
