---
title: "Microsoft 365 Defender v2: evidence"
weight: 1
---

The Defender v2 connector ingests incidents as alerts, and each alert's source
ID keeps the `m365d-` prefix. The triage playbook reads the oldest active
incident, asks for approval and responds. The playbook run on this page used a
mock Microsoft service, not a real tenant.

The connector's Configurations tab with the lab configuration selected.

<!-- step: ev01-01-configuration -->
![defender-01-configuration](defender-01-configuration.png?height=600px)

The Data Ingestion row with the wizard link and the schedule state.

<!-- step: ev01-02-ingestion -->
![defender-02-ingestion](defender-02-ingestion.png?height=600px)

The migrated incident as a FortiSOAR alert, with source ID `m365d-42`.

<!-- step: ev01-03-ingested-alert -->
![defender-03-ingested-alert](defender-03-ingested-alert.png?height=600px)

The Triage Defender Incident to Response run, FINISHED, against a mock Microsoft
service. The response was approved in this run.

<!-- step: ev01-04-usecase-run -->
![defender-04-usecase-run](defender-04-usecase-run.png?height=600px)
