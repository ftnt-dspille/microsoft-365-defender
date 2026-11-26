# Release notes

## 1.3.0

- Machine (endpoint) operations on the Defender machines API: Get Machines List, Get Machine Details, Isolate Machine, Release Machine From Isolation, Run Antivirus Scan, Collect Investigation Package, Restrict App Execution, Remove App Execution Restriction, Get Machine Action (poll the asynchronous action to completion).
- Machine operations mint their own application token for the WindowsDefenderATP resource (https://api.securitycenter.microsoft.com/.default); the incident operations keep the Microsoft Threat Protection scope. Delegated (on behalf of a user) auth is refused for machine operations.
- Machine action operations return the machine action record (id, status, requestor).

## 1.2.1

#### What's Improved

- Added new parameter `Filter Query` in the action `Get Incidents List`.
- Fixed the error related to API rate limit. 