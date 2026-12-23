# Permissions per operation: Microsoft 365 Defender v2

Each row is derived from the requests this operation makes (recorded against a real tenant, see `tests/mockpack`) matched to Microsoft's published endpoint-to-permission map. Admin consent is required for application permissions.

| Operation | Calls | Application permission (client credentials) | Delegated permission |
|---|---|---|---|
| List Incidents (`list_incidents`) | `GET /api/incidents/` | Application roles named by Microsoft in the recorded 403: Incident.Read.All, Incident.ReadWrite.All | n/a |
| Get Incident (`get_incident`) | `GET /api/incidents/1` | Application roles named by Microsoft in the recorded 403: Incident.Read.All, Incident.ReadWrite.All | n/a |
| Update Incident (`update_incident`) | `PATCH /api/incidents/52` | Application roles named by Microsoft in the recorded 403: Incident.ReadWrite.All | n/a |
| Run Advanced Hunting Query (`advanced_hunting`) | `POST /security/runhuntingquery` | Application roles named by Microsoft in the recorded 403: ThreatHunting.Read.All | n/a |
| List Machines (`list_machines`) | `GET /api/machines` | Application roles named by Microsoft in the recorded 403: Machine.Read.All, Machine.ReadWrite.All | n/a |
| Get Machine (`get_machine`) | `GET /api/machines/{id}` | Application roles named by Microsoft in the recorded 403: Machine.Read.All, Machine.ReadWrite.All | n/a |
| Isolate Machine (`isolate_machine`) | `POST /api/machines/{id}/isolate` | Application roles named by Microsoft in the recorded 403: Machine.Isolate | n/a |
| Release Machine From Isolation (`unisolate_machine`) | `POST /api/machines/{id}/unisolate` | Application roles named by Microsoft in the recorded 403: Machine.Isolate | n/a |
| Run Antivirus Scan (`run_av_scan`) | `POST /api/machines/{id}/runantivirusscan` | Application roles named by Microsoft in the recorded 403: Machine.Scan | n/a |
| Collect Investigation Package (`collect_investigation_package`) | `POST /api/machines/{id}/collectinvestigationpackage` | Application roles named by Microsoft in the recorded 403: Machine.CollectForensics | n/a |
| Restrict App Execution (`restrict_app_execution`) | `POST /api/machines/{id}/restrictcodeexecution` | Application roles named by Microsoft in the recorded 403: Machine.RestrictExecution | n/a |
| Remove App Execution Restriction (`unrestrict_app_execution`) | `POST /api/machines/{id}/unrestrictcodeexecution` | Application roles named by Microsoft in the recorded 403: Machine.RestrictExecution | n/a |
| Get Machine Action (`get_machine_action`) | `GET /api/machineactions/{id}` | Application roles named by Microsoft in the recorded 403: Machine.Read.All, Machine.ReadWrite.All | n/a |
| Cancel Machine Action (`cancel_machine_action`) | `POST /api/machineactions/{id}/cancel` | Application roles named by Microsoft in the recorded 403: Machine.CollectForensics, Machine.Isolate, Machine.RestrictExecution, Machine.Scan, Machine.Offboard, Machine.StopAndQuarantine, Machine.LiveResponse | n/a |
| Stop And Quarantine File (`stop_and_quarantine_file`) | `POST /api/machines/{id}/stopandquarantinefile` | Application roles named by Microsoft in the recorded 403: Machine.StopAndQuarantine | n/a |
| Get Investigation Package SAS URI (`get_investigation_package_sas_uri`) | `GET /api/machineactions/{id}/getpackageuri` | Application roles named by Microsoft in the recorded 403: Machine.ReadWrite.All | n/a |
| List Alerts (`list_alerts`) | `GET /api/alerts` | Application roles named by Microsoft in the recorded 403: Alert.Read.All, Alert.ReadWrite.All | n/a |
| Get Alert (`get_alert`) | `GET /api/alerts/66e63e8f-13cc-59fe-be2d-4bfc8c8ad888_1` | Application roles named by Microsoft in the recorded 403: Alert.Read.All, Alert.ReadWrite.All | n/a |
| Update Alert (`update_alert`) | `PATCH /api/alerts/66e63e8f-13cc-59fe-be2d-4bfc8c8ad888_1` | Application roles named by Microsoft in the recorded 403: Alert.ReadWrite.All | n/a |
| Submit Indicator (`submit_indicator`) | `POST /api/indicators` | Application roles named by Microsoft in the recorded 403: Ti.ReadWrite.All, Ti.ReadWrite | n/a |
| List Indicators (`list_indicators`) | `GET /api/indicators` | Application roles named by Microsoft in the recorded 403: Ti.Read.All, Ti.ReadWrite.All, Ti.ReadWrite | n/a |
| Delete Indicator (`delete_indicator`) | `DELETE /api/indicators/{id}`<br>`DELETE /api/indicators/7` | Application roles named by Microsoft in the recorded 403: Ti.ReadWrite.All, Ti.ReadWrite | n/a |
| Get File Info (`get_file_info`) | `GET /api/files/{id}` | Application roles named by Microsoft in the recorded 403: File.Read.All | n/a |
| Get File Related Machines (`get_file_related_machines`) | `GET /api/files/{id}/machines` | Application roles named by Microsoft in the recorded 403: Machine.Read.All, Machine.ReadWrite.All, Machine.Read, Machine.ReadWrite | n/a |
| Get File Related Alerts (`get_file_related_alerts`) | `GET /api/files/{id}/alerts` | Application roles named by Microsoft in the recorded 403: Alert.ReadWrite.All, Alert.ReadWrite, Alert.Read, Alert.Read.All | n/a |
| Execute Defender API Request (`execute_api_request`) | `GET /api/machineactions` | Application roles named by Microsoft in the recorded 403: Machine.Read.All, Machine.ReadWrite.All | n/a |
| Get Machine Options (`get_machine_options`) | `GET /api/machines` | Application roles named by Microsoft in the recorded 403: Machine.Read.All, Machine.ReadWrite.All | n/a |
| Get Alert Options (`get_alert_options`) | `GET /api/alerts` | Application roles named by Microsoft in the recorded 403: Alert.Read.All, Alert.ReadWrite.All | n/a |
| Get Incident Options (`get_incident_options`) | `GET /api/incidents/` | Application roles named by Microsoft in the recorded 403: Incident.Read.All, Incident.ReadWrite.All | n/a |

Bold permissions are the least privileged Microsoft lists for that call; any other permission listed beside it also works. Grant the narrowest set for the operations you use, then give admin consent.
