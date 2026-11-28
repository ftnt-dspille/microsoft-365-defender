"""Typed input and output models for the microsoft-365-defender-v2 connector (2.0.0).

``OPERATION_MODELS`` maps every registered operation to ``(input, output)``, the
tuple form ``fsr_playbooks.connectors.contract.load_operation_models`` accepts.
Input models validate parameters before any network call. Output models
describe the API payload; extra keys are allowed so a field added by Microsoft
does not break a playbook.

Surfaces (each operation is on exactly one):

- Incidents, advanced hunting metadata and execute_api_request: the unified
  Defender XDR host with the Microsoft Threat Protection token, except hunting,
  which is Microsoft Graph v1.0 ``runHuntingQuery`` (ThreatHunting.Read.All).
- Machines, machine actions, alerts, indicators, files: the WindowsDefenderATP
  resource token (app-only), on the same unified host.
"""
from __future__ import annotations

import re
from typing import Annotated, Any, Literal, Optional, Union

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, RootModel, StringConstraints, model_validator

_PICKED = re.compile(r"\[([^\[\]]+)\]\s*$")


def _picked_id(value: Any) -> Any:
    """A dropdown choice is "Name [id]" (see the picker operations); the id is the bracketed part.

    A bare id, the form every playbook passes, is returned unchanged.
    """
    if isinstance(value, str):
        match = _PICKED.search(value.strip())
        if match:
            return match.group(1).strip()
    return value


MachineId = Annotated[str, BeforeValidator(_picked_id), StringConstraints(pattern=r"^[0-9a-fA-F]{40}$")]
Sha1 = Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{40}$")]
ActionId = Annotated[str, StringConstraints(
    pattern=r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")]
EntityId = Annotated[str, BeforeValidator(_picked_id), StringConstraints(pattern=r"^[A-Za-z0-9_\-.]{1,160}$")]
Timestamp = Annotated[str, StringConstraints(
    pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$")]
ApiPath = Annotated[str, StringConstraints(pattern=r"^/api/[A-Za-z0-9_\-/.$=(),'\"%:+ ]*$", max_length=2000)]


class OptionList(RootModel[list[str]]):
    """Picker operations: "Name [id]" strings for a dropdown (plain strings, never objects)."""


class _Out(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class _In(BaseModel):
    """Input base: blank strings and nulls from the FortiSOAR form mean "not set"."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True, coerce_numbers_to_str=True)

    @model_validator(mode="before")
    @classmethod
    def _drop_blanks(cls, data: Any) -> Any:
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if v not in ("", None)}
        return data


# ---------------------------------------------------------------------------
# Output models
# ---------------------------------------------------------------------------

class Incident(_Out):
    incidentId: Optional[int] = None
    incidentName: Optional[str] = None
    createdTime: Optional[str] = None
    lastUpdateTime: Optional[str] = None
    assignedTo: Optional[str] = None
    classification: Optional[str] = None
    determination: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    tags: list[str] = []
    comments: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    devices: list[dict[str, Any]] = []


class IncidentListResponse(_Out):
    context: Optional[str] = Field(None, alias="@odata.context")
    value: list[Incident] = []


class IncidentResult(RootModel[Any]):
    """get/update incident: the incident object, or ``True`` for an empty 2xx body."""


class HuntingResult(_Out):
    """Graph runHuntingQuery: ``schema`` lists the columns, ``results`` the rows."""

    schema_: Optional[list[dict[str, Any]]] = Field(None, alias="schema")
    results: list[dict[str, Any]] = []


class Machine(_Out):
    id: Optional[str] = None
    computerDnsName: Optional[str] = None
    osPlatform: Optional[str] = None
    osVersion: Optional[str] = None
    healthStatus: Optional[str] = None
    rbacGroupName: Optional[str] = None
    riskScore: Optional[str] = None
    exposureLevel: Optional[str] = None
    isAadJoined: Optional[bool] = None
    lastSeen: Optional[str] = None
    lastIpAddress: Optional[str] = None
    onboardingStatus: Optional[str] = None
    machineTags: list[str] = []


class MachineListResponse(_Out):
    context: Optional[str] = Field(None, alias="@odata.context")
    value: list[Machine] = []


class MachineAction(_Out):
    id: Optional[str] = None
    type: Optional[str] = None
    title: Optional[str] = None
    requestor: Optional[str] = None
    requestorComment: Optional[str] = None
    status: Optional[str] = None
    machineId: Optional[str] = None
    computerDnsName: Optional[str] = None
    creationDateTimeUtc: Optional[str] = None
    lastUpdateDateTimeUtc: Optional[str] = None
    errorHResult: Optional[int] = None
    cancellationRequestor: Optional[str] = None
    cancellationComment: Optional[str] = None
    cancellationDateTimeUtc: Optional[str] = None


class MachineActionListResponse(_Out):
    context: Optional[str] = Field(None, alias="@odata.context")
    value: list[MachineAction] = []


class Alert(_Out):
    id: Optional[str] = None
    incidentId: Optional[int] = None
    investigationId: Optional[int] = None
    assignedTo: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    classification: Optional[str] = None
    determination: Optional[str] = None
    detectionSource: Optional[str] = None
    category: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    alertCreationTime: Optional[str] = None
    lastUpdateTime: Optional[str] = None
    machineId: Optional[str] = None
    computerDnsName: Optional[str] = None
    comments: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []


class AlertListResponse(_Out):
    context: Optional[str] = Field(None, alias="@odata.context")
    value: list[Alert] = []


class Indicator(_Out):
    id: Optional[str] = None
    indicatorValue: Optional[str] = None
    indicatorType: Optional[str] = None
    action: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    expirationTime: Optional[str] = None
    creationTimeDateTimeUtc: Optional[str] = None
    lastUpdateTime: Optional[str] = None
    createdBy: Optional[str] = None
    recommendedActions: Optional[str] = None
    rbacGroupIds: list[Any] = []


class IndicatorListResponse(_Out):
    context: Optional[str] = Field(None, alias="@odata.context")
    value: list[Indicator] = []


class FileInfo(_Out):
    sha1: Optional[str] = None
    sha256: Optional[str] = None
    md5: Optional[str] = None
    fileSize: Optional[int] = None
    fileType: Optional[str] = None
    filePublisher: Optional[str] = None
    globalPrevalence: Optional[int] = None
    globalFirstObserved: Optional[str] = None
    globalLastObserved: Optional[str] = None
    isMicrosoftSigned: Optional[bool] = None
    signer: Optional[str] = None
    determinationType: Optional[str] = None
    determinationValue: Optional[str] = None


class FileRelatedMachines(_Out):
    context: Optional[str] = Field(None, alias="@odata.context")
    value: list[Machine] = []


class FileRelatedAlerts(_Out):
    context: Optional[str] = Field(None, alias="@odata.context")
    value: list[Alert] = []


class SasUri(_Out):
    """get_investigation_package_sas_uri: the short-lived download link."""

    value: str


class DeletedResult(RootModel[Any]):
    """DELETE answers 204 (the connector returns ``True``)."""


class GenericResponse(RootModel[Any]):
    """Pass-through for execute_api_request."""


# ---------------------------------------------------------------------------
# Input models
# ---------------------------------------------------------------------------

IncidentStatus = Literal["Active", "Resolved", "In Progress", "Redirected"]
IncidentClassification = Literal["TruePositive", "Informational, expected activity", "FalsePositive"]
IncidentDetermination = Literal[
    "Multistage attack", "Malicious user activity", "Compromised account", "Malware", "Phishing",
    "Unwanted software", "Other", "Security test", "Line-of-business application",
    "Confirmed activity", "Not malicious", "Not enough data to validate"]
AlertStatus = Literal["New", "InProgress", "Resolved"]
AlertClassification = Literal["TruePositive", "InformationalExpectedActivity", "FalsePositive"]
AlertDetermination = Literal[
    "Multistage attack", "Malicious user activity", "Compromised account", "Malware", "Phishing",
    "Unwanted software", "Other", "Security test", "Line-of-business application",
    "Confirmed activity", "Not malicious", "Not enough data to validate"]
IsolationType = Literal["Full", "Selective"]
ScanType = Literal["Quick", "Full"]
IndicatorType = Literal["FileSha1", "FileSha256", "IpAddress", "DomainName", "Url", "CertificateThumbprint"]
IndicatorAction = Literal["Allowed", "Audit", "Block", "Alert", "AlertAndBlock", "BlockAndRemediate"]
IndicatorSeverity = Literal["Informational", "Low", "Medium", "High"]
HttpMethod = Literal["GET", "POST", "PATCH", "PUT", "DELETE"]


class ListIncidentsIn(_In):
    lastUpdateTime: Optional[Timestamp] = None
    createdTime: Optional[Timestamp] = None
    status: Optional[Union[IncidentStatus, list[IncidentStatus]]] = None
    assignedTo: Optional[str] = Field(None, max_length=320)
    query: Optional[str] = Field(None, max_length=2000)
    skip: Optional[int] = Field(None, ge=0)
    top: Optional[int] = Field(None, ge=1)
    get_all_records: bool = False


class GetIncidentIn(_In):
    id: EntityId


class UpdateIncidentIn(_In):
    id: EntityId
    status: Optional[IncidentStatus] = None
    assignedTo: Optional[str] = Field(None, max_length=320)
    classification: Optional[IncidentClassification] = None
    tags: Optional[str] = Field(None, max_length=2000)
    comment: Optional[str] = Field(None, max_length=2000)


class AdvancedHuntingIn(_In):
    Query: str = Field(..., min_length=1, max_length=30000)


class ListMachinesIn(_In):
    filter: Optional[str] = Field(None, max_length=2000)
    top: Optional[int] = Field(None, ge=1, le=10000)


class MachineIn(_In):
    id: MachineId


class IsolateMachineIn(_In):
    id: MachineId
    isolation_type: Optional[IsolationType] = "Full"
    comment: Optional[str] = Field(None, max_length=2000)


class MachineActionIn(_In):
    id: MachineId
    comment: Optional[str] = Field(None, max_length=2000)


class RunAVScanIn(_In):
    id: MachineId
    scan_type: Optional[ScanType] = "Quick"
    comment: Optional[str] = Field(None, max_length=2000)


class GetMachineActionIn(_In):
    id: ActionId


class CancelMachineActionIn(_In):
    id: ActionId
    comment: Optional[str] = Field(None, max_length=2000)


class StopAndQuarantineIn(_In):
    id: MachineId
    sha1: Sha1
    comment: Optional[str] = Field(None, max_length=2000)


class GetPackageSasUriIn(_In):
    id: ActionId


class ListAlertsIn(_In):
    filter: Optional[str] = Field(None, max_length=2000)
    top: Optional[int] = Field(None, ge=1, le=10000)
    expand_evidence: bool = False


class GetAlertIn(_In):
    id: EntityId


class UpdateAlertIn(_In):
    id: EntityId
    status: Optional[AlertStatus] = None
    assignedTo: Optional[str] = Field(None, max_length=320)
    classification: Optional[AlertClassification] = None
    determination: Optional[AlertDetermination] = None
    comment: Optional[str] = Field(None, max_length=2000)


class SubmitIndicatorIn(_In):
    indicatorValue: str = Field(..., min_length=1, max_length=2000)
    indicatorType: IndicatorType
    action: IndicatorAction
    title: str = Field(..., min_length=1, max_length=200)
    description: str = Field(..., min_length=1, max_length=2000)
    severity: Optional[IndicatorSeverity] = "Medium"
    expirationTime: Optional[Timestamp] = None
    recommendedActions: Optional[str] = Field(None, max_length=2000)
    # Defender refuses an Audit indicator without it ("GenerateAlert has to be
    # turned on for Audit action"), so it defaults on.
    generateAlert: Optional[bool] = True

    @model_validator(mode="after")
    def _audit_generates_alert(self):
        # Live 3.0.1 sweep: an explicit False with action Audit came back 400 from Defender.
        # Refuse it before the request; a missing value is set on.
        if self.action == "Audit":
            if self.generateAlert is False:
                raise ValueError("Generate Alert must be on for the Audit action: Defender refuses it otherwise")
            self.generateAlert = True
        return self


class ListIndicatorsIn(_In):
    pass


class PickerIn(_In):
    """Options for the id dropdowns: how many objects to offer, newest first where the API sorts."""

    top: Optional[int] = Field(100, ge=1, le=200)


class DeleteIndicatorIn(_In):
    id: EntityId


class FileSha1In(_In):
    sha1: Sha1


class ExecuteApiRequestIn(_In):
    method: HttpMethod = "GET"
    endpoint: ApiPath
    params: Optional[dict[str, Any]] = None
    body: Optional[Any] = None


# ---------------------------------------------------------------------------
# Op -> (input, output) registry (the contract the framework loads)
# ---------------------------------------------------------------------------

OPERATION_MODELS: dict[str, tuple[type[BaseModel], type[Any]]] = {
    "list_incidents": (ListIncidentsIn, IncidentListResponse),
    "get_incident": (GetIncidentIn, IncidentResult),
    "update_incident": (UpdateIncidentIn, IncidentResult),
    "advanced_hunting": (AdvancedHuntingIn, HuntingResult),
    "list_machines": (ListMachinesIn, MachineListResponse),
    "get_machine": (MachineIn, Machine),
    "isolate_machine": (IsolateMachineIn, MachineAction),
    "unisolate_machine": (MachineActionIn, MachineAction),
    "run_av_scan": (RunAVScanIn, MachineAction),
    "collect_investigation_package": (MachineActionIn, MachineAction),
    "restrict_app_execution": (MachineActionIn, MachineAction),
    "unrestrict_app_execution": (MachineActionIn, MachineAction),
    "get_machine_action": (GetMachineActionIn, MachineAction),
    "cancel_machine_action": (CancelMachineActionIn, MachineAction),
    "stop_and_quarantine_file": (StopAndQuarantineIn, MachineAction),
    "get_investigation_package_sas_uri": (GetPackageSasUriIn, SasUri),
    "list_alerts": (ListAlertsIn, AlertListResponse),
    "get_alert": (GetAlertIn, Alert),
    "update_alert": (UpdateAlertIn, Alert),
    "submit_indicator": (SubmitIndicatorIn, Indicator),
    "list_indicators": (ListIndicatorsIn, IndicatorListResponse),
    "delete_indicator": (DeleteIndicatorIn, DeletedResult),
    "get_file_info": (FileSha1In, FileInfo),
    "get_file_related_machines": (FileSha1In, FileRelatedMachines),
    "get_file_related_alerts": (FileSha1In, FileRelatedAlerts),
    "execute_api_request": (ExecuteApiRequestIn, GenericResponse),
    "get_machine_options": (PickerIn, OptionList),
    "get_alert_options": (PickerIn, OptionList),
    "get_incident_options": (PickerIn, OptionList),
}

__all__ = ["OPERATION_MODELS", "SasUri", "MachineAction", "Alert", "Machine"]
