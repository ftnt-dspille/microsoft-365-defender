"""Typed models for the microsoft-365-defender connector.

``OPERATION_MODELS`` is the models contract the playbook framework loads
(``fsr_playbooks.connectors.contract.load_operation_models``): every operation
maps to an ``(input_model, output_model)`` pair. The input model is the op's
parameter model, the output model is what the op returns to a playbook. The
framework checks every connector step's ``mock_result.data`` against the output
model, so a fixture that drifts from the wire shape fails the build.

Each output model normalizes the wire quirks documented in its module
(``microsoft_365_defender``) rather than the idealized docs shape. The models
are build- and test-time only: the connector itself does not import this
package.
"""

from __future__ import annotations

from pydantic import BaseModel, RootModel

from .microsoft_365_defender import (
    OP_PARAM_MODELS,
    AdvancedHuntingResponse,
    Incident,
    IncidentListResponse,
    MachineAction,
    MachineListResponse,
    Machine,
    UpdateIncidentResponse,
)
from .microsoft_365_defender import (
    OPERATION_MODELS as _OUTPUT_MODELS,
)


class UpdateIncidentOutput(RootModel[UpdateIncidentResponse]):
    """``update_incident`` output: the updated incident fields, or ``True``.

    ``api_request`` returns ``True`` for an empty PATCH body. The framework's
    contract accepts only pydantic model classes as outputs, and the bare
    union is not one, so this wrapper carries the union as a ``RootModel``.
    Validation is the union's own; ``root`` holds the value.
    """


_OUTPUT_OVERRIDES: dict[str, type[BaseModel]] = {
    "update_incident": UpdateIncidentOutput,
}

#: op -> (input model, output model), the shape the framework's contract loads.
OPERATION_MODELS: dict[str, tuple[type[BaseModel], type[BaseModel]]] = {
    op: (OP_PARAM_MODELS[op], _OUTPUT_OVERRIDES.get(op, output))
    for op, output in _OUTPUT_MODELS.items()
}

__all__ = [
    "OPERATION_MODELS",
    "UpdateIncidentOutput",
    "AdvancedHuntingResponse",
    "Incident",
    "IncidentListResponse",
    "Machine",
    "MachineAction",
    "MachineListResponse",
]
