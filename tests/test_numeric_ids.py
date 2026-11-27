"""FortiSOAR Jinja renders "1" as the integer 1; id inputs must accept it."""
from typed.microsoft_365_defender import OPERATION_MODELS


def test_numeric_incident_id_is_coerced_to_str():
    model = OPERATION_MODELS["get_incident"][0]
    assert model.model_validate({"id": 1}).id == "1"
