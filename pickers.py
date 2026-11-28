""" Copyright start
  Copyright (C) 2008 - 2024 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end """

"""Option lists behind the id dropdowns of the operations (hidden from the palette).

Each returns plain ``"Name [id]"`` strings, newest first where the API sorts. The id
parameters accept the bracketed choice and a bare id alike (typed/microsoft_365_defender.py).
One page only, capped by ``top`` (default 100, at most 200): a dropdown must open fast.
"""
from .constant import ALERT, INCIDENT, MACHINE, MTP_SCOPE
from .http_layer import call
from .machine_ops import _wd, parse


def _top(params):
    from .typed.microsoft_365_defender import PickerIn
    return parse(PickerIn, params).top or 100


def _labels(rows, name_key, id_key):
    out = []
    for row in rows:
        ident = row.get(id_key)
        if ident in (None, ''):
            continue
        ident = str(ident)
        name = str(row.get(name_key) or '').strip() or ident
        out.append('{0} [{1}]'.format(name, ident))
    return out


def get_machine_options(config, params, connector_info):
    rows = _wd('GET', MACHINE, config, connector_info, params={'$top': _top(params)}).get('value', [])
    return _labels(rows, 'computerDnsName', 'id')


def get_alert_options(config, params, connector_info):
    rows = _wd('GET', ALERT, config, connector_info,
               params={'$top': _top(params), '$orderby': 'alertCreationTime desc'}).get('value', [])
    return _labels(rows, 'title', 'id')


def get_incident_options(config, params, connector_info):
    rows = call('GET', 'defender', INCIDENT, config, connector_info, scope=MTP_SCOPE,
                params={'$top': _top(params)}).get('value', [])
    return _labels(rows, 'incidentName', 'incidentId')


PICKER_OPERATIONS = {
    'get_machine_options': get_machine_options,
    'get_alert_options': get_alert_options,
    'get_incident_options': get_incident_options,
}
