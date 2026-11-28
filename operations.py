""" Copyright start
  Copyright (C) 2008 - 2024 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end """

"""Incident, advanced hunting and generic-request operations, plus the dispatch table."""
import re

from connectors.core.connector import ConnectorError, get_logger

from .constant import (
    CLASSIFICATION,
    DETERMINATION,
    GRAPH_HUNTING,
    INCIDENT,
    MTP_SCOPE,
    STATUS,
    WDATP_SCOPE,
)
from .http_layer import call
from .machine_ops import MACHINE_OPERATIONS, parse
from .pickers import PICKER_OPERATIONS

logger = get_logger('microsoft-365-defender-v2')

MAX_PAGES = 500
_FRACTION = re.compile(r'\.\d+Z$')


def _clean(payload):
    return {k: v for k, v in payload.items() if v not in (None, '', [])}


def _filter_time(value):
    """Defender's OData filter wants whole seconds: 2026-01-15T08:00:00Z."""
    return _FRACTION.sub('Z', value)


def _collect(first, config, connector_info):
    """Follow @odata.nextLink to the end and merge the ``value`` arrays."""
    result = dict(first)
    result['value'] = list(first.get('value', []))
    link = first.get('@odata.nextLink')
    seen = set()
    pages = 1
    while link:
        if link in seen or pages >= MAX_PAGES:
            raise ConnectorError('Paging stopped: a link repeated or the page limit was reached')
        seen.add(link)
        page = call('GET', 'defender', link, config, connector_info, scope=MTP_SCOPE, absolute=True)
        pages += 1
        result['value'].extend(page.get('value', []))
        link = page.get('@odata.nextLink')
    result.pop('@odata.nextLink', None)
    return result


def list_incidents(config, params, connector_info):
    from .typed.microsoft_365_defender import ListIncidentsIn
    inp = parse(ListIncidentsIn, params)
    clauses = []
    if inp.lastUpdateTime:
        clauses.append('lastUpdateTime ge {0}'.format(_filter_time(inp.lastUpdateTime)))
    if inp.createdTime:
        clauses.append('createdTime ge {0}'.format(_filter_time(inp.createdTime)))
    if inp.assignedTo:
        clauses.append("assignedTo eq '{0}'".format(inp.assignedTo.replace("'", "''")))
    statuses = inp.status if isinstance(inp.status, list) else ([inp.status] if inp.status else [])
    if statuses:
        clauses.append('({0})'.format(' or '.join("status eq '{0}'".format(STATUS[s]) for s in statuses)))
    if inp.query:
        clauses.append(inp.query)
    query = _clean({
        '$filter': ' and '.join(clauses) or None,
        '$skip': None if inp.get_all_records else inp.skip,
        '$top': None if inp.get_all_records else inp.top,
    })
    response = call('GET', 'defender', INCIDENT, config, connector_info, scope=MTP_SCOPE,
                    params=query or None)
    if inp.get_all_records:
        return _collect(response, config, connector_info)
    return response


def get_incident(config, params, connector_info):
    from .typed.microsoft_365_defender import GetIncidentIn
    inp = parse(GetIncidentIn, params)
    return call('GET', 'defender', '{0}{1}'.format(INCIDENT, inp.id), config, connector_info, scope=MTP_SCOPE)


def update_incident(config, params, connector_info):
    from .typed.microsoft_365_defender import UpdateIncidentIn
    inp = parse(UpdateIncidentIn, params)
    payload = _clean({
        'status': STATUS.get(inp.status) if inp.status else None,
        'assignedTo': inp.assignedTo,
        'classification': CLASSIFICATION.get(inp.classification) if inp.classification else None,
        'tags': [t.strip() for t in inp.tags.split(',') if t.strip()] if inp.tags else None,
        'comment': inp.comment,
    })
    if not payload:
        raise ConnectorError('Nothing to update: set at least one field besides the incident ID')
    return call('PATCH', 'defender', '{0}{1}'.format(INCIDENT, inp.id), config, connector_info,
                scope=MTP_SCOPE, body=payload)


def advanced_hunting(config, params, connector_info):
    """KQL through Microsoft Graph v1.0 runHuntingQuery (ThreatHunting.Read.All, app-only)."""
    from .typed.microsoft_365_defender import AdvancedHuntingIn
    inp = parse(AdvancedHuntingIn, params)
    return call('POST', 'graph', GRAPH_HUNTING, config, connector_info, body={'Query': inp.Query})


def execute_api_request(config, params, connector_info):
    from .typed.microsoft_365_defender import ExecuteApiRequestIn
    inp = parse(ExecuteApiRequestIn, params)
    body = inp.body
    if isinstance(body, str):
        import json
        try:
            body = json.loads(body)
        except ValueError:
            raise ConnectorError('Body must be valid JSON')
    # Incidents answer to the Microsoft Threat Protection token; every other Defender
    # path (alerts, machines, indicators, files, machine actions) to WindowsDefenderATP.
    scope = MTP_SCOPE if inp.endpoint.startswith("/api/incidents") else WDATP_SCOPE
    return call(inp.method, 'defender', inp.endpoint, config, connector_info, scope=scope,
                params=inp.params or None, body=body)


def _check_health(config, connector_info):
    list_incidents(config, {'top': 1}, connector_info)
    return True


operations = {
    'list_incidents': list_incidents,
    'get_incident': get_incident,
    'update_incident': update_incident,
    'advanced_hunting': advanced_hunting,
    'execute_api_request': execute_api_request,
    **MACHINE_OPERATIONS,
    **PICKER_OPERATIONS,
}

__all__ = ['operations', '_check_health', 'DETERMINATION']
