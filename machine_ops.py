""" Copyright start
  Copyright (C) 2008 - 2024 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end """

"""Machines, machine actions, alerts, indicators and files on the WindowsDefenderATP surface.

Every call here uses the WindowsDefenderATP token (app-only) against the
configured Defender host. Inputs are validated by the models in
typed/microsoft_365_defender.py before any request.
"""
from time import sleep

from connectors.core.connector import ConnectorError

from .constant import (
    ALERT,
    ALERT_CLASSIFICATION,
    ALERT_STATUS,
    DETERMINATION,
    FILE,
    INDICATOR,
    MACHINE,
    MACHINE_ACTION,
    WDATP_SCOPE,
)
from .http_layer import call

ISOLATION_TYPES = ('Full', 'Selective')
SCAN_TYPES = ('Quick', 'Full')

# Defender answers 404 "Machine Action <id> was not found" for a few seconds after the POST that
# created the action (live: a release or scan POST returned Succeeded at once, its first read 404'd).
# Only that 404 is retried, a bounded number of times; a 404 that lasts is raised as it is.
ACTION_READ_ATTEMPTS = 5
ACTION_READ_WAIT_SECONDS = 3


def parse(model, params):
    from pydantic import ValidationError
    try:
        return model.model_validate(params or {})
    except ValidationError as err:
        problems = ['{0}: {1}'.format('.'.join(str(p) for p in e['loc']) or 'input', e['msg'])
                    for e in err.errors()]
        raise ConnectorError('Invalid input: ' + '; '.join(problems))


def _wd(method, path, config, connector_info, params=None, body=None):
    return call(method, 'defender', path, config, connector_info, scope=WDATP_SCOPE, params=params, body=body)


def _clean(payload):
    return {k: v for k, v in payload.items() if v not in (None, '', [])}


def _get_action(config, connector_info, path):
    """GET a machine action, retrying only the read-after-create 404 for a short, bounded window."""
    for attempt in range(1, ACTION_READ_ATTEMPTS + 1):
        try:
            return _wd('GET', path, config, connector_info)
        except ConnectorError as err:
            if 'Status=404' not in str(err) or attempt == ACTION_READ_ATTEMPTS:
                raise
            sleep(ACTION_READ_WAIT_SECONDS)


def _machine_action(config, connector_info, machine_id, action, comment, default_comment, extra=None):
    body = {'Comment': comment or default_comment}
    body.update(extra or {})
    return _wd('POST', '{0}/{1}/{2}'.format(MACHINE, machine_id, action), config, connector_info, body=body)


def list_machines(config, params, connector_info):
    from .typed.microsoft_365_defender import ListMachinesIn
    inp = parse(ListMachinesIn, params)
    query = _clean({'$filter': inp.filter, '$top': inp.top})
    return _wd('GET', MACHINE, config, connector_info, params=query or None)


def get_machine(config, params, connector_info):
    from .typed.microsoft_365_defender import MachineIn
    inp = parse(MachineIn, params)
    return _wd('GET', '{0}/{1}'.format(MACHINE, inp.id), config, connector_info)


def isolate_machine(config, params, connector_info):
    from .typed.microsoft_365_defender import IsolateMachineIn
    inp = parse(IsolateMachineIn, params)
    return _machine_action(config, connector_info, inp.id, 'isolate', inp.comment,
                           'FortiSOAR isolate machine', {'IsolationType': inp.isolation_type or 'Full'})


def unisolate_machine(config, params, connector_info):
    from .typed.microsoft_365_defender import MachineActionIn
    inp = parse(MachineActionIn, params)
    return _machine_action(config, connector_info, inp.id, 'unisolate', inp.comment,
                           'FortiSOAR release machine from isolation')


def run_av_scan(config, params, connector_info):
    from .typed.microsoft_365_defender import RunAVScanIn
    inp = parse(RunAVScanIn, params)
    return _machine_action(config, connector_info, inp.id, 'runAntiVirusScan', inp.comment,
                           'FortiSOAR antivirus scan', {'ScanType': inp.scan_type or 'Quick'})


def collect_investigation_package(config, params, connector_info):
    from .typed.microsoft_365_defender import MachineActionIn
    inp = parse(MachineActionIn, params)
    return _machine_action(config, connector_info, inp.id, 'collectInvestigationPackage', inp.comment,
                           'FortiSOAR investigation package')


def restrict_app_execution(config, params, connector_info):
    from .typed.microsoft_365_defender import MachineActionIn
    inp = parse(MachineActionIn, params)
    return _machine_action(config, connector_info, inp.id, 'restrictCodeExecution', inp.comment,
                           'FortiSOAR restrict app execution')


def unrestrict_app_execution(config, params, connector_info):
    from .typed.microsoft_365_defender import MachineActionIn
    inp = parse(MachineActionIn, params)
    return _machine_action(config, connector_info, inp.id, 'unrestrictCodeExecution', inp.comment,
                           'FortiSOAR unrestrict app execution')


def stop_and_quarantine_file(config, params, connector_info):
    from .typed.microsoft_365_defender import StopAndQuarantineIn
    inp = parse(StopAndQuarantineIn, params)
    return _machine_action(config, connector_info, inp.id, 'StopAndQuarantineFile', inp.comment,
                           'FortiSOAR stop and quarantine file', {'Sha1': inp.sha1})


def get_machine_action(config, params, connector_info):
    from .typed.microsoft_365_defender import GetMachineActionIn
    inp = parse(GetMachineActionIn, params)
    return _get_action(config, connector_info, '{0}/{1}'.format(MACHINE_ACTION, inp.id))


def cancel_machine_action(config, params, connector_info):
    from .typed.microsoft_365_defender import CancelMachineActionIn
    inp = parse(CancelMachineActionIn, params)
    return _wd('POST', '{0}/{1}/cancel'.format(MACHINE_ACTION, inp.id), config, connector_info,
               body={'Comment': inp.comment or 'FortiSOAR cancel machine action'})


def get_investigation_package_sas_uri(config, params, connector_info):
    from .typed.microsoft_365_defender import GetPackageSasUriIn
    inp = parse(GetPackageSasUriIn, params)
    return _get_action(config, connector_info, '{0}/{1}/getPackageUri'.format(MACHINE_ACTION, inp.id))


def list_alerts(config, params, connector_info):
    from .typed.microsoft_365_defender import ListAlertsIn
    inp = parse(ListAlertsIn, params)
    query = _clean({'$filter': inp.filter, '$top': inp.top,
                    '$expand': 'evidence' if inp.expand_evidence else None})
    return _wd('GET', ALERT, config, connector_info, params=query or None)


def get_alert(config, params, connector_info):
    from .typed.microsoft_365_defender import GetAlertIn
    inp = parse(GetAlertIn, params)
    return _wd('GET', '{0}/{1}'.format(ALERT, inp.id), config, connector_info)


def update_alert(config, params, connector_info):
    from .typed.microsoft_365_defender import UpdateAlertIn
    inp = parse(UpdateAlertIn, params)
    body = _clean({
        'status': ALERT_STATUS.get(inp.status) if inp.status else None,
        'assignedTo': inp.assignedTo,
        'classification': ALERT_CLASSIFICATION.get(inp.classification) if inp.classification else None,
        'determination': DETERMINATION.get(inp.determination) if inp.determination else None,
        'comment': inp.comment,
    })
    if not body:
        raise ConnectorError('Nothing to update: set at least one field besides the alert ID')
    return _wd('PATCH', '{0}/{1}'.format(ALERT, inp.id), config, connector_info, body=body)


def submit_indicator(config, params, connector_info):
    from .typed.microsoft_365_defender import SubmitIndicatorIn
    inp = parse(SubmitIndicatorIn, params)
    body = _clean({
        'indicatorValue': inp.indicatorValue,
        'indicatorType': inp.indicatorType,
        'action': inp.action,
        'title': inp.title,
        'description': inp.description,
        'severity': inp.severity,
        'expirationTime': inp.expirationTime,
        'recommendedActions': inp.recommendedActions,
        'generateAlert': inp.generateAlert,
    })
    return _wd('POST', INDICATOR, config, connector_info, body=body)


def list_indicators(config, params, connector_info):
    from .typed.microsoft_365_defender import ListIndicatorsIn
    parse(ListIndicatorsIn, params)
    return _wd('GET', INDICATOR, config, connector_info)


def delete_indicator(config, params, connector_info):
    from .typed.microsoft_365_defender import DeleteIndicatorIn
    inp = parse(DeleteIndicatorIn, params)
    return _wd('DELETE', '{0}/{1}'.format(INDICATOR, inp.id), config, connector_info)


def get_file_info(config, params, connector_info):
    from .typed.microsoft_365_defender import FileSha1In
    inp = parse(FileSha1In, params)
    return _wd('GET', '{0}/{1}'.format(FILE, inp.sha1), config, connector_info)


def get_file_related_machines(config, params, connector_info):
    from .typed.microsoft_365_defender import FileSha1In
    inp = parse(FileSha1In, params)
    return _wd('GET', '{0}/{1}/machines'.format(FILE, inp.sha1), config, connector_info)


def get_file_related_alerts(config, params, connector_info):
    from .typed.microsoft_365_defender import FileSha1In
    inp = parse(FileSha1In, params)
    return _wd('GET', '{0}/{1}/alerts'.format(FILE, inp.sha1), config, connector_info)


MACHINE_OPERATIONS = {
    'list_machines': list_machines,
    'get_machine': get_machine,
    'isolate_machine': isolate_machine,
    'unisolate_machine': unisolate_machine,
    'run_av_scan': run_av_scan,
    'collect_investigation_package': collect_investigation_package,
    'restrict_app_execution': restrict_app_execution,
    'unrestrict_app_execution': unrestrict_app_execution,
    'get_machine_action': get_machine_action,
    'cancel_machine_action': cancel_machine_action,
    'stop_and_quarantine_file': stop_and_quarantine_file,
    'get_investigation_package_sas_uri': get_investigation_package_sas_uri,
    'list_alerts': list_alerts,
    'get_alert': get_alert,
    'update_alert': update_alert,
    'submit_indicator': submit_indicator,
    'list_indicators': list_indicators,
    'delete_indicator': delete_indicator,
    'get_file_info': get_file_info,
    'get_file_related_machines': get_file_related_machines,
    'get_file_related_alerts': get_file_related_alerts,
}
