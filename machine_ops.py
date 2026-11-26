""" Copyright start
  Copyright (C) 2008 - 2024 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end """

"""Machine (endpoint) operations on the Microsoft Defender machines API.

The machines API lives on the unified host ``api.security.microsoft.com``, the
same host as the incident API, but it only accepts a token minted for the
WindowsDefenderATP resource (``https://api.securitycenter.microsoft.com/.default``).
The incident token scope (``https://api.security.microsoft.com/.default``) resolves
to the Microsoft Threat Protection app, which does not carry the Machine.* roles,
so these operations mint their own app-only token. Delegated (on behalf of a user)
auth is refused for them: the machine roles are application roles.
"""
import re
from time import sleep, time

from connectors.core.connector import ConnectorError, get_logger
from requests import exceptions as req_exceptions
from requests import request

from .microsoft_api_auth import AUTH_BEHALF_OF_USER, MicrosoftAuth

logger = get_logger('microsoft-365-defender')

MACHINE_SCOPE = "https://api.securitycenter.microsoft.com/.default"
MACHINE_ID_RE = re.compile(r'[0-9a-fA-F]{40}')
ACTION_ID_RE = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')
ISOLATION_TYPES = ('Full', 'Selective')
SCAN_TYPES = ('Quick', 'Full')
MAX_RATE_LIMIT_RETRIES = 10
RATE_LIMIT_DELAY = 10

_MACHINE_TOKENS = {}


def machine_token(config):
    """App-only token for the machines API, cached in-process until near expiry."""
    if config.get('auth_type') == AUTH_BEHALF_OF_USER:
        raise ConnectorError('Machine operations need the "Without a User - Application Permission" auth type')
    ms = MicrosoftAuth(config)
    key = (ms.token_url, ms.client_id)
    cached = _MACHINE_TOKENS.get(key)
    if cached and cached[1] > time():
        return cached[0]
    ms.scope = MACHINE_SCOPE
    resp = ms.acquire_token_with_client_credentials()
    _MACHINE_TOKENS[key] = (resp['access_token'], time() + int(resp.get('expires_in', 3600)) - 60)
    return resp['access_token']


def machine_request(method, path, config, params=None, body=None):
    ms = MicrosoftAuth(config)
    url = ms.host + path
    headers = {'Authorization': 'Bearer {0}'.format(machine_token(config)),
               'Content-Type': 'application/json'}
    for _ in range(MAX_RATE_LIMIT_RETRIES):
        try:
            response = request(method, url, headers=headers, params=params, json=body, verify=ms.verify_ssl)
        except req_exceptions.SSLError:
            raise ConnectorError('An SSL error occurred')
        except req_exceptions.RequestException as err:
            raise ConnectorError('There was an error while handling the request: {0}'.format(err))
        if response.status_code == 429:
            logger.warn('Rate limited on {0}; retrying in {1} seconds'.format(path, RATE_LIMIT_DELAY))
            sleep(RATE_LIMIT_DELAY)
            continue
        if response.status_code in (200, 201, 202, 204):
            return response.json() if response.text else True
        try:
            message = response.json().get('error', {}).get('message', '')
        except ValueError:
            message = response.text
        error_msg = 'Response [{0}:{1} Details: {2}]'.format(response.status_code, response.reason, message)
        logger.error(error_msg)
        raise ConnectorError(error_msg)
    raise ConnectorError('Rate limit persisted after {0} attempts on {1}'.format(MAX_RATE_LIMIT_RETRIES, path))


def _machine_id(params):
    machine_id = (params.get('id') or '').strip()
    if not MACHINE_ID_RE.fullmatch(machine_id):
        raise ConnectorError('Machine ID must be the 40-character hexadecimal id of the device')
    return machine_id


def _comment(params, default):
    # The machines API rejects an action without a comment.
    return (params.get('comment') or '').strip() or default


def _machine_action(config, params, action, default_comment, extra=None):
    body = {'Comment': _comment(params, default_comment)}
    body.update(extra or {})
    return machine_request('POST', '/api/machines/{0}/{1}'.format(_machine_id(params), action), config, body=body)


def list_machines(config, params, connector_info):
    query = {}
    if (params.get('filter') or '').strip():
        query['$filter'] = params['filter'].strip()
    if params.get('top'):
        query['$top'] = str(int(params['top']))
    return machine_request('GET', '/api/machines', config, params=query or None)


def get_machine(config, params, connector_info):
    return machine_request('GET', '/api/machines/{0}'.format(_machine_id(params)), config)


def isolate_machine(config, params, connector_info):
    isolation_type = params.get('isolation_type') or 'Full'
    if isolation_type not in ISOLATION_TYPES:
        raise ConnectorError('Isolation type must be one of: {0}'.format(', '.join(ISOLATION_TYPES)))
    return _machine_action(config, params, 'isolate', 'FortiSOAR isolate machine',
                           {'IsolationType': isolation_type})


def unisolate_machine(config, params, connector_info):
    return _machine_action(config, params, 'unisolate', 'FortiSOAR release machine from isolation')


def run_av_scan(config, params, connector_info):
    scan_type = params.get('scan_type') or 'Quick'
    if scan_type not in SCAN_TYPES:
        raise ConnectorError('Scan type must be one of: {0}'.format(', '.join(SCAN_TYPES)))
    return _machine_action(config, params, 'runAntiVirusScan', 'FortiSOAR antivirus scan',
                           {'ScanType': scan_type})


def collect_investigation_package(config, params, connector_info):
    return _machine_action(config, params, 'collectInvestigationPackage', 'FortiSOAR investigation package')


def restrict_app_execution(config, params, connector_info):
    return _machine_action(config, params, 'restrictCodeExecution', 'FortiSOAR restrict app execution')


def unrestrict_app_execution(config, params, connector_info):
    return _machine_action(config, params, 'unrestrictCodeExecution', 'FortiSOAR unrestrict app execution')


def get_machine_action(config, params, connector_info):
    action_id = (params.get('id') or '').strip()
    if not ACTION_ID_RE.fullmatch(action_id):
        raise ConnectorError('Machine action ID must be a GUID')
    return machine_request('GET', '/api/machineactions/{0}'.format(action_id), config)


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
}
