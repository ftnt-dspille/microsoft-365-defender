import base64
import binascii
import json
import re
"""One request layer for every Defender and Graph surface the connector calls.

Each surface takes its own token scope:

- ``MTP_SCOPE``   incidents and the generic request (Microsoft Threat Protection).
- ``WDATP_SCOPE`` machines, machine actions, alerts, indicators, files
                  (WindowsDefenderATP). The machine roles are application roles,
                  so these calls are app-only.
- ``GRAPH_SCOPE`` advanced hunting (Microsoft Graph, ThreatHunting.Read.All).

App-only tokens are minted per scope and cached in process until shortly
before expiry. Delegated (on behalf of a user) auth is supported for the
incident surface only. A 401 - or a 403 whose body names a missing permission (a
token minted before a consent change) - drops the cached token and retries once;
a 429
is retried up to MAX_THROTTLE_RETRIES times, honouring Retry-After.
"""
from time import sleep, time

import requests
from requests import exceptions as req_exceptions

from connectors.core.connector import ConnectorError, get_logger

from .constant import (
    AUTH_BEHALF_OF_USER,
    DEFAULT_RETRY_AFTER,
    GRAPH_HOST,
    GRAPH_SCOPE,
    MAX_RETRY_AFTER,
    MAX_THROTTLE_RETRIES,
    MTP_SCOPE,
    WDATP_SCOPE,
)
from .microsoft_api_auth import MicrosoftAuth

logger = get_logger('microsoft-365-defender-v2')

REQUEST_TIMEOUT = 120
_TOKENS = {}


def _token_for(config, scope, refresh=False):
    """App-only token for ``scope``, cached per (tenant, client, secret, scope).

    The secret is part of the key: a configuration with a wrong secret must mint
    and fail with the identity platform's error, not silently ride on the valid
    token another configuration with the same client id already cached.
    """
    if config.get('auth_type') == AUTH_BEHALF_OF_USER:
        raise ConnectorError('This operation needs the "Without a User - Application Permission" auth type')
    ms = MicrosoftAuth(config)
    key = (ms.token_url, ms.client_id, ms.client_secret, scope)
    cached = _TOKENS.get(key)
    if cached and cached[1] > time() and not refresh:
        return cached[0]
    ms.scope = scope
    resp = ms.acquire_token_with_client_credentials()
    _TOKENS[key] = (resp['access_token'], time() + int(resp.get('expires_in', 3600)) - 60)
    return resp['access_token']


def _bearer(config, connector_info, scope, refresh=False):
    """Bearer header value for the scope. Delegated auth reuses the incident token path."""
    if config.get('auth_type') == AUTH_BEHALF_OF_USER:
        if scope != MTP_SCOPE:
            raise ConnectorError('This operation needs the "Without a User - Application Permission" auth type')
        return MicrosoftAuth(config).validate_token(config, connector_info)
    return 'Bearer {0}'.format(_token_for(config, scope, refresh=refresh))


# Marker strings a 403 body carries when the cached token predates a consent change: the
# app holds the permission but the token was minted without it. A 403 without any marker
# is a real authorization denial - the app role is absent, so refreshing cannot help -
# and is not retried.
_MISSING_SCOPE_MARKERS = (
    'required scopes are missing',
    'does not contain valid permissions',
    'required roles are missing',
    'missing application roles',
    'requires the following permissions',
)


def _names_missing_scopes(response):
    """True for a 403 whose body says the token lacks a permission the call needs."""
    if response.status_code != 403:
        return False
    text = (response.text or '').lower()
    return any(marker in text for marker in _MISSING_SCOPE_MARKERS)


def _retry_after(response):
    try:
        seconds = int(response.headers.get('Retry-After', DEFAULT_RETRY_AFTER))
    except (TypeError, ValueError):
        seconds = DEFAULT_RETRY_AFTER
    return min(max(seconds, 1), MAX_RETRY_AFTER)


def _error_message(response):
    try:
        body = response.json()
        error = body.get('error', {}) if isinstance(body, dict) else {}
        message = error.get('message') or response.reason
        code = error.get('code') or ''
    except ValueError:
        message, code = response.text or response.reason, ''
    message = _decode_wrapped_error(message)
    return 'Microsoft Defender Error | Status={0} | Code={1} | Message={2}'.format(
        response.status_code, code or 'Unknown', message)


_B64_TAIL = re.compile(r'(eyJ[A-Za-z0-9+/=_-]{16,})\s*$')


def _decode_wrapped_error(message):
    """Some Defender services answer with an upstream error body base64-encoded at the end of
    the message (``...Upsert/S2S: eyJlcnJvciI6...``). Decode it so the reason is readable."""
    m = _B64_TAIL.search(message or '')
    if not m:
        return message
    blob = m.group(1)
    try:
        inner = json.loads(base64.b64decode(blob + '=' * (-len(blob) % 4), altchars=b'-_'
                                            if ('-' in blob or '_' in blob) else None))
    except (ValueError, binascii.Error):
        return message
    err = inner.get('error', inner) if isinstance(inner, dict) else {}
    detail = err.get('message') if isinstance(err, dict) else None
    if not detail:
        return message
    code = err.get('code')
    return '{0}{1}{2}'.format(message[:m.start()].rstrip(' :'), ': ', '{0} ({1})'.format(detail, code) if code else detail)


def call(method, base, path, config, connector_info, scope=MTP_SCOPE, params=None, body=None, absolute=False):
    """One call on a Defender or Graph surface; returns the parsed JSON, or ``True`` for an empty 2xx.

    ``base`` is ``'defender'`` (the configured Defender host) or ``'graph'``.
    ``absolute=True`` takes ``path`` as a full URL (a paging link); it must stay on
    the host the base resolves to, so the bearer token never goes elsewhere.
    """
    ms = MicrosoftAuth(config)
    if base == 'graph':
        scope = GRAPH_SCOPE
        host = GRAPH_HOST
    else:
        host = ms.host
    if absolute:
        url = path
        if not url.startswith(host + '/'):
            raise ConnectorError('Refusing to follow a paging link outside the Defender or Graph host')
    else:
        url = host + path
    verify = config.get('verify_ssl', True)
    refreshed = False
    throttled = 0
    while True:
        headers = {'Authorization': _bearer(config, connector_info, scope, refresh=refreshed),
                   'Accept': 'application/json'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        try:
            response = requests.Session().request(method, url, headers=headers,
                                                  params=None if absolute else params, json=body,
                                                  verify=verify, timeout=REQUEST_TIMEOUT)
        except req_exceptions.SSLError:
            raise ConnectorError('An SSL error occurred')
        except req_exceptions.ConnectionError:
            raise ConnectorError('A connection error occurred')
        except req_exceptions.Timeout:
            raise ConnectorError('The request timed out')
        except req_exceptions.RequestException:
            raise ConnectorError('There was an error while handling the request')

        if (response.status_code == 401 or _names_missing_scopes(response)) and not refreshed:
            refreshed = True
            ms = MicrosoftAuth(config)
            _TOKENS.pop((ms.token_url, ms.client_id, ms.client_secret, scope), None)
            logger.info('Defender answered %s; refreshing the token once', response.status_code)
            continue
        if response.status_code == 429 and throttled < MAX_THROTTLE_RETRIES:
            throttled += 1
            delay = _retry_after(response)
            logger.warning('Defender throttled the request (429); retry %s in %s s', throttled, delay)
            sleep(delay)
            continue
        if response.status_code in (200, 201, 202, 204):
            if not response.content:
                return True
            return response.json()
        message = _error_message(response)
        logger.error(message)
        raise ConnectorError(message)
