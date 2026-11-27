""" Copyright start
  Copyright (C) 2008 - 2024 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end """

STATUS = {
    'Active': 'Active',
    'Resolved': 'Resolved',
    'In Progress': 'InProgress',
    'Redirected': 'Redirected'
}

INCIDENT = "/api/incidents/"
MACHINE = "/api/machines"
MACHINE_ACTION = "/api/machineactions"
ALERT = "/api/alerts"
INDICATOR = "/api/indicators"
FILE = "/api/files"

# Token scopes. Each surface is called with exactly one of them.
MTP_SCOPE = "https://api.security.microsoft.com/.default"
WDATP_SCOPE = "https://api.securitycenter.microsoft.com/.default"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
GRAPH_HOST = "https://graph.microsoft.com"
GRAPH_HUNTING = "/v1.0/security/runHuntingQuery"
LOGIN_HOST = "https://login.microsoftonline.com"
AUTH_BEHALF_OF_USER = "On behalf of User - Delegated Permission"
AUTH_APP = "Without a User - Application Permission"

MAX_RETRY_AFTER = 120
MAX_THROTTLE_RETRIES = 5
DEFAULT_RETRY_AFTER = 10

CLASSIFICATION = {
    'TruePositive': 'TruePositive',
    'Informational, expected activity': 'InformationalExpectedActivity',
    'FalsePositive': 'FalsePositive'
}

DETERMINATION = {
    'Multistage attack': 'MultiStagedAttack',
    'Malicious user activity': 'MaliciousUserActivity',
    'Compromised account': 'CompromisedAccount',
    'Malware': 'Malware',
    'Phishing': 'Phishing',
    'Unwanted software': 'UnwantedSoftware',
    'Other': 'Other',
    'Security test': 'SecurityTesting',
    'Line-of-business application': 'LineOfBusinessApplication',
    'Confirmed activity': 'ConfirmedActivity',
    'Not malicious': 'NotMalicious',
    'Not enough data to validate': '120'
}

ALERT_STATUS = {'New': 'New', 'InProgress': 'InProgress', 'Resolved': 'Resolved'}
ALERT_CLASSIFICATION = {
    'TruePositive': 'TruePositive',
    'InformationalExpectedActivity': 'InformationalExpectedActivity',
    'FalsePositive': 'FalsePositive',
}
INDICATOR_SEVERITY = ('Informational', 'Low', 'Medium', 'High')
