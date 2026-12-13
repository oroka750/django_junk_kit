
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

from .core.managers import WebAuthnManager

constants = {
    'WA_MANAGER': None,
    'WA_MODEL_CREDENTIAL_MAX_SLOT': 3,
    'WA_HTTP_HEADER_OPTIONS': 'X-Webauthn-Options',
    'WA_HTTP_HEADER_RESPONSE': 'X-Webauthn-Response',
}

def __getattr__(constant):
    if constant not in constants:
        raise ImproperlyConfigured('Invalid settings constant.')

    value = getattr(settings, constant, constants[constant])

    match constant:
        case 'WA_MANAGER':
            if not isinstance(value, WebAuthnManager):
                raise ImproperlyConfigured('WA_MANAGER must be an instance of WebAuthnManager.')

        case 'WA_MODEL_CREDENTIAL_MAX_SLOT':
            if type(value) is not int or value <= 0:
                raise ImproperlyConfigured(f'{constant} must be a positive integer.')

        case ('WA_HTTP_HEADER_OPTIONS' | 'WA_HTTP_HEADER_RESPONSE'):
            if not isinstance(value, str):
                raise ImproperlyConfigured(f'{constant} must be a str object.')

    return value