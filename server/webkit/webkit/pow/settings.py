from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

from .core.managers import PowManager


constants = {
    'POW_MANAGER': PowManager(),
    'POW_HTTP_HEADER_POW_REQUEST': 'X-Pow-Request',
    'POW_HTTP_HEADER_POW_RESPONSE': 'X-Pow-Response',
}


def __getattr__(constant):
    if constant not in constants:
        raise ImproperlyConfigured('Invalid settings constant.')

    value = getattr(settings, constant, constants[constant])

    match constant:
        case 'POW_MANAGER':
            if not isinstance(value, PowManager):
                raise ImproperlyConfigured('POW_MANAGER must be PowManager instance.')

        case ('POW_HTTP_HEADER_POW_REQUEST' | 'POW_HTTP_HEADER_POW_RESPONSE'):
            if not isinstance(value, str):
                raise ImproperlyConfigured(f'{constant} must be str.')

    return value