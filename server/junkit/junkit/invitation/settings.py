
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

from .core.managers import InvitationManager

constants = {
    'INV_MANAGER': None,
}

def __getattr__(constant):
    if constant not in constants:
        raise ImproperlyConfigured('Invalid settings constant.')

    value = getattr(settings, constant, constants[constant])

    match constant:
        case 'INV_MANAGER':
            if not isinstance(value, InvitationManager):
                raise ImproperlyConfigured('WA_MANAGER must be an instance of InvitationManager.')

    return value