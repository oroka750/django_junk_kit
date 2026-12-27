from django.apps import AppConfig

class AuthConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = __package__
    label = 'junkit_invitation'

    def ready(self):
        from . import settings

        manager = settings.INV_MANAGER
        if manager._finalized:
            return

        manager._finalize()