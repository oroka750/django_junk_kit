from django.apps import AppConfig

class PowConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = __package__
    label = 'junkit_pow'

    def ready(self):
        from . import settings

        manager = settings.POW_MANAGER
        if manager._finalized:
            return

        manager._finalize()