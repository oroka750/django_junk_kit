# Test-only key; never use it for an application or production.
SECRET_KEY = "testing-secret-key-accounts-only"
SECRET_KEY_FALLBACKS = []
DEBUG = True
ALLOWED_HOSTS = ["*"]

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "server.junkit.junkit.auth.apps.AuthConfig",
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
    }
}

CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
    }
}

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# WebAuthn settings for tests
from ...junkit.auth.core.managers import WebAuthnManager, WebAuthnChallengeStoreLocMem

WA_MANAGER = WebAuthnManager(
    rp_id="example.com",
    origin=["https://example.com"],
    rp_name="Test App",
    challenge_store=WebAuthnChallengeStoreLocMem()
)

# From the repository root: python -m pytest server/junkit/tests -q --ds=server.junkit.tests.auth._settings -o consider_namespace_packages=true