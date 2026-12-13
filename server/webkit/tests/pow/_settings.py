SECRET_KEY = "test-secret-key"
SECRET_KEY_FALLBACKS = []

INSTALLED_APPS = [
]

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
    },
}

ROOT_URLCONF = "tests.settings"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Use the shared server test command from the repository root.