# Django Junk Kit

A toolkit for adding WebAuthn and proof-of-work (PoW) ratelimit protection to Django applications.
This also includes fetche wrapper for browser implementation.

## Features

- WebAuthn registration and authentication using Django credentials and authentication backends.
- Django decorators and built-in views for step-up authentication and credential management.
- In-memory and Redis-backed challenge and PoW token stores.
- PoW decorators and middleware, plus a CSRF protection decorator.

The Python package source and tests are under `server/junkit/`.

## Requirements

The package metadata declares Python 3.10 or later and Django 4.2 or later. It also declares `redis>=5`, `webauthn>=3.0.0`, and `cryptography` as runtime dependencies. The metadata does not declare upper compatibility bounds; compatibility beyond the tested environment is not implied.

## Installation

From the repository root:

```shell
python -m pip install ./server/junkit
```

For development and tests:

```shell
python -m pip install -e "./server/junkit[test]"
```

## Django setup

Configure a `WebAuthnManager` with the relying-party ID, allowed origin(s), and display name for your application. Add both app configs so Django finalizes the managers and discovers the WebAuthn model:

```python
# settings.py
from junkit.auth.core.managers import WebAuthnManager
from junkit.pow.core.managers import PowManager

INSTALLED_APPS += [
    "junkit.auth.apps.AuthConfig",
    "junkit.pow.apps.PowConfig",
]

WA_MANAGER = WebAuthnManager(
    rp_id="example.com",
    origin=["https://example.com"],
    rp_name="Example",
)
POW_MANAGER = PowManager()
```

Use a unique, secret Django `SECRET_KEY` from your deployment environment. Do not use the example values above as production configuration. The default in-memory stores are process-local and are intended for development or tests; use the Redis-backed stores for deployments that need shared state across processes.

The package does not provide a URLconf. To expose its built-in credential views, add routes in your project:

```python
from django.urls import path
from junkit.auth.views import AddView, DeleteView

urlpatterns += [
    path("credentials/add/", AddView.as_view()),
    path("credentials/delete/", DeleteView.as_view()),
]
```

These views require an authenticated user and apply the package's CSRF and PoW protections. Include the required apps in `INSTALLED_APPS`, then create/update the database schema with:

```shell
python manage.py migrate
```

## Development and tests

Create a virtual environment, install the editable package with its test extra, then run the server test suite from the repository root:

```shell
python -m venv .venv
python -m pip install -e "./server/junkit[test]"
python -m pytest server/junkit/tests -q --ds=server.junkit.tests.auth._settings -o consider_namespace_packages=true
```

The tests use an in-memory SQLite database and test-only Django settings. They do not require a live Redis service.

## Known constraints

- The default in-memory stores do not share state between worker processes.
- The package's built-in views do not define URL routes; applications must mount them explicitly.
- The package metadata currently declares minimum Python and Django versions only. A complete compatibility matrix has not been published.

## License

No license has been selected or included. Choose and add a license before making this repository public; no reuse permission should be inferred from the absence of a license.
