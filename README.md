# Django Junk Kit

A toolkit for adding WebAuthn and proof-of-work (PoW) ratelimit protection to Django applications.
This also includes a `fetch` wrapper and middlewares for browser implementation.

## Features

- WebAuthn registration and authentication using Django credentials and authentication backends.
- Django decorators and built-in views for login, step-up authentication, and credential management.
- In-memory and Redis-backed challenge and PoW token stores.
- PoW decorators and middleware, plus a CSRF protection decorator.
- Browser `Fetcher` and middlewares (`AuthenticationMiddleware`, `PowMiddleware`, `CsrfMiddleware`) with WebAssembly/Web Worker PoW solving.

The Python package source and tests are under `server/junkit/`, and the browser package source and tests are under `browser/junkit/`.

## Requirements & Dependencies

### Server (`server/junkit`)

- **Python**: `>=3.10`
- **Runtime dependencies** (`server/junkit/pyproject.toml`):
  - `Django>=4.2`
  - `redis>=5`
  - `webauthn>=3.0.0`
  - `cryptography`
- **Test dependencies** (`[test]` extra):
  - `pytest`
  - `pytest-django`

### Browser (`browser/junkit`)

- **Runtime dependencies** (`browser/junkit/package.json`):
  - `@simplewebauthn/browser` (`^13.0.0`)
- **Development / test dependencies**:
  - `typescript` (`^5.0.0`)
  - `vitest` (`^3.0.0`)

To install the browser package from a local clone, run this in the consuming application's directory. `--install-links` packs the local package instead of symlinking its development files:

```shell
npm install --install-links ./django_junk_kit/browser/junkit
```

Then import its public API with `import { Fetcher, PowMiddleware } from "@junkit/browser"`. The package builds during installation and includes only its runtime output; its tests and development sources are not installed with consumers.

The server package metadata does not declare upper compatibility bounds; compatibility beyond the tested environment is not implied.

## Installation

From the repository root:

```shell
git clone https://github.com/oroka750/django_junk_kit.git
python -m pip install ./django_junk_kit/server/junkit
```

For development and tests:

```shell
git clone https://github.com/oroka750/django_junk_kit.git
python -m pip install -e "./django_junk_kit/server/junkit[test]"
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
from junkit.auth.views import AddView, DeleteView, LoginView

urlpatterns += [
    path("login/", LoginView.as_view()),
    path("credentials/add/", AddView.as_view()),
    path("credentials/delete/", DeleteView.as_view()),
]
```

These views require an authenticated user and apply the package's CSRF and PoW protections. Include the required apps in `INSTALLED_APPS`, then create/update the database schema with:

```shell
python manage.py migrate
```

## Development and tests

### Server

Create a virtual environment, install the editable package with its test extra, then run the server test suite from the repository root:

```shell
python -m venv .venv
python -m pip install -e "./server/junkit[test]"
python -m pytest server/junkit/tests -q --ds=server.junkit.tests.auth._settings -o consider_namespace_packages=true
```

The server tests use an in-memory SQLite database and test-only Django settings. Redis store integration tests run when a Redis server is reachable on `localhost:6379` and are skipped otherwise.

### Browser

Install dependencies and run the Vitest suite in `browser/junkit/`:

```shell
npm --prefix browser/junkit install
npm --prefix browser/junkit test
```

## Known constraints

- The default in-memory stores do not share state between worker processes.
- The package's built-in views do not define URL routes; applications must mount them explicitly.
- The package metadata currently declares minimum Python and Django versions only. A complete compatibility matrix has not been published.

## License

This project is licensed under the [MIT License](LICENSE).
