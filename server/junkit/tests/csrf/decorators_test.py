from django.http import HttpResponse, HttpResponseForbidden
from django.test import RequestFactory, SimpleTestCase
from django.test.client import Client

from ...junkit.csrf.decorators import require_csrf


@require_csrf
def protected_view(request):
    return HttpResponse("ok")


@require_csrf
def view_returning_403(request):
    return HttpResponseForbidden("forbidden by view")


class RequireCsrfTests(SimpleTestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.csrf_client = Client(enforce_csrf_checks=True)

    def test_missing_header_sets_csrf_required_header_and_cookie(self):
        request = self.factory.post("/protected/")
        response = protected_view(request)

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.headers.get("X-Csrf-Required"), "1")
        self.assertIn("csrftoken", response.cookies)

    def test_invalid_header_token_sets_csrf_required_header(self):
        request = self.factory.post(
            "/protected/",
            HTTP_X_CSRFTOKEN="invalid-token",
        )
        request.META["CSRF_COOKIE"] = "a" * 32
        response = protected_view(request)

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.headers.get("X-Csrf-Required"), "1")
        self.assertIn("csrftoken", response.cookies)

    def test_valid_csrf_executes_view_without_csrf_required_header(self):
        from django.middleware.csrf import _get_new_csrf_string

        token = _get_new_csrf_string()
        request = self.factory.post(
            "/protected/",
            HTTP_X_CSRFTOKEN=token,
        )
        request.COOKIES["csrftoken"] = token

        response = protected_view(request)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, b"ok")
        self.assertNotIn("X-Csrf-Required", response.headers)

    def test_view_403_does_not_set_csrf_required_header(self):
        from django.middleware.csrf import _get_new_csrf_string

        token = _get_new_csrf_string()
        request = self.factory.post(
            "/forbidden/",
            HTTP_X_CSRFTOKEN=token,
        )
        request.COOKIES["csrftoken"] = token

        response = view_returning_403(request)
        self.assertEqual(response.status_code, 403)
        self.assertNotIn("X-Csrf-Required", response.headers)
