import json
import os
from django.http import HttpResponse
from django.test import Client, TestCase, override_settings
from django.urls import path
from unittest.mock import patch

from ...junkit.pow import settings
from ...junkit.pow.core.managers import PowManager
from ...junkit.pow.core.stores import PowTokenStoreLocMem
from ...junkit.pow.helpers import structs
from ...junkit.pow.helpers.exceptions import BadNonce
from ...junkit.pow.middlewares import PowMiddleware


def sample_view(request):
    return HttpResponse("Success", content_type="text/plain")


urlpatterns = [
    path("test-view/", sample_view),
]

test_token_store = PowTokenStoreLocMem()
test_manager = PowManager(
    difficulty=1,
    token_grant=6,
    token_cost=3,
    token_store=test_token_store,
)


@override_settings(
    POW_MANAGER=test_manager,
    POW_TOKEN_STORE=test_token_store,
    POW_HTTP_HEADER_POW_RESPONSE='X-Pow-Response',
    POW_HTTP_HEADER_POW_REQUEST='X-Pow-Request',
    MIDDLEWARE=[
        'django.contrib.sessions.middleware.SessionMiddleware',
        'django.middleware.common.CommonMiddleware',
        'server.junkit.junkit.pow.middlewares.PowMiddleware'
    ],
    ROOT_URLCONF=__name__
)
class TestPowMiddleware(TestCase):
    def setUp(self):
        self.manager = settings.POW_MANAGER
        if not self.manager._finalized:
            self.manager._finalize()
        self.client = Client()
        self.header_request = settings.POW_HTTP_HEADER_POW_REQUEST
        self.header_response = settings.POW_HTTP_HEADER_POW_RESPONSE

    def test_middleware_no_pow_response_header(self):
        """
        Test that a request without a PoW response header is rejected with 403
        and includes an X-Pow-Request header with status 'REQUIRED'.
        """
        response = self.client.get("/test-view/")

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": "pow required"})
        self.assertIn(self.header_request, response.headers)

        # Verify the attached request header indicates REQUIRED
        pow_req = structs.PowRequest.from_json(response.headers[self.header_request])
        self.assertEqual(pow_req.status, structs.PowRequestStatusCode.REQUIRED)

    def test_middleware_valid_pow_response(self):
        """
        Test that a valid PoW response successfully passes verification,
        executes the view, and returns 200.
        """
        options = self.manager.generate_options()
        pow_response = structs.PowResponse(options=options, nonce=b'\x01')

        # Mock verify_response to succeed and return remaining tokens (e.g., 3)
        with patch.object(PowManager, 'verify_response', return_value=3):
            response = self.client.get(
                "/test-view/",
                **{f"HTTP_{self.header_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content.decode(), "Success")
        # Remaining tokens = 3. Since (3 * 3 = 9 >= grant of 6), no request header is attached.
        self.assertIsNone(response.headers.get(self.header_request, None))

    def test_middleware_low_tokens_suggested_header(self):
        """
        Test that when remaining tokens are low (below 1/3 of grant),
        an X-Pow-Request header with status 'SUGGESTED' is attached to a 200 response.
        """
        options = self.manager.generate_options()
        pow_response = structs.PowResponse(options=options, nonce=b'\x02')

        # Mock verify_response to return remaining tokens = 1 (1 * 3 = 3 < grant of 6)
        with patch.object(PowManager, 'verify_response', return_value=1):
            response = self.client.get(
                "/test-view/",
                **{f"HTTP_{self.header_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )

        self.assertEqual(response.status_code, 200)
        self.assertIn(self.header_request, response.headers)

        pow_req = structs.PowRequest.from_json(response.headers[self.header_request])
        self.assertEqual(pow_req.status, structs.PowRequestStatusCode.SUGGESTED)

        with patch.object(PowManager, 'verify_response', return_value=2):
            response = self.client.get(
                "/test-view/",
                **{f"HTTP_{self.header_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )

        self.assertEqual(response.status_code, 200)
        pow_req = structs.PowRequest.from_json(response.headers[self.header_request])
        self.assertEqual(pow_req.status, structs.PowRequestStatusCode.SUGGESTED)

    def test_middleware_invalid_pow_response(self):
        """
        Test that an invalid or tampered PoW response raises an exception during verification,
        results in a 403 response, and attaches an X-Pow-Request header with status 'REQUIRED'.
        """
        with patch.object(PowManager, 'verify_response', side_effect=BadNonce("Invalid")):
            response = self.client.get(
                "/test-view/",
                **{f"HTTP_{self.header_response.upper().replace('-', '_')}": "malformed_or_invalid_json"}
            )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": "pow required"})
        self.assertIn(self.header_request, response.headers)

        pow_req = structs.PowRequest.from_json(response.headers[self.header_request])
        self.assertEqual(pow_req.status, structs.PowRequestStatusCode.REQUIRED)

    def test_middleware_exhausted_tokens_header(self):
        """
        Test that when PoW verification succeeds and remaining tokens reach 0,
        the view executes and X-Pow-Request has status 'EXHAUSTED'.
        """
        options = self.manager.generate_options()
        pow_response = structs.PowResponse(options=options, nonce=b'\x02')

        with patch.object(PowManager, 'verify_response', return_value=0):
            response = self.client.get(
                "/test-view/",
                **{f"HTTP_{self.header_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content.decode(), "Success")
        self.assertIn(self.header_request, response.headers)

        pow_req = structs.PowRequest.from_json(response.headers[self.header_request])
        self.assertEqual(pow_req.status, structs.PowRequestStatusCode.EXHAUSTED)
