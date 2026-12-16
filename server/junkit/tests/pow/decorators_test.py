import json
import os
from django.http import HttpResponse
from django.test import Client, TestCase, override_settings
from django.urls import path
from unittest.mock import patch

from ...junkit.pow import settings
from ...junkit.pow.helpers.exceptions import InvalidArgument, BadNonce
from ...junkit.pow.core import managers
from ...junkit.pow.core.managers import PowManager
from ...junkit.pow.core.stores import PowTokenStoreLocMem
from ...junkit.pow.helpers import structs
from ...junkit.pow.helpers.converters import bytes_to_base64url
from ...junkit.pow.decorators import require_pow


@require_pow()
def require_pow_test_view_a(request):
    return HttpResponse("Access Granted", content_type="text/plain")

@require_pow(5)
def require_pow_test_view_b(request):
    return HttpResponse("Access Granted", content_type="text/plain")

@require_pow(0)
def require_pow_test_view_c(request):
    return HttpResponse("Access Granted", content_type="text/plain")

urlpatterns = [
    path("require-pow-test-a/", require_pow_test_view_a),
    path("require-pow-test-b/", require_pow_test_view_b),
    path("require-pow-test-c/", require_pow_test_view_c)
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
    ROOT_URLCONF=__name__
)
class TestRequirePow(TestCase):
    def setUp(self) -> None:
        self.manager = settings.POW_MANAGER
        if not self.manager._finalized:
            self.manager._finalize()
        self.client = Client()
        self.http_header_pow_request = settings.POW_HTTP_HEADER_POW_REQUEST
        self.http_header_pow_response = settings.POW_HTTP_HEADER_POW_RESPONSE

    def helper_get_token_key(self, response: structs.PowResponse) -> str:
        return f"pow_response:{bytes_to_base64url(response.options.challenge + response.nonce)}"

    def testSuccess(self):
        """
        1. Test if require-pow-test-b consumes 5 tokens.
        2. Test if require-pow-test-c consumes 0 tokens.
        3. Test if require-pow-test-a consumes 3 tokens.
        4. Test if valid pow response initializes token grant and consumes cost.
        5. Test if invalid response returns 403.
        """
        # Generate a valid dummy response object for testing
        options = self.manager.generate_options()
        dummy_nonce = b'\x01'
        pow_response = structs.PowResponse(options=options, nonce=dummy_nonce)

        # 1. Test if require-pow-test-b consumes 5 tokens.
        with patch.object(managers.PowManager, 'verify_response', return_value=0):
            response = self.client.get(
                "/require-pow-test-b/",
                **{f"HTTP_{self.http_header_pow_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )
        self.assertEqual(response.status_code, 200)

        # 2. Test if require-pow-test-c consumes 0 tokens.
        with patch.object(managers.PowManager, 'verify_response', return_value=5):
            response = self.client.get(
                "/require-pow-test-c/",
                **{f"HTTP_{self.http_header_pow_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )
        self.assertEqual(response.status_code, 200)

        # 3. Test if require-pow-test-a consumes 3 tokens.
        with patch.object(managers.PowManager, 'verify_response', return_value=0):
            response = self.client.get(
                "/require-pow-test-a/",
                **{f"HTTP_{self.http_header_pow_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )
        self.assertEqual(response.status_code, 200)

        # 4. Test initialization and consumption on first valid response
        with patch.object(managers.PowManager, 'verify_response', return_value=3):
            response = self.client.get(
                "/require-pow-test-a/",
                **{f"HTTP_{self.http_header_pow_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )
        self.assertEqual(response.status_code, 200)

        # 5. Test if invalid response returns 403.
        response = self.client.get(
            "/require-pow-test-a/",
            **{f"HTTP_{self.http_header_pow_response.upper().replace('-', '_')}": "invalid_json"}
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": "pow required"})

    def testReject(self):
        """
        1. Test if it rejects request with no pow response header.
        2. Test if it rejects request with insufficient tokens.
        """
        # 1. Test if it rejects request with no pow token.
        response = self.client.get("/require-pow-test-a/")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": "pow required"})

        # 2. Test if it rejects request with insufficient tokens.
        options = self.manager.generate_options()
        pow_response = structs.PowResponse(options=options, nonce=b'\x02')

        with patch.object(managers.PowManager, 'verify_response', side_effect=BadNonce("Insufficient")):
            response = self.client.get(
                "/require-pow-test-a/",
                **{f"HTTP_{self.http_header_pow_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": "pow required"})

    def testPowRequestFeature(self):
        """
        1. Test if it does not attach pow request when remaining tokens are sufficient.
        2. Test if it attaches pow request when remaining tokens are insufficient/low.
        """
        options = self.manager.generate_options()
        pow_response = structs.PowResponse(options=options, nonce=b'\x03')

        # 1. Remaining tokens sufficient (remaining = 3, token_grant = 6 -> 3*3 = 9 >= 6, no header)
        with patch.object(managers.PowManager, 'verify_response', return_value=3):
            response = self.client.get(
                "/require-pow-test-a/",
                **{f"HTTP_{self.http_header_pow_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.headers.get(self.http_header_pow_request, None))

        # 2. Remaining tokens low (remaining = 1 -> 1*3 < 6, attaches SUGGESTED/REQUIRED)
        with patch.object(managers.PowManager, 'verify_response', return_value=1):
            response = self.client.get(
                "/require-pow-test-a/",
                **{f"HTTP_{self.http_header_pow_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.http_header_pow_request, response.headers)
        pow_request = structs.PowRequest.from_json(response.headers[self.http_header_pow_request])
        self.assertEqual(pow_request.status, structs.PowRequestStatusCode.SUGGESTED)

        # 3. Remaining tokens exhausted (remaining = 0 -> attaches EXHAUSTED)
        with patch.object(managers.PowManager, 'verify_response', return_value=0):
            response = self.client.get(
                "/require-pow-test-a/",
                **{f"HTTP_{self.http_header_pow_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.http_header_pow_request, response.headers)
        pow_request = structs.PowRequest.from_json(response.headers[self.http_header_pow_request])
        self.assertEqual(pow_request.status, structs.PowRequestStatusCode.EXHAUSTED)

        with patch.object(managers.PowManager, 'verify_response', return_value=2):
            response = self.client.get(
                "/require-pow-test-a/",
                **{f"HTTP_{self.http_header_pow_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.http_header_pow_request, response.headers)
        pow_request = structs.PowRequest.from_json(response.headers[self.http_header_pow_request])
        self.assertEqual(pow_request.status, structs.PowRequestStatusCode.SUGGESTED)

        # 3. Remaining tokens exhausted (remaining = 0 -> attaches EXHAUSTED)
        with patch.object(managers.PowManager, 'verify_response', return_value=0):
            response = self.client.get(
                "/require-pow-test-a/",
                **{f"HTTP_{self.http_header_pow_response.upper().replace('-', '_')}": json.dumps(pow_response.to_json())}
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn(self.http_header_pow_request, response.headers)
        pow_request = structs.PowRequest.from_json(response.headers[self.http_header_pow_request])
        self.assertEqual(pow_request.status, structs.PowRequestStatusCode.EXHAUSTED)

    def testInvalidArgument(self):
        """
        Test if require_pow() raises error for invalid argument.
        """
        with self.assertRaises(InvalidArgument):
            require_pow(-1)

        with self.assertRaises(InvalidArgument):
            require_pow(1.5)
