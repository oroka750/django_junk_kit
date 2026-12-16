import json
import unittest

from ...junkit.pow.helpers.exceptions import InvalidArgument, Malformed

from ...junkit.pow.helpers.structs import (
    HashAlgorithm,
    PowOptions,
    PowRequest,
    PowRequestStatusCode,
    PowResponse,
)


class PowStructsJsonTests(unittest.TestCase):
    def setUp(self):
        self.options = PowOptions(
            challenge=b"challenge",
            nonceMinSize=1,
            nonceMaxSize=7,
            difficulty=5,
            timein=3,
            timeout=1800,
            signingTime=123,
            algorithm=HashAlgorithm.SHA256,
            signature=b"signature",
        )

    def test_options_to_json_returns_dict_and_round_trips(self):
        json_value = self.options.to_json()

        self.assertIsInstance(json_value, dict)
        self.assertEqual(PowOptions.from_json(json_value), self.options)
        self.assertEqual(PowOptions.from_json(json.dumps(json_value)), self.options)

    def test_request_to_json_returns_dict_and_round_trips(self):
        request = PowRequest(self.options, PowRequestStatusCode.REQUIRED)
        json_value = request.to_json()

        self.assertIsInstance(json_value, dict)
        self.assertEqual(PowRequest.from_json(json_value), request)

    def test_response_to_json_returns_dict_and_round_trips(self):
        response = PowResponse(self.options, nonce=b"\x01")
        json_value = response.to_json()

        self.assertIsInstance(json_value, dict)
        self.assertEqual(PowResponse.from_json(json_value), response)

    def test_options_reject_invalid_values(self):
        for kwargs in (
            {"challenge": b""},
            {"challenge": "not-bytes"},
            {"nonceMinSize": True},
            {"nonceMinSize": 0},
            {"nonceMaxSize": 1},
            {"difficulty": True},
            {"difficulty": 257},
            {"timein": -1},
            {"timeout": 3},
            {"timeout": 604800},
            {"timein": 1800},
            {"signingTime": 1.5},
            {"algorithm": "SHA256"},
            {"signature": b""},
            {"signature": "not-bytes"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(InvalidArgument):
                PowOptions(**(self.options.__dict__ | kwargs))

    def test_options_accept_manager_timein_boundary(self):
        options = PowOptions(**(self.options.__dict__ | {"timein": 0}))

        self.assertEqual(options.timein, 0)

    def test_request_and_response_reject_invalid_values(self):
        for options, status in (
            (None, PowRequestStatusCode.REQUIRED),
            (self.options, 400),
        ):
            with self.subTest(options=options, status=status), self.assertRaises(InvalidArgument):
                PowRequest(options, status)

        for options, nonce in (
            (None, b"\x01"),
            (self.options, b""),
            (self.options, "not-bytes"),
        ):
            with self.subTest(options=options, nonce=nonce), self.assertRaises(InvalidArgument):
                PowResponse(options, nonce)

    def test_from_json_translates_invalid_values_to_malformed(self):
        invalid_options = self.options.to_json()
        invalid_options["nonceMinSize"] = 0

        with self.assertRaises(Malformed):
            PowOptions.from_json(invalid_options)

        with self.assertRaises(Malformed):
            PowResponse.from_json({"options": self.options.to_json(), "nonce": ""})
