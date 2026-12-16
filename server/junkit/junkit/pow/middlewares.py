import json

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.urls import Resolver404, resolve

from . import settings
from .core.managers import PowManager
from .helpers.exceptions import BadOptions, BadNonce, Malformed
from .helpers.structs import PowResponse, PowRequest, PowRequestStatusCode


class PowMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response


    def __call__(self, request: HttpRequest) -> HttpResponse:
        is_exempt = False
        try:
            view_func = resolve(request.path_info, getattr(request, "urlconf", None)).func
            is_exempt = getattr(view_func, "pow_exempt", False)
        except Resolver404:
            pass

        if is_exempt:
            return self.get_response(request)

        manager: PowManager = settings.POW_MANAGER

        http_header_pow_request = settings.POW_HTTP_HEADER_POW_REQUEST
        http_header_pow_response = settings.POW_HTTP_HEADER_POW_RESPONSE

        response = JsonResponse({"error": "pow required"}, status=403)
        pow_accepted = False
        remaining_tokens = 0

        # Handle pow response
        pow_response_json = request.headers.get(http_header_pow_response)
        if pow_response_json is not None:
            try:
                pow_response = PowResponse.from_json(pow_response_json)
                remaining_tokens = manager.verify_response(pow_response)
            except (BadOptions, BadNonce, Malformed):
                pass
            else:
                pow_accepted = True
                response = self.get_response(request)

        # Handle pow request
        if (remaining_tokens * 3) <= manager.token_grant:
            if not pow_accepted:
                status = PowRequestStatusCode.REQUIRED
            elif remaining_tokens == 0:
                status = PowRequestStatusCode.EXHAUSTED
            else:
                status = PowRequestStatusCode.SUGGESTED

            pow_request = PowRequest(
                manager.generate_options(),
                status=status
            )
            response.headers[http_header_pow_request] = json.dumps(pow_request.to_json())

        return response