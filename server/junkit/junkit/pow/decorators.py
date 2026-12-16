import json

from django.http import JsonResponse, HttpRequest
from django.utils.cache import add_never_cache_headers
from functools import wraps

from . import settings
from .core.managers import PowManager
from .helpers.exceptions import InvalidArgument, BadOptions, BadNonce, Malformed
from .helpers.structs import PowRequest, PowRequestStatusCode, PowResponse

def require_pow(
    cost: int | None = None,
):
    """
    Requires valid pow response in http header.
    Attaches pow request when the supplied pow response is about to be invalid.
    This calls add_never_cache_headers().

    Arguments:
        cost: Indicates how many token (the use of pow response) to consume for hitting the decorated view.

    Returns:
        403: Indicates that the request has no sufficient pow tokens.
    """
    if cost is not None and (type(cost) is not int or cost < 0):
        raise InvalidArgument('cost must be non-negative integer.')

    def decorator(view_func):
        @wraps(view_func)
        def _wrapped_view(
            request: HttpRequest,
            *args,
            **kwargs
        ):
            manager: PowManager = settings.POW_MANAGER
            if cost is not None and cost > manager.token_grant:
                raise InvalidArgument('cost must not exceed settings.POW_MANAGER.token_grant.')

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
                    remaining_tokens = manager.verify_response(
                        response=pow_response,
                        token_cost=cost
                    )
                except (BadOptions, BadNonce, Malformed):
                    pass
                else:
                    pow_accepted = True
                    response = view_func(request, *args, **kwargs)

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

            add_never_cache_headers(response)

            return response
        return _wrapped_view
    return decorator


def pow_exempt(view_func):
    view_func.pow_exempt = True
    return view_func