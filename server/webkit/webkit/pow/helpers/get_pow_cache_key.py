from django.http import HttpRequest

def get_pow_token_cache_key(request: HttpRequest):
    session_key = request.session.session_key
    if session_key is None:
        raise RuntimeError()

    return f"pow_token:{str(request.session.session_key)}"