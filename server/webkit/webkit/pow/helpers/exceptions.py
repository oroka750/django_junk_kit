class InvalidArgument(Exception):
    pass

class BadChallenge(Exception):
    pass

class BadNonce(Exception):
    pass

class BadSignature(Exception):
    pass

class Expired(Exception):
    pass

class Malformed(Exception):
    pass

class InsufficientTokens(Exception):
    pass

class BadOptions(Exception):
    pass