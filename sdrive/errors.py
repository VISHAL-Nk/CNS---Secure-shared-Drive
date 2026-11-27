"""Application exceptions. Each carries the HTTP status the API layer returns."""


class AppError(Exception):
    status = 400

    def __init__(self, message, status=None):
        super().__init__(message)
        self.message = message
        if status is not None:
            self.status = status


class ValidationError(AppError):
    status = 400


class AuthError(AppError):
    status = 401


class AccessDenied(AppError):
    status = 403


class NotFound(AppError):
    status = 404


class Conflict(AppError):
    status = 409


class Locked(AppError):
    status = 429


class IntegrityError(AppError):
    """Ciphertext, wrapped key or digest failed authentication."""
    status = 500
