"""Application services orchestrating ML classification, blacklist, and OAuth2."""

from service.services.oauth_service import exchange_oauth_code_for_profile
from service.services.spam_service import SpamGuardService, get_spam_service

__all__ = [
    "SpamGuardService",
    "exchange_oauth_code_for_profile",
    "get_spam_service",
]
