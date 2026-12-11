"""Core SPAM classification & blacklist engine."""

from core.blacklist import BlacklistEntry, BlacklistManager
from core.classifier import ClassificationResult, SpamClassifier
from core.constants import (
    BLACKLIST_JSON,
    BLACKLIST_TXT,
    CACHE_DIR,
    DATA_DIR,
    DEMO_SAMPLES,
    MODEL_PATH,
    SHARED_PUBLIC_PROVIDERS,
)
from core.datasets import (
    DatasetLoader,
    LoadedDatasets,
    extract_domain,
    extract_email,
    normalize_domain,
)

__all__ = [
    "BLACKLIST_JSON",
    "BLACKLIST_TXT",
    "BlacklistEntry",
    "BlacklistManager",
    "CACHE_DIR",
    "ClassificationResult",
    "DATA_DIR",
    "DEMO_SAMPLES",
    "DatasetLoader",
    "LoadedDatasets",
    "MODEL_PATH",
    "SHARED_PUBLIC_PROVIDERS",
    "SpamClassifier",
    "extract_domain",
    "extract_email",
    "normalize_domain",
]
