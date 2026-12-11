"""Thread-safe application service lazily wrapping SpamClassifier and BlacklistManager."""

from __future__ import annotations

from dataclasses import asdict
import threading
from typing import TYPE_CHECKING, Any

from core.constants import DEMO_SAMPLES

if TYPE_CHECKING:
    from core.classifier import SpamClassifier


class SpamGuardService:
    """Orchestrates classification, demo runs, stats, and blacklist operations."""

    def __init__(self, classifier: SpamClassifier | None = None) -> None:
        self._classifier: SpamClassifier | None = classifier
        self._lock = threading.RLock()

    @property
    def classifier(self) -> SpamClassifier:
        with self._lock:
            if self._classifier is None:
                from core.classifier import SpamClassifier

                self._classifier = SpamClassifier()
            return self._classifier

    def classify_message(
        self,
        *,
        sender: str,
        subject: str = "",
        body: str = "",
        auto_blacklist: bool = True,
    ) -> dict[str, Any]:
        clean_sender = str(sender or "").strip()
        clean_subject = str(subject or "").strip()
        clean_body = str(body or "").strip()
        if not clean_sender and not clean_subject and not clean_body:
            raise ValueError("Cần nhập ít nhất email người gửi, tiêu đề hoặc nội dung.")
        with self._lock:
            result = self.classifier.classify(
                sender=clean_sender,
                subject=clean_subject,
                body=clean_body,
                auto_blacklist=bool(auto_blacklist),
            )
            return asdict(result)

    def batch_classify(
        self,
        messages: list[dict[str, Any]],
        *,
        auto_blacklist: bool = False,
    ) -> list[dict[str, Any]]:
        if not isinstance(messages, list) or not messages:
            raise ValueError("messages phải là mảng không rỗng.")
        if len(messages) > 50:
            raise ValueError("Tối đa 50 tin nhắn mỗi lần phân loại hàng loạt.")
        results: list[dict[str, Any]] = []
        for item in messages:
            if not isinstance(item, dict):
                continue
            results.append(
                self.classify_message(
                    sender=str(item.get("sender", "")),
                    subject=str(item.get("subject", "")),
                    body=str(item.get("body", "")),
                    auto_blacklist=bool(item.get("autoBlacklist", auto_blacklist)),
                )
            )
        return results

    def run_demo(self, *, auto_blacklist: bool = False) -> list[dict[str, Any]]:
        return self.batch_classify(DEMO_SAMPLES, auto_blacklist=auto_blacklist)

    def list_blacklist(
        self,
        *,
        kind: str = "all",
        query: str = "",
        limit: int = 50,
    ) -> dict[str, Any]:
        with self._lock:
            bl = self.classifier.blacklist
            entries = bl.list_entries(kind=kind, query=query, limit=limit)
            return {
                "totalEmails": len(bl.emails),
                "totalDomains": len(bl.domains),
                "returned": len(entries),
                "entries": entries,
            }

    def add_blacklist(
        self, value: str, *, reason: str = "Manual add", source: str = "manual"
    ) -> dict[str, Any]:
        clean = str(value or "").strip()
        if not clean:
            raise ValueError("Vui lòng nhập email hoặc tên miền cần thêm.")
        with self._lock:
            bl = self.classifier.blacklist
            if "@" in clean:
                added = bl.add_email(clean, reason or "Manual add", 1.0, source)
                kind = "email"
            else:
                added = bl.add_domain(clean, reason or "Manual add", 1.0, source)
                kind = "domain"
                if not added and clean.lower() not in bl.domains:
                    raise ValueError(
                        f"Không thể chặn tên miền '{clean}' (không hợp lệ hoặc thuộc nhà cung cấp công cộng)."
                    )
            return {
                "value": clean.lower(),
                "kind": kind,
                "created": added,
                "totalEmails": len(bl.emails),
                "totalDomains": len(bl.domains),
            }

    def remove_blacklist(self, value: str) -> dict[str, Any]:
        clean = str(value or "").strip()
        if not clean:
            raise ValueError("Vui lòng nhập email hoặc tên miền cần xóa.")
        with self._lock:
            bl = self.classifier.blacklist
            removed = bl.remove(clean)
            return {
                "value": clean.lower(),
                "removed": removed,
                "totalEmails": len(bl.emails),
                "totalDomains": len(bl.domains),
            }

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            clf = self.classifier
            if not clf.is_ready:
                clf.load()
            bl = clf.blacklist
            return {
                "modelReady": clf.is_ready,
                "threshold": clf.threshold,
                "suspiciousDomainsCount": len(clf.suspicious_domains),
                "trustedProvidersCount": len(clf.trusted_provider_domains),
                "blacklist": {
                    "emails": len(bl.emails),
                    "domains": len(bl.domains),
                },
                "metrics": clf.metrics,
            }


_DEFAULT_SERVICE: SpamGuardService | None = None
_SERVICE_LOCK = threading.Lock()


def get_spam_service() -> SpamGuardService:
    global _DEFAULT_SERVICE
    if _DEFAULT_SERVICE is None:
        with _SERVICE_LOCK:
            if _DEFAULT_SERVICE is None:
                _DEFAULT_SERVICE = SpamGuardService()
    return _DEFAULT_SERVICE
