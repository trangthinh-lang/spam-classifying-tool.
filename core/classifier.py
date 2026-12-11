"""ML + Threat-Intelligence SPAM classifier engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import random
import threading
from typing import Any

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from core.blacklist import BlacklistManager
from core.constants import (
    EMAIL_RE,
    EXTRA_HAM_MESSAGES,
    EXTRA_SPAM_MESSAGES,
    MODEL_PATH,
    SHARED_PUBLIC_PROVIDERS,
    SUSPICIOUS_KEYWORDS_RE,
    URL_DOMAIN_RE,
)
from core.datasets import DatasetLoader, extract_domain, extract_email, normalize_domain


@dataclass
class ClassificationResult:
    sender: str
    domain: str
    is_spam: bool
    risk_score: float
    domain_ml_score: float
    content_ml_score: float
    reasons: list[str] = field(default_factory=list)
    blacklisted_email: bool = False
    blacklisted_domain: bool = False


class SpamClassifier:
    """Combines domain ML, bilingual content ML, threat-intel DB, and auto-blacklist."""

    def __init__(
        self,
        model_path: Path = MODEL_PATH,
        threshold: float = 0.60,
        blacklist: BlacklistManager | None = None,
    ) -> None:
        self.model_path = model_path
        self.threshold = threshold
        self._lock = threading.RLock()
        self.domain_model: Pipeline | None = None
        self.content_model: Pipeline | None = None
        self.suspicious_domains: set[str] = set()
        self.trusted_provider_domains: set[str] = set()
        self.metrics: dict[str, Any] = {}
        self.blacklist = blacklist if blacklist is not None else BlacklistManager()

    @property
    def is_ready(self) -> bool:
        return self.domain_model is not None and self.content_model is not None

    def train(self, refresh_data: bool = False, verbose: bool = True) -> dict[str, Any]:
        with self._lock:
            loader = DatasetLoader()
            if verbose:
                print(
                    "[1/4] Đang tải dữ liệu từ 3 nguồn GitHub / Gist (tự động dùng cache nếu có)..."
                )
            datasets = loader.load(refresh=refresh_data)
            if verbose:
                print(
                    f"      - KayT22 provider domains : {len(datasets.provider_domains):,}\n"
                    f"      - said7388 suspicious      : {len(datasets.suspicious_domains):,}\n"
                    f"      - sefinek blacklisted mail : {len(datasets.blacklisted_emails):,}\n"
                    f"      - sefinek spam mail bodies : {len(datasets.sefinek_spam_texts):,}"
                )

            seeded = self.blacklist.seed_from_sefinek(datasets.blacklisted_emails)
            if verbose:
                print(
                    f"      - Đã nạp mới {seeded} email vào blacklist cục bộ "
                    f"(tổng {len(self.blacklist.emails)} email)."
                )

            self.suspicious_domains = (
                set(datasets.suspicious_domains) - SHARED_PUBLIC_PROVIDERS
            )
            clean_domains = (
                datasets.provider_domains - self.suspicious_domains
            ) | SHARED_PUBLIC_PROVIDERS
            self.trusted_provider_domains = set(clean_domains)

            sefinek_domains = {
                extract_domain(em)
                for em in datasets.blacklisted_emails
                if extract_domain(em)
                and extract_domain(em) not in SHARED_PUBLIC_PROVIDERS
            }
            self.suspicious_domains |= sefinek_domains

            if verbose:
                print(
                    "[2/4] Đang huấn luyện mô hình ML phân loại tên miền "
                    "(char n-gram TF-IDF + LogisticRegression)..."
                )
            rng = random.Random(42)
            clean_list = sorted(clean_domains)
            susp_pool = sorted(self.suspicious_domains)
            sample_size = min(len(susp_pool), max(len(clean_list) * 3, 15000))
            susp_sample = rng.sample(susp_pool, sample_size)

            x_dom = clean_list + susp_sample
            y_dom = [0] * len(clean_list) + [1] * len(susp_sample)

            x_dom_tr, x_dom_te, y_dom_tr, y_dom_te = train_test_split(
                x_dom, y_dom, test_size=0.2, random_state=42, stratify=y_dom
            )
            self.domain_model = Pipeline(
                [
                    (
                        "tfidf",
                        TfidfVectorizer(
                            analyzer="char_wb",
                            ngram_range=(2, 5),
                            max_features=40000,
                            sublinear_tf=True,
                        ),
                    ),
                    (
                        "clf",
                        LogisticRegression(
                            max_iter=1000,
                            class_weight="balanced",
                            C=2.0,
                        ),
                    ),
                ]
            )
            self.domain_model.fit(x_dom_tr, y_dom_tr)
            dom_pred = self.domain_model.predict(x_dom_te)
            dom_metrics = {
                "train_samples": len(x_dom_tr),
                "test_samples": len(x_dom_te),
                "accuracy": round(float(accuracy_score(y_dom_te, dom_pred)), 4),
                "precision": round(
                    float(precision_score(y_dom_te, dom_pred, zero_division=0)), 4
                ),
                "recall": round(
                    float(recall_score(y_dom_te, dom_pred, zero_division=0)), 4
                ),
                "f1": round(float(f1_score(y_dom_te, dom_pred, zero_division=0)), 4),
            }

            if verbose:
                print(
                    "[3/4] Đang huấn luyện mô hình ML phân loại nội dung tin nhắn "
                    "(sefinek/mails + tập song ngữ)..."
                )
            spam_texts = list(datasets.sefinek_spam_texts) + list(EXTRA_SPAM_MESSAGES)
            ham_texts = list(EXTRA_HAM_MESSAGES)
            x_msg = spam_texts + ham_texts
            y_msg = [1] * len(spam_texts) + [0] * len(ham_texts)

            x_msg_tr, x_msg_te, y_msg_tr, y_msg_te = train_test_split(
                x_msg, y_msg, test_size=0.2, random_state=42, stratify=y_msg
            )
            self.content_model = Pipeline(
                [
                    (
                        "tfidf",
                        TfidfVectorizer(
                            ngram_range=(1, 2),
                            sublinear_tf=True,
                            min_df=1,
                            max_features=25000,
                        ),
                    ),
                    (
                        "clf",
                        LogisticRegression(
                            max_iter=1000,
                            class_weight="balanced",
                            C=3.0,
                        ),
                    ),
                ]
            )
            self.content_model.fit(x_msg_tr, y_msg_tr)
            msg_pred = self.content_model.predict(x_msg_te)
            msg_metrics = {
                "train_samples": len(x_msg_tr),
                "test_samples": len(x_msg_te),
                "accuracy": round(float(accuracy_score(y_msg_te, msg_pred)), 4),
                "precision": round(
                    float(precision_score(y_msg_te, msg_pred, zero_division=0)), 4
                ),
                "recall": round(
                    float(recall_score(y_msg_te, msg_pred, zero_division=0)), 4
                ),
                "f1": round(float(f1_score(y_msg_te, msg_pred, zero_division=0)), 4),
            }

            self.domain_model.fit(x_dom, y_dom)
            self.content_model.fit(x_msg, y_msg)

            self.metrics = {
                "trained_at": datetime.now(timezone.utc).isoformat(),
                "domain_model": dom_metrics,
                "content_model": msg_metrics,
            }

            if verbose:
                print("[4/4] Đang lưu mô hình xuống đĩa...")
            self.save()
            return self.metrics

    def save(self) -> None:
        with self._lock:
            self.model_path.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(
                {
                    "domain_model": self.domain_model,
                    "content_model": self.content_model,
                    "suspicious_domains": self.suspicious_domains,
                    "trusted_provider_domains": self.trusted_provider_domains,
                    "metrics": self.metrics,
                },
                self.model_path,
                compress=3,
            )

    def load(self) -> bool:
        with self._lock:
            if not self.model_path.exists():
                return False
            bundle = joblib.load(self.model_path)
            self.domain_model = bundle["domain_model"]
            self.content_model = bundle["content_model"]
            self.suspicious_domains = bundle["suspicious_domains"]
            self.trusted_provider_domains = bundle["trusted_provider_domains"]
            self.metrics = bundle.get("metrics", {})
            return True

    def ensure_ready(self) -> None:
        with self._lock:
            if self.is_ready:
                return
            if not self.load():
                self.train(refresh_data=False)

    def classify(
        self,
        sender: str,
        subject: str = "",
        body: str = "",
        auto_blacklist: bool = True,
    ) -> ClassificationResult:
        """Classify an email/message and optionally auto-add spam senders to blacklist."""
        self.ensure_ready()
        assert self.domain_model is not None and self.content_model is not None

        email = extract_email(sender)
        domain = extract_domain(email)
        full_text = f"{subject}\n{body}".strip()
        reasons: list[str] = []

        in_email_bl = self.blacklist.is_blacklisted_email(email)
        in_domain_bl = bool(domain) and self.blacklist.is_blacklisted_domain(domain)
        if in_email_bl:
            reasons.append(
                "Email người gửi đã có trong Blacklist (sefinek / tự động chặn)"
            )
        if in_domain_bl:
            reasons.append(f"Tên miền '{domain}' đã có trong Blacklist")

        in_suspicious_db = bool(domain) and domain in self.suspicious_domains
        if in_suspicious_db:
            reasons.append(
                f"Tên miền '{domain}' nằm trong danh sách đáng ngờ (said7388/suspicious-email-domains)"
            )

        embedded_bad_domains: set[str] = set()
        for url_dom in URL_DOMAIN_RE.findall(full_text):
            d = normalize_domain(url_dom)
            if d in self.suspicious_domains or self.blacklist.is_blacklisted_domain(d):
                embedded_bad_domains.add(d)
        for emb_email in EMAIL_RE.findall(full_text):
            d = extract_domain(emb_email)
            if (
                self.blacklist.is_blacklisted_email(emb_email)
                or d in self.suspicious_domains
            ):
                embedded_bad_domains.add(d or emb_email)
        if embedded_bad_domains:
            reasons.append(
                f"Nội dung chứa liên kết/email thuộc miền đáng ngờ: {', '.join(sorted(embedded_bad_domains))}"
            )

        if not domain:
            dom_prob = 0.5
        elif domain in SHARED_PUBLIC_PROVIDERS:
            dom_prob = 0.05
        else:
            dom_prob = float(self.domain_model.predict_proba([domain])[0][1])
            if dom_prob >= 0.75 and not in_suspicious_db:
                reasons.append(
                    f"Mô hình ML đánh giá tên miền '{domain}' có rủi ro cao ({dom_prob:.0%})"
                )

        if full_text:
            content_prob = float(self.content_model.predict_proba([full_text])[0][1])
            if content_prob >= 0.65:
                reasons.append(
                    f"Mô hình ML nhận diện nội dung có dấu hiệu SPAM ({content_prob:.0%})"
                )
        else:
            content_prob = 0.5

        kw_hits = SUSPICIOUS_KEYWORDS_RE.findall(full_text)
        heuristic_boost = 0.0
        if kw_hits:
            heuristic_boost += min(0.25, 0.12 * len(kw_hits))
            reasons.append(
                f"Phát hiện từ khóa rủi ro: {', '.join(sorted(set(k.lower() for k in kw_hits))[:4])}"
            )
        if embedded_bad_domains:
            heuristic_boost += 0.30

        if in_email_bl or in_domain_bl:
            risk_score = 1.0
        elif in_suspicious_db:
            risk_score = min(
                1.0, max(0.80, 0.55 + 0.45 * content_prob + heuristic_boost)
            )
        elif (
            domain in SHARED_PUBLIC_PROVIDERS or domain in self.trusted_provider_domains
        ):
            risk_score = min(
                1.0, 0.85 * content_prob + 0.15 * dom_prob + heuristic_boost
            )
        else:
            risk_score = min(
                1.0, 0.40 * dom_prob + 0.60 * content_prob + heuristic_boost
            )

        is_spam = risk_score >= self.threshold
        added_email = False
        added_domain = False

        if is_spam and auto_blacklist:
            reason_summary = (
                "; ".join(reasons) if reasons else f"ML risk score {risk_score:.2f}"
            )
            if "@" in email:
                added_email = self.blacklist.add_email(
                    email, reason_summary, risk_score
                )
            if (
                domain
                and domain not in SHARED_PUBLIC_PROVIDERS
                and (in_suspicious_db or dom_prob >= 0.75)
            ):
                added_domain = self.blacklist.add_domain(
                    domain, reason_summary, risk_score
                )

        return ClassificationResult(
            sender=email,
            domain=domain,
            is_spam=is_spam,
            risk_score=round(risk_score, 4),
            domain_ml_score=round(dom_prob, 4),
            content_ml_score=round(content_prob, 4),
            reasons=reasons or ["Không phát hiện dấu hiệu spam"],
            blacklisted_email=in_email_bl or added_email,
            blacklisted_domain=in_domain_bl or added_domain,
        )
