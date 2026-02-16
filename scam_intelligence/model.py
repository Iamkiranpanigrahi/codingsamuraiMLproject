from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass


@dataclass
class Prediction:
    probability: float
    label: str


class MLTextClassifier:
    """Lightweight multinomial Naive Bayes text classifier (no external deps)."""

    def __init__(self) -> None:
        self.class_priors: dict[int, float] = {}
        self.token_counts: dict[int, Counter[str]] = defaultdict(Counter)
        self.class_token_totals: dict[int, int] = defaultdict(int)
        self.vocabulary: set[str] = set()
        self._trained = False

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        return re.findall(r"[a-z0-9']+", text.lower())

    def fit(self, texts: list[str], labels: list[int]) -> None:
        if len(texts) != len(labels):
            raise ValueError("texts and labels must have equal length")

        class_counts = Counter(labels)
        total_docs = len(labels)
        for label, count in class_counts.items():
            self.class_priors[label] = count / total_docs

        for text, label in zip(texts, labels):
            tokens = self._tokenize(text)
            self.token_counts[label].update(tokens)
            self.class_token_totals[label] += len(tokens)
            self.vocabulary.update(tokens)

        self._trained = True

    def _log_likelihood(self, tokens: list[str], label: int) -> float:
        vocab_size = max(1, len(self.vocabulary))
        total_tokens = self.class_token_totals[label]
        log_prob = math.log(self.class_priors[label])

        for token in tokens:
            token_count = self.token_counts[label][token]
            token_prob = (token_count + 1) / (total_tokens + vocab_size)
            log_prob += math.log(token_prob)

        return log_prob

    def predict(self, text: str) -> Prediction:
        if not self._trained:
            raise RuntimeError("MLTextClassifier must be trained before prediction.")

        tokens = self._tokenize(text)
        log_prob_scam = self._log_likelihood(tokens, 1)
        log_prob_legit = self._log_likelihood(tokens, 0)

        odds = math.exp(log_prob_scam - log_prob_legit)
        scam_probability = odds / (1 + odds)
        label = "scam" if scam_probability >= 0.5 else "legitimate"
        return Prediction(probability=scam_probability, label=label)


def training_corpus() -> tuple[list[str], list[int]]:
    scam_samples = [
        "Urgent! Your bank account is suspended. Verify OTP now.",
        "Send gift cards to claim your lottery winnings immediately.",
        "Tax authority legal action notice, call now to avoid arrest.",
        "Double your money with guaranteed crypto profits today.",
        "Security alert! confirm password to keep account active.",
        "You won a prize, pay processing fee through wire transfer.",
    ]
    legit_samples = [
        "Reminder: your appointment is scheduled for tomorrow morning.",
        "Your package has shipped and will arrive by Friday.",
        "Team meeting moved to 3pm, please confirm availability.",
        "Thank you for your purchase. Invoice attached for records.",
        "Happy birthday! Hope you have a wonderful celebration.",
        "Here is the monthly project update and KPI dashboard.",
    ]
    texts = scam_samples + legit_samples
    labels = [1] * len(scam_samples) + [0] * len(legit_samples)
    return texts, labels
