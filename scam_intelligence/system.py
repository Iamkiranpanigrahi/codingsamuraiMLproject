from __future__ import annotations

from dataclasses import dataclass

from .detectors import MetadataRiskDetector, TextRiskDetector
from .fusion import FusionResult, fuse_scores
from .model import MLTextClassifier, training_corpus


@dataclass
class AnalysisInput:
    text: str
    urls: list[str] | None = None
    emails: list[str] | None = None
    phones: list[str] | None = None


@dataclass
class AnalysisResult:
    final_score: float
    risk_level: str
    verdict: str
    text_rule_score: float
    ml_score: float
    metadata_score: float
    rationale: list[str]


class ScamIntelligenceSystem:
    """End-to-end multi-modal scam analysis pipeline."""

    def __init__(self) -> None:
        self.text_detector = TextRiskDetector()
        self.metadata_detector = MetadataRiskDetector()
        self.ml_classifier = MLTextClassifier()
        texts, labels = training_corpus()
        self.ml_classifier.fit(texts, labels)

    def analyze(self, payload: AnalysisInput) -> AnalysisResult:
        text_signal = self.text_detector.analyze(payload.text)
        metadata_signal = self.metadata_detector.analyze(
            urls=payload.urls,
            emails=payload.emails,
            phones=payload.phones,
        )
        ml_prediction = self.ml_classifier.predict(payload.text)

        fusion: FusionResult = fuse_scores(
            text_score=text_signal.score,
            ml_score=ml_prediction.probability,
            metadata_score=metadata_signal.score,
        )

        verdict = "likely_scam" if fusion.score >= 0.5 else "likely_legitimate"
        rationale = [
            *text_signal.rationale,
            *metadata_signal.rationale,
            f"ML classifier predicted '{ml_prediction.label}' with probability {ml_prediction.probability:.2f}.",
            f"Final fused risk level is '{fusion.risk_level}'.",
        ]

        return AnalysisResult(
            final_score=fusion.score,
            risk_level=fusion.risk_level,
            verdict=verdict,
            text_rule_score=text_signal.score,
            ml_score=ml_prediction.probability,
            metadata_score=metadata_signal.score,
            rationale=rationale,
        )
