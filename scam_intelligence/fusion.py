from __future__ import annotations

from dataclasses import dataclass


@dataclass
class FusionResult:
    score: float
    risk_level: str


def fuse_scores(text_score: float, ml_score: float, metadata_score: float) -> FusionResult:
    """Weighted risk fusion across modalities."""
    score = (0.4 * text_score) + (0.4 * ml_score) + (0.2 * metadata_score)
    score = max(0.0, min(score, 1.0))

    if score >= 0.75:
        level = "critical"
    elif score >= 0.5:
        level = "high"
    elif score >= 0.3:
        level = "medium"
    else:
        level = "low"

    return FusionResult(score=score, risk_level=level)
