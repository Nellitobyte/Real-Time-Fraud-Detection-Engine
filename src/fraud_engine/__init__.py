"""Real-Time Fraud Detection Engine v2.1."""

from .config import FraudConfig
from .pipeline import FraudDetectionPipeline
from .schemas import FraudDecision, LocationPing, TransactionEvent, UserProfile

__all__ = [
    "FraudConfig",
    "FraudDecision",
    "FraudDetectionPipeline",
    "LocationPing",
    "TransactionEvent",
    "UserProfile",
]
__version__ = "2.1.0"
