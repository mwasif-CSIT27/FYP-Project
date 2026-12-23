"""Layer 3 ML Inference Worker Configuration."""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass
class InferenceConfig:
    """Configuration for the Layer 3 real-time ML inference consumer."""

    input_stream: str = os.environ.get("NIDPS_FLOW_STREAM", "nidps:flows")
    output_stream: str = os.environ.get("NIDPS_ML_PRED_STREAM", "nidps:ml_predictions")
    consumer_group: str = os.environ.get("NIDPS_ML_GROUP", "nidps-ml-workers")
    consumer_name: str = os.environ.get("NIDPS_ML_CONSUMER", "ml-worker-1")
    batch_size: int = int(os.environ.get("NIDPS_BATCH_SIZE","64"))
    block_ms: int = int(os.environ.get("NIDPS_BLOCK_MS","25"))
    enable_xai: bool = os.environ.get("NIDPS_ENABLE_XAI","False").lower() in {"1","true","yes"}
    enable_window_state: bool = os.environ.get("NIDPS_ENABLE_WINDOW","True").lower() in {"1","true","yes"}
    publish_benign: bool = os.environ.get("NIDPS_PUBLISH_BENIGN","True").lower() in {"1","true","yes"}

    def __post_init__(self) -> None:
        if self.batch_size <= 0:
            raise ValueError("batch_size must be positive.")
        if self.block_ms < 0:
            raise ValueError("block_ms must be non-negative.")
