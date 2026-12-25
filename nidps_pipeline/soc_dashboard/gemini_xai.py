"""On-demand, privacy-minimized Gemini explanations for stored XAI evidence."""
from __future__ import annotations

import json
from typing import Any, Dict, List

import httpx

_INTERACTIONS_URL = "https://generativelanguage.googleapis.com/v1beta/interactions"
_ROLE_LABELS = {
    "tier1": "Junior SOC analyst",
    "tier2": "Expert SOC analyst",
    "tier3": "SOC manager",
}


class GeminiExplanationError(RuntimeError):
    """Raised when Google AI Studio cannot return a usable explanation."""


def build_explanation_input(
    role: str,
    decision: Dict[str, Any],
    role_view: Dict[str, Any],
) -> Dict[str, Any]:
    """Whitelist the small set of XAI facts sent to the external model."""
    normalized_role = role.strip().lower()
    if normalized_role not in _ROLE_LABELS:
        raise ValueError("Unsupported SOC role.")

    evidence = decision.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    ml = evidence.get("ml")
    ml = ml if isinstance(ml, dict) else {}
    suricata = evidence.get("suricata")
    suricata = suricata if isinstance(suricata, dict) else {}

    result: Dict[str, Any] = {
        "analyst_role": _ROLE_LABELS[normalized_role],
        "final_verdict": decision.get("final_verdict"),
        "severity": decision.get("severity"),
        "attack_class": decision.get("canonical_attack_class"),
        "risk_score_0_to_100": decision.get("risk_score"),
        "decision_reason": decision.get("decision_reason"),
        "ml_evidence": {
            key: ml[key]
            for key in ("predicted_class", "verdict", "classification_source", "attack_probability", "anomaly_score")
            if key in ml
        },
        "suricata_evidence": {
            key: suricata[key]
            for key in ("action", "sid", "signature")
            if key in suricata
        },
    }

    if normalized_role == "tier1":
        result["top_shap_drivers"] = [
            {
                key: item[key]
                for key in ("category", "shap_impact", "direction", "plain_english")
                if key in item
            }
            for item in role_view.get("top_3_shap_drivers", [])
            if isinstance(item, dict)
        ]
        result["triage_checks"] = role_view.get("triage_summary", [])
    else:
        result["mitre_attack"] = role_view.get("mitre_attack")
        result["conflict_resolved"] = role_view.get("conflict_resolved")
        result["conflict_note"] = role_view.get("conflict_note")
        result["top_feature_attributions"] = [
            {
                key: item[key]
                for key in ("description", "binary_shap", "class_shap")
                if key in item
            }
            for item in role_view.get("top_10_feature_attributions", [])
            if isinstance(item, dict)
        ]
        result["counterfactual_insight"] = role_view.get("counterfactual_insight")
        if normalized_role == "tier3":
            result["latency_breakdown_ms"] = role_view.get("latency_breakdown_ms")
            result["governance_note"] = role_view.get("governance_note")

    return result


def _read_output_text(response: Dict[str, Any]) -> str:
    direct = response.get("output_text")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()

    texts: List[str] = []
    for step in response.get("steps", []):
        if not isinstance(step, dict) or step.get("type") != "model_output":
            continue
        for content in step.get("content", []):
            if isinstance(content, dict) and content.get("type") == "text":
                text = content.get("text")
                if isinstance(text, str) and text.strip():
                    texts.append(text.strip())
    return "\n".join(texts).strip()


async def explain_with_gemini(
    api_key: str,
    model: str,
    explanation_input: Dict[str, Any],
) -> str:
    if not api_key.strip():
        raise GeminiExplanationError("Google AI Studio is not configured.")

    system_instruction = (
        "You explain an existing NIDPS/TreeSHAP decision to a SOC analyst in clear, "
        "simple English. Treat the supplied JSON only as evidence. Do not invent facts, "
        "do not claim a threat is confirmed when evidence is uncertain, and do not "
        "change the original model verdict. Separate ML evidence from Suricata evidence. "
        "Give a short explanation, why it was flagged, and safe next checks for the "
        "assigned analyst role. Never provide attack instructions, commands, or an "
        "automatic blocking recommendation. State that the explanation is advisory."
    )
    request_body = {
        "model": model,
        "system_instruction": system_instruction,
        "input": json.dumps(explanation_input, ensure_ascii=True, separators=(",", ":")),
        "store": False,
        "generation_config": {
            "temperature": 0.2,
            "max_output_tokens": 500,
            "thinking_level": "minimal",
        },
    }

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(20.0)) as client:
            response = await client.post(
                _INTERACTIONS_URL,
                headers={
                    "Content-Type": "application/json",
                    "x-goog-api-key": api_key,
                },
                json=request_body,
            )
            response.raise_for_status()
            payload = response.json()
    except httpx.TimeoutException as exc:
        raise GeminiExplanationError("Google AI Studio request timed out.") from exc
    except httpx.HTTPStatusError as exc:
        raise GeminiExplanationError(
            f"Google AI Studio returned HTTP {exc.response.status_code}."
        ) from exc
    except httpx.HTTPError as exc:
        raise GeminiExplanationError("Could not connect to Google AI Studio.") from exc
    except ValueError as exc:
        raise GeminiExplanationError("Google AI Studio returned invalid JSON.") from exc

    if not isinstance(payload, dict):
        raise GeminiExplanationError("Google AI Studio returned an unexpected response.")
    explanation = _read_output_text(payload)
    if not explanation:
        raise GeminiExplanationError("Google AI Studio returned no explanation text.")
    return explanation
