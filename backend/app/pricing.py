"""Estimated cost of model calls, for the daily spending caps (guards.py).

Mirrors the price table of frontend/src/pricing.ts (USD per million tokens);
tests/test_pricing.py fails when the two drift apart. An estimate, not the
invoice: prices change and fallbacks may answer with another model.
"""
from __future__ import annotations

from typing import Dict, Mapping, Optional, Tuple

from . import config

# (input, output, cache read, cache write 5m, cache write 1h), USD per MTok.
# Last checked: 2026-12-23 against https://platform.claude.com/docs/en/about-claude/pricing
# Longest matching prefix wins, as in the frontend.
PRICES: Tuple[Tuple[str, Tuple[float, float, float, float, float]], ...] = (
    ("claude-fable-5-2", (8, 40, 0.2, 10, 16)),
    ("claude-mythos-5-2", (8, 40, 0.2, 10, 16)),
    ("claude-fable-5-1", (10, 50, 0.25, 12.5, 20)),
    ("claude-mythos-5-1", (10, 50, 0.25, 12.5, 20)),
    ("claude-fable-5", (10, 50, 1, 12.5, 20)),
    ("claude-mythos-5", (10, 50, 1, 12.5, 20)),
    ("claude-opus-5-6", (4, 20, 0.2, 5, 8)),
    ("claude-opus-5-5", (4, 20, 0.2, 5, 8)),
    ("claude-opus-5", (5, 25, 0.5, 6.25, 10)),
    ("claude-opus-4-8", (5, 25, 0.5, 6.25, 10)),
    ("claude-opus-4-7", (5, 25, 0.5, 6.25, 10)),
    ("claude-opus-4-6", (5, 25, 0.5, 6.25, 10)),
    ("claude-opus-4-5", (5, 25, 0.5, 6.25, 10)),
    ("claude-opus-4", (15, 75, 1.5, 18.75, 30)),
    ("claude-sonnet-5-6", (2, 10, 0.1, 2.5, 4)),
    ("claude-sonnet-5-5", (2, 10, 0.1, 2.5, 4)),
    ("claude-sonnet-5", (2, 10, 0.2, 2.5, 4)),
    ("claude-sonnet-4", (3, 15, 0.3, 3.75, 6)),
    ("claude-haiku-5-5", (0.1, 0.5, 0.01, 0.125, 0.2)),
    ("claude-haiku-4", (1, 5, 0.1, 1.25, 2)),
)
# A model missing from the table is priced at the most expensive row, so an
# unknown model can only make the cap stricter, never let spending through.
_MOST_EXPENSIVE = max((p for _, p in PRICES), key=lambda p: (p[1], p[0]))


def _price(model: str) -> Tuple[float, float, float, float, float]:
    matches = [(prefix, p) for prefix, p in PRICES if model.startswith(prefix)]
    if not matches:
        return _MOST_EXPENSIVE
    return max(matches, key=lambda m: len(m[0]))[1]


def cost_usd(usage: Mapping[str, int], model: str) -> float:
    """USD of one call or a sum of calls, from the counters runner._call_usage builds.

    Cache writes the API did not split by TTL are priced at the 5-minute rate,
    like the frontend does.
    """
    p_in, p_out, p_read, p_w5, p_w1 = _price(model or "")
    w5 = usage.get("cache_write_5m_tokens", 0)
    w1 = usage.get("cache_write_1h_tokens", 0)
    unsplit = max(0, usage.get("cache_write_tokens", 0) - w5 - w1)
    return (
        usage.get("input_tokens", 0) * p_in
        + usage.get("output_tokens", 0) * p_out
        + usage.get("cache_read_tokens", 0) * p_read
        + (w5 + unsplit) * p_w5
        + w1 * p_w1
    ) / 1_000_000


def cost_eur(usage: Mapping[str, int], model: Optional[str]) -> float:
    """EUR of a call, converted with ``config.EUR_PER_USD``."""
    return cost_usd(usage, model or config.LLM_MODEL) * config.EUR_PER_USD


def usage_from_response(usage: object) -> Dict[str, int]:
    """Counters of an API response's ``usage`` object (same keys as the agent)."""
    creation = getattr(usage, "cache_creation", None)
    return {
        "input_tokens": getattr(usage, "input_tokens", 0) or 0,
        "output_tokens": getattr(usage, "output_tokens", 0) or 0,
        "cache_read_tokens": getattr(usage, "cache_read_input_tokens", 0) or 0,
        "cache_write_tokens": getattr(usage, "cache_creation_input_tokens", 0) or 0,
        "cache_write_5m_tokens": getattr(creation, "ephemeral_5m_input_tokens", 0) or 0,
        "cache_write_1h_tokens": getattr(creation, "ephemeral_1h_input_tokens", 0) or 0,
    }
