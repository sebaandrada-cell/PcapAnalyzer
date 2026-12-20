"""Euro estimate behind the daily AI spending caps (app/pricing.py)."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from app import config, pricing

FRONTEND_PRICING = Path(__file__).resolve().parents[2] / "frontend" / "src" / "pricing.ts"


def test_price_table_matches_the_frontend():
    # One price table in two languages: the panel shows the cost, the backend
    # enforces the cap. They must not drift apart.
    text = FRONTEND_PRICING.read_text(encoding="utf-8")
    rows = re.findall(
        r"\['([\w-]+)',\s*\{\s*input:\s*([\d.]+),\s*output:\s*([\d.]+),\s*cacheRead:\s*([\d.]+),"
        r"\s*cacheWrite5m:\s*([\d.]+),\s*cacheWrite1h:\s*([\d.]+)\s*\}\]",
        text,
    )
    frontend = {model: tuple(float(v) for v in values) for model, *values in rows}
    backend = {model: tuple(float(v) for v in values) for model, values in pricing.PRICES}
    assert frontend and frontend == backend


def test_cost_of_a_call_in_usd_and_eur(monkeypatch):
    monkeypatch.setattr(config, "EUR_PER_USD", 0.9)
    usage = {
        "input_tokens": 1_000_000, "output_tokens": 100_000, "cache_read_tokens": 1_000_000,
        "cache_write_tokens": 300_000, "cache_write_5m_tokens": 100_000, "cache_write_1h_tokens": 100_000,
    }
    # Opus 5.5: 4 + 0.1*20 + 0.2 + (0.1 + 0.1 unsplit)*5 + 0.1*8 = 8.0 USD
    assert pricing.cost_usd(usage, "claude-opus-5-5-20261201") == pytest.approx(8.0)
    assert pricing.cost_eur(usage, "claude-opus-5-5") == pytest.approx(7.2)
    # Longest prefix wins: claude-opus-5 is not claude-opus-5-5.
    assert pricing.cost_usd({"input_tokens": 1_000_000}, "claude-opus-5") == pytest.approx(5.0)


def test_unknown_model_is_priced_at_the_most_expensive_row():
    usage = {"input_tokens": 1_000_000, "output_tokens": 1_000_000}
    worst = max(pricing.cost_usd(usage, model) for model, _ in pricing.PRICES)
    assert pricing.cost_usd(usage, "some-future-model") == pytest.approx(worst)
    assert pricing.cost_usd(usage, "") == pytest.approx(worst)
