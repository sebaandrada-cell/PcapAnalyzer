"""docker-compose.yml must pass the spending and proxy settings to the backend.

Without an entry under environment, a value in .env never reaches the
container and the cap silently stays at the default.
"""
from __future__ import annotations

import re
from pathlib import Path

COMPOSE = Path(__file__).resolve().parents[2] / "docker-compose.yml"
PASSED = ("LLM_MAX_EUR_PER_DAY", "LLM_MAX_EUR_PER_DAY_GLOBAL", "EUR_PER_USD",
          "LLM_MAX_CALLS_PER_DAY", "LLM_MAX_CALLS_PER_DAY_GLOBAL", "TRUSTED_PROXIES", "UPDATE_CHECK")


def _compose_defaults():
    text = COMPOSE.read_text(encoding="utf-8")
    return dict(re.findall(r"^\s*- (\w+)=\$\{\1:-([^}]*)\}\s*$", text, re.MULTILINE))


def test_compose_passes_the_caps_and_proxies():
    defaults = _compose_defaults()
    missing = [name for name in PASSED if name not in defaults]
    assert missing == []


def test_compose_defaults_match_config():
    # Read config's own defaults in a fresh interpreter: conftest relaxes the
    # caps for every test in this process.
    import json
    import os
    import subprocess
    import sys

    env = {k: v for k, v in os.environ.items() if k not in PASSED}
    code = "import json; from app import config; print(json.dumps([getattr(config, n) for n in %r]))" % (PASSED,)
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, check=True)
    values = dict(zip(PASSED, json.loads(out.stdout)))
    defaults = _compose_defaults()
    assert values["LLM_MAX_EUR_PER_DAY"] == 2.0 and values["LLM_MAX_EUR_PER_DAY_GLOBAL"] == 10.0
    for name in PASSED:
        compose = defaults[name]
        expected = values[name]
        assert (compose == expected) if isinstance(expected, str) else (float(compose) == expected), name
