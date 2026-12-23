#!/usr/bin/env bash
# PcapAnalyzer — start WITHOUT Docker, using uv (macOS / Linux, or WSL on Windows).
#
#   ./start-local.sh
#
# Needs: tshark (Wireshark), uv (https://docs.astral.sh/uv/) and, the first
# time only, Node.js 20+ with npm to build the web app.
#
# What it does:
#   1. Finds tshark (also inside /Applications/Wireshark.app on macOS).
#   2. Builds the web app into frontend/dist when it is missing or out of date.
#   3. Creates .venv-local with uv and installs the backend's dependencies.
#   4. Makes sure .env has a random API_TOKENS value (same as start.sh).
#   5. Runs the backend, which also serves the web app, on 127.0.0.1 only.
set -eu

cd "$(dirname "$0")"
ROOT="$(pwd)"

ENV_FILE=".env"
EXAMPLE_FILE=".env.example"
VENV=".venv-local"
# Value that older versions of .env.example shipped; it is public, so never use it.
PLACEHOLDER="replace-with-a-long-random-token"

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# ── 1. tshark ────────────────────────────────────────────────────────────
if ! command -v tshark >/dev/null 2>&1; then
  if [ -x /Applications/Wireshark.app/Contents/MacOS/tshark ]; then
    PATH="/Applications/Wireshark.app/Contents/MacOS:$PATH"
    export PATH
  else
    die "No encuentro tshark / tshark not found.
  macOS:          brew install --cask wireshark   (o https://www.wireshark.org/download.html)
  Debian/Ubuntu:  sudo apt-get install tshark
  Fedora:         sudo dnf install wireshark-cli"
  fi
fi
say "tshark: $(command -v tshark)"

# ── 2. uv ────────────────────────────────────────────────────────────────
command -v uv >/dev/null 2>&1 || die "No encuentro uv / uv not found.
  Instálalo con:  curl -LsSf https://astral.sh/uv/install.sh | sh
  (o en macOS:    brew install uv)  y vuelve a ejecutar ./start-local.sh"

# ── 3. Web app ───────────────────────────────────────────────────────────
DIST="frontend/dist"
needs_build=0
if [ ! -f "$DIST/index.html" ]; then
  needs_build=1
elif [ -n "$(find frontend/src frontend/index.html frontend/package.json frontend/public \
              -newer "$DIST/index.html" -print 2>/dev/null | head -n 1)" ]; then
  needs_build=1
fi
if [ "$needs_build" = 1 ]; then
  command -v npm >/dev/null 2>&1 || die "Para construir la web hace falta Node.js 20+ con npm / Node.js 20+ with npm is needed to build the web app.
  macOS: brew install node    Linux: https://nodejs.org/en/download"
  say "Construyendo la web (solo la primera vez o tras actualizar) / Building the web app..."
  (cd frontend && npm ci --no-audit --no-fund && VITE_DEMO_ONLY=0 npm run build) \
    || die "Falló la construcción de la web / The web app build failed."
fi

# ── 4. Python environment ────────────────────────────────────────────────
if [ ! -x "$VENV/bin/python" ]; then
  say "Creando $VENV con Python 3.12 / Creating $VENV with Python 3.12..."
  uv venv --python 3.12 "$VENV"
fi
uv pip install --quiet --python "$VENV/bin/python" -r backend/requirements.txt

# ── 5. Token and AI mode (same rules as start.sh) ────────────────────────
new_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    "$VENV/bin/python" -c 'import secrets; print(secrets.token_hex(32))'
  fi
}

env_value() {
  [ -f "$ENV_FILE" ] || return 0
  sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1 | tr -d '\r"'"'"' '
}

set_var() {
  key="$1"
  value="$2"
  tmp="$(mktemp "${TMPDIR:-/tmp}/pcap-env.XXXXXX")"
  if [ -f "$ENV_FILE" ] && grep -q "^$key=" "$ENV_FILE"; then
    awk -v key="$key" -v val="$value" '
      index($0, key "=") == 1 { if (!done) { print key "=" val; done = 1 } ; next }
      { print }
    ' "$ENV_FILE" > "$tmp"
  else
    [ -f "$ENV_FILE" ] && cat "$ENV_FILE" > "$tmp"
    printf '%s=%s\n' "$key" "$value" >> "$tmp"
  fi
  cat "$tmp" > "$ENV_FILE"
  rm -f "$tmp"
}

if [ ! -f "$ENV_FILE" ]; then
  if [ -f "$EXAMPLE_FILE" ]; then
    cp "$EXAMPLE_FILE" "$ENV_FILE"
  else
    : > "$ENV_FILE"
  fi
fi
chmod 600 "$ENV_FILE" 2>/dev/null || true

TOKEN="$(env_value API_TOKENS)"
if [ -z "$TOKEN" ] || [ "$TOKEN" = "$PLACEHOLDER" ]; then
  TOKEN="$(new_token)"
  [ -n "$TOKEN" ] || die "No se pudo generar un token aleatorio / Could not generate a random token."
  set_var API_TOKENS "$TOKEN"
  say ""
  say "════════════════════════════════════════════════════════════════════"
  say " Tu token de acceso / Your access token (se muestra una sola vez):"
  say ""
  say "   $TOKEN"
  say ""
  say " Pégalo en el campo «Token API» (arriba a la derecha) de la web."
  say " Paste it in the \"API token\" field (top right) of the web UI."
  say " Queda guardado en $ENV_FILE (solo legible por ti)."
  say "════════════════════════════════════════════════════════════════════"
  say ""
else
  say "Usando el token ya guardado en $ENV_FILE / Using the token already in $ENV_FILE"
fi

AI_KEY="$(env_value ANTHROPIC_API_KEY)"
AI_DEMO="$(env_value LLM_DEMO)"
AI_LOCAL="$(env_value LLM_LOCAL_URL)"
case "$AI_DEMO" in 1|true|TRUE|True|yes|YES|Yes) DEMO_ON=1 ;; *) DEMO_ON=0 ;; esac
if [ -z "$AI_KEY" ] && [ -z "$AI_LOCAL" ] && [ -z "$AI_DEMO" ]; then
  set_var LLM_DEMO 1
  say "Sin clave de Anthropic: modo demo activado (diagnóstico simulado, sin coste)."
elif [ -n "$AI_LOCAL" ] && [ "$DEMO_ON" = 1 ]; then
  say "AVISO: tienes LLM_LOCAL_URL pero LLM_DEMO=1 sigue activo, así que se usará el modo"
  say "  demo. Para usar la IA local pon LLM_DEMO=0 en $ENV_FILE."
  say "NOTE: LLM_LOCAL_URL is set but LLM_DEMO=1 is still on, so demo mode is used."
  say "  Set LLM_DEMO=0 in $ENV_FILE to use the local AI."
fi

# ── 6. Run ───────────────────────────────────────────────────────────────
PORT_NUM="$(env_value PCAPANALYZER_PORT)"
PORT_NUM="${PORT_NUM:-8080}"
case "$PORT_NUM" in *[!0-9]*|'') die "PCAPANALYZER_PORT no es un número: $PORT_NUM" ;; esac

# Uploads and investigation sessions go to a private temp dir, as in Docker.
WORK_TMP="${TMPDIR:-/tmp}/pcapanalyzer-$(id -u)"
mkdir -p "$WORK_TMP"
chmod 700 "$WORK_TMP"

say "Arrancando en / Starting on http://localhost:$PORT_NUM  (Ctrl+C para parar / to stop)"
cd backend
FRONTEND_DIST="$ROOT/$DIST" TMPDIR="$WORK_TMP" exec uv run --no-project --python "$ROOT/$VENV/bin/python" \
  --env-file "$ROOT/$ENV_FILE" -- python -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT_NUM"
