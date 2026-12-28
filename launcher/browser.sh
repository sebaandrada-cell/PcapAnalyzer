# Shared by start.sh and start-local.sh (sourced, not run).
#
# open_when_ready <port> <command...>
#   Waits in the background until the app answers, runs <command> to get a
#   one-time login code and opens the browser with it. The access token itself
#   never goes in the address (see backend/app/login_link.py).
#   Set PCAPANALYZER_NO_BROWSER=1 to get the link in the terminal instead.

fetch_health() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS -m 3 --noproxy '*' "http://127.0.0.1:$1/health" 2>/dev/null
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- -T 3 --no-proxy "http://127.0.0.1:$1/health" 2>/dev/null
  fi
}

open_url() {
  [ -z "${PCAPANALYZER_NO_BROWSER:-}" ] || return 1
  # Over SSH the browser would open on the wrong screen.
  [ -z "${SSH_CONNECTION:-}" ] || return 1
  case "$(uname -s)" in
    Darwin) open "$1" ;;
    MINGW*|MSYS*|CYGWIN*) powershell.exe -NoProfile -Command "Start-Process '$1'" ;;
    *)
      if grep -qi microsoft /proc/version 2>/dev/null && command -v powershell.exe >/dev/null 2>&1; then
        powershell.exe -NoProfile -Command "Start-Process '$1'"
      elif [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && command -v xdg-open >/dev/null 2>&1; then
        xdg-open "$1"
      else
        return 1
      fi ;;
  esac >/dev/null 2>&1
}

open_when_ready() {
  port="$1"; shift
  owner=$$   # still the app's PID after the final `exec`
  (
    # Until the app answers or the start is cancelled (a first build takes minutes).
    until fetch_health "$port" | grep -q '"tshark"'; do
      sleep 2
      kill -0 "$owner" 2>/dev/null || exit 0
    done
    base="http://localhost:$port"
    code="$("$@" 2>/dev/null </dev/null | tr -d '\r\n')" || code=""
    say ""
    if [ "${#code}" -ne 64 ]; then
      say "PcapAnalyzer está listo / is ready: $base"
      say "  Si te pide el token, está en el archivo .env (línea API_TOKENS)."
      say "  If it asks for the token, it is in the .env file (API_TOKENS line)."
    elif open_url "$base/#login=$code"; then
      say "PcapAnalyzer está listo: se ha abierto en tu navegador ($base)."
      say "PcapAnalyzer is ready: it opened in your browser ($base)."
    else
      say "PcapAnalyzer está listo. Abre este enlace (sirve una sola vez, durante 5 minutos)."
      say "PcapAnalyzer is ready. Open this link (it works once, for 5 minutes)."
      say "  $base/#login=$code"
    fi
    say ""
  ) &
}
