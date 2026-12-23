# PcapAnalyzer — Guía de inicio rápido

PcapAnalyzer es gratis y de código abierto (Apache 2.0). Analiza capturas de red `.pcap` / `.pcapng`
(también comprimidas con gzip, `.pcap.gz`, o zstd, `.pcap.zst`) y te da un panel con métricas,
conversaciones, tablas de protocolo (HTTP, DNS, TLS), un motor que detecta
problemas automáticamente y un diagnóstico asistido por IA — todo **en tu propia
máquina**. Las capturas se analizan en tu equipo y se borran tras 60 minutos de
inactividad (o al pulsar «Borrar captura ahora»); mientras tanto se guardan
cifradas. Solo salen de tu equipo los resultados que la IA lee con sus
herramientas, y solo si activas la IA real.

*(English version below.)*

---

## Requisitos

- **Docker** y **Docker Compose** (Docker Desktop en Mac/Windows, o Docker Engine en Linux),
  o bien uv y tshark para arrancar sin Docker (ver «Sin Docker, con uv»).
- *(Opcional)* Una clave de API de Anthropic si quieres el diagnóstico con IA real.
  Consíguela en <https://platform.claude.com> → API keys. Sin clave, la app
  funciona igual con un **modo demo** que simula el diagnóstico.

## Arranque en un comando

Clona el repositorio (`git clone https://github.com/sebaandrada-cell/PcapAnalyzer.git`)
o descomprime la descarga, entra en la carpeta y ejecuta:

```bash
./start.sh
```

(Mac y Linux. En Windows, ejecútalo desde **Git Bash** o **WSL**; si prefieres no
usar bash, mira «Arranque manual» más abajo.)

El script:

1. comprueba que Docker está instalado;
2. crea el archivo `.env` y genera un **token de acceso aleatorio** (te lo muestra
   **una sola vez** y lo guarda en `.env`, legible solo por ti);
3. arranca la aplicación.

Cuando termine de construir (la primera vez tarda unos minutos), abre
<http://localhost:8080>, **pega el token** en el campo «Token API» (arriba a la
derecha) y sube una captura — o pulsa «Probar con la captura de ejemplo».

- El token se guarda solo en la pestaña del navegador: si abres otra pestaña o
  ventana, vuelve a pegarlo. Para volver a verlo: `grep API_TOKENS .env`.
- Para parar: `Ctrl+C`, o `docker compose down`.
- La aplicación solo escucha en tu propio equipo (`127.0.0.1`). Si quieres
  exponerla en tu red, hazlo detrás de un proxy inverso con autenticación: la API
  puede usar tu cuenta de IA.

### Arranque manual (sin `start.sh`)

```bash
cp .env.example .env
```

Edita `.env` y pon en `API_TOKENS=` una cadena aleatoria de 32 o más caracteres
(por ejemplo, la que genera tu gestor de contraseñas). Después:

```bash
docker compose up --build
```

### Sin Docker, con uv

Si no quieres instalar Docker, necesitas **tshark** (viene con Wireshark),
[uv](https://docs.astral.sh/uv/) y, solo la primera vez, Node.js 20 o superior
para construir la web. En macOS:

```bash
brew install --cask wireshark && brew install uv node
```

Después, desde la carpeta de PcapAnalyzer:

```bash
./start-local.sh
```

Hace lo mismo que `./start.sh` (token, modo demo, solo `127.0.0.1`) pero sin
contenedores: construye la web, crea `.venv-local` con Python 3.12 y arranca el
backend, que sirve también la web, en <http://localhost:8080>. En macOS
encuentra solo el tshark de `Wireshark.app`. Para parar: `Ctrl+C`.

Diferencia con Docker: el backend corre con tu usuario, sin el aislamiento del
contenedor. Las capturas y las sesiones van a una carpeta temporal privada
(`$TMPDIR/pcapanalyzer-<uid>`, permisos 700).

## Investigación con IA

Al analizar una captura, la IA la **investiga** como lo haría un ingeniero con
Wireshark: dispone de herramientas que el backend ejecuta sobre el pcap (filtros
reales de Wireshark, detalle de flujos con RTT y huecos, estadísticas, referencia de
protocolos) y entrega un informe en el que cada afirmación lleva su evidencia: números
de paquete y filtros que puedes aplicar con un clic. Después puedes preguntarle lo que
quieras sobre esa captura.

Para eso la captura se conserva **cifrada en tu propia máquina** mientras dura la
sesión (60 minutos de inactividad; botón «Borrar captura ahora» para antes). La IA
solo ve lo que devuelven sus herramientas; el contenido de los paquetes solo si
activas el interruptor «Permitir contenido» en esa sesión. Lo que la IA lee viaja a
la API de Anthropic; el pcap nunca.

Con `./start.sh`, si no hay clave, la app arranca en **modo demo**: el informe se genera a partir del propio
análisis, sin coste y sin clave, y el chat te indica cómo activar la IA. Sirve para
probar la interfaz y el flujo completo.

Para usar el **modelo de IA real**, edita `.env`:

```
ANTHROPIC_API_KEY=sk-ant-tu-clave-aqui
LLM_DEMO=0
```

y reinicia (`Ctrl+C` y `./start.sh`). **Importante:** mientras `LLM_DEMO=1` el modo
demo tiene prioridad sobre tu clave, así que hay que ponerlo a `0`. Coste orientativo
con el modelo por defecto (`claude-opus-5-5`): la investigación inicial hasta cerca de
1 € y cada pregunta 0,10–0,50 €, según la captura (estimación a partir de los precios,
no medida); la barra de sesión muestra el coste aproximado acumulado. Puedes usar un modelo más barato con `LLM_MODEL=claude-sonnet-5-5`.
Hay topes duros por pregunta, por sesión y por día (ver tabla).

## Ajustes útiles (variables de entorno)

Puedes ponerlas en el `.env` de la raíz:

| Variable | Por defecto | Qué hace |
|---|---|---|
| `API_TOKENS` | *(lo genera `start.sh`)* | Token(s) de acceso, separados por comas |
| `LLM_DEMO` | `1` | `1` = IA simulada; `0` = IA real (necesita clave) |
| `ANTHROPIC_API_KEY` | *(vacío)* | Clave para el diagnóstico con IA real |
| `LLM_MODEL` | `claude-opus-5-5` | Modelo de IA a usar |
| `LLM_LOCAL_URL` | *(vacío)* | Servidor Ollama para el diagnóstico local (con Docker, `http://host.docker.internal:11434`); nada va a Anthropic. Necesita `LLM_DEMO=0` |
| `LLM_LOCAL_MODEL` | `qwen3.5:9b` | Modelo de Ollama (recomendado: 16 GB de RAM o más) |
| `SESSION_TTL_MINUTES` | `60` | Minutos de inactividad hasta borrar la captura cifrada |
| `AGENT_MAX_TOOL_CALLS` | `25` | Consultas a la captura por pregunta |
| `SESSION_MAX_TOKENS` | `2000000` | Tokens máximos por sesión |
| `LLM_MAX_EUR_PER_DAY` | `2` | Gasto estimado en IA por día y token, en euros |
| `LLM_MAX_EUR_PER_DAY_GLOBAL` | `10` | Gasto estimado en IA por día en total, en euros |
| `EUR_PER_USD` | `0.92` | Cambio para pasar a euros los precios de Anthropic (en dólares) |
| `PCAPANALYZER_PORT` | `8080` | Puerto de la interfaz web |
| `MAX_UPLOAD_MB` | `200` | Tamaño máximo de subida |
| `MAX_ANALYSIS_JSON_MB` | `64` | Tamaño máximo del análisis que la web reenvía para el PDF y la IA |
| `ANALYZE_WORKERS` | `2` | Análisis en paralelo para capturas grandes |

## Preguntas frecuentes

- **¿Mis capturas salen de mi equipo?** No. El análisis es local. Solo si activas
  la IA real, el modelo recibe los metadatos que consultan sus herramientas (IPs,
  MACs, puertos, nombres DNS, SNI de TLS, host y ruta HTTP), nunca el pcap crudo. El
  contenido de los paquetes, solo si activas «Permitir contenido».
- **¿Necesito saber usar la terminal?** Solo para el arranque. El resto es en el
  navegador.
- **Idioma y tema**: hay un selector claro/oscuro y español/inglés arriba a la derecha.
- **«Se requiere un token Bearer…»**: falta pegar el token en el campo «Token API»
  (arriba a la derecha). Lo tienes en `.env` (`grep API_TOKENS .env`).
- **«Token Bearer inválido»**: el token pegado no coincide con el de `.env`.
- **«La API requiere configuración: define API_TOKENS…»**: `.env` no tiene
  `API_TOKENS`. Ejecuta `./start.sh` (lo genera) o añádelo a mano y reinicia.
- **«La capa IA no está configurada»**: pon `LLM_DEMO=1` (demo) o tu clave con
  `LLM_DEMO=0` en `.env` y reinicia.
- **No abre la web**: la primera vez, el build tarda unos minutos; espera a ver
  `frontend` y `backend` «running» en los logs de Docker y luego recarga.

---

# PcapAnalyzer — Quick start (English)

PcapAnalyzer is free and open source (Apache 2.0). It analyzes `.pcap` / `.pcapng` network captures (gzip-compressed
`.pcap.gz` or zstd-compressed `.pcap.zst` too) and gives you a dashboard with metrics, conversations, protocol
tables (HTTP, DNS, TLS), an engine that auto-detects problems, and an AI-assisted
diagnosis — all **on your own machine**. Captures are analyzed on your machine and
deleted after 60 minutes of inactivity (or when you press "Delete capture now");
meanwhile they are kept encrypted. Only what the AI reads through its tools leaves
your machine, and only if you enable the real AI.

## Requirements

- **Docker** and **Docker Compose**, or uv and tshark to run without Docker
  (see "Without Docker, with uv").
- *(Optional)* An Anthropic API key for the real AI diagnosis (get one at
  <https://platform.claude.com>). Without a key, a **demo mode** simulates it.

## One-command start

Clone the repository (`git clone https://github.com/sebaandrada-cell/PcapAnalyzer.git`)
or unzip the download, enter the folder and run:

```bash
./start.sh
```

(Mac and Linux. On Windows run it from **Git Bash** or **WSL**; or use the manual
start below.)

The script checks that Docker is installed, creates `.env` with a **random access
token** (shown **once**, stored in `.env` readable only by you) and starts the app.

When the first build finishes (a few minutes), open <http://localhost:8080>,
**paste the token** into the "API token" field (top right) and upload a capture —
or click "Try the sample capture".

- The token lives only in the browser tab: paste it again in a new tab or window.
  To see it again: `grep API_TOKENS .env`.
- Stop with `Ctrl+C` or `docker compose down`.
- The app listens on your own machine only (`127.0.0.1`). To expose it on your
  network, put it behind an authenticated reverse proxy: the API can use your AI
  account.

### Manual start (without `start.sh`)

```bash
cp .env.example .env
```

Edit `.env` and set `API_TOKENS=` to a random string of 32+ characters (your
password manager can generate one). Then:

```bash
docker compose up --build
```

### Without Docker, with uv

You need **tshark** (comes with Wireshark), [uv](https://docs.astral.sh/uv/)
and, the first time only, Node.js 20+ to build the web app. Then run:

```bash
./start-local.sh
```

Same as `./start.sh` (token, demo mode, `127.0.0.1` only) without containers:
it builds the web app, creates `.venv-local` with Python 3.12 and starts the
backend, which also serves the web app, on <http://localhost:8080>. The
backend then runs as your user, without the container's isolation; captures
and sessions go to a private temp folder (`$TMPDIR/pcapanalyzer-<uid>`).

## AI investigation

When you analyze a capture, the AI **investigates** it the way an engineer would with
Wireshark: it has tools the backend runs on the pcap (real Wireshark display filters,
per-stream detail with RTT and gaps, statistics, protocol reference) and writes a
report where every claim carries its evidence: packet numbers and filters you apply
with one click. Then you can ask it anything about that capture.

For that, the capture is kept **encrypted on your own machine** while the session
lasts (60 minutes of inactivity; "Delete capture now" ends it earlier). The AI only
sees what its tools return; packet content only if you enable "Allow packet content"
for that session. What the AI reads goes to the Anthropic API; the pcap never does.

By default the app starts in **demo mode**: the report is generated from the analysis
itself, at no cost and with no key, and the chat tells you how to enable the AI. It is
meant for trying the interface and the full flow.

For the **real AI model**, edit `.env`:

```
ANTHROPIC_API_KEY=sk-ant-your-key-here
LLM_DEMO=0
```

and restart (`Ctrl+C`, then `./start.sh`). **Important:** while `LLM_DEMO=1`, demo
mode takes priority over your key, so it must be set to `0`. Rough cost with the
default model (`claude-opus-5-5`): up to about €1 for the initial investigation and
€0.10–0.50 per question, depending on the capture (an estimate from the price table,
not a measurement); the session bar shows the accumulated estimate. Use `LLM_MODEL=claude-sonnet-5-5` for a cheaper model. Hard caps
apply per question, per session and per day (see the table).

## Troubleshooting

Server error messages follow the interface language (they are in Spanish when the
app is in Spanish); they are listed here in Spanish with the English meaning:

- **"Se requiere un token Bearer…"** / **"A Bearer token is required to use this API."** — paste the
  token into the "API token" field (top right). It is in `.env`
  (`grep API_TOKENS .env`).
- **"Token Bearer inválido"** / **"Invalid Bearer token."** — the pasted token does not match
  the one in `.env`.
- **"La API requiere configuración: define API_TOKENS…"** / **"The API needs configuration: set API_TOKENS on the backend."** —
  `.env` has no `API_TOKENS`. Run `./start.sh` (it creates one) or add it by hand
  and restart.
- **"La capa IA no está configurada"** (AI layer not configured) — set
  `LLM_DEMO=1` (demo) or your key with `LLM_DEMO=0` in `.env` and restart.

---

*Soporte / support: `README.md` (inglés / English) o `README.es.md` (castellano,
referencia técnica completa), también para arrancar sin Docker.*
