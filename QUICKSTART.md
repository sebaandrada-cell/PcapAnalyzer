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

## Qué necesitas

- **Docker.** En Mac y Windows es **Docker Desktop**; en Linux, Docker Engine con
  Docker Compose. En Mac y Linux también puedes arrancar sin Docker: mira «Sin
  Docker, con uv».
- *(Opcional)* Una clave de API de Anthropic si quieres el diagnóstico con IA real.
  Consíguela en <https://platform.claude.com> → API keys. Sin clave, la app
  funciona igual con un **modo demo** que simula el diagnóstico.

> **Licencia de Docker Desktop.** PcapAnalyzer es gratis, pero Docker Desktop es
> [de pago](https://docs.docker.com/desktop/setup/install/windows-install/) para uso
> profesional en empresas de 250 empleados o más, o de 10 millones de dólares o más
> de ingresos anuales (unos 9,2 M€), y en la administración pública. Si es tu caso y
> no tienes licencia, usa Docker Engine en Linux o, en Mac, el arranque sin Docker.

## Instalar en Mac

1. Instala [Docker Desktop para Mac](https://docs.docker.com/desktop/setup/install/mac-install/)
   y **ábrelo**. Espera a que abajo a la izquierda ponga «Engine running».
2. Descarga PcapAnalyzer y haz doble clic en el archivo para descomprimirlo.
3. Abre la aplicación **Terminal**, escribe `cd ` (con un espacio al final), arrastra
   la carpeta de PcapAnalyzer a la ventana y pulsa Intro.
4. Ejecuta:

   ```bash
   ./start.sh
   ```

## Instalar en Windows

Hace falta Windows 10 (22H2) u 11, de 64 bits.

1. Instala [Docker Desktop para Windows](https://docs.docker.com/desktop/setup/install/windows-install/)
   con las opciones que vienen marcadas y reinicia si te lo pide. Usa WSL 2, una pieza
   de Windows; si falta, el propio Docker te dice cómo activarla (necesita permisos de
   administrador una vez).
2. **Abre Docker Desktop** y espera a que abajo a la izquierda ponga «Engine running».
3. Descarga el `.zip` de PcapAnalyzer, haz clic derecho sobre él y elige **Extraer
   todo**. No lo ejecutes desde dentro del `.zip`.
4. En la carpeta extraída, haz doble clic en **`start.cmd`**. Si Windows muestra un
   aviso de seguridad, elige **Ejecutar** (o **Más información → Ejecutar de todas formas**).

No hacen falta Git Bash ni una consola de Linux. Si tu empresa bloquea los scripts de
PowerShell, usa el «Arranque manual».

## Instalar en Linux

Con Docker Engine y Docker Compose instalados, descomprime la descarga y ejecuta
`./start.sh` dentro de la carpeta.

También puedes bajar el código con Git en cualquier sistema:

```bash
git clone https://github.com/sebaandrada-cell/PcapAnalyzer.git
```

## Qué pasa al arrancar

La primera vez tarda unos minutos, porque construye la aplicación. Cuando está lista,
**se abre el navegador** en <http://localhost:8080> y ya puedes subir una captura o
pulsar «Probar con la captura de ejemplo».

- El script crea el archivo `.env` con un **token de acceso aleatorio**, que solo puede
  leer tu usuario. No tienes que copiarlo: el navegador entra con un enlace que sirve
  una sola vez y caduca a los 5 minutos.
- Si abres otra pestaña mientras tienes una con la app, también entra sola. Si las
  cerraste todas, vuelve a ejecutar el arranque, o pega en «Token API» (arriba a la
  derecha) el valor de `API_TOKENS` del archivo `.env`.
- Si el navegador no se abre (por ejemplo, en un servidor), el enlace sale en la
  terminal. Con `PCAPANALYZER_NO_BROWSER=1` sale siempre ahí.
- Para parar: `Ctrl+C` en esa ventana, o `docker compose down` en la carpeta.
- La aplicación solo escucha en tu propio equipo (`127.0.0.1`). Si quieres
  exponerla en tu red, hazlo detrás de un proxy inverso con autenticación: la API
  puede usar tu cuenta de IA.

### Arranque manual (sin scripts)

Copia `.env.example` con el nombre `.env`:

```bash
cp .env.example .env
```

Edita `.env` y pon en `API_TOKENS=` una cadena aleatoria de 32 o más caracteres
(por ejemplo, la que genera tu gestor de contraseñas). Después:

```bash
docker compose up --build
```

Abre <http://localhost:8080> y pega esa cadena en «Token API», arriba a la derecha.

### Sin Docker, con uv (Mac y Linux)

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

Hace lo mismo que `./start.sh` (token, navegador, modo demo, solo `127.0.0.1`) pero sin
contenedores: construye la web, crea `.venv-local` con Python 3.12 y arranca el
backend, que sirve también la web, en <http://localhost:8080>. En macOS
encuentra solo el tshark de `Wireshark.app`. Para parar: `Ctrl+C`.

Diferencia con Docker: el backend corre con tu usuario, sin el aislamiento del
contenedor. Las capturas y las sesiones van a una carpeta temporal privada
(`$TMPDIR/pcapanalyzer-<uid>`, permisos 700).

## Actualizar

Cuando sale una versión nueva, la pantalla de subida te avisa. La app no se actualiza
sola: solo pregunta a GitHub, como mucho una vez al día, y no envía nada de tus capturas.

1. Para la app: `Ctrl+C` en la ventana donde la arrancaste.
2. Descarga la [última versión](https://github.com/sebaandrada-cell/PcapAnalyzer/releases/latest)
   y descomprímela en otra carpeta.
3. Si pusiste tu clave de Anthropic u otros ajustes, copia el archivo `.env` de la carpeta
   vieja a la nueva. En Mac está oculto: se ve en el Finder con `Cmd+Mayús+punto`.
4. Arranca desde la carpeta nueva igual que siempre.

Si la bajaste con Git, basta con `git pull` en la carpeta y volver a arrancar. Los
expedientes guardados siguen ahí, porque están en el navegador. Para que la app no
pregunte, pon `UPDATE_CHECK=0` en `.env`.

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

Si no hay clave, la app arranca en **modo demo**: el informe se genera a partir del propio
análisis, sin coste y sin clave, y el chat te indica cómo activar la IA. Sirve para
probar la interfaz y el flujo completo.

Para usar el **modelo de IA real**, edita `.env`:

```
ANTHROPIC_API_KEY=sk-ant-tu-clave-aqui
LLM_DEMO=0
```

y reinicia (`Ctrl+C` y otra vez `./start.sh`, o `start.cmd` en Windows). **Importante:** mientras `LLM_DEMO=1` el modo
demo tiene prioridad sobre tu clave, así que hay que ponerlo a `0`. Coste orientativo
con el modelo por defecto (`claude-opus-5-5`): la investigación inicial hasta cerca de
1 € y cada pregunta 0,10–0,50 €, según la captura (estimación a partir de los precios,
no medida); la barra de sesión muestra el coste aproximado acumulado. Puedes usar un modelo más barato con `LLM_MODEL=claude-sonnet-5-5`.
Hay topes duros por pregunta, por sesión y por día (ver tabla).

## Ajustes útiles (variables de entorno)

Puedes ponerlas en el `.env` de la raíz:

| Variable | Por defecto | Qué hace |
|---|---|---|
| `API_TOKENS` | *(lo genera el arranque)* | Token(s) de acceso, separados por comas |
| `LLM_DEMO` | `1` | `1` = IA simulada; `0` = IA real (necesita clave) |
| `ANTHROPIC_API_KEY` | *(vacío)* | Clave para el diagnóstico con IA real |
| `LLM_MODEL` | `claude-opus-5-5` | Modelo de IA a usar |
| `SESSION_TTL_MINUTES` | `60` | Minutos de inactividad hasta borrar la captura cifrada |
| `AGENT_MAX_TOOL_CALLS` | `25` | Consultas a la captura por pregunta |
| `SESSION_MAX_TOKENS` | `2000000` | Tokens máximos por sesión |
| `LLM_MAX_EUR_PER_DAY` | `2` | Gasto estimado en IA por día y token, en euros |
| `LLM_MAX_EUR_PER_DAY_GLOBAL` | `10` | Gasto estimado en IA por día en total, en euros |
| `EUR_PER_USD` | `0.92` | Cambio para pasar a euros los precios de Anthropic (en dólares) |
| `PCAPANALYZER_PORT` | `8080` | Puerto de la interfaz web |
| `UPDATE_CHECK` | `1` | Avisar de versiones nuevas (pregunta a GitHub una vez al día); `0` = no |
| `MAX_UPLOAD_MB` | `200` | Tamaño máximo de subida |
| `MAX_ANALYSIS_JSON_MB` | `64` | Tamaño máximo del análisis que la web reenvía para el PDF y la IA |
| `ANALYZE_WORKERS` | `2` | Análisis en paralelo para capturas grandes |

## Si algo falla

- **«Docker está instalado, pero no está abierto»**: abre Docker Desktop, espera a que
  ponga «Engine running» y repite el arranque.
- **«Docker está usando contenedores de Windows»**: clic derecho en el icono de Docker,
  junto al reloj, y «Switch to Linux containers…».
- **`bash\r: No such file or directory`**: esa copia se bajó con Git en Windows y una
  versión anterior a este arreglo. Descarga el `.zip`, o clona de nuevo.
- **«port is already allocated»**: otro programa usa el puerto 8080. Pon
  `PCAPANALYZER_PORT=8090` en `.env` y repite el arranque.

## Preguntas frecuentes

- **¿Mis capturas salen de mi equipo?** No. El análisis es local. Solo si activas
  la IA real, el modelo recibe los metadatos que consultan sus herramientas (IPs,
  MACs, puertos, nombres DNS, SNI de TLS, host y ruta HTTP), nunca el pcap crudo. El
  contenido de los paquetes, solo si activas «Permitir contenido».
- **¿Necesito saber usar la terminal?** Solo para el arranque. El resto es en el
  navegador.
- **Idioma y tema**: la app abre en inglés; arriba a la derecha hay un selector claro/oscuro y español/inglés, y recuerda lo que elijas.
- **«Se requiere un token Bearer…»**: falta pegar el token en el campo «Token API»
  (arriba a la derecha). Está en el archivo `.env`, en la línea `API_TOKENS`.
  También puedes repetir el arranque: abre el navegador con el acceso ya puesto.
- **«Token Bearer inválido»**: el token pegado no coincide con el de `.env`.
- **«La API requiere configuración: define API_TOKENS…»**: `.env` no tiene
  `API_TOKENS`. Ejecuta `./start.sh` o `start.cmd` (lo generan) o añádelo a mano y reinicia.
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

## What you need

- **Docker.** On Mac and Windows that is **Docker Desktop**; on Linux, Docker Engine
  with Docker Compose. On Mac and Linux you can also run without Docker: see "Without
  Docker, with uv".
- *(Optional)* An Anthropic API key for the real AI diagnosis (get one at
  <https://platform.claude.com>). Without a key, a **demo mode** simulates it.

> **Docker Desktop license.** PcapAnalyzer is free, but Docker Desktop
> [needs a paid subscription](https://docs.docker.com/desktop/setup/install/windows-install/)
> for professional use in companies with 250 or more employees, or with $10 million or
> more in annual revenue, and in government bodies. If that is you and you have no
> license, use Docker Engine on Linux or, on a Mac, the start without Docker.

## Install on Mac

1. Install [Docker Desktop for Mac](https://docs.docker.com/desktop/setup/install/mac-install/)
   and **open it**. Wait for "Engine running" at the bottom left.
2. Download PcapAnalyzer and double-click the file to unpack it.
3. Open the **Terminal** app, type `cd ` (with a space at the end), drag the
   PcapAnalyzer folder onto the window and press Return.
4. Run:

   ```bash
   ./start.sh
   ```

## Install on Windows

You need 64-bit Windows 10 (22H2) or 11.

1. Install [Docker Desktop for Windows](https://docs.docker.com/desktop/setup/install/windows-install/)
   with the options already ticked, and restart if it asks. It uses WSL 2, a part of
   Windows; if it is missing, Docker tells you how to turn it on (administrator
   rights needed once).
2. **Open Docker Desktop** and wait for "Engine running" at the bottom left.
3. Download the PcapAnalyzer `.zip`, right-click it and choose **Extract All**. Do not
   run it from inside the `.zip`.
4. In the extracted folder, double-click **`start.cmd`**. If Windows shows a
   security warning, choose **Run** (or **More info → Run anyway**).

You need neither Git Bash nor a Linux console. If your company blocks PowerShell
scripts, use the manual start.

## Install on Linux

With Docker Engine and Docker Compose installed, unpack the download and run
`./start.sh` inside the folder.

On any system you can also get the code with Git:

```bash
git clone https://github.com/sebaandrada-cell/PcapAnalyzer.git
```

## What happens when it starts

The first time takes a few minutes, because it builds the app. When it is ready, **your
browser opens** at <http://localhost:8080> and you can upload a capture or click "Try the
sample capture".

- The script creates the `.env` file with a **random access token** that only your user
  can read. You do not have to copy it: the browser signs in with a link that works
  once and expires after 5 minutes.
- If you open another tab while one with the app is open, it signs in too. If you
  closed them all, run the start again, or paste the `API_TOKENS` value of `.env` into
  the "API token" field (top right).
- If no browser opens (on a server, for instance), the link is shown in the terminal.
  With `PCAPANALYZER_NO_BROWSER=1` it always is.
- To stop: `Ctrl+C` in that window, or `docker compose down` in the folder.
- The app listens on your own machine only (`127.0.0.1`). To expose it on your
  network, put it behind an authenticated reverse proxy: the API can use your AI
  account.

### Manual start (without scripts)

Copy `.env.example` as `.env`:

```bash
cp .env.example .env
```

Edit `.env` and set `API_TOKENS=` to a random string of 32+ characters (your
password manager can generate one). Then:

```bash
docker compose up --build
```

Open <http://localhost:8080> and paste that string into "API token", top right.

### Without Docker, with uv (Mac and Linux)

You need **tshark** (comes with Wireshark), [uv](https://docs.astral.sh/uv/)
and, the first time only, Node.js 20+ to build the web app. Then run:

```bash
./start-local.sh
```

Same as `./start.sh` (token, browser, demo mode, `127.0.0.1` only) without containers:
it builds the web app, creates `.venv-local` with Python 3.12 and starts the
backend, which also serves the web app, on <http://localhost:8080>. The
backend then runs as your user, without the container's isolation; captures
and sessions go to a private temp folder (`$TMPDIR/pcapanalyzer-<uid>`).

## Updating

When a new version is out, the upload screen tells you. The app does not update itself:
it only asks GitHub, at most once a day, and sends nothing about your captures.

1. Stop the app: `Ctrl+C` in the window where you started it.
2. Download the [latest version](https://github.com/sebaandrada-cell/PcapAnalyzer/releases/latest)
   and unpack it into another folder.
3. If you added your Anthropic key or other settings, copy the `.env` file from the old
   folder to the new one. On a Mac it is hidden: press `Cmd+Shift+period` in Finder.
4. Start it from the new folder as usual.

If you got it with Git, run `git pull` in the folder and start it again. Your saved cases
are still there, because they live in the browser. To stop the app from asking, set
`UPDATE_CHECK=0` in `.env`.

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

and restart (`Ctrl+C`, then `./start.sh`, or `start.cmd` on Windows). **Important:** while `LLM_DEMO=1`, demo
mode takes priority over your key, so it must be set to `0`. Rough cost with the
default model (`claude-opus-5-5`): up to about €1 for the initial investigation and
€0.10–0.50 per question, depending on the capture (an estimate from the price table,
not a measurement); the session bar shows the accumulated estimate. Use `LLM_MODEL=claude-sonnet-5-5` for a cheaper model. Hard caps
apply per question, per session and per day (see the table).

## Troubleshooting

- **"Docker is installed but not open"** — open Docker Desktop, wait for "Engine
  running" and start again.
- **"Docker is using Windows containers"** — right-click the Docker icon next to the
  clock and choose "Switch to Linux containers…".
- **`bash\r: No such file or directory`** — that copy was cloned with Git on Windows
  before this was fixed. Download the `.zip`, or clone again.
- **"port is already allocated"** — another program uses port 8080. Put
  `PCAPANALYZER_PORT=8090` in `.env` and start again.

Server error messages follow the interface language (they are in Spanish when the
app is in Spanish); they are listed here in Spanish with the English meaning:

- **"Se requiere un token Bearer…"** / **"A Bearer token is required to use this API."** — paste the
  token into the "API token" field (top right). It is in the `.env`
  file, on the `API_TOKENS` line. Starting again also opens the browser signed in.
- **"Token Bearer inválido"** / **"Invalid Bearer token."** — the pasted token does not match
  the one in `.env`.
- **"La API requiere configuración: define API_TOKENS…"** / **"The API needs configuration: set API_TOKENS on the backend."** —
  `.env` has no `API_TOKENS`. Run `./start.sh` or `start.cmd` (they create one) or add it by hand
  and restart.
- **"La capa IA no está configurada"** (AI layer not configured) — set
  `LLM_DEMO=1` (demo) or your key with `LLM_DEMO=0` in `.env` and restart.

---

*Soporte / support: `README.md` (inglés / English) o `README.es.md` (castellano,
referencia técnica completa), también para arrancar sin Docker.*
