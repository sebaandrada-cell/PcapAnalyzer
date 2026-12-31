# PcapAnalyzer

*English version: [README.md](README.md).*

Analizador web de capturas de red `.pcap` / `.pcapng` (ver [SPEC.md](SPEC.md)): subes una captura y obtienes un dashboard con métricas, conversaciones, problemas detectados automáticamente, diagnóstico asistido por IA e informe PDF exportable. Las cuatro fases del SPEC están completadas y después se añadieron la investigación con IA, el modo Supabase, la calidad de captura y los detectores de seguridad y de túneles: backend FastAPI + `tshark`, frontend React + Recharts, capa IA (Anthropic API) y empaquetado on-premise con Docker Compose.

## Arquitectura

```
wireapp/
├── backend/
│   ├── app/
│   │   ├── main.py           # Capa HTTP (FastAPI): /health, /analyze, /analyze/async, /jobs/{id}, /report
│   │   ├── config.py         # Umbrales y configuración vía variables de entorno
│   │   ├── models.py         # Modelos Pydantic = contrato JSON de la API
│   │   ├── tshark.py         # Descubrimiento e invocación de tshark (subprocess + JSON)
│   │   ├── auth.py, guards.py, i18n.py, jobs.py, sessions.py, report.py
│   │   ├── shared_db.py, supabase_jobs.py, worker.py, render_service.py   # modo Supabase
│   │   ├── analysis/         # engine.py (una pasada), quality.py, security.py
│   │   ├── agent/            # Investigación con IA: router, runner, tools, fields, prompts
│   │   ├── llm/              # Diagnóstico y resumen para la Anthropic API
│   │   └── detectors/        # 71 módulos, uno por patrón (lista en __init__.py: DETECTORS)
│   ├── tests/                # pytest; pcap_builder.py genera las capturas sintéticas
│   ├── requirements.txt
│   └── requirements-dev.txt
├── frontend/                 # Dashboard React + Recharts (Vite)
│   ├── src/                  # api.ts, i18n.ts, componentes y tests (*.test.ts)
│   └── api/contacto.js       # Función del formulario de contacto (solo web pública)
├── supabase/migrations/      # Esquema y políticas RLS del modo Supabase
├── docker-compose.yml, start.sh, start.cmd   # Instalación propia
└── .github/workflows/        # CI: tests, gitleaks y comprobación del paquete
```

Decisiones pensadas para las fases siguientes:

- **La capa HTTP es mínima.** Toda la lógica vive en `app.analysis.analyze_pcap()`, una función pura reutilizable desde la capa IA (Fase 3) o un CLI sin pasar por HTTP. El LLM recibirá este JSON resumido, nunca el pcap crudo.
- **`app/models.py` es el contrato.** Los modelos Pydantic definen el JSON que consumirá el frontend React. FastAPI publica el esquema OpenAPI en `/docs` solo si arrancas con `DOCS_ENABLED=1` (desactivado por defecto).
- **Detectores enchufables.** Cada patrón es un módulo en `app/detectors/` con la misma interfaz (`detect(state) -> List[Issue]`); añadir uno nuevo = nuevo módulo + registrarlo en `DETECTORS` + (si necesita campos nuevos) añadirlos a `FIELDS` en `tshark.py`.
- **CORS ya configurado** para `localhost:5173` / `localhost:3000` (variable `CORS_ORIGINS`).
- **Dos modos de despliegue**: el modo `token` local conserva estado/cola en proceso y no persiste resultados; el modo `supabase` usa Auth, tenants, cuotas y trabajos en Postgres compartido, con pcaps transitorios en un bucket privado que se borra tras el análisis.

### Por qué tshark por subprocess (y no pyshark)

pyshark envuelve tshark con parsing XML/JSON pesado y es demasiado lento para capturas grandes. Aquí se hace **una única invocación** de `tshark -T ek` (JSON delimitado por líneas) con `-e` para extraer solo los campos necesarios (lista `FIELDS` en `backend/app/tshark.py`), y el motor la consume en streaming: una sola pasada y memoria plana independientemente del tamaño de la captura.

## Requisitos

- Python 3.9+
- **tshark** (viene con Wireshark). Comprobación: `tshark --version`
  - macOS: `brew install wireshark` (solo CLI) o `brew install --cask wireshark` (app completa). Si Wireshark.app está instalada manualmente, el backend también encuentra `/Applications/Wireshark.app/Contents/MacOS/tshark`.
  - Debian/Ubuntu: `sudo apt install tshark`
  - Fedora: `sudo dnf install wireshark-cli`
  - Windows: instalador de [wireshark.org](https://www.wireshark.org/download.html)
  - Ruta no estándar: exporta `TSHARK_PATH=/ruta/a/tshark`

La presencia de tshark se comprueba al arrancar (se loguea con claridad si falta) y `GET /health` la expone; sin tshark, `/analyze` responde `503` con las instrucciones de instalación.

## Puesta en marcha

### Web pública y despliegue multiusuario

La web pública (https://pcap-analyzer-seven.vercel.app/#demo) solo muestra la
demo: no tiene cuentas ni backend, y no se sube ninguna captura. La beta alojada
se retiró el 28/11/2026. Si quieres montar tu propia instancia con cuentas de
usuario (Vercel + Supabase + Render), sigue [DEPLOYMENT.md](DEPLOYMENT.md).

### Con Docker (variante on-premise, Fase 4)

Forma rápida: `./start.sh` en Mac y Linux, o doble clic en `start.cmd` en Windows. Genera el token, activa el modo demo si no hay clave y abre el navegador con el acceso ya puesto; los pasos de cada sistema están en [QUICKSTART.md](QUICKSTART.md). Manual:

```bash
export ANTHROPIC_API_KEY=sk-ant-...   # opcional: habilita la capa IA
export API_TOKENS="$(openssl rand -hex 32)" # requerido para usar la API
docker compose up --build
```

Aplicación completa en <http://localhost:8080> (puerto configurable con `PCAPANALYZER_PORT`). Pega el mismo token en el campo **Token API** de la barra superior. El token se mantiene en la sesión de la pestaña, y una pestaña nueva lo toma de otra que siga abierta. El backend se construye con Python 3.12 + tshark y corre como usuario sin privilegios; nginx sirve el frontend y proxya la API. El puerto del frontend queda ligado a loopback por defecto; antes de exponerlo a una red, configura TLS y un proxy con controles de acceso.

### Modo SaaS multi-tenant con Supabase

Este modo reemplaza los tokens estáticos y la cola local por Supabase Auth (email/contraseña), un espacio de trabajo privado por cuenta, cuotas y trabajos compartidos en Postgres, y capturas transitorias en Supabase Storage. La cola es una tabla PostgreSQL reclamada con `FOR UPDATE SKIP LOCKED`; varias réplicas del worker pueden consumirla. Los resultados viven en Postgres con TTL y un máximo de 20 por tenant.

1. Crea un proyecto Supabase y aplica la migración del repositorio:

   ```bash
   supabase link --project-ref <project-ref>
   supabase db push
   ```

   La migración crea tenants/membresías, tablas de cuota y trabajos con RLS habilitado, un espacio personal al registrarse y el bucket privado `pcap-captures` (límite inicial 200 MB).
2. Copia `.env.example` a `.env`. Configura `AUTH_MODE=supabase`, `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY` y `SUPABASE_DB_URL`. Usa una URI PostgreSQL de Supabase con TLS (`sslmode=require`); no expongas la clave service-role al frontend ni la guardes en Git. `SUPABASE_JWT_SECRET` solo se necesita en proyectos antiguos que aún firman con HS256.
3. En Supabase Auth, habilita email/contraseña y configura las URLs permitidas para el host de la aplicación.
4. Arranca API, frontend y worker:

   ```bash
   docker compose --profile supabase up --build --scale worker=2
   ```

   La UI muestra registro/inicio de sesión y obtiene automáticamente los JWT de usuario. `SUPABASE_ANON_KEY` se publica en el bundle web, como corresponde a una clave anon; la autorización debe seguir protegida por RLS. El backend y los workers usan la clave service-role solo para Storage y una conexión PostgreSQL privada.

Los límites se comparten por tenant: 30 solicitudes/minuto (ventana deslizante; los sondeos de `/jobs/{id}` no consumen cuota), 2 análisis activos, 4 trabajos en espera globales y 1 GiB de capturas pendientes. La cola registra la reserva del trabajo antes de subir el archivo; las cargas incompletas vencen a los 15 minutos para que el worker pueda limpiar sus objetos. La copia local se borra tras subirla a Storage; el worker elimina el objeto al completar o fallar el análisis. Si la limpieza falla, el worker la reintenta. Mantén `MAX_UPLOAD_MB` alineado con el límite del bucket.

El onboarding actual crea un espacio personal automáticamente. El esquema admite varias membresías, pero la UI aún no incluye invitaciones, cambio de workspace ni administración de miembros. El modo `token` sigue disponible para demos/on-premise de una sola instancia; sus cuotas y cola son locales y no deben usarse para aislar un SaaS.

### En local (desarrollo)

Backend (puerto 8000):

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
export API_TOKENS="$(openssl rand -hex 32)"
.venv/bin/uvicorn app.main:app --reload
```

API docs interactivas en <http://127.0.0.1:8000/docs> si exportas `DOCS_ENABLED=1` antes de arrancar.

Frontend (puerto 5173, requiere Node 20+ y el backend arrancado):

```bash
cd frontend
npm install
npm run dev
```

Dashboard en <http://localhost:5173>. En modo `token`, introduce en **Token API** el mismo token configurado en el backend. En modo Supabase, copia `frontend/.env.example` a `frontend/.env` y configura URL + anon key para mostrar registro/inicio de sesión. El dev server de Vite proxya las rutas al backend; para otro despliegue, define `VITE_API_URL`. La pantalla de inicio tiene tres pestañas (Captura, Firewall y Expedientes); la de captura acepta drag&drop e incluye un botón **"Probar con la captura de ejemplo"** (sirve `frontend/public/sample.pcap`, copia del fixture de tests).

Para ver la web mientras desarrollas, deja backend y Vite ejecutándose y abre <http://127.0.0.1:5173/>. El despliegue Docker sirve la UI en <http://localhost:8080/>.

### Qué incluye el dashboard (Fase 2)

- Cabecera con metadatos del archivo, el veredicto con la causa más probable y las tarjetas de métricas: paquetes, duración, conversaciones y problemas detectados.
- **Lista de problemas** justo debajo, con badges de severidad (Crítico/Aviso/Info). Los avisos del mismo tipo van en un solo grupo, con una guía común y cada caso con sus datos (los tres primeros a la vista). El primero sale con su guía abierta; los demás se abren con un clic.
- **Qué hacer ahora**: cada aviso trae la prueba que toca, el resultado que lo confirma, el que lo descarta y qué capturar si ninguna de las dos cosas queda clara.
- **Lo que puedes descartar**: las causas habituales que esta captura descarta y las que no permite saber.
- **Panel de investigación con IA** (informe automático en streaming, chat de seguimiento, barra de sesión con cuenta atrás, interruptor de contenido, coste aproximado y borrado).
- Distribución de protocolos (barras horizontales) y top talkers con marca ⚠ en hosts implicados en issues, más túneles VPN detectados.
- Gráfico temporal (Recharts): paquetes/s en azul y retransmisiones/s en rojo, con tooltip. Se puede acercar hasta el milisegundo, y un clic abre los paquetes de ese momento. La serie se mantiene dispersa para evitar crear un punto por cada segundo de capturas largas.
- **Lista de paquetes estilo Wireshark** (nº, tiempo, origen, destino, protocolo, longitud e info) con **filtros de visualización estilo Wireshark** (subconjunto del lenguaje real evaluado en el navegador: `ip.addr == 10.0.0.0/8 && tcp.port in {80 443}`, `tcp.analysis.retransmission || tcp.flags.reset`, `_ws.col.info contains "SYN"`, `!`, `and/or/not`…; el filtro avisa de la posición del error y, si el texto no parece un filtro, se busca como texto libre), filtros rápidos con contadores (con problemas, retransmisiones, ACK duplicados, RST, ventana 0/llena, ICMP, DNS, experto), chips por protocolo, **colores** al estilo de las reglas de Wireshark, formatos de hora (desde el inicio, delta, UTC), **resolución de nombres** aprendida de las respuestas DNS de la captura, exportación a CSV (a prueba de inyección de fórmulas), panel de detalle del paquete (flags, seq/ack, ventana, TTL, RTT del ACK, análisis TCP e información experta) con «usar como filtro» / copiar, y columnas ordenables. Los issues y las conversaciones ofrecen «Ver paquetes» y «Copiar filtro Wireshark», y hay una tarjeta de **Información experta** (lo que Wireshark marca como anómalo, agrupado por mensaje). La lista está limitada a los primeros `PACKET_LIST_MAX` (1000) paquetes: los filtros solo ven esas filas, porque la captura se descarta tras el análisis.
- **Tabla de consultas DNS** con el desenlace de cada consulta (OK / lenta / sin respuesta / SERVFAIL / NXDOMAIN) y su latencia.
- **Tabla de peticiones HTTP** (método, host+URI y código de respuesta emparejado por stream, o "Sin respuesta").
- **Propiedades de la captura** (primer/último paquete, tamaño medio, tasas) al estilo *Capture File Properties* de Wireshark.
- **Tiempos de respuesta de servicio (SRT)**: latencia mín/media/máx por protocolo (DNS, handshake TCP, HTTP).
- **Sesiones TLS**: versión, cipher, SNI y alerta por stream. Todo esto también aparece en el informe PDF.
- **Salidas de firewall explicadas**: pega la salida de FortiGate (`diagnose debug flow`), Palo Alto (`show counter global`, `test security-policy-match`) o Cisco ASA/FTD (`packet-tracer`, `show asp drop`) y la app dice si el paquete se descarta o pasa, qué regla o comprobación lo decide y qué cambiar. También da los comandos para sacar esa salida con la IP y el puerto que fallan. Está en la pestaña «Firewall» de la pantalla de inicio y en la pestaña «Herramientas» del informe. Se lee en el navegador: el texto no se envía a ningún sitio. Los ejemplos de los tests son sintéticos; los mensajes reconocidos están en `frontend/src/firewallOutput.ts`.
- **Sniffer, sesiones y el equipo del usuario**: en el mismo cuadro se puede pegar la salida hexadecimal de `diagnose sniffer packet <interfaz> '<filtro>' 6 0 a` de FortiGate, que se convierte en un .pcap para analizarlo o descargarlo sin sacar ningún fichero del firewall (los paquetes de túnel sin cabecera Ethernet reciben una vacía); `show session id` de Palo Alto (regla, zonas, NAT, si vuelve algo, aplicación incompleta, motivo de cierre); y salidas del equipo: `ipconfig /all`, `route print`, `netsh wlan show interfaces`, `ip a`, `ip r`, `traceroute`/`tracert`, `nslookup` y `dig`. Detecta falta de DHCP (169.254.x.x), varias puertas de enlace o rutas por defecto, DNS público en un equipo de dominio, Wi-Fi débil, lenta o antigua, MTU bajo, dónde se corta o se frena un traceroute y errores o lentitud de DNS. Lee Windows en español y en inglés. Umbrales en `frontend/src/hostOutput.ts`.
- **Comandos por fabricante en cada aviso**: en la lista de problemas, el desplegable «Comandos» da tres bloques (comprobar, aplicar y deshacer) para FortiGate, Palo Alto, Cisco ASA/IOS, Aruba CX, Windows o Linux, según el aviso: bloqueos por firewall, MSS en túneles, DHCP o RA piratas, DNS, TLS, ALG de SIP, IKE, STP, IP duplicada, Telnet y SMBv1. La IP, el puerto, el MSS o la MAC salen de la captura solo si pasan la validación (una captura es entrada no confiable y estas líneas se pegan en un equipo); si no, queda un <hueco> para rellenar. Son plantillas para revisar: la app no aplica nada.
- **Log del firewall cruzado con la captura**: carga o pega un log de FortiGate (clave=valor, syslog o exportado) o de Palo Alto (CSV de syslog o el exportado desde Monitor). Agrupa por destino las denegaciones (implícitas o por regla), los cortes con RST y de qué lado vienen, las sesiones TCP sin ni un paquete de vuelta, los bloqueos de IPS/antivirus/filtro web y los fallos de VPN. Con una captura cargada, dice qué conversaciones aparecen en el log (también a través del NAT) y si el log cubre el periodo de la captura; las horas de Palo Alto no llevan zona horaria, así que en ese caso solo se cruza por IP y puerto. Se lee en el navegador. Los ejemplos de los tests son sintéticos.
- **Dos puntos de captura**: en la pestaña «Herramientas», «¿Se pierde algo entre dos puntos?» sube una segunda captura del mismo problema tomada en otro sitio (al otro lado del firewall, en el servidor). El backend (`POST /compare-points`) empareja los paquetes de las dos por la 5-tupla, el IP ID y los números de secuencia TCP, también a través del NAT, y dice cuántos pasan por un punto y no llegan al otro en cada sentido, cuánto tarda el tramo entre ambos (el desfase de reloj entre las dos capturas se calcula con las conversaciones que se ven en los dos sentidos), qué conversaciones solo aparecen en un punto (si son solo SYN, algo entre medias las bloquea) y qué cambia por el camino: NAT, MSS, window scaling, DSCP, números de secuencia y saltos de router. Solo se compara el tiempo que cubren las dos capturas. Si un paquete hace que tshark se cierre, se leen aparte sus cabeceras para que no parezca perdido; si ni eso se puede, el resultado da sus números de trama (`unreadable_frames`). Umbrales en `app/config.py` (`TWO_POINTS_*`). Solo en la versión instalada; las capturas se borran al terminar.
- **Revisar la configuración del firewall**: «Revisar la configuración del firewall» lee la configuración de FortiGate (`show full-configuration` o el backup `.conf`) o de Palo Alto (XML de running-config) en el navegador y oculta al leerla contraseñas, claves precompartidas y comunidades SNMP. Señala reglas que lo permiten todo, reglas sin log, reglas tapadas por otra de más arriba, administración abierta en la interfaz de internet o por HTTP/Telnet, administradores sin restricción de origen, objetos sin usar, TTL de sesión muy alto y `asymroute`. Con una captura analizada, lo cruza con sus avisos: MSS sin ajustar, ALG de SIP activo con fallos de SIP y qué regla se lleva cada SYN bloqueado (sin tener en cuenta interfaces ni zonas). Si se carga también la configuración del otro extremo de una VPN, compara versión de IKE, propuestas de fase 1 y 2, grupo DH, PFS, redes, DPD y duración de las claves, también entre FortiGate y Palo Alto. Las correcciones con plantilla traen sus comandos; los nombres de la configuración solo entran en ellos si son texto simple.
- **Generar configuración**: con un formulario, o contándolo con tus palabras, da los comandos de FortiGate o Palo Alto para publicar un servicio (VIP o NAT más regla), una VPN IPsec entre sedes, una regla entre zonas, el ajuste de MSS, un DHCP relay o una VLAN, cada uno con su forma de deshacerlo. Si hay una configuración cargada, propone sus nombres de interfaces y zonas y avisa de los que no existen en ella. Lo generado se comprueba contra una lista de comandos conocidos y las claves precompartidas nunca se escriben (`<pre-shared-key>`). La IA, si está configurada, solo rellena el formulario; sin ella lo hace un lector de palabras clave. No se aplica nada.
- **Empezar por el síntoma y texto para el ticket**: antes de subir la captura se puede elegir qué le pasa al usuario (va lento, no conecta, se corta la VPN, VoIP sin audio, Wi-Fi inestable). La app dice dónde capturar y qué buscar, y ordena los avisos por lo que mejor explica ese síntoma, con una marca en los que encajan. Tras el análisis, «Texto para el ticket» da un resumen para pegar en ServiceNow, Jira, Autotask o ConnectWise (síntoma, causa probable, evidencia y siguiente paso) o para mandar al proveedor o al TAC (ventana de la captura en UTC, punto de captura, flujos afectados con retransmisiones, RTT y MSS, y qué se le pide revisar), en Markdown o texto plano. Para el proveedor oculta por defecto las IPs privadas (`interno-1`, `interno-2`…). Se genera en el navegador; el texto de la captura se limpia y en Markdown se escapan enlaces y HTML.
- **Captura anonimizada para enviar fuera**: «Exportar → Descargar copia anonimizada» (`POST /anonymize`) da un `.pcapng` que se puede mandar al fabricante o a soporte. Las IP, las MAC y los nombres se cambian por otros inventados, siempre los mismos dentro del archivo, y el contenido se deja fuera. La copia se construye al revés de lo habitual: cada paquete empieza vacío y solo se escribe lo que la app reconoce, así que un protocolo desconocido sale en blanco. Cada paquete conserva su número, su hora, su tamaño original y sus flags, de modo que una respuesta del tipo «mira la trama 120» sirve también para la captura original. No se guarda ninguna tabla para deshacer el cambio, y dos exportaciones de la misma captura dan nombres distintos.
  - **Sigue a la vista**: fecha y horas, tamaños, puertos, protocolos, qué equipo habla con cuál, qué equipos comparten red /24, la longitud de los nombres y rasgos del sistema (opciones TCP, cifrados TLS). Reduce el riesgo, no lo elimina: ábrela y revísala antes de enviarla.
  - **Avisos que la copia pierde**, porque dependen del contenido: credenciales en claro, protocolos inseguros, ejecutables disfrazados, certificados TLS, errores de inicio de sesión de Windows, portal cautivo, Teams/Zoom/M365 (por nombre) y lo que solo se ve descifrando HTTPS. Tampoco lleva LLDP/CDP.
  - Admite Ethernet, Wi-Fi (802.11 y radiotap), IP sin enlace, loopback y «any» de Linux (SLL). Otros tipos de captura se rechazan con un mensaje. Por terminal, sin tshark: `python -m app.cli anonymize captura.pcapng -o limpia.pcapng`. Solo en la versión instalada.
- **Línea de comandos para scripts y RMM**: `python -m app.cli analyze captura.pcapng` saca un resumen, `--markdown` el texto para el ticket y `--json` el resumen, la calidad de la captura y los avisos para un script (`--json --full` da el análisis completo, con consultas DNS, peticiones HTTP y la lista de paquetes: ojo si el RMM lo saca de la máquina). El código de salida sigue la convención de los plugins de monitorización: 0 nada que avisar, 1 el peor aviso es «aviso», 2 hay un crítico, 3 no se pudo analizar. La salida va en inglés; `--lang es` la da en español. También `--decode-as`, `--limit` y `-o fichero`. La captura se lee donde está y no se sube a ningún sitio. Con la instalación de `./start-local.sh`: `cd backend && ../.venv-local/bin/python -m app.cli analyze /ruta/captura.pcapng`.
- **Expedientes, línea base por cliente y línea de tiempo**: en «Expediente y línea base» se guarda el análisis en el expediente de un ticket (con notas y textos pegados, como un `debug flow` o un trozo de log) o como línea base de un cliente, la captura de cuando todo iba bien; después, «Comparar con la línea base» la usa como referencia sin volver a subirla. Todo se guarda en el navegador (IndexedDB), nunca en el servidor, y sin la lista de paquetes ni la sesión de investigación. En la pantalla de inicio, la pestaña «Expedientes» permite abrirlos, exportarlos a JSON e importarlos en otro equipo (el fichero importado se valida y recibe un id nuevo). «Línea de tiempo» pone en el mismo eje los avisos de la captura (al inicio de su conversación) y las líneas del log del firewall cargado; para las de Palo Alto, que no llevan zona horaria, se elige la del firewall. Las líneas a más de 5 minutos de la captura se cuentan pero no se dibujan.
- **Tres preguntas opcionales**: a quién le pasa, cuándo falló y dónde se capturó, antes de subir la captura o en el resumen del informe. Con la hora, la app dice si la captura incluye ese momento, enseña sus paquetes y, si no lo incluye, baja la confianza del veredicto. Las otras dos cambian por dónde empezar y cómo leer los tiempos. Las respuestas salen en «Texto para el ticket», no se guardan y no se envían a la IA.
- **Informe en pestañas**: Resumen (causa más probable, cifras y los tres primeros problemas), Problemas, Investigación IA, Tráfico, Paquetes y Herramientas; al comparar aparece también Comparación. «Atrás» del navegador vuelve a la pestaña anterior y al punto en que estabas. «Exportar» saca cualquier tabla o gráfica, esté o no a la vista.
- **Modo minimalista**, opcional: el interruptor «Completo / Minimalista» de arriba quita los recuadros, pliega las secciones secundarias en una línea y deja cada aviso en un renglón. No se pierde nada: al pulsar se despliega. La elección se recuerda en el navegador.
- **Veredicto, mapa y modo presentación**: arriba del todo, una frase con la causa más probable, un nivel de confianza y el botón «Ver la evidencia», que lleva al aviso en que se basa. La confianza baja si la captura es de calidad limitada, si el aviso no encaja con el síntoma elegido o si hay varios problemas distintos a la vez. Se calcula con reglas, sin IA. «Mapa de la captura» dibuja el equipo capturado, el puerto del switch (LLDP/CDP) y la pasarela si se ven, y los equipos con los que más habla, con el color del peor aviso de cada enlace (los internos cuelgan de la LAN y los externos de la pasarela). La gráfica de tráfico marca dónde cae cada aviso. «Modo presentación» deja solo el veredicto, las cifras, el mapa, la gráfica y los problemas en lenguaje llano, con letra más grande, para enseñarlo en una reunión; lo demás se oculta sin perderse. En el móvil todo cabe en el ancho de la pantalla.
- **Comparar con una captura de referencia**: con una captura analizada, el botón «Comparar con referencia» analiza otra (la de antes, o la de la sede que funciona) y muestra qué avisos son nuevos, cuáles empeoran, mejoran o se resuelven, cómo cambian las métricas clave (retransmisiones, RTT, DNS, HTTP, TLS, DHCP, tiempos de respuesta) y qué protocolos aparecen o desaparecen. Los avisos se agrupan por tipo y no por IP. La comparación se calcula en el navegador; no se guarda nada y la sesión de la captura de referencia se borra al recibir su análisis. La IA y el informe PDF aún no la incluyen.
- **Servicios en puertos no estándar («Decode As»)**: antes de subir la captura puedes indicar, por ejemplo, que el UDP 11812 es RADIUS o el TCP 8081 es HTTP. tshark lo analiza entonces como ese protocolo (`-d udp.port==11812,radius`) y salen sus avisos. Hasta 8 reglas, solo TCP/UDP con un puerto y un protocolo de una lista cerrada; el backend las vuelve a validar y no pasa a tshark nada escrito por el usuario tal cual. Se aplican al análisis, a la búsqueda de paquetes, a las herramientas de la IA y a la captura de referencia de la comparación. No disponible en la cola compartida de la beta alojada.
- **Descifrar HTTPS en local con el fichero de claves**: si el navegador (Chrome, Edge, Firefox) o curl se abrió con la variable `SSLKEYLOGFILE`, ese fichero se puede subir junto con la captura. El backend se queda solo con las líneas de claves válidas (máximo 5 MB) y las mete en la captura con `editcap --inject-secrets`, que viene con tshark. Así el análisis, la búsqueda de paquetes y las herramientas de la IA ven las peticiones y los errores HTTP de dentro de HTTPS. Las claves no se guardan aparte: van dentro de la captura, cifrada mientras dura la sesión, y se borran con ella. Sin «permitir contenido», la IA ve de ese tráfico lo mismo que de HTTP sin cifrar. «Propiedades de la captura» dice cuántas conexiones se pudieron descifrar. No disponible en la cola compartida de la beta alojada.
- **Qué falló a la vez**: en Tráfico, un mapa con los tipos de aviso en filas y el tiempo en columnas. Cuanto más oscuro un cuadro, más paquetes de ese aviso hay en ese tramo (respecto al máximo de su fila). Una frase dice en qué tramo coinciden más tipos y al pulsar un cuadro se abren sus paquetes. Se cuentan los paquetes del filtro que lleva cada aviso, que a veces es la conversación entera. La captura se divide en `PROOF_TIME_SLOTS` (30) tramos; no sale si todo cae en uno solo.
- **En qué se fue el tiempo de cada conexión**: en Tráfico, una barra por conexión TCP con sus tramos (búsqueda DNS, conexión, cifrado TLS, espera del servidor y recepción), de la más lenta a la más rápida, como la vista de red del navegador pero sacada de la captura. Una frase dice cuál es la más lenta y en qué se fue el tiempo. Vale para tráfico cifrado porque solo usa la hora de los paquetes. Las esperas de varias peticiones van sumadas, los ratos en que el equipo no pedía nada no se cuentan y con HTTP/2 el reparto es aproximado. Solo salen las conexiones cuyo comienzo está en la captura, hasta `MAX_WATERFALL_ROWS` (40).
- **Gráfica TCP por conversación**: en el detalle de una conversación TCP, «Ver gráfica TCP» calcula sobre la captura entera el caudal en cada sentido y los bytes en vuelo frente a la ventana que anuncia el receptor, como las gráficas TCP de Wireshark. Debajo de la gráfica dice qué frena la transferencia: la red (más del 2 % de retransmisiones), el receptor (la ventana se llena en al menos el 30 % del tiempo con datos, o se anuncia a cero) o el emisor (no llena la ventana). Los umbrales están en `TCPGRAPH_*`. Si la captura empieza con la conexión ya abierta, avisa de que la ventana puede verse más pequeña de lo que es. Solo con la sesión de investigación activa; no en la demo.
- **Cómo fue cada conversación con problemas** (`analysis/digest.py`): la IA recibe, de hasta `MAX_DIGESTS` (12) conversaciones TCP que aparecen en los avisos, cómo acabó el handshake, qué lado reenvió datos, la respuesta más lenta, el silencio más largo y quién cerró, con los números de paquete. Sale de las cabeceras TCP, nunca del contenido. A cambio, las filas de conversaciones ya no llevan los contadores a cero, así que el envío pesa casi lo mismo.
- **¿Qué ve la IA?**: en el panel de investigación, un desplegable explica en palabras llanas qué ve la IA siempre, qué no ve sin «permitir contenido» y qué se tapa aun con él. Debajo muestra la lista exacta de campos que aplica el servidor, que se lee de `GET /ai/visibility` y por tanto no puede desfasarse del código (`agent/fields.py` y `agent/masking.py`).
- Drill-down: clic en un issue con conversación asociada o en un top talker abre el detalle de la conversación TCP (bytes por sentido, retransmisiones, MSS, RTT de handshake, eventos window 0 e issues relacionados), con un **diagrama de flujo** (ladder diagram estilo Wireshark) del intercambio de paquetes entre los dos extremos.
- Las marcas de evidencia del informe (`[[pkt: N]]`, `[[filter: …]]`) se muestran como botones: «Ver paquetes» aplica el filtro en la lista local y un número de paquete salta a su fila; si el filtro usa campos que la lista no conoce, se ofrece solo copiarlo para Wireshark.
- **Cobertura OSI explícita**: plegada en la pestaña «Herramientas», una matriz explica las señales detectables y las limitaciones de cada capa, incluida la imposibilidad de inferir estado físico de capa 1 únicamente desde un pcap.
- Aviso visible cuando un límite de memoria recorta secciones del análisis.
- **Modo claro/oscuro e idioma (ES/EN)** con toggles en la barra de configuración (arriba a la derecha); la app abre en inglés y la preferencia se guarda en el navegador. En inglés, el diagnóstico y las consultas de IA también responden en inglés. Los problemas autodetectados, los errores del servidor y el informe PDF salen en el idioma de la interfaz.
- **Recuperación de errores de UI**: un error inesperado de render muestra un aviso recargable en vez de dejar la página en blanco.

### Capa IA (Fase 3)

La interfaz usa la investigación interactiva (sección siguiente). Siguen disponibles dos endpoints más simples que envían a la Anthropic API **solo el resumen JSON del análisis** (recortado a un máximo de issues/conversaciones), **nunca la captura**. El resumen sí puede incluir IPs, nombres de host, DNS y el nombre del archivo. No actives la IA externa sin autorización para compartir esos metadatos; la captura puede contener información sensible.

- `POST /diagnose` — diagnóstico narrativo: *qué está pasando, causa probable y siguiente paso recomendado* (ya no se usa desde la interfaz; lo sustituye la investigación).
- `POST /query` — traduce una pregunta en lenguaje natural ("conexiones fallidas hacia el servidor de correo") a un **display filter de Wireshark**, con explicación y la lista de conversaciones/issues relacionadas que existen en los datos analizados. Tampoco se usa desde la interfaz desde la 1.3.0; se mantiene para integraciones.

**Configurar la capa IA** — dos opciones:

1. **IA real**: copia `backend/.env.example` a `backend/.env`, pega tu clave en `ANTHROPIC_API_KEY` y reinicia el backend (el `.env` se carga automáticamente y está en `.gitignore`). Con Docker Compose basta un `.env` en la raíz del proyecto con la misma variable.
2. **Modo demo** (`LLM_DEMO=1` en el `.env`): respuestas simuladas generadas desde el propio análisis, sin llamar a la API — sin coste ni credenciales. El diagnóstico y las explicaciones se marcan como "(modo demo)".

Sin credenciales ni modo demo, `GET /health` lo indica (`ai.available: false`) y los endpoints devuelven `503` con instrucciones; el resto de la aplicación funciona con normalidad. Variables: `LLM_MODEL` (por defecto `claude-opus-5-5`), `LLM_MAX_TOKENS` (4096), `LLM_TIMEOUT_S` (120), `LLM_DEMO`. Los strings procedentes de la captura se tratan como datos no confiables también en los prompts.

### Investigación con IA (sesiones)

Tras analizar una captura, el backend la conserva **cifrada en disco local** durante
`SESSION_TTL_MINUTES` (60) de inactividad para que la IA pueda investigarla de verdad: en
vez de leer un resumen, el modelo dispone de seis herramientas que el backend ejecuta sobre
el pcap con tshark (`capture_overview`, `filter_packets` con filtros reales de Wireshark,
`stream_detail` con RTT/huecos/retransmisiones por flujo, `statistics` sobre `tshark -z`,
`follow_stream` y `protocol_reference`). Al abrir la captura la IA hace una investigación
automática y entrega un informe con evidencia (`[[pkt: N]]`, `[[filter: …]]`); después se
pueden hacer preguntas de seguimiento por `POST /sessions/{id}/chat` (SSE).

- **Filtros sobre toda la captura**: `POST /sessions/{id}/packets` con
  `{"filter": "<display filter>", "limit": 1000, "offset": 0}` aplica un filtro real de
  Wireshark con tshark a la captura conservada y devuelve filas con la misma forma que
  `packet_list`. La lista del análisis solo contiene los primeros `PACKET_LIST_MAX` (1000)
  paquetes; con esto la interfaz abre la evidencia de cualquier paquete («Buscar en toda la
  captura», Intro en el filtro y los botones «Ver paquetes»). Solo cabeceras y metadatos.
  Límites: `PACKET_QUERY_WORKERS` (2) búsquedas simultáneas (429), `PACKET_QUERY_TIMEOUT_S`
  (60, 504), filtro validado por tshark (422).
- La clave de cifrado vive solo en memoria: al reiniciar, los archivos huérfanos quedan
  ilegibles y se borran. `DELETE /sessions/{id}` borra la captura al momento; también lo hace
  «Analizar otra captura» en la interfaz.
- **Contenido de los paquetes**: por defecto la IA solo ve cabeceras y metadatos. El
  interruptor por sesión (`PATCH /sessions/{id}` con `content_allowed: true`) habilita
  `follow_stream` y los campos de payload, con credenciales enmascaradas. Lo que devuelven las
  herramientas viaja a la API de Anthropic; el pcap nunca.
- **Pruebas comprobadas**: al terminar cada respuesta, el backend ejecuta sobre la captura los
  paquetes y filtros que la IA cita (también las ausencias, `[[none: filtro]]`) y marca los que
  no se cumplen. El resultado lo calcula la aplicación (`app/agent/verify.py`) y habla solo de
  las citas: confirma que la prueba existe, no que la conclusión sea correcta. No gasta tokens. Límites:
  `AGENT_CHECK_TIMEOUT_S` (45) y `AGENT_CHECK_MAX_MARKS` (60).
- **Topes duros**: `AGENT_MAX_TOOL_CALLS` (25) y `AGENT_MAX_MODEL_CALLS` (20) por pregunta,
  `AGENT_TASK_BUDGET_TOKENS` (60 000) por pregunta, `SESSION_MAX_TOKENS` (2 M) por sesión,
  `LLM_MAX_EUR_PER_DAY` (2 €) y `LLM_MAX_EUR_PER_DAY_GLOBAL` (10 €) de gasto estimado al día por token y en total (con `EUR_PER_USD`, 0,92, y la tabla de precios de `app/pricing.py`; la pregunta que cruza el tope cierra su respuesta sin más herramientas y la siguiente se rechaza), `LLM_MAX_CALLS_PER_DAY` / `_GLOBAL` (cuentan preguntas; 0 = sin tope, por defecto), `AGENT_WORKERS` (2) investigaciones
  simultáneas, `TOOL_TIMEOUT_S` (30) y `TOOL_MAX_ROWS` (200) por herramienta. Otras:
  `SESSIONS_ENABLED`, `SESSION_DIR`, `MAX_SESSIONS` (20), `MAX_SESSION_BYTES` (2 GiB),
  `TOOL_MAX_OUTPUT_BYTES`, `AGENT_EFFORT` (`high`), `AGENT_COMPACT_TOKENS`.
- En modo cola compartida (Supabase) el análisis corre en otro proceso y **no** se crean
  sesiones (`session: null`); la investigación interactiva es una función del self-hosted.
- Sin clave (`LLM_DEMO=1`) el informe inicial es texto determinista con la evidencia de los
  detectores y el chat indica cómo activar la IA.
- Coste: lo paga la clave del propietario. Estimación con `claude-opus-5-5` (4 $/M entrada,
  20 $/M salida, caché 0,20 $/M): investigación inicial hasta cerca de 1 €, pregunta de seguimiento
  0,10-0,50 €. Pendiente de confirmar con mediciones reales; el evento `usage` del chat
  devuelve los tokens exactos de cada pregunta.

### Modo MCP: desde el asistente IA del técnico

`python -m app.mcp_server` arranca PcapAnalyzer como servidor MCP local (stdio), para
usar los detectores desde Claude Desktop, Claude Code u otro cliente MCP sin subir la
captura: el servidor la lee del disco donde está. Expone `analyze_capture` (devuelve
un `capture_id`, el resumen, la calidad de la captura y los avisos), las seis
herramientas de la investigación con IA y `tcp_stream_graph`. El contenido de los
paquetes queda oculto con las mismas reglas que en la web; solo se ve si se arranca
con `--allow-content`, que pone la persona en la configuración de su cliente y no el
modelo. `--root` limita las carpetas legibles. Necesita Python 3.10+ y
`requirements-mcp.txt`. Instalación y configuración en [docs/mcp.md](docs/mcp.md).

### Informe PDF y capturas grandes (Fase 4)

- `POST /report` — genera un **informe PDF** en el idioma de la interfaz (ES/EN) (resumen, problemas con severidad, diagnóstico IA si se generó, protocolos, top talkers, conversaciones, túneles) listo para entregar a un cliente. Cada problema lleva el filtro de Wireshark que lo muestra y las tramas que salen con él, y la cabecera, el SHA-256 de la captura tal como se subió: quien reciba el informe puede comprobarlo con su copia. En la UI: botón "⇩ Exportar informe" de la cabecera.
- `POST /analyze/async` + `GET /jobs/{id}` — análisis en segundo plano para capturas grandes; la UI lo usa automáticamente para archivos de más de 20 MB. En modo `token`, se ejecuta en un pool local; en modo Supabase, el estado y el worker se comparten mediante Postgres/Storage.

### Autenticación, cuotas y límites (modo `token`)

En modo Supabase, la UI usa Supabase Auth y la API verifica los JWT contra las claves públicas del proyecto. La membresía activa determina el tenant; se usa una cuota deslizante compartida y los trabajos se consultan por tenant. La clave service-role nunca se envía al navegador. Los detalles de despliegue están en «Modo SaaS multi-tenant con Supabase».

Todos los endpoints excepto `GET /health`, `GET /ai/visibility` y `POST /login/exchange` requieren `Authorization: Bearer <token>`. Configura `API_TOKENS` con uno o varios tokens de alta entropía separados por comas; no los guardes en el repositorio. La interfaz los envía en las peticiones y los conserva únicamente en `sessionStorage` de la pestaña. `POST /login/exchange` cambia por el token un código de un solo uso que caduca a los `LOGIN_LINK_TTL_S` segundos (300); lo crea `python -m app.login_link`, que es lo que usan los scripts de arranque para no poner el token en la dirección. Los trabajos asíncronos solo son visibles para el token que los creó.

Cuotas predeterminadas por token: 30 solicitudes/minuto para operaciones de análisis, IA e informes (las consultas de estado del trabajo no consumen esa cuota) y hasta 2 análisis concurrentes. La cola global admite hasta 4 trabajos en espera, con hasta 1 GiB combinado de capturas pendientes, y rechaza nuevas solicitudes con `429` cuando se llena. Se conservan como máximo 20 resultados asíncronos (`MAX_RETAINED_JOBS`). `MAX_UPLOAD_MB` limita la subida comprimida y `MAX_DECOMPRESSED_MB` limita el tamaño expandido de archivos gzip y zstd.

El motor aplica límites por sección (`MAX_CONVERSATIONS`, `MAX_TRACKED_TALKERS`, `MAX_TIME_SERIES_BUCKETS`, `MAX_DNS_TRANSACTIONS`, `MAX_HTTP_REQUESTS`, `MAX_TLS_SESSIONS`, `MAX_TLS_ALERTS`, `MAX_FRAGMENT_GROUPS`, `MAX_DHCP_TRANSACTIONS`, `MAX_ARP_CLAIMS`, `MAX_ARP_STORM_SENDERS`, `MAX_ARP_STORM_TARGETS` y `MAX_ISSUES`). El filtro de comprobación se calcula para los primeros `PROOF_MAX_ISSUES` problemas (100, los más graves primero) con una pasada más de `tshark`; con `0` se desactiva. Si alcanza uno, `meta.truncated_sections` lo identifica y el dashboard avisa que esos resultados son parciales. Estos topes de memoria siguen configurados por proceso; Supabase comparte identidad, cuotas de API, acceso a trabajos, almacenamiento temporal y cola de análisis entre réplicas.

## Uso

```bash
curl -s -H "Authorization: Bearer $API_TOKENS" \
  -F "file=@captura.pcap" http://127.0.0.1:8000/analyze | jq .
```

### Respuesta (resumen del esquema)

```jsonc
{
  "file":     { "name": "captura.pcap", "size_bytes": 1570 },
  "summary":  { "packets": 20, "bytes": 1570, "duration_seconds": 5.0,
                "conversations": 6, "avg_packets_per_second": 4.0, ... },
  "protocols": [ { "protocol": "tcp", "packets": 12, "bytes": 900,
                   "packet_pct": 60.0, "bytes_pct": 57.3 }, ... ],
  "time_series": [ { "t": 0, "packets": 8, "bytes": 830, "retransmissions": 2 }, ... ],
  "conversations": {
    "tcp": [ { "stream_id": 0, "src": "10.0.0.1", "src_port": 34567,
               "dst": "10.0.0.2", "dst_port": 80, "packets": 8, "bytes": 830,
               "retransmissions": 2, "retransmission_pct": 25.0,
               "zero_window_events": 1, ... } ],
    "udp": [ ... ],
    "top_talkers": [ { "address": "10.0.0.1", "bytes_sent": 1006,
                       "bytes_received": 480, "bytes_total": 1486, ... } ]
  },
  "tunnels": [ { "type": "esp", "peer_a": "10.0.0.1", "peer_b": "10.0.0.6",
                 "packets": 4, "packets_a_to_b": 4, "packets_b_to_a": 0,
                 "bytes": 328, "bytes_a_to_b": 328, "bytes_b_to_a": 0,
                 "duration_s": 3.0, "max_idle_s": 1.0, "handshakes": 0 } ],
  "issues": [
    { "id": "tcp-syn-rst-1", "type": "tcp_syn_rst", "severity": "critical",
      "title": "SYN respondido con RST inmediato",
      "detail": "...", "conversation": "10.0.0.1:34568 <-> 10.0.0.3:8443",
      "evidence": { "syn_to_rst_ms": 5.0, "dst_port": 8443 } }
  ],
  "meta": { "engine_version": "1.5.1", "tshark_version": "TShark ... 4.6.6",
            "analysis_duration_ms": 150 }
}
```

`time_series` es dispersa (solo segundos con tráfico); `t` es el offset en segundos desde el inicio de la captura. Las conversaciones TCP incluyen además `mss_client`, `mss_server` y `handshake_rtt_ms`. `tunnels` identifica pasivamente tráfico VPN/túnel: ESP, IKE/ISAKMP, WireGuard, OpenVPN, GRE, L2TP y Teredo, con bytes por sentido, duración, el mayor tiempo sin tráfico y los handshakes completados (inicio de IKE, WireGuard y OpenVPN).

### Detectores (`issues`)

| Tipo | Detección | Severidad |
|---|---|---|
| `tcp_syn_rst` | SYN respondido con RST sin SYN-ACK en < 1 s → firewall / puerto cerrado | `critical` |
| `tcp_syn_unanswered` | SYN sin SYN-ACK ni RST: ≥ `SYN_UNANSWERED_MIN_SYNS` (2) intentos o la captura sigue ≥ `SYN_UNANSWERED_MIN_WAIT_S` (3 s) después. Agrupado por destino y puerto; firewall que descarta en silencio o equipo apagado. Excluye orígenes que hacen barrido de puertos | `warning` |
| `tcp_synack_rst` | El cliente responde con RST al SYN-ACK en ≤ `SYNACK_RST_MAX_DELAY_S` (1 s): timeout de conexión de la aplicación más corto que el RTT, o camino asimétrico (NAT/firewall) que no reconoce la respuesta | `warning` |
| `tcp_retransmissions` | % de retransmisiones por conversación (`tcp.analysis.retransmission` + fast/spurious) | `critical` > 2 %, `warning` > 1 % |
| `dns_unanswered` | No se observó respuesta DNS dentro del intervalo capturado; puede ser un límite de captura | `warning` |
| `dns_slow` | Respuesta DNS con latencia > 500 ms | `warning` |
| `tcp_zero_window` | ≥ 3 anuncios de ventana TCP 0; evidencia de presión de recepción, no prueba por sí sola saturación sostenida | `warning` |
| `tls_handshake_failure` | Alerta TLS `handshake_failure` (código 40) | `warning` |
| `tls_alert` | Otras alertas TLS fatales (bad_certificate, unknown_ca, …) | `warning` |
| `ip_duplicate` | Una IP aparece como origen ARP desde ≥ 2 MACs; también puede ser proxy ARP o segmentos distintos | `warning` |
| `arp_storm` | ≥ `ARP_STORM_RATE_PER_S` (20) peticiones ARP por segundo durante ≥ `ARP_STORM_MIN_SECONDS` (3) segundos; indica quién pregunta y cuántas direcciones distintas | `warning` |
| `port_scan` | Un origen prueba ≥ `SCAN_MIN_PORTS` (20) puertos de un equipo o un puerto en ≥ `SCAN_MIN_HOSTS` (20) equipos y como mucho el `SCAN_MAX_ANSWERED_PCT` (50 %) responde con SYN-ACK | `warning` |
| `cleartext_credentials` | Inicio de sesión sin cifrar (FTP `PASS`, POP3 `PASS`, IMAP `LOGIN`, SMTP `AUTH`, HTTP Basic). Solo informa del protocolo, el servidor y el número de logins: nunca guarda ni muestra usuario o contraseña | `warning` |
| `disguised_executable_download` | Descarga HTTP en claro cuyo contenido empieza por `MZ` (ejecutable de Windows) mientras la URL (`.pdf`, `.jpg`, `.zip`…) o el `Content-Type` dicen otra cosa. tshark comprueba los primeros bytes con un filtro; el archivo no se guarda ni se envía a la IA. Ignora cuerpos de menos de `DISGUISED_EXE_MIN_BYTES` (64) bytes | `critical` |
| `insecure_protocol` | Telnet, SMBv1 sobre TCP o SNMP v1/v2c en uso (los anuncios NetBIOS por UDP 138 no cuentan) | `warning` |
| `arp_spoofing` | Una MAC reclama ≥ `ARP_SPOOF_MIN_IPS` (2) IPs y otra MAC también reclama alguna de ellas (envenenamiento ARP; también puede ser VRRP/HSRP) | `critical` |
| `ip_fragment_overlap` | Fragmentos IP que se solapan con datos distintos (`ip.fragment.overlap.conflict`): teardrop, evasión de IDS o pila rota | `critical` |
| `ike_no_response` | ≥ 2 mensajes IKE sin respuesta observada; una captura parcial o asimétrica puede ocultarla | `warning` |
| `ike_handshake_incomplete` | IKE bidireccional pero sin tráfico ESP posterior entre esos peers | `warning` |
| `esp_one_way` | ESP en un solo sentido (≥ `ESP_ONE_WAY_MIN`, 3 paquetes) → túnel roto | `warning` |
| `tunnel_one_way` | WireGuard, OpenVPN, GRE, L2TP o Teredo en un solo sentido (≥ 3 paquetes) | `warning` |
| `tunnel_handshake_no_response` | ≥ `TUNNEL_HANDSHAKE_NO_RESPONSE_MIN` (2) inicios de handshake WireGuard/OpenVPN sin respuesta: puerto filtrado, peer caído o clave desconocida | `warning` |
| `tunnel_renegotiation` | ≥ `TUNNEL_RENEGOTIATION_MIN` (4) handshakes completados en un túnel, uno cada menos de `TUNNEL_RENEGOTIATION_MAX_INTERVAL_S` (60 s) de media: el túnel se cae y vuelve | `warning` |
| `ip_fragments_incomplete` | Se vio fragmento inicial sin fragmento final; alerta de visibilidad incompleta, no prueba pérdida | `warning` |
| `ip_fragmentation_high` | > 5 % de los paquetes son fragmentos IP | `warning` |
| `icmp_frag_needed` | ICMP Fragmentation Needed / ICMPv6 Packet Too Big (MTU del camino). Si cita un paquete ESP o NAT-T, indica que el túnel IPsec no cabe en el camino | `warning` |
| `pmtud_blackhole` | ≥ 3 retransmisiones de segmentos tamaño-MSS sin ningún ICMP frag-needed sobre ese mismo flujo → PMTUD roto | `warning` |
| `ipsec_outer_fragmentation` | Paquetes ESP o NAT-T (UDP 4500) fragmentados después de cifrar entre dos gateways; muestra el tamaño del primer fragmento | `info` (uno, completo) / `warning` (≥ 3 o con fragmento perdido) |
| `tunnel_mtu_inferred` | MTU del túnel (IPsec, GRE, WireGuard) = MTU del camino entre los gateways (ICMP Fragmentation Needed sobre el túnel o primer fragmento de sus paquetes) menos el encapsulado (medido si se ve la cabecera interior, si no estimado: ESP `TUNNEL_OVERHEAD_ESP` 73, +8 con NAT-T, GRE 24, WireGuard 60). Da el MTU y el MSS a configurar. Solo si la captura muestra el MTU del camino | `info` |
| `mss_not_clamped` | TCP dentro de un túnel visible (GRE, ESP descifrado) con un MSS que no cabe en el MTU del túnel (MSS + 40 > MTU del túnel). Sin ICMP ni fragmentos se supone un camino de `TUNNEL_PATH_MTU_DEFAULT` (1500) | `info` (camino supuesto) / `warning` (camino medido o retransmisiones de tamaño máximo) |
| `df_exceeds_tunnel_mtu` | Paquetes del túnel con DF (cabecera exterior o interior) más grandes que el MTU del camino: el salto con el MTU menor los descarta. Indica si se siguieron enviando después del ICMP | `info` / `warning` (≥ `TUNNEL_DF_MIN`, 3, o después del ICMP) |
| `mss_low` | MSS negociado < 1300 bytes (overhead de túnel/VPN en el camino) | `info` |
| `tcp_slow_handshake` | SYN → SYN-ACK > 500 ms (latencia alta o servidor saturado) | `warning` |
| `dns_servfail` | Respuestas SERVFAIL de un servidor DNS | `warning` |
| `dns_nxdomain` | Ráfaga de ≥ 3 NXDOMAIN hacia un mismo cliente (sufijo mal configurado / DGA) | `warning` |
| `tcp_dup_acks` | ≥ 5 ACK duplicados en una conversación (`tcp.analysis.duplicate_ack`); señal de pérdida o reordenamiento | `warning` |
| `tcp_out_of_order` | ≥ 5 segmentos fuera de orden; `warning` si ≥ 5 % de los paquetes (balanceo asimétrico / multipath) | `info` / `warning` |
| `tcp_lost_segments` | «Previous segment not captured»; `warning` si hay ACK duplicados o retransmisiones (pérdida confirmada), `info` si puede ser límite de la captura (también cuando el otro lado confirma los datos que faltan: los descartó el equipo que capturaba) | `info` / `warning` |
| `tcp_window_full` | ≥ 3 veces el emisor llenó la ventana del receptor (`tcp.analysis.window_full`) | `warning` |
| `tcp_resets` | RST **después** de un handshake completo, agregados (no cuenta el RST del cliente al SYN-ACK, que es `tcp_synack_rst`); `warning` si afecta a ≥ 10 conversaciones | `info` / `warning` |
| `tcp_idle_cut` | Conversación en silencio ≥ `IDLE_CUT_MIN_S` (60 s) que, al volver a usarse, recibe un RST en `IDLE_CUT_RESET_WINDOW_S` (5 s) o ninguna respuesta a `IDLE_CUT_MIN_UNANSWERED` (3) envíos: sesión borrada por un firewall o NAT. Un extremo que cierra por su cuenta no cuenta | `warning` |
| `tcp_slow_response` | Servicio TCP (cifrado o no) con ≥ `TURN_MIN_SLOW` (3) respuestas y ≥ 30 % que tardan ≥ `TURN_SLOW_S` (1 s) en empezar, descontada la ida y vuelta. No cuenta HTTP en claro (tiene su aviso), protocolos interactivos, esperas de más de 20 s ni conversaciones en las que los dos lados hablan sin turnos | `warning` |
| `tcp_no_window_scaling` | Falta window scaling en el SYN o el SYN-ACK de una conversación con ≥ `TCPOPT_MIN_BYTES` (500 KB) y un techo de 64 KB por ida y vuelta por debajo de `TCPOPT_CEILING_MBPS` (20 Mbit/s) | `warning` |
| `tcp_no_sack` | Conversaciones sin SACK con ≥ `TCPOPT_SACK_MIN_RETRANS` (5) retransmisiones, en un solo aviso | `info` |
| `tcp_delayed_ack_stalls` | ≥ `DELACK_MIN_STALLS` (5) veces un trozo pequeño espera un ACK retardado (> `DELACK_MIN_S`, 100 ms, sobre la ida y vuelta) y el siguiente sale justo después (Nagle) | `warning` |
| `periodic_outage` | Toda la captura en silencio ≥ `OUTAGE_MIN_S` (2 s) al menos `OUTAGE_MIN_COUNT` (3) veces y a intervalos regulares, con el resto del tiempo ocupado y ≥ 2 conversaciones abiertas a ambos lados | `warning` |
| `icmp_unreachable` | ICMP/ICMPv6 destino inalcanzable por reportador y código (puerto, host, red, prohibido por administración) | `warning` |
| `icmp_ttl_exceeded` | ≥ 5 «TTL exceeded» (bucle de enrutamiento) o reensamblado agotado | `warning` |
| `routing_loop` | El mismo paquete pasa ≥ `ROUTING_LOOP_MIN_COPIES` (3) veces por el punto de captura en `ROUTING_LOOP_WINDOW_S` (2 s), cada vez con el TTL más bajo: el tráfico da vueltas entre routers. Dos copias con TTL n y n-1 (router que captura en dos interfaces) no cuentan | `warning`; `critical` con ≥ `ROUTING_LOOP_CRIT_PACKETS` (20) paquetes en bucle |
| `stp_topology_change` | BPDU de notificación (TCN) o con el indicador Topology Change, agrupados en cambios separados por `STP_TC_EPISODE_GAP_S` (40 s), con el puente que los anuncia | `info`; `warning` desde `STP_TC_WARN_EPISODES` (3) cambios |
| `fhrp_active_change` | El router activo de un grupo HSRP (v1 y v2) o el maestro de un VRRP cambia durante la captura, con el orden de routers, la IP virtual y los mensajes coup/resign o prioridad 0 | `info`; `warning` desde `FHRP_FLAP_MIN_CHANGES` (3) cambios (dos routers activos a la vez o uno que reinicia) |
| `ospf_topology_change` | Adyacencias OSPF que se forman durante la captura (Database Description) y ≥ `OSPF_LSU_MIN` (5) LS Update, por router | `info`; `warning` si la adyacencia de un router se forma ≥ `OSPF_FLAP_MIN_ADJACENCIES` (2) veces (MTU distinto, errores en el enlace) |
| `http_server_errors` | Respuestas HTTP 5xx por servidor; `critical` si son ≥ 50 % de ≥ 5 respuestas | `warning` / `critical` |
| `http_client_errors` | ≥ 5 respuestas HTTP 4xx por servidor (401 y 407 no cuentan: son el reto de autenticación) | `info` / `warning` |
| `http_slow` | Respuestas HTTP que tardan > 1 s desde la petición (`http.time`) | `warning` |
| `dhcp_nak` | El servidor DHCP rechaza la petición (NAK) | `warning` |
| `dhcp_declined` | El cliente rechaza la IP ofrecida (DECLINE): dirección ya en uso | `warning` |
| `dhcp_no_response` | DISCOVER o REQUEST sin OFFER, ACK ni NAK | `warning` |
| `dhcp_rogue_server` | Dos o más servidores DHCP responden (OFFER o ACK) en el mismo segmento, con IP, MAC y clientes de cada uno; puede ser un ámbito dividido o failover legítimo | `warning` |
| `ipv6_rogue_ra` | Dos o más routers IPv6 envían Router Advertisement; `warning` si más de uno se anuncia como router por defecto (falta RA Guard) | `info` / `warning` |
| `radius_access_reject` | Access-Reject por servidor RADIUS, con usuarios distintos afectados (solo el número) y método EAP; `critical` si son ≥ 50 % de ≥ 5 respuestas finales | `warning` / `critical` |
| `radius_no_response` | Peticiones RADIUS sin respuesta por servidor y puerto (≥ 2 envíos contando reintentos); avisa si los Access-Request no llevan Message-Authenticator (Blast-RADIUS) | `warning` |
| `radius_slow` | Respuestas RADIUS > 1 s o que necesitaron un reintento del NAS | `warning` |
| `radius_coa_nak` | El NAS responde CoA-NAK o Disconnect-NAK, con su Error-Cause | `warning` |
| `eap_method_rejected` | El cliente responde Legacy Nak: no acepta el método EAP propuesto y pide otro | `warning` |
| `eap_failure` | EAP-Failure en el puerto (EAPOL), por equipo y método | `warning` |
| `eapol_supplicant_silent` | El switch pide la identidad ≥ 3 veces y el equipo no contesta (sin suplicante: MAB) | `info` |
| `eapol_start_unanswered` | EAPOL-Start repetido que nadie contesta (802.1X no activo en el puerto) | `warning` |
| `windows_logon_failure` | Inicios de sesión de Windows rechazados por servidor, con el motivo que da el propio servidor: Kerberos (KRB-ERROR 6, 12, 18, 23, 24), SMB2 SESSION_SETUP (NTSTATUS de cuenta bloqueada, deshabilitada, caducada, contraseña incorrecta…) y LDAP bind (49 con el subcódigo de AD: 525, 52e, 532, 533, 701, 773, 775). Contraseña incorrecta o usuario inexistente desde `WINAUTH_FAILURE_MIN` (3); cuenta bloqueada, deshabilitada o caducada desde la primera. Los usuarios se cuentan, nunca se muestran | `warning`; `critical` con ≥ `WINAUTH_CRIT_USERS` (10) usuarios distintos (password spraying o servicio caído) |
| `windows_auth_misconfig` | Errores de configuración en la respuesta del servidor: reloj desfasado (Kerberos 37, SMB2), cifrado no admitido (Kerberos 14, RC4/AES), ticket que el servicio no descifra (41), SPN desconocido (7, desde `WINAUTH_SPN_MIN`, 3) y LDAP que exige firma (resultCode 8/13) | `warning`; `info` si solo es SPN desconocido |
| `sip_call_failures` | Llamadas SIP cuya última respuesta final al INVITE es un error (403, 404, 480, 484, 488, 5xx…), por servidor y código, con el motivo habitual de cada código. No cuentan 486 (ocupado), 487 (cancelada por quien llama), 600/603 (rechazada) ni el desafío 401/407 previo a la llamada buena. Nunca se guardan números, usuarios ni Call-ID | `warning`; `critical` desde `SIP_FAIL_CRIT_MIN` (5) llamadas y `SIP_FAIL_CRIT_PCT` (50 %) |
| `sip_no_response` | INVITE sin ninguna respuesta, ni 100 Trying: reenviado o sin contestar en `SIP_NO_RESPONSE_S` (4 s) antes del final de la captura | `warning` |
| `sip_register_failure` | REGISTER rechazado (403, 404…; el 401/407 de autenticación no cuenta), por registrador y código, con los teléfonos afectados | `warning` |
| `rtp_one_way` | Audio en un solo sentido: un flujo RTP de al menos `RTP_MIN_PACKETS` (50) paquetes sin ningún flujo de vuelta entre las mismas IP que coincida en el tiempo. Indica si hay NAT de por medio (IP privada frente a pública) | `warning` |
| `rtp_quality` | Flujo RTP con pérdida desde `RTP_LOSS_WARN_PCT` (1 %) o jitter medio desde `RTP_JITTER_WARN_MS` (30 ms), según el análisis de flujos RTP de Wireshark (`-z rtp,streams`, segunda pasada solo si hay RTP). tshark solo reconoce el RTP si ve el SIP/SDP que montó la llamada: no con SIP sobre TLS ni con la captura empezada a mitad de llamada. Umbrales provisionales | `warning`; `critical` desde `RTP_LOSS_CRIT_PCT` (5 %) de pérdida |
| `wifi_retries` | Solo capturas Wi-Fi en modo monitor (radiotap). Por emisor, porcentaje de tramas de datos con el bit Retry desde `WIFI_RETRY_WARN_PCT` (10 %), con al menos `WIFI_MIN_DATA_FRAMES` (100) tramas | `warning`; `critical` desde `WIFI_RETRY_CRIT_PCT` (25 %) |
| `wifi_weak_signal` | Señal media por emisor, medida por el adaptador que captura, por debajo de `WIFI_SIGNAL_WARN_DBM` (-70 dBm) | `warning`; `critical` bajo `WIFI_SIGNAL_CRIT_DBM` (-80 dBm) |
| `wifi_disconnects` | Desautenticaciones y desasociaciones por emisor y código de motivo (IEEE 802.11, tabla 9-49); el cliente que se va (3, 8) no cuenta | `info`; `warning` desde `WIFI_DISCONNECT_WARN` (5) o con motivos de clave o 802.1X (14, 15, 16, 23) |
| `wifi_join_refused` | Respuestas de autenticación o asociación con estado de error (AP lleno, velocidades, PMKID…), por punto de acceso | `warning` |
| `wifi_deauth_flood` | Un emisor con `WIFI_DEAUTH_FLOOD_PER_S` (20) o más desautenticaciones en un segundo: ataque de desautenticación o WIPS conteniendo un AP | `critical` |
| `wifi_handshake_failure` | 4-way handshake (WPA2/WPA3) que no pasa del mensaje 2: el AP vuelve a empezar en vez de mandar el mensaje 3, casi siempre por una contraseña incorrecta. Por AP y cliente, desde `WIFI_HANDSHAKE_FAIL_MIN` (2) intentos. Solo se leen los bits de Key Information, nunca los nonces ni el MIC. Un cliente que no contesta al mensaje 1 sale como `info` | `warning`; `info` si al final completó alguno |
| `wifi_slow_roaming` | Roaming por cliente: desde la petición de reasociación (o la autenticación 802.11r previa) hasta que puede mandar datos (fin del handshake, respuesta con 802.11r o primer dato en red abierta). Avisa desde `WIFI_ROAM_SLOW_MS` (150 ms) e indica si repitió el 802.1X completo con el RADIUS | `warning`; `critical` desde `WIFI_ROAM_CRIT_MS` (1000 ms) |
| `wifi_low_data_rate` | Emisor cuya velocidad mediana en tramas de datos (radiotap) es menor que `WIFI_LOW_RATE_MBPS` (12 Mbit/s), con al menos `WIFI_MIN_DATA_FRAMES` tramas: ocupa el aire y frena el canal | `warning` |
| `wifi_channel_busy` | Ocupación del canal que el propio AP anuncia en sus balizas (elemento QBSS Load) desde `WIFI_CHANNEL_BUSY_WARN_PCT` (50 %) de media, con al menos `WIFI_MIN_BEACONS` (10) balizas; dice cuántos otros AP se oyen en el mismo canal. No se lee el SSID | `warning`; `critical` desde `WIFI_CHANNEL_BUSY_CRIT_PCT` (80 %) |
| `tls_legacy_version` | El servidor negocia SSL 3.0, TLS 1.0 o TLS 1.1 (versión del ServerHello), por servidor | `warning` |
| `tls_suspicious_certificate` | Certificado del servidor (solo TLS 1.2 o anterior; en 1.3 va cifrado) caducado o aún no válido, con un nombre que no coincide con el SNI, con la organización por defecto de OpenSSL («Internet Widgits Pty Ltd») o autofirmado; solo autofirmado es `info`. Nunca se lee el certificado del cliente | `info` / `warning` |
| `quic_blocked` | ≥ `QUIC_MIN_UNANSWERED` (3) datagramas UDP 443 sin respuesta hacia un servidor (QUIC/HTTP3 bloqueado). Si el cliente abre TCP 443 al mismo servidor en `QUIC_FALLBACK_WINDOW_S` (30 s), cae a TCP y funciona | `info` (con TCP) / `warning` (sin TCP) |
| `asymmetric_route` | Conversaciones TCP de ciertos equipos que solo pasan en un sentido por el punto de captura (≥ `ASYM_MIN_CONVS`, 2, por equipo) mientras el resto se ve completo: ruta de vuelta distinta, que un firewall con estado descarta (FortiGate sin `asymroute`, Palo Alto «TCP non-SYN first packet»). Si casi toda la captura es de un sentido, lo dice la calidad de la captura | `warning` |
| `http_proxy_auth` | Respuestas 407 del proxy explícito | `warning` |
| `http_proxy_connect_failed` | Túneles CONNECT que el proxy rechaza (4xx/5xx) o no contesta en 5 s | `warning` |
| `proxy_pac_missing` | Petición de `wpad.dat` o `*.pac` con error o sin respuesta | `warning` |
| `wpad_not_found` | Consultas DNS a `wpad` con NXDOMAIN o sin respuesta | `info` |
| `captive_portal` | Redirecciones HTTP a una página de inicio de sesión de firewall (FortiGate `fgtauth`, Palo Alto 6080-6082), de las comprobaciones de conectividad del sistema operativo, o de ≥ `CAPTIVE_MIN_HOSTS` (2) sitios a una misma dirección interna. Se guarda el host de destino, nunca la query | `warning` |
| `ntp_unanswered` | ≥ `NTP_MIN_UNANSWERED` (2) consultas NTP sin respuesta | `warning` |
| `ntp_refused` | El servidor NTP contesta Kiss-o'-Death (DENY, RSTR, RATE) o stratum 16 | `warning` |
| `ntp_clock_offset` | Desfase del reloj calculado con las respuestas NTP y la hora de la captura (vale si se capturó en el cliente) ≥ `NTP_OFFSET_WARN_S` (1 s) | `warning`; `critical` desde `NTP_OFFSET_CRIT_S` (300 s, Kerberos) |
| `ipv6_fallback` | Un nombre con AAAA, SYN por IPv6 sin respuesta y conexión posterior por IPv4 al mismo nombre y puerto | `info`; `warning` si el retraso ≥ `IPV6_FALLBACK_WARN_S` (1 s) |
| `saas_media_blocked` | Medios de Teams (UDP 3478-3481 hacia 52.112.0.0/14 o 52.122.0.0/15) o Zoom (UDP 8801-8810) sin respuesta (≥ `SAAS_MEDIA_MIN_UNANSWERED`, 3) | `warning` |
| `saas_ssl_inspection` | Microsoft 365, Teams, Zoom o Webex con un certificado emitido por un firewall o proxy que inspecciona (Fortinet, Palo Alto, Zscaler…) | `warning` |
| `ping_loss` | Pings sin respuesta entre los que sí la tienen: ≥ `PING_LOSS_MIN` (3) y ≥ `PING_LOSS_WARN_PCT` (2 %). Los enviados menos de `PING_REPLY_WAIT_S` (2 s) antes del final no cuentan. Da la racha más larga y la mediana del tiempo de respuesta | `warning`; `critical` desde `PING_LOSS_CRIT_PCT` (20 %) |
| `ping_unanswered` | Destinos que no contestan a ninguno de ≥ `PING_MIN_UNANSWERED` (3) pings, agrupados por quien pregunta | `warning`; `info` si el destino manda otro tráfico (solo bloquea el ping) |
| `snmp_unanswered` | ≥ `SNMP_MIN_UNANSWERED` (3) consultas SNMP (UDP 161) sin ninguna respuesta. Dice si el equipo da señales de vida, lo que apunta a la comunidad o a la lista de acceso. La comunidad nunca se lee | `warning` |
| `dhcpv6_no_response` | La misma petición DHCPv6 repetida ≥ `DHCPV6_MIN_ATTEMPTS` (3) veces sin respuesta | `warning` si un router pide usar DHCPv6 (opción M u O), si un servidor contesta a otros o si es una renovación; `info` si no (Windows pregunta aunque no haya IPv6) |
| `bgp_session_down` | Un router cierra la sesión BGP con un NOTIFICATION, con el motivo (hold timer, AS incorrecto, máximo de prefijos, BFD…), o la sesión arranca ≥ `BGP_FLAP_MIN_SESSIONS` (3) veces sin motivo. La colisión de conexiones (6/7) no cuenta | `critical`; `warning` si lo hizo un administrador |
| `smtp_rejected` | Códigos 4xx y 5xx del servidor de correo, con el código ampliado (5.7.1) y la orden que rechaza. No se guardan direcciones ni el texto | `info`; `warning` desde `SMTP_REJECT_WARN` (3) rechazos o si es de autenticación, política o reputación |
| `sql_login_failed` | SQL Server, MySQL o PostgreSQL rechazan el inicio de sesión (contraseña, cuenta, base de datos o IP). Solo si la respuesta va sin cifrar; se lee el número de error, nunca el mensaje. En SQL Server dice además si el cliente entra con usuario de SQL Server o con autenticación de Windows, cuando el inicio de sesión se ve en la captura; nunca la cuenta | `warning` |
| `sql_errors` | Errores que hablan del servidor: sin conexiones, bloqueos, sin espacio, arrancando. El resto, desde `SQL_OTHER_ERRORS_MIN` (5) | `warning`; `info` el resto |
| `broadcast_storm` | ≥ `BROADCAST_STORM_PPS` (500) tramas de broadcast por segundo, sin contar ARP, durante ≥ `BROADCAST_STORM_MIN_SECONDS` (2) segundos | `warning`; `critical` si al menos la mitad son copias de la misma trama (bucle) |
| `microburst_loss` | Retransmisiones que coinciden con ráfagas de 10 ms por encima de `BURST_MIN_MBPS` (100 Mbit/s) y `BURST_MIN_RATIO` (10) veces la media, y que en el resto de la captura son ≥ `BURST_LOSS_RATIO` (5) veces menos frecuentes. Una ráfaga sin pérdida no se avisa | `warning` |
| `saas_via_proxy` | CONNECT a Microsoft 365, Zoom o Webex por un proxy explícito | `info` |

### Calidad de la captura (`capture_quality`)

Antes de leer los problemas hay que saber cuánto fiarse de la captura. El resultado incluye un
bloque `capture_quality` con un veredicto (`good`, `fair`, `poor`) y notas sobre los límites de
la propia captura, que la interfaz muestra encima de los hallazgos y que también reciben el
agente de IA y el PDF:

| Nota | Qué detecta | Efecto |
|---|---|---|
| `duplicate_frames` | Tramas idénticas a otra vista hace menos de 1 ms (port mirror que copia entrada y salida, captura en varias interfaces) | Se dejan fuera del análisis: no cuentan como retransmisiones ni ACK duplicados. Siguen en los totales y en la lista, atenuadas |
| `one_way` | Conversaciones TCP donde un lado confirma datos que no están en la captura | Si son mayoría, los avisos de tipo «sin respuesta» (`dns_unanswered`, `tcp_syn_unanswered`, `ike_no_response`, `esp_one_way`, `tunnel_one_way`, `tunnel_handshake_no_response`, `dhcp_no_response`, `radius_no_response`, `eapol_start_unanswered`) bajan a `info` con una advertencia |
| `truncated_frames` | Tramas recortadas por el límite de bytes por paquete (snaplen) | Aviso: HTTP, TLS o DNS pueden salir incompletos |
| `midstream` | Conexiones ya abiertas al empezar la captura | Aviso: sin MSS, escalado de ventana ni tiempo de establecimiento |
| `capture_drops` | El otro extremo confirma (ACK) datos que la captura nunca vio (`tcp.analysis.ack_lost_segment`) en conversaciones bidireccionales: el equipo que capturaba perdió paquetes | `info`; `warning` con ≥ `QUALITY_CAPTURE_DROPS_WARN` (10). Cuenta en `capture_drop_events` |
| `malformed_packets` | Paquetes con campos ilegibles | Se omiten y se cuentan; el análisis continúa |
| `tshark_crash` | Paquetes con los que se cierra la versión instalada de tshark (un fallo de Wireshark, no de la red) | Aviso con sus números de trama. Se dejan fuera y se analiza el resto, sin cambiar la numeración. Con más de `TSHARK_MAX_CRASH_PACKETS` (10) la captura da error `422` |

Umbrales: `DUP_FRAME_WINDOW_S`, `QUALITY_DUP_WARN_PCT`, `QUALITY_ONE_WAY_WARN_PCT`,
`QUALITY_ONE_WAY_INFO_PCT`, `QUALITY_MIDSTREAM_INFO_PCT`.

Umbrales configurables por entorno (`app/config.py`, nada hardcodeado): `RETRANS_WARN_PCT`, `RETRANS_CRIT_PCT`, `RETRANS_CRIT_MIN_COUNT` (5), `RETRANS_MIN_PACKETS`, `SYN_RST_MAX_DELAY_S`, `DNS_SLOW_THRESHOLD_S`, `DNS_NXDOMAIN_MIN`, `TCP_HANDSHAKE_SLOW_S`, `TCP_ZERO_WINDOW_MIN_EVENTS`, `MSS_LOW_THRESHOLD`, `PMTUD_MIN_FULLSIZE_RETRANS`, `FRAG_HIGH_PCT`, `IPSEC_FRAG_MIN`, `TUNNEL_OVERHEAD_ESP` (73), `TUNNEL_OVERHEAD_NAT_T` (8), `TUNNEL_OVERHEAD_GRE` (24), `TUNNEL_OVERHEAD_WIREGUARD` (60), `TUNNEL_PATH_MTU_DEFAULT` (1500), `TUNNEL_DF_TRACK_MIN_LEN` (576), `TUNNEL_DF_MIN` (3), `ESP_ONE_WAY_MIN`, `IKE_NO_RESPONSE_MIN`, `TCP_DUP_ACK_MIN`, `TCP_OUT_OF_ORDER_MIN`, `TCP_LOST_SEGMENT_MIN`, `TCP_WINDOW_FULL_MIN`, `TCP_RESET_MIN_CONVS`, `ICMP_UNREACHABLE_MIN`, `ICMP_TTL_EXCEEDED_MIN`. Otras variables: `API_TOKENS`, `API_MAX_REQUESTS_PER_MINUTE`, `API_MAX_JOBS_PER_TOKEN`, `MAX_QUEUED_JOBS`, `MAX_UPLOAD_MB`, `MAX_DECOMPRESSED_MB`, `MAX_ANALYSIS_JSON_MB` (64), `TSHARK_TIMEOUT_S`, `TSHARK_MAX_CRASH_PACKETS` (10; 0 lo desactiva), `TSHARK_PATH`, `CORS_ORIGINS`, `TOP_TALKERS_LIMIT`, `DOCS_ENABLED` (0), `TRUSTED_PROXY_HOPS` (0), `TRUSTED_PROXIES` (loopback y redes privadas: solo esas direcciones pueden fijar `X-Forwarded-For`; `*` confía en todas), `IP_MAX_REQUESTS_PER_MINUTE` (120), `IP_MAX_UPLOADS_PER_MINUTE` (6; 0 lo desactiva), `HTTP_SLOW_THRESHOLD_S`, `HTTP_5XX_MIN`, `HTTP_4XX_MIN`, `HTTP_ERROR_CRIT_PCT`, `DHCP_NO_RESPONSE_MIN_ATTEMPTS`, `RADIUS_NO_RESPONSE_MIN`, `RADIUS_SLOW_THRESHOLD_S`, `RADIUS_REJECT_CRIT_PCT`, `RADIUS_REJECT_CRIT_MIN`, `EAPOL_SILENT_MIN_REQUESTS`, `EAPOL_START_MIN`, `WINAUTH_FAILURE_MIN`, `WINAUTH_CRIT_USERS`, `WINAUTH_SPN_MIN`.

### Qué diagnostica por capa OSI

| Capa | Alcance real del análisis |
|---|---|
| 1 · Física | No inferible solo desde un pcap: no hay señal, cable, óptica ni contadores del puerto. |
| 2 · Enlace | Visibilidad ARP; anuncios desde varias MAC son una pista, no prueba de conflicto sin VLAN/topología. |
| 3 · Red | IPv4, fragmentación, ICMP y avisos de MTU observados. No reconstruye necesariamente todas las rutas ni cubre todos los casos IPv6. |
| 4 · Transporte | Cobertura principal: handshakes/RST/retransmisiones/ventana TCP y conversaciones TCP/UDP visibles. |
| 5 · Sesión | Señales derivadas de transporte; no existe diagnóstico OSI independiente para esta capa. |
| 6 · Presentación | Metadatos y alertas TLS visibles; el contenido cifrado no se interpreta sin claves. |
| 7 · Aplicación | Subconjuntos de DNS, DHCP y HTTP; no se inspeccionan todas las aplicaciones ni sus estados internos. |

Toda conclusión está limitada al punto, interfaz, intervalo y contenido que realmente capturó el archivo. La ausencia de una respuesta no prueba que el servidor no respondiera si quedó fuera de la captura.

### Errores

| Código | Causa |
|---|---|
| `400` | El archivo no es un pcap/pcapng (magic number) o está vacío |
| `401` | Falta el token Bearer o no es válido |
| `404` | Trabajo o sesión inexistente o caducada |
| `409` | Conflicto de estado de la sesión (p. ej. ya hay una investigación en curso) |
| `411` | POST sin `Content-Length` |
| `413` | Supera `MAX_UPLOAD_MB` o `MAX_DECOMPRESSED_MB` |
| `429` | Cuota por token, límite por IP o cola llena |
| `422` | tshark no pudo procesar el archivo |
| `502` | tshark falló al leer la captura en una búsqueda de paquetes |
| `503` | `API_TOKENS` no está configurado o tshark no está instalado |
| `504` | El análisis excedió `TSHARK_TIMEOUT_S` |

## Tests

```bash
cd backend
.venv/bin/python -m pytest tests/ -v
```

- `test_detectors.py`: un test unitario por detector sobre estados sintéticos (no requiere tshark).
- `test_analyze.py`: integración del endpoint contra `tests/fixtures/sample.pcap`, regenerado de forma determinista en cada ejecución por [pcap_builder.py](backend/tests/pcap_builder.py) (paquetes crafteados a mano, sin scapy). El fixture contiene deliberadamente: retransmisiones TCP (25 % de un stream), un SYN→RST inmediato, un zero window, un handshake TLS que termina en `handshake_failure`, consultas DNS rápida / lenta (700 ms) / sin respuesta, un stream con MSS 1240 y agujero negro PMTUD, un handshake de 600 ms, un ICMP Fragmentation Needed, un datagrama fragmentado completo y otro incompleto, ESP unidireccional, IKE sin respuesta e IKE sin ESP posterior, un SERVFAIL, tres NXDOMAIN y una IP duplicada anunciada por dos MACs. Estos tests se saltan automáticamente si tshark no está instalado.

- `test_capture_quality.py`: robustez ante capturas malformadas y calidad de la captura
  (tráfico sano duplicado por un mirror, captura unidireccional, snaplen, conexiones ya abiertas).
- `test_packet_query.py`: filtros reales sobre toda la captura (`/sessions/{id}/packets`).
- `test_detectors_l7.py`: detectores de HTTP, DHCP y TLS obsoleto.
- `test_tls_certificates.py`: certificados TLS sospechosos y campos x509 que puede pedir la IA.
- `test_radius_eap.py`: RADIUS, EAP y 802.1X, incluido que ningún nombre de usuario salga del análisis.
- `test_windows_auth.py`: errores de inicio de sesión de Windows (Kerberos, SMB2, LDAP) con una captura sintética, incluido que el nombre de usuario de Kerberos no salga del análisis.

Seguridad: nunca se loguean payloads, el archivo subido se borra tras el análisis (o, con sesiones de investigación, se conserva cifrado con una clave que solo vive en memoria y se borra por inactividad), hay límite de tamaño de subida y los strings extraídos de la captura (p. ej. nombres DNS) se sanean antes de incluirse en la respuesta.

## Roadmap

- **Fase 1:** backend de análisis con tshark ✔
- **Fase 2:** frontend React + Recharts según `docs/mockup.png` ✔
- **Fase 3:** capa IA — diagnóstico narrativo y lenguaje natural → display filter ✔
- **Fase 4:** Docker Compose (on-premise), informe PDF exportable y cola async para capturas grandes ✔

Ideas post-MVP: descifrado TLS con claves del usuario, invitaciones y gestión de miembros en el modo Supabase, análisis wifi (capturas 802.11 en modo monitor).

## Costes y API key

PcapAnalyzer es gratis. La parte de IA no: cada llamada al modelo se paga con la API
key de Anthropic de quien despliega la app, y el autor no recibe nada.

PcapAnalyzer se distribuye **sin ninguna API key**: el script de publicación se niega a
empaquetar una y la demo web pública no tiene backend, así que nunca llama al modelo.
Usar PcapAnalyzer no gasta nunca los tokens ni los créditos de API del autor; cada
instalación paga solo su propio uso, con su propia clave.

- **Configurar la clave.** Créala en la [consola de Claude](https://platform.claude.com/)
  y ponla en `.env` (con `./start.sh`) o en `backend/.env` (sin Docker):
  `ANTHROPIC_API_KEY=sk-ant-...` y `LLM_DEMO=0`. Después reinicia la app.
- **Fija un límite de gasto** para tu organización en la consola de Claude. Así una
  investigación larga o un error nunca te costarán más de lo que estés dispuesto a pagar.
- **Pruébala gratis primero.** `LLM_DEMO=1` da respuestas de IA simuladas, sin clave
  y sin coste (`./start.sh` lo activa si no hay clave).
- **Prompt caching.** Cada llamada repite las definiciones de herramientas, el prompt
  de sistema y la conversación hasta ese momento. La app los marca para el caché de
  Anthropic, de modo que en la llamada siguiente esos tokens se leen del caché a una
  fracción del precio de entrada (0,05x con Claude Opus 5.5). Escribir en el caché
  cuesta algo más que la entrada normal (1,25x para 5 minutos, 2x para 1 hora).
  - `CACHE_TTL_PREFIX` (`5m` o `1h`, por defecto `1h`): cuánto tiempo siguen en caché
    las herramientas y el prompt de sistema. Una hora aguanta las pausas mientras lees
    los resultados.
  - `CACHE_TTL_MESSAGES` (`5m` o `1h`, por defecto `5m`): lo mismo para el historial
    de la conversación. No puede ser más largo que `CACHE_TTL_PREFIX`; si lo es, la
    app no arranca.
- **Coste orientativo.** Con Claude Opus 5.5, cada pregunta de seguimiento cuesta
  aproximadamente **0,10–0,50 €** y la investigación inicial hasta cerca de **1 €**. Es
  una estimación hecha con la tabla de precios y un turno típico (herramientas y prompt
  de sistema en caché, unas cuantas llamadas a herramientas), no una medición, pasada
  de dólares a unos 0,9 € por dólar. Depende mucho del tamaño de la captura y de
  cuántas herramientas use la IA. El panel de investigación muestra el coste estimado
  de cada sesión a partir de los tokens realmente usados.
- **Modelo más barato.** `LLM_MODEL` elige otro modelo, por ejemplo
  `LLM_MODEL=claude-sonnet-5-5`.
- **Log de uso (opcional).** `LOG_USAGE=1` escribe en el log del backend una línea
  JSON por llamada al modelo, solo con recuentos de tokens. Nunca registra preguntas,
  respuestas, resultados de herramientas ni nada de la captura, y el log se queda en
  tu máquina.

## Privacidad y uso responsable

- La captura se analiza en tu máquina. Mientras dura una investigación con IA se guarda
  cifrada (60 minutos sin actividad, o hasta que pulses «Borrar captura ahora») y luego
  se borra. La versión autoalojada no tiene telemetría ni cuentas.
- Mientras tienes la app abierta, pregunta a GitHub como mucho una vez al día si hay una
  versión nueva y, si la hay, te avisa. La petición no lleva nada tuyo, de tus capturas ni
  de la versión que usas; GitHub ve tu IP, como en cualquier visita. Nunca descarga ni
  instala nada. Con `UPDATE_CHECK=0` en `.env` no pregunta.
- La IA es opcional y usa tu propia clave de Anthropic. Recibe lo que devuelven sus
  herramientas, nunca el pcap: con «Permitir contenido» apagado (por defecto), metadatos
  de los paquetes (IPs, MACs, puertos, nombres DNS, SNI de TLS, host y ruta HTTP). No se
  anonimiza nada.
- Si la captura es de un cliente, tú decides qué llega a Anthropic y respondes de esos
  datos. Anthropic trata los datos de la API según sus
  [Commercial Terms](https://www.anthropic.com/legal/commercial-terms) y su Data
  Processing Addendum; por defecto no entrena con ellos y los borra en 30 días
  ([detalle](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention)),
  y están en servidores de EE. UU. El autor de PcapAnalyzer no recibe nada. Sin clave, o
  en modo demo, nada de tus capturas sale de tu equipo.
- Analiza solo capturas que tengas derecho a hacer y a tratar.
- El diagnóstico es automático y orientativo: verifícalo antes de actuar o de
  trasladarlo a un cliente. El software se ofrece «tal cual», sin garantías (secciones 7
  y 8 de la licencia).

## Licencia

Código fuente: https://github.com/sebaandrada-cell/PcapAnalyzer

PcapAnalyzer es software libre bajo la [licencia Apache 2.0](LICENSE): puedes usarlo,
modificarlo y redistribuirlo, también en tu empresa, conservando el aviso de
copyright y el archivo [NOTICE](NOTICE). tshark/Wireshark (GPL) se ejecuta como un
programa aparte y no se distribuye con PcapAnalyzer.

Wireshark y el logotipo de la aleta son marcas registradas de la Wireshark Foundation.
Anthropic y Claude son marcas de Anthropic, PBC. FortiGate, Palo Alto, Cisco y los demás
nombres de producto son marcas de sus titulares y se citan solo para indicar
compatibilidad. PcapAnalyzer es un proyecto independiente, no afiliado ni respaldado por
ninguna de estas empresas.
