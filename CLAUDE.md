# PcapAnalyzer

Analizador web de archivos .pcap/.pcapng con dashboard y troubleshooting asistido por IA.
Producto SaaS orientado a MSPs, sysadmins generalistas y NOC de primer nivel.
El objetivo comercial es un freemium B2B; la privacidad es un pilar (opción de
procesamiento local/on-premise como diferenciador frente a competidores cloud-only).

## Stack y decisiones de arquitectura

- **Backend**: Python 3.12 + FastAPI.
- **Parsing de pcaps**: `tshark` vía `subprocess` con salida JSON (`-T json` / `-T ek`).
  NO usar pyshark para el análisis principal (demasiado lento en capturas grandes).
  Verificar la presencia de tshark al arrancar y fallar con mensaje claro si no está.
- **Frontend**: React + Recharts (se añadirá en Fase 2; ver SPEC.md).
- **Capa IA**: Anthropic API (Fase 3). El LLM recibe un resumen JSON estructurado
  de la captura, nunca el pcap crudo.
- **Sin base de datos en Fase 1**: el análisis es stateless (subes pcap → JSON).

## Convenciones

- Código y comentarios en inglés; documentación de usuario en español.
- Type hints obligatorios; validación con Pydantic en todos los endpoints.
- Tests con pytest; cada detector de problemas tiene su test con un pcap sintético
  o fixture JSON (no versionar pcaps grandes en el repo; usar `tests/fixtures/`).
- Los detectores de problemas viven en `app/detectors/`, un módulo por patrón,
  todos implementando la misma interfaz (entrada: datos parseados; salida: lista
  de `Issue` con `severity`, `title`, `detail`, `evidence`).
- Umbrales de detección configurables en `app/config.py`, nunca hardcodeados.
- Los textos en español de los detectores se escriben con punto decimal (`%.1f`):
  `app/spanish.py` pone la coma al reunir los avisos, solo en números con unidad.
  Una unidad nueva se añade ahí.

## Skills (`.claude/skills/`)

- `publishing-a-release` es nuestra: se corrige en el PR que cambie el proceso.
- `fastapi`, `docker-compose-patterns` y `python-testing-patterns` son copias de otros
  proyectos (`skills-lock.json`). No se editan a mano, porque la siguiente
  actualización lo borraría. Se actualizan con
  `DISABLE_TELEMETRY=1 npx skills update -p -y`, leyendo el diff antes de fusionar.
- Donde contradigan a este proyecto, manda lo de aquí:
  - **Python 3.9** (`backend/.venv` y el CI): pip instala ahí FastAPI 0.128.8. No usar
    `fastapi.sse`, `app.frontend()`, `app.mcp()`, `telemetry=`, `max_body_size`,
    `max_concurrency` ni `scope="lifespan"`; tampoco `httpx2`, que pide 3.11. En modelos
    Pydantic y parámetros, `Optional[X]` y `List[X]`, no `X | None`.
  - El chat sigue con `StreamingResponse`, la web sin Docker con
    `app/static_frontend.py`, el MCP con `app/mcp_server.py` y el arranque con `uvicorn`.
    Las dependencias están en `backend/requirements*.txt`. Nada de SQLModel, `pyproject`
    ni FastAPI Cloud (`fastapi deploy`) si no lo pide el dueño.
  - El fichero de Compose se llama `docker-compose.yml`: lo buscan los scripts y los
    tests. No renombrarlo a `compose.yaml`.
  - Tests: pytest con `monkeypatch` y los pcaps sintéticos de `tests/pcap_builder.py`.
    Sin freezegun, pytest-asyncio, hypothesis ni umbral de cobertura.

## Motor de detección (Fase 1)

Patrones que el motor debe detectar, con severidad:

1. **SYN → RST inmediato** (crítico): patrón de bloqueo por firewall.
2. **Retransmisiones TCP > 2%** por conversación (crítico).
3. **DNS sin respuesta o con latencia > 500 ms** (aviso).
4. **TCP window size = 0** sostenido (aviso): receptor saturado.
5. **TLS handshake_failure / alertas fatales** (aviso).

## Seguridad

- Los pcaps pueden contener credenciales y datos sensibles: nunca loguear
  payloads, borrar el archivo subido tras el análisis, límite de tamaño de subida.
- Sanitizar cualquier string del pcap antes de renderizarlo (nombres de host,
  queries DNS) — son datos no confiables.

## Delegación al subagente haiku-auxiliar

- Antes de explorar archivos o resumir logs, considera delegar a `haiku-auxiliar`
  (subagente de solo lectura: Read, Glob, Grep).
- Reserva al agente principal las decisiones complejas, la seguridad, la
  arquitectura y los cambios de código.
- Si la tarea es trivial o delegar añade trabajo innecesario, resuélvela
  directamente.
- No afirmes que hubo delegación si no aparece en la ejecución.

## Estado (actualizar al terminar cada sesión)

Última actualización: 2026-12-31.

### Publicado

- **Versión 1.13.1** (commit `2d929c3`, PR #181), gratis bajo Apache 2.0. Dos
  archivos con el mismo contenido, construidos en el Mac (descarga de GitHub
  verificada el 2026-12-31):
  - `pcapanalyzer-1.13.1.tar.gz`, 1047602 bytes, sha256
    `834ef09b4cf46f0656d38a7646b57982b7367d1792a91f23c73f4cc88082d6e1`
  - `pcapanalyzer-1.13.1.zip`, 1273341 bytes, sha256
    `ca7b26650db4c482e396c60dff9ec5c2fc14bbb6ffe5ffefe75fbdc45b2fbee2`
  - GitHub Releases: https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.13.1
  - Ficha y archivos de Gumroad (nombre y tamaño), demo y aviso de versión nueva
    (visto desde el código de la 1.13.0) comprobados el 2026-12-31. La landing y las
    portadas no cambian.
- Novedades de la 1.13.1 (71 detectores, 29 comprobaciones): el resultado de la
  comprobación de la IA habla de las citas, no de la confianza en el diagnóstico
  (PR #179), y ni el aviso de login de SQL Server ni la IA dan por sabida una causa que
  la captura no enseña (PR #180).
- Versión 1.13.0 (commit `65c6545`, PR #175, sha256 `2e9ae49b…c1e9` el `.tar.gz` y
  `6b7b4d0d…af3a` el `.zip`).
  - GitHub Releases: https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.13.0
- Novedades de la 1.13.0 (71 detectores, 29 comprobaciones):
  - Aviso de versión nueva (PR #173, `app/updates.py`): pregunta a GitHub una vez al
    día y no instala nada; `UPDATE_CHECK=0` lo apaga. Lo leen las apps instaladas: la
    release «latest» debe llevar ya los dos archivos. Los textos públicos citan esta
    conexión.
  - Tres preguntas opcionales (PR #169), tiempo de cada conexión (PR #171), qué falló a
    la vez (PR #172) y modo minimalista (PR #174, `Fold.tsx`).
- Versión 1.12.0 (commit `8e1f76f`, PR #167, sha256 `3670a7a3…9c06` el `.tar.gz` y
  `55c5d247…1e07` el `.zip`).
  - GitHub Releases: https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.12.0
- Novedades de la 1.12.0 (71 detectores, 28 comprobaciones):
  - Diez avisos nuevos en ocho módulos (PR #162): ping sin respuesta o con pérdida,
    SNMP, DHCPv6, BGP, SMTP, bases de datos, tormentas de difusión y microrráfagas.
    De SMTP y SQL se leen solo los códigos.
  - Resumen por conversación para la IA (PR #163, `app/analysis/digest.py`): sale de
    las cabeceras TCP, nunca del contenido.
  - Pantalla de subida e informe en pestañas (PR #164 y #165), «Atrás» del
    navegador y controles de 24 px (PR #161), mapa en PNG con sus colores (PR #166).
- Versión 1.11.0 (commit `d4d2a1b`, PR #158, sha256 `807e49cc…1e5d` el `.tar.gz` y
  `e580d1ec…656c` el `.zip`), la primera con dos archivos.
  - GitHub Releases: https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.11.0
- Novedades de la 1.11.0 (63 detectores, 28 comprobaciones):
  - Seis avisos de tiempo perdido entre paquetes (PR #152 y #153): `tcp_idle_cut`,
    `tcp_delayed_ack_stalls`, `periodic_outage`, `tcp_no_window_scaling`,
    `tcp_no_sack` y `tcp_slow_response`.
  - «Lo que puedes descartar» (PR #153), gráfica con zoom hasta el milisegundo
    (PR #154) y «Qué hacer ahora» (PR #155, `frontend/src/nextSteps.ts`: un aviso
    nuevo necesita su guía).
  - La app comprueba en la captura cada paquete y filtro que cita la IA (PR #156,
    `app/agent/verify.py`).
  - Problemas primero en el informe y avisos repetidos agrupados (PR #150 y #157).
  - Instalación más simple (PR #151): `start.sh`, `start.cmd` / `start.ps1`
    (Windows) y `start-local.sh` abren el navegador con un código de un solo uso
    (`app/login_link.py`, `POST /login/exchange`); el token nunca va en la dirección
    ni en la terminal. Lo común de los `.sh` está en `launcher/browser.sh`;
    `scripts/test_launchers.py` los prueba en Linux, macOS y Windows con un
    `docker` falso.
- Versión 1.10.1 (commit `a1aca13`, PR #143).
  Paquete `pcapanalyzer-1.10.1.tar.gz`, sha256
  `553e7c26d86dd08c6b9f05a9b64f9a3373b54097d4e05249b15b2c85f1cef7a6`
  (918901 bytes, construido en el Mac; descarga de GitHub verificada el
  2026-12-28).
  - GitHub Releases: https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.10.1
  - Ficha y archivo de Gumroad comprobados el 2026-12-28 (nombre y tamaño);
    demo desplegada desde ese commit, según Vercel.
- Novedades de la 1.10.1 (58 detectores, 26 comprobaciones): arreglo de
  privacidad que afecta de la 1.5.3 a la 1.10.0. Con «permitir contenido»
  apagado, la IA podía preguntar por el contenido con filtros como `50:41 == data` o `len(data) > 5`, y por usuarios y
  contraseñas XAUTH de IKE. `app/agent/filter_syntax.py` lee el filtro entero y
  rechaza lo que no entiende; los campos de túneles van uno a uno en
  `FILTER_EXTRA_PREFIXES`. Una forma nueva de la sintaxis se añade ahí, con su
  caso en `tests/test_filter_oracle.py`.
- Versión 1.10.0 (commit `1417780`, PR #140).
  Paquete `pcapanalyzer-1.10.0.tar.gz`, sha256
  `35be986c86f356e5a2e8faa8de5c9c563f0aa1797a272500c1cb67b437928c66`
  (910328 bytes, construido en el Mac; descarga de GitHub verificada el
  2026-12-27).
  - GitHub Releases: https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.10.0
  - Demo, ficha y archivo de Gumroad comprobados el 2026-12-27.
- Novedades de la 1.10.0 (PR #137 y #139; 58 detectores, 26 comprobaciones):
  - **Dos puntos de captura con paquetes que cierran tshark**: `/compare-points`
    usa también `app/crash_repair.py`. El paquete apartado se relee solo con las
    cabeceras (`HEADER_PROTOCOLS` en `two_points.py`) para que no parezca perdido;
    si tampoco se puede, sale en `unreadable_frames`.
  - **Captura anonimizada** (`app/anonymize/`, `POST /anonymize`, botón en
    «Exportar» y `python -m app.cli anonymize`): cada paquete empieza vacío y solo
    se escribe lo reconocido. Para que la copia conserve algo de un protocolo
    nuevo hay que añadirlo en `payloads.py`, campo a campo; ante la duda, fuera.
    No escribir nunca el original y tapar encima. `verify-bundle.sh` pasa a 26
    comprobaciones.
- Versión 1.9.0 (commit `0b34f6b`, PR #134).
  Paquete `pcapanalyzer-1.9.0.tar.gz`, sha256
  `ee7be50bec7283a2edd9ba8dd65917a8387b3701883e8394b7bdb35674c92090`
  (879047 bytes, construido en el Mac; descarga de GitHub verificada el
  2026-12-23).
  - GitHub Releases: https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.9.0
  - Demo, ficha y archivo de Gumroad comprobados el 2026-12-23.
- Novedades de la 1.9.0 (PR #130, #132 y #133; 58 detectores, 25
  comprobaciones):
  - **Lista blanca de la IA campo a campo** (PR #132): también Ethernet, ICMP,
    ARP, HTTP, registros TLS, Wi-Fi y certificados.
  - **Informe con pruebas** (`app/analysis/proof.py`): cada aviso lleva el filtro
    de Wireshark que lo muestra, las tramas que salen (contadas por tshark en una
    pasada `io,stat`) y el comando; el informe, el SHA-256 de la captura subida.
    Un detector nuevo necesita su filtro en `proof.py` (lo exige
    `tests/test_proof.py`). Los filtros solo llevan valores validados.
  - **Capturas que cierran tshark** (`app/crash_repair.py`): si tshark muere por
    una señal, se busca el paquete, se deja con un solo byte (editcap y mergecap,
    misma numeración de tramas) y se analiza el resto; nota `tshark_crash` con las
    tramas. Hasta `TSHARK_MAX_CRASH_PACKETS` (10). De las 46 capturas públicas de
    Wireshark que cerraban tshark 4.2.2 se analizan 45 (la otra agota la memoria);
    4.4.20 aún se cierra con 17 y 4.6.11 con ninguna. Son capturas sintéticas que
    Wireshark hizo para probar esos fallos.
- Versión 1.8.1 (commit `95bee07`, PR #128).
  Paquete `pcapanalyzer-1.8.1.tar.gz`, sha256
  `04aed218a5326b5232d6554dc3a1532141994a1d6ca66e4604dc7a051f617d93`
  (854238 bytes, construido en el Mac; descarga de GitHub verificada el
  2026-12-23). El gzip del Mac se reproduce en Linux con zlib nivel 9
  (cabecera XFL=2, OS=3): da los mismos bytes.
  - GitHub Releases: https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.8.1
  - Demo en 1.8.1 y ficha de Gumroad (descripción y versión) comprobadas en
    las páginas públicas el 2026-12-23. El archivo de Gumroad lo sube el dueño.
- Novedades de la 1.8.1 (PR #118 a #128; 58 detectores, 25 comprobaciones):
  topes de IA en euros, lista blanca de lo que ve la IA, IP real solo tras
  proxies de confianza y 12 arreglos salidos de unas 2.500 capturas públicas
  de Wireshark (`backend/tests/test_robustness_181.py`): capturas cortadas,
  paquetes gigantes, TLS 1.3, extremos dentro de túneles, un aviso por
  servidor en DNS y handshakes lentos, resumen de la IA y PDF en capturas
  medianas (`MAX_ANALYSIS_JSON_MB`).
- Versión 1.8.0 (commit `8cca407`, PR #115). Paquete `pcapanalyzer-1.8.0.tar.gz`, sha256
  `09af09f365d53dc8ba3a19d799146d54f0197d7462c4b1d34a1609bdbf23987c`
  (829381 bytes, construido en el Mac; descarga de GitHub verificada el
  2026-12-16). Un build en Linux da otro sha256 del `.tar.gz` porque su gzip
  comprime distinto, pero el tar descomprimido es idéntico.
  - Gumroad: https://sebaandrada6.gumroad.com/l/hspgx (un solo archivo).
  - GitHub Releases: https://github.com/sebaandrada-cell/PcapAnalyzer/releases/tag/v1.8.0
    (Chrome bloquea la descarga desde Gumroad como «peligrosa»; desde GitHub no).
  - Landing: https://pcap-analyzer-seven.vercel.app/landing (fuente: `frontend/public/landing/index.html`; se
    despliega con la demo al fusionar en `main`). Copia anterior, congelada con un aviso
    que lleva a la nueva: https://claude.ai/artifact/NAX5Yw8wfuP86odEKtS7uv.
  - Demo web (Vercel, solo demo, sin backend): https://pcap-analyzer-seven.vercel.app/#demo
- Novedades de la 1.8.0 (PR #104 a #114): herramientas de firewall
  (salidas pegadas de FortiGate, Palo Alto y Cisco ASA; sniffer de FortiGate a
  .pcap; comandos comprobar/aplicar/deshacer por aviso; log del firewall
  cruzado con la captura; dos puntos de captura con `POST /compare-points`;
  revisión de configuración FGT/PAN y generador de configuraciones), día a día
  del técnico (síntoma, texto para ticket/proveedor, CLI, expedientes y línea
  base), veredicto/mapa/modo presentación y 7 módulos nuevos (QUIC, ruta
  asimétrica, proxy/WPAD, portal cautivo, NTP, IPv6 fallback, Teams/Zoom/M365).
  58 detectores; `verify-bundle.sh` pasa a 25 comprobaciones (+`/compare-points`).
- Versión 1.7.1 (commit `1843f08`, sha256 `296bd9ad…4084`).
- Novedades de la 1.7.1 (PR #97 a #101): arranque sin Docker con
  `./start-local.sh` (tshark + uv; el backend sirve la web), caché del agente
  con TTL configurable y registro de uso (`LOG_USAGE`), coste estimado por
  pregunta unificado (0,10–0,50 €, hasta ~1 € la investigación inicial) y los
  nombres de red Wi-Fi (SSID) ocultos a la IA sin «Permitir contenido».
  51 detectores, sin cambios en el motor.
- Versión 1.7.0 (commit `9aaba98`, sha256 `51039e97…996f`).
- Novedades de la 1.7.0 (PR #92 a #94): Wi-Fi ampliado (4-way handshake
  fallido, roaming lento, velocidad baja, canal saturado), menú de secciones y
  «Problemas detectados» clicable con vistas guiada y técnica, exportación CSV
  y PNG. 51 detectores; `verify-bundle.sh` sigue en 24 comprobaciones.
- Versión 1.6.0 (commit `75a6e88`, sha256 `7dcd3dff…868a`).
- Novedades de la 1.6.0 (PR #77 a #88): asistente
  de captura, dónde está enchufada la captura (LLDP/CDP), inestabilidad de red
  (STP, HSRP/VRRP, OSPF, bucles), red o servidor, Decode As, descifrado HTTPS
  con SSLKEYLOGFILE, gráfica TCP, qué ve la IA, servidor MCP local, VoIP y
  Wi-Fi (umbrales de VoIP y Wi-Fi provisionales). 48 detectores;
  `verify-bundle.sh` pasa a 24 comprobaciones.
- Versión 1.5.9 (commit `cd55e6b`, sha256 `2b4d340c…abcd0`).
- Novedades de la 1.5.9: ejecutables descargados
  por HTTP con otro tipo (PR #72), comparar con una captura de referencia
  (PR #73), certificados TLS sospechosos (PR #74), SYN sin respuesta, RST
  al SYN-ACK, DHCP/RA piratas y pérdida de paquetes de la captura (PR #75),
  errores de inicio de sesión de Windows: Kerberos, SMB2, LDAP (PR #76).
  39 detectores.
- Novedades de la 1.5.8: RADIUS, EAP y 802.1X (Access-Reject, servidor
  que no responde o tarda, CoA-NAK, método EAP rechazado, EAP-Failure,
  suplicante callado, EAPOL-Start sin respuesta; PR #68) y MTU fase 2 (MTU
  del túnel inferido, MSS sin ajustar dentro del túnel, paquetes DF mayores
  que el MTU del túnel; PR #69). Umbrales de RADIUS/EAP provisionales.
- Novedades de la 1.5.7: compatibilidad con Wireshark 5.0, que renombró
  ISAKMP a IKE (los avisos de IKE no salían con su tshark; PR #61), y
  capturas comprimidas con zstd (`.zst`), que el backend descomprime con el
  paquete `zstandard` porque el tshark 4.2 de Ubuntu no las lee (PR #62).
- Novedades de la 1.5.6: la IA sin «permitir contenido» ya no ve los
  comentarios de paquete ni la información de procesos de Wireshark 5.0
  (PR #58); «port unreachable» ante respuestas UDP tardías pasa a info
  (PR #53); cabeceras de seguridad en el nginx incluido (PR #55);
  contenedores endurecidos (PR #57); Turnstile exige hostname y action
  (PR #56, solo web pública).
- Novedades de la 1.5.5: los `.pcapng` guardados por Wireshark (con un
  custom block sin hora como trama 1) ya no muestran una duración de
  cientos de miles de horas (PR #50); la demo en español da la gravedad en
  español (PR #51).
- Novedades de la 1.5.4: mDNS/LLMNR fuera de los avisos DNS (PR #43);
  la IA sin «permitir contenido» ya no ve queries de URL en la información
  experta, y soporte de tshark 4.0/4.2 en el agente (PR #45); «crítico» en
  retransmisiones exige además 5 retransmisiones (PR #46).
- 58 detectores en la 1.8.0. La beta alojada en Render se retiró el 2026-11-28.
- Restos de la beta: comprobado el 2026-12-20 que en Vercel ya no quedan
  `VITE_SUPABASE_*`, `VITE_API_URL` ni `VITE_GOOGLE_LOGIN`, y que el proyecto
  Supabase de la beta ya no existe.
- Coste por pregunta en `QUICKSTART.md`: la parte inglesa da ya la misma cifra
  que el resto (hasta ~1 € la investigación inicial, 0,10–0,50 € por pregunta,
  estimación no medida; PR #118).
- El procedimiento de publicación está en `.claude/skills/publishing-a-release/SKILL.md`.

### Pendiente

0. Sin probar: `start.cmd` en un Windows con Docker Desktop. Los umbrales de
   los avisos nuevos de la 1.11.0 y la 1.12.0 son provisionales.
0. IA real probada una vez, el 2026-12-30: investigación inicial de una captura
   sintética de 296 tramas con `claude-opus-5-5` y tshark 5.0.0. Costó ~0,24 €
   (calculado con la tabla de precios, no con la factura) y las 18 citas eran
   correctas. Atribuyó un fallo de login SQL a Kerberos/NTLM y la app marcó confianza
   alta: la comprobación mira que la cita exista, no que la interpretación sea buena.
   La causa estaba en la captura de prueba: su paquete de login iba vacío y tshark lo
   leía como GSS-API. Desde entonces `tests/scenarios.py` lo construye bien formado, el
   aviso `sql_login_failed` dice cómo entra el cliente (`evidence.login_method`, del bit
   0x80 de `tds.7login.option_flags2`) y ya no llama «contraseña incorrecta» al 18456,
   la IA tiene la nota `sql` en `agent/reference/` y el prompt le pide dejar como
   hipótesis lo que la captura no enseña. Repetida el 2026-12-31 con ese código y la
   captura rehecha (mismo modelo, ~0,25 €): 16 citas correctas, dice que el 18456 no
   da el motivo y deja las causas abiertas. Es una sola ejecución; falta una captura
   grande.
1. Más capturas reales (oficina, FortiGate, ClearPass, VPN), mejor de
   problemas con causa conocida. Las aporta el dueño; se analizan en local
   porque las capturas no se suben al repositorio.
2. Umbral de retransmisiones: el mínimo de 5 para «crítico» es provisional;
   revisarlo con más capturas reales.
3. MTU fase 2 (publicada en la 1.5.8): validar el overhead ESP estimado con
   capturas reales de FortiGate/GRE.
4. RADIUS/EAP (publicado en la 1.5.8): revisar los umbrales provisionales con
   capturas de ClearPass/NPS.
5. Auditoría: los tres puntos medios publicados en la 1.8.1 (PR #120 IP
   del rate limit con `TRUSTED_PROXIES`; PR #121 tope diario de IA en euros,
   `LLM_MAX_EUR_PER_DAY` 2 € y `_GLOBAL` 10 € (bajados a petición de sebastian), con `app/pricing.py`
   sincronizada con `frontend/src/pricing.ts`; PR #122 lista blanca de lo que
   ve la IA, `app/ai_visible.py`, Info por `INFO_PROTOCOLS` y `frame.*` campo
   a campo). Lista blanca campo a campo también para `ip.`, `ipv6.`, `tcp.`,
   `udp.`, `dns.`, `dhcp.` y `tls.handshake.` (`FIELD_BY_FIELD` en
   `app/agent/fields.py`, PR #125, en la 1.8.1):
   lo no listado cuenta como contenido. Tapa lo que pasaba antes
   (`ip.reassembled.data`, `tcp.proc.*`, opciones DHCP de fabricante con
   contraseñas, TXT/HINFO/CAA, PSK/SRP de TLS). Los nombres (consultas DNS,
   SNI, hostname DHCP) siguen visibles, como en el resumen. En la 1.9.0 (PR #132),
   el mismo sistema para el resto: `eth.`, `arp.`,
   `icmp.`, `icmpv6.`, `http.request.`, `http.response.`, `tls.record.`,
   `wlan.fc.`, `wlan.qbss.`, `wlan_radio.`, `x509af.` y `x509ce.`. Tapa el
   relleno de Ethernet, los datos de eco y extensiones ICMP, y el SID, las URI
   y las claves de los certificados. El resto de `wlan.*` (SSID, claves, PMKID)
   se rechaza siempre, también con «permitir contenido».
6. VoIP (PR #87) y Wi-Fi (PR #88): umbrales provisionales (`SIP_*`, `RTP_*`,
   `WIFI_*`) fijados con capturas sintéticas. Recalibrar con una llamada real
   de centralita y con una captura Wi-Fi real en modo monitor (macOS lo
   permite). El jitter sale casi igual con tshark 4.2, 4.4 y 4.6.
   Ampliación Wi-Fi (1.7.0: 4-way handshake, roaming, velocidad baja,
   canal saturado): umbrales `WIFI_HANDSHAKE_*`, `WIFI_ROAM_*`,
   `WIFI_LOW_RATE_MBPS` y `WIFI_CHANNEL_BUSY_*` también provisionales.
7. Difusión: post de LinkedIn de la 1.9.0 publicado el 2026-12-23 (inglés y
   castellano). Quedan r/msp (semana del 18 de enero) y r/selfhosted (desde el
   21 de enero), con borrador sin aprobar; Show HN no se repite. Estado por
   canal en `PLAN-DIFUSION.md`.

### A tener en cuenta

- Un cambio = rama nueva + PR. Las sesiones en la nube empujan su rama `claude/...`;
  en el Mac, los `git push` los hace el dueño.
- `backend/.venv` usa el Python 3.9 del sistema; el código se mantiene
  compatible con 3.9 (Docker usa 3.12).
- `opentelemetry-api` está limitado a `<1.46` en `backend/requirements.txt`:
  la 1.46.0 rompe la telemetría de FastAPI (todas las peticiones devuelven 500).
- El repositorio original está en iCloud (`/Users/sebas/Documents/Claude/wireapp`)
  y `git pull` falla a menudo con `mmap failed`. Desde la 1.5.4 hay un clon
  fuera de iCloud en `/Users/sebas/Code/PcapAnalyzer`: construir las
  releases desde ahí.
- `gh release create --target` exige el SHA completo del commit, no el corto.
- Las sesiones en la nube no pueden empujar ramas `release/*` ni crear releases: la
  versión se prepara en un PR desde `claude/...` y se construye y publica en el Mac.
- Los PRs ejecutan en CI gitleaks, los tests del frontend y los del backend
  con tshark 4.2 (Ubuntu) y el PPA estable (4.6.9 a 2026-12-08).
- Wireshark 5.0.0 salió en diciembre de 2026; ideas y riesgos en
  https://claude.ai/artifact/3a13TWnxMjHPsZK7HfzwJs (la fuga de privacidad,
  arreglada en la 1.5.6; IKE y `.zst`, en la 1.5.7). El CI aún no prueba
  con tshark 5.0; para probarlo en la nube se compila desde
  https://gitlab.com/wireshark/wireshark (etiqueta v5.0.0, ~25 min).
- En el Mac, `git commit -am` mete un `frontend/package-lock.json` local
  modificado: hacer commit de los ficheros concretos.
